#![doc = include_str!("../README.md")]

pub use connetto_core::messages::{
    DurableAlert, DurableCause, DurableRefusal, Lifetime, Retirement, SubscriptionShape,
};
pub use connetto_core::messages::{
    FileState, FullResyncReason, Grant, KeyValue, PauseCause, RowOp, SharedStoreUse, StorageUse,
    StoreBytes, SyncStatus, TrackedWrite, UnsyncedFile, UnsyncedWork, UnsyncedWrite, WriteState,
    WriterGrant, WriterRef, WriterRequest, WriterSecret, WrittenRow,
};
pub use connetto_core::{Custody, NoGate};
/// The peer link's close reasons, dial errors and chain refusals (R76).
#[cfg(feature = "peer")]
pub use connetto_peer::{CloseReason, LinkError, Refusal};
use share_keys::ShareKeyPersistence;
pub use share_keys::{ShareKeyFuture, ShareKeySet, ShareKeyStore};

use connetto_core::LINK_IDS_FUNCTION;
use connetto_core::auth::{CapabilitySubject, ShareLinkKey};
use connetto_core::chain::{GENESIS, entry_hash};
#[cfg(feature = "peer")]
use connetto_core::device_cert::DeviceIdentity;
#[cfg(feature = "device-identity")]
use connetto_core::device_cert::DeviceKey;
use connetto_core::exchange::Origin;
use connetto_core::messages::{
    AckCredits, BulkMessage, ConflictRow, ContentTicketRequest, ContentVerb, ControlMessage,
    CourierNotice, CourierNoticeAck, CourierNoticeRow, FatalErrorReason, GateState, Handshake,
    HeldWork, MutationHeader, MutationPatch, MutationReject, MutationRejectReason, Ping,
    PriorRefusal, Provenance, ReplaceShareKeys, RetireWriter, SettlementKind, ShareKeyChange,
    SqliteValue, Subscribe, SubscriptionCursor, SubscriptionSpec, TabDismissAnswer,
    TabDismissOutcome, TabDismissRefusal, TabIdentity, TabReset, TabResetAnswer, TabResetOutcome,
    TabShareKeyAnswer, TabShareKeyChange, TabShareKeyOutcome, TabStorageAnswer, TabStorageOutcome,
    TabStorageUse, Unsubscribe, WriterAnswer, refuses_subscription,
};
#[cfg(feature = "device-identity")]
use connetto_core::messages::{BindDevice, WriterOutcome, writer_bind_message};
use connetto_core::traits::{IncomingFrame, Transport};
use connetto_core::{
    Backoff, CallerKind, Cursor, DeferredChecks, Major, PROTOCOL_VERSION, RetryPolicy,
    SchemaVersion, quote_ident,
};
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use core::time::Duration;
use diesel::connection::SimpleConnection;
use diesel::connection::TransactionManager as _;
use diesel::connection::{
    AnsiTransactionManager, CacheSize, ConnectionSealed, DefaultLoadingMode, Instrumentation,
    LoadConnection,
};
use diesel::expression::QueryMetadata;
use diesel::query_builder::{Query, QueryFragment, QueryId};
use diesel::result::{ConnectionError, ConnectionResult, QueryResult};
use diesel::sqlite::pragma::{
    AutoVacuum, FreelistCount, IncrementalVacuum, PageCount, SchemaPragma,
};
use diesel::sqlite::{
    AutoVacuumMode, CommitDecision, Sqlite, SqliteChangeOps, SqliteFunctionBehavior,
    SqliteUpdateRouter, WalCheckpointMode,
};
use diesel::{Connection, ExpressionMethods, QueryDsl, RunQueryDsl, SqliteConnection};
use diesel_sqlite_session::{ConflictAction, ConflictType, SqliteSessionExt, invert_changeset};
#[cfg(feature = "peer")]
use sha2::{Digest, Sha256};
use sqlite_diff_rs::{DynTable, ParsedDiffSet, PatchsetOp, SchemaWithPK, TableSchema, Value};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
#[cfg(feature = "peer")]
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

mod acked;
mod aggregates;
pub mod archive;
#[cfg(feature = "native-auth")]
pub mod auth;
#[cfg(feature = "peer")]
mod author;
mod authorizer;
pub mod away;
#[cfg(feature = "peer")]
mod bluetooth;
#[cfg(feature = "bot")]
pub mod bot;
pub mod bots;
pub mod builder;
mod caller_binding;
mod capabilities;
pub mod cipher;
mod clock;
mod courier_audit;
mod declarations;
mod derived;
mod derived_composition;
#[cfg(feature = "device-identity")]
pub mod device_key;
mod drain;
mod dropped;
pub mod dsl;
#[cfg(feature = "device-identity")]
mod enrolment;
#[cfg(feature = "peer")]
mod exchange;
mod grant_expiry;
pub mod harden;
#[cfg(feature = "native-transport")]
mod headless;
mod holdings;
#[cfg(feature = "peer")]
mod hotspot;
#[cfg(feature = "native-auth")]
mod keyring;
pub mod live;
mod live_source;
mod live_spec;
pub mod live_wire;
mod majors;
#[cfg(feature = "peer")]
pub mod media;
mod memory_stores;
#[cfg(all(feature = "peer", target_os = "android"))]
mod multicast;
mod outbox;
mod overlay;
mod overlay_archive;
#[cfg(feature = "peer")]
pub mod peer;
mod pending;
mod presence;
#[cfg(feature = "peer")]
pub mod provisional;
pub mod push;
pub mod reconnect;
mod replay;
pub mod replica;
pub mod share_keys;
mod standalone;
mod subscriptions;
mod tier_migration;

pub use aggregates::RestedAnswer;
#[cfg(feature = "peer")]
pub use bluetooth::{
    BeaconState, BluetoothError, BluetoothState, HostId, Hosted, JoinNearbyError, NearbyHost,
    PromptOutcome,
};
pub use courier_audit::{CourierAuditError, CourierAuditWait};
#[cfg(feature = "device-identity")]
pub use enrolment::{CertificateError, DeviceEntry, EnrolmentDecision, EnrolmentOutcome};
#[cfg(feature = "peer")]
pub use hotspot::{HotspotError, HotspotOffer, HotspotSecurity, JoinError, WifiPayloadError};
pub use presence::SharedDeparture;
pub use replay::replay_aborting;
pub use subscriptions::{DEFAULT_GRACE, MAX_GRACE};
pub mod teardown;

pub use archive::{
    ArchiveAttachment, Cell, Collision, Difference, ExportScope, ImportChoices, ImportOutcome,
    ImportPlan, Keep, LocalDataExport, MAX_ATTACHMENT_BYTES, MAX_ATTACHMENTS_BYTES,
};
#[cfg(feature = "native-auth")]
pub use auth::{
    AcquiredSession, AuthorizationSession, BrowserOpener, KeyringKeyStore, KeyringStore,
    NativeAuthenticator, SessionFuture, system_browser_opener,
};
pub use away::{
    Clock, GateAskFuture, GateAskOutcome, GateController, GateMechanism, GateSink, Moment,
    SystemClock,
};
#[cfg(feature = "native-transport")]
pub use builder::BackgroundOutcome;
#[cfg(feature = "native-auth")]
pub use builder::native::NativeSession;
#[cfg(feature = "native-transport")]
pub use builder::native::{
    DataDir, NativeClient, NativeClientBuilder, NativeDurable, NativeSignedIn, NativeTransport,
};
pub use builder::sign_in::{AccountChoice, Auth, HeldCredential, WebSignIn};
#[cfg(feature = "native-auth")]
pub use builder::sign_in::{AccountChooser, Keyring, KeyringAuth, StoredAuth};
#[cfg(feature = "native-transport")]
pub use builder::sign_in::{NativeSignIn, NoKeyring};
pub use builder::{
    AttachContent, ClientBuilder, ContentPlace, CoreClient, CoreDurable, CorePump, CoreSignedIn,
    CoreStandalone, CoreStandaloneDurable, Gate, Located, REPLICA_PREFIX, ReplicaPlace, SyncSchema,
    SyncTuning, TierStepRefused,
};
pub use cipher::{ReplicaKey, UnlockError};
pub use drain::DrainTimer;
use dropped::ProvisionalRows;
pub use dsl::{Boxed, Groups, RawSql, Rows, Scalar, Watchable};
#[cfg(all(feature = "native-auth", target_os = "android"))]
pub use keyring::KeystorePrompt;
#[cfg(feature = "native-auth")]
pub use keyring::SecretStoreError;
#[cfg(all(feature = "native-auth", target_os = "linux"))]
pub use keyring::{Backend, KeyFile, LinuxStore};
#[cfg(all(feature = "native-auth", target_os = "windows"))]
pub use keyring::{HelloCancellation, HelloOwner, HelloWindow};
pub use live::{
    ConnettoClient, LiveGroups, LiveHandle, LiveQuery, LiveRows, LiveUnsynced, LiveValue, Loadable,
};
pub use live_source::{LiveSnapshot, LiveSource, follow};
pub use live_spec::{KeyedSpec, LiveSpec, Unsynced};
pub use memory_stores::{MemoryKeyStore, MemoryRefreshStore};
pub use pending::ContentHooks;
pub use pending::PendingWork;
#[cfg(feature = "native-transport")]
pub use reconnect::TokioSleeper;
pub use reconnect::{FirstThen, ReconnectPolicy, Sleeper, TransportFactory};
#[cfg(feature = "native-transport")]
pub use replica::provision_replica_key;
pub use replica::{
    Encrypted, IDENTITY_RECORD, InMemory, Replica, ReplicaStorage, Tier, decode_identity,
    device_key_record, encode_identity, is_reserved_record, replica_db_name, shared_store_name,
};
pub use standalone::{Colleague, Snapshot, SnapshotSeed, StandaloneRefusal};
pub use teardown::WipePart;
use tier_migration::TierPlan;
pub use tier_migration::{TierFailure, TierStep, TierStepError};

/// Zstd level for outbound mutation payloads. Level 3 is the library default.
const ZSTD_LEVEL: i32 = 3;

/// Failure surfaced by the client.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The underlying transport failed.
    #[error("transport error: {0}")]
    Transport(String),
    /// The server violated the expected wire sequence.
    #[error("protocol violation: {0}")]
    Protocol(String),
    /// The peer refused the handshake and said why: a server on another
    /// protocol version, a newer connection on the same handle, a shutdown, or
    /// a browser relay hub rejecting a malformed tab.
    #[error("handshake refused: {reason:?}")]
    Refused {
        /// The refusal the peer sent.
        reason: FatalErrorReason,
    },
    /// The handshake granted the writer at a frontier below what this
    /// replica saw settled, which only a restore can do, so its queue moved
    /// to a fresh writer and the next attach asks for one (R70 decision 21).
    #[error("a restore rewound writer {writer:?} below what this replica saw settled")]
    WriterRewound {
        /// The writer the restore rewound.
        writer: WriterRef,
    },
    /// The bot's registration was refused (R91). The refusal is the wire's
    /// `RegistrationRefused` frame, after which the connection carries on with
    /// a fresh challenge, so there is no close reason to carry.
    #[error("the registration was refused")]
    RegistrationRefused,
    /// The install's own validation refused the add before a row was written
    /// (R91), so the app's transaction rolls back whole and nothing uploads.
    #[error("the install was refused: {0}")]
    InstallRefused(String),
    /// The server refused the handle's subscription with the wire's one fixed
    /// phrase. The snapshot never arrives, so a live handle's `changed`
    /// returns this instead of waiting, and the text is the phrase itself, so
    /// a display reads what the wire said.
    #[error("subscription refused")]
    SubscriptionRefused,
    /// The caller's kind holds no privilege for what was asked of `table`,
    /// read or written (R108). The server answered so, or the kind's own
    /// replica copy did before anything was sent. Signing in may act as a
    /// kind that holds it.
    #[error("the {kind} kind may not use {table}")]
    NotGranted {
        /// The table, by its catalog name.
        table: String,
        /// The kind refused.
        kind: CallerKind,
    },
    /// A `Kept` or `Waking` declaration needs a caller with a login, since
    /// the server keeps a waking query for a login's session (R101).
    #[error("a Kept or Waking declaration needs a signed-in caller")]
    DeclarationNeedsLogin,
    /// A `Waking` query reads a device-private table, which no server can
    /// evaluate while the device is away.
    #[error("a Waking query must read synced tables only")]
    WakingReadsLocal,
    /// A local operation on the replica or its bookkeeping failed.
    #[error("session error: {0}")]
    Session(String),
    /// Applying a server patch to the local replica failed.
    #[error("apply error: {0}")]
    Apply(String),
    /// A local database operation failed.
    #[error(transparent)]
    Db(#[from] diesel::result::Error),
    /// Connecting the local database failed.
    #[error("database connection error: {0}")]
    Connect(String),
    /// Zstd compression or decompression failed.
    #[error(transparent)]
    Compression(#[from] std::io::Error),
    /// Writing the local data export failed.
    #[error("export error: {0}")]
    Export(String),
    /// Reading or applying a local data archive failed, or the archive was
    /// refused: a schema, an account or a queue this replica cannot take. Every
    /// refusal says which by name, because an import that fails has to tell the
    /// person something they can act on.
    #[error("import error: {0}")]
    Import(String),
    /// The server advertised a schema version this client build does not match
    /// (either a different version or none at all), so this build is stale and
    /// the app must reload. connetto never migrates schemas at runtime.
    #[error(
        "schema outdated: client built for {}, server advertises {server}",
        .client.as_ref().map_or_else(|| "none".to_owned(), ToString::to_string)
    )]
    SchemaOutdated {
        /// The version this client build was compiled against, or `None` when
        /// it declared none.
        client: Option<SchemaVersion>,
        /// The version the server advertised in the handshake ack.
        server: SchemaVersion,
    },
    /// The server runs a newer application schema major than this build, or
    /// this build declared none, so the app must update (R31).
    #[error(
        "update required: this build speaks major {}, the server major {server}",
        .client.map_or_else(|| "none".to_owned(), |major| major.to_string())
    )]
    UpdateRequired {
        /// The major this build declared, if any.
        client: Option<Major>,
        /// The server's major.
        server: Major,
    },
    /// The server runs an older application schema major than this build, so
    /// the deployment has not yet put this major up (R31).
    #[error("server behind: this build speaks major {client}, the server major {server}")]
    ServerBehind {
        /// The major this build declared.
        client: Major,
        /// The server's major.
        server: Major,
    },
    /// The replica on disk was built under a newer application schema major
    /// than this build, which cannot read it (R31).
    #[error("the replica records major {recorded}, newer than this build's {build}")]
    ReplicaNewer {
        /// The major the replica records.
        recorded: Major,
        /// This build's major.
        build: Major,
    },
    /// The replica on disk records this build's major but was built from
    /// another schema, so the schema changed without a new major (R31).
    #[error(
        "the replica records major {major} built from schema {recorded}, this build declares the same major for schema {build}"
    )]
    ReplicaSchemaChanged {
        /// The major both declare.
        major: Major,
        /// The bundle hash the replica records.
        recorded: SchemaVersion,
        /// This build's bundle hash.
        build: SchemaVersion,
    },
    /// The replica records a major and no bundle hash beside it, which no
    /// open writes (R31).
    #[error("the replica records major {recorded} without the schema it was built from")]
    ReplicaRecordMissing {
        /// The major the replica records.
        recorded: Major,
    },
    /// A local data archive was made at another application schema major (R31).
    #[error(
        "the archive was made at application schema major {}, this build is major {}, so it cannot be restored here",
        .archive.map_or_else(|| "none".to_owned(), |major| major.to_string()),
        .build.map_or_else(|| "none".to_owned(), |major| major.to_string())
    )]
    ArchiveMajor {
        /// The major the archive records.
        archive: Option<Major>,
        /// This build's major.
        build: Option<Major>,
    },
    /// The device-private tier records a newer application schema major than
    /// this build (R31).
    #[error("the device-private tier records major {recorded}, newer than this build's {build}")]
    TierNewer {
        /// The major the tier records.
        recorded: Major,
        /// This build's major.
        build: Major,
    },
    /// The device-private tier records a major older than any this build
    /// carries a step from (R31).
    #[error(
        "the device-private tier records major {recorded}, older than the oldest this build migrates from, {oldest}"
    )]
    TierTooOld {
        /// The major the tier records.
        recorded: Major,
        /// The oldest major this build migrates from.
        oldest: Major,
    },
    /// Crossing one boundary of the device-private tier's migration failed,
    /// so that boundary rolled back and the open was refused (R31).
    #[error("migrating the device-private tier from major {from} to {to} failed: {cause}")]
    TierMigration {
        /// The major the failed boundary starts at.
        from: Major,
        /// The major it would have reached.
        to: Major,
        /// Why it failed.
        #[source]
        cause: TierFailure,
    },
    /// The operation needs a server and this connection has none.
    ///
    /// Raised by everything that speaks to the server on a connection that was
    /// opened offline and never attached, or whose transport dropped. Local
    /// reads, local writes and the pending queue are unaffected: a caller that
    /// meets this keeps working and retries when a transport arrives.
    #[error("not connected: this operation needs a server")]
    NotConnected,
    /// A standalone replica refused the operation, since it has no server
    /// and acts as the identity its snapshot fixed, or an operation only a
    /// standalone replica serves met another one (R121).
    #[error("standalone replica: {0}")]
    Standalone(StandaloneRefusal),
    /// The opening handshake drew no answer within the answer bound, so the
    /// transport is dropped and the dial goes out again.
    #[error("the handshake drew no answer within the answer bound")]
    HandshakeUnanswered,
    /// The drain awaits acknowledgement of its current share keys.
    #[error("the drain is waiting for its current share keys")]
    ShareKeysPending,
    /// The client's pump stopped on a fault no reconnect can cure, named here.
    #[error("the client stopped: {0}")]
    Stopped(String),
    /// A client in another process ended the live subscription this one
    /// follows, with the error named here, as a Tauri core does for its
    /// webview.
    #[error("the remote client failed: {0}")]
    Remote(String),
    /// Acquiring or refreshing the access token failed.
    #[error("authentication error: {0}")]
    Auth(String),
    /// An OS secret store refused.
    #[cfg(feature = "native-auth")]
    #[error("secret store: {0}")]
    SecretStore(keyring::SecretStoreError),
    /// No device key could be made (R74).
    #[cfg(feature = "device-identity")]
    #[error(transparent)]
    DeviceKey(#[from] device_key::DeviceKeyStoreError),
    /// The security chip refused to hold or use a device key (R74).
    #[cfg(feature = "device-identity")]
    #[error(transparent)]
    DeviceChip(device_key::ChipError),
    /// A device wipe a revoked key left pending could not complete at this
    /// start, so nothing was opened (R105 decision 10). The start completes
    /// it once every part can run.
    #[cfg(feature = "native-auth")]
    #[error("a pending device wipe could not complete: {0}")]
    WipePending(Box<teardown::ForgetIncomplete>),
    /// An Android build with a device identity connected without the JNI
    /// access its key needs, which `NativeDurable::with_java_access` hands in
    /// (R74 decision 20).
    #[cfg(all(feature = "device-identity", target_os = "android"))]
    #[error("the device key needs JNI access: call NativeDurable::with_java_access")]
    MissingJavaAccess,
    /// A platform prompt needs the application's screen in front, and the
    /// application shows none, a backgrounded one or one not started yet.
    #[cfg(all(feature = "device-identity", target_os = "android"))]
    #[error("no screen of the application is in front for the prompt")]
    NoAndroidScreen,
    /// A call into the application's Java code failed, kept as its text.
    #[cfg(all(feature = "device-identity", target_os = "android"))]
    #[error("the application's Java code refused: {0}")]
    AndroidJava(String),
    /// A build with a device identity connected without naming the roots its
    /// certificates and revocation lists are checked against (R74 decision 23).
    #[cfg(feature = "device-identity")]
    #[error(
        "the device identity needs its deployment roots: call NativeDurable::with_deployment_roots"
    )]
    MissingDeploymentRoots,
    /// A deployment root the application named is not a certificate holding
    /// a key.
    #[cfg(feature = "device-identity")]
    #[error("deployment root {index} is not a certificate holding a key")]
    InvalidDeploymentRoot {
        /// The root's position among the roots given to `with_deployment_roots`.
        index: usize,
    },
    /// The local database exists but does not decrypt under the key given at
    /// connect.
    ///
    /// A wrong key and a corrupt file are indistinguishable to the page codec.
    /// The benign cause is a device whose key store was cleared while its
    /// replica file survived, which the next login re-keys, so the recovery is
    /// discard and re-sync rather than a corruption report.
    ///
    /// There is no unsynced-mutation guard on that discard, and there cannot be
    /// one: the pending mutations live inside the file this key will not open,
    /// so they are unreadable and therefore already lost. Delete the replica
    /// with [`purge_replica`](teardown::purge_replica) and `force` set, then
    /// connect afresh to re-sync the synced tables from the server. The
    /// device-local tier does not come back, which is the cost the plan states
    /// for provision-once custody.
    #[error("the local database does not decrypt under the key supplied: {0}")]
    ReplicaUndecryptable(String),
    /// Another connection held the local database locked for longer than the
    /// open waits, so the file and the key are untouched and a later open succeeds.
    #[error("another connection holds the local database locked: {0}")]
    ReplicaBusy(String),
    /// Applying the replica cipher failed before any page was read: this build
    /// links a SQLite with no page codec, or a cipher pragma was rejected.
    #[error("replica cipher: {0}")]
    Cipher(String),
    /// This build links a SQLite compiled without the flags named here, which
    /// connetto lists in its `.cargo/config.toml` and an application copies.
    #[error("this build links a SQLite compiled without {}", .0.join(", "))]
    CapabilityMissing(Vec<&'static str>),
    /// An encrypted replica was asked for and no key resolved: the login carried
    /// none and none was cached.
    ///
    /// Raised by [`Replica::encrypted_file`], which is where the refusal lives so
    /// that no caller can turn a missing key into a readable file instead. The
    /// reachable cause is a device whose key store was cleared while its replica
    /// survived. Recover with a fresh interactive login, which provisions a key,
    /// or with an explicit data wipe.
    #[error("no replica key was provisioned or cached, so the replica cannot be opened encrypted")]
    ReplicaKeyMissing,
    /// The platform destroyed every key it held behind the user's
    /// verification, as Android does when the screen lock is removed. A
    /// durable build answers it by wiping the replica and starting a fresh one
    /// the server resyncs, since nothing can open the old one again.
    #[error("the platform lost the replica key, so the replica can never be opened again")]
    ReplicaKeyLost,
    /// The replica's schema and the policy-table map disagree about which
    /// tables the row-level-security translation split.
    ///
    /// The map is a build artifact of the same translation that emitted the
    /// DDL, so a disagreement means the two came from different builds, or
    /// that the schema was bundled without it
    /// ([`SyncSchema`]). Either way the sync boundaries
    /// would rename the wrong set of names, and the resulting loss is silent:
    /// a patch applied against a policy view reports success and delivers
    /// nothing. Rebuild the client against the current schema.
    #[error(
        "the replica's policy views and the compiled-in table map disagree: {}",
        .unmapped.join(", ")
    )]
    PolicyTablesStale {
        /// The disagreeing names, each said as which side is missing it.
        unmapped: Vec<String>,
    },
    /// A table connetto cannot record changes to, so writes to it would be
    /// lost without a word.
    ///
    /// SQLite records nothing for a table whose only key is the implicit
    /// `rowid`, and two mechanisms depend on a key: the outbox, which records
    /// only keyed tables in `main`, so a synced table is never uploaded, and
    /// the session diff the browser relay serves a tab from, so a table of
    /// either database is never read by a sibling tab. `CREATE TABLE prefs (name
    /// TEXT, value TEXT)` is a keyed table by SQL's standards, so this
    /// requirement is connetto's own and the refusal names the fix. A key of
    /// more than 255 columns is refused too, since a change record numbers
    /// each key column in one byte.
    ///
    /// A table listed in
    /// [`SyncSchema::with_unrecorded_tables`](crate::SyncSchema::with_unrecorded_tables) that does
    /// declare a key is refused here too: the list and the schema then say
    /// opposite things, and the table would sync while the application
    /// believed it did not.
    #[error("connetto cannot record changes to some tables: {}", .tables.join(", "))]
    WritesNotRecorded {
        /// One sentence per table, naming which database holds it and what to
        /// change.
        tables: Vec<String>,
    },
    /// A schema change would drop or rename tables that hold writes not yet
    /// pushed, which the upload could then no longer name. Nothing changed,
    /// and the change goes through after a [`push`](ConnettoConnection::push).
    #[error(
        "the schema change drops or renames {}, which hold writes not yet pushed, so push them first",
        .tables.join(", ")
    )]
    UnpushedWrites {
        /// The tables the change would take away, as the outbox names them.
        tables: Vec<String>,
    },
    /// A plain `ws` URL named a host that is not loopback, refused before
    /// any socket opens.
    #[error("insecure websocket: {host} is not a loopback host")]
    InsecureWebSocket {
        /// The host the URL named.
        host: String,
    },
    /// The content layer failed to build its client.
    #[error("content error: {0}")]
    Content(String),
    /// The gate is locked, so application access is refused. The pump keeps
    /// applying inbound patches and reconnecting. This is a typed refusal the
    /// application distinguishes from a transport failure and retries after
    /// [`ConnettoClient::unlock`](crate::live::ConnettoClient::unlock) or the
    /// next approved re-check.
    #[error("locked: the gate is locked and application access is refused")]
    Locked,
}

impl ClientError {
    /// Whether this fault names a build the peer can never attach under.
    ///
    /// The peer's major, its schema version or its wire version moved out
    /// from under this build, and no retry against the same peer changes
    /// the answer. The recovery driver ends the pump here with the reason
    /// named, the way it ends on a rejected credential.
    #[must_use]
    pub fn is_build_mismatch(&self) -> bool {
        match self {
            ClientError::UpdateRequired { .. }
            | ClientError::ServerBehind { .. }
            | ClientError::SchemaOutdated { .. } => true,
            ClientError::Refused { reason } => reason.is_build_mismatch(),
            _ => false,
        }
    }

    /// Whether this attach failure moved a writer's queue to a fresh writer,
    /// so the next attach succeeds where this one failed (R70 decision 21).
    fn is_writer_rebase(&self) -> bool {
        matches!(
            self,
            ClientError::WriterRewound { .. }
                | ClientError::Refused {
                    reason: FatalErrorReason::WriterUnknown | FatalErrorReason::WriterRetired,
                }
        )
    }
}

/// Why a peer link could not be opened (R76).
#[cfg(feature = "peer")]
#[derive(Debug, thiserror::Error)]
pub enum PeerError {
    /// No device key, no certificate, or a build without a device identity.
    #[error("the device has no identity to link")]
    NoIdentity,
    /// The device's certificate passed its expiry plus the tolerance, which
    /// also raises `ClientEvent::CertificateExpired`.
    #[error("the device certificate is expired")]
    CertificateExpired,
    /// The local clock puts the device's certificate outside its window.
    #[error("the device clock is outside the certificate window")]
    ClockOutsideWindow,
    /// The device's peer links are off, so the dial is refused before a
    /// socket (R77 slice 8).
    #[error("the device's peer links are off")]
    LinksOff,
    /// The dial failed.
    #[error(transparent)]
    Link(#[from] LinkError),
}

/// One author's courier candidates the session would offer on the main wire,
/// the run of its held rows the build's major stands (R78 decision 16).
#[cfg(feature = "peer")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CourierCandidate {
    /// The author's device key.
    pub author: Vec<u8>,
    /// The account the author's stored offer names.
    pub account: rosetta_uuid::Uuid,
    /// The sequences the run covers, lowest first.
    pub seqs: Vec<u64>,
    /// The bytes the run's bodies stand.
    pub bytes: u64,
    /// The verdict the session last heard from the server on the run's
    /// lowest sequence, `None` while it heard none (R78 decision 50).
    pub last: Option<connetto_core::exchange::Verdict>,
}

/// How one courier range ended on the server (R78 decision 32).
#[cfg(feature = "peer")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CourierReport {
    /// The sequences the range settled.
    pub settled: Vec<u64>,
    /// The sequences the range refused.
    pub refused: Vec<u64>,
    /// The sequences the range left held.
    pub kept: Vec<u64>,
    /// The wait the server named before the run is offered again.
    pub retry_after: Option<Duration>,
}

/// Why a [`ConnettoClient::courier`] call could not settle its range.
#[cfg(feature = "peer")]
#[derive(Debug, thiserror::Error)]
pub enum CourierError {
    /// No server session, or the deployment's courier path is off (C0).
    #[error("the courier path is off")]
    Unavailable,
    /// The author holds no rows to offer (C1).
    #[error("the author holds nothing to courier")]
    NothingHeld,
    /// The author's range is outstanding or queued (C3).
    #[error("the author's range is outstanding")]
    Busy,
    /// The server refused the range before settling any of it.
    #[error("the server refused the range: {0:?}")]
    Refused(connetto_core::exchange::CourierRefusal),
    /// The range's answer overran its bound and the wait dropped.
    #[error("the courier answer overran its bound")]
    TimedOut,
    /// The deployment no longer serves the range's major (R78 decision 47).
    #[error("the deployment no longer serves major {0}")]
    MajorUnserved(Major),
    /// The session ended before the range's answer.
    #[error("the session ended before the answer")]
    SessionLost,
    /// The range is queued behind the late answer its wait already dropped.
    #[error("the range is queued behind a late answer")]
    QueuedBehindLateAnswer,
    /// A local failure sending or settling the range.
    #[error(transparent)]
    Client(#[from] ClientError),
}

/// The wait on one author's courier range, resolved by the pump (R78
/// decision 48).
#[cfg(feature = "peer")]
#[derive(Debug)]
pub(crate) struct CourierWait {
    /// The reply the pump settles, resolved as soon as it does.
    pub receiver: tokio::sync::oneshot::Receiver<Result<CourierReport, CourierError>>,
    /// How long the caller may wait on it, from any clock.
    pub bound: Duration,
}

/// Why a sign-in switch was refused.
///
/// Nothing has changed when this is returned: the run is still the one it was,
/// and the caller may retry once the connection is healthy enough to drain.
#[derive(Debug, thiserror::Error)]
pub enum SignInRefused {
    /// Writes are still queued after the push, so switching would strand them
    /// under a handle nobody presents again.
    #[error("sign-in blocked: {} write(s) are still queued", .0.len())]
    Unsent(Vec<UnsyncedWrite>),
    /// Draining the queue failed, so whether anything is still unsent is
    /// unknown and the switch is refused rather than guessed at.
    #[error("sign-in blocked, the queued writes could not be sent: {0}")]
    Push(String),
    /// No server has been reached, so there is no handle to hand over. A run
    /// that has never connected has written nothing the server attributed to
    /// it, so there is nothing for the incoming account to adopt.
    #[error("sign-in blocked: this run has no server handle to hand over")]
    NotConnected,
}

/// Split a cipher failure by what the caller can do about it: a key that does
/// not decrypt is recoverable by discarding the replica, a busy file by opening
/// again, and everything else is a build or configuration fault.
impl From<UnlockError> for ClientError {
    fn from(error: UnlockError) -> Self {
        match error {
            UnlockError::WrongKey(_) => Self::ReplicaUndecryptable(error.to_string()),
            UnlockError::Busy(_) => Self::ReplicaBusy(error.to_string()),
            UnlockError::CodecMissing | UnlockError::Pragma(_) => Self::Cipher(error.to_string()),
        }
    }
}

/// The boxed future a token factory returns.
type TokenFuture = std::pin::Pin<Box<dyn Future<Output = Result<String, ClientError>> + Send>>;

/// The token factory behind an [`AccessTokenSource`].
type TokenFactory = dyn Fn() -> TokenFuture + Send + Sync;

/// A source of fresh connetto access tokens for the handshake.
///
/// A [`ConnettoConnection`] set with one (see
/// [`with_token_source`](ConnettoConnection::with_token_source)) calls it on
/// every resume, so a native client silently refreshes its access token on
/// reconnect. Debug-opaque and `Clone` like [`SqlFunctions`], so it can live in
/// a `Send + Sync` connection on every target, which diesel's `Connection`
/// requires. A browser factory whose future holds browser handles wraps it
/// in `send_wrapper::SendWrapper`, which is sound on a target with one thread.
#[derive(Clone)]
pub struct AccessTokenSource(Arc<TokenFactory>);

impl AccessTokenSource {
    /// Build a source from an async token factory.
    pub fn new<F, Fut>(factory: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<String, ClientError>> + Send + 'static,
    {
        Self(Arc::new(move || Box::pin(factory())))
    }

    /// Obtain a fresh access token.
    ///
    /// # Errors
    ///
    /// Whatever the factory returns, typically [`ClientError::Auth`].
    pub async fn token(&self) -> Result<String, ClientError> {
        (self.0)().await
    }
}

impl std::fmt::Debug for AccessTokenSource {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AccessTokenSource(..)")
    }
}

/// A closure that registers custom SQLite functions on a replica connection
/// connetto opens. connetto runs every installer right after opening a
/// connection and before any DDL or insert, so a column `DEFAULT` that calls a
/// registered function fires on the very first write.
///
/// `Send + Sync` on every target, wasm included, because [`ConnettoConnection`]
/// embeds the client configuration and implements `diesel::Connection`, whose `Send`
/// supertrait forces the whole connection (so the whole config) to be `Send`
/// even in the wasm build. `Arc<dyn Fn>` is `Send` only when the `dyn` is
/// `Send + Sync`, hence both bounds. In practice a registrar closes over
/// global clock and PRNG functions, never a `JsValue`, so the bound holds.
pub type SqlFunctionInstaller = Arc<dyn Fn(&mut SqliteConnection) -> QueryResult<()> + Send + Sync>;

/// The custom SQLite functions connetto registers on every replica connection
/// it opens. Empty by default: connetto ships no built-in functions, so each
/// app registers the functions its schema names (a `uuidv7` key generator, for
/// instance) through [`with`](SqlFunctions::with).
///
/// A replica connection runs with trusted schema off (see
/// [`crate::harden`]), so a function a schema object reaches (a column
/// `DEFAULT`, a view, a trigger, a `CHECK`, a generated column, an expression
/// index) must be registered with `SqliteFunctionBehavior::INNOCUOUS`, through
/// `register_impl_with_behavior` rather than `register_impl` or
/// `register_nondeterministic_impl`. Without it SQLite refuses the call as
/// "unsafe use of `f()`" when the schema object runs, not when the function is
/// registered.
#[derive(Clone, Default)]
pub struct SqlFunctions(Vec<SqlFunctionInstaller>);

impl SqlFunctions {
    /// An empty registrar list.
    #[must_use]
    pub fn new() -> Self {
        Self(Vec::new())
    }

    /// Add one installer, returning the extended list.
    #[must_use]
    pub fn with(mut self, installer: SqlFunctionInstaller) -> Self {
        self.0.push(installer);
        self
    }

    /// Combine this list with `other`, `other`'s installers last.
    #[must_use]
    pub fn merged(mut self, other: SqlFunctions) -> Self {
        self.0.extend(other.0);
        self
    }

    /// Run every installer against `conn`. connetto calls this at each
    /// connection seam, right after `establish`, before DDL or the first
    /// insert.
    ///
    /// # Errors
    ///
    /// The first installer's error, so a failed registration surfaces at
    /// connect rather than as a "no such function" at insert time.
    pub fn install(&self, conn: &mut SqliteConnection) -> QueryResult<()> {
        for installer in &self.0 {
            installer(conn)?;
        }
        Ok(())
    }

    /// The number of registered installers.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether no installer is registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for SqlFunctions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The closures are opaque, so report only how many are registered.
        f.debug_struct("SqlFunctions")
            .field("count", &self.0.len())
            .finish()
    }
}

/// The tables the replica's row-level-security translation split, mapping each
/// logical Postgres name to the physical table holding its rows.
///
/// `pg2sqlite` turns a policy-bearing table into three objects: a suffixed
/// backing table with the rows, a view carrying the original name, and
/// `INSTEAD OF` triggers enforcing the policy. That split exists only here.
/// Postgres enforces its own row-level security and never splits anything, so
/// the wire speaks logical names in both directions and the client rewrites
/// them at its two sync boundaries.
///
/// **Empty is the correct value for a schema with no policies**, which is
/// every schema until one is written, and it renames nothing.
///
/// Build it from the same translation run that emitted the DDL: the
/// `(logical, physical)` pairs come from `Pg2Sqlite::translation_manifest`,
/// and the view names from the throwaway database the build applies the
/// translation to, which is what [`SyncSchema`] carries. Deriving
/// it instead from the replica's own schema by looking for the suffix would
/// bake that suffix into connetto, and a suffix that changed upstream would
/// leave the client matching nothing, renaming nothing, and going silently
/// empty.
///
/// The view list is separate from the pairs and can be wider than them, since
/// it also holds the views the source declares.
///
/// ```
/// use connetto_client::PolicyTables;
///
/// let tables = PolicyTables::from_translation(
///     [("orders", "orders_rls")],
///     ["orders", "open_orders"],
/// );
/// assert_eq!(tables.physical("orders"), Some("orders_rls"));
/// assert_eq!(tables.logical("orders_rls"), Some("orders"));
/// assert_eq!(tables.physical("notes"), None, "an unsplit table is absent");
/// ```
#[derive(Debug, Clone, Default)]
pub struct PolicyTables {
    /// Logical to physical, and its exact inverse. Both directions are held
    /// rather than one being searched, because each is on a per-patch path.
    to_physical: HashMap<String, String>,
    to_logical: HashMap<String, String>,
    /// Every view the translation emitted, which is what the replica's own
    /// catalogue is checked against at open.
    views: HashSet<String>,
    helper_tables: Vec<(String, String)>,
    /// The copy's helpers and insertable columns, one allocation every clone
    /// shares.
    facts: Arc<CopyFacts>,
}

/// The replica's policy helpers and the columns the connection's kind may
/// insert.
#[derive(Debug, Default)]
struct CopyFacts {
    /// Each policy helper the copy's views call.
    helpers: Vec<connetto_core::schema::HelperFunction<String>>,
    /// Per lowercased logical table, the columns the kind may `INSERT` into,
    /// for each table where that is not every column.
    #[cfg(feature = "peer")]
    insert_columns: HashMap<String, Vec<String>>,
}

impl PolicyTables {
    /// No split table, which renames nothing.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Build from the translation's `(logical, physical)` pairs and the views
    /// it emitted.
    ///
    /// Everything is held lowercased, because a name arrives here from three
    /// places that do not agree on case: the Postgres catalog folds an
    /// unquoted identifier down, the parsed DDL keeps what the document wrote,
    /// and SQLite compares identifiers case-insensitively anyway.
    #[must_use]
    pub fn from_translation<I, L, P, V, N>(pairs: I, views: V) -> Self
    where
        I: IntoIterator<Item = (L, P)>,
        L: Into<String>,
        P: Into<String>,
        V: IntoIterator<Item = N>,
        N: Into<String>,
    {
        let mut tables = Self::default();
        for (logical, physical) in pairs {
            let logical = logical.into().to_lowercase();
            let physical = physical.into().to_lowercase();
            tables.to_logical.insert(physical.clone(), logical.clone());
            tables.to_physical.insert(logical, physical);
        }
        tables.views = views
            .into_iter()
            .map(|name| name.into().to_lowercase())
            .collect();
        tables
    }

    /// The physical table holding `logical`'s rows, or `None` when it was not
    /// split.
    #[must_use]
    pub fn physical(&self, logical: &str) -> Option<&str> {
        lookup(&self.to_physical, logical)
    }

    /// The logical name `physical` backs, or `None` when it is not a backing
    /// table.
    #[must_use]
    pub fn logical(&self, physical: &str) -> Option<&str> {
        lookup(&self.to_logical, physical)
    }

    /// The name the application writes for the stored `table`, its logical
    /// name when it backs one and itself otherwise.
    #[cfg(feature = "peer")]
    fn named(&self, table: String) -> String {
        self.logical(&table).map_or(table, str::to_owned)
    }

    /// The columns the kind may `INSERT` into the application's `table`,
    /// `None` when it may insert into every column.
    #[cfg(feature = "peer")]
    pub(crate) fn insert_columns(&self, table: &str) -> Option<&[String]> {
        let columns = &self.facts.insert_columns;
        columns
            .get(table)
            .or_else(|| columns.get(&table.to_lowercase()))
            .map(Vec::as_slice)
    }

    /// The lowercased table the replica stores the application's `table`
    /// in, its backing table when it is split and itself otherwise.
    #[cfg(feature = "peer")]
    pub(crate) fn stored(&self, table: &str) -> String {
        self.physical(table).unwrap_or(table).to_lowercase()
    }

    /// A provenance record as the application reads it, its table logical.
    #[cfg(feature = "peer")]
    fn named_row(&self, mut row: provisional::ProvisionalRow) -> provisional::ProvisionalRow {
        row.table = self.named(row.table);
        row
    }

    /// Whether no table was split.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.to_physical.is_empty()
    }

    /// The views the translation emitted.
    fn views(&self) -> &HashSet<String> {
        &self.views
    }

    /// Every split table as its `(physical, logical)` pair, which a replica
    /// records so a later build can name its writes on the wire (R31).
    pub(crate) fn renames(&self) -> impl Iterator<Item = (&str, &str)> {
        self.to_logical
            .iter()
            .map(|(physical, logical)| (physical.as_str(), logical.as_str()))
    }
}

/// A case-insensitive lookup that allocates only when the caller's name was
/// not already lowercase, which on the patch path it always is.
fn lookup<'map>(map: &'map HashMap<String, String>, key: &str) -> Option<&'map str> {
    map.get(key)
        .or_else(|| map.get(&key.to_lowercase()))
        .map(String::as_str)
}

/// Default percentage of the replica's pages that must sit on the freelist
/// before the trimming pass reclaims any. A file with little slack is left
/// alone rather than vacuumed for nothing (R15).
pub const DEFAULT_TRIM_THRESHOLD: u8 = 25;

/// Default number of pages one `incremental_vacuum` call reclaims, so a large
/// freelist is returned to the filesystem in bounded steps rather than one
/// stalling pass (R15).
pub const DEFAULT_TRIM_BUDGET: u32 = 1000;

/// Default cap on the number of distinct rested statistics (one query plus
/// binds, however many group rows it holds) the resting table keeps. Past it,
/// the statistic updated longest ago that no handle currently watches is
/// evicted, so the last N statistics you watched survive a restart (R83).
pub const DEFAULT_RESTED_STATISTICS_CAP: usize = 256;

/// Default number of applied rows, summed across tables, at which the
/// residual pass and its crossing event arm (R60 decision 4). A pass over a
/// replica this size costs well under a second on any target device.
pub const DEFAULT_RESIDUAL_THRESHOLD: u64 = 10_000;

/// Who runs the residual eviction pass when the applied-rows measure crosses
/// its threshold (R60 decision 3). The crossing event is delivered either
/// way: connetto supplies the signal, this decides who acts on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResidualPass {
    /// The connection runs [`ConnettoConnection::tidy`] itself at the
    /// crossing, then resets the measure. The default.
    #[default]
    Automatic,
    /// The application supplants the default: it observes
    /// [`ClientEvent::TidyDue`] and calls [`ConnettoConnection::tidy`] at a
    /// moment of its own choosing.
    Manual,
}

/// The accumulation measure behind the residual pass (R60 decision 4),
/// queryable at any time through
/// [`ConnettoConnection::residual_pressure`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResidualPressure {
    /// Rows applied per table since the last `tidy`, sorted by table name.
    pub rows_applied: Vec<(String, u64)>,
    /// Percentage of the replica's pages sitting on the freelist, the same
    /// ratio the trim gate reads.
    pub freelist_percent: u8,
}

/// The subject set a replica answers its membership arms with.
///
/// Holds the grants beside their subjects so the rendering can drop a key
/// whose grant has died, which is what keeps the replica from admitting rows
/// the server refuses.
#[derive(Debug, Clone)]
struct LinkSource {
    set: ShareKeySet,
}

impl LinkSource {
    /// The live subjects at `now`, sorted and deduplicated.
    fn live_links(&self, now: i64) -> Vec<ShareLinkKey> {
        let mut alive: Vec<ShareLinkKey> = self
            .set
            .keys
            .iter()
            .filter(|(grant, _)| !grant_expiry::has_expired(grant, now))
            .map(|(_, link)| *link)
            .collect();
        alive.sort_unstable();
        alive.dedup();
        alive
    }

    /// Serialize the live held links.
    fn rendered(&self, now: i64) -> Option<String> {
        let links = self.live_links(now);
        (!links.is_empty()).then(|| serde_json::to_string(&links).expect("share links serialize"))
    }

    /// Every grant the handshake should present for these keys.
    fn grants(&self) -> impl Iterator<Item = &Grant> {
        self.set.keys.iter().map(|(grant, _)| grant)
    }
}

/// What the client presents at the handshake.
#[derive(Debug, Clone)]
pub(crate) struct ClientConfig {
    /// Stable client id, echoed for logging and correlation. Never a trust
    /// input on the server.
    client_id: String,
    /// The login grant, when somebody is signed in. `None` is a caller with no
    /// identity, which the server accepts: it reads whatever the deployment's
    /// policy shows such a caller and writes only where a capability says it
    /// may.
    ///
    /// It is separate from the share keys' grants because only this one
    /// refreshes, a token source, when set, replacing it on every reconnect.
    /// On the wire they are one undifferentiated list.
    login: Option<Grant>,
    /// The schema version this client build was compiled against, for staleness
    /// detection, or `None` to opt out. When both this and the server's ack
    /// carry a version and they differ, the handshake fails
    /// with [`ClientError::SchemaOutdated`] so the app can reload. Either side
    /// being `None` skips the check.
    schema_version: Option<SchemaVersion>,
    /// The application schema major this build declares at handshake, or
    /// `None` to declare none, which every server with a major refuses.
    schema_major: Option<Major>,
    /// Custom SQLite functions connetto registers on the replica connection it
    /// opens for this client, before any DDL or insert. Empty by default. A
    /// schema whose column `DEFAULT` calls a function (a `uuidv7` key
    /// generator, say) supplies the matching installer here.
    sql_functions: SqlFunctions,
    /// The tables the replica's row-level-security translation split, from the
    /// same build that produced the DDL. Empty by default, which is right for
    /// a schema with no policies and renames nothing.
    policy_tables: PolicyTables,
    /// Tables whose missing primary key is intentional, so connetto records
    /// nothing for them and the application accepted that. Empty by default,
    /// and every other unkeyed table is refused
    /// ([`ClientError::WritesNotRecorded`]). Lowercased, since SQLite table
    /// names are ASCII-case-insensitive.
    unrecorded_tables: HashSet<String>,
    /// What a translated policy means by the caller: the SQLite function name
    /// the deployment mapped `current_setting` onto, and the value it returns.
    ///
    /// `None` when no policy names the caller, which is every schema until one
    /// does. Fixed for the life of the connection, because a replica belongs
    /// to the identity it was named from.
    caller: Option<(String, Option<rosetta_uuid::Uuid>)>,
    /// The verified email the replica answers for `app.verified_email`. A
    /// build names the one its login named, which the open keeps in
    /// `_connetto_meta`, and the open connection holds the kept one, or the
    /// worker's on a relay tab.
    verified_email: Option<String>,
    /// Held links and the grants proving possession.
    links: Option<LinkSource>,
    /// The local tuning levers, the trim pass, the resting cap, the residual
    /// pass and the watch grace. Never a handshake input.
    tuning: SyncTuning,
    /// How the key protecting this connection is held. The default is honest
    /// for every native target today: no native gate exists until R51 and R52
    /// land, so reporting anything stronger would claim protection connetto
    /// does not yet provide.
    custody: Custody,
    shared_layout: Option<Arc<connetto_core::schema::SharedLayout>>,
    shared_tables: HashSet<String>,
    connection_ddl: Option<Arc<str>>,
    /// The deferred checks a transaction writing the replica runs before its
    /// commit.
    commit_checks: CommitChecks,
    /// The most arguments a function call in the copy's statements passes,
    /// which hardening admits beside its own ceiling.
    function_args: usize,
    /// Whether this connection mirrors a relay's worker, which holds the share
    /// keys, so a key change travels to the relay instead of committing here.
    relay_mirror: bool,
    /// The seed of the snapshot a standalone replica was booted from, absent
    /// for a replica with a server. A standalone replica installs no outbox
    /// trigger, so every write is final, and a reset applies the seed again
    /// (R121).
    standalone: Option<Arc<[u8]>>,
    /// The content layer's hooks for its unsent files: an old major's across
    /// a rebuild and its drain (R31), and every one for the unsynced
    /// snapshot. A build that attaches no content uses
    /// [`ContentHooks::NONE`].
    content_hooks: ContentHooks,
    /// What brings an existing device-private tier to this build's major,
    /// `None` for a build declaring no major (R31).
    tier_plan: Option<TierPlan>,
    /// Which caller settings the deployment's policies may find unset, from
    /// the storage schema, deciding what an absent identity renders as.
    unset: connetto_core::auth::UnsetSettings,
    /// The kind this connection acts as (R108).
    kind: CallerKind,
    /// The role each kind acts as, `None` for a bundle naming no roles, whose
    /// replica refuses no statement.
    kind_roles: Option<connetto_core::KindRoles>,
    /// The columns the translation adds to tables, which no upload carries.
    markers: Arc<[String]>,
}

impl ClientConfig {
    /// The role `kind` acts as, `None` for a bundle naming no roles.
    fn role_of(&self, kind: CallerKind) -> Option<Arc<str>> {
        self.kind_roles
            .as_ref()
            .map(|roles| roles.shared_role(kind))
    }

    fn helper_tables(&self) -> &[(String, String)] {
        self.shared_layout.as_deref().map_or(
            self.policy_tables.helper_tables.as_slice(),
            connetto_core::schema::SharedLayout::helper_tables,
        )
    }

    /// The subjects function the build maps and the set it answers at
    /// `now`, absent in a build that maps none.
    fn bound_link_ids(&self, now: i64) -> Option<(String, Option<String>)> {
        self.links
            .as_ref()
            .map(|subjects| (LINK_IDS_FUNCTION.to_owned(), subjects.rendered(now)))
    }

    /// Build a config for a client with the given id, no login, no share keys,
    /// no schema version, no custom SQL functions, and no split tables.
    #[must_use]
    pub fn new(client_id: impl Into<String>) -> Self {
        Self {
            client_id: client_id.into(),
            login: None,
            schema_version: None,
            schema_major: None,
            sql_functions: SqlFunctions::default(),
            policy_tables: PolicyTables::default(),
            unrecorded_tables: HashSet::new(),
            caller: None,
            verified_email: None,
            links: None,
            tuning: SyncTuning::default(),
            custody: Custody::Unverified(NoGate::Unsupported),
            shared_layout: None,
            shared_tables: HashSet::new(),
            connection_ddl: None,
            commit_checks: CommitChecks::default(),
            function_args: 0,
            relay_mirror: false,
            standalone: None,
            content_hooks: ContentHooks::NONE,
            tier_plan: None,
            unset: connetto_core::auth::UnsetSettings::ALWAYS_BOUND,
            kind: CallerKind::Anon,
            kind_roles: None,
            markers: Arc::default(),
        }
    }

    /// Fold the device's storage layout into the open configuration.
    fn with_storage_schema(mut self, schema: &SyncSchema) -> Self {
        self.shared_layout = schema.shared_layout().cloned().map(Arc::new);
        if let Some(layout) = &self.shared_layout {
            self.shared_tables = schema.shared_tables().map(str::to_lowercase).collect();
            for overlay in layout.overlays() {
                let logical = overlay.logical().to_lowercase();
                let physical = overlay.physical().to_lowercase();
                if let Some(previous) = self
                    .policy_tables
                    .to_physical
                    .insert(logical.clone(), physical.clone())
                {
                    self.shared_tables.remove(&previous);
                    self.policy_tables.to_logical.remove(&previous);
                    self.policy_tables.views.insert(previous);
                } else {
                    self.policy_tables.views.insert(logical.clone());
                }
                self.shared_tables.remove(&logical);
                self.shared_tables.insert(physical.clone());
                self.policy_tables.to_logical.insert(physical, logical);
            }
        }
        self.connection_ddl =
            (!schema.connection_ddl().is_empty()).then(|| Arc::from(schema.connection_ddl()));
        self.commit_checks = CommitChecks(schema.deferred_checks().cloned().collect());
        self.function_args = schema.function_args();
        self.unset = schema.unset_settings();
        self.kind = schema.kind();
        self.kind_roles = schema.kind_roles().cloned();
        self.markers = schema.markers().into();
        self
    }

    /// The login grant, when somebody is signed in.
    #[must_use]
    pub fn with_login(mut self, login: Option<Grant>) -> Self {
        self.login = login;
        self
    }

    /// What the replica's translated policies mean by the caller.
    ///
    /// `function` is the SQLite function name the build mapped
    /// `current_setting('app.user_id')` onto through pg2sqlite's
    /// `with_session_variable`, and `identity` is who the caller is, or `None`
    /// when nobody is signed in. connetto registers the function on the
    /// replica connection beside the application's own functions, because the
    /// generated view and its three `INSTEAD OF` triggers call it and would
    /// otherwise fail to resolve on the first read.
    ///
    /// An absent identity answers SQL `NULL`.
    #[must_use]
    pub fn with_caller(
        mut self,
        function: impl Into<String>,
        identity: Option<rosetta_uuid::Uuid>,
    ) -> Self {
        self.caller = Some((function.into(), identity));
        self
    }

    /// Keep `email`, the verified email a login named, as the one the replica
    /// answers for `app.verified_email`. `None` keeps the one already kept.
    #[must_use]
    pub(crate) fn with_verified_email(mut self, email: Option<String>) -> Self {
        self.verified_email = email;
        self
    }

    /// Bind held links to the replica.
    #[must_use]
    pub(crate) fn with_share_keys_rendered(mut self, keys: Vec<(Grant, ShareLinkKey)>) -> Self {
        self.links = Some(LinkSource {
            set: ShareKeySet::rendered(keys),
        });
        self
    }

    /// Mark the connection as a relay tab's mirror (R95 decision 17).
    #[must_use]
    pub(crate) fn with_relay_mirror(mut self, relay_mirror: bool) -> Self {
        self.relay_mirror = relay_mirror;
        self
    }

    /// Mark the connection as a standalone replica booted from `seed` (R121).
    #[must_use]
    pub(crate) fn with_standalone(mut self, seed: Vec<u8>) -> Self {
        self.standalone = Some(seed.into());
        self
    }

    /// The sync status a connection states at open, `Standalone` for a
    /// replica with no server and `Offline` before any server answered.
    fn initial_status(&self) -> SyncStatus {
        if self.standalone.is_some() {
            SyncStatus::Standalone
        } else {
            SyncStatus::Offline
        }
    }

    /// Schema version for staleness detection, or `None` to opt out.
    #[must_use]
    pub fn with_schema_version(mut self, schema_version: Option<SchemaVersion>) -> Self {
        self.schema_version = schema_version;
        self
    }

    /// The application schema major this build declares at handshake.
    #[must_use]
    pub const fn with_schema_major(mut self, schema_major: Option<Major>) -> Self {
        self.schema_major = schema_major;
        self
    }

    /// The tables the replica's row-level-security translation split.
    ///
    /// Build it from `Pg2Sqlite::translation_manifest` in the same build step
    /// that emits the replica DDL. Opening a replica whose views disagree with
    /// this map fails with [`ClientError::PolicyTablesStale`] rather than
    /// syncing into nothing.
    #[must_use]
    pub fn with_policy_tables(mut self, policy_tables: PolicyTables) -> Self {
        self.policy_tables = policy_tables;
        self
    }

    /// Tables whose missing primary key is intentional, accepting that
    /// connetto records nothing for them.
    ///
    /// A settings singleton, a rebuilt cache or a log ordered by `rowid` has no
    /// natural key, and naming one here is how an application says so. Every
    /// unkeyed table not named is refused when the replica opens, or at the
    /// next write when the application created it later, and so is a name here
    /// that does declare a key, since the two would then disagree
    /// ([`ClientError::WritesNotRecorded`]).
    ///
    /// An unrecorded table stays readable and writable locally on native,
    /// where a live query re-reads it after SQLite's update hook reports the
    /// write. In a browser it does not: the worker holds the database and a tab
    /// reads through the relay, which builds a tab's copy as a session diff,
    /// so a tab sees an unrecorded table as empty.
    #[must_use]
    pub fn with_unrecorded_tables(
        mut self,
        tables: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.unrecorded_tables = tables
            .into_iter()
            .map(|table| table.into().to_lowercase())
            .collect();
        self
    }

    /// Custom SQLite functions registered before any DDL or insert.
    #[must_use]
    pub fn with_sql_functions(mut self, sql_functions: SqlFunctions) -> Self {
        self.sql_functions = sql_functions;
        self
    }

    /// The local tuning levers the build carries.
    #[must_use]
    pub fn with_tuning(mut self, tuning: SyncTuning) -> Self {
        self.tuning = tuning;
        self
    }

    /// The custody level to report for this connection.
    ///
    /// The right value to pass here is the one the platform's key-management
    /// layer can honestly claim. Passing [`Custody::Verified`] without a real
    /// user-verified gate in place would report protection connetto does not
    /// provide. The default, `Custody::Unverified(NoGate::Unsupported)`, is
    /// the honest value for every native target until R51 and R52 land.
    #[must_use]
    pub fn with_custody(mut self, custody: Custody) -> Self {
        self.custody = custody;
        self
    }

    /// The same, unchanged when nothing is named.
    #[must_use]
    pub(crate) const fn with_optional_content_hooks(
        mut self,
        content_hooks: Option<ContentHooks>,
    ) -> Self {
        if let Some(content_hooks) = content_hooks {
            self.content_hooks = content_hooks;
        }
        self
    }

    /// What brings an existing device-private tier to this build's major.
    #[must_use]
    pub(crate) fn with_tier_plan(mut self, tier_plan: Option<TierPlan>) -> Self {
        self.tier_plan = tier_plan;
        self
    }
}

/// How an open finds its replica.
#[derive(Clone, Copy)]
enum Boot<'a> {
    /// Created by this open from the build's replica DDL.
    Fresh(&'a str),
    /// Left by a previous run, with the build's replica DDL for a rebuild.
    Existing(&'a str),
}

/// A pending mutation whose writer identity changed.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MutationRekey {
    /// The writer before the move.
    pub previous_writer: WriterRef,
    /// The sequence before the move.
    pub previous_seq: u64,
    /// The writer after the move.
    pub writer: WriterRef,
    /// The sequence after the move.
    pub client_seq: u64,
}

/// Relay bookkeeping drained after each protocol step.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayNotice {
    /// A pending mutation changed its writer identity.
    MutationRekey(MutationRekey),
    /// Provisional effects settle row by row under later patches, or what
    /// is left of them at once.
    WritesSettled {
        /// The writer whose provisional effects settled.
        writer: WriterRef,
        /// The highest settled sequence of that writer.
        through_seq: u64,
        /// Where the mark stands among the rows it settles.
        kind: SettlementKind,
    },
    /// Provisional rows were dropped, and a replica that copied them is left
    /// with rows this one no longer holds, whatever patch came with the drop.
    ProvisionalDropped {
        /// The logical names of the tables those rows are in.
        tables: HashSet<String>,
    },
}

/// How the server refused one subscription it has not served since.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// With one of the wire's fixed phrases, which name nothing.
    Fixed,
    /// Because the caller's kind may not read `table` (R108).
    NotGranted {
        /// The table, by its catalog name.
        table: String,
        /// The caller's kind.
        kind: CallerKind,
    },
}

impl Refused {
    /// The error a live handle riding the refused subscription returns.
    #[must_use]
    pub fn error(&self) -> ClientError {
        match self {
            Self::Fixed => ClientError::SubscriptionRefused,
            Self::NotGranted { table, kind } => ClientError::NotGranted {
                table: table.clone(),
                kind: *kind,
            },
        }
    }
}

/// One observable outcome of [`ConnettoConnection::pump_one`].
#[derive(Debug, Clone, PartialEq)]
pub enum ClientEvent {
    /// The server invalidated held share links.
    ShareKeysDropped {
        /// The links removed from the held set.
        links: Vec<ShareLinkKey>,
    },
    /// Whether this connection can reach a server changed, or is being stated
    /// for the first time.
    ///
    /// The only thing that carries connection state. It arrives when a
    /// connection is opened with no server, when one is attached, and whenever
    /// a transport fails, so an application reading this stream always knows
    /// whether what it is showing is current.
    SyncStatus(SyncStatus),
    /// The server began an initial snapshot for a subscription.
    SnapshotBegin {
        /// Subscription id.
        sub_id: String,
    },
    /// A snapshot chunk was applied to the local replica.
    SnapshotApplied {
        /// Subscription id.
        sub_id: String,
    },
    /// The server finished the initial snapshot; the resume cursor advanced.
    SnapshotEnd {
        /// Subscription id.
        sub_id: String,
    },
    /// A live patch was applied; the resume cursor advanced to `cursor`.
    LivePatch {
        /// Subscription id.
        sub_id: String,
        /// New resume cursor persisted after applying this patch.
        cursor: Cursor,
        /// The compressed patchset exactly as applied, shared cheaply so a
        /// relay can forward it to downstream replicas (the browser tab
        /// mirrors) without re-encoding.
        patchset_zstd: Arc<[u8]>,
    },
    /// The declared columns of a computed subscription's answer, mirroring the
    /// wire [`AggregateColumns`](connetto_core::messages::AggregateColumns)
    /// so a relay can rebuild a faithful frame for a downstream tab. The
    /// replica has already declared the answer's resting table with them.
    AggregateColumns {
        /// Subscription id.
        sub_id: String,
        /// One declared type per select-list item, in select order.
        columns: Vec<connetto_core::messages::ColumnType>,
    },
    /// One movement of a computed subscription's answer, mirroring the wire
    /// [`AggregateUpdate`](connetto_core::messages::AggregateUpdate) so a
    /// relay can rebuild a faithful frame for a downstream tab. The replica
    /// has already rested it.
    Aggregate {
        /// Subscription id.
        sub_id: String,
        /// What moved.
        change: connetto_core::messages::AggregateChange,
    },
    /// The server requires a full resync for this subscription.
    FullResync {
        /// Subscription id.
        sub_id: String,
        /// Why the rows had to be replaced, carried so a relay tells its own
        /// consumers the truth rather than restating one cause as another.
        reason: FullResyncReason,
    },
    /// The last live handle on a watch dropped, so its grace started (R116).
    /// A watch is the subscription every handle on the same query shares, and
    /// it is raised once per release, again after a re-watch inside the grace
    /// is dropped. A handle served from the local tier alone holds no watch
    /// and raises nothing.
    WatchReleased {
        /// The watch's subscription id, the one its snapshot and patch events
        /// name.
        sub_id: String,
    },
    /// A stored declaration's cause changed, or was stated again at an
    /// attach (R101). Its handles report `retirement`.
    Declaration {
        /// The declaration's stable name.
        name: String,
        /// The declaration's key, its serialized value.
        key: String,
        /// The cause, absent while it wakes or keeps.
        retirement: Option<connetto_core::messages::Retirement>,
    },
    /// The server kept an instance another process declared in place of the
    /// one a release or a move to `Kept` named (R101 design decision 8). The
    /// client does not retry.
    DeclarationConflict {
        /// The declaration's stable name.
        name: String,
        /// The declaration's key.
        key: String,
        /// The instance the server kept.
        current: u64,
    },
    /// The server opened a membership subscription on this client's behalf
    /// (R27): a filter narrowing through a membership table needs that
    /// table's rows on the replica for the offline answer and for the policy
    /// view. Its table stays out of [`Reactive::changed_tables`], and the
    /// server owns its lifecycle, so nothing needs doing with this event.
    MembershipOpened {
        /// The hidden subscription's server-chosen label.
        sub_id: String,
        /// The membership table it reads.
        member_table: String,
    },
    /// The server ended a membership subscription it opened (R27), and its
    /// rows left the replica unless something else keeps them. Nothing needs
    /// doing with this event.
    MembershipClosed {
        /// The hidden subscription's server-chosen label.
        sub_id: String,
    },
    /// The server reported a non-fatal error attached to a request, most
    /// commonly a rejected subscription. The session stays open.
    NonFatal {
        /// The request or subscription id the error refers to, when the server
        /// attributed it.
        related_to: Option<String>,
        /// Human-readable detail.
        detail: String,
    },
    /// The server refused a subscription, or ended a live one, because the
    /// caller's kind may not read `table` (R108). The session stays open.
    SubscriptionNotGranted {
        /// The refused subscription.
        sub_id: String,
        /// The table, by its catalog name.
        table: String,
        /// The caller's kind.
        kind: CallerKind,
    },
    /// The server refused this request because the caller asked too often.
    ///
    /// The session stays alive and the caller may retry after the stated delay.
    /// This is not a permanent refusal: an honest client backs off and retries.
    RateLimited {
        /// The request or subscription id this refusal refers to, when the server
        /// correlated it to a specific request.
        related_to: Option<String>,
        /// How long to wait before retrying, in milliseconds.
        retry_after_ms: u64,
    },
    /// The server confirmed a mutation as durably applied. Its pending
    /// record is retired, so it will never replay.
    MutationApplied {
        /// The writer whose mutation was answered.
        writer: WriterRef,
        /// The applied mutation's sequence number.
        client_seq: u64,
    },
    /// A server restored to an earlier point answered an entry the writer
    /// re-sent from what it retained (R78 decision 17). The write was
    /// answered before the restore, so nothing rolls back and no
    /// application is raised again.
    WriteRestored {
        /// The writer whose mutation was answered.
        writer: WriterRef,
        /// The re-sent entry's sequence number.
        client_seq: u64,
        /// The restored server's refusal, absent when it applied the entry.
        refused: Option<PriorRefusal>,
    },
    /// Work held from an older application schema major settled while it
    /// drained to that major's server (R31). A browser tab receives it from
    /// the relay hub, whose worker owns the drain.
    Held(HeldWork),
    /// The server refused a mutation and the client rolled it back locally.
    MutationRejected {
        /// The writer whose mutation was answered.
        writer: WriterRef,
        /// The rejected mutation's sequence number.
        client_seq: u64,
        /// The server's reason for refusing the write.
        reason: MutationRejectReason,
        /// Rows the rejected write touched, rolled back locally.
        rows: Vec<AffectedRow>,
    },
    /// The server could not settle a prior mutation yet, so it stays pending
    /// on the replica, rows and all, and is sent again. A later
    /// [`MutationApplied`](Self::MutationApplied),
    /// [`MutationRejected`](Self::MutationRejected) or
    /// [`MutationConflict`](Self::MutationConflict) for the same sequence
    /// settles it.
    MutationDeferred {
        /// The writer whose mutation was answered.
        writer: WriterRef,
        /// The deferred mutation's sequence number.
        client_seq: u64,
    },
    /// The server reported a conflict on a prior mutation.
    MutationConflict {
        /// The writer whose mutation was answered.
        writer: WriterRef,
        /// The conflicting mutation's sequence number.
        client_seq: u64,
        /// Rows the conflicting write touched, rolled back locally.
        rows: Vec<AffectedRow>,
        /// The server's copy of the row the write collided with, absent when
        /// the row is gone. Deserialise `row_json` into the app's row type to
        /// show what the other writer left, or to merge against it.
        server_row: Option<ConflictRow>,
    },
    /// A keepalive reply.
    Pong {
        /// Echoed nonce.
        nonce: u64,
    },
    /// The server granted a content ticket: an address to fetch or upload the
    /// named file's bytes at, the ticket already inside it. Correlated to the
    /// request by `request_id`, and a refusal of the same request arrives as
    /// [`NonFatal`](Self::NonFatal) or [`RateLimited`](Self::RateLimited)
    /// carrying that id in `related_to`.
    ContentTicket {
        /// The correlation token the request chose.
        request_id: String,
        /// Where to send the request, ticket included.
        url: String,
    },
    /// The reconnect driver lost the transport and is about to try again.
    Reconnecting {
        /// 1-based attempt counter since the drop.
        attempt: u32,
    },
    /// The reconnect driver resumed the session and re-declared every live
    /// subscription. Missed changes stream in as ordinary live patches (or a
    /// full resync when the cursor fell out of the server's retention).
    Reconnected,
    /// The server closed the session deliberately, and said why.
    ///
    /// Distinct from [`Closed`](Self::Closed), which is the transport simply
    /// ending. The reconnect driver treats this as a lost connection and backs
    /// off, so a server going away is not hammered with immediate retries,
    /// except that a reason the build can never attach under, a moved major
    /// or a wire version, skips the first redial and ends the pump as
    /// [`Stopped`](Self::Stopped) naming the reason. The reason is what lets
    /// an app tell a restart from a sign-out.
    ServerClosed {
        /// Why the server closed the session.
        reason: FatalErrorReason,
    },
    /// The pump stopped on a fault no reconnect can cure, and said which.
    /// [`Closed`](Self::Closed) follows, and every live handle's `changed`
    /// returns [`ClientError::Stopped`] from then on.
    Stopped {
        /// The fault, as text.
        detail: String,
    },
    /// The server's acknowledgement named this major's sunset (R107), so the
    /// application can prompt an update before the server enforces it,
    /// refusing every handshake and closing every live connection with a
    /// reason this build classifies update-required. Raised on every attach
    /// whose ack carries the instant, which re-asserts it, and a browser tab
    /// receives it from its own ack or from the relay's frame.
    Sunset {
        /// The instant the server enforces, in seconds since the Unix epoch.
        at_secs: u64,
    },
    /// The connection closed.
    Closed,
    /// The credential was rejected and refresh could not recover it, so the
    /// local session is over. The reconnect driver stops rather than spinning:
    /// the app must re-authenticate interactively, then either resume (same
    /// `user_id`) or purge and start fresh (an account switch). Terminal, like
    /// [`Closed`](Self::Closed).
    AuthenticationRequired,
    /// Live delivery is temporarily paused. No new rows will arrive until
    /// [`DeliveryResumed`](Self::DeliveryResumed).
    DeliveryPaused {
        /// Why delivery is paused.
        cause: PauseCause,
    },
    /// Live delivery has resumed after a pause.
    DeliveryResumed,
    /// The applied-rows measure crossed the configured residual threshold
    /// (R60): enough rows have arrived since the last `tidy` that a pass is
    /// worth running. Fires once per crossing and re-arms when a pass resets
    /// the measure. Under [`ResidualPass::Automatic`] the connection has
    /// already run the pass, successfully, by the time this is observed: a
    /// failed pass surfaces as the pump error instead and retries at the
    /// next apply. Under [`ResidualPass::Manual`] it is the application's
    /// cue.
    TidyDue {
        /// Rows applied across all tables since the last pass, at the
        /// crossing. The per-table breakdown is
        /// [`ConnettoConnection::residual_pressure`].
        rows_applied: u64,
    },
    /// The gate is locked. Application reads, writes, and new watches are
    /// refused with [`ClientError::Locked`], and live-handle refreshes are
    /// held. The replica connection and sync keep running.
    Locked,
    /// The gate is unlocked. Application access resumes, held live-handle
    /// refreshes are flushed, and each affected handle wakes once.
    Unlocked,
    /// The gate's prompt was dismissed or failed, so the gate stays locked.
    /// The next return or [`ConnettoClient::unlock`] asks again, which is
    /// what an application offers a retry through.
    UnlockDismissed,
    /// A relay stated who its worker is signed in as, and this tab's mirror
    /// now answers its policy views as that caller. Every live query over
    /// the replica refreshes.
    IdentityStated,
    /// A renewal asked for a certificate lifetime over the server's ceiling,
    /// which its operator lowered, and was granted at the ceiling (R74).
    CertificateLifetimeCapped {
        /// The lifetime asked for.
        requested: Duration,
        /// The ceiling granted instead, which later renewals ask for.
        ceiling: Duration,
    },
    /// This device's own key was revoked, so the device wiped itself (R74,
    /// R105 decision 10): the device key and its certificate, the stored
    /// credential, the replica with its key and share keys, and the
    /// application's own content through its
    #[cfg_attr(
        feature = "native-auth",
        doc = "[`with_device_wipe`](crate::NativeDurable::with_device_wipe) callback."
    )]
    #[cfg_attr(not(feature = "native-auth"), doc = "`with_device_wipe` callback.")]
    /// Writes the server had not acknowledged are lost. The client is closed
    /// and holds no identity. `failed` names the parts that did not stand,
    /// which the next start completes before it opens anything.
    DeviceRevoked {
        /// The parts of the wipe that failed, empty when it all stood.
        failed: Vec<WipePart>,
    },
    /// The root revoked the issuer of this device's certificate, so peers
    /// refuse it. The certificate is deleted, the key kept, and the device
    /// enrols the key again on its next connection (R74 decision 24).
    CertificateWithdrawn,
    /// The local clock puts this device's certificate outside its validity
    /// window, so peers will refuse it until the clock is set right (R74
    /// decision 29). Raised once on entering the state, when a certificate the
    /// server just granted is already outside its window or one held at open
    /// is not yet valid. `ahead` is whether the clock runs ahead of the
    /// server's.
    ClockOutsideWindow {
        /// Whether the local clock is ahead, so the certificate looks expired,
        /// rather than behind, so it looks not yet valid.
        ahead: bool,
    },
    /// The deployment's accepted attestation levels exclude this device's, so
    /// its enrolment is refused. A device holding a certificate keeps it
    /// until it expires, and the device asks again only on its next
    /// connection, since its level cannot change (R74 decision 33).
    AttestationRequired,
    /// A peer device is now linked (R76).
    #[cfg(feature = "peer")]
    PeerLinked {
        /// The peer the link reached.
        peer: DeviceIdentity,
    },
    /// A peer link closed, with the reason (R76).
    #[cfg(feature = "peer")]
    PeerUnlinked {
        /// The peer the link fell from.
        peer: DeviceIdentity,
        /// Why the link closed.
        reason: CloseReason,
    },
    /// The device's certificate passed its expiry plus the tolerance, so
    /// `link_peer` refuses until the device renews (R76).
    #[cfg(feature = "peer")]
    CertificateExpired,
    /// The peer listener could not bind, so the device finds and dials
    /// others but does not serve until the next standing change (R76).
    #[cfg(feature = "peer")]
    PeerListenFailed {
        /// The address the listener could not bind.
        address: SocketAddr,
        /// Why the bind failed.
        error: String,
    },
    /// Discovery found a peer instance at `address` (R76).
    #[cfg(feature = "peer")]
    PeerFound {
        /// The resolved address to dial.
        address: SocketAddr,
        /// The instance's leaf fingerprint.
        fingerprint: connetto_peer::Fingerprint,
    },
    /// Discovery lost a peer instance (R76).
    #[cfg(feature = "peer")]
    PeerGone {
        /// The instance's leaf fingerprint.
        fingerprint: connetto_peer::Fingerprint,
    },
    /// The hotspot stopped, on a system stop (R76).
    #[cfg(feature = "peer")]
    HotspotStopped,
    /// The joined network was left (R76).
    #[cfg(feature = "peer")]
    HotspotLeft,
    /// The redial to its joined hotspot's gateway passed its bound with no
    /// link standing, so it stopped (R76).
    #[cfg(feature = "peer")]
    JoinedHostUnreached,
    /// A VPN on this device that apps cannot bypass refused the joined
    /// hotspot's dial, so the redial stopped and only peers that connect to
    /// this device over the hotspot can link with it (R76).
    #[cfg(feature = "peer")]
    JoinedNetworkBlockedByVpn,
    /// The platform's Bluetooth standing changed (R76 decision 21).
    #[cfg(feature = "peer")]
    BluetoothChanged {
        /// The standing the platform reports.
        state: crate::bluetooth::BluetoothState,
    },
    /// A nearby host's beacon was seen, or its beacon changed (R76
    /// decisions 19 and 25).
    #[cfg(feature = "peer")]
    HostNearby {
        /// The host's device.
        host: crate::bluetooth::HostId,
        /// The beacon's prefix (R76 decision 18).
        prefix: [u8; 8],
        /// The signal the beacon carried.
        rssi: Option<i16>,
    },
    /// A nearby host's beacon was not seen for its bound (R76 decision 19).
    #[cfg(feature = "peer")]
    HostGone {
        /// The host's device.
        host: crate::bluetooth::HostId,
    },
    /// A server write confirmed a peer-applied row's key, so its provenance
    /// is cleared and the row falls under ordinary coverage (R77). Raised
    /// once per apply, naming every row the apply confirmed.
    #[cfg(feature = "peer")]
    ProvisionalConfirmed {
        /// The confirmed provenance rows, as stored.
        rows: Vec<provisional::ProvisionalRow>,
    },
    /// A verdict or an author's frontier settled a peer entry whose rows
    /// still awaited one, handing them to ordinary coverage (R79 decision
    /// 15). Raised once per settled entry.
    #[cfg(feature = "peer")]
    ProvisionalSettled {
        /// The author's key id.
        author: Vec<u8>,
        /// The author's queue sequence.
        seq: i64,
        /// Whether this device's courier call carried the entry to the
        /// server, so a holder of its files uploads them at once (R79
        /// decision 17).
        by_courier: bool,
    },
    /// A peer entry's rows applied, its records written (R77), raised once
    /// per entry naming every record the apply wrote, the receiver's own
    /// keys it displaced among them.
    #[cfg(feature = "peer")]
    ProvisionalApplied {
        /// The author's key id.
        author: Vec<u8>,
        /// The author's queue sequence.
        seq: i64,
        /// The records the apply wrote.
        rows: Vec<provisional::ProvisionalRow>,
    },
    /// A peer entry's rows refused by the receiver's policies as the
    /// author (R77), nothing of the entry having landed, naming the
    /// entry's rows.
    #[cfg(feature = "peer")]
    PeerWriteRefused {
        /// The author's key id.
        author: Vec<u8>,
        /// The author's queue sequence.
        seq: i64,
        /// The entry's rows, physical table and key.
        rows: Vec<(String, Vec<KeyValue>)>,
    },
    /// An author presented an offer whose signature the key its link proved
    /// does not verify, a head contradicting the one this replica verified,
    /// or a range whose chain or bodies do not match its signed head (R77),
    /// so the exchange with it ended until its next offer.
    #[cfg(feature = "peer")]
    PeerChainInvalid {
        /// The author's key id.
        author: Vec<u8>,
    },
    /// A peer entry retracted, its rows inverted and its entry deleted
    /// (R77), raised once per retracted entry naming the keys it inverted.
    #[cfg(feature = "peer")]
    ProvisionalRetracted {
        /// The author's key id.
        author: Vec<u8>,
        /// The author's queue sequence.
        seq: i64,
        /// Why the author pulled the entry back.
        cause: connetto_core::exchange::RetractCause,
        /// The keys the retraction inverted.
        rows: Vec<(String, Vec<KeyValue>)>,
    },
    /// The session's courier candidates for one author changed, the set it
    /// would offer on the main wire, empty when nothing is left to courier
    /// (R78 decisions 16 and 46).
    #[cfg(feature = "peer")]
    CourierCandidates(CourierCandidate),
    /// The server accepted a share-key replacement and queued its authorization resends.
    ShareKeysReplaced {
        /// The correlation token the swap it answers carried.
        request_id: String,
    },
    /// The entries a courier settled for the session's account, sent after
    /// the handshake and deleted by the receipt the connection answers at
    /// once, or, on a connection that
    /// [relays them](ConnettoConnection::relay_courier_notices), when
    /// [`ConnettoConnection::ack_courier_notice`] names the frame (R78
    /// decisions 12, 34 and 41). Raised once per frame, and the same rows
    /// raise again on a later connection when the receipt did not reach the
    /// server, so an application may see them twice.
    WritesCouriered {
        /// The id of the server's frame, which a relaying connection's
        /// [`ConnettoConnection::ack_courier_notice`] takes.
        notice_id: String,
        /// The settled entries, one row each, naming the courier's account.
        notices: Vec<CourierNoticeRow>,
    },
}

/// One primary-key column value as the client names it.
pub(crate) fn key_value(value: Value<String, Vec<u8>>) -> KeyValue {
    match value {
        Value::Null => KeyValue::Null,
        Value::Integer(int) => KeyValue::Int(int),
        Value::Real(real) => KeyValue::Real(real),
        Value::Text(text) => KeyValue::Text(text),
        Value::Blob(blob) => KeyValue::Blob(blob),
    }
}

/// A row a mutation touched, identified by table and primary key. Reported when
/// the server rejects or conflicts the mutation and the client rolls it back.
#[derive(Debug, Clone, PartialEq)]
pub struct AffectedRow {
    /// Table containing the row.
    pub table: String,
    /// The row's primary-key column values, in key order.
    pub key: Vec<KeyValue>,
}

/// The outcome of one [`ConnettoConnection::next_event`]: the observed event and
/// the local tables whose rows changed while producing it, so the app knows what
/// to re-query.
#[derive(Debug, Clone)]
pub struct Reactive {
    /// The event pumped from the server.
    pub event: ClientEvent,
    /// Sorted, de-duplicated names of tables whose rows changed.
    pub changed_tables: Vec<String>,
}

/// Conflict resolution for applying authoritative server patches: the server
/// wins on a data or version conflict, and a missing target is skipped so a
/// replayed delete or update is idempotent.
fn server_wins(conflict: ConflictType) -> ConflictAction {
    match conflict {
        ConflictType::Data | ConflictType::Conflict => ConflictAction::Replace,
        _ => ConflictAction::Omit,
    }
}

/// The inbound silence after which a connected client probes the transport.
pub const DEFAULT_PROBE_AFTER: Duration = Duration::from_secs(15);

/// The time a probe (and the opening handshake) waits for an answer.
pub const DEFAULT_ANSWER_WITHIN: Duration = Duration::from_secs(10);

/// How long a writer keeps the entries the server answered, so a server
/// restored to an earlier point gets them back (R78 decision 22), the
/// default of the device certificate lifetime ceiling.
pub const DEFAULT_ACKED_RETENTION: Duration = Duration::from_hours(30 * 24);

/// The schedule a deferred write is sent again on. Uncapped, because a write
/// the server could not settle is kept like an offline one.
static RESEND_POLICY: std::sync::LazyLock<RetryPolicy> = std::sync::LazyLock::new(RetryPolicy::new);

/// What one pump wait produced, and on which wire.
enum Arrived<F> {
    /// The connection's own wire.
    Main(F),
    /// The wire draining an older major's held work (R31).
    Drain(F),
    /// The wire dialing an older major for a courier range (R78 slice 4).
    #[cfg(feature = "peer")]
    Courier(F),
}

/// The run a restore rewound a writer below, re-sent from what the replica
/// retained (R78 decision 17).
struct Restore {
    /// The writer the run belongs to, the bound one.
    writer: WriterRef,
    /// The entries not answered yet, by sequence.
    entries: BTreeMap<u64, acked::AckedEntry>,
}

/// Where sending the deferred writes again stands.
enum Resend {
    /// Nothing is deferred.
    Idle,
    /// Every pending write goes out again once `timer` elapses.
    Waiting {
        episode: Backoff<'static>,
        timer: ResendTimer,
    },
    /// Every pending write went out again, and no answer has settled the deferral yet.
    Resent { episode: Backoff<'static> },
}

/// One armed resend of the writes the server deferred, for whoever drives the
/// pump to sleep on before calling [`ConnettoConnection::resend_deferred`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResendTimer {
    armed: u64,
    wait: Duration,
}

impl ResendTimer {
    /// How long to wait before sending the deferred writes again.
    #[must_use]
    pub const fn wait(&self) -> Duration {
        self.wait
    }
}

/// The keepalive phase of a live connection.
///
/// The clock is the time since the last inbound frame, and any inbound frame,
/// a `Pong` among them, restarts it.
enum KeepalivePhase {
    /// No probe out. The `probe_after` deadline runs from `last_inbound`.
    Idle {
        /// The moment of the last inbound frame.
        last_inbound: Moment,
    },
    /// A probe out carries `nonce`. The `answer_within` deadline runs from
    /// `anchor`, which a later frame moves.
    Probed {
        /// The nonce the probe carries.
        nonce: u64,
        /// The moment the answer deadline runs from, the probe send or a
        /// frame that arrived after it.
        anchor: Moment,
    },
}

/// One armed keepalive deadline, for whoever drives the pump to sleep on
/// before calling [`ConnettoConnection::keepalive_fire`].
///
/// Two timers are equal when they stand for the same armed deadline, so a
/// pump keeps the sleep it holds until a frame or a probe re-arms it.
#[derive(Debug, Clone, Copy)]
pub struct KeepaliveTimer {
    /// How many deadlines were armed when this one stood.
    armed: u64,
    /// The wait left on the deadline when the timer was read.
    wait: Duration,
}

impl KeepaliveTimer {
    /// How long to wait before firing the deadline.
    #[must_use]
    pub const fn wait(&self) -> Duration {
        self.wait
    }
}

impl PartialEq for KeepaliveTimer {
    fn eq(&self, other: &Self) -> bool {
        self.armed == other.armed
    }
}

impl Eq for KeepaliveTimer {}

/// Computed declarations awaiting a correlated server-processing fence.
#[derive(Debug, Clone)]
struct DeclarationFence {
    /// The nonce the pong must carry, drawn from the high-bit namespace so it
    /// cannot collide with the application's own pings.
    nonce: u64,
    /// The instant the answer bound expires.
    deadline: Duration,
    /// The declarations counted when the fence went out.
    count: u64,
    /// The computed `sub_id`s declared before the fence, dropped on the pong.
    sub_ids: Vec<String>,
}

/// A share-key replacement awaiting its correlated answer.
#[derive(Debug, Clone)]
struct ShareKeyRequest {
    /// The correlation token the answer quotes.
    request_id: String,
    /// The generation the swap carried.
    generation: u64,
    /// The instant the answer bound expires.
    deadline: Duration,
}

/// A tab's request awaiting its relay's answer.
#[derive(Debug)]
struct RelayWait<T> {
    /// Where the outcome goes.
    answer: tokio::sync::oneshot::Sender<Result<T, ClientError>>,
    /// The instant the answer bound expires.
    deadline: Duration,
}

/// The waits of one kind of relay request, by request id.
type RelayWaits<T> = HashMap<String, RelayWait<T>>;

/// A wait for `request_id`, bounded from now.
fn relay_wait<T>(
    waits: &mut RelayWaits<T>,
    request_id: String,
) -> tokio::sync::oneshot::Receiver<Result<T, ClientError>> {
    let (answer, receiver) = tokio::sync::oneshot::channel();
    waits.insert(
        request_id,
        RelayWait {
            answer,
            deadline: crate::away::SystemClock.monotonic() + SHARE_KEY_REQUEST_WAIT,
        },
    );
    receiver
}

/// End every wait in `waits` past its bound at `now` with an unknown outcome,
/// `request` naming what was asked. Returns whether any ended.
fn expire_relay_waits<T>(waits: &mut RelayWaits<T>, now: Duration, request: &str) -> bool {
    let mut expired = false;
    for (_, wait) in waits.extract_if(|_, wait| now >= wait.deadline) {
        expired = true;
        let _ = wait.answer.send(Err(ClientError::Transport(format!(
            "the relay did not answer {request} in time, so its outcome is unknown"
        ))));
    }
    expired
}

/// The next share-key wake for a pump driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShareKeyTimer {
    /// How many times the timer was armed, so a pump tells a fresh one from the
    /// one it sleeps on.
    armed: u64,
    /// The instant the next share-key work is due.
    deadline: Duration,
}

impl ShareKeyTimer {
    /// How long to wait before the next share-key work.
    #[must_use]
    pub fn wait(&self) -> Duration {
        self.deadline
            .saturating_sub(crate::away::SystemClock.monotonic())
    }
}

/// Conflict resolution for a rollback: a row a concurrent server patch already
/// changed is left as the server left it, so only a cleanly-matching optimistic
/// write is reverted.
fn rollback_omit(_conflict: ConflictType) -> ConflictAction {
    ConflictAction::Omit
}

/// The keys the receiver's own unsent writes hold, by lowercased physical
/// table and encoded key, each naming its writer and sequence (R77).
#[cfg(feature = "peer")]
pub(crate) type HeldKeys = HashMap<(String, Vec<u8>), (String, i64)>;

/// The switches over connetto's own writes, read by the SQL functions the
/// translated schema's write guards and triggers and the outbox triggers
/// call.
#[derive(Default)]
struct WriteFlags {
    /// Raised by [`ExemptWrites`], read through
    /// [`connetto_core::WRITE_EXEMPTION_FUNCTION`] by the write guards and
    /// the outbox triggers alike.
    exempt: AtomicBool,
    /// Raised by [`ExemptWrites::raise`] alone, read through
    /// [`connetto_core::DELIVERY_FUNCTION`] by the translated triggers and
    /// the checks the replica holds as triggers.
    delivering: AtomicBool,
    /// Raised by [`UnrecordedWrites`], read through
    /// [`outbox::UNRECORDED_FUNCTION`] by the outbox triggers alone.
    unrecorded: AtomicBool,
    derived: AtomicI32,
}

/// Holds the write exemption for a write connetto makes itself, so the
/// outbox triggers record nothing and the translated schema's write guards
/// admit it, lowering it on drop.
struct ExemptWrites {
    flags: Arc<WriteFlags>,
}

impl ExemptWrites {
    /// The exemption for rows the server already judged, under which no
    /// translated trigger fires and no check held as a trigger judges again.
    fn raise(flags: &Arc<WriteFlags>) -> Self {
        flags.delivering.store(true, Ordering::Relaxed);
        Self::lift_row_security(flags)
    }

    /// The exemption for rows the replica computes itself as a `BYPASSRLS`
    /// role writes them, row-level security lifted while every translated
    /// trigger fires and every check judges.
    fn lift_row_security(flags: &Arc<WriteFlags>) -> Self {
        flags.exempt.store(true, Ordering::Relaxed);
        Self {
            flags: Arc::clone(flags),
        }
    }
}

impl Drop for ExemptWrites {
    fn drop(&mut self) {
        self.flags.exempt.store(false, Ordering::Relaxed);
        self.flags.delivering.store(false, Ordering::Relaxed);
    }
}

/// Keeps the outbox triggers from recording while the write exemption stays
/// down, for a write the translated schema's write guards judge and this
/// device does not upload, as a peer's entry applied as its author is
/// (R77). Lowered on drop.
#[cfg_attr(
    not(any(test, feature = "peer")),
    expect(dead_code, reason = "R77's peer apply raises it")
)]
struct UnrecordedWrites {
    flags: Arc<WriteFlags>,
}

#[cfg_attr(
    not(any(test, feature = "peer")),
    expect(dead_code, reason = "R77's peer apply raises it")
)]
impl UnrecordedWrites {
    fn raise(flags: &Arc<WriteFlags>) -> Self {
        flags.unrecorded.store(true, Ordering::Relaxed);
        Self {
            flags: Arc::clone(flags),
        }
    }
}

impl Drop for UnrecordedWrites {
    fn drop(&mut self) {
        self.flags.unrecorded.store(false, Ordering::Relaxed);
    }
}

/// Whether `table` is one the build shares, matched as SQLite matches names.
fn is_shared<S: core::hash::BuildHasher>(shared_tables: &HashSet<String, S>, table: &str) -> bool {
    shared_tables.contains(&table.to_lowercase())
}

/// Route a declared table into the shared store, leaving the rest to the
/// native apply.
fn shared_route(shared: &HashSet<String>) -> impl Fn(&str) -> Option<&'static str> + '_ {
    move |table| is_shared(shared, table).then_some(SHARED_SCHEMA)
}

/// Where `table`'s rows are stored: the shared store for a table the build
/// shares, `main` for any other (R77 decision 15).
#[cfg(feature = "peer")]
fn backing_of<'t>(shared: &HashSet<String>, table: &'t str) -> replay::Backing<'t> {
    replay::Backing {
        schema: shared_route(shared)(table).unwrap_or("main"),
        table,
        shared_write: None,
    }
}

/// Where a peer op on `table` lands, with the overlaid table's shared-write
/// key table, so the op reaches the shared rows under the view's guards.
#[cfg(feature = "peer")]
fn peer_backing<'t>(config: &'t ClientConfig, table: &'t str) -> replay::Backing<'t> {
    let mut backing = backing_of(&config.shared_tables, table);
    backing.shared_write = config
        .shared_layout
        .as_ref()
        .and_then(|layout| {
            layout
                .overlays()
                .iter()
                .find(|overlay| overlay.physical().eq_ignore_ascii_case(table))
        })
        .map(connetto_core::schema::SharedOverlay::shared_write);
    backing
}

/// Undo the shared part of each changeset in `newest_first`, in that order,
/// under the rollback's rule of leaving a row a later change touched, so
/// values the server never received leave the rows other identities read.
fn undo_shared<'c>(
    db: &mut SqliteConnection,
    shared: &HashSet<String>,
    newest_first: impl IntoIterator<Item = &'c [u8]>,
) -> Result<(), ClientError> {
    let route = shared_route(shared);
    for changeset in newest_first {
        let inverse = invert_changeset(changeset)
            .map_err(|err| ClientError::Apply(format!("inverting an unsent write: {err}")))?;
        replay::apply(db, &inverse, replay::Policy::Omit, &route)?;
    }
    Ok(())
}

/// The schema a replica table lives in, the routing a replica write gives
/// [`replay_aborting`].
#[must_use]
pub fn replica_schema<S: core::hash::BuildHasher>(
    shared_tables: &HashSet<String, S>,
    table: &str,
) -> &'static str {
    if is_shared(shared_tables, table) {
        SHARED_SCHEMA
    } else {
        "main"
    }
}

/// Send one changeset already in wire form, named as its server reads it, as
/// its header and patchset frame pair, with the provenance it rides with. The
/// connection's own writes and the drain's older-major writes both leave
/// through here.
pub(crate) async fn send_wire_changeset<T: Transport>(
    transport: &mut T,
    seq: u64,
    changeset: &[u8],
    provenance: Option<&Provenance>,
    refused: Option<Box<PriorRefusal>>,
) -> Result<(), ClientError>
where
    T::Error: core::fmt::Display,
{
    let op_count = count_ops(changeset);
    let payload = zstd::encode_all(changeset, ZSTD_LEVEL)?;
    let mut header = MutationHeader::new(seq, op_count);
    if let Some(provenance) = provenance {
        header = header.with_provenance(*provenance);
    }
    header.refused = refused;
    transport
        .send_control(ControlMessage::MutationHeader(header))
        .await
        .map_err(|e| ClientError::Transport(e.to_string()))?;
    transport
        .send_bulk(BulkMessage::MutationPatch(MutationPatch::new(seq, payload)))
        .await
        .map_err(|e| ClientError::Transport(e.to_string()))
}

/// Rewrite the table names in a diffset, returning the original bytes when
/// nothing matched so an unaffected payload costs no re-encode.
///
/// One parse per renamed payload is the price of the split, and callers skip
/// this entirely when no table was split.
pub(crate) fn rename_diffset(
    bytes: Vec<u8>,
    mut rename: impl FnMut(&str) -> Option<String>,
) -> Result<Vec<u8>, ClientError> {
    let mut parsed = ParsedDiffSet::parse(&bytes)
        .map_err(|err| ClientError::Apply(format!("parsing a diffset to rename it: {err:?}")))?;
    if parsed.rename_tables(&mut rename) == 0 {
        return Ok(bytes);
    }
    Ok(parsed.into())
}

/// Decode a pushed changeset into the rows it touched, each as its table and
/// primary key, for reporting on a rejected or conflicting mutation.
fn affected_rows(changeset: &[u8], tables: &PolicyTables) -> Result<Vec<AffectedRow>, ClientError> {
    Ok(written_rows(changeset, tables)?
        .into_iter()
        .map(|WrittenRow { table, key, .. }| AffectedRow { table, key })
        .collect())
}

/// Undo the provisional changes of the `settling` writes on the rows `patch`
/// writes, and absorb the held private ops a live `patch` overwrites,
/// returning the undone rows as read before the undo when `tracked`.
fn settle_patched_rows(
    db: &mut SqliteConnection,
    config: &ClientConfig,
    settling: &HashMap<WriterRef, u64>,
    patch: &holdings::ParsedPatch,
    cursor: Option<&Cursor>,
    tracked: bool,
) -> Result<Option<ProvisionalRows>, ClientError> {
    let live = cursor.is_some();
    if settling.is_empty() && !live {
        return Ok(None);
    }
    let settling = settling
        .iter()
        .map(|(writer, through)| Ok((writer_id(writer), seq_storage(*through)?)))
        .collect::<Result<Vec<_>, ClientError>>()?;
    let mut provisional = (tracked && !settling.is_empty()).then(ProvisionalRows::default);
    let keys = derived_composition::PatchKeys::of(config, patch);
    derived_composition::settle_rows(db, config, &settling, &keys, live, |db, undone| {
        match &mut provisional {
            Some(rows) => rows.note_changeset(db, config, undone),
            None => Ok(()),
        }
    })?;
    if settling.is_empty() {
        return Ok(provisional);
    }
    let overlaid = overlay::patched_keys(db, config, patch)?;
    if overlaid.is_empty() {
        return Ok(provisional);
    }
    for (writer, through) in &settling {
        overlay::drop_keys(
            db,
            writer,
            *through,
            &overlaid,
            |db, table, key| match &mut provisional {
                Some(rows) => rows.note_row(db, config, table, key),
                None => Ok(()),
            },
        )?;
    }
    Ok(provisional)
}

/// The tables a drop left stale in a copy of `held` under `patch`, none when
/// nothing tracks them.
fn stale_tables(
    db: &mut SqliteConnection,
    held: Option<ProvisionalRows>,
    patch: Option<&holdings::ParsedPatch>,
) -> Result<HashSet<String>, ClientError> {
    held.map_or_else(|| Ok(HashSet::new()), |held| held.stale_tables(db, patch))
}

/// Decode a queued changeset into the rows it touched, each named as the
/// application writes it.
///
/// `tables` maps a split table's backing name back to the logical one the
/// application wrote against, because a capture records what SQLite actually
/// changed and the `INSTEAD OF` triggers change the backing table.
fn written_rows(changeset: &[u8], tables: &PolicyTables) -> Result<Vec<WrittenRow>, ClientError> {
    Ok(op_keys(changeset)
        .map_err(|err| ClientError::Apply(format!("parsing pushed changeset: {err:?}")))?
        .into_iter()
        .map(|WrittenRow { table, key, op }| WrittenRow {
            table: tables.logical(&table).map(str::to_owned).unwrap_or(table),
            key,
            op,
        })
        .collect())
}

/// Every op of a changeset or patchset as its table, named as the payload
/// names it, its primary key and what it did to the row, in payload order.
pub(crate) fn op_keys(bytes: &[u8]) -> Result<Vec<WrittenRow>, sqlite_diff_rs::ParseError> {
    fn written(table: &str, key: Vec<Value<String, Vec<u8>>>, op: RowOp) -> WrittenRow {
        WrittenRow {
            table: table.to_owned(),
            key: key.into_iter().map(key_value).collect(),
            op,
        }
    }
    Ok(match ParsedDiffSet::parse(bytes)? {
        ParsedDiffSet::Changeset(diff) => diff
            .iter()
            .map(|op| {
                let kind = match op {
                    sqlite_diff_rs::ChangesetOp::Insert { .. } => RowOp::Insert,
                    sqlite_diff_rs::ChangesetOp::Update { .. } => RowOp::Update,
                    sqlite_diff_rs::ChangesetOp::Delete { .. } => RowOp::Delete,
                };
                written(op.table().name(), op.primary_key(), kind)
            })
            .collect(),
        ParsedDiffSet::Patchset(diff) => diff
            .iter()
            .map(|op| {
                let kind = match op {
                    sqlite_diff_rs::PatchsetOp::Insert { .. } => RowOp::Insert,
                    sqlite_diff_rs::PatchsetOp::Update { .. } => RowOp::Update,
                    sqlite_diff_rs::PatchsetOp::Delete { .. } => RowOp::Delete,
                };
                written(op.table().name(), op.primary_key(), kind)
            })
            .collect(),
    })
}

/// Count the ops in a captured changeset for the advisory `MutationHeader`.
fn count_ops(changeset: &[u8]) -> u32 {
    match sqlite_diff_rs::ParsedDiffSet::parse(changeset) {
        Ok(sqlite_diff_rs::ParsedDiffSet::Changeset(diff)) => {
            u32::try_from(diff.iter().count()).unwrap_or(u32::MAX)
        }
        Ok(sqlite_diff_rs::ParsedDiffSet::Patchset(diff)) => {
            u32::try_from(diff.iter().count()).unwrap_or(u32::MAX)
        }
        Err(_) => 0,
    }
}

/// DDL for the replica-local metadata, written only under capture suspension.
const META_DDL: &str = "CREATE TABLE IF NOT EXISTS _connetto_meta \
    (id INTEGER PRIMARY KEY CHECK (id = 1), cursor BLOB NOT NULL, cursor_subjects BLOB, \
     verified_email TEXT); \
    CREATE TABLE IF NOT EXISTS _connetto_writers \
    (id TEXT NOT NULL PRIMARY KEY, next_seq INTEGER NOT NULL, head BLOB NOT NULL, secret BLOB); \
    CREATE TABLE IF NOT EXISTS _connetto_pending \
    (writer TEXT NOT NULL, seq INTEGER NOT NULL, changeset BLOB NOT NULL, \
     entry_hash BLOB NOT NULL, position INTEGER NOT NULL, \
     prov_writer TEXT, prov_seq INTEGER, prov_secret BLOB, major INTEGER, \
     PRIMARY KEY (writer, seq)); \
    CREATE TABLE IF NOT EXISTS _connetto_retire \
    (writer TEXT NOT NULL PRIMARY KEY, secret BLOB); \
    CREATE TABLE IF NOT EXISTS _connetto_retired_keys \
    (key_id BLOB NOT NULL PRIMARY KEY)";

/// The attach name of the local tier database. An internal constant: authored
/// SQL never names it, since bare table names resolve across attached
/// databases and duplicate names across tiers are a generation-time error.
const LOCAL_SCHEMA: &str = "connetto_local";
const SHARED_SCHEMA: &str = "connetto_shared";

/// `PRAGMA page_size`, the bytes one page of a database takes.
struct PageSize;

impl diesel::sqlite::pragma::Pragma for PageSize {
    const NAME: &'static str = "page_size";
    type Scope = diesel::sqlite::pragma::PerSchema;
}

impl diesel::sqlite::pragma::ReadPragma for PageSize {
    type SqlType = diesel::sql_types::BigInt;
}

/// The room the database attached as `schema` takes, `main` when `None`.
fn store_bytes(db: &mut SqliteConnection, schema: Option<&str>) -> Result<StoreBytes, ClientError> {
    let page = u64::try_from(PageSize::get::<i64>(schema, db)?).unwrap_or(0);
    let pages = u64::try_from(PageCount::get::<i64>(schema, db)?).unwrap_or(0);
    let free = u64::try_from(FreelistCount::get::<i64>(schema, db)?).unwrap_or(0);
    Ok(StoreBytes {
        file: pages.saturating_mul(page),
        free: free.saturating_mul(page),
    })
}

/// A table name row from an attached schema's catalog.
#[derive(diesel::QueryableByName)]
struct SchemaTableRow {
    /// The table name.
    #[diesel(sql_type = diesel::sql_types::Text)]
    name: String,
}

/// The lowercased names of every application table in the attached local tier.
///
/// connetto's own bookkeeping tables are excluded. The relay keeps a per-tab
/// write counter in this database, and a caller subscribing to it or routing a
/// live query at it would be reading connetto's internals as though they were
/// application data. `sqlite_master` of an attached database has no `table!` to
/// query through, which is why this one stays a catalogue read.
fn local_tier_tables(db: &mut SqliteConnection) -> Result<HashSet<String>, ClientError> {
    let rows: Vec<SchemaTableRow> = diesel::sql_query(format!(
        "SELECT name FROM {LOCAL_SCHEMA}.sqlite_master WHERE type = 'table' \
         AND name NOT LIKE 'sqlite_%' AND name NOT GLOB '_connetto*' \
         AND {WITHOUT_HELPER_TABLES}"
    ))
    .bind::<diesel::sql_types::Text, _>(LOCAL_SCHEMA)
    .bind::<diesel::sql_types::Text, _>(LOCAL_SCHEMA)
    .load(db)?;
    Ok(rows
        .into_iter()
        .map(|row| row.name.to_lowercase())
        .collect())
}

diesel::table! {
    /// SQLite's own catalogue of the main database, typed for the one question
    /// connetto asks it: which objects are views rather than tables. The
    /// attached local tier needs a schema-qualified name, which `table!`
    /// cannot express, so `local_tier_tables` stays a raw read and this
    /// serves `main` only.
    #[sql_name = "sqlite_master"]
    sqlite_catalog (name) {
        /// The object kind: `table`, `view`, `index` or `trigger`.
        #[sql_name = "type"]
        kind -> diesel::sql_types::Text,
        /// The object name.
        name -> diesel::sql_types::Text,
    }
}

diesel::table! {
    /// Durable writer frontiers.
    _connetto_writers (id) {
        /// The writer identity.
        id -> diesel::sql_types::Text,
        /// The next sequence to append.
        next_seq -> diesel::sql_types::BigInt,
        /// The last appended entry hash.
        head -> diesel::sql_types::Binary,
        /// The secret a number writer was issued under.
        secret -> diesel::sql_types::Nullable<diesel::sql_types::Binary>,
    }
}

diesel::table! {
    /// Outstanding entries ordered across writers by append position.
    _connetto_pending (writer, seq) {
        /// The current writer identity.
        writer -> diesel::sql_types::Text,
        /// The sequence under the current writer.
        seq -> diesel::sql_types::BigInt,
        /// The captured changeset, physical names under this build's major
        /// and wire names under an older one.
        changeset -> diesel::sql_types::Binary,
        /// The logical changeset's chain hash.
        entry_hash -> diesel::sql_types::Binary,
        /// The replica-wide append position.
        position -> diesel::sql_types::BigInt,
        /// The original writer identity.
        prov_writer -> diesel::sql_types::Nullable<diesel::sql_types::Text>,
        /// The original writer's sequence.
        prov_seq -> diesel::sql_types::Nullable<diesel::sql_types::BigInt>,
        /// The secret the original number writer was issued under.
        prov_secret -> diesel::sql_types::Nullable<diesel::sql_types::Binary>,
        /// The application schema major the entry was captured under (R31).
        major -> diesel::sql_types::Nullable<diesel::sql_types::BigInt>,
    }
}

diesel::table! {
    /// The writers owed a retirement on the next connection.
    _connetto_retire (writer) {
        /// The writer awaiting retirement.
        writer -> diesel::sql_types::Text,
        /// The secret the number writer was issued under.
        secret -> diesel::sql_types::Nullable<diesel::sql_types::Binary>,
    }
}

diesel::table! {
    /// Keys durably excluded from writer selection.
    _connetto_retired_keys (key_id) {
        /// The retired device key.
        key_id -> diesel::sql_types::Binary,
    }
}

/// Refuse to open when the replica's views and the translation's disagree.
///
/// A translation that split a table emits a view carrying the logical name,
/// and the artifact lists every view of the replica. So the
/// two sets must be equal, and either direction of a difference means the map
/// and the DDL came from different builds. Both are silent if allowed
/// through: a view the map does not name is applied into directly, reports
/// success and drops every row, and a mapped name with no view renames a patch
/// onto a table that is not there.
fn check_policy_tables(
    db: &mut SqliteConnection,
    tables: &PolicyTables,
) -> Result<(), ClientError> {
    let rows: Vec<SchemaTableRow> = diesel::sql_query(
        "SELECT name FROM main.sqlite_master WHERE type = 'view' \
         UNION SELECT name FROM temp.sqlite_master WHERE type = 'view'",
    )
    .load(db)?;
    let present: HashSet<String> = rows
        .into_iter()
        .map(|row| row.name.to_lowercase())
        .collect();
    let declared = tables.views();
    if &present == declared {
        return Ok(());
    }
    let mut unmapped: Vec<String> =
        present
            .difference(declared)
            .map(|name| format!("{name} is a view the build's translation does not account for"))
            .chain(declared.difference(&present).map(|name| {
                format!("{name} is in the build's translation but not in this replica")
            }))
            .collect();
    unmapped.sort();
    Err(ClientError::PolicyTablesStale { unmapped })
}

/// Register the SQLite function a translated policy calls for the caller's
/// identity, returning `identity` for the life of the connection.
///
/// It answers the id as the replica stores the setting's declared `uuid`,
/// its 16 bytes, NULL for an anonymous caller.
///
/// The name is the deployment's, chosen when it told pg2sqlite what
/// `current_setting('app.user_id')` means locally, so it cannot be a function
/// declared here: it is registered under whatever the build mapped. Marked
/// deterministic because it is, being a constant per replica, which lets
/// SQLite hoist it out of the policy predicate that otherwise runs per row,
/// and innocuous because the generated view and triggers are exactly the
/// schema objects it has to be callable from.
pub(crate) fn register_caller(
    db: &mut SqliteConnection,
    function: &str,
    identity: Option<rosetta_uuid::Uuid>,
) -> Result<(), ClientError> {
    let identity = identity.map(|id| <[u8; 16]>::from(id).to_vec());
    db.register_noarg_sql_function::<diesel::sql_types::Nullable<diesel::sql_types::Binary>, _, _>(
        function,
        SqliteFunctionBehavior::DETERMINISTIC | SqliteFunctionBehavior::INNOCUOUS,
        move || identity.clone(),
    )
    .map_err(|e| ClientError::Session(format!("registering the caller function: {e}")))
}

/// Register the replica's held-link JSON function.
pub(crate) fn register_link_ids(
    db: &mut SqliteConnection,
    function: &str,
    packed: Option<String>,
) -> Result<(), ClientError> {
    db.register_noarg_sql_function::<diesel::sql_types::Nullable<diesel::sql_types::Text>, _, _>(
        function,
        SqliteFunctionBehavior::DETERMINISTIC | SqliteFunctionBehavior::INNOCUOUS,
        move || packed.clone(),
    )
    .map_err(|e| ClientError::Session(format!("registering the subjects function: {e}")))
}

/// Register the no-argument function a translated cap policy calls for the
/// caller's bot list, so the replica holds a caller to the same list
/// Postgres holds it to.
pub(crate) fn register_bot_list(
    db: &mut SqliteConnection,
    list: Option<String>,
) -> Result<(), ClientError> {
    db.register_noarg_sql_function::<diesel::sql_types::Nullable<diesel::sql_types::Text>, _, _>(
        connetto_core::BOT_LIST_FUNCTION,
        SqliteFunctionBehavior::DETERMINISTIC | SqliteFunctionBehavior::INNOCUOUS,
        move || list.clone(),
    )
    .map_err(|e| ClientError::Session(format!("registering the bot list function: {e}")))
}

/// Register the function a translated policy calls for the verified email of
/// the replica's login, answering `NULL` for a login that kept none.
pub(crate) fn register_verified_email(
    db: &mut SqliteConnection,
    email: Option<String>,
) -> Result<(), ClientError> {
    db.register_noarg_sql_function::<diesel::sql_types::Nullable<diesel::sql_types::Text>, _, _>(
        connetto_core::VERIFIED_EMAIL_FUNCTION,
        SqliteFunctionBehavior::DETERMINISTIC | SqliteFunctionBehavior::INNOCUOUS,
        move || email.clone(),
    )
    .map_err(|e| ClientError::Session(format!("registering the verified email function: {e}")))
}

/// Register the replica function of each of
/// [`connetto_core::ACTING_APP_SETTINGS`], answering the half of `acting_app`
/// its setting names, `NULL` for a half it does not hold as the server's `''`
/// reads through the policies' `NULLIF`.
pub(crate) fn register_acting_app(
    db: &mut SqliteConnection,
    acting_app: Option<&connetto_core::auth::ActingApp>,
) -> Result<(), ClientError> {
    for ((setting, function), value) in connetto_core::ACTING_APP_SETTINGS
        .into_iter()
        .zip(connetto_core::auth::ActingApp::values(acting_app))
    {
        let value = value.map(|id| <[u8; 16]>::from(id).to_vec());
        db.register_noarg_sql_function::<diesel::sql_types::Nullable<diesel::sql_types::Binary>, _, _>(
            function,
            SqliteFunctionBehavior::DETERMINISTIC | SqliteFunctionBehavior::INNOCUOUS,
            move || value.clone(),
        )
        .map_err(|e| ClientError::Session(format!("registering the {setting} function: {e}")))?;
    }
    Ok(())
}

/// Registers [`connetto_core::WRITE_EXEMPTION_FUNCTION`],
/// [`connetto_core::DELIVERY_FUNCTION`] and [`outbox::UNRECORDED_FUNCTION`]
/// backed by `flags`, on every replica connection whether or not the schema
/// names them.
///
/// A schema translated with `Pg2SqliteOptions::with_rls_exemption_function`
/// under that name lifts its row-level security while the function answers
/// true, for writes and reads alike, as PostgreSQL lifts it for the table
/// owner. One translated with `Pg2SqliteOptions::with_delivery_function`
/// fires no translated trigger while the other answers true, as a
/// PostgreSQL subscriber applies replicated rows. connetto holds the first
/// true for every write it authors itself, the second only while it applies
/// rows the server judged, and the application always sees both false.
///
/// Nondeterministic on purpose: their values change between statements (the
/// guards flip them), so SQLite must not hoist or cache them the way the
/// caller function invites. Innocuous because the generated triggers are
/// exactly the schema objects they have to be callable from.
fn register_write_flags(
    db: &mut SqliteConnection,
    flags: &Arc<WriteFlags>,
) -> Result<(), ClientError> {
    let exempt = Arc::clone(flags);
    db.register_noarg_sql_function::<diesel::sql_types::Bool, _, _>(
        connetto_core::WRITE_EXEMPTION_FUNCTION,
        SqliteFunctionBehavior::INNOCUOUS,
        move || exempt.exempt.load(Ordering::Relaxed),
    )
    .map_err(|e| ClientError::Session(format!("registering the write exemption function: {e}")))?;
    let delivering = Arc::clone(flags);
    db.register_noarg_sql_function::<diesel::sql_types::Bool, _, _>(
        connetto_core::DELIVERY_FUNCTION,
        SqliteFunctionBehavior::INNOCUOUS,
        move || delivering.delivering.load(Ordering::Relaxed),
    )
    .map_err(|error| ClientError::Session(format!("registering the delivery function: {error}")))?;
    let unrecorded = Arc::clone(flags);
    db.register_noarg_sql_function::<diesel::sql_types::Bool, _, _>(
        outbox::UNRECORDED_FUNCTION,
        SqliteFunctionBehavior::INNOCUOUS,
        move || unrecorded.unrecorded.load(Ordering::Relaxed),
    )
    .map_err(|error| {
        ClientError::Session(format!("registering the unrecorded function: {error}"))
    })?;
    let derived = Arc::clone(flags);
    db.register_sql_function::<diesel::sql_types::Integer, diesel::sql_types::Integer, _, _, _>(
        connetto_core::DERIVED_WRITE_FUNCTION,
        SqliteFunctionBehavior::INNOCUOUS,
        move |delta: i32| {
            if delta == 0 {
                derived.derived.load(Ordering::Relaxed)
            } else {
                derived.derived.fetch_add(delta, Ordering::Relaxed) + delta
            }
        },
    )
    .map_err(|error| ClientError::Session(format!("registering the derived function: {error}")))?;
    let traced = Arc::clone(flags);
    // Each running statement with the counter it started under. A statement a
    // helper function runs inside a trigger finishes before the trigger does,
    // so a finished statement restores its own starting count, which is zero
    // for a top-level one even when a failed trigger left the count raised.
    let mut running: Vec<(u64, i32)> = Vec::new();
    db.on_trace(
        diesel::sqlite::SqliteTraceFlags::STMT | diesel::sqlite::SqliteTraceFlags::PROFILE,
        move |event| match event {
            diesel::sqlite::SqliteTraceEvent::Statement { sql, .. } => {
                // SQLite reports a nested statement's start as its text
                // behind `-- `, and its finish as the text alone.
                let text = sql.strip_prefix("-- ").unwrap_or(sql);
                running.push((statement_key(text), traced.derived.load(Ordering::Relaxed)));
            }
            diesel::sqlite::SqliteTraceEvent::Profile { sql, .. } => {
                let key = statement_key(sql);
                let at = running
                    .iter()
                    .rposition(|(started, _)| *started == key)
                    .unwrap_or(0);
                let restored = running
                    .drain(at..)
                    .next()
                    .filter(|(started, _)| *started == key)
                    .map_or(0, |(_, count)| count);
                traced.derived.store(restored, Ordering::Relaxed);
            }
            _ => {}
        },
    );
    Ok(())
}

/// The key pairing a statement's start with its finish in the SQLite trace.
fn statement_key(sql: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::hash::DefaultHasher::new();
    sql.hash(&mut hasher);
    hasher.finish()
}

/// Whether `name` is SQLite's or connetto's own, rather than the application's.
///
/// The Rust counterpart of the exclusion [`local_tier_tables`] writes in SQL,
/// down to the case rules the two operators have: `LIKE 'sqlite_%'` is
/// ASCII-case-insensitive with `_` standing for one character, so a table named
/// exactly `sqlite` is the application's, and `GLOB '_connetto*'` is
/// case-sensitive with `_` a literal.
fn is_internal_table(name: &str) -> bool {
    let sqlite_own = name.len() > 6
        && name
            .get(..6)
            .is_some_and(|head| head.eq_ignore_ascii_case("sqlite"));
    sqlite_own || name.starts_with("_connetto")
}

type TablesBySchema = HashMap<String, HashSet<String>>;

/// The table or view `message` refuses the connection's role a privilege on, read
/// from a write guard's message or from a statement refusal's, which carries
/// its SQLSTATE ahead of the message.
fn privilege_refused(message: &str) -> Option<&str> {
    let message = message
        .split_once(": ")
        .filter(|(sqlstate, _)| sqlstate.len() == 5)
        .map_or(message, |(_, message)| message);
    match pg2sqlite_runtime::write_guard::guard_refusal(message) {
        Some(pg2sqlite_runtime::write_guard::GuardRefusal::Privilege { table }) => Some(table),
        Some(_) => None,
        None => message.strip_prefix("permission denied for view "),
    }
}

/// The refusal of a statement that failed with `err` because `kind`, whose
/// `refusals` judged it, lacks a privilege it needs.
fn privilege_refusal(
    refusals: &authorizer::Refusals,
    kind: CallerKind,
    err: &diesel::result::Error,
) -> Option<ClientError> {
    let refused = refusals.refusal(err);
    let message = match (&refused, err) {
        (Some(refused), _) => refused.as_str(),
        (None, diesel::result::Error::DatabaseError(_, info)) => info.message(),
        (None, _) => return None,
    };
    Some(ClientError::NotGranted {
        table: privilege_refused(message)?.to_owned(),
        kind,
    })
}

/// The helper and shadow tables SQLite stores in `schema`.
fn internal_tables_in(
    database: &mut SqliteConnection,
    schema: &str,
    helpers: &[(String, String)],
) -> Result<HashSet<String>, ClientError> {
    Ok(listed_tables(database, schema)?
        .into_iter()
        .filter(|table| {
            table.kind == "shadow"
                || helpers.iter().any(|(placement, name)| {
                    placement.eq_ignore_ascii_case(schema) && name.eq_ignore_ascii_case(&table.name)
                })
        })
        .map(|table| table.name)
        .collect())
}

/// One relation of `PRAGMA table_list`.
#[derive(diesel::QueryableByName)]
struct ListedTable {
    /// The relation.
    #[diesel(sql_type = diesel::sql_types::Text)]
    name: String,
    /// `table`, `view`, `shadow` or `virtual`.
    #[diesel(sql_type = diesel::sql_types::Text, column_name = "type")]
    kind: String,
}

/// Every relation SQLite stores in `schema`.
fn listed_tables(
    database: &mut SqliteConnection,
    schema: &str,
) -> Result<Vec<ListedTable>, ClientError> {
    // The typed DSL cannot express SQLite's schema-qualified pragma.
    Ok(diesel::sql_query(format!("PRAGMA {}.table_list", quote_ident(schema))).load(database)?)
}

/// The schema an export's empty twins live under while the row patchset is
/// taken. Its own name because the relay attaches a `blank` of its own to this
/// same connection, and two attachments cannot share one name.
const EXPORT_BLANK_SCHEMA: &str = "connetto_export_blank";

#[derive(diesel::QueryableByName)]
struct SchemaDdlRow {
    #[diesel(sql_type = diesel::sql_types::Text)]
    name: String,
    #[diesel(sql_type = diesel::sql_types::Nullable<diesel::sql_types::Text>)]
    sql: Option<String>,
}

/// One exported table: its name on the replica and its stored DDL, which the
/// empty twin the rows are diffed against is built from.
///
/// Names travel verbatim, backing name and all: both ends of an archive run
/// the same build, which the schema fingerprint enforces, so renaming a
/// policy-split table to its logical name would only be a step to undo on the
/// way back in (R56 decision 10).
struct ExportTable {
    name: String,
    ddl: String,
}
#[derive(diesel::QueryableByName)]
struct ExportKeyRow {
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    key_columns: i64,
}

/// One database of `PRAGMA database_list`.
#[derive(diesel::QueryableByName)]
struct PlannedDatabase {
    /// The database's schema name.
    #[diesel(sql_type = diesel::sql_types::Text)]
    name: String,
}

/// The schema name of every database of the connection.
fn database_names(db: &mut SqliteConnection) -> diesel::QueryResult<Vec<String>> {
    Ok(diesel::sql_query("PRAGMA database_list")
        .load::<PlannedDatabase>(db)?
        .into_iter()
        .map(|database| database.name)
        .collect())
}

/// Every row of one schema, as the change record an import applies.
///
/// The rows are diffed against empty twins, which is what the relay does to
/// build a tab's snapshot, and the record travels as it comes out: `R26`
/// replayed it into a second database and serialized that, which is the half
/// `R56` decision 10 deleted.
fn export_rows(
    source: &mut SqliteConnection,
    source_schema: &str,
    include: Option<&HashSet<String>>,
    hidden: &HashSet<String>,
    accepted: &HashSet<String>,
) -> Result<Vec<u8>, ClientError> {
    let rows = schema_ddl_rows(source, source_schema)?;
    let mut tables = Vec::new();
    for row in &rows {
        if !export_table_allowed(&row.name, include, hidden) {
            continue;
        }
        let Some(ddl) = row.sql.as_ref() else {
            continue;
        };
        // A table with no primary key cannot be attached to a session, so its
        // rows would be absent from the record. One the application declared
        // unrecorded is skipped, which is what the declaration means, and any
        // other is refused: that beats handing over an archive whose tables
        // are all present and one of them empty.
        if key_columns(source, source_schema, &row.name)? == 0 {
            if accepted.contains(&row.name.to_lowercase()) {
                continue;
            }
            return Err(ClientError::Export(format!(
                "table {} has no primary key, so its rows cannot be exported",
                row.name
            )));
        }
        tables.push(ExportTable {
            name: row.name.clone(),
            ddl: ddl.clone(),
        });
    }
    if tables.is_empty() {
        return Ok(Vec::new());
    }
    // An in-memory database needs no creation permit, only the write one: the
    // twins are created inside it.
    harden::attach_in_window(
        source,
        ":memory:",
        EXPORT_BLANK_SCHEMA,
        harden::AttachPermits::Write,
    )?;
    let patchset = export_patchset(source, source_schema, &tables);
    let detached = source
        .batch_execute(&format!(
            "DETACH DATABASE {}",
            quote_ident(EXPORT_BLANK_SCHEMA)
        ))
        .map_err(ClientError::from)
        .and_then(|()| harden::seal_attaches(source).map_err(ClientError::from));
    let patchset = patchset?;
    detached?;
    Ok(patchset)
}

/// The patchset holding every row of `tables`, taken against empty twins in
/// the already-attached blank schema.
fn export_patchset(
    source: &mut SqliteConnection,
    source_schema: &str,
    tables: &[ExportTable],
) -> Result<Vec<u8>, ClientError> {
    for table in tables {
        let twin = rename_create_table(
            &table.ddl,
            &format!(
                "{}.{}",
                quote_ident(EXPORT_BLANK_SCHEMA),
                quote_ident(&table.name)
            ),
        )?;
        source.batch_execute(&twin)?;
    }
    let mut session = source
        .create_session_on(source_schema)
        .map_err(|err| ClientError::Export(format!("opening the export session: {err}")))?;
    for table in tables {
        session
            .attach_by_name(&table.name)
            .map_err(|err| ClientError::Export(format!("reading {}: {err}", table.name)))?;
        session
            .diff(EXPORT_BLANK_SCHEMA, &table.name)
            .map_err(|err| ClientError::Export(format!("reading {}: {err}", table.name)))?;
    }
    session
        .patchset()
        .map_err(|err| ClientError::Export(format!("encoding the exported rows: {err}")))
}

/// How many columns make up `table`'s primary key, zero for a rowid table
/// that declared none.
fn key_columns(
    source: &mut SqliteConnection,
    source_schema: &str,
    table: &str,
) -> Result<i64, ClientError> {
    let rows: Vec<ExportKeyRow> = diesel::sql_query(format!(
        "SELECT count(*) AS key_columns FROM {}.pragma_table_info(?) WHERE pk > 0",
        quote_ident(source_schema)
    ))
    .bind::<diesel::sql_types::Text, _>(table)
    .load(source)?;
    Ok(rows.first().map_or(0, |row| row.key_columns))
}

const WITHOUT_HELPER_TABLES: &str = "name COLLATE NOCASE NOT IN \
     (SELECT table_name FROM temp._connetto_helper_tables WHERE schema_name = ?) \
     AND name NOT IN (SELECT name FROM pragma_table_list WHERE schema = ? AND type = 'shadow')";

/// The tables of one schema, in creation order, each with the DDL SQLite kept.
fn schema_ddl_rows(
    db: &mut SqliteConnection,
    source_schema: &str,
) -> Result<Vec<SchemaDdlRow>, ClientError> {
    diesel::sql_query(format!(
        "SELECT name, sql FROM {}.sqlite_master \
         WHERE type = 'table' AND sql IS NOT NULL AND {WITHOUT_HELPER_TABLES} ORDER BY rowid",
        quote_ident(source_schema)
    ))
    .bind::<diesel::sql_types::Text, _>(source_schema)
    .bind::<diesel::sql_types::Text, _>(source_schema)
    .load(db)
    .map_err(ClientError::from)
}

/// What a refusal calls the database holding the table, since a refused write
/// over a device-private table never travelled anywhere.
fn schema_label(schema: &str) -> &'static str {
    if schema == LOCAL_SCHEMA {
        "device-private"
    } else {
        "synced"
    }
}

/// The most key columns a SQLite change record can number, one byte each.
const MAX_KEY_COLUMNS: i64 = 255;

/// Refuse the tables of `schema` whose changes connetto cannot record.
///
/// SQLite records nothing for a table whose only key is the implicit `rowid`,
/// so a write to one is never uploaded and never reaches a sibling browser
/// tab, and nothing else notices. A change record numbers each key column in
/// one byte, so a key of more than 255 columns cannot be recorded either.
/// `accepted` names the tables whose missing key the application declared
/// intentional, and a name in it that does declare a key is refused for the
/// opposite reason (R62).
fn check_recorded_tables(
    db: &mut SqliteConnection,
    schema: &str,
    accepted: &HashSet<String>,
) -> Result<(), ClientError> {
    let where_it_is = schema_label(schema);
    let mut tables = Vec::new();
    for row in schema_ddl_rows(db, schema)? {
        if is_internal_table(&row.name) {
            continue;
        }
        let key = key_columns(db, schema, &row.name)?;
        match (key, accepted.contains(&row.name.to_lowercase())) {
            (0, false) => tables.push(format!(
                "{} in the {where_it_is} database declares no primary key, so SQLite records \
                 nothing for it and writes to it are lost: declare one (a single-row table wants \
                 id INTEGER PRIMARY KEY CHECK (id = 1)), or accept the loss with \
                 SyncSchema::with_unrecorded_tables",
                row.name
            )),
            (1.., true) => tables.push(format!(
                "{} in the {where_it_is} database declares a primary key and is named in \
                 SyncSchema::with_unrecorded_tables, so the two disagree: drop the name to sync \
                 it, or drop the key to keep it local",
                row.name
            )),
            (wide, false) if wide > MAX_KEY_COLUMNS => tables.push(format!(
                "{} in the {where_it_is} database declares {key} primary key columns, more than \
                 the {MAX_KEY_COLUMNS} a SQLite change record can number, so writes to it cannot \
                 be recorded: declare a key of at most {MAX_KEY_COLUMNS} columns",
                row.name
            )),
            _ => {}
        }
    }
    if tables.is_empty() {
        return Ok(());
    }
    tables.sort();
    Err(ClientError::WritesNotRecorded { tables })
}

#[derive(diesel::QueryableByName)]
struct SchemaCookie {
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    schema_version: i64,
}

/// SQLite's schema cookie for one database, which changes on any DDL. One
/// integer read, so the write path can tell whether the key check has anything
/// new to look at.
fn schema_cookie(db: &mut SqliteConnection, schema: &str) -> Result<i64, ClientError> {
    let rows: Vec<SchemaCookie> =
        diesel::sql_query(format!("PRAGMA {}.schema_version", quote_ident(schema))).load(db)?;
    Ok(rows.first().map_or(0, |row| row.schema_version))
}

pub(crate) fn export_table_allowed(
    name: &str,
    include: Option<&HashSet<String>>,
    hidden: &HashSet<String>,
) -> bool {
    let lower = name.to_lowercase();
    !is_internal_table(name)
        && !hidden.contains(&lower)
        && include.is_none_or(|tables| tables.contains(&lower))
}

/// Refuse a restored write naming a table this build does not have.
///
/// SQLite skips a table absent from the target rather than reporting it, so
/// without this a queued write would be restored, replayed, and quietly apply
/// nothing (R56 decision 6).
fn pending_tables(
    changeset: &[u8],
    known: &HashMap<String, Vec<String>>,
) -> Result<(), ClientError> {
    let parsed = ParsedDiffSet::parse(changeset)
        .map_err(|err| ClientError::Import(format!("a restored write does not parse: {err}")))?;
    let named: Vec<String> = match &parsed {
        ParsedDiffSet::Changeset(set) => {
            set.iter().map(|op| op.table().name().to_owned()).collect()
        }
        ParsedDiffSet::Patchset(set) => set.iter().map(|op| op.table().name().to_owned()).collect(),
    };
    for table in named {
        if !known.contains_key(&table.to_lowercase()) {
            return Err(ClientError::Import(format!(
                "a queued write names table {table}, which this build does not have"
            )));
        }
    }
    Ok(())
}

type ColumnMap = HashMap<String, Vec<String>>;

fn validate_archive_compat(
    archive: &archive::Incoming,
    major: Option<Major>,
    fingerprint: &str,
    account: Option<rosetta_uuid::Uuid>,
) -> Result<(), ClientError> {
    // Ahead of the fingerprint, since only the majors say which side to update.
    if archive.major != major {
        return Err(ClientError::ArchiveMajor {
            archive: archive.major,
            build: major,
        });
    }
    if archive.fingerprint != fingerprint {
        return Err(ClientError::Import(
            "the archive was made under a different schema than this build runs, so it cannot be restored here"
                .to_owned(),
        ));
    }
    if archive.account != account {
        return Err(ClientError::Import(
            "the archive belongs to another account, and an import only ever restores into the account that made it"
                .to_owned(),
        ));
    }
    Ok(())
}

/// What every peer apply judges an entry's ops against, gathered before the
/// author binds the connection.
#[cfg(feature = "peer")]
struct PeerApplyFrame {
    /// The keys the receiver's own unsent writes hold.
    held: HeldKeys,
    /// The wall clock the entries are received at, in seconds.
    now: i64,
    /// The receiver's own account, which a held key's record names.
    receiver: rosetta_uuid::Uuid,
    /// The receiver's subject values, restored when the author's bind ends.
    subjects: Option<(String, Option<String>)>,
    write_flags: Arc<WriteFlags>,
    /// The writes the connection's role may not make, which the authorizer
    /// denies.
    refusals: Arc<authorizer::Refusals>,
}

/// How a landed entry is stored when the receiver does not hold it yet.
#[cfg(feature = "peer")]
struct EntryToStore<'a> {
    /// The entry's manifest row.
    row: &'a connetto_core::exchange::ManifestRow,
    /// The entry's captured changeset.
    body: &'a [u8],
    /// When the entry was first received, in seconds.
    received_at: i64,
    /// The replica-wide append position it takes.
    position: i64,
    write_flags: &'a Arc<WriteFlags>,
}

/// Land one parsed peer entry as `cx.author` in a transaction of its own, a
/// savepoint when one is already open. The ops run through the policy views
/// with the author bound, the entry is stored unless the receiver holds it,
/// and `cursor` becomes the author's. The answer is the rows and the entry's
/// position, or the policies' refusal with nothing written.
///
/// # Errors
///
/// [`ClientError`] when a statement the view neither let through nor refused
/// fails, or the bookkeeping cannot be written.
#[cfg(feature = "peer")]
fn land_peer_entry(
    db: &mut SqliteConnection,
    cx: &peer::OpsContext<'_>,
    subjects: Option<&(String, Option<String>)>,
    diff: &replay::PeerChangeset,
    store: &EntryToStore<'_>,
    cursor: Option<&connetto_core::exchange::Frontier>,
) -> Result<Result<(Vec<provisional::ProvisionalRow>, i64), peer::PeerRefusal>, ClientError> {
    let bound = caller_binding::AuthorBinding::new(
        db,
        Some(&cx.author.account),
        None,
        cx.author.bot_list.as_deref(),
        cx.config.caller.as_ref(),
        subjects,
        cx.config.verified_email.as_deref(),
    )?;
    let mut refusal = None;
    let tx = store_transaction::<_, ClientError>(bound.db, cx.config, |db| {
        let before = outbox::latest(db)?;
        let rows = match peer::apply_ops(db, diff.iter(), cx)? {
            Ok(rows) => rows,
            Err(cause) => {
                refusal = Some(cause);
                return Err(ClientError::Apply("a peer entry was refused".to_owned()));
            }
        };
        let position =
            if let Some(position) = peer::existing_position(db, &cx.author.key_id, cx.seq)? {
                position
            } else {
                peer::store_entry(
                    db,
                    cx.author,
                    &peer::NewEntry {
                        row: store.row,
                        state: peer::HeldState::Provisional,
                        body: Some(store.body),
                        received_at: store.received_at,
                        position: store.position,
                    },
                )?;
                store.position
            };
        if let Some(cursor) = cursor {
            exchange::store_cursor(db, &cx.author.key_id, cursor)?;
        }
        {
            let _exempt = ExemptWrites::raise(store.write_flags);
            outbox::discard_peer_derived(db, &cx.config.shared_tables, before)?;
        }
        cx.config.commit_checks.run(db)?;
        Ok((rows, position))
    });
    drop(bound);
    match (tx, refusal) {
        (Ok(landed), _) => Ok(Ok(landed)),
        (Err(_), Some(cause)) => Ok(Err(cause)),
        (Err(err), None) => Err(err),
    }
}

/// Move one provisional entry's records to adjudicated and release their
/// holdings, the rows handing to ordinary coverage (R77), answering whether
/// a record still awaited its verdict.
///
/// # Errors
///
/// [`ClientError`] when the records or holdings cannot be read or written.
#[cfg(feature = "peer")]
fn adjudicate_provisional(
    db: &mut SqliteConnection,
    config: &ClientConfig,
    author: &[u8],
    seq: i64,
) -> Result<bool, ClientError> {
    let settled: Vec<(String, Vec<KeyValue>)> = provisional::records_of_entry(db, author, seq)?
        .into_iter()
        .filter(|record| record.state == provisional::ProvisionalState::Provisional)
        .map(|record| (record.table, record.key))
        .collect();
    provisional::adjudicate_entry(db, author, seq)?;
    holdings::release_provisional(db, config, &settled)?;
    Ok(!settled.is_empty())
}

#[cfg(feature = "peer")]
fn confirm_written_rows(
    database: &mut SqliteConnection,
    config: &ClientConfig,
    changeset: &[u8],
) -> Result<Vec<provisional::ProvisionalRow>, ClientError> {
    let keys = provisional::written_keys(changeset)?;
    let cleared = provisional::clear_written(database, &keys)?;
    let released: Vec<_> = cleared
        .iter()
        .map(|row| (row.table.clone(), row.key.clone()))
        .collect();
    holdings::release_provisional(database, config, &released)?;
    Ok(cleared)
}

/// One re-applied entry's author, its sequence and the rows it lands, which
/// provisional reads name.
#[cfg(feature = "peer")]
type AppliedPeerRows = (Vec<u8>, i64, Vec<provisional::ProvisionalRow>);

/// One refused entry's author, its sequence and the writes the policies kept
/// out, each a table and the key the op names.
#[cfg(feature = "peer")]
type RefusedPeerWrites = (Vec<u8>, i64, Vec<(String, Vec<KeyValue>)>);

/// The answer one import's peer state leaves, the entries it landed, the
/// writes the policies refused and the authors whose archived cursor
/// contradicts the receiver's at the same sequence.
#[cfg(feature = "peer")]
#[derive(Default)]
struct PeerImportState {
    /// The entries that landed, each with its author and the rows it touched.
    applied: Vec<AppliedPeerRows>,
    /// The entries the policies refused, each with the writes they kept out.
    refused: Vec<RefusedPeerWrites>,
    /// The authors whose archived cursor contradicts the receiver's.
    invalid: Vec<Vec<u8>>,
}

/// Merge the archived cursors per author and re-apply the archived entries
/// inside the import's transaction (R77 decision 16). The receiver keeps the
/// further cursor of each author and re-applies only the entries above its
/// own, since it already took the rest. Two cursors at one sequence with
/// different heads keep the receiver's and name the author as a forked
/// chain. The entries replay in the archive's order, the order the exporting
/// replica applied them in, so interleaved authors on one key end as they did
/// there and keep that order for a later re-apply.
///
/// # Errors
///
/// [`ClientError`] when an entry cannot be parsed, its apply fails, or a
/// cursor cannot be read or written. An entry the policies refuse is an
/// outcome.
#[cfg(feature = "peer")]
fn reapply_imported_peer_state(
    db: &mut SqliteConnection,
    config: &ClientConfig,
    frame: &PeerApplyFrame,
    entries: &[archive::ArchivedPeerEntry],
    cursors: &[archive::ArchivedPeerCursor],
) -> Result<PeerImportState, ClientError> {
    let mut state = PeerImportState::default();
    let mut above: HashMap<&[u8], i64> = HashMap::new();
    for author in cursors
        .iter()
        .map(|cursor| cursor.author.as_slice())
        .chain(entries.iter().map(|entry| entry.author.as_slice()))
    {
        if above.contains_key(author) {
            continue;
        }
        let archived = cursors.iter().find(|cursor| cursor.author == author);
        let own = exchange::cursor_of(db, author)?.map(|frontier| {
            (
                i64::try_from(frontier.seq).unwrap_or(i64::MAX),
                frontier.head,
            )
        });
        let (threshold, adopt) = match (own, archived) {
            (None, archived) => (0, archived),
            (Some((seq, _)), Some(archived)) if seq < archived.seq => (seq, Some(archived)),
            (Some((seq, head)), Some(archived)) => {
                if seq == archived.seq && head != archived.head {
                    state.invalid.push(author.to_vec());
                }
                (i64::MAX, None)
            }
            (Some((seq, _)), None) => (seq, None),
        };
        if let Some(cursor) = adopt {
            let seq = u64::try_from(cursor.seq).map_err(|_| {
                ClientError::Import("an archived peer cursor holds a negative sequence".to_owned())
            })?;
            exchange::upsert_cursor(
                db,
                author,
                cursor.account,
                &connetto_core::exchange::Frontier {
                    seq,
                    head: cursor.head,
                },
                &cursor.offer,
                cursor.expires_at,
            )?;
        }
        if let Some(cursor) = archived {
            exchange::keep_later_expiry(db, author, cursor.expires_at)?;
        }
        above.insert(author, threshold);
    }
    let mut next_position = i64::try_from(peer::load_next_position(db)?).unwrap_or(i64::MAX);
    for entry in entries {
        if above
            .get(entry.author.as_slice())
            .is_some_and(|threshold| entry.seq > *threshold)
        {
            reapply_archived_entry(db, config, frame, entry, &mut next_position, &mut state)?;
        }
    }
    peer::prune_retained(db)?;
    Ok(state)
}

/// One archived entry restored (R78 decision 20). A provisional entry of
/// this build's major goes through the peer apply, recorded in `state` as
/// landed or refused, a refused one held courier-only (decision 3). A
/// provisional entry of another major is held courier-only under its major
/// (decision 43), and a courier-only, digest-only or retained entry is held
/// as it is. An entry the receiver holds already stays as it stands.
///
/// # Errors
///
/// [`ClientError::Import`] when the entry names no state, a major the build
/// cannot express, an origin that does not decode, or a body its digest does
/// not name or that its state forbids, and [`ClientError`] when its apply or
/// its hold fails.
#[cfg(feature = "peer")]
fn reapply_archived_entry(
    db: &mut SqliteConnection,
    config: &ClientConfig,
    frame: &PeerApplyFrame,
    entry: &archive::ArchivedPeerEntry,
    next_position: &mut i64,
    state: &mut PeerImportState,
) -> Result<(), ClientError> {
    let malformed = |what: &str| ClientError::Import(format!("an archived peer entry {what}"));
    let held = peer::HeldState::from_db(entry.state).map_err(|_| malformed("names no state"))?;
    let major = u32::try_from(entry.major)
        .ok()
        .and_then(Major::new)
        .ok_or_else(|| malformed("holds a major the build cannot express"))?;
    let origin = entry
        .origin
        .as_deref()
        .map(rmp_serde::from_slice)
        .transpose()
        .map_err(|_| malformed("holds an origin that does not decode"))?;
    let body = match (held, entry.changeset.as_deref()) {
        (peer::HeldState::DigestOnly, None) => None,
        (peer::HeldState::DigestOnly, Some(_)) => {
            return Err(malformed("is digest-only and carries a body"));
        }
        (_, None) => return Err(malformed("carries no body")),
        (_, Some(body)) => {
            let digest: [u8; 32] = Sha256::digest(body).into();
            if digest != entry.digest {
                return Err(malformed("carries a body its digest does not name"));
            }
            Some(body)
        }
    };
    let row = connetto_core::exchange::ManifestRow {
        seq: u64::try_from(entry.seq).map_err(|_| malformed("holds a negative sequence"))?,
        major,
        origin,
        digest: entry.digest,
    };
    let author = peer::PeerAuthor {
        key_id: entry.author.clone(),
        account: entry.account,
        bot_list: entry.bot_list.clone(),
    };
    let hold_as = match (held, body) {
        (peer::HeldState::Provisional, Some(body)) if Some(major) == config.schema_major => {
            let diff = peer_changeset(&config.policy_tables, body, "an archived peer entry")?;
            let cx = peer::OpsContext {
                config,
                held: &frame.held,
                author: &author,
                seq: entry.seq,
                receiver: frame.receiver,
                now: entry.received_at,
                refusals: &frame.refusals,
            };
            let store = EntryToStore {
                row: &row,
                body,
                received_at: entry.received_at,
                position: *next_position,
                write_flags: &frame.write_flags,
            };
            let Err(_) = land_peer_entry(db, &cx, frame.subjects.as_ref(), &diff, &store, None)?
                .map(|(rows, position)| {
                    *next_position = (*next_position).max(position + 1);
                    state.applied.push((author.key_id.clone(), entry.seq, rows));
                })
            else {
                return Ok(());
            };
            state.refused.push((
                author.key_id.clone(),
                entry.seq,
                peer::entry_rows(diff.iter()),
            ));
            peer::HeldState::CourierOnly
        }
        (peer::HeldState::Provisional, _) => peer::HeldState::CourierOnly,
        (held, _) => held,
    };
    if peer::store_entry(
        db,
        &author,
        &peer::NewEntry {
            row: &row,
            state: hold_as,
            body,
            received_at: entry.received_at,
            position: *next_position,
        },
    )? {
        *next_position += 1;
    }
    Ok(())
}

/// Parse a peer entry's captured `body` with its tables under the logical
/// names `tables` maps them to. `what` names the body in the error.
///
/// # Errors
///
/// [`ClientError::Apply`] when the body does not parse or is a patchset.
#[cfg(feature = "peer")]
fn peer_changeset(
    tables: &PolicyTables,
    body: &[u8],
    what: &str,
) -> Result<replay::PeerChangeset, ClientError> {
    let mut parsed = ParsedDiffSet::parse(body)
        .map_err(|err| ClientError::Apply(format!("parsing {what}: {err:?}")))?;
    if !tables.is_empty() {
        parsed.rename_tables(|name| tables.logical(name).map(str::to_owned));
    }
    match parsed {
        ParsedDiffSet::Changeset(diff) => Ok(diff),
        ParsedDiffSet::Patchset(_) => Err(ClientError::Apply(format!(
            "{what} must be a captured changeset"
        ))),
    }
}

/// The device-private tier's columns, and the columns of every replica table
/// a restored write may name, the shared store's included.
fn resolve_import_columns(
    db: &mut SqliteConnection,
    local_tables: &HashSet<String>,
    shared_tables: &HashSet<String>,
    hidden: &HashSet<String>,
) -> Result<(ColumnMap, ColumnMap), ClientError> {
    let local_columns = if local_tables.is_empty() {
        HashMap::new()
    } else {
        archive::schema_columns(db, LOCAL_SCHEMA, Some(local_tables), &HashSet::new())?
    };
    let mut replica_columns = archive::schema_columns(db, "main", None, hidden)?;
    if !shared_tables.is_empty() {
        replica_columns.extend(archive::schema_columns(
            db,
            SHARED_SCHEMA,
            Some(shared_tables),
            hidden,
        )?);
    }
    Ok((local_columns, replica_columns))
}

fn build_import_index(
    db: &mut SqliteConnection,
    archive: &archive::Incoming,
    local_columns: &ColumnMap,
    local_tables: &HashSet<String>,
    unrecorded: &HashSet<String>,
) -> Result<(Vec<archive::rows::IncomingRow>, archive::rows::RowIndex), ClientError> {
    let incoming = match &archive.local_rows {
        Some(rows) => archive::read_rows(rows, local_columns)?,
        None => Vec::new(),
    };
    let held = if local_tables.is_empty() {
        archive::index_rows(&[], local_columns)?
    } else {
        let current = export_rows(
            db,
            LOCAL_SCHEMA,
            Some(local_tables),
            &HashSet::new(),
            unrecorded,
        )?;
        archive::index_rows(&current, local_columns)?
    };
    Ok((incoming, held))
}

fn plan_import_rows(
    incoming: Vec<archive::rows::IncomingRow>,
    held: &archive::rows::RowIndex,
) -> (Vec<archive::PlannedRow>, Vec<Collision>) {
    let mut rows = Vec::with_capacity(incoming.len());
    let mut collisions = Vec::new();
    for row in incoming {
        let collision = match held.get(&(row.table.clone(), row.key.clone())) {
            Some(mine) if *mine != row.values => {
                collisions.push(Collision {
                    table: row.table.clone(),
                    key: row.key.clone(),
                    columns: row.columns.clone(),
                    mine: mine.clone(),
                    theirs: row.values.clone(),
                });
                Some(collisions.len() - 1)
            }
            _ => None,
        };
        rows.push(archive::PlannedRow {
            table: row.table,
            columns: row.columns,
            key_columns: row.key_columns,
            values: row.values,
            collision,
        });
    }
    (rows, collisions)
}

/// Rewrite a stored `CREATE TABLE` statement to name `target`, which is an
/// already-quoted path: a bare name for the archive database, or a qualified
/// one for a twin in the blank schema. Column definitions travel verbatim, so
/// types, defaults and constraints survive.
fn rename_create_table(sql: &str, target: &str) -> Result<String, ClientError> {
    let mut pos = after_keyword(sql, "CREATE TABLE")
        .ok_or_else(|| ClientError::Export(format!("unsupported table DDL: {sql}")))?;
    pos = skip_ws(sql, pos);
    if starts_ci(&sql[pos..], "IF NOT EXISTS") {
        pos += "IF NOT EXISTS".len();
        pos = skip_ws(sql, pos);
    }
    let range = object_path_range(sql, pos)
        .ok_or_else(|| ClientError::Export(format!("unsupported table DDL: {sql}")))?;
    Ok(replace_range(sql, range, target))
}

fn replace_range(sql: &str, range: std::ops::Range<usize>, replacement: &str) -> String {
    let mut renamed = String::with_capacity(sql.len() + replacement.len());
    renamed.push_str(&sql[..range.start]);
    renamed.push_str(replacement);
    renamed.push_str(&sql[range.end..]);
    renamed
}

fn after_keyword(sql: &str, keyword: &str) -> Option<usize> {
    let start = skip_ws(sql, 0);
    starts_ci(&sql[start..], keyword).then_some(start + keyword.len())
}

fn starts_ci(value: &str, prefix: &str) -> bool {
    value
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

fn skip_ws(value: &str, pos: usize) -> usize {
    value[pos..]
        .char_indices()
        .find_map(|(offset, ch)| (!ch.is_whitespace()).then_some(pos + offset))
        .unwrap_or(value.len())
}

fn object_path_range(sql: &str, pos: usize) -> Option<std::ops::Range<usize>> {
    let start = pos;
    let first = identifier_end(sql, pos)?;
    let after_first = skip_ws(sql, first);
    if sql.as_bytes().get(after_first) != Some(&b'.') {
        return Some(start..first);
    }
    let second_start = skip_ws(sql, after_first + 1);
    let second = identifier_end(sql, second_start)?;
    Some(start..second)
}

fn identifier_end(sql: &str, pos: usize) -> Option<usize> {
    let bytes = sql.as_bytes();
    match *bytes.get(pos)? {
        b'"' | b'\'' | b'`' => quoted_identifier_end(bytes, pos, bytes[pos]),
        b'[' => bracket_identifier_end(bytes, pos),
        _ => unquoted_identifier_end(sql, pos),
    }
}

fn quoted_identifier_end(bytes: &[u8], pos: usize, quote: u8) -> Option<usize> {
    let mut i = pos + 1;
    while i < bytes.len() {
        if bytes[i] == quote {
            if bytes.get(i + 1) == Some(&quote) {
                i += 2;
            } else {
                return Some(i + 1);
            }
        } else {
            i += 1;
        }
    }
    None
}

fn bracket_identifier_end(bytes: &[u8], pos: usize) -> Option<usize> {
    bytes[pos + 1..]
        .iter()
        .position(|byte| *byte == b']')
        .map(|offset| pos + 1 + offset + 1)
}

fn unquoted_identifier_end(sql: &str, pos: usize) -> Option<usize> {
    sql[pos..]
        .char_indices()
        .find_map(|(offset, ch)| {
            (ch.is_whitespace() || ch == '(' || ch == '.').then_some(pos + offset)
        })
        .filter(|end| *end > pos)
        .or(Some(sql.len()))
}

/// The `CREATE` statement of every object the tier DDL `ddl` builds, in
/// creation order, as SQLite keeps each one after running `ddl` on a scratch
/// database with `functions` installed. SQLite splits the document, trigger
/// bodies included, and drops its `PRAGMA`s, which the replica connection
/// already sets. Its own objects and a virtual table's shadow tables are left
/// out, since creating the virtual table creates them.
fn tier_objects(ddl: &str, functions: &SqlFunctions) -> Result<Vec<String>, ClientError> {
    let mut scratch = SqliteConnection::establish(":memory:").expect("an in-memory database opens");
    functions.install(&mut scratch)?;
    scratch.batch_execute(ddl)?;
    let objects: Vec<SchemaDdlRow> = diesel::sql_query(
        "SELECT name, sql FROM sqlite_master WHERE sql IS NOT NULL \
         AND name NOT LIKE 'sqlite_%' AND name NOT IN (SELECT name FROM pragma_table_list \
         WHERE schema = 'main' AND type = 'shadow') ORDER BY rowid",
    )
    .load(&mut scratch)?;
    Ok(objects
        .into_iter()
        .filter_map(|object| object.sql)
        .collect())
}

/// The keywords before the object's name in each `CREATE` statement SQLite
/// keeps, which normalizes their spacing and drops `IF NOT EXISTS`.
const TIER_OBJECT_KEYWORDS: [&str; 6] = [
    "CREATE TABLE",
    "CREATE VIRTUAL TABLE",
    "CREATE INDEX",
    "CREATE UNIQUE INDEX",
    "CREATE TRIGGER",
    "CREATE VIEW",
];

/// `statement` with the object name starting at `pos` placed in the local
/// tier schema, or `None` when no name starts there.
fn in_tier_schema(statement: &str, pos: usize) -> Option<String> {
    let name = object_path_range(statement, skip_ws(statement, pos))?;
    let qualified = format!("{LOCAL_SCHEMA}.{}", &statement[name.clone()]);
    Some(replace_range(statement, name, &qualified))
}

/// Requalify one object's `CREATE` statement, as [`tier_objects`] reads it,
/// into the local tier schema, so the tier lands in the attached database
/// instead of `main`. A trigger or an index names its table bare, and SQLite
/// resolves a bare name in a trigger body or a view in the object's own
/// database.
fn qualify_tier_statement(statement: &str) -> String {
    TIER_OBJECT_KEYWORDS
        .iter()
        .find_map(|keyword| after_keyword(statement, keyword))
        .and_then(|pos| in_tier_schema(statement, pos))
        .expect("SQLite keeps an object's CREATE statement as one of these keywords and its name")
}

/// The tier's deferred checks, a query of the queue its triggers fill and
/// each statement a `DELETE` from it, named into the local tier schema, since
/// the replica may hold a queue of the same name.
fn qualify_tier_checks(checks: &DeferredChecks) -> Result<DeferredChecks, ClientError> {
    let placed = |statement: &str, keyword: &str| {
        after_keyword(statement, keyword)
            .and_then(|pos| in_tier_schema(statement, pos))
            .ok_or_else(|| {
                ClientError::Session(format!(
                    "the local tier runs a statement before its commit that connetto cannot \
                     place in the tier: {statement}"
                ))
            })
    };
    let statements = checks
        .statements()
        .split(';')
        .map(str::trim)
        .filter(|statement| !statement.is_empty())
        .map(|statement| Ok(placed(statement, "DELETE FROM")? + ";"))
        .collect::<Result<Vec<_>, ClientError>>()?;
    Ok(DeferredChecks::new(
        placed(checks.pending(), "SELECT 1 FROM")?,
        statements.join("\n"),
    ))
}

/// A one-column existence probe, for asking whether a row is still covered.
#[derive(diesel::QueryableByName)]
struct Present {
    #[diesel(sql_type = diesel::sql_types::Integer)]
    #[expect(
        dead_code,
        reason = "diesel reads the column through QueryableByName and no Rust code names the field"
    )]
    present: i32,
}

/// The primary-key column positions of `table`, in key order.
fn pk_ordinals(table: &TableSchema<String>) -> Vec<usize> {
    let mut ordinals: Vec<(usize, usize)> = (0..table.number_of_columns())
        .filter_map(|col| table.primary_key_index(col).map(|pos| (pos, col)))
        .collect();
    ordinals.sort_unstable();
    ordinals.into_iter().map(|(_, col)| col).collect()
}

/// The replica's own column names for `table`, in ordinal order.
fn replica_columns(db: &mut SqliteConnection, table: &str) -> Result<Vec<String>, ClientError> {
    #[derive(diesel::QueryableByName)]
    struct Column {
        #[diesel(sql_type = diesel::sql_types::Text)]
        name: String,
    }
    let quoted = table.replace('\'', "''");
    let rows: Vec<Column> = diesel::sql_query(format!(
        "SELECT name FROM pragma_table_info('{quoted}') ORDER BY cid"
    ))
    .load(db)?;
    Ok(rows.into_iter().map(|row| row.name).collect())
}

/// The rows `changesets` touch, as per-table primary-key match clauses keyed
/// by the lowercased physical table, the shape eviction spares.
fn spare_clauses<'c>(
    db: &mut SqliteConnection,
    changesets: impl IntoIterator<Item = &'c [u8]>,
) -> Result<HashMap<String, Vec<String>>, ClientError> {
    let mut spare: HashMap<String, Vec<String>> = HashMap::new();
    for changeset in changesets {
        let ParsedDiffSet::Changeset(diff) = ParsedDiffSet::parse(changeset)
            .map_err(|err| ClientError::Apply(format!("parsing a pending changeset: {err:?}")))?
        else {
            continue;
        };
        for op in diff.iter() {
            let table = op.table();
            let physical = table.name().to_lowercase();
            let columns = replica_columns(db, &physical)?;
            let ordinals = pk_ordinals(table);
            let pk = op.primary_key();
            let mut wheres = Vec::with_capacity(ordinals.len());
            let mut complete = !ordinals.is_empty();
            for (position, value) in ordinals.into_iter().zip(&pk) {
                let Some(column) = columns.get(position) else {
                    complete = false;
                    break;
                };
                wheres.push(format!(
                    "{} IS {}",
                    quote_ident(column),
                    crate::live::bind_literal_of(value)?
                ));
            }
            if complete {
                spare
                    .entry(physical)
                    .or_default()
                    .push(format!("({})", wheres.join(" AND ")));
            }
        }
    }
    Ok(spare)
}

/// The match clauses of the rows `writers`' pending entries, the held
/// derived captures and the outbox keep, as
/// [`ConnettoConnection::pending_spare`] reads them.
fn spare_rows(
    db: &mut SqliteConnection,
    shared: &HashSet<String>,
    writers: &BTreeMap<WriterRef, WriterQueue>,
) -> Result<HashMap<String, Vec<String>>, ClientError> {
    let derived = derived::all_changesets(db)?;
    let pending = writers
        .values()
        .flat_map(|queue| queue.pending.values())
        .map(|entry| entry.changeset.as_slice());
    let mut spare = spare_clauses(db, pending.chain(derived.iter().map(Vec::as_slice)))?;
    merge_clauses(&mut spare, outbox::spare_clauses(db, shared)?);
    Ok(spare)
}

/// Add `from`'s clauses to `into`'s, table by table, each clause once.
fn merge_clauses(into: &mut HashMap<String, Vec<String>>, from: HashMap<String, Vec<String>>) {
    for (table, clauses) in from {
        let kept = into.entry(table).or_default();
        for clause in clauses {
            if !kept.contains(&clause) {
                kept.push(clause);
            }
        }
    }
}

/// The deferred checks of every database a transaction on the replica
/// commits, none when the build declares no deferred constraint trigger.
#[derive(Clone, Debug, Default)]
pub struct CommitChecks(Arc<[DeferredChecks]>);

impl CommitChecks {
    /// Run the checks the open transaction queued, as PostgreSQL runs them at
    /// its commit. A database whose queue is empty skips its statements,
    /// whose preparation compiles every check it declares.
    ///
    /// # Errors
    ///
    /// The first violated check's own message.
    pub fn run(&self, db: &mut SqliteConnection) -> diesel::QueryResult<()> {
        use diesel::OptionalExtension as _;

        for checks in self.0.iter() {
            let queued = diesel::dsl::sql::<diesel::sql_types::Integer>(checks.pending())
                .get_result::<i32>(db)
                .optional()?;
            if queued.is_some() {
                db.batch_execute(checks.statements())?;
            }
        }
        Ok(())
    }

    /// The same checks followed by `added`.
    fn with(&self, added: DeferredChecks) -> Self {
        Self(self.0.iter().cloned().chain([added]).collect())
    }
}

/// Run `f`, which may write the shared store, in one transaction, a savepoint
/// when one is already open.
///
/// It opens `BEGIN IMMEDIATE` when `config` shares tables, so it waits for
/// another identity's writer. SQLite never waits for a transaction that read
/// the store before its first write there, and fails it with `database is
/// locked`. What `f` reads of the other identities stays as read until it
/// commits (R11).
fn store_transaction<T, E>(
    db: &mut SqliteConnection,
    config: &ClientConfig,
    f: impl FnOnce(&mut SqliteConnection) -> Result<T, E>,
) -> Result<T, E>
where
    E: From<diesel::result::Error>,
{
    let open = AnsiTransactionManager::transaction_manager_status_mut(db)
        .transaction_depth()?
        .is_some();
    if open || config.shared_tables.is_empty() {
        db.transaction(f)
    } else {
        db.immediate_transaction(f)
    }
}

mod cursor_metadata {
    diesel::table! {
        _connetto_meta (id) {
            id -> Integer,
            cursor -> Binary,
            cursor_subjects -> Nullable<Binary>,
            verified_email -> Nullable<Text>,
        }
    }
}

use cursor_metadata::_connetto_meta;

/// Persist coverage with the cursor only after its data has been applied.
fn persist_cursor_and_subjects(
    db: &mut SqliteConnection,
    cursor: &Cursor,
    subjects: Option<&[ShareLinkKey]>,
) -> Result<(), ClientError> {
    let cursor = cursor.as_bytes();
    let subjects = subjects
        .map(|subjects| serde_json::to_vec(subjects).expect("compact JSON of subject names"));
    diesel::insert_into(_connetto_meta::table)
        .values((
            _connetto_meta::id.eq(1),
            _connetto_meta::cursor.eq(cursor),
            _connetto_meta::cursor_subjects.eq(subjects.as_deref()),
        ))
        .on_conflict(_connetto_meta::id)
        .do_update()
        .set((
            _connetto_meta::cursor.eq(cursor),
            _connetto_meta::cursor_subjects.eq(subjects.as_deref()),
        ))
        .execute(db)
        .map_err(|_| ClientError::Protocol("durable cursor write".into()))?;
    Ok(())
}

/// Keep `email` as the verified email the replica answers, leaving the cursor
/// a row already holds and an empty cursor, which reads as none, otherwise.
fn persist_verified_email(db: &mut SqliteConnection, email: &str) -> Result<(), ClientError> {
    diesel::insert_into(_connetto_meta::table)
        .values((
            _connetto_meta::id.eq(1),
            _connetto_meta::cursor.eq(&[][..]),
            _connetto_meta::verified_email.eq(email),
        ))
        .on_conflict(_connetto_meta::id)
        .do_update()
        .set(_connetto_meta::verified_email.eq(email))
        .execute(db)
        .map_err(|_| ClientError::Protocol("durable verified email write".into()))?;
    Ok(())
}

/// The verified email the replica keeps, `None` when no login named one.
fn load_verified_email(db: &mut SqliteConnection) -> Result<Option<String>, ClientError> {
    use diesel::OptionalExtension as _;
    _connetto_meta::table
        .find(1)
        .select(_connetto_meta::verified_email)
        .first::<Option<String>>(db)
        .optional()
        .map(Option::flatten)
        .map_err(|_| ClientError::Protocol("durable verified email read".into()))
}

/// The cursor the server had when the last applied patch arrived, with the
/// coverage that was applied at that cursor, or `None` before the first
/// applied patch.
fn load_cursor_and_subjects(
    db: &mut SqliteConnection,
) -> Option<(Cursor, Option<Vec<ShareLinkKey>>)> {
    let (bytes, subjects) = _connetto_meta::table
        .find(1)
        .select((_connetto_meta::cursor, _connetto_meta::cursor_subjects))
        .first::<(Vec<u8>, Option<Vec<u8>>)>(&mut *db)
        .ok()?;
    let subjects = subjects.and_then(|subjects| serde_json::from_slice(&subjects).ok());
    Some((Cursor::new(bytes), subjects)).filter(|(cursor, _)| !cursor.is_empty())
}

/// The client sequence as the storage integer.
fn seq_storage(seq: u64) -> Result<i64, ClientError> {
    i64::try_from(seq).map_err(|_| ClientError::Session("sequence overflows storage".to_owned()))
}

/// A number writer's identity before the server issues a number, so a write
/// made before the first handshake stays queued under a name the server can
/// never grant, and no connection ever presents it.
const UNISSUED_NUMBER: u64 = 0;

/// The writer a write awaiting its number is queued under.
const fn unissued() -> WriterRef {
    WriterRef::Number(UNISSUED_NUMBER)
}

/// A writer the server could have settled under, so it owes a retirement and
/// its entries carry its provenance. The unissued identity is not one.
fn is_real_writer(writer: &WriterRef) -> bool {
    !matches!(writer, WriterRef::Number(number) if *number == UNISSUED_NUMBER)
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// A writer's storage identity, the replica's own spelling of the wire name.
fn writer_id(writer: &WriterRef) -> String {
    const HEX: [u8; 16] = *b"0123456789abcdef";
    match writer {
        WriterRef::Number(number) => format!("number:{number}"),
        WriterRef::Device(id) => {
            let mut out = String::with_capacity(9 + id.len() * 2);
            out.push_str("device:");
            for byte in id {
                out.push(char::from(HEX[(byte >> 4) as usize]));
                out.push(char::from(HEX[(byte & 0xf) as usize]));
            }
            out
        }
    }
}

/// Parse a storage identity the previous run wrote.
fn writer_from_id(id: &str) -> Option<WriterRef> {
    let (kind, rest) = id.split_once(':')?;
    match kind {
        "number" => Some(WriterRef::Number(rest.parse().ok()?)),
        "device" if rest.len() == 64 => {
            let bytes = (0..32)
                .map(|i| {
                    let hi = hex_digit(rest.as_bytes()[i * 2])?;
                    let lo = hex_digit(rest.as_bytes()[i * 2 + 1])?;
                    Some(hi * 16 + lo)
                })
                .collect::<Option<Vec<u8>>>()?;
            Some(WriterRef::Device(bytes.try_into().ok()?))
        }
        _ => None,
    }
}

#[derive(Clone, Copy)]
struct LocalEffects<'changeset> {
    derived: &'changeset [u8],
    overlay: &'changeset [u8],
    local_changeset: Option<&'changeset [u8]>,
}

/// One queued write of one writer.
#[derive(Debug, Clone)]
struct PendingEntry {
    /// The captured changeset, the physical table names a rollback applies,
    /// or the wire names when an older major captured it (R31).
    changeset: Vec<u8>,
    /// This entry's chain hash, over the logical upload bytes and every
    /// entry queued before it.
    hash: [u8; 32],
    /// The replica-wide order the entry was queued in, ahead of every writer
    /// sequence, so a restart and a reapply replay it where it was made.
    position: u64,
    /// The writer and sequence this entry was first written under, set when
    /// the entry was imported or carried to a fresh writer.
    provenance: Option<Provenance>,
    /// The application schema major the entry was captured under, which
    /// alone can apply it (R31).
    major: Option<Major>,
}

impl PendingEntry {
    /// The entry as the bookkeeping stores it, borrowing its bytes.
    fn record(&self) -> EntryRecord<'_> {
        EntryRecord {
            changeset: &self.changeset,
            hash: self.hash,
            position: self.position,
            provenance: self.provenance,
            major: self.major,
        }
    }
}

/// One queued entry's stored fields, the changeset borrowed.
struct EntryRecord<'a> {
    changeset: &'a [u8],
    hash: [u8; 32],
    position: u64,
    provenance: Option<Provenance>,
    major: Option<Major>,
}

/// Whether a carried tail names the writer it leaves (R70 decision 21).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Carry {
    /// The writer's settled record stands on the server, so each entry names
    /// it and is answered from it.
    Named,
    /// A restore rewound the writer, so nothing past the restored frontier
    /// exists to name and the entries travel as fresh writes.
    Abandoned,
}

/// How a writer's tail travels once the server refuses the writer. A retired
/// writer's record stands, so its entries name it, and a number the server no
/// longer holds can only be a restore, so its entries name nothing past it
/// (R70 decision 21).
fn carry_after(reason: &FatalErrorReason) -> Carry {
    if matches!(reason, FatalErrorReason::WriterUnknown) {
        Carry::Abandoned
    } else {
        Carry::Named
    }
}

struct CarriedEntry {
    source: WriterRef,
    original_seq: u64,
    position: u64,
    seq: u64,
    hash: [u8; 32],
    /// The provenance the entry carries to its new writer.
    provenance: Option<Provenance>,
}

/// A queued entry on its way out: its sequence, its changeset and its
/// provenance.
type QueuedSend = (u64, Vec<u8>, Option<Provenance>);

/// One writer's queue, the client half of the (writer, sequence) identity.
#[derive(Debug, Clone)]
struct WriterQueue {
    /// The sequence a new entry of this writer takes.
    next_seq: u64,
    /// The chain head, the last queued entry's hash or the genesis.
    head: [u8; 32],
    /// The secret a number writer was issued under, presented with its
    /// number (R70 decision 22), absent for a device writer, the unissued
    /// queue and a number this replica holds no secret for.
    secret: Option<WriterSecret>,
    /// The queued entries, in sequence order.
    pending: BTreeMap<u64, PendingEntry>,
    /// The highest sequence of this writer sent on the current transport, 0
    /// for none, so a push sends every queued entry above it and never
    /// leaves the server a gap. Held in memory only, since a new transport
    /// starts from nothing sent.
    sent_through: u64,
    /// The sequences the server deferred and this transport has not sent
    /// again yet. Held in memory only, like `sent_through`.
    deferred: BTreeSet<u64>,
}

impl WriterQueue {
    /// A queue for a writer nothing has written yet.
    fn fresh() -> Self {
        Self {
            next_seq: 1,
            head: GENESIS,
            secret: None,
            pending: BTreeMap::new(),
            sent_through: 0,
            deferred: BTreeSet::new(),
        }
    }
}

/// Record a writer's queue state, its next sequence and chain head, keeping
/// the secret its row already holds.
fn persist_writer_state(
    db: &mut SqliteConnection,
    writer: &WriterRef,
    next_seq: u64,
    head: &[u8; 32],
) -> Result<(), ClientError> {
    let id = writer_id(writer);
    let next_seq = seq_storage(next_seq)?;
    diesel::insert_into(_connetto_writers::table)
        .values((
            _connetto_writers::id.eq(&id),
            _connetto_writers::next_seq.eq(next_seq),
            _connetto_writers::head.eq(*head),
        ))
        .on_conflict(_connetto_writers::id)
        .do_update()
        .set((
            _connetto_writers::next_seq.eq(next_seq),
            _connetto_writers::head.eq(*head),
        ))
        .execute(db)?;
    Ok(())
}

/// Record the secret a number writer was issued under, on its existing row.
fn persist_writer_secret(
    db: &mut SqliteConnection,
    writer: &WriterRef,
    secret: Option<&WriterSecret>,
) -> Result<(), ClientError> {
    let id = writer_id(writer);
    diesel::update(_connetto_writers::table.filter(_connetto_writers::id.eq(&id)))
        .set(_connetto_writers::secret.eq(secret.map(WriterSecret::as_bytes)))
        .execute(db)?;
    Ok(())
}

/// Drop a writer's queue state and its records, the writer moving on.
fn drop_writer_state(db: &mut SqliteConnection, writer: &WriterRef) -> Result<(), ClientError> {
    let id = writer_id(writer);
    diesel::delete(_connetto_writers::table.filter(_connetto_writers::id.eq(&id))).execute(db)?;
    delete_writer_pending(db, writer)?;
    acked::forget(db, writer)?;
    #[cfg(feature = "peer")]
    author::forget(db, writer)?;
    Ok(())
}

/// The queue state of every writer a previous run left behind, its next
/// sequence, chain head and the secret a number was issued under, each queue
/// empty until its pending entries load.
fn load_writer_states(
    db: &mut SqliteConnection,
) -> Result<BTreeMap<WriterRef, WriterQueue>, ClientError> {
    #[derive(diesel::Queryable)]
    struct StateRow {
        id: String,
        next_seq: i64,
        head: Vec<u8>,
        secret: Option<Vec<u8>>,
    }
    let rows: Vec<StateRow> = _connetto_writers::table
        .select((
            _connetto_writers::id,
            _connetto_writers::next_seq,
            _connetto_writers::head,
            _connetto_writers::secret,
        ))
        .load(db)?;
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let queue = WriterQueue {
                next_seq: u64::try_from(row.next_seq).ok()?,
                head: row.head.try_into().ok()?,
                secret: stored_secret(row.secret),
                pending: BTreeMap::new(),
                sent_through: 0,
                deferred: BTreeSet::new(),
            };
            Some((writer_from_id(&row.id)?, queue))
        })
        .collect())
}

/// A stored writer secret, absent when the column is empty or the wrong length.
fn stored_secret(bytes: Option<Vec<u8>>) -> Option<WriterSecret> {
    let bytes: [u8; WriterSecret::LEN] = bytes?.try_into().ok()?;
    Some(WriterSecret::from_bytes(bytes))
}

/// A fresh writer secret from the platform's entropy, drawn when the
/// replica asks for a number (R70 decision 22).
fn draw_writer_secret() -> WriterSecret {
    let mut bytes = [0_u8; WriterSecret::LEN];
    bytes[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    bytes[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    WriterSecret::from_bytes(bytes)
}

/// A request for a fresh number under a freshly drawn secret.
fn issue_request() -> WriterRequest {
    WriterRequest::Issue {
        secret: Some(draw_writer_secret()),
    }
}

/// Record a queued entry durably, with its chain hash, append position,
/// provenance and capture major, so a restart can replay it where it was made.
fn persist_pending(
    db: &mut SqliteConnection,
    writer: &WriterRef,
    seq: u64,
    entry: &EntryRecord<'_>,
) -> Result<(), ClientError> {
    let (prov_writer, prov_seq, prov_secret) = match &entry.provenance {
        Some(prov) => (
            Some(writer_id(&prov.writer)),
            Some(seq_storage(prov.seq)?),
            prov.secret.as_ref().map(WriterSecret::as_bytes),
        ),
        None => (None, None, None),
    };
    let id = writer_id(writer);
    diesel::replace_into(_connetto_pending::table)
        .values((
            _connetto_pending::writer.eq(&id),
            _connetto_pending::seq.eq(seq_storage(seq)?),
            _connetto_pending::changeset.eq(entry.changeset),
            _connetto_pending::entry_hash.eq(entry.hash),
            _connetto_pending::position.eq(seq_storage(entry.position)?),
            _connetto_pending::prov_writer.eq(&prov_writer),
            _connetto_pending::prov_seq.eq(&prov_seq),
            _connetto_pending::prov_secret.eq(prov_secret),
            _connetto_pending::major.eq(entry.major.map(|major| i64::from(major.get()))),
        ))
        .execute(db)?;
    Ok(())
}

/// Retire one queued entry, acknowledged, rejected, or rolled back.
fn delete_pending(
    db: &mut SqliteConnection,
    writer: &WriterRef,
    seq: u64,
) -> Result<(), ClientError> {
    let id = writer_id(writer);
    diesel::delete(
        _connetto_pending::table
            .filter(_connetto_pending::writer.eq(&id))
            .filter(_connetto_pending::seq.eq(seq_storage(seq)?)),
    )
    .execute(db)?;
    derived::delete_local_changeset(db, &id, seq_storage(seq)?)
}

/// How one queued entry settled for good, applied or refused.
struct Settled<'a> {
    /// The refusal the server answered, absent when it applied the entry.
    refused: Option<&'a PriorRefusal>,
    /// How long the build keeps an answered entry for a restore.
    retention: Duration,
    /// The bundle hash of the build whose wire answered it (R78 decision 26).
    version: Option<&'a SchemaVersion>,
}

/// Retire one queued entry the server answered for good into the entries
/// kept for a restore (R78 decision 21), the peer build also keeping its
/// hash as the settled frontier and a refusal's cause in the device
/// writer's retraction log (R77 decision 9).
fn settle_pending(
    db: &mut SqliteConnection,
    writer: &WriterRef,
    seq: u64,
    entry: &PendingEntry,
    settled: &Settled<'_>,
) -> Result<(), ClientError> {
    delete_pending(db, writer, seq)?;
    let now = clock::now_secs(db)?;
    acked::retain(db, writer, seq, entry, settled, now)?;
    #[cfg(feature = "peer")]
    author::settle(
        db,
        writer,
        seq,
        &entry.hash,
        settled.refused.map(retract_cause).as_ref(),
    )?;
    Ok(())
}

/// The cause a peer reads from a refusal (R77 decision 9).
#[cfg(feature = "peer")]
fn retract_cause(refused: &PriorRefusal) -> connetto_core::exchange::RetractCause {
    match refused {
        PriorRefusal::Rejected(reason) => {
            connetto_core::exchange::RetractCause::Rejected(reason.clone())
        }
        PriorRefusal::Conflict { .. } => connetto_core::exchange::RetractCause::Conflict,
    }
}

/// A stored provenance, absent when its writer or sequence is missing or does
/// not parse.
fn stored_provenance(
    writer: Option<&str>,
    seq: Option<i64>,
    secret: Option<Vec<u8>>,
) -> Option<Provenance> {
    let writer = writer_from_id(writer?)?;
    let seq = u64::try_from(seq?).ok()?;
    Some(Provenance {
        writer,
        seq,
        secret: stored_secret(secret),
    })
}

/// Retire every queued entry of one writer, it moving to a fresh writer.
fn delete_writer_pending(db: &mut SqliteConnection, writer: &WriterRef) -> Result<(), ClientError> {
    let id = writer_id(writer);
    diesel::delete(_connetto_pending::table.filter(_connetto_pending::writer.eq(&id)))
        .execute(db)?;
    derived::delete_writer(db, &id)?;
    Ok(())
}

/// Re-key a writer's pending rows and queue state onto another writer, the
/// unissued number taking its issued one.
fn rekey_writer(
    db: &mut SqliteConnection,
    from: &WriterRef,
    to: &WriterRef,
) -> Result<(), ClientError> {
    let from_id = writer_id(from);
    let to_id = writer_id(to);
    diesel::update(_connetto_pending::table.filter(_connetto_pending::writer.eq(&from_id)))
        .set(_connetto_pending::writer.eq(&to_id))
        .execute(db)?;
    derived::rekey(db, &from_id, &to_id)?;
    diesel::update(_connetto_writers::table.filter(_connetto_writers::id.eq(&from_id)))
        .set(_connetto_writers::id.eq(&to_id))
        .execute(db)?;
    Ok(())
}

/// A queued entry as the bookkeeping stores it, sequence, changeset, chain
/// hash, append position, provenance and capture major.
struct LoadedEntry {
    seq: u64,
    changeset: Vec<u8>,
    hash: [u8; 32],
    position: u64,
    provenance: Option<Provenance>,
    major: Option<Major>,
}

/// Every queued entry a previous run left, per writer in writer then
/// sequence order.
fn load_pending(
    db: &mut SqliteConnection,
) -> Result<BTreeMap<WriterRef, Vec<LoadedEntry>>, ClientError> {
    #[derive(diesel::Queryable)]
    struct PendingRow {
        writer: String,
        seq: i64,
        changeset: Vec<u8>,
        entry_hash: Vec<u8>,
        position: i64,
        prov_writer: Option<String>,
        prov_seq: Option<i64>,
        prov_secret: Option<Vec<u8>>,
        major: Option<i64>,
    }
    let rows: Vec<PendingRow> = _connetto_pending::table
        .select((
            _connetto_pending::writer,
            _connetto_pending::seq,
            _connetto_pending::changeset,
            _connetto_pending::entry_hash,
            _connetto_pending::position,
            _connetto_pending::prov_writer,
            _connetto_pending::prov_seq,
            _connetto_pending::prov_secret,
            _connetto_pending::major,
        ))
        .order((
            _connetto_pending::writer.asc(),
            _connetto_pending::seq.asc(),
        ))
        .load(db)?;
    let mut queues = BTreeMap::new();
    for row in rows {
        let Some(writer) = writer_from_id(&row.writer) else {
            continue;
        };
        let Ok(seq) = u64::try_from(row.seq) else {
            continue;
        };
        let Ok(hash) = row.entry_hash.try_into() else {
            continue;
        };
        let Ok(position) = u64::try_from(row.position) else {
            continue;
        };
        let provenance =
            stored_provenance(row.prov_writer.as_deref(), row.prov_seq, row.prov_secret);
        let major = row
            .major
            .and_then(|major| u32::try_from(major).ok())
            .and_then(Major::new);
        queues
            .entry(writer)
            .or_insert_with(Vec::new)
            .push(LoadedEntry {
                seq,
                changeset: row.changeset,
                hash,
                position,
                provenance,
                major,
            });
    }
    Ok(queues)
}

/// Queued writes read from a closed account's replica.
#[derive(Debug, Default)]
pub struct StoredReplicaWork {
    /// Writes the server has not acknowledged.
    pub unsynced: Vec<UnsyncedWrite>,
    /// Their changesets ordered newest first for rollback.
    pub changesets: Vec<Vec<u8>>,
}

/// Read queued writes without installing a schema or attaching shared storage.
///
/// The caller opens and unlocks the account replica before calling this.
///
/// # Errors
///
/// [`ClientError`] when the pending queue cannot be read.
pub fn stored_replica_work(
    connection: &mut SqliteConnection,
) -> Result<StoredReplicaWork, ClientError> {
    let queued = load_pending(connection)?;
    let mut unsynced = Vec::new();
    let mut changesets = Vec::new();
    for (writer, entries) in queued {
        for entry in entries {
            unsynced.push(UnsyncedWrite {
                writer,
                seq: entry.seq,
                major: entry.major,
            });
            changesets.push((entry.position, entry.changeset));
        }
    }
    changesets.sort_unstable_by_key(|(position, _)| core::cmp::Reverse(*position));
    Ok(StoredReplicaWork {
        unsynced,
        changesets: changesets
            .into_iter()
            .map(|(_, changeset)| changeset)
            .collect(),
    })
}

/// Remember a writer to retire on the next connection, with the secret a
/// number writer was issued under.
fn persist_retire(
    db: &mut SqliteConnection,
    writer: &WriterRef,
    secret: Option<&WriterSecret>,
) -> Result<(), ClientError> {
    let id = writer_id(writer);
    diesel::insert_into(_connetto_retire::table)
        .values((
            _connetto_retire::writer.eq(&id),
            _connetto_retire::secret.eq(secret.map(WriterSecret::as_bytes)),
        ))
        .on_conflict_do_nothing()
        .execute(db)?;
    Ok(())
}

/// The writers owed a retirement with their secrets, in writer order.
fn load_retires(
    db: &mut SqliteConnection,
) -> Result<Vec<(WriterRef, Option<WriterSecret>)>, ClientError> {
    let rows: Vec<(String, Option<Vec<u8>>)> = _connetto_retire::table
        .select((_connetto_retire::writer, _connetto_retire::secret))
        .order(_connetto_retire::writer.asc())
        .load(db)?;
    Ok(rows
        .into_iter()
        .filter_map(|(writer, secret)| Some((writer_from_id(&writer)?, stored_secret(secret))))
        .collect())
}

/// Drop a writer's retirement obligation, its answer arrived.
fn clear_retire(db: &mut SqliteConnection, writer: &WriterRef) -> Result<(), ClientError> {
    let id = writer_id(writer);
    diesel::delete(_connetto_retire::table.filter(_connetto_retire::writer.eq(&id))).execute(db)?;
    Ok(())
}

/// Durably exclude a retired device key from writer selection, so a
/// certificate the enrolment task has not yet cleared cannot take new writes
/// and a fresh one cannot reactivate the retired writer.
#[cfg(feature = "device-identity")]
fn persist_retired_key(db: &mut SqliteConnection, key_id: [u8; 32]) -> Result<(), ClientError> {
    diesel::insert_into(_connetto_retired_keys::table)
        .values(_connetto_retired_keys::key_id.eq(key_id))
        .on_conflict_do_nothing()
        .execute(db)?;
    Ok(())
}

/// The device keys a completed retirement excluded, in key order.
#[cfg(feature = "device-identity")]
fn load_retired_keys(db: &mut SqliteConnection) -> Result<HashSet<[u8; 32]>, ClientError> {
    let rows: Vec<Vec<u8>> = _connetto_retired_keys::table
        .select(_connetto_retired_keys::key_id)
        .load(db)?;
    Ok(rows
        .into_iter()
        .filter_map(|key| key.try_into().ok())
        .collect())
}

/// Every writer queue a previous run left, beside the position the next
/// queued entry takes: the highest durable position plus one, restarting at
/// one when no entry stands, settled history not ordered by the counter.
fn load_writer_queues(
    db: &mut SqliteConnection,
) -> Result<(BTreeMap<WriterRef, WriterQueue>, u64), ClientError> {
    let mut queues = load_writer_states(db)?;
    let pending = load_pending(db)?;
    for (writer, entries) in pending {
        let queue = queues.entry(writer).or_insert_with(WriterQueue::fresh);
        let mut last_hash: Option<[u8; 32]> = None;
        for entry in entries {
            last_hash = Some(entry.hash);
            queue.pending.insert(
                entry.seq,
                PendingEntry {
                    changeset: entry.changeset,
                    hash: entry.hash,
                    position: entry.position,
                    provenance: entry.provenance,
                    major: entry.major,
                },
            );
        }
        if let Some(last) = last_hash {
            queue.head = last;
            if let Some(max_seq) = queue.pending.keys().next_back() {
                queue.next_seq = queue.next_seq.max(max_seq + 1);
            }
        }
    }
    let derived_position: Option<i64> = derived::_connetto_derived::table
        .select(diesel::dsl::max(derived::_connetto_derived::position))
        .first(db)?;
    let derived_position = derived_position
        .map(u64::try_from)
        .transpose()
        .map_err(|error| ClientError::Protocol(error.to_string()))?;
    let next_position = queues
        .values()
        .flat_map(|queue| queue.pending.values())
        .map(|entry| entry.position)
        .chain(derived_position)
        .max()
        .map_or(1, |position| position + 1);
    Ok((queues, next_position))
}

/// What a completed handshake told the client.
struct HandshakeOk {
    connection_id: String,
    session_handle: String,
    resume_token: String,
    writer: Option<WriterGrant>,
    schema_version: Option<SchemaVersion>,
    sunset_at_secs: Option<u64>,
    push: bool,
    durable: bool,
    /// Whether the deployment accepts courier ranges (R78 decision 1).
    #[cfg(feature = "peer")]
    courier: bool,
    #[cfg(feature = "device-identity")]
    challenge: Option<[u8; 32]>,
}

/// The handshake exchange's inputs, the transport alone apart.
struct HandshakeInput<'a> {
    config: &'a ClientConfig,
    token_source: Option<&'a AccessTokenSource>,
    resume: Option<&'a Cursor>,
    resume_token: Option<&'a str>,
    writer: WriterRequest,
    settled_through: Option<u64>,
    /// The replica's clock, used to drop a share key whose expiry passed.
    now: i64,
    /// The coverage last applied at the resume cursor, presented with it.
    cursor_subjects: Option<&'a [ShareLinkKey]>,
    completed_memberships: Vec<String>,
    resume_cursors: Vec<SubscriptionCursor>,
}

fn live_share_grants(config: &ClientConfig, now: i64) -> impl Iterator<Item = &Grant> {
    config
        .links
        .iter()
        .flat_map(LinkSource::grants)
        .filter(move |grant| !grant_expiry::has_expired(grant, now))
}

/// Collect the login and unexpired share grants for a handshake.
async fn presented_grants(
    config: &ClientConfig,
    token_source: Option<&AccessTokenSource>,
    now: i64,
) -> Result<Vec<Grant>, ClientError> {
    let mut grants = Vec::with_capacity(
        1 + config
            .links
            .as_ref()
            .map_or(0, |subjects| subjects.set.keys.len()),
    );
    match token_source {
        Some(source) => grants.push(Grant::new(source.token().await?)),
        None => grants.extend(config.login.clone()),
    }
    // A dead share key can only draw a refusal, and the refusal is the one
    // honest source of the signal R36 counts, so it is worth not sending. The
    // login grant is not filtered: its refresh is `token_source`'s job, and a
    // client with no fresh token still has to present what it has and be told.
    grants.extend(live_share_grants(config, now).cloned());
    Ok(grants)
}

/// The typed client error a peer's refusal names, shared by the first
/// handshake and the recovery driver, so a refusal that ends the pump ends
/// it with the same words a fresh open would have used.
fn refusal_error(reason: &FatalErrorReason) -> ClientError {
    match reason {
        FatalErrorReason::MajorMismatch { server, client } => match client {
            Some(client) if client > server => ClientError::ServerBehind {
                client: *client,
                server: *server,
            },
            client => ClientError::UpdateRequired {
                client: *client,
                server: *server,
            },
        },
        // The sunset retires the major this build speaks, so the update is
        // the only remedy (R107).
        FatalErrorReason::Sunset { server, client, .. } => ClientError::UpdateRequired {
            client: *client,
            server: *server,
        },
        reason => ClientError::Refused {
            reason: reason.clone(),
        },
    }
}

/// Run the opening handshake and read the ack, shared by the first connect
/// and every resume.
async fn exchange_handshake<T>(
    transport: &mut T,
    input: HandshakeInput<'_>,
) -> Result<HandshakeOk, ClientError>
where
    T: Transport,
    T::Error: core::fmt::Display,
{
    let HandshakeInput {
        config,
        token_source,
        resume,
        resume_token,
        writer,
        settled_through,
        now,
        cursor_subjects,
        completed_memberships,
        resume_cursors,
    } = input;
    let grants = presented_grants(config, token_source, now).await?;
    let mut handshake = Handshake::new(PROTOCOL_VERSION, config.client_id.clone())
        .with_grants(grants)
        .with_writer(writer)
        .with_resume_cursors(resume_cursors);
    if let Some(seq) = settled_through {
        handshake = handshake.with_settled_through(seq);
    }
    if let Some(major) = config.schema_major {
        handshake = handshake.with_major(major);
    }
    if let Some(cursor) = resume {
        handshake = handshake.with_cursor(cursor.clone());
        handshake.completed_memberships = completed_memberships;
        if let Some(subjects) = cursor_subjects {
            handshake = handshake.with_cursor_subjects(subjects.iter().copied());
        }
    }
    // The credential proving the previous run's handle is this caller's. The
    // server refuses one it did not sign, and an identified run takes its
    // handle from the login grant instead.
    if let Some(token) = resume_token {
        handshake = handshake.with_resume_token(token.to_owned());
    }
    transport
        .send_control(ControlMessage::Handshake(handshake))
        .await
        .map_err(|e| ClientError::Transport(e.to_string()))?;
    // The server opens every connection with a challenge (R91) the handshake answers nothing with.
    #[cfg(feature = "device-identity")]
    let mut challenge: Option<[u8; 32]> = None;
    // The bound runs from the Handshake send to the ack, so a frozen server
    // cannot hold a dial open.
    let bound = Moment::now(&SystemClock).after(config.tuning.answer_within());
    let frame = match bounded_recv(transport, bound).await? {
        Some(IncomingFrame::Control(ControlMessage::Challenge(challenge_frame))) => {
            #[cfg(feature = "device-identity")]
            {
                challenge = Some(challenge_frame.nonce);
            }
            #[cfg(not(feature = "device-identity"))]
            {
                let _ = challenge_frame;
            }
            bounded_recv(transport, bound).await?
        }
        other => other,
    };
    match frame {
        Some(IncomingFrame::Control(ControlMessage::HandshakeAck(ack))) => {
            // Server-gated staleness detection: when the server advertises a
            // schema version, the client must declare the same one. A client
            // that declares none is stale against a versioned server, so a
            // build that forgot to bake its version fails loudly instead of
            // mis-parsing. A server that declares none opts out and skips the
            // check. This runs before any pending replay, so a stale build
            // never pushes old-schema changesets to a new-schema server.
            match ack.schema_version.as_ref() {
                Some(server) if config.schema_version.as_ref() != Some(server) => {
                    return Err(ClientError::SchemaOutdated {
                        client: config.schema_version.clone(),
                        server: server.clone(),
                    });
                }
                _ => {}
            }
            Ok(HandshakeOk {
                connection_id: ack.connection_id,
                session_handle: ack.session_token,
                resume_token: ack.resume_token,
                writer: ack.writer,
                schema_version: ack.schema_version,
                sunset_at_secs: ack.sunset_at_secs,
                push: ack.push,
                durable: ack.durable,
                #[cfg(feature = "peer")]
                courier: ack.courier,
                #[cfg(feature = "device-identity")]
                challenge,
            })
        }
        Some(IncomingFrame::Control(ControlMessage::FatalError(fatal))) => {
            Err(refusal_error(&fatal.reason))
        }
        Some(_) => Err(ClientError::Protocol("expected handshake ack".into())),
        None => Err(ClientError::Protocol("connection closed before ack".into())),
    }
}

/// Read one frame under the handshake's answer bound, in real elapsed time.
///
/// A frame that arrives first wins, and a bound that fires late from a
/// throttled timer only errors when the real clock says the bound is past.
async fn bounded_recv<T>(
    transport: &mut T,
    bound: Moment,
) -> Result<Option<IncomingFrame>, ClientError>
where
    T: Transport,
    T::Error: core::fmt::Display,
{
    let recv = transport.recv();
    tokio::pin!(recv);
    loop {
        let remaining = Moment::now(&SystemClock).until(bound);
        if remaining.is_zero() {
            return Err(ClientError::HandshakeUnanswered);
        }
        tokio::select! {
            biased;
            frame = &mut recv => {
                return frame
                    .map_err(|e| ClientError::Transport(e.to_string()));
            }
            () = timer_wait(remaining) => {}
        }
    }
}

/// The platform wait, raced by the handshake receive against its bound and
/// slept by a build's default backoff and keepalive timers.
#[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
async fn timer_wait(remaining: Duration) {
    tokio::time::sleep(remaining).await;
}

/// The browser's wait, a `setTimeout` that fires a channel polled beside the
/// receive. The closure lives beside the receiver, so it stays valid until
/// the wait ends either way, and dropping the future invalidates it.
#[cfg(all(target_family = "wasm", target_os = "unknown"))]
async fn timer_wait(remaining: Duration) {
    use js_sys::wasm_bindgen::JsCast;

    use js_sys::wasm_bindgen::JsValue;
    use js_sys::wasm_bindgen::closure::Closure;
    let (tx, rx) = tokio::sync::oneshot::channel();
    // Browser timers use a signed 32-bit millisecond delay.
    let ms = f64::from(i32::try_from(remaining.as_millis()).unwrap_or(i32::MAX));
    // The sender sits in a shared cell so the callback stays `Fn` (it takes
    // the sender at most once) and the fallback below can still settle a
    // page with no `setTimeout`.
    let sender = std::rc::Rc::new(core::cell::RefCell::new(Some(tx)));
    let callback_sender = std::rc::Rc::clone(&sender);
    // The Function owns the callback and lives across the await, so the timer
    // fires into a live closure, and an abandoned wait detaches it and the
    // pending timer resolves into a no-op.
    let callback: js_sys::Function<fn() -> JsValue> =
        js_sys::Function::from_closure(Closure::<dyn Fn() -> JsValue>::new(move || {
            if let Some(tx) = callback_sender.take() {
                let _ = tx.send(());
            }
            JsValue::UNDEFINED
        }));
    let scheduled = {
        let global = js_sys::global();
        js_sys::Reflect::get(&global, &JsValue::from_str("setTimeout"))
            .ok()
            .and_then(|f| f.dyn_into::<js_sys::Function>().ok())
            .is_some_and(|set_timeout| {
                set_timeout
                    .call2(&global, &JsValue::from(&callback), &JsValue::from_f64(ms))
                    .is_ok()
            })
    };
    if !scheduled && let Some(tx) = sender.take() {
        let _ = tx.send(());
    }
    let _ = rx.await;
}

/// Install an update hook recording the name of every table whose rows change on
/// `conn` into the shared `changed` set. Feeds the reactivity signal that tells
/// the app which tables to re-query.
///
/// The same hook maintains the residual measure (R60 decision 4): while
/// `counting` is set, which is exactly while a server patch is being applied,
/// each changed row of an application table adds one to its table's entry in
/// `staging`. `apply_patch` merges staging into `applied_rows` only after the
/// transaction commits, so a rolled-back apply leaves no phantom counts.
/// One atomic load and one map bump per row, the O(1) the decision asked for.
///
/// A change to a table in `outbox_tables` raises `unsynced_moved`, since the
/// unsynced snapshot reads those tables and the live refresh never sees them.
fn install_change_tracker(
    conn: &mut SqliteConnection,
    changed: &Arc<Mutex<TablesBySchema>>,
    staging: &Arc<Mutex<HashMap<String, u64>>>,
    counting: &Arc<AtomicBool>,
    unsynced_moved: &Arc<AtomicBool>,
    outbox_tables: Vec<&'static str>,
) {
    let sink = Arc::clone(changed);
    let rows = Arc::clone(staging);
    let gate = Arc::clone(counting);
    let moved = Arc::clone(unsynced_moved);
    conn.on_update(
        SqliteUpdateRouter::new().on_any(SqliteChangeOps::ALL, move |event| {
            if let Ok(mut tables) = sink.lock() {
                if let Some(names) = tables.get_mut(event.db_name) {
                    names.insert(event.table_name.to_owned());
                } else {
                    tables.insert(
                        event.db_name.to_owned(),
                        HashSet::from([event.table_name.to_owned()]),
                    );
                }
            }
            if outbox_tables.contains(&event.table_name) {
                moved.store(true, Ordering::Relaxed);
            }
            if gate.load(Ordering::Relaxed)
                && !is_internal_table(event.table_name)
                && let Ok(mut counts) = rows.lock()
            {
                *counts.entry(event.table_name.to_owned()).or_insert(0) += 1;
            }
        }),
    );
}

/// What a dropped transport does not touch: the run the server attributed this
/// caller's work to.
///
/// Separate from [`Wire`] because these three deliberately outlive a socket.
/// The handle survives a reconnect by design, and the resume credential exists
/// precisely to be presented again so the run continues rather than starting
/// over, so emptying them when a transport dies would silently turn every
/// reconnect into a new session.
struct Run {
    /// The durable handle of this run, in the clear, for the application to
    /// read: a synced row written before anybody signed in is attributed to it.
    session_handle: String,
    /// The credential proving that handle is this caller's, presented again on
    /// every later attach so the run's operational state (its per-subscription
    /// cursors and pending buffer) continues rather than starting over. A
    /// bearer secret, so it never goes into the replica.
    resume_token: String,
    /// The server's schema version from the handshake ack, kept so a relay can
    /// forward it verbatim to its tabs and a stale build can be detected
    /// against the baked schema.
    schema_version: Option<SchemaVersion>,
}

/// The bound a share-key swap or a declaration fence waits on its answer for.
const SHARE_KEY_REQUEST_WAIT: Duration = Duration::from_secs(30);

/// The wait before a held key whose expiry second has just begun is checked
/// again.
///
/// The deadline counts on the wall clock and the check reads the replica's,
/// which can still be in the second before when the wall clock has reached
/// the expiry. The check then keeps the key, and a deadline handed out as
/// already passed would never wake a driver that already woke on it.
const SHARE_KEY_EXPIRY_RECHECK: Duration = Duration::from_millis(1);

static NEXT_SHARE_KEY_REQUEST: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(1);

/// A fresh request id for a share-key swap this connection will send.
fn share_key_request_id() -> String {
    format!(
        "share-key-{}",
        NEXT_SHARE_KEY_REQUEST.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
    )
}

/// A fresh request id for a relay tab's storage read.
fn storage_request_id() -> String {
    format!(
        "storage-{}",
        NEXT_SHARE_KEY_REQUEST.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
    )
}

/// A fresh request id for a relay tab's refusal dismissal.
fn dismiss_request_id() -> String {
    format!(
        "dismiss-{}",
        NEXT_SHARE_KEY_REQUEST.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
    )
}

/// A fresh request id for a relay tab's declaration or release.
fn declare_request_id() -> String {
    format!(
        "declare-{}",
        NEXT_SHARE_KEY_REQUEST.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
    )
}

/// A fresh request id for a relay tab's reset to its snapshot.
fn reset_request_id() -> String {
    format!(
        "reset-{}",
        NEXT_SHARE_KEY_REQUEST.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
    )
}

static NEXT_DECLARATION_FENCE: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(1);

/// A fresh declaration-fence nonce in the high-bit namespace, disjoint from
/// the nonces an application hands its own pings.
fn declaration_fence_nonce() -> u64 {
    (1u64 << 63) | NEXT_DECLARATION_FENCE.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
}

/// One membership subscription the server holds open (R27).
struct ServedMembership {
    /// The lowercased membership table it reads.
    table: String,
    /// The subscriptions it serves.
    terms: Vec<String>,
}

/// One live socket and the label the server gave it.
///
/// Present exactly while this connection can reach a server. Absent before the
/// first [`ConnettoConnection::attach`] and again the moment a transport
/// fails, which is what makes the offline half of
/// [`SyncStatus`] something the connection itself can state rather than
/// something each layer above has to infer.
struct Wire<T> {
    transport: T,
    connection_id: String,
    push: bool,
    push_attach_pending: bool,
    /// Whether the server hosts the durable engine (R101).
    durable: bool,
    /// The connection's challenge nonce, the device bind signs it.
    #[cfg(feature = "device-identity")]
    challenge: Option<[u8; 32]>,
    /// Which of the connection's handshakes attached this wire.
    #[cfg(feature = "device-identity")]
    number: ConnectionNumber,
    /// The courier notice frames a relaying connection received on this wire
    /// and has not acked, in arrival order (R78 decision 41 as amended). They
    /// go with the wire, since their ids name this connection's frames alone.
    held_notices: Vec<CourierNotice>,
}

/// An opaque handshake identity, comparable only within the same client.
#[cfg(feature = "device-identity")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionNumber(u64);

#[cfg(all(test, feature = "device-identity"))]
impl ConnectionNumber {
    /// The number `n`, for a fake link standing on its own connections.
    pub(crate) const fn new(n: u64) -> Self {
        Self(n)
    }
}

/// The bind or retirement a connection sent and has not been answered for.
#[derive(Debug, Clone)]
struct WriterTask {
    /// What was sent.
    kind: WriterTaskKind,
    /// The id this connection gave it, so the answer matches it.
    request_id: String,
    /// The monotonic deadline the answer is owed by.
    deadline: Duration,
}

/// What a [`WriterTask`] asked the server to do.
#[derive(Debug, Clone)]
enum WriterTaskKind {
    #[cfg(feature = "device-identity")]
    /// A device bind, the identity the answer binds.
    Bind {
        key_id: [u8; 32],
        signature: Vec<u8>,
    },
    /// A writer retirement, with the secret a number writer was issued under.
    Retire(WriterRef, Option<WriterSecret>),
}

/// How long a bind or retirement waits for its `WriterAnswer` before the
/// connection drops and the pump redials. R74's enrolment uses the same bound.
const WRITER_ANSWER_WAIT: Duration = Duration::from_secs(30);

/// How long a provisional ask waits for its ruling before the wait drops and
/// the next session re-asks (R77 decision 11).
#[cfg(feature = "peer")]
const PROVISIONAL_ASK_WAIT: Duration = Duration::from_secs(30);

/// One provisional ask a session sends, one manifest frame of an author's
/// sequences (R77 decision 11).
#[derive(Debug, Clone)]
#[cfg(feature = "peer")]
struct ProvisionalAsk {
    /// The author's device key.
    author: [u8; 32],
    /// The id the ruling quotes.
    request_id: String,
    /// The author's last verified signed offer, the cursor's stored bytes.
    offer: Vec<u8>,
    /// The sequences asked about, at most one manifest frame's rows.
    seqs: Vec<u64>,
    /// Whether the ask is about retained rows, whose `Pending` answers mark
    /// them candidates (R78 decision 45, R114 decision 1).
    retained: bool,
}

/// The ask sent and awaited, its id in the sent map, with the deadline its
/// ruling is owed by.
#[derive(Debug, Clone)]
#[cfg(feature = "peer")]
struct SentAsk {
    /// The id of the ask in the sent map.
    request_id: String,
    /// The monotonic deadline the ruling is owed by.
    deadline: Duration,
}

/// The session's provisional asks, the queued ones, the one sent and
/// awaited and the ones sent on this connection, held together so the
/// connection's future stays small.
#[derive(Debug, Default, Clone)]
#[cfg(feature = "peer")]
struct ProvisionalQueue {
    /// The asks queued to send, in plan order.
    pending: VecDeque<ProvisionalAsk>,
    /// The ask sent and awaited, at most one at a time.
    in_flight: Option<SentAsk>,
    /// The asks sent on this connection, keyed by request id, until the
    /// connection ends, so a pushed ruling can name one (R77 slice 11).
    sent: HashMap<String, ProvisionalAsk>,
}

#[cfg(feature = "peer")]
static NEXT_PROVISIONAL_REQUEST: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(1);

/// A fresh request id for a provisional ask this session will send.
#[cfg(feature = "peer")]
fn provisional_request_id() -> String {
    format!(
        "provisional-{}",
        NEXT_PROVISIONAL_REQUEST.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
    )
}

/// How long a courier range waits for its answer before the wait drops
/// (decision 33), the same bound a provisional ask waits under.
#[cfg(feature = "peer")]
const COURIER_RANGE_WAIT: Duration = Duration::from_secs(30);

/// The slack a courier call's own bound keeps over the range's deadline, so
/// the pump settles the lapse before the call gives up.
#[cfg(feature = "peer")]
const COURIER_CALL_SLACK: Duration = Duration::from_secs(5);

/// One major's run of the held rows one courier range rides (R78 slice 4).
#[derive(Debug)]
#[cfg(feature = "peer")]
struct PlannedRange {
    /// The major the rows were captured under.
    major: Major,
    /// The bundle hash its server was built from.
    version: Option<SchemaVersion>,
    /// The manifest rows, in sequence order.
    rows: Vec<connetto_core::exchange::ManifestRow>,
    /// The bodies of the rows holding one, in sequence order.
    bodies: Vec<(u64, Vec<u8>)>,
}

/// The author's held rows grouped by major, the ranges the call rides in
/// major order (R78 slice 4).
#[derive(Debug)]
#[cfg(feature = "peer")]
struct CourierPlan {
    /// The account the author's stored offer names.
    account: rosetta_uuid::Uuid,
    /// The bytes the ranges' offer stands.
    offer: Vec<u8>,
    /// The ranges, the older majors first, each contiguous from its first
    /// row to a gap or the manifest's bound.
    ranges: Vec<PlannedRange>,
}

/// The wire the open courier range rides (R78 decision 47).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(feature = "peer")]
enum CourierOpenWire {
    /// The connection's own wire.
    Main,
    /// The device's own drain, draining the range's major (R31).
    Drain,
    /// The wire the range's major dials, attached or owed.
    Courier,
}

/// A dial the session's courier range owes on its major's server, its backoff
/// episode and the deadline the range's answer is owed by (R78 decision 47).
#[derive(Debug)]
#[cfg(feature = "peer")]
struct CourierDrainOwed {
    /// The major the range waits for.
    major: Major,
    /// The bundle hash its server was built from.
    version: SchemaVersion,
    /// The monotonic deadline the range's answer is owed by, the backoff's
    /// lapses keeping it.
    deadline: Duration,
    /// The dial's backoff.
    dial: drain::OwedDial,
}

/// One courier range the server is answering, its deadline and the wait's
/// reply (R78 decisions 30 and 47), the open call's ranges in major order.
#[derive(Debug)]
#[cfg(feature = "peer")]
struct CourierOpen {
    /// The id the bodies and the answer quote, fresh for every range.
    request_id: String,
    /// The author's device key.
    author: [u8; 32],
    /// The sequences the call's ranges cover, for the kept report.
    seqs: Vec<u64>,
    /// The bytes the ranges' offer stands, sent beside each range.
    offer: Vec<u8>,
    /// The range riding the wire.
    range: PlannedRange,
    /// The ranges yet to ride the wire, in major order.
    next: VecDeque<PlannedRange>,
    /// The rulings the settled rows heard, across the ranges.
    report: CourierReport,
    /// The monotonic deadline the answer is owed by.
    deadline: Duration,
    /// Whether the wait dropped on the deadline, the range staying open for
    /// its late answer.
    wait_dropped: bool,
    /// The wire the open range rides.
    wire: CourierOpenWire,
    /// The courier wire's device bind the range waits on, while one is
    /// outstanding.
    #[cfg(feature = "device-identity")]
    bind: Option<String>,
    /// The wait's reply, `None` once it dropped.
    reply: Option<tokio::sync::oneshot::Sender<Result<CourierReport, CourierError>>>,
}

/// A courier range queued behind the open one, its reply `None` when the
/// caller heard [`CourierError::QueuedBehindLateAnswer`] at once.
#[derive(Debug)]
#[cfg(feature = "peer")]
struct CourierQueued {
    /// The author's device key.
    author: [u8; 32],
    /// The wait's reply, when the caller is still waiting.
    reply: Option<tokio::sync::oneshot::Sender<Result<CourierReport, CourierError>>>,
    /// The report settled so far, when the call re-queued on an advance
    /// whose next range holds for the device's bind.
    report: Option<CourierReport>,
    /// The call's whole sequences, beside the report.
    seqs: Option<Vec<u64>>,
}

/// The stance a courier range takes against the session's device bind (R78
/// decision 31 and its 2026-11-10 refinement): a range that rides the main
/// wire waits for the main bind, one that rides a wire the device certifies
/// there (the dial, its own drain) waits only for the keys, and a range the
/// session cannot certify fails at once, no frame riding.
#[cfg(feature = "peer")]
enum CourierStance {
    /// The range's wire certifies the device ahead of the range, or the
    /// device is bound: the range rides.
    Ride,
    /// The range's wire still owes the device a bind (the main bind, owed
    /// or deferring to the keys arriving, or the keys for the dial's own):
    /// the call holds in the queue.
    Hold,
    /// No bind can come this session: the call fails at once without
    /// sending, the author standing a candidate.
    Uncertified,
}

/// Why an author's courier rows wait, cleared by the next offer (decisions 7
/// and 29), a ruling taking the writer's exclusion and a session the rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(feature = "peer")]
enum CourierExclusion {
    /// The rows wait for the author's next offer, the answer having stopped
    /// at one of them (`NotCouriered` or `SequenceGap`).
    NewOffer,
    /// The rows wait for the next session, the refusal being the
    /// deployment's (`Uncertified` or `AuthorBanned`).
    NextSession,
    /// The rows wait for the author's next ruling, its writer having dropped
    /// out (`NotEnrolled`, `WriterRetired` or `Unverified`).
    NextRuling,
}

/// The session's courier ranges, the open one, the queued ones, the authors
/// whose rows wait and the candidates last raised (R78 slice 4), held
/// together so the connection's future stays small.
#[derive(Debug, Default)]
#[cfg(feature = "peer")]
struct CourierQueue {
    /// Whether the deployment's courier path is on, the attach's flag.
    enabled: bool,
    /// The range sent and awaited, at most one at a time.
    open: Option<CourierOpen>,
    /// The ranges queued behind it, in call order.
    queued: VecDeque<CourierQueued>,
    /// The authors whose rows wait, and why.
    excluded: BTreeMap<[u8; 32], CourierExclusion>,
    /// The sequences the server ruled Pending on, the candidates' last
    /// ruling.
    heard: BTreeMap<[u8; 32], BTreeSet<u64>>,
    /// The retained rows the session's asks answered Pending, beside the
    /// other candidates until a ruling names them (R78 decision 45).
    marked: BTreeMap<[u8; 32], BTreeSet<u64>>,
    /// The candidates last raised, author by author.
    raised: BTreeMap<[u8; 32], CourierCandidate>,
    /// The dial the open range owes on its major's server (R78 decision 47).
    drain_owed: Option<CourierDrainOwed>,
    /// How many courier dials the session has owed, so a stale timer is
    /// recognized.
    drain_dials: u64,
    /// The majors the server no longer serves, author by author, until the
    /// next session (R78 decision 47).
    unserved: BTreeMap<[u8; 32], BTreeSet<Major>>,
}

#[cfg(feature = "peer")]
static NEXT_COURIER_REQUEST: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

/// A fresh request id for a courier range this session will send.
#[cfg(feature = "peer")]
fn courier_request_id() -> String {
    format!(
        "courier-{}",
        NEXT_COURIER_REQUEST.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
    )
}

static NEXT_WRITER_REQUEST: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

/// A fresh request id for a bind or retirement this connection will send.
fn writer_request_id() -> String {
    format!(
        "writer-{}",
        NEXT_WRITER_REQUEST.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
    )
}

#[derive(Clone, Copy)]
enum AttachReplay {
    Idle,
    /// The bound writer's queue is resent, the frontier raised first.
    Pending {
        frontier: Option<u64>,
    },
}

/// The label prefix the server gives a hidden membership subscription (R27).
const MEMBERSHIP_LABEL_PREFIX: &str = "connetto-membership:";

/// Which position one live patch moves.
#[derive(Clone, Copy)]
enum CursorMove<'a> {
    /// The one every caught-up subscription follows.
    Shared(&'a Cursor),
    /// The addressed subscription's own, its catch-up not ended yet.
    Own(&'a Cursor),
}

/// Whether a patch for `label` making `moved` can follow an older value it put
/// over what the other subscriptions received, as in a catch-up that applied
/// rows and among the rows a snapshot `missed`.
fn behind_others(
    database: &mut SqliteConnection,
    moved: Option<CursorMove<'_>>,
    label: &str,
    missed: bool,
) -> Result<bool, ClientError> {
    match moved {
        Some(CursorMove::Shared(_)) => Ok(false),
        Some(CursorMove::Own(_)) => Ok(subscriptions::replaying(database, label)?
            || (missed && !subscriptions::snapshot_complete(database, label)?)),
        None => Ok(missed),
    }
}

/// Take the completion of each of `holders`, answering those that had one or
/// whose snapshot is arriving. The others are read whole anyway.
fn invalidate_holders(
    database: &mut SqliteConnection,
    holders: BTreeSet<String>,
    open_snapshots: &HashMap<String, SnapshotPhase>,
) -> Result<Vec<String>, ClientError> {
    let mut outdated = Vec::new();
    for holder in holders {
        if subscriptions::snapshot_complete(database, &holder)? {
            subscriptions::invalidate_snapshot(database, &holder)?;
        } else if open_snapshots.get(&holder) != Some(&SnapshotPhase::Receiving) {
            continue;
        }
        outdated.push(holder);
    }
    Ok(outdated)
}

/// Persist what a live patch for `label` moved. Every subscription in `ended`,
/// whose values are the positions they held of their own, follows the shared one.
fn persist_cursor_move(
    database: &mut SqliteConnection,
    moved: Option<CursorMove<'_>>,
    label: &str,
    coverage: Option<&[ShareLinkKey]>,
    ended: &HashMap<String, Option<Cursor>>,
) -> Result<(), ClientError> {
    let cursor = match moved {
        Some(CursorMove::Shared(cursor)) => cursor,
        Some(CursorMove::Own(cursor)) => return subscriptions::replayed(database, label, cursor),
        None => return Ok(()),
    };
    persist_cursor_and_subjects(database, cursor, coverage)?;
    let mut apart = ended
        .iter()
        .filter(|(_, own)| own.is_some())
        .map(|(label, _)| label.as_str())
        .peekable();
    if apart.peek().is_some() {
        subscriptions::follow(database, apart)?;
    }
    Ok(())
}

#[derive(PartialEq, Eq)]
enum SnapshotPhase {
    Declared,
    Receiving,
}

/// A sync client bound to one local SQLite database, with or without a server.
///
/// It exists before any transport does. Opening the replica, serving reads from
/// it and capturing writes into the pending queue all work with nothing to talk
/// to, and [`attach`](Self::attach) is what later gives it a server. That is
/// what lets an application start with no network and sync when one appears.
#[expect(
    clippy::struct_excessive_bools,
    reason = "Independent capture, replay and persistence obligations can overlap."
)]
pub struct ConnettoConnection<T: Transport> {
    /// The live socket, absent when no server is reachable.
    wire: Option<Wire<T>>,
    foreground: bool,
    push_registration: tokio::sync::watch::Receiver<push::Registration>,
    courier_audit: courier_audit::CourierAuditState,
    /// The second wire draining an older major's held work, boxed since it is idle nearly always (R31).
    drain: Box<drain::Drain<T>>,
    /// The run this caller's work belongs to, absent until a first handshake
    /// and kept across every later drop.
    run: Option<Run>,
    /// Post-handshake replay progress retained across a local interruption.
    attach_replay: AttachReplay,
    /// State changes waiting to be handed to the application, drained ahead of
    /// the transport so an offline connection can still report itself.
    notices: VecDeque<ClientEvent>,
    /// Whether this connection relays courier notices to other connections,
    /// holding each frame until [`Self::ack_courier_notice`] names it, rather
    /// than acking it at once (R78 decision 41 as amended).
    relays_courier_notices: bool,
    /// Whether the hub this relay tab mirrors stated
    /// [`SyncStatus::Standalone`], so the tab answers its computed watches
    /// from its own mirror and refuses what a standalone replica refuses
    /// (R121).
    standalone_hub: bool,
    /// How many handshakes this connection has completed.
    #[cfg(feature = "device-identity")]
    handshakes: u64,
    db: SqliteConnection,
    last_cursor: Option<Cursor>,
    /// The queues of the writers this replica has queued writes under.
    writers: BTreeMap<WriterRef, WriterQueue>,
    /// The position the next queued entry takes, rebuilt at open from the
    /// durable entries and advanced only after one commits, so the order of
    /// outstanding entries outlives every writer sequence.
    next_position: u64,
    /// The position the next stored peer entry takes, rebuilt at open from
    /// the stored entries and advanced only after one commits, a sibling of
    /// `next_position` across every author (R77).
    #[cfg(feature = "peer")]
    peer_next_position: u64,
    /// The writer this connection writes as, absent on a device connection
    /// until its bind is answered.
    bound_writer: Option<WriterRef>,
    /// The binds and retirements queued to send, in order.
    writer_tasks: VecDeque<WriterTask>,
    /// The bind or retirement sent and awaited, at most one at a time.
    writer_in_flight: Option<WriterTask>,
    /// The session's provisional asks, boxed so the connection's future stays
    /// small.
    #[cfg(feature = "peer")]
    provisional: Box<ProvisionalQueue>,
    /// The session's courier ranges, boxed so the connection's future stays
    /// small.
    #[cfg(feature = "peer")]
    courier: Box<CourierQueue>,
    /// The wire dialing an older major for the open courier range, absent
    /// while its dial is owed or nothing owes one (R78 decision 47).
    #[cfg(feature = "peer")]
    courier_wire: Option<T>,
    /// A device bind signed and held, sent once the number's tail settles.
    #[cfg(feature = "device-identity")]
    pending_bind: Option<WriterTask>,
    /// The device key opened to sign a bind, device identity only.
    #[cfg(feature = "device-identity")]
    opened_key: Option<Arc<dyn DeviceKey>>,
    /// Steers the enrolment task to a fresh key and, on a peer build, to a
    /// fresh offer, device identity only.
    #[cfg(feature = "device-identity")]
    steering: Option<tokio::sync::mpsc::UnboundedSender<crate::enrolment::Command>>,
    /// The device's keys, opened at a bind to sign it, device identity only.
    #[cfg(feature = "device-identity")]
    writer_keys: Option<Arc<dyn crate::enrolment::DeviceKeys>>,
    /// The wall clock the device certificate's window is judged by, device
    /// identity only.
    #[cfg(feature = "device-identity")]
    device_clock: fn() -> std::time::SystemTime,
    /// The device keys a completed retirement excluded from writer
    /// selection, held so a not-yet-cleared certificate cannot take new
    /// writes and a fresh one cannot reactivate the retired writer.
    #[cfg(feature = "device-identity")]
    retired_keys: HashSet<[u8; 32]>,
    /// Set by the commit hook whenever a write commits, so the driver knows
    /// to look for a recorded write to flush. Server patch applies trip it
    /// too, harmlessly: an empty outbox never uploads.
    dirty: Arc<AtomicBool>,
    /// The write exemption and the outbox's own switch, read by the
    /// registered [`connetto_core::WRITE_EXEMPTION_FUNCTION`] and
    /// [`outbox::UNRECORDED_FUNCTION`], so the outbox records nothing
    /// connetto writes and the translated schema's fail-closed write guards
    /// admit connetto's own writes and nobody else's.
    write_flags: Arc<WriteFlags>,
    /// The highest sequence of each writer the server reported settled
    /// whose provisional rows wait for their end. A patch replaces each row
    /// it carries.
    settling: HashMap<WriterRef, u64>,
    /// The frontiers an attach or a bind reported, ended once the catch-up
    /// has delivered every row it owes.
    catch_up_ends: HashMap<WriterRef, u64>,
    relay_notices: Option<Vec<RelayNotice>>,
    /// Raised while [`change_schema`](Self::change_schema) runs, the only time
    /// the authorizer admits DDL on an application table in `main`.
    schema_open: Arc<AtomicBool>,
    /// The relations the connection's authorizer records a statement reading.
    read_capture: authorizer::ReadCapture,
    /// The role the connection acts as, whose refused statements the
    /// authorizer denies while SQLite prepares them.
    acting: authorizer::ActingRole,
    /// The role of each colleague kind on a standalone replica, loaded the
    /// first time a colleague of it writes.
    colleague_roles: HashMap<CallerKind, authorizer::ActingRole>,
    /// Names of tables whose rows changed since the last drain, from the
    /// connection's update hook (local writes and server patches alike).
    changed: Arc<Mutex<TablesBySchema>>,
    internal_tables: TablesBySchema,
    /// Raised whenever the unsynced snapshot may have moved: a write to a
    /// table it reads, a send, a deferral or a relayed snapshot. Taken by
    /// whoever follows the snapshot.
    unsynced_moved: Arc<AtomicBool>,
    /// The latest snapshot a relay mirror's worker stated, which a mirror
    /// answers from since its worker owns the outbox.
    relayed_unsynced: UnsyncedWork,
    /// Rows applied per application table since the last residual pass, the
    /// R60 measure. Accumulated via `apply_staging` during each apply and
    /// merged here only after the transaction commits.
    applied_rows: Arc<Mutex<HashMap<String, u64>>>,
    /// Raised for the duration of a server-patch apply, so the hook tallies
    /// rows into `apply_staging` and never into `applied_rows` directly.
    apply_counting: Arc<AtomicBool>,
    /// Staging accumulator for the residual measure: rows are tallied here
    /// while `apply_counting` is up and merged into `applied_rows` only after
    /// the transaction commits. Cleared on rollback to leave no phantom counts.
    apply_staging: Arc<Mutex<HashMap<String, u64>>>,
    /// Whether [`ClientEvent::TidyDue`] has fired since the measure last
    /// reset, so a crossing fires once rather than once per frame.
    residual_warned: bool,
    /// Transaction bookkeeping for the diesel `Connection` impl. The manager
    /// issues `BEGIN`/`COMMIT` through this connection, which delegate to `db`.
    transaction_state: AnsiTransactionManager,
    /// Where sending the writes the server deferred again stands.
    resend: Resend,
    /// The run a restore rewound the bound writer below, re-sent ahead of its
    /// queue from what this replica retained, until each entry is answered
    /// (R78 decision 17).
    restore: Option<Box<Restore>>,
    /// How many resends were ever armed, so a pump tells a fresh timer from the one it sleeps on.
    resends_armed: u64,
    /// Where the keepalive stands, the silence since the last inbound frame
    /// and the probe out if there is one.
    keepalive: KeepalivePhase,
    /// How many keepalive deadlines were ever armed, so a pump tells a fresh
    /// timer from the one it sleeps on.
    keepalive_armed: u64,
    /// The nonce the next probe carries, fresh for every probe.
    next_probe_nonce: u64,
    /// Identity presented at handshake, kept for re-handshakes on resume.
    config: ClientConfig,
    /// Optional source of fresh access tokens, consulted on every resume so a
    /// reconnect silently refreshes. `None` reuses `config.login`.
    token_source: Option<AccessTokenSource>,
    /// Lowercased names of the tables in the device-private database the
    /// replica named, empty when it named none. Live
    /// queries dispatch on it: a local table never reaches the wire.
    local_tables: HashSet<String>,
    /// Lowercased names of membership tables served by server-opened hidden
    /// subscriptions (R27). Kept out of the application-facing changed-tables
    /// signal, unconditionally, while the live-query refresh still sees them.
    hidden_tables: HashSet<String>,
    /// Subscriptions whose replacement snapshot has not ended yet, so the
    /// pending writes their clear took off the replica are still owed a
    /// re-apply (R48 decision 3). Held per subscription because two can be
    /// replaced at once, and cleared when each one's `SnapshotEnd` lands.
    resyncing: HashSet<String>,
    /// Subscriptions the server has refused with the one fixed phrase and has
    /// not served or released since. A reader that builds on the connection (a
    /// relay hub, at construction) reads them to refuse what the server would.
    refused: HashMap<String, Refused>,
    /// Whether this connection already released every holding for a cursor
    /// past where its timeline ended (R73).
    history_cleared: bool,
    /// Subjects durably covering the cursor, or `None` while coverage is unknown.
    cursor_subjects: Option<Vec<ShareLinkKey>>,
    /// Row declarations and deliveries awaiting their ordered completion.
    open_snapshots: HashMap<String, SnapshotPhase>,
    /// The subscriptions whose delivery ended on this connection, each with
    /// the position it holds of its own, `None` when it follows the shared
    /// one. A live patch to one of them covers them all, since live patches
    /// arrive in commit order.
    ended: HashMap<String, Option<Cursor>>,
    /// By the label of a subscription catching up or arriving, the others left
    /// holding a row it may have put an older value on, read whole once it ends.
    outdated: HashMap<String, BTreeSet<String>>,
    /// By the label of a subscription, the cursor the rows its last snapshot
    /// missed arrive under. While pages arrive it is the one of the first live
    /// patch, since the missed rows precede every other.
    missed: HashMap<String, Cursor>,
    /// The membership subscriptions the server holds open on this connection,
    /// by label.
    memberships: HashMap<String, ServedMembership>,
    /// The nonce of the ping sent behind the replayed subscriptions, whose
    /// answer follows every membership the server opens for them. Absent when
    /// no answer can say which memberships ended.
    membership_fence: Option<u64>,
    /// The nonce of the ping sent behind the replayed subscriptions, whose
    /// answer follows every catch-up row they owe. Absent when no catch-up
    /// end waits on it.
    catch_up_fence: Option<u64>,
    /// The tables whose holdings were released since the last pass read
    /// them, so the next pass reads only those (R11).
    released: holdings::Released,
    /// Computed declarations awaiting a successful fence or retirement.
    unfenced_computed: HashSet<String>,
    /// Declarations awaiting an ordered server-processing fence.
    unfenced_count: u64,
    /// The correlated declaration-processing fence in flight.
    declaration_fence: Option<DeclarationFence>,
    /// Generation advanced by accepted additions, removals and expiry.
    share_key_generation: u64,
    /// Latest key generation accepted by a handshake or replacement.
    share_key_settled: u64,
    /// The share-key swap sent and awaiting its answer, at most one at a time.
    share_key_request: Option<ShareKeyRequest>,
    /// When a rate-limited swap may go out again, absent when none owes a
    /// delay.
    share_key_retry_at: Option<Duration>,
    /// The durable share-key set's persistence, present on a store-backed
    /// connection.
    share_key_persistence: Option<ShareKeyPersistence>,
    /// A changed share-key set still owed its save to the store.
    share_key_save_pending: bool,
    /// A relay mirror's share-key changes awaiting their answers.
    relay_share_key_waits: RelayWaits<()>,
    /// A relay mirror's storage reads awaiting their answers.
    relay_storage_waits: RelayWaits<StorageUse>,
    /// A relay mirror's refusal dismissals awaiting their answers.
    relay_dismiss_waits: RelayWaits<()>,
    /// A relay mirror's resets to the snapshot awaiting their answers.
    relay_reset_waits: RelayWaits<()>,
    /// A relay mirror's declarations and releases awaiting their answers.
    relay_declare_waits: RelayWaits<Option<Retirement>>,
    /// The stored declarations a relay mirror's worker stated, as name and
    /// key, in the order the worker first stated them.
    relay_declarations: Vec<(String, String)>,
    /// The earliest parsed expiry of a held key, refreshed at every set
    /// change, so an unrelated frame never parses a grant.
    share_key_expiry: Option<i64>,
    /// Earliest expiry, retry or correlated-answer deadline.
    share_key_deadline: Option<Duration>,
    /// How many times the share-key timer was armed, so a pump tells a fresh
    /// one from the one it sleeps on.
    share_key_armed: u64,
    /// Whether the durable share-key set is already loaded into the subject
    /// source this connection, so a reconnect re-attach skips it.
    share_key_loaded: bool,
    /// What the current wire owes and awaits for the stored declarations,
    /// boxed because every future holding a connection carries it inline.
    durable_run: Box<declarations::DurableRun>,
    /// Whether the replica is backed by a file rather than `:memory:`. An
    /// in-memory replica has no durable key, so `custody()` overrides the
    /// configured level to `Ephemeral` whenever this is false.
    durable: bool,
    /// The schema cookie of `main` at its last key check, and of the tier when
    /// one is attached. The write path re-checks a schema only when its cookie
    /// moved, which is one integer read per schema (R62 decisions 1 and 4).
    main_schema: i64,
    tier_schema: Option<i64>,
    /// Enrolment requests awaiting their answer, by the `request_id` it quotes.
    /// Emptied on disconnect, which ends every wait at once.
    #[cfg(feature = "device-identity")]
    enrol_waiters: HashMap<String, tokio::sync::oneshot::Sender<enrolment::Answer>>,
    /// Where pushed revocation lists go, the enrolment task's inbox.
    #[cfg(feature = "device-identity")]
    list_sink: Option<tokio::sync::mpsc::UnboundedSender<Vec<connetto_core::messages::SignedList>>>,
}

/// Attach and unlock the shared store before inspecting either build record.
fn attach_shared_store<S: ReplicaStorage>(
    db: &mut SqliteConnection,
    replica: &Replica<'_, S>,
) -> Result<bool, ClientError> {
    use diesel::OptionalExtension as _;
    match (replica.shared_store(), replica.key()) {
        (Some((path, key)), _) => harden::attach_keyed_in_window(
            db,
            path,
            SHARED_SCHEMA,
            harden::AttachPermits::CreateAndWrite,
            key,
        )?,
        (None, None) => {
            harden::attach_in_window(db, ":memory:", SHARED_SCHEMA, harden::AttachPermits::Write)?;
        }
        (None, Some(_)) => return Err(ClientError::ReplicaKeyMissing),
    }
    cipher::set_page_cache(db, Some(SHARED_SCHEMA))?;
    let fresh = diesel::sql_query(
        "SELECT 1 AS present FROM connetto_shared.sqlite_master WHERE type = 'table' LIMIT 1",
    )
    .get_result::<Present>(db)
    .optional()?
    .is_none();
    if fresh {
        AutoVacuum::set(AutoVacuumMode::Incremental, Some(SHARED_SCHEMA), db)?;
    }
    Ok(fresh)
}

diesel::table! {
    /// Translation-owned tables excluded from application catalogs.
    _connetto_helper_tables (schema_name, table_name) {
        /// SQLite attachment containing the helper.
        schema_name -> Text,
        /// Exact identifier supplied by the translation manifest.
        table_name -> Text,
    }
}

fn install_helper_tables(
    database: &mut SqliteConnection,
    helpers: &[(String, String)],
) -> Result<(), ClientError> {
    database.batch_execute(
        "CREATE TEMP TABLE _connetto_helper_tables (
            schema_name TEXT NOT NULL,
            table_name TEXT NOT NULL,
            PRIMARY KEY (schema_name, table_name)
        )",
    )?;
    for (schema, name) in helpers {
        diesel::insert_into(_connetto_helper_tables::table)
            .values((
                _connetto_helper_tables::schema_name.eq(schema),
                _connetto_helper_tables::table_name.eq(name),
            ))
            .execute(database)?;
    }
    Ok(())
}

/// Execute the single layout selected for the account and shared files.
fn install_storage_layout(
    db: &mut SqliteConnection,
    boot: Boot<'_>,
    config: &ClientConfig,
    fresh_main: bool,
    fresh_shared: bool,
) -> Result<(), ClientError> {
    if let Some(layout) = &config.shared_layout {
        db.batch_execute(layout.sql(fresh_main, fresh_shared))?;
        db.batch_execute(holdings::SHARED_HOLDING_DDL)?;
        db.batch_execute(presence::PRESENCE_DDL)?;
        presence::join(db, config)?;
    } else if fresh_main {
        let (Boot::Fresh(ddl) | Boot::Existing(ddl)) = boot;
        db.batch_execute(ddl)?;
    } else if let Some(ddl) = &config.connection_ddl {
        db.batch_execute(ddl)?;
    }
    install_helper_tables(db, config.helper_tables())?;
    outbox::install_markers(db, &config.markers)?;
    if config.shared_layout.is_some() {
        check_recorded_tables(db, SHARED_SCHEMA, &config.unrecorded_tables)?;
    }
    Ok(())
}

/// Install account metadata after its selected application layout.
#[deny(clippy::ref_patterns)]
fn install_replica_metadata(
    db: &mut SqliteConnection,
    config: &ClientConfig,
) -> Result<(), ClientError> {
    // The views are what the map has to agree with.
    check_policy_tables(db, &config.policy_tables)?;
    // A rowid-only table records nothing, so a write to one uploads nothing and reports success (R62).
    check_recorded_tables(db, "main", &config.unrecorded_tables)?;
    db.batch_execute(META_DDL)?;
    db.batch_execute(outbox::OUTBOX_DDL)?;
    db.batch_execute(derived::DDL)?;
    overlay::install(db, config.shared_layout.as_deref())?;
    db.batch_execute(acked::ACKED_DDL)?;
    if config.standalone.is_some() {
        standalone::mark_standalone(db)?;
    }
    subscriptions::install(db)?;
    let added = [
        "ALTER TABLE _connetto_meta ADD COLUMN cursor_subjects BLOB",
        "ALTER TABLE _connetto_meta ADD COLUMN verified_email TEXT",
        "ALTER TABLE _connetto_pending ADD COLUMN major INTEGER",
        "ALTER TABLE _connetto_outbox ADD COLUMN marked INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE _connetto_outbox ADD COLUMN overlay INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE _connetto_derived ADD COLUMN position INTEGER NOT NULL DEFAULT 0",
        acked::VERSION_COLUMN,
        acked::DISMISSED_COLUMN,
        "ALTER TABLE _connetto_subscription ADD COLUMN shape INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE _connetto_snapshot ADD COLUMN cursor BLOB",
        "ALTER TABLE _connetto_snapshot ADD COLUMN replaying BOOLEAN NOT NULL DEFAULT 0",
    ]
    .into_iter();
    #[cfg(feature = "peer")]
    let added = added.chain(author::SETTLED_COLUMNS);
    for ddl in added {
        match db.batch_execute(ddl) {
            Ok(()) => {}
            Err(diesel::result::Error::DatabaseError(_, info))
                if info.message().contains("duplicate column name") => {}
            Err(error) => return Err(error.into()),
        }
    }
    db.batch_execute(holdings::HOLDING_DDL)?;
    // Each statistic's resting table is created when its columns arrive.
    db.batch_execute(aggregates::LEGACY_DDL)?;
    #[cfg(feature = "device-identity")]
    db.batch_execute(enrolment::CERTIFICATE_DDL)?;
    #[cfg(feature = "peer")]
    db.batch_execute(provisional::PROVISIONAL_DDL)?;
    #[cfg(feature = "peer")]
    {
        let now = crate::clock::now_secs(db)?;
        peer::upgrade_entries(db)?;
        db.batch_execute(peer::PEER_ENTRY_DDL)?;
        db.batch_execute(author::RETRACTION_DDL)?;
        exchange::upgrade_cursors(db, now)?;
        db.batch_execute(exchange::PEER_CURSOR_DDL)?;
        peer::prune_retained(db)?;
    }
    // A watch the previous run died still holding counts down from now.
    subscriptions::anchor_launch(db)?;
    Ok(())
}

/// Install the versioned layouts in one transaction and report the prior major and invalidated resume state.
fn install_replica_schema<S: ReplicaStorage>(
    db: &mut SqliteConnection,
    replica: &Replica<'_, S>,
    boot: Boot<'_>,
    config: &ClientConfig,
) -> Result<(Option<Major>, bool), ClientError> {
    let shared_fresh = if config.shared_layout.is_some() {
        Some(attach_shared_store(db, replica)?)
    } else {
        None
    };
    let (Some(build), Some(version)) = (config.schema_major, &config.schema_version) else {
        return db.immediate_transaction(|db| {
            install_storage_layout(
                db,
                boot,
                config,
                matches!(boot, Boot::Fresh(_)),
                shared_fresh.unwrap_or(false),
            )?;
            install_replica_metadata(db, config)?;
            Ok((None, false))
        });
    };
    majors::read(db, build, version)?;
    if shared_fresh.is_some() {
        majors::read_shared(db, build, version)?;
    }
    db.set_foreign_keys_enabled(false)?;
    let installed: Result<_, ClientError> = db.immediate_transaction(|db| {
        let account = majors::read(db, build, version)?;
        let shared = if shared_fresh.is_some() {
            Some(majors::read_shared(db, build, version)?)
        } else {
            None
        };
        let rebuild_main = matches!(&account, majors::Record::Behind(_));
        let fresh_main = rebuild_main
            || (matches!(boot, Boot::Fresh(_)) && matches!(&account, majors::Record::Unrecorded));
        let fresh_shared = matches!(
            &shared,
            Some(majors::SharedRecord::Fresh | majors::SharedRecord::Behind)
        );
        let prior = match &account {
            majors::Record::Current => Some(build),
            majors::Record::Unrecorded => None,
            majors::Record::Behind(from) => {
                majors::prepare_rebuild(db, from, config.content_hooks)?;
                Some(from.major)
            }
        };
        if matches!(&shared, Some(majors::SharedRecord::Behind)) {
            majors::drop_synced(db, majors::Store::Shared)?;
        }
        install_storage_layout(db, boot, config, fresh_main, fresh_shared)?;
        if !matches!(&account, majors::Record::Current) {
            majors::stamp(db, build, version, &config.policy_tables)?;
        }
        install_replica_metadata(db, config)?;
        let generation_changed = match shared {
            Some(majors::SharedRecord::Current(generation)) => {
                majors::remember_shared_generation(db, &generation)?
            }
            Some(_) => {
                let generation = majors::stamp_shared(db, build, version)?;
                majors::remember_shared_generation(db, &generation)?
            }
            None => false,
        };
        Ok((prior, rebuild_main || generation_changed))
    });
    let restored = db.set_foreign_keys_enabled(true);
    let outcome = installed?;
    restored?;
    Ok(outcome)
}

impl<T> ConnettoConnection<T>
where
    T: Transport,
    T::Error: core::fmt::Display,
{
    /// Open the replica with no server, serving local reads at once.
    ///
    /// The connection exists and works before anything is reachable: reads
    /// answer from the replica, writes capture into the pending queue, and
    /// [`attach`](Self::attach) later hands it a transport, which replays
    /// whatever queued up. This is what lets an application start offline.
    ///
    /// `sqlite_ddl` creates the local schema on a first boot. `replica` states
    /// where the replica lives, whether its pages are encrypted, and what
    /// device-private database sits beside it, as one value, so a connection
    /// cannot exist without its opener having stated all three.
    ///
    /// # Errors
    ///
    /// [`ClientError`] on a database, cipher or session failure.
    /// [`ClientError::ReplicaUndecryptable`] when an existing replica does not
    /// open under the key given.
    pub(crate) fn open<S: ReplicaStorage>(
        replica: &Replica<'_, S>,
        sqlite_ddl: &str,
        config: &ClientConfig,
        resume: Option<Cursor>,
    ) -> Result<Self, ClientError> {
        let mut conn = Self::open_inner(replica, Boot::Fresh(sqlite_ddl), config, resume)?;
        let status = config.initial_status();
        conn.notices.push_back(ClientEvent::SyncStatus(status));
        Ok(conn)
    }

    /// Open a replica that already carries its schema, with no server.
    ///
    /// [`open`](Self::open) for a replica a previous run created. `sqlite_ddl`
    /// is this build's replica DDL, applied only when the replica records an
    /// older application schema major and is rebuilt in place (R31).
    ///
    /// # Errors
    ///
    /// [`ClientError`] on a database, cipher or session failure.
    /// [`ClientError::ReplicaUndecryptable`] when the replica does not open
    /// under the key given. [`ClientError::ReplicaNewer`] and
    /// [`ClientError::ReplicaSchemaChanged`] when it records a build this one
    /// cannot serve.
    pub(crate) fn open_existing<S: ReplicaStorage>(
        replica: &Replica<'_, S>,
        sqlite_ddl: &str,
        config: &ClientConfig,
        resume: Option<Cursor>,
    ) -> Result<Self, ClientError> {
        let mut conn = Self::open_inner(replica, Boot::Existing(sqlite_ddl), config, resume)?;
        let status = config.initial_status();
        conn.notices.push_back(ClientEvent::SyncStatus(status));
        Ok(conn)
    }

    /// An empty in-memory connection carrying this one's identity, which takes
    /// its place once its replica file is to be deleted, so no handle keeps
    /// the file open.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the in-memory database cannot be opened.
    #[cfg(feature = "native-auth")]
    pub(crate) fn emptied(&self) -> Result<Self, ClientError> {
        // The stand-in has no schema, so the build's policy views are absent by design.
        let mut config = self
            .config
            .clone()
            .with_policy_tables(PolicyTables::default());
        config.shared_layout = None;
        config.shared_tables.clear();
        config.connection_ddl = None;
        config.commit_checks = CommitChecks::default();
        config.kind_roles = None;
        Self::open(&Replica::in_memory(), "", &config, None)
    }

    /// Shared open body: open the database, unlock the page codec, apply the
    /// schema when it arrives as DDL, and install the outbox triggers. No
    /// handshake happens here, which is the whole point.
    #[expect(
        clippy::too_many_lines,
        reason = "Replica initialization establishes the connection's state together."
    )]
    fn open_inner<S: ReplicaStorage>(
        replica: &Replica<'_, S>,
        boot: Boot<'_>,
        config: &ClientConfig,
        resume: Option<Cursor>,
    ) -> Result<Self, ClientError> {
        let mut db = harden::establish(replica.path())?;
        // First, ahead of everything: any query may read the
        // database header, which is ciphertext until the codec is keyed. Every
        // database later attached to this connection inherits the key from an
        // `ATTACH` with no `KEY` clause, so the local tier and the relay hub's
        // own state are covered by this one call.
        if let Some(key) = replica.key() {
            cipher::unlock(&mut db, key)?;
        }
        capabilities::require(&mut db)?;
        db.batch_execute("PRAGMA journal_mode=WAL")?;
        // The translated schema expects Postgres's case-sensitive LIKE, and the
        // pragma is connection state, so the DDL's own copy covers a first boot alone.
        db.batch_execute("PRAGMA case_sensitive_like = 1")?;
        // Incremental auto-vacuum keeps the freelist bookkeeping current at
        // every commit so the trimming pass can later hand pages back to the
        // filesystem. The mode is stored in the file and fixed at the first
        // table, so it is set on the create path alone: an existing replica
        // already carries it, and setting it after the first table is a silent
        // no-op (R15).
        if matches!(boot, Boot::Fresh(_)) {
            AutoVacuum::set(AutoVacuumMode::Incremental, None, &mut db)?;
        }
        // Before any statement carrying outside input, and before the first
        // attach: R18's hardening surface, one helper for both open paths.
        harden::harden_replica_connection(&mut db, config.function_args)?;
        // Connection state, so every open sets it. Native SQLite enforces by
        // compile default and the browser build does not, and the tier's
        // references have no enforcer but this one (R92 decision 2).
        db.set_foreign_keys_enabled(true)?;
        // Register app-supplied functions before any DDL or insert, so a
        // column DEFAULT that calls one fires on the first write.
        config
            .sql_functions
            .install(&mut db)
            .map_err(|e| ClientError::Session(e.to_string()))?;
        if let Some((function, identity)) = &config.caller {
            register_caller(&mut db, function, *identity)?;
        }
        if let Some(subjects) = &config.links {
            // Rendered against the replica's own clock, the one this crate
            // reads, so a key whose grant has died is left out here exactly as
            // the handshake leaves it out of what it presents.
            let now = crate::clock::now_secs(&mut db)?;
            register_link_ids(&mut db, LINK_IDS_FUNCTION, subjects.rendered(now))?;
        }
        // Beside the caller function and for the same reach: the generated
        // write guards and the outbox triggers call them, so they exist
        // before any trigger can run. A schema that never names them pays
        // nothing.
        let write_flags = Arc::new(WriteFlags::default());
        register_write_flags(&mut db, &write_flags)?;
        // A person carries the wildcard, and a bot login reads its list here (R99).
        register_bot_list(&mut db, Some(connetto_core::BOT_LIST_WILDCARD.to_owned()))?;
        register_acting_app(&mut db, None)?;
        register_verified_email(&mut db, None)?;
        let role = config.role_of(config.kind);
        connetto_core::schema::register_acting_role(&mut db, role.as_deref())?;
        let (prior, reset_resume) = install_replica_schema(&mut db, replica, boot, config)?;
        if let Some(email) = &config.verified_email {
            persist_verified_email(&mut db, email)?;
        }
        let verified_email = load_verified_email(&mut db)?;
        register_verified_email(&mut db, verified_email.clone())?;
        let resume = if reset_resume { None } else { resume };
        // An explicit resume cursor wins. Otherwise the replica remembers
        // its own resume point, so reopening a persisted replica (a file, an
        // OPFS import) continues where the previous run stopped. The writer
        // queues a previous run left, entries and all, come along for replay.
        let stored = if resume.is_none() {
            load_cursor_and_subjects(&mut db)
        } else {
            None
        };
        let (resume, cursor_subjects) = match (resume, stored) {
            (Some(resume), _) => (Some(resume), None),
            (None, Some((cursor, subjects))) => (Some(cursor), subjects),
            (None, None) => (None, None),
        };
        let (writers, next_position) = load_writer_queues(&mut db)?;
        #[cfg(feature = "peer")]
        let peer_next_position = peer::load_next_position(&mut db)?;
        #[cfg(feature = "device-identity")]
        let retired_keys = load_retired_keys(&mut db)?;
        let changed = Arc::new(Mutex::new(TablesBySchema::new()));
        let helpers = config.helper_tables();
        let mut internal_tables = TablesBySchema::new();
        for schema in ["main", "temp"]
            .into_iter()
            .chain(config.shared_layout.as_ref().map(|_| SHARED_SCHEMA))
        {
            internal_tables.insert(
                schema.to_owned(),
                internal_tables_in(&mut db, schema, helpers)?,
            );
        }
        let applied_rows: Arc<Mutex<HashMap<String, u64>>> = Arc::new(Mutex::new(HashMap::new()));
        let apply_staging: Arc<Mutex<HashMap<String, u64>>> = Arc::new(Mutex::new(HashMap::new()));
        let apply_counting = Arc::new(AtomicBool::new(false));
        // A write a previous run committed and never pushed is still in the
        // outbox, and the next flush uploads it. A standalone replica records
        // nothing, so a write is final where it commits.
        let dirty = Arc::new(AtomicBool::new(outbox::holds_writes(&mut db)?));
        if config.standalone.is_none() {
            outbox::install(&mut db)?;
            if !config.shared_tables.is_empty() {
                outbox::install_shared(&mut db, &config.client_id, &config.shared_tables)?;
            }
        }
        let schema_open = Arc::new(AtomicBool::new(false));
        let acting = authorizer::ActingRole::load(&mut db, role)?;
        let read_capture = authorizer::ReadCapture::default();
        authorizer::install(&mut db, &schema_open, &acting.refusals, &read_capture);
        let unsynced_moved = Arc::new(AtomicBool::new(true));
        let outbox_tables = ["_connetto_pending", "_connetto_acked"]
            .into_iter()
            .chain(config.content_hooks.tables.iter().copied())
            .collect();
        install_change_tracker(
            &mut db,
            &changed,
            &apply_staging,
            &apply_counting,
            &unsynced_moved,
            outbox_tables,
        );
        {
            let dirty = Arc::clone(&dirty);
            db.on_commit(move || {
                dirty.store(true, Ordering::Relaxed);
                CommitDecision::Proceed
            });
        }

        // Read after every statement this open applies, so the first write
        // re-checks only what the application changed since.
        let main_schema = schema_cookie(&mut db, "main")?;

        let mut conn = Self {
            wire: None,
            foreground: {
                #[cfg(feature = "native-transport")]
                {
                    !headless::active()
                }
                #[cfg(not(feature = "native-transport"))]
                {
                    true
                }
            },
            push_registration: push::subscribe(),
            courier_audit: courier_audit::CourierAuditState::default(),
            run: None,
            attach_replay: AttachReplay::Idle,
            notices: VecDeque::new(),
            relays_courier_notices: false,
            standalone_hub: false,
            #[cfg(feature = "device-identity")]
            handshakes: 0,
            db,
            last_cursor: resume,
            writers,
            next_position,
            #[cfg(feature = "peer")]
            peer_next_position,
            bound_writer: None,
            writer_tasks: VecDeque::new(),
            writer_in_flight: None,
            #[cfg(feature = "peer")]
            provisional: Box::default(),
            #[cfg(feature = "peer")]
            courier: Box::default(),
            #[cfg(feature = "peer")]
            courier_wire: None,
            #[cfg(feature = "device-identity")]
            pending_bind: None,
            #[cfg(feature = "device-identity")]
            opened_key: None,
            #[cfg(feature = "device-identity")]
            steering: None,
            #[cfg(feature = "device-identity")]
            writer_keys: None,
            #[cfg(feature = "device-identity")]
            device_clock: std::time::SystemTime::now,
            #[cfg(feature = "device-identity")]
            retired_keys,
            dirty,
            settling: HashMap::new(),
            catch_up_ends: HashMap::new(),
            relay_notices: None,
            write_flags,
            schema_open,
            read_capture,
            acting,
            colleague_roles: HashMap::new(),
            changed,
            internal_tables,
            unsynced_moved,
            relayed_unsynced: UnsyncedWork::default(),
            applied_rows,
            apply_counting,
            apply_staging,
            residual_warned: false,
            transaction_state: AnsiTransactionManager::default(),
            resend: Resend::Idle,
            restore: None,
            resends_armed: 0,
            keepalive: KeepalivePhase::Idle {
                last_inbound: Moment::now(&SystemClock),
            },
            keepalive_armed: 0,
            next_probe_nonce: 1,
            config: config.clone().with_verified_email(verified_email),
            token_source: None,
            local_tables: HashSet::new(),
            hidden_tables: HashSet::new(),
            resyncing: HashSet::new(),
            refused: HashMap::new(),
            history_cleared: false,
            cursor_subjects,
            open_snapshots: HashMap::new(),
            ended: HashMap::new(),
            outdated: HashMap::new(),
            missed: HashMap::new(),
            memberships: HashMap::new(),
            membership_fence: None,
            catch_up_fence: None,
            released: holdings::Released::default(),
            unfenced_computed: HashSet::new(),
            unfenced_count: 0,
            declaration_fence: None,
            share_key_generation: 0,
            share_key_settled: 0,
            share_key_request: None,
            share_key_retry_at: None,
            share_key_persistence: None,
            share_key_save_pending: false,
            relay_share_key_waits: HashMap::new(),
            relay_storage_waits: HashMap::new(),
            relay_dismiss_waits: HashMap::new(),
            relay_reset_waits: HashMap::new(),
            relay_declare_waits: HashMap::new(),
            relay_declarations: Vec::new(),
            share_key_expiry: None,
            share_key_deadline: None,
            share_key_armed: 0,
            share_key_loaded: false,
            durable_run: Box::default(),
            // A key is what custody is about, so the absence of one is the
            // signal rather than the path: `Replica::in_memory` is the only
            // constructor that carries none, and `encrypted_file` refuses
            // without one.
            durable: replica.key().is_some(),
            main_schema,
            tier_schema: None,
            #[cfg(feature = "device-identity")]
            enrol_waiters: HashMap::new(),
            #[cfg(feature = "device-identity")]
            list_sink: None,
            drain: Box::new(drain::Drain::idle()),
        };
        conn.attach_tier(replica.tier(), replica.key(), prior)?;
        conn.refresh_share_key_expiry();
        conn.recompute_share_key_deadline();
        conn.load_drain()?;
        // Holdings of records no longer live go, and a shared file created
        // fresh under an existing replica holds none of this identity's
        // unsent writes yet.
        conn.change_subscriptions(|_| Ok(()))?;
        conn.record_unsent()?;
        Ok(conn)
    }

    /// Attach the device-private database the replica named, if any.
    ///
    /// Driven from `open` rather than exposed, because which one is legal
    /// depends on what the replica keeps at rest and only the replica knows
    /// that. The outbox records no table of the tier, so writes to these tables
    /// are physically incapable of being uploaded, rejected, or rolled back,
    /// and live queries over them are served locally with no subscription.
    ///
    /// The tier shares the replica's cipher, always: SQLite gives an attached
    /// database the connection's VFS and the page codec gives it the main
    /// database's derived key. One device, one key, because two would double the
    /// lost-key failure modes and isolate nothing, since both entries would sit
    /// in the same key store behind the same wrap.
    ///
    /// A tier behind the build's application schema major is migrated on a
    /// connection of its own before it is attached for good (R31). `prior` is
    /// the major the replica recorded before this open, which tells a tier a
    /// later major introduced from one that was lost.
    fn attach_tier(
        &mut self,
        tier: &Tier<'_>,
        key: Option<&ReplicaKey>,
        prior: Option<Major>,
    ) -> Result<(), ClientError> {
        match tier {
            Tier::None => return Ok(()),
            Tier::Existing { path } => {
                // Write allowed so the tier stays writable, creation refused so
                // a missing tier file fails instead of starting an empty one.
                let attached = harden::attach_in_window(
                    &mut self.db,
                    path,
                    LOCAL_SCHEMA,
                    harden::AttachPermits::Write,
                );
                let introduced = match (&self.config.tier_plan, prior) {
                    (Some(plan), Some(prior)) => plan.introduced_after(prior),
                    _ => false,
                };
                match attached {
                    Ok(()) => self.reconcile_tier(path, key)?,
                    // The replica predates the first major with a tier, so the
                    // file was never created rather than lost.
                    Err(_) if introduced => self.create_tier(path, None, key)?,
                    Err(err) => return Err(err.into()),
                }
            }
            Tier::Create { path, ddl } => self.create_tier(path, Some(ddl), key)?,
        }
        cipher::set_page_cache(&mut self.db, Some(LOCAL_SCHEMA))?;
        if let Some(plan) = &self.config.tier_plan
            && let Some(checks) = &plan.deferred_checks
        {
            self.config.commit_checks =
                self.config.commit_checks.with(qualify_tier_checks(checks)?);
        }
        self.local_tables = local_tier_tables(&mut self.db)?;
        self.internal_tables.insert(
            LOCAL_SCHEMA.to_owned(),
            internal_tables_in(&mut self.db, LOCAL_SCHEMA, self.config.helper_tables())?,
        );
        // The tier needs keys as much as the replica does: a browser tab reads
        // a tier table through a session diff the relay takes, so an unkeyed
        // one delivers nothing to a sibling tab (R62).
        check_recorded_tables(&mut self.db, LOCAL_SCHEMA, &self.config.unrecorded_tables)?;
        self.tier_schema = Some(schema_cookie(&mut self.db, LOCAL_SCHEMA)?);
        Ok(())
    }

    /// Attach the tier at `path` allowing creation, and give an empty one the
    /// tier DDL and the build's major. `ddl` defaults to the build's own.
    fn create_tier(
        &mut self,
        path: &str,
        ddl: Option<&str>,
        key: Option<&ReplicaKey>,
    ) -> Result<(), ClientError> {
        harden::attach_in_window(
            &mut self.db,
            path,
            LOCAL_SCHEMA,
            harden::AttachPermits::CreateAndWrite,
        )?;
        // An attached database with no tables is a fresh one, on every
        // target and with no filesystem probe, which wasm does not have.
        if !local_tier_tables(&mut self.db)?.is_empty() {
            return self.reconcile_tier(path, key);
        }
        let plan = self.config.tier_plan.clone();
        let ddl = match (ddl, &plan) {
            (Some(ddl), _) => ddl.to_owned(),
            (None, Some(plan)) => plan.ddl.clone(),
            (None, None) => String::new(),
        };
        if !ddl.trim().is_empty() {
            for statement in tier_objects(&ddl, &self.config.sql_functions)? {
                self.db.batch_execute(&qualify_tier_statement(&statement))?;
            }
        }
        if let Some(plan) = plan {
            tier_migration::stamp(&mut self.db, LOCAL_SCHEMA, plan.build)?;
        }
        Ok(())
    }

    /// Bring the attached tier to the build's major: stamp one made before
    /// majors existed, refuse one this build cannot reach, and migrate one
    /// behind on its own connection before attaching it again.
    fn reconcile_tier(&mut self, path: &str, key: Option<&ReplicaKey>) -> Result<(), ClientError> {
        let Some(plan) = self.config.tier_plan.clone() else {
            return Ok(());
        };
        let recorded = tier_migration::recorded(&mut self.db, LOCAL_SCHEMA)?;
        match tier_migration::needed(recorded, &plan)? {
            tier_migration::Needed::Nothing => {}
            tier_migration::Needed::Stamp => {
                tier_migration::stamp(&mut self.db, LOCAL_SCHEMA, plan.build)?;
            }
            tier_migration::Needed::Migrate(from) => {
                // Released before the tier opens alone, so one file never has
                // two live handles.
                self.db.batch_execute("DETACH DATABASE connetto_local")?;
                tier_migration::migrate_alone(
                    path,
                    key,
                    &self.config.sql_functions,
                    &plan,
                    from,
                    self.config.function_args,
                )?;
                harden::attach_in_window(
                    &mut self.db,
                    path,
                    LOCAL_SCHEMA,
                    harden::AttachPermits::Write,
                )?;
            }
        }
        Ok(())
    }

    /// Attach a source of fresh access tokens, consulted on every
    /// [`attach`](Self::attach) so a reconnect silently refreshes the access
    /// token from the stored refresh token with no user interaction. The first
    /// connect used `config.login`, so a native client sets that to a token it
    /// acquired interactively and this to its silent-refresh source.
    #[must_use]
    pub fn with_token_source(mut self, source: AccessTokenSource) -> Self {
        self.token_source = Some(source);
        self
    }

    /// Give this connection the device's keys, the enrolment task's steering
    /// and the device's certificate clock, device identity only. A restarted
    /// device reached its server before the keys were handed over, so the bind
    /// it owed at the handshake arms here, on the live wire, once they arrive.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the deferred bind cannot be signed or sent.
    #[cfg(feature = "device-identity")]
    pub(crate) async fn with_device_writer(
        &mut self,
        keys: Arc<dyn crate::enrolment::DeviceKeys>,
        steering: tokio::sync::mpsc::UnboundedSender<crate::enrolment::Command>,
        clock: fn() -> std::time::SystemTime,
    ) -> Result<(), ClientError> {
        self.writer_keys = Some(keys);
        self.steering = Some(steering);
        self.device_clock = clock;
        if self.wire.is_some() {
            self.plan_bind().await?;
            self.flush_writer_tasks().await?;
        }
        Ok(())
    }

    /// Give this connection a transport: greet the server with the highest
    /// applied cursor and the writer this run writes as, and keep every piece
    /// of local state (replica, outbox, the writer queues, the
    /// sequence counters).
    ///
    /// One method for both arrivals, because they are one operation. A
    /// connection opened offline reaching a server for the first time and a
    /// live connection replacing a dropped transport differ only in whether a
    /// resume credential exists to present, and the server settles the rest.
    ///
    /// The ack's frontier retires nothing locally: the bound writer's whole
    /// queue is resent in order, and the server re-answers the entries at or
    /// below its frontier from its settled record, so a refusal the client
    /// never saw still rolls back, and the upload path stays exactly-once
    /// across the gap, however long it was. The dirty flag is forced so
    /// writes captured but never pushed re-flush. A re-declared subscription
    /// replays what the server retained past the cursor, or full-resyncs.
    ///
    /// # Errors
    ///
    /// [`ClientError`] on a transport or handshake failure. The connection
    /// keeps whatever it had, so a caller can try again with another
    /// transport, and one that had nothing stays usable for local reads.
    /// [`ClientError::Standalone`] on a standalone replica, which has no
    /// server.
    pub async fn attach(&mut self, mut transport: T) -> Result<(), ClientError> {
        self.refuse_standalone(StandaloneRefusal::Server)?;
        let now = clock::now_secs(&mut self.db)?;
        // Durable authorization is loaded before the first handshake.
        self.prepare_share_keys().await?;
        // A run armed on an earlier transport is judged again against this grant.
        self.restore = None;
        let (writer, settled_through) = self.writer_handshake()?;
        let ack = self
            .attach_handshake(&mut transport, writer, settled_through, now)
            .await?;
        let bound = self.apply_writer_grant(writer, ack.writer)?;
        let frontier = match bound {
            Some(WriterRef::Number(_)) => ack.writer.map(|grant| grant.frontier),
            _ => None,
        };
        if let (Some(rewound), Some(frontier)) = (bound, frontier)
            && self.rewound(&rewound, frontier)
            && !self.arm_restore(rewound, frontier)?
        {
            self.abandon_rewound(rewound)?;
            return Err(ClientError::WriterRewound { writer: rewound });
        }
        if let (Some(writer), Some(frontier)) = (bound, frontier) {
            self.settle_after_catch_up(writer, frontier)?;
        }
        self.run = Some(Run {
            session_handle: ack.session_handle,
            resume_token: ack.resume_token,
            schema_version: ack.schema_version,
        });
        #[cfg(feature = "device-identity")]
        {
            self.handshakes += 1;
        }
        self.courier_audit.disconnected();
        self.open_snapshots.clear();
        self.ended.clear();
        if let Some(shared) = &self.last_cursor {
            let _suspended = ExemptWrites::raise(&self.write_flags);
            subscriptions::freeze_cursors(&mut self.db, shared)?;
        }
        self.wire = Some(Wire {
            transport,
            connection_id: ack.connection_id,
            push: ack.push,
            push_attach_pending: ack.push,
            durable: ack.durable,
            #[cfg(feature = "device-identity")]
            challenge: ack.challenge,
            #[cfg(feature = "device-identity")]
            number: ConnectionNumber(self.handshakes),
            held_notices: Vec::new(),
        });
        // The ack is the first inbound frame, so the clock starts with it.
        self.keepalive = KeepalivePhase::Idle {
            last_inbound: Moment::now(&SystemClock),
        };
        self.keepalive_armed += 1;
        self.history_cleared = false;
        self.bound_writer = bound;
        self.forget_sent();
        self.share_key_settled = self.share_key_generation;
        self.attach_replay = AttachReplay::Pending { frontier };
        self.durable_attached(ack.durable)?;
        // The sunset, when the ack named it, goes before the connected
        // notice, so an application reading the stream sees the prompt it
        // owes its user before the state that made it urgent (R107).
        if let Some(at_secs) = ack.sunset_at_secs {
            self.notices.push_back(ClientEvent::Sunset { at_secs });
        }
        self.notices
            .push_back(ClientEvent::SyncStatus(SyncStatus::Connected));
        // Relaxed: same-task flag, no ordering dependency.
        self.dirty.store(true, Ordering::Relaxed);
        // The durable record alone stands for what is owed at a fresh
        // connection, so a queue an operation left behind no connection goes
        // before the re-queueing and nothing sends twice.
        self.writer_tasks.clear();
        #[cfg(feature = "device-identity")]
        self.plan_bind().await?;
        // A retirement owed before the last connection is re-sent here, queued
        // behind any bind so the connection is bound before it retires.
        self.queue_retirements()?;
        self.flush_writer_tasks().await?;
        self.resume_replay().await?;
        // The deployment's courier path stands from the ack, the session's
        // ranges, exclusions and candidates fresh (R78 decision 1).
        #[cfg(feature = "peer")]
        self.reset_courier_state(ack.courier);
        // The session's asks go out once the replay stands, one per author,
        // the resync's retained ones beside them when the row owes them.
        #[cfg(feature = "peer")]
        self.plan_provisional_asks().await?;
        self.finish_push_attach().await?;
        self.send_durable_protocol().await
    }

    /// Finish the attach's push uploads across a caller's interruption.
    async fn finish_push_attach(&mut self) -> Result<(), ClientError> {
        if self
            .wire
            .as_ref()
            .is_some_and(|wire| wire.push_attach_pending)
        {
            self.send_push_binding().await?;
            self.set_presence(self.foreground).await?;
            if let Some(wire) = self.wire.as_mut() {
                wire.push_attach_pending = false;
            }
        }
        Ok(())
    }

    /// Send the process's current push binding when the server accepts it.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Transport`] when sending fails.
    pub async fn send_push_binding(&mut self) -> Result<(), ClientError> {
        if !self.wire.as_ref().is_some_and(|wire| wire.push) {
            self.push_registration.mark_unchanged();
            return Ok(());
        }
        #[cfg(all(feature = "pushups", not(target_family = "wasm")))]
        push::refresh_permission().await;
        let binding = self.push_registration.borrow_and_update().binding();
        if let Some(binding) = binding {
            self.send_push_control(ControlMessage::BindPush(binding))
                .await?;
        }
        Ok(())
    }

    /// Remember the owner's presence and report it to a push-enabled server,
    /// then acknowledge the changes a foreground owner now sees.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Transport`] when sending fails.
    pub async fn set_presence(&mut self, foreground: bool) -> Result<(), ClientError> {
        self.foreground = foreground;
        self.send_push_control(ControlMessage::Presence(
            connetto_core::messages::Presence { foreground },
        ))
        .await?;
        self.acknowledge_unread().await
    }

    async fn send_push_control(&mut self, message: ControlMessage) -> Result<(), ClientError> {
        let Some(wire) = self.wire.as_mut().filter(|wire| wire.push) else {
            return Ok(());
        };
        if let Err(error) = wire.transport.send_control(message).await {
            self.disconnected();
            return Err(ClientError::Transport(error.to_string()));
        }
        Ok(())
    }

    fn queue_retirements(&mut self) -> Result<(), ClientError> {
        for (writer, secret) in load_retires(&mut self.db)? {
            self.writer_tasks.push_back(WriterTask {
                kind: WriterTaskKind::Retire(writer, secret),
                request_id: writer_request_id(),
                deadline: crate::away::SystemClock.monotonic() + WRITER_ANSWER_WAIT,
            });
        }
        Ok(())
    }

    /// Finishes post-handshake replay after an outer operation temporarily
    /// yielded the connection for local work.
    ///
    /// Calling this after a completed attach is a no-op.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when pending mutation or subscription replay fails.
    pub async fn resume_attach(&mut self) -> Result<(), ClientError> {
        self.resume_replay().await?;
        self.finish_push_attach().await
    }

    async fn resume_replay(&mut self) -> Result<(), ClientError> {
        let AttachReplay::Pending { frontier } = self.attach_replay else {
            return Ok(());
        };
        // Boxed, so every caller's future stays clear of the send path's frames.
        Box::pin(self.reconcile_pending(frontier)).await?;
        self.replay_subscriptions().await?;
        self.attach_replay = AttachReplay::Idle;
        self.end_caught_up()
    }

    /// Make `writer`'s provisional rows through `frontier` replaceable by the
    /// catch-up's patches, and drop what is left once it has delivered.
    fn settle_after_catch_up(
        &mut self,
        writer: WriterRef,
        frontier: u64,
    ) -> Result<(), ClientError> {
        if frontier == 0 {
            return Ok(());
        }
        self.note_settling(writer, frontier)?;
        self.note_relay_settlement(writer, frontier, SettlementKind::Ahead);
        let end = self.catch_up_ends.entry(writer).or_default();
        *end = (*end).max(frontier);
        Ok(())
    }

    /// Record that `writer`'s writes through `through` are settled, so a
    /// later patch replaces their provisional rows row by row. Records
    /// nothing when the replica holds no provisional row of them.
    fn note_settling(&mut self, writer: WriterRef, through: u64) -> Result<(), ClientError> {
        let id = writer_id(&writer);
        let stored = seq_storage(through)?;
        if stored <= derived::dropped_mark(&mut self.db, &id)?
            || !derived::has_held_through(&mut self.db, &id, stored)?
        {
            return Ok(());
        }
        let settling = self.settling.entry(writer).or_default();
        *settling = (*settling).max(through);
        Ok(())
    }

    /// Tell a relaying hub that `writer`'s writes through `through` settled.
    fn note_relay_settlement(&mut self, writer: WriterRef, through: u64, kind: SettlementKind) {
        if let Some(notices) = &mut self.relay_notices {
            notices.push(RelayNotice::WritesSettled {
                writer,
                through_seq: through,
                kind,
            });
        }
    }

    /// Drop what the catch-up frontiers left, once the catch-up has delivered
    /// every row it owes on a live wire.
    fn end_caught_up(&mut self) -> Result<(), ClientError> {
        if self.catch_up_ends.is_empty()
            || self.wire.is_none()
            || !matches!(self.attach_replay, AttachReplay::Idle)
            || !self.open_snapshots.is_empty()
            || !self.resyncing.is_empty()
            || self.membership_fence.is_some()
            || self.catch_up_fence.is_some()
            || self.declaration_fence.is_some()
        {
            return Ok(());
        }
        for (writer, through) in core::mem::take(&mut self.catch_up_ends) {
            self.drop_derived_through(writer, through)?;
            self.note_relay_settlement(writer, through, SettlementKind::End);
        }
        Ok(())
    }

    /// Raise the bound writer's next sequence to the frontier the handshake
    /// reported and replay the queue in order, nothing at or below the
    /// frontier retired locally, the server re-answering it from its record.
    async fn reconcile_pending(&mut self, frontier: Option<u64>) -> Result<(), ClientError> {
        if let (Some(writer), Some(frontier)) = (self.bound_writer, frontier)
            && let Some(queue) = self.writers.get_mut(&writer)
        {
            let raised = frontier.saturating_add(1).max(queue.next_seq);
            if raised != queue.next_seq {
                queue.next_seq = raised;
                persist_writer_state(&mut self.db, &writer, queue.next_seq, &queue.head)?;
            }
        }
        self.replay_pending().await
    }

    /// Replays the bound writer's unacknowledged entries on the current
    /// transport, each carrying its writer, its sequence and its provenance,
    /// stopping at the first entry another major's entry holds back (R31).
    ///
    /// Calling this while offline leaves the durable queues untouched.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when encoding or sending a queued entry fails.
    pub async fn replay_pending(&mut self) -> Result<(), ClientError> {
        let Some((writer, sends)) = self.queued_sends(0) else {
            return Ok(());
        };
        for (seq, changeset, provenance) in sends {
            self.send_mutation(writer, seq, &changeset, provenance.as_ref())
                .await?;
        }
        Ok(())
    }

    /// Send the bound writer's entries this transport has not carried yet,
    /// as [`replay_pending`](Self::replay_pending) sends them.
    async fn send_unsent(&mut self) -> Result<(), ClientError> {
        let after = self
            .bound_writer
            .and_then(|writer| self.writers.get(&writer))
            .map_or(0, |queue| queue.sent_through);
        let Some((writer, sends)) = self.queued_sends(after) else {
            return Ok(());
        };
        for (seq, changeset, provenance) in sends {
            self.send_mutation(writer, seq, &changeset, provenance.as_ref())
                .await?;
        }
        Ok(())
    }

    /// The bound writer and its queued entries above sequence `after`, in
    /// sequence order, up to the first entry another major's entry holds
    /// back (R31). None while offline or unbound.
    fn queued_sends(&self, after: u64) -> Option<(WriterRef, Vec<QueuedSend>)> {
        let writer = self.bound_writer.filter(|_| self.is_connected())?;
        let queue = self.writers.get(&writer)?;
        // The drain re-sends a run's older-major prefix first (R78 decision 27).
        if self.run_holds_older_major(writer) {
            return Some((writer, Vec::new()));
        }
        let held_from = self.held_from();
        // A restore's run goes first, since its sequences precede the queue's.
        let restored = self
            .restore
            .as_ref()
            .filter(|restore| restore.writer == writer)
            .into_iter()
            .flat_map(|restore| restore.entries.range(after.saturating_add(1)..))
            .map(|(seq, entry)| (*seq, entry.changeset.clone(), entry.provenance));
        let queued = queue
            .pending
            .range(after.saturating_add(1)..)
            .take_while(|(_, entry)| {
                !self.held_major(entry.major)
                    && held_from.is_none_or(|position| entry.position < position)
            })
            .map(|(seq, entry)| (*seq, entry.changeset.clone(), entry.provenance));
        Some((writer, restored.chain(queued).collect()))
    }

    /// The lowest append position among the queued entries another major
    /// captured. This major's wire sends nothing queued at or after it, so no
    /// write lands ahead of an earlier one only its own major can apply (R31).
    fn held_from(&self) -> Option<u64> {
        self.lowest_position_outside(self.config.schema_major)
    }

    /// Handshake over `transport` presenting `writer`, carrying an unknown
    /// or retired number's tail to a live writer before the refusal returns.
    async fn attach_handshake(
        &mut self,
        transport: &mut T,
        writer: WriterRequest,
        settled_through: Option<u64>,
        now: i64,
    ) -> Result<HandshakeOk, ClientError> {
        self.prune_expired_holders()?;
        let completed_memberships = if self.last_cursor.is_some() {
            subscriptions::completed_memberships(&mut self.db)?
        } else {
            Vec::new()
        };
        let resume_cursors = subscriptions::resume_cursors(&mut self.db)?;
        let answer = exchange_handshake(
            transport,
            HandshakeInput {
                config: &self.config,
                token_source: self.token_source.as_ref(),
                resume: self.last_cursor.as_ref(),
                cursor_subjects: self.cursor_subjects.as_deref(),
                completed_memberships,
                resume_cursors,
                resume_token: self.run.as_ref().map(|run| run.resume_token.as_str()),
                writer,
                settled_through,
                now,
            },
        )
        .await;
        if let Err(ClientError::Refused {
            reason: reason @ (FatalErrorReason::WriterUnknown | FatalErrorReason::WriterRetired),
        }) = &answer
            && let WriterRequest::Number { number, .. } = writer
        {
            self.carry_to_live(WriterRef::Number(number), carry_after(reason));
        }
        answer
    }

    /// The writer to present at the next handshake, with how much of it the
    /// server has already settled. A number's unsent tail outlives a device's
    /// bind, and an unissued tail takes its fresh number first, so a fresh
    /// number is asked whenever any writer's tail waits.
    fn writer_handshake(&mut self) -> Result<(WriterRequest, Option<u64>), ClientError> {
        let mut number = self.number_identity();
        // A number this replica holds no secret for can never be named
        // again (R70 decision 22), so its tail travels to a fresh number.
        if let Some(held) = number
            && self.number_secret(held).is_none()
        {
            self.carry_to_live(WriterRef::Number(held), Carry::Abandoned);
            number = None;
        }
        let number_tail = number.is_some_and(|number| {
            self.writers
                .get(&WriterRef::Number(number))
                .is_some_and(|queue| !queue.pending.is_empty())
        });
        if number_tail {
            let number = number.expect("a tail names its writer");
            return Ok(self.present_number(number));
        }
        // An unissued tail settles under its own fresh number first, or a
        // device handshake would queue it behind the device's later entries.
        let unissued_tail = self
            .writers
            .get(&unissued())
            .is_some_and(|queue| !queue.pending.is_empty());
        if unissued_tail {
            return Ok((issue_request(), None));
        }
        if self.device_bindable()? {
            return Ok((WriterRequest::Device, None));
        }
        match number {
            Some(number) => Ok(self.present_number(number)),
            None => Ok((issue_request(), None)),
        }
    }

    /// The secret the number writer `number` was issued under, if this
    /// replica holds one.
    fn number_secret(&self, number: u64) -> Option<WriterSecret> {
        self.writers
            .get(&WriterRef::Number(number))
            .and_then(|queue| queue.secret)
    }

    /// The handshake request naming the held number `number` with its
    /// secret, and how much of it the server has settled.
    fn present_number(&self, number: u64) -> (WriterRequest, Option<u64>) {
        let secret = self
            .number_secret(number)
            .expect("a presented number holds its secret");
        (
            WriterRequest::Number { number, secret },
            Some(self.settled_through(&WriterRef::Number(number))),
        )
    }

    /// The number writer this replica holds, if any, the unissued one
    /// held back, it waits for the server to issue its number.
    fn number_identity(&self) -> Option<u64> {
        self.writers.keys().find_map(|writer| match writer {
            WriterRef::Number(number) if *number != UNISSUED_NUMBER => Some(*number),
            _ => None,
        })
    }

    /// How much of one writer the server has settled, the retired prefix of
    /// its queue, contiguous from sequence one, or the whole queue when it
    /// holds nothing.
    fn settled_through(&self, writer: &WriterRef) -> u64 {
        match self.writers.get(writer) {
            Some(queue) => queue
                .pending
                .keys()
                .next()
                .copied()
                .map_or(queue.next_seq.saturating_sub(1), |seq| {
                    seq.saturating_sub(1)
                }),
            None => 0,
        }
    }

    /// Whether a device handshake would be answered `Bound`, device identity only.
    #[cfg_attr(
        not(feature = "device-identity"),
        expect(
            clippy::unused_self,
            clippy::unnecessary_wraps,
            reason = "the device-only body is the only user of self and the only error source"
        )
    )]
    fn device_bindable(&mut self) -> Result<bool, ClientError> {
        #[cfg(not(feature = "device-identity"))]
        {
            Ok(false)
        }
        #[cfg(feature = "device-identity")]
        {
            let device_holds = self
                .writers
                .keys()
                .any(|writer| matches!(writer, WriterRef::Device(_)));
            if !device_holds {
                return Ok(false);
            }
            let Some(held) = self.device_certificate()? else {
                return Ok(false);
            };
            // A completed retirement excludes the key before the enrolment
            // task's cleanup runs, so a not-yet-cleared certificate does not
            // make it bindable.
            let key_id = *held.leaf.identity().key().as_bytes();
            if self.retired_keys.contains(&key_id) {
                return Ok(false);
            }
            Ok(matches!(
                crate::enrolment::Standing::of(Some(&held), (self.device_clock)()),
                crate::enrolment::Standing::Fresh | crate::enrolment::Standing::Aging
            ))
        }
    }

    /// Fold the ack's grant into the writer state, moving the unissued
    /// queue to the issued number, and return the writer the connection now
    /// writes as, absent until a device bind is answered.
    fn apply_writer_grant(
        &mut self,
        request: WriterRequest,
        granted: Option<WriterGrant>,
    ) -> Result<Option<WriterRef>, ClientError> {
        match request {
            WriterRequest::Issue { secret } => {
                let grant = granted.ok_or_else(|| {
                    ClientError::Protocol("the server issued no writer to an issue".to_owned())
                })?;
                if grant.number == UNISSUED_NUMBER {
                    return Err(ClientError::Protocol(
                        "the server issued the unissued number".to_owned(),
                    ));
                }
                if grant.frontier != 0 {
                    return Err(ClientError::Protocol(
                        "a fresh number arrived with a frontier".to_owned(),
                    ));
                }
                let number = WriterRef::Number(grant.number);
                {
                    let _suspended = ExemptWrites::raise(&self.write_flags);
                    let queue = self.writers.get(&unissued());
                    self.db.transaction::<(), ClientError, _>(|db| {
                        let (next_seq, head) = if let Some(queue) = queue {
                            rekey_writer(db, &unissued(), &number)?;
                            (queue.next_seq, &queue.head)
                        } else {
                            (1, &GENESIS)
                        };
                        persist_writer_state(db, &number, next_seq, head)?;
                        persist_writer_secret(db, &number, secret.as_ref())
                    })?;
                }
                let mut queue = self
                    .writers
                    .remove(&unissued())
                    .unwrap_or_else(WriterQueue::fresh);
                queue.secret = secret;
                if let Some(rekeys) = &mut self.relay_notices {
                    rekeys.extend(queue.pending.keys().map(|sequence| {
                        RelayNotice::MutationRekey(MutationRekey {
                            previous_writer: unissued(),
                            previous_seq: *sequence,
                            writer: number,
                            client_seq: *sequence,
                        })
                    }));
                }
                self.writers.insert(number, queue);
                Ok(Some(number))
            }
            WriterRequest::Number { number, .. } => {
                let grant = granted.ok_or_else(|| {
                    ClientError::Protocol("the server answered a number without a grant".to_owned())
                })?;
                if grant.number != number {
                    return Err(ClientError::Protocol(
                        "the server confirmed another number than the handshake named".to_owned(),
                    ));
                }
                // The handshake names only a number whose queue this replica
                // holds, its secret beside it, so the queue already stands.
                Ok(Some(WriterRef::Number(number)))
            }
            WriterRequest::Device => {
                if granted.is_some() {
                    return Err(ClientError::Protocol(
                        "the server answered a device handshake with a grant".to_owned(),
                    ));
                }
                // The unissued queue holds this replica's own writes awaiting a
                // writer, so it joins the device's queue, without provenance,
                // since it never sat under a writer the server knows.
                #[cfg(feature = "device-identity")]
                if let Ok(Some(held)) = self.device_certificate() {
                    let key_id = *held.leaf.identity().key().as_bytes();
                    self.carry_writers(&[unissued()], &WriterRef::Device(key_id), Carry::Named)?;
                }
                Ok(None)
            }
        }
    }

    /// Sign the device's bind for this connection's challenge and queue it,
    /// sent at once for a device handshake and held for the number's tail to
    /// settle otherwise, device identity only.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the device key cannot be opened or will not sign.
    #[cfg(feature = "device-identity")]
    async fn plan_bind(&mut self) -> Result<(), ClientError> {
        if !self.device_bindable()? {
            return Ok(());
        }
        // Already bound as the device, so the bind stands and no new one is owed.
        if matches!(self.bound_writer, Some(WriterRef::Device(_))) {
            return Ok(());
        }
        // The build hands the device's keys over after the handshake on a
        // restarted device, so a bind that cannot be signed yet defers to the
        // keys arriving, not a failure.
        if self.writer_keys.is_none() {
            return Ok(());
        }
        let task = self.bind_task().await?;
        // A bind owed for this key supersedes any queued bind for another,
        // the selected writer having moved, so the stale one drops rather
        // than sending for a writer the replica no longer writes as.
        if let WriterTaskKind::Bind { key_id, .. } = &task.kind {
            self.writer_tasks.retain(|queued| {
                !matches!(
                    &queued.kind,
                    WriterTaskKind::Bind { key_id: other, .. } if other != key_id
                )
            });
        }
        if self.bound_writer.is_none() {
            self.writer_tasks.push_back(task);
        } else {
            self.pending_bind = Some(task);
        }
        Ok(())
    }

    /// The bind this connection would send, signed against the challenge it
    /// opened with.
    #[cfg(feature = "device-identity")]
    async fn bind_task(&mut self) -> Result<WriterTask, ClientError> {
        let challenge = self
            .wire
            .as_ref()
            .and_then(|wire| wire.challenge)
            .ok_or_else(|| {
                ClientError::Protocol("the connection opened without a challenge".to_owned())
            })?;
        let keys = self.writer_keys.as_ref().ok_or_else(|| {
            ClientError::Protocol("the device holds no keys to bind with".to_owned())
        })?;
        let opened = keys.open().await?;
        let key: Arc<dyn DeviceKey> = Arc::from(opened.key);
        self.opened_key = Some(Arc::clone(&key));
        let key_id = *connetto_core::device_cert::key_id(&*key).as_bytes();
        let signature = key.sign(&writer_bind_message(&challenge)).map_err(|err| {
            ClientError::DeviceChip(crate::device_key::ChipError::Failed(Box::new(err)))
        })?;
        let queue = self
            .writers
            .entry(WriterRef::Device(key_id))
            .or_insert_with(WriterQueue::fresh);
        {
            let _suspended = ExemptWrites::raise(&self.write_flags);
            persist_writer_state(
                &mut self.db,
                &WriterRef::Device(key_id),
                queue.next_seq,
                &queue.head,
            )?;
        }
        Ok(WriterTask {
            kind: WriterTaskKind::Bind { key_id, signature },
            request_id: writer_request_id(),
            deadline: crate::away::SystemClock.monotonic() + WRITER_ANSWER_WAIT,
        })
    }

    /// Send the front queued bind or retirement, one in flight at a time.
    ///
    /// # Errors
    ///
    /// [`ClientError::Transport`] when the send fails.
    async fn flush_writer_tasks(&mut self) -> Result<(), ClientError> {
        if self.writer_in_flight.is_some() {
            return Ok(());
        }
        let Some(wire) = self.wire.as_mut() else {
            return Ok(());
        };
        let Some(task) = self.writer_tasks.pop_front() else {
            return Ok(());
        };
        let message = match &task.kind {
            #[cfg(feature = "device-identity")]
            WriterTaskKind::Bind { key_id, signature } => ControlMessage::BindDevice(BindDevice {
                request_id: task.request_id.clone(),
                key_id: *key_id,
                signature: signature.clone(),
            }),
            WriterTaskKind::Retire(writer, secret) => ControlMessage::RetireWriter(RetireWriter {
                request_id: task.request_id.clone(),
                writer: *writer,
                secret: *secret,
            }),
        };
        wire.transport
            .send_control(message)
            .await
            .map_err(|err| ClientError::Transport(err.to_string()))?;
        self.writer_in_flight = Some(task);
        Ok(())
    }

    /// Drop the connection when its writer answer overran the bound, the
    /// pump redials and the next connection re-sends the bind or retirement.
    fn check_writer_deadlines(&mut self) {
        if self
            .writer_in_flight
            .as_ref()
            .is_some_and(|task| crate::away::SystemClock.monotonic() >= task.deadline)
        {
            tracing::warn!("the writer answer overran its bound, dropping the connection");
            self.disconnected();
        }
    }

    /// Plan the session's provisional asks (R77 decision 11) for every author
    /// whose provisional records or unretained entries the replica holds and
    /// whose signed offer it stores, the author's sequences in ascending
    /// chunks of one manifest frame, one ask each.
    ///
    /// An author the replica holds no stored offer from is never asked, its
    /// rows waiting for the author's frontier over a link.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the records or the offers cannot be read or a
    /// send fails.
    #[cfg(feature = "peer")]
    async fn plan_provisional_asks(&mut self) -> Result<(), ClientError> {
        let mut by_author: BTreeMap<Vec<u8>, Vec<i64>> = BTreeMap::new();
        for row in provisional::rows(&mut self.db)? {
            if row.state == provisional::ProvisionalState::Provisional {
                by_author
                    .entry(row.author.clone())
                    .or_default()
                    .push(row.seq);
            }
        }
        // Every stored entry but the retained awaits its ruling, a provisional
        // one whose records a patch confirmed among them (R115 decision 1).
        for (author, seq) in peer::unretained(&mut self.db)? {
            by_author.entry(author).or_default().push(seq);
        }
        for (author, seqs) in by_author {
            // An author without a stored offer or a 32-byte key asks for
            // nothing.
            self.queue_author_asks(&author, seqs, false)?;
        }
        // Every session asks about the retained rows after these (R114 decision 1).
        self.plan_retained_asks()?;
        self.flush_provisional_asks().await
    }

    /// Queue the session's asks about the authors' retained rows, one per
    /// manifest frame of an author's sequences (R114 decision 1).
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the rows or the offers cannot be read.
    #[cfg(feature = "peer")]
    fn plan_retained_asks(&mut self) -> Result<(), ClientError> {
        let mut by_author: BTreeMap<Vec<u8>, Vec<i64>> = BTreeMap::new();
        for (author, seq) in peer::retained_rows(&mut self.db)? {
            by_author.entry(author).or_default().push(seq);
        }
        for (author, seqs) in by_author {
            self.queue_author_asks(&author, seqs, true)?;
        }
        Ok(())
    }

    /// Queue an author's provisional asks, one per manifest frame of its
    /// sequences up to the stored offer's frontier (R77, R78 decision 52).
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the stored offer cannot be read.
    #[cfg(feature = "peer")]
    fn queue_author_asks(
        &mut self,
        author: &[u8],
        mut seqs: Vec<i64>,
        retained: bool,
    ) -> Result<(), ClientError> {
        let Ok(key) = <[u8; 32]>::try_from(author) else {
            return Ok(());
        };
        let Some(offer) = exchange::offer_of(&mut self.db, &key)? else {
            return Ok(());
        };
        // The server refuses a whole ask naming a sequence past the offer's
        // frontier, so a later sequence waits for the author's next offer.
        let Some(frontier) = rmp_serde::from_slice::<connetto_core::exchange::SignedOffer>(&offer)
            .ok()
            .and_then(|signed| signed.offer.frontier().map(|frontier| frontier.seq))
        else {
            return Ok(());
        };
        seqs.sort_unstable();
        seqs.dedup();
        let seqs: Vec<u64> = seqs
            .into_iter()
            .map(|seq| u64::try_from(seq).unwrap_or(u64::MAX))
            .filter(|seq| *seq <= frontier)
            .collect();
        for chunk in seqs.chunks(connetto_core::exchange::MAX_MANIFEST_ROWS) {
            self.provisional.pending.push_back(ProvisionalAsk {
                author: key,
                request_id: provisional_request_id(),
                offer: offer.clone(),
                seqs: chunk.to_vec(),
                retained,
            });
        }
        Ok(())
    }

    /// Send the next queued provisional ask, one at a time, and register it
    /// among this connection's sent asks.
    ///
    /// # Errors
    ///
    /// [`ClientError::Transport`] when the send fails.
    #[cfg(feature = "peer")]
    async fn flush_provisional_asks(&mut self) -> Result<(), ClientError> {
        if self.provisional.in_flight.is_some() {
            return Ok(());
        }
        let Some(wire) = self.wire.as_mut() else {
            return Ok(());
        };
        let Some(ask) = self.provisional.pending.pop_front() else {
            return Ok(());
        };
        wire.transport
            .send_control(ControlMessage::ProvisionalStatus(
                connetto_core::messages::ProvisionalStatus {
                    request_id: ask.request_id.clone(),
                    author: ask.author,
                    offer: ask.offer.clone(),
                    seqs: ask.seqs.clone(),
                },
            ))
            .await
            .map_err(|err| ClientError::Transport(err.to_string()))?;
        let request_id = ask.request_id.clone();
        self.provisional.sent.insert(ask.request_id.clone(), ask);
        self.provisional.in_flight = Some(SentAsk {
            request_id,
            deadline: crate::away::SystemClock.monotonic() + PROVISIONAL_ASK_WAIT,
        });
        Ok(())
    }

    /// Drop the ask `related_to` names, and forget it from the sent asks on
    /// a refusal, the server having opened nothing of it, keeping it on a
    /// lapse for the push the server still owes (R77 slice 11), naming the
    /// ask's author so the courier candidates can restate.
    #[cfg(feature = "peer")]
    fn drop_provisional_ask(
        &mut self,
        related_to: Option<&str>,
        forget_sent: bool,
    ) -> Option<[u8; 32]> {
        let related_to = related_to?;
        let author = self.provisional.sent.get(related_to).map(|ask| ask.author);
        if self
            .provisional
            .in_flight
            .as_ref()
            .is_some_and(|sent| sent.request_id == related_to)
        {
            self.provisional.in_flight = None;
            self.provisional
                .pending
                .retain(|ask| ask.author != author.expect("the in-flight ask was sent"));
        }
        if forget_sent {
            self.provisional.sent.remove(related_to);
        }
        author
    }

    /// Drop the wait on an over-bound provisional ask, which re-ows itself at
    /// the next session (R77 decision 11), restating the author's courier
    /// candidates on the way.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the rows or the stored offer cannot be read.
    #[cfg(feature = "peer")]
    fn check_provisional_deadlines(&mut self) -> Result<(), ClientError> {
        let Some(sent) = self.provisional.in_flight.as_ref() else {
            return Ok(());
        };
        if crate::away::SystemClock.monotonic() >= sent.deadline {
            tracing::debug!("the provisional ruling overran its bound, dropping the ask");
            let request_id = sent.request_id.clone();
            if let Some(author) = self.drop_provisional_ask(Some(request_id.as_str()), false) {
                self.raise_courier_candidates_if_changed(author)?;
            }
        }
        Ok(())
    }

    /// Apply a ruling's verdicts for the ask it names among this connection's
    /// sent asks, skipping a sequence whose record no longer awaits a verdict,
    /// and hand the queue on only when that ask is the in-flight one (R77
    /// slice 11).
    ///
    /// # Errors
    ///
    /// [`ClientError`] when a verdict cannot be applied or a send fails.
    #[cfg(feature = "peer")]
    async fn settle_provisional_ask(
        &mut self,
        answer: &connetto_core::messages::ProvisionalVerdicts,
    ) -> Result<Option<ClientEvent>, ClientError> {
        // A ruling that names no ask this connection sent stands ignored (R77).
        let Some(sent) = self.provisional.sent.get(&answer.request_id) else {
            return Ok(Some(ClientEvent::NonFatal {
                related_to: Some(answer.request_id.clone()),
                detail: "a provisional ruling arrived with no open ask".to_owned(),
            }));
        };
        let author = sent.author;
        let retained = sent.retained;
        let mut applied = false;
        for (seq, verdict) in &answer.verdicts {
            if self.settle_verdict_row(&author, *seq, verdict, false)? {
                applied = true;
                if matches!(verdict, connetto_core::exchange::Verdict::Pending) {
                    self.courier.heard.entry(author).or_default().insert(*seq);
                }
                continue;
            }
            if retained
                && matches!(verdict, connetto_core::exchange::Verdict::Pending)
                && self.courier.marked.entry(author).or_default().insert(*seq)
            {
                self.courier.heard.entry(author).or_default().insert(*seq);
                applied = true;
            }
        }
        // A ruling stands for the author, so its rows wait no longer for one
        // held back by a courier refusal (R78 slice 4).
        if matches!(
            self.courier.excluded.get(&author),
            Some(CourierExclusion::NextRuling)
        ) {
            self.courier.excluded.remove(&author);
        }
        self.raise_courier_candidates_if_changed(author)?;
        // Only the in-flight ask's ruling hands the queue on (R77 slice 11).
        if self
            .provisional
            .in_flight
            .as_ref()
            .is_some_and(|sent| sent.request_id == answer.request_id)
        {
            self.provisional.in_flight = None;
            self.flush_provisional_asks().await?;
        }
        Ok(applied.then(|| ClientEvent::NonFatal {
            related_to: Some(answer.request_id.clone()),
            detail: "a provisional ruling was applied".to_owned(),
        }))
    }

    /// Whether one author's sequence still awaits a verdict, its stored entry
    /// held unretained, or with no stored entry its records standing
    /// provisional (R77 slice 11, R78 held-row table).
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the entry or the records cannot be read.
    #[cfg(feature = "peer")]
    fn seq_awaits_verdict(&mut self, author: &[u8], seq: u64) -> Result<bool, ClientError> {
        let seq = i64::try_from(seq).unwrap_or(i64::MAX);
        match peer::state_of(&mut self.db, author, seq)? {
            Some(peer::HeldState::Retained) => Ok(false),
            Some(
                peer::HeldState::Provisional
                | peer::HeldState::CourierOnly
                | peer::HeldState::DigestOnly,
            ) => Ok(true),
            None => Ok(provisional::records_of_entry(&mut self.db, author, seq)?
                .iter()
                .any(|record| record.state == provisional::ProvisionalState::Provisional)),
        }
    }

    /// Adjudicate one held peer entry on a verdict (R77): a provisional
    /// entry's records move to adjudicated, the rows handing to ordinary
    /// coverage, and the entry is retained until its author's certificate
    /// ends (R78 decision 17). `by_courier` says this device's courier call
    /// carried the verdict.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the entry or the records cannot be read or
    /// written.
    #[cfg(feature = "peer")]
    fn adjudicate_peer_seq(
        &mut self,
        author: &[u8],
        seq: u64,
        by_courier: bool,
    ) -> Result<(), ClientError> {
        let seq = i64::try_from(seq).unwrap_or(i64::MAX);
        let _exempt = ExemptWrites::raise(&self.write_flags);
        let config = &self.config;
        let settled = store_transaction::<_, ClientError>(&mut self.db, config, |db| {
            let settled = match peer::state_of(db, author, seq)? {
                // A record with no stored entry still moves, as R77 left it.
                Some(peer::HeldState::Provisional) | None => {
                    adjudicate_provisional(db, config, author, seq)?
                }
                Some(peer::HeldState::CourierOnly | peer::HeldState::DigestOnly) => false,
                Some(peer::HeldState::Retained) => return Ok(false),
            };
            peer::retain(db, author, seq)?;
            peer::prune_retained(db)?;
            Ok(settled)
        })?;
        if settled {
            self.notices.push_back(ClientEvent::ProvisionalSettled {
                author: author.to_vec(),
                seq,
                by_courier,
            });
        }
        self.settle_pruned_marks()
    }

    /// The retention pass may have taken a marked retained row, so its mark
    /// drops and the author's candidates restate (R78 slice 4).
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the rows or the stored offer cannot be read.
    #[cfg(feature = "peer")]
    fn settle_pruned_marks(&mut self) -> Result<(), ClientError> {
        if self.courier.marked.is_empty() {
            return Ok(());
        }
        let authors: Vec<[u8; 32]> = self.courier.marked.keys().copied().collect();
        for author in authors {
            let marked: Vec<u64> = self.courier.marked[&author].iter().copied().collect();
            let mut dropped = false;
            for seq in marked {
                if peer::state_of(
                    &mut self.db,
                    &author,
                    i64::try_from(seq).unwrap_or(i64::MAX),
                )?
                .is_none()
                {
                    self.courier
                        .marked
                        .get_mut(&author)
                        .expect("the mark stood")
                        .remove(&seq);
                    dropped = true;
                }
            }
            if dropped {
                self.raise_courier_candidates_if_changed(author)?;
            }
        }
        Ok(())
    }

    /// The session's courier state stands fresh from the attach's flag
    /// (R78 decision 1), the previous session's ranges and exclusions gone.
    #[cfg(feature = "peer")]
    fn reset_courier_state(&mut self, on: bool) {
        self.courier.enabled = on;
        self.courier.open = None;
        self.courier.queued.clear();
        self.courier.excluded.clear();
        self.courier.heard.clear();
        self.courier.marked.clear();
        self.courier.raised.clear();
        self.courier.drain_owed = None;
        self.courier.drain_dials = 0;
        self.courier.unserved.clear();
        self.courier_wire = None;
    }

    /// Settle one author's sequence on a verdict (R77, R78 slice 4),
    /// reporting whether the row still awaited it, a row the server ruled
    /// twice changing nothing the second time (decision 44).
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the verdict cannot be applied.
    #[cfg(feature = "peer")]
    fn settle_verdict_row(
        &mut self,
        author: &[u8],
        seq: u64,
        verdict: &connetto_core::exchange::Verdict,
        by_courier: bool,
    ) -> Result<bool, ClientError> {
        let seq_db = i64::try_from(seq).unwrap_or(i64::MAX);
        let abandoned = matches!(verdict, connetto_core::exchange::Verdict::Abandoned);
        // A retained row the session's asks answered Pending ends its
        // candidacy on whatever ruling names it, staying retained unless the
        // ruling is Abandoned (R78 decision 45, R114 decision 2).
        if let Ok(key) = <[u8; 32]>::try_from(author)
            && let Some(mark) = self.courier.marked.get_mut(&key)
            && mark.remove(&seq)
        {
            if abandoned {
                peer::delete_entry(&mut self.db, author, seq_db)?;
            }
            return Ok(true);
        }
        // An Abandoned ruling takes a retained row no candidacy marked
        // (R114 decision 2).
        if abandoned
            && matches!(
                peer::state_of(&mut self.db, author, seq_db)?,
                Some(peer::HeldState::Retained)
            )
        {
            peer::delete_entry(&mut self.db, author, seq_db)?;
            return Ok(true);
        }
        if !self.seq_awaits_verdict(author, seq)? {
            return Ok(false);
        }
        match verdict {
            connetto_core::exchange::Verdict::Applied
            | connetto_core::exchange::Verdict::Settled => {
                self.adjudicate_peer_seq(author, seq, by_courier)?;
            }
            cause @ (connetto_core::exchange::Verdict::Refused(_)
            | connetto_core::exchange::Verdict::Abandoned) => {
                let cause = match cause {
                    connetto_core::exchange::Verdict::Refused(cause) => cause.clone(),
                    _ => connetto_core::exchange::RetractCause::Abandoned,
                };
                self.retract_peer_entry(
                    author,
                    &connetto_core::exchange::Retraction { seq, cause },
                )?;
            }
            connetto_core::exchange::Verdict::Pending => {}
        }
        Ok(true)
    }

    /// The ranges the courier offers one author (R78 slice 4): its held rows
    /// of each major the build's major stands or the stored offer builds,
    /// contiguous from the lowest and running to the offer's frontier, beside
    /// the bodies that cross. `None` when the path is off, the author waits
    /// excluded, or it holds no stored offer.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the cursor or the held rows cannot be read, or a
    /// stored offer does not decode.
    #[cfg(feature = "peer")]
    fn courier_plan(&mut self, author: [u8; 32]) -> Result<Option<CourierPlan>, ClientError> {
        if !self.courier.enabled || self.courier.excluded.contains_key(&author) {
            return Ok(None);
        }
        let Some(build) = self.config.schema_major else {
            return Ok(None);
        };
        let Some((offer, account)) = exchange::offer_and_account(&mut self.db, &author)? else {
            return Ok(None);
        };
        let signed: connetto_core::exchange::SignedOffer = rmp_serde::from_slice(&offer[..])
            .map_err(|_| ClientError::Session("a stored offer does not decode".to_owned()))?;
        // The range runs to the offer's frontier (R78 decision 52), the
        // higher of its signed settled and newest.
        let frontier = signed.offer.frontier().map_or(i64::MAX, |frontier| {
            i64::try_from(frontier.seq).unwrap_or(i64::MAX)
        });
        let marked: Option<Vec<i64>> = self.courier.marked.get(&author).map(|rows| {
            rows.iter()
                .map(|seq| i64::try_from(*seq).unwrap_or(i64::MAX))
                .collect()
        });
        let held = peer::held_at_or_below(&mut self.db, &author, frontier, marked)?;
        Ok(Some(Self::plan_ranges(
            offer,
            account,
            &signed.offer.builds,
            held,
            build,
            self.config.schema_version.as_ref(),
            self.courier.unserved.get(&author),
        )))
    }

    /// Group the held rows into the ranges the call rides (R78 slice 4): one
    /// per major in major order, the majors the build stands or the offer
    /// builds, each contiguous from its first row to a gap or the
    /// manifest's bound, the majors the server no longer serves out.
    #[cfg(feature = "peer")]
    fn plan_ranges(
        offer: Vec<u8>,
        account: rosetta_uuid::Uuid,
        builds: &[(Major, SchemaVersion)],
        held: Vec<peer::HeldRow>,
        build: Major,
        build_version: Option<&SchemaVersion>,
        unserved: Option<&BTreeSet<Major>>,
    ) -> CourierPlan {
        let mut ranges: Vec<PlannedRange> = Vec::new();
        let mut last: Option<(Major, i64)> = None;
        for row in held {
            if row.major > build
                || unserved.is_some_and(|majors| majors.contains(&row.major))
                || (row.major < build && !builds.iter().any(|(major, _)| *major == row.major))
            {
                // The major's rows ride their own dial or wait for the next
                // session, so they hold.
                last = None;
                continue;
            }
            let contiguous =
                last.is_some_and(|(major, seq)| major == row.major && row.seq == seq + 1);
            if !contiguous {
                ranges.push(PlannedRange {
                    major: row.major,
                    version: if row.major == build {
                        build_version.cloned()
                    } else {
                        builds
                            .iter()
                            .find(|(major, _)| *major == row.major)
                            .map(|(_, version)| version.clone())
                    },
                    rows: Vec::new(),
                    bodies: Vec::new(),
                });
            }
            let range = ranges.last_mut().expect("the run stands");
            last = Some((row.major, row.seq));
            if range.rows.len() >= connetto_core::exchange::MAX_MANIFEST_ROWS {
                // The run stands full, so the row and its run's tail hold.
                continue;
            }
            let seq = u64::try_from(row.seq).unwrap_or(u64::MAX);
            range.rows.push(connetto_core::exchange::ManifestRow {
                seq,
                major: row.major,
                origin: row.origin,
                digest: row.digest,
            });
            if let Some(changeset) = row.changeset {
                range.bodies.push((seq, changeset));
            }
        }
        CourierPlan {
            account,
            offer,
            ranges,
        }
    }

    /// One author's courier candidates, the run of its held rows the ranges
    /// stand beside its account, the bytes and the last ruling heard on its
    /// lowest sequence, `None` while the path is off, the author waits
    /// excluded, or it holds no rows to offer (R78 decision 16).
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the cursor or the held rows cannot be read, or a
    /// stored offer does not decode.
    #[cfg(feature = "peer")]
    fn courier_candidate(
        &mut self,
        author: [u8; 32],
    ) -> Result<Option<CourierCandidate>, ClientError> {
        let Some(plan) = self.courier_plan(author)? else {
            return Ok(None);
        };
        let mut seqs: Vec<u64> = Vec::new();
        let mut bytes: u64 = 0;
        for range in &plan.ranges {
            for row in &range.rows {
                seqs.push(row.seq);
            }
            for (_, body) in &range.bodies {
                bytes = bytes.saturating_add(u64::try_from(body.len()).unwrap_or(0));
            }
        }
        if seqs.is_empty() {
            return Ok(None);
        }
        let last = seqs
            .first()
            .filter(|seq| {
                self.courier
                    .heard
                    .get(&author)
                    .is_some_and(|heard| heard.contains(seq))
            })
            .map(|_| connetto_core::exchange::Verdict::Pending);
        Ok(Some(CourierCandidate {
            author: author.to_vec(),
            account: plan.account,
            seqs,
            bytes,
            last,
        }))
    }

    /// The session's courier candidates, one per author with a stored offer,
    /// author order (R78 decision 16), the empty list when the path is off.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the cursors or the held rows cannot be read.
    #[cfg(feature = "peer")]
    pub fn courier_candidates(&mut self) -> Result<Vec<CourierCandidate>, ClientError> {
        let mut candidates = Vec::new();
        for cursor in exchange::all_cursors(&mut self.db)? {
            let Ok(author) = <[u8; 32]>::try_from(cursor.author.as_slice()) else {
                continue;
            };
            if let Some(candidate) = self.courier_candidate(author)? {
                candidates.push(candidate);
            }
        }
        Ok(candidates)
    }

    /// Courier the author's held rows to the server on the main wire (R78
    /// decision 48): the range goes out when none is open, queues behind the
    /// open one otherwise, holds in the queue while the wire the range
    /// would ride still owes the device a bind (the main bind, owed or
    /// deferring to the keys arriving, or the dial's own), and the wait
    /// resolves as the pump settles the answer, the lapse or the session's
    /// end.
    ///
    /// # Errors
    ///
    /// [`CourierError`] when the path is off (`Unavailable`), the author's
    /// range is outstanding or queued (`Busy`), it holds nothing to offer
    /// (`NothingHeld`), it is queued behind a late answer
    /// (`QueuedBehindLateAnswer`), or a send fails. When no device bind can
    /// come this session the call fails at once
    /// `Refused(Uncertified)`, no frame riding and the author standing a
    /// candidate. A held call ends `TimedOut` when its bound runs out and
    /// `SessionLost` when the session ends before the bind answers.
    #[cfg(feature = "peer")]
    pub(crate) async fn courier(&mut self, author: [u8; 32]) -> Result<CourierWait, CourierError> {
        if self.wire.is_none() || !self.courier.enabled {
            return Err(CourierError::Unavailable);
        }
        let busy = self
            .courier
            .open
            .as_ref()
            .is_some_and(|open| open.author == author)
            || self
                .courier
                .queued
                .iter()
                .any(|queued| queued.author == author);
        if busy {
            return Err(CourierError::Busy);
        }
        // A range whose bound already ran out has dropped its wait (decision
        // 33), so a call for another author hears the queue at once.
        if let Some(open) = self.courier.open.as_mut()
            && (open.wait_dropped || crate::away::SystemClock.monotonic() >= open.deadline)
        {
            open.wait_dropped = true;
            if let Some(reply) = open.reply.take() {
                let _ = reply.send(Err(CourierError::TimedOut));
            }
        }
        let Some(plan) = self.courier_plan(author)? else {
            return Err(CourierError::NothingHeld);
        };
        if plan.ranges.is_empty() {
            return Err(CourierError::NothingHeld);
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        // A queued call waits out what is left of the open range's bound,
        // then its own (decision 48).
        let now = crate::away::SystemClock.monotonic();
        let open_deadline = self.courier.open.as_ref().map(|open| {
            open.deadline.saturating_sub(now) + COURIER_RANGE_WAIT + COURIER_CALL_SLACK
        });
        let wait_dropped = self
            .courier
            .open
            .as_ref()
            .is_some_and(|open| open.wait_dropped);
        if let Some(bound) = open_deadline {
            if wait_dropped {
                self.courier.queued.push_back(CourierQueued {
                    author,
                    reply: None,
                    report: None,
                    seqs: None,
                });
                return Err(CourierError::QueuedBehindLateAnswer);
            }
            self.courier.queued.push_back(CourierQueued {
                author,
                reply: Some(tx),
                report: None,
                seqs: None,
            });
            return Ok(CourierWait {
                receiver: rx,
                bound,
            });
        }
        // No open range: ride the call's first range, or hold the call for
        // the session's device bind (decision 48).
        self.open_courier_range(author, plan, tx, rx).await
    }

    /// Ride `plan`'s first range as the open one (decision 48), hold the
    /// call in the queue for the wire's device bind, or fail at once
    /// `Refused(Uncertified)` when no bind can come this session, no frame
    /// riding.
    ///
    /// # Errors
    ///
    /// [`CourierError::Client`] when the send fails, and
    /// [`CourierError::Refused`] with `Uncertified` when no device bind can
    /// come this session.
    #[cfg(feature = "peer")]
    async fn open_courier_range(
        &mut self,
        author: [u8; 32],
        plan: CourierPlan,
        tx: tokio::sync::oneshot::Sender<Result<CourierReport, CourierError>>,
        rx: tokio::sync::oneshot::Receiver<Result<CourierReport, CourierError>>,
    ) -> Result<CourierWait, CourierError> {
        let mut ranges = plan.ranges;
        let range = ranges.remove(0);
        let stance = self.courier_stance(&range).map_err(CourierError::Client)?;
        match stance {
            CourierStance::Uncertified => {
                // No bind can come this session, so the range would ride its
                // wire uncertified: fail at once without sending, the author
                // standing a candidate.
                return Err(CourierError::Refused(
                    connetto_core::exchange::CourierRefusal::Uncertified,
                ));
            }
            CourierStance::Hold => {
                // The wire still owes the device a bind, so the call waits
                // in the queue for the bind's answer rather than ride
                // uncertified.
                self.courier.queued.push_back(CourierQueued {
                    author,
                    reply: Some(tx),
                    report: None,
                    seqs: None,
                });
                let bound = WRITER_ANSWER_WAIT + COURIER_RANGE_WAIT + COURIER_CALL_SLACK;
                return Ok(CourierWait {
                    receiver: rx,
                    bound,
                });
            }
            CourierStance::Ride => {}
        }
        let mut seqs: Vec<u64> = range.rows.iter().map(|row| row.seq).collect();
        for pending in &ranges {
            seqs.extend(pending.rows.iter().map(|row| row.seq));
        }
        let next = VecDeque::from(ranges);
        let bound = COURIER_RANGE_WAIT
            .saturating_mul(u32::try_from(1 + next.len()).expect("the ranges fit"))
            + COURIER_CALL_SLACK;
        let offer = plan.offer;
        let wire = self.courier_range_wire(&range);
        let request_id = courier_request_id();
        let result = self
            .send_on_wire(wire, &request_id, author, &offer, &range)
            .await;
        if let Err(err) = result {
            self.courier_send_failed(wire)
                .await
                .map_err(CourierError::Client)?;
            return Err(CourierError::Client(err));
        }
        self.courier.open = Some(CourierOpen {
            request_id,
            author,
            seqs,
            offer,
            range,
            next,
            report: CourierReport::default(),
            deadline: crate::away::SystemClock.monotonic() + COURIER_RANGE_WAIT,
            wait_dropped: false,
            wire,
            #[cfg(feature = "device-identity")]
            bind: None,
            reply: Some(tx),
        });
        Ok(CourierWait {
            receiver: rx,
            bound,
        })
    }

    /// The wire a range of `major` rides (R78 decision 47): the main wire
    /// for the build's major, the device's own drain while it drains the
    /// major, and the courier's dial otherwise, owed when nothing rides it
    /// yet.
    #[cfg(feature = "peer")]
    fn courier_range_wire(&mut self, range: &PlannedRange) -> CourierOpenWire {
        if Some(range.major) == self.config.schema_major {
            return CourierOpenWire::Main;
        }
        if self.drain.wire_mut().is_some() && self.draining_major() == Some(range.major) {
            return CourierOpenWire::Drain;
        }
        if self.courier_wire.is_none() {
            self.courier.drain_dials += 1;
            self.courier.drain_owed = Some(CourierDrainOwed {
                major: range.major,
                version: range
                    .version
                    .clone()
                    .expect("the range's major stands a version"),
                deadline: crate::away::SystemClock.monotonic() + COURIER_RANGE_WAIT,
                dial: drain::OwedDial::fresh(),
            });
        }
        CourierOpenWire::Courier
    }

    /// The stance `range` takes against the session's device bind (R78
    /// decision 31 and its 2026-11-10 refinement): the range would ride its
    /// wire uncertified, so the call holds for the bind the wire owes, or
    /// fails at once when no bind can come this session, the author
    /// standing a candidate.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the device's certificate cannot be read.
    #[cfg(feature = "peer")]
    fn courier_stance(&mut self, range: &PlannedRange) -> Result<CourierStance, ClientError> {
        // The main wire stands certified by the session's writer: a
        // bound number or device, or a device bind still owed.
        if Some(range.major) == self.config.schema_major {
            if matches!(
                self.bound_writer,
                Some(WriterRef::Number(_) | WriterRef::Device(_))
            ) {
                return Ok(CourierStance::Ride);
            }
            #[cfg(feature = "device-identity")]
            {
                // A bind owed, in flight or queued, will answer and flush
                // the held call.
                let owed = self
                    .writer_tasks
                    .iter()
                    .chain(self.writer_in_flight.iter())
                    .chain(self.pending_bind.iter())
                    .any(|task| matches!(task.kind, WriterTaskKind::Bind { .. }));
                if owed {
                    return Ok(CourierStance::Hold);
                }
                // A stored certificate defers the bind to the keys
                // arriving, so the session still owes a bound device.
                if self.device_bindable()? && self.writer_keys.is_none() {
                    return Ok(CourierStance::Hold);
                }
            }
            return Ok(CourierStance::Uncertified);
        }
        // The device's own drain certifies the device on its own wire.
        if self.drain.wire_mut().is_some() && self.draining_major() == Some(range.major) {
            return Ok(CourierStance::Ride);
        }
        // The dial certifies the device on its own wire, once the
        // certificate and keys stand.
        #[cfg(feature = "device-identity")]
        {
            if !self.device_bindable()? {
                return Ok(CourierStance::Uncertified);
            }
            if self.writer_keys.is_none() {
                return Ok(CourierStance::Hold);
            }
        }
        #[cfg(not(feature = "device-identity"))]
        {
            // A build without a device identity certifies no dial.
            return Ok(CourierStance::Uncertified);
        }
        Ok(CourierStance::Ride)
    }

    /// Send one courier range and its declared bodies on `wire` (R78
    /// decisions 5 and 28), the range first on the control plane and each
    /// body on the bulk plane in sequence order.
    ///
    /// # Errors
    ///
    /// [`ClientError::Transport`] when a frame cannot be sent, and the
    /// compression failure a body surfaces.
    #[cfg(feature = "peer")]
    async fn send_courier_range(
        wire: &mut T,
        request_id: &str,
        author: [u8; 32],
        offer: &[u8],
        range: &PlannedRange,
    ) -> Result<(), ClientError> {
        wire.send_control(ControlMessage::CourierRange(
            connetto_core::messages::CourierRange {
                request_id: request_id.to_owned(),
                author,
                offer: offer.to_vec(),
                rows: range.rows.clone(),
                bodies: u32::try_from(range.bodies.len()).expect("the bodies fit the count"),
            },
        ))
        .await
        .map_err(|err| ClientError::Transport(err.to_string()))?;
        for (seq, changeset) in &range.bodies {
            wire.send_bulk(BulkMessage::CourierBody(
                connetto_core::messages::CourierBody {
                    request_id: request_id.to_owned(),
                    seq: *seq,
                    changeset_zstd: zstd::encode_all(&changeset[..], ZSTD_LEVEL)?,
                },
            ))
            .await
            .map_err(|err| ClientError::Transport(err.to_string()))?;
        }
        Ok(())
    }

    /// Send `range` and its declared bodies on `wire` (R78 decisions 5 and
    /// 47): the main wire for the build's major, the device's own drain
    /// while it drains the major, and nothing yet for a courier dial that
    /// owns the range until it attaches.
    ///
    /// # Errors
    ///
    /// [`ClientError::NotConnected`] when the wire is gone, and the send's
    /// own transport or compression failure.
    #[cfg(feature = "peer")]
    async fn send_on_wire(
        &mut self,
        wire: CourierOpenWire,
        request_id: &str,
        author: [u8; 32],
        offer: &[u8],
        range: &PlannedRange,
    ) -> Result<(), ClientError> {
        match wire {
            CourierOpenWire::Main => {
                let Some(wire) = self.wire.as_mut() else {
                    return Err(ClientError::NotConnected);
                };
                Self::send_courier_range(&mut wire.transport, request_id, author, offer, range)
                    .await
            }
            CourierOpenWire::Drain => {
                let Some(drain) = self.drain.wire_mut() else {
                    return Err(ClientError::NotConnected);
                };
                Self::send_courier_range(drain, request_id, author, offer, range).await
            }
            // The courier's dial owns the range until it attaches, so
            // nothing goes yet (R78 decision 47).
            CourierOpenWire::Courier => Ok(()),
        }
    }

    /// Close the call's courier wire and clear its owed dial, when one
    /// stands (R78 decision 47), so a successor range dials its own wire.
    #[cfg(feature = "peer")]
    async fn close_courier_wire(&mut self) {
        if let Some(mut wire) = self.courier_wire.take() {
            let _ = wire.close().await;
        }
        self.courier.drain_owed = None;
    }

    /// Whether the open courier range rides the device's own drain wire
    /// (R78 decision 47), whose batch then finishes beside the open range
    /// and whose wire stands until the range's answer settles.
    #[cfg(feature = "peer")]
    pub(crate) fn courier_rides_the_drain(&self) -> bool {
        self.courier
            .open
            .as_ref()
            .is_some_and(|open| matches!(open.wire, CourierOpenWire::Drain))
    }

    /// Drop the wire a courier range's send failed on (R78 decision 47):
    /// the main wire's loss ends the session, the drain's and the
    /// courier's drop themselves and redial, the healthy main session
    /// standing.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the dropped courier's queue cannot be read or
    /// sent.
    #[cfg(feature = "peer")]
    async fn courier_send_failed(&mut self, wire: CourierOpenWire) -> Result<(), ClientError> {
        match wire {
            CourierOpenWire::Main => {
                self.disconnected();
                Ok(())
            }
            CourierOpenWire::Drain => {
                self.drain_wire_failed().await;
                Ok(())
            }
            CourierOpenWire::Courier => self.drop_courier_wire().await,
        }
    }

    /// Send the next queued courier range, one at a time, and register it as
    /// the open one (decision 30), a call whose rows no longer stand hearing
    /// `NothingHeld` at once.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the rows cannot be read or a send fails.
    #[cfg(feature = "peer")]
    async fn flush_courier_ranges(&mut self) -> Result<(), ClientError> {
        loop {
            if self.courier.open.is_some() {
                return Ok(());
            }
            let Some(mut queued) = self.courier.queued.pop_front() else {
                return Ok(());
            };
            let author = queued.author;
            let plan = match self.courier_plan(author) {
                Ok(Some(plan)) if !plan.ranges.is_empty() => plan,
                Ok(_) => {
                    if let Some(reply) = queued.reply {
                        let _ = reply.send(Err(CourierError::NothingHeld));
                    }
                    continue;
                }
                Err(err) => return Err(err),
            };
            let mut ranges = plan.ranges;
            let range = ranges.remove(0);
            let stance = self.courier_stance(&range)?;
            match stance {
                CourierStance::Uncertified => {
                    // No bind can come this session: end the held call
                    // without sending, the author standing a candidate.
                    if let Some(reply) = queued.reply {
                        let _ = reply.send(Err(CourierError::Refused(
                            connetto_core::exchange::CourierRefusal::Uncertified,
                        )));
                    }
                    continue;
                }
                CourierStance::Hold => {
                    // The wire still owes the device a bind, so the call
                    // stands queued for the bind's answer to flush it.
                    self.courier.queued.push_front(queued);
                    return Ok(());
                }
                CourierStance::Ride => {}
            }
            let seqs = queued.seqs.take().unwrap_or_else(|| {
                let mut seqs: Vec<u64> = range.rows.iter().map(|row| row.seq).collect();
                for pending in &ranges {
                    seqs.extend(pending.rows.iter().map(|row| row.seq));
                }
                seqs
            });
            let next = VecDeque::from(ranges);
            let offer = plan.offer;
            let wire = self.courier_range_wire(&range);
            let request_id = courier_request_id();
            let result = self
                .send_on_wire(wire, &request_id, author, &offer, &range)
                .await;
            if let Err(err) = result {
                self.courier.queued.push_front(queued);
                return Err(err);
            }
            self.courier.open = Some(CourierOpen {
                request_id,
                author,
                seqs,
                offer,
                range,
                next,
                report: queued.report.take().unwrap_or_default(),
                deadline: crate::away::SystemClock.monotonic() + COURIER_RANGE_WAIT,
                wait_dropped: false,
                wire,
                #[cfg(feature = "device-identity")]
                bind: None,
                reply: queued.reply,
            });
            return Ok(());
        }
    }

    /// Drop the wait on an over-bound courier range (R78 decisions 33 and
    /// 47): the main and drain lapses hold the range open for its late
    /// answer, the courier lapse ends the call and its dial, the rows kept.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the queued ranges cannot be read or sent.
    #[cfg(feature = "peer")]
    async fn check_courier_deadline(&mut self) -> Result<(), ClientError> {
        let Some(open) = self.courier.open.as_ref() else {
            return Ok(());
        };
        if open.wait_dropped || crate::away::SystemClock.monotonic() < open.deadline {
            return Ok(());
        }
        if matches!(open.wire, CourierOpenWire::Courier) {
            return self.drop_courier_wire().await;
        }
        tracing::debug!("the courier answer overran its bound, dropping the wait");
        let open = self.courier.open.as_mut().expect("the open range stands");
        open.wait_dropped = true;
        if let Some(reply) = open.reply.take() {
            let _ = reply.send(Err(CourierError::TimedOut));
        }
        Ok(())
    }

    /// End the open courier call with `reply` (R78 decision 47): the range's
    /// answer goes out, the courier wire closes, the owed dial goes, the
    /// author's candidates are restated and the queue flushed.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the candidates cannot be restated or the queued
    /// ranges cannot be read or sent.
    #[cfg(feature = "peer")]
    async fn end_courier_call(
        &mut self,
        open: CourierOpen,
        reply: CourierError,
    ) -> Result<(), ClientError> {
        if let Some(sender) = open.reply {
            let _ = sender.send(Err(reply));
        }
        self.close_courier_wire().await;
        self.courier.drain_owed = None;
        self.raise_courier_candidates_if_changed(open.author)?;
        self.flush_courier_ranges().await
    }

    /// Open the device key and sign the wire's `challenge` with it, the bind
    /// standing under `key_id`, a fresh request id on (R78 decision 47).
    ///
    /// The device holding another key now stands `None`, the callers moving
    /// the old key's rows or uncertifying the range.
    ///
    /// # Errors
    ///
    /// [`ClientError::DeviceChip`] when the key cannot be opened or the bind
    /// cannot be signed.
    #[cfg(feature = "device-identity")]
    pub(crate) async fn sign_device_bind(
        keys: &Arc<dyn crate::enrolment::DeviceKeys>,
        challenge: &[u8; 32],
        key_id: [u8; 32],
    ) -> Result<Option<(String, Vec<u8>)>, ClientError> {
        let opened = keys.open().await?;
        if *connetto_core::device_cert::key_id(&*opened.key).as_bytes() != key_id {
            return Ok(None);
        }
        let signature = opened
            .key
            .sign(&connetto_core::messages::writer_bind_message(challenge))
            .map_err(|err| {
                ClientError::DeviceChip(crate::device_key::ChipError::Failed(Box::new(err)))
            })?;
        let request_id = crate::writer_request_id();
        Ok(Some((request_id, signature)))
    }

    /// Close and forget the courier wire and end the range it was dialing
    /// for, the rows kept and the queue flushed (R78 decision 47).
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the queued ranges cannot be read or sent.
    #[cfg(feature = "peer")]
    async fn drop_courier_wire(&mut self) -> Result<(), ClientError> {
        self.close_courier_wire().await;
        self.courier.drain_owed = None;
        let Some(open) = self.courier.open.take() else {
            return self.flush_courier_ranges().await;
        };
        self.end_courier_call(open, CourierError::TimedOut).await
    }

    /// The dial the open courier range owes on its major's server (R78
    /// decision 47), whoever pumps the connection sleeping on it.
    #[cfg(feature = "peer")]
    #[must_use]
    pub fn courier_drain_timer(&self) -> Option<drain::DrainTimer> {
        self.courier
            .drain_owed
            .as_ref()
            .map(|owed| drain::DrainTimer::new(self.courier.drain_dials, owed.dial.wait()))
    }

    /// A dial for `timer` failed, so the courier's dial backs off, the
    /// range's deadline keeping its bound (R78 decision 47).
    #[cfg(feature = "peer")]
    pub fn courier_drain_dial_failed(&mut self, timer: drain::DrainTimer) {
        if self
            .courier
            .drain_owed
            .as_ref()
            .is_some_and(|_| self.courier.drain_dials == timer.armed())
        {
            self.courier.drain_dials += 1;
            if let Some(owed) = self.courier.drain_owed.as_mut() {
                owed.dial.back_off();
            }
        }
    }

    /// The server no longer serves `major` for the author, so its rows wait
    /// for the next session out of the candidates (R78 decision 47).
    #[cfg(feature = "peer")]
    fn major_unserved(&mut self, author: [u8; 32], major: Major) {
        self.courier
            .unserved
            .entry(author)
            .or_default()
            .insert(major);
    }

    /// Present the held major the open range's dial owes over `transport`
    /// (R78 decision 47), the device writer bound once it answers and the
    /// range riding the wire when the bind stands.
    ///
    /// A stale or lapsed `timer` drops the transport unused, a refusal
    /// saying the major is gone ends the call `MajorUnserved`, an off
    /// courier path answers `Unavailable`, and anything else backs the dial
    /// off.
    ///
    /// # Errors
    ///
    /// A failure to read or write the queued rows.
    #[cfg(feature = "peer")]
    pub async fn attach_courier_drain(
        &mut self,
        timer: drain::DrainTimer,
        mut transport: T,
    ) -> Result<(), ClientError> {
        let Some(owed) = self.courier.drain_owed.as_ref() else {
            let _ = transport.close().await;
            return Ok(());
        };
        if self.courier.drain_dials != timer.armed() {
            // A stale dial drops the transport unused.
            let _ = transport.close().await;
            return Ok(());
        }
        let (major, deadline, version) = (owed.major, owed.deadline, owed.version.clone());
        if crate::away::SystemClock.monotonic() >= deadline {
            // The range's bound ran out while the dial was owed, so the
            // call ends now, the rows kept.
            let _ = transport.close().await;
            self.courier.drain_owed = None;
            let Some(open) = self.courier.open.take() else {
                return Ok(());
            };
            return self.end_courier_call(open, CourierError::TimedOut).await;
        }
        #[cfg(not(feature = "device-identity"))]
        {
            // A build without a device identity holds no device writer to
            // bind, so the range is uncertified.
            let _ = transport.close().await;
            self.uncertify_courier_range().await?;
            return Ok(());
        }
        let writer = self.drain_writer(major);
        let request = if let Some(WriterRef::Device(key_id)) = writer {
            if let Some(WriterRequest::Device) = self.drain_device_request(key_id)? {
                WriterRequest::Device
            } else {
                // The certificate stands no bind, so the range is uncertified.
                let _ = transport.close().await;
                self.uncertify_courier_range().await?;
                return Ok(());
            }
        } else {
            // Files alone ride a wire that names no writer, and the device
            // request does until a bind follows it.
            WriterRequest::Device
        };
        let outcome = self
            .handshake_majored_wire(&mut transport, major, version, request, None)
            .await;
        match outcome {
            Ok(ack) => self.attach_courier_ack(ack, transport).await,
            Err(err) => {
                self.attach_courier_refused(err, major, timer, transport)
                    .await
            }
        }
    }

    /// The courier wire's ack (R78 decision 47): the courier path off
    /// answers `Unavailable` and closes the wire, the device writer bound
    /// once it answers, and a range the device cannot certify uncertified.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the device cannot be opened, the bind cannot be
    /// signed or sent, or the queue cannot be flushed.
    #[cfg(feature = "peer")]
    async fn attach_courier_ack(
        &mut self,
        ack: HandshakeOk,
        mut transport: T,
    ) -> Result<(), ClientError> {
        if !ack.courier {
            // The courier path is off on the major's server.
            let _ = transport.close().await;
            self.courier.drain_owed = None;
            let Some(open) = self.courier.open.take() else {
                return Ok(());
            };
            return self.end_courier_call(open, CourierError::Unavailable).await;
        }
        self.courier_wire = Some(transport);
        let (Some(challenge), Some(keys)) = (ack.challenge, self.writer_keys.clone()) else {
            // The device cannot sign the bind, so the range is uncertified.
            return self.uncertify_courier_range().await;
        };
        let Some(held) = self.device_certificate()? else {
            // The certificate is gone, so the range is uncertified.
            return self.uncertify_courier_range().await;
        };
        let key_id = *held.leaf.identity().key().as_bytes();
        let Some((request_id, signature)) =
            Self::sign_device_bind(&keys, &challenge, key_id).await?
        else {
            // The device holds another key now, so the range is uncertified.
            return self.uncertify_courier_range().await;
        };
        let Some(wire) = self.courier_wire.as_mut() else {
            return Ok(());
        };
        if let Err(err) = wire
            .send_control(ControlMessage::BindDevice(
                connetto_core::messages::BindDevice {
                    request_id: request_id.clone(),
                    key_id,
                    signature,
                },
            ))
            .await
        {
            tracing::warn!(error = %err, "the courier wire failed while binding the device");
            return self.uncertify_courier_range().await;
        }
        let Some(open) = self.courier.open.as_mut() else {
            // The range is gone, so the dial's wire goes.
            if let Some(mut wire) = self.courier_wire.take() {
                let _ = wire.close().await;
            }
            return Ok(());
        };
        open.bind = Some(request_id);
        self.courier.drain_owed = None;
        Ok(())
    }

    /// The courier dial's refused handshake (R78 decision 47): the major
    /// gone ends the call `MajorUnserved`, a revoked session ends it
    /// `SessionLost`, a revoked device redials uncertified, and anything
    /// else backs the dial off.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the device exclusion or the queue fails.
    #[cfg(feature = "peer")]
    async fn attach_courier_refused(
        &mut self,
        err: ClientError,
        major: Major,
        timer: drain::DrainTimer,
        mut transport: T,
    ) -> Result<(), ClientError> {
        match crate::drain::drain_refusal_class(&err) {
            crate::drain::DrainRefusal::MajorGone => {
                // The major is gone, so its rows wait for the next session.
                let Some(open) = self.courier.open.take() else {
                    let _ = transport.close().await;
                    return Ok(());
                };
                self.major_unserved(open.author, major);
                let _ = transport.close().await;
                self.end_courier_call(open, CourierError::MajorUnserved(major))
                    .await
            }
            crate::drain::DrainRefusal::SessionRevoked => {
                let Some(open) = self.courier.open.take() else {
                    let _ = transport.close().await;
                    return Ok(());
                };
                if let Some(reply) = open.reply {
                    let _ = reply.send(Err(CourierError::SessionLost));
                }
                let _ = transport.close().await;
                self.courier.drain_owed = None;
                Ok(())
            }
            crate::drain::DrainRefusal::DeviceRevoked => {
                self.exclude_device_writers(crate::Carry::Named)?;
                let _ = transport.close().await;
                self.uncertify_courier_range().await
            }
            crate::drain::DrainRefusal::WriterRefused(_) | crate::drain::DrainRefusal::BackOff => {
                // Anything else backs the dial off, the deadline keeping the
                // range's bound.
                let _ = transport.close().await;
                self.courier_drain_dial_failed(timer);
                Ok(())
            }
        }
    }

    /// Act on one frame from the courier wire (R78 decision 47): the
    /// device's bind answer frees the range for the wire, a `CourierAnswer`
    /// settles it, and a fatal error ends the call, the wire going behind
    /// its answer. The frame's own event is returned when it has one, the
    /// queued notices left to the step that pops them.
    ///
    /// # Errors
    ///
    /// A failure to settle a row or send the queue.
    #[cfg(feature = "peer")]
    async fn handle_courier_wire_frame(
        &mut self,
        frame: Option<IncomingFrame>,
    ) -> Result<Option<ClientEvent>, ClientError> {
        let Some(frame) = frame else {
            self.drop_courier_wire().await?;
            return Ok(None);
        };
        match frame {
            IncomingFrame::Control(ControlMessage::WriterAnswer(answer)) => {
                #[cfg(feature = "device-identity")]
                {
                    let Some(mut open) = self.courier.open.take() else {
                        self.drop_courier_wire().await?;
                        return Ok(None);
                    };
                    let bound = open.bind.as_deref() == Some(answer.request_id.as_str())
                        && matches!(answer.outcome, WriterOutcome::Bound { .. });
                    if bound {
                        open.bind = None;
                        self.courier.open = Some(open);
                        let open = self.courier.open.as_ref().expect("the range stands");
                        let Some(wire) = self.courier_wire.as_mut() else {
                            // The wire is gone, so the range waits for its deadline.
                            return Ok(None);
                        };
                        if let Err(err) = Self::send_courier_range(
                            wire,
                            &open.request_id,
                            open.author,
                            &open.offer,
                            &open.range,
                        )
                        .await
                        {
                            tracing::warn!(
                                error = %err,
                                "the courier wire failed while sending the range"
                            );
                            self.courier_send_failed(CourierOpenWire::Courier).await?;
                            return Ok(None);
                        }
                    } else {
                        // The device's bind stands refused, so the range is
                        // uncertified.
                        self.courier.open = Some(open);
                        self.uncertify_courier_range().await?;
                    }
                }
                #[cfg(not(feature = "device-identity"))]
                self.drop_courier_wire().await?;
            }
            IncomingFrame::Control(ControlMessage::CourierAnswer(answer)) => {
                return self.settle_courier_answer(&answer).await;
            }
            IncomingFrame::Control(ControlMessage::FatalError(
                connetto_core::messages::FatalError { reason, .. },
            )) => match reason {
                FatalErrorReason::MajorMismatch { .. } => {
                    let Some(open) = self.courier.open.take() else {
                        self.drop_courier_wire().await?;
                        return Ok(None);
                    };
                    let major = open.range.major;
                    self.major_unserved(open.author, major);
                    self.end_courier_call(open, CourierError::MajorUnserved(major))
                        .await?;
                }
                FatalErrorReason::SessionRevoked => {
                    let Some(open) = self.courier.open.take() else {
                        self.drop_courier_wire().await?;
                        return Ok(None);
                    };
                    if let Some(reply) = open.reply {
                        let _ = reply.send(Err(CourierError::SessionLost));
                    }
                    if let Some(mut wire) = self.courier_wire.take() {
                        let _ = wire.close().await;
                    }
                    self.courier.drain_owed = None;
                }
                _ => {
                    self.drop_courier_wire().await?;
                }
            },
            _ => {}
        }
        Ok(None)
    }

    /// End the courier range the device cannot certify, the author's rows
    /// excluded until the next session and the queue flushed (R78 decision
    /// 47).
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the rows cannot be read or the queue cannot be
    /// sent.
    #[cfg(feature = "peer")]
    async fn uncertify_courier_range(&mut self) -> Result<(), ClientError> {
        let Some(open) = self.courier.open.take() else {
            return self.drop_courier_wire().await;
        };
        let author = open.author;
        self.refuse_courier_range(
            &author,
            connetto_core::exchange::CourierRefusal::Uncertified,
        )?;
        self.end_courier_call(
            open,
            CourierError::Refused(connetto_core::exchange::CourierRefusal::Uncertified),
        )
        .await
    }

    /// Settle the server's answer on the open courier range (R78 decisions
    /// 31, 32 and 47): a refusal refuses the whole range, the entries rule
    /// their rows one by one, the next range rides its own wire when one
    /// stands, and the call's courier wire closes behind its last range.
    /// An answer that names no open range stands ignored.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when a row cannot be settled or a send fails.
    #[cfg(feature = "peer")]
    async fn settle_courier_answer(
        &mut self,
        answer: &connetto_core::messages::CourierAnswer,
    ) -> Result<Option<ClientEvent>, ClientError> {
        let matched = self
            .courier
            .open
            .as_ref()
            .is_some_and(|open| open.request_id == answer.request_id);
        if !matched {
            return Ok(Some(ClientEvent::NonFatal {
                related_to: Some(answer.request_id.clone()),
                detail: "a courier answer arrived with no open range".to_owned(),
            }));
        }
        let mut open = self
            .courier
            .open
            .take()
            .expect("the answer matched the open range");
        let author = open.author;
        let (ends, result) = self.settle_courier_entries(&mut open, author, &answer.outcome)?;
        if !ends && result.is_ok() && !open.next.is_empty() {
            // The settled range's courier wire goes, the next range dials
            // its own (R78 decision 47).
            self.close_courier_wire().await;
            let range = open.next.pop_front().expect("a range stands");
            self.advance_courier_range(open, author, range).await?;
            return Ok(None);
        }
        self.end_courier_range(open, author, result).await
    }

    /// Settle one `CourierAnswer` and queue its event on the notices, the
    /// drain wire riding the call's answers behind its own frames (R78
    /// decision 47).
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the answer cannot be settled.
    #[cfg(feature = "peer")]
    async fn settle_courier_answer_and_queue(
        &mut self,
        answer: &connetto_core::messages::CourierAnswer,
    ) -> Result<(), ClientError> {
        if let Some(event) = self.settle_courier_answer(answer).await? {
            self.notices.push_back(event);
        }
        Ok(())
    }

    /// Rule the answered entries' rows into `open`'s report (R78 decisions
    /// 31 and 32), settling each in one transaction, and report whether the
    /// range ends the call (`NotCouriered` or `Retry`), a whole-range
    /// refusal refusing it.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when a row cannot be settled or the refusal cannot
    /// be taken.
    #[cfg(feature = "peer")]
    fn settle_courier_entries(
        &mut self,
        open: &mut CourierOpen,
        author: [u8; 32],
        outcome: &connetto_core::exchange::CourierOutcome,
    ) -> Result<(bool, Result<CourierReport, CourierError>), ClientError> {
        match outcome {
            connetto_core::exchange::CourierOutcome::Refused(refusal) => {
                self.refuse_courier_range(&author, *refusal)?;
                Ok((false, Err(CourierError::Refused(*refusal))))
            }
            connetto_core::exchange::CourierOutcome::Entries(outcomes) => {
                let mut ends = false;
                for (seq, entry) in outcomes {
                    match entry {
                        connetto_core::exchange::CourierEntryOutcome::Ruled(verdict) => {
                            self.settle_verdict_row(&author, *seq, verdict, true)?;
                            if matches!(
                                verdict,
                                connetto_core::exchange::Verdict::Applied
                                    | connetto_core::exchange::Verdict::Settled
                            ) {
                                open.report.settled.push(*seq);
                            } else if matches!(
                                verdict,
                                connetto_core::exchange::Verdict::Refused(..)
                            ) {
                                open.report.refused.push(*seq);
                            }
                        }
                        connetto_core::exchange::CourierEntryOutcome::NotCouriered => {
                            // The rows from it stay held, waiting for the
                            // author's own device or its next offer.
                            self.courier
                                .excluded
                                .insert(author, CourierExclusion::NewOffer);
                            ends = true;
                            break;
                        }
                        connetto_core::exchange::CourierEntryOutcome::Retry { retry_after_ms } => {
                            open.report.retry_after = Some(Duration::from_millis(*retry_after_ms));
                            ends = true;
                            break;
                        }
                    }
                }
                Ok((ends, Ok(CourierReport::default())))
            }
        }
    }

    /// Ride `range` beside the settled one as the call's next range (R78
    /// decision 47), a fresh deadline and request id, no reply on the
    /// advance, the range's wire dropped and the wait told when its send
    /// fails.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the dropped wire's queue cannot be read or sent.
    #[cfg(feature = "peer")]
    async fn advance_courier_range(
        &mut self,
        mut open: CourierOpen,
        author: [u8; 32],
        range: PlannedRange,
    ) -> Result<(), ClientError> {
        let stance = self.courier_stance(&range)?;
        match stance {
            CourierStance::Uncertified => {
                // No bind can come this session: end the call without
                // sending the advance, the settled rows standing ruled.
                return self
                    .end_courier_call(
                        open,
                        CourierError::Refused(connetto_core::exchange::CourierRefusal::Uncertified),
                    )
                    .await;
            }
            CourierStance::Hold => {
                // The wire still owes the device a bind: the settled rows
                // stand ruled and the rest holds in the queue for the bind's
                // answer.
                self.courier.queued.push_back(CourierQueued {
                    author,
                    reply: open.reply,
                    report: Some(open.report),
                    seqs: Some(open.seqs),
                });
                self.raise_courier_candidates_if_changed(author)?;
                return self.flush_courier_ranges().await;
            }
            CourierStance::Ride => {}
        }
        let wire = self.courier_range_wire(&range);
        open.range = range;
        open.request_id = courier_request_id();
        open.deadline = crate::away::SystemClock.monotonic() + COURIER_RANGE_WAIT;
        open.wait_dropped = false;
        open.wire = wire;
        #[cfg(feature = "device-identity")]
        {
            open.bind = None;
        }
        // The range rides its wire before it is registered, so a failure
        // hands the settled rows' report to the wait and drops the wire.
        let send = self
            .send_on_wire(
                wire,
                &open.request_id,
                open.author,
                &open.offer,
                &open.range,
            )
            .await;
        if let Err(err) = send {
            if let Some(reply) = open.reply {
                let _ = reply.send(Err(CourierError::Client(err)));
            }
            return self.courier_send_failed(wire).await;
        }
        self.courier.open = Some(open);
        self.raise_courier_candidates_if_changed(author)?;
        self.flush_courier_ranges().await
    }

    /// End the call on its last settled range (R78 decision 48): the report
    /// names every kept sequence, the wait hears it, the call's courier
    /// wire closes behind its last range, and the author's candidates
    /// restate.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the queue cannot be read or sent.
    #[cfg(feature = "peer")]
    async fn end_courier_range(
        &mut self,
        mut open: CourierOpen,
        author: [u8; 32],
        result: Result<CourierReport, CourierError>,
    ) -> Result<Option<ClientEvent>, ClientError> {
        let reply = open.reply;
        let result = match result {
            Ok(_) => {
                let settled: HashSet<u64> = open.report.settled.iter().copied().collect();
                let refused: HashSet<u64> = open.report.refused.iter().copied().collect();
                for seq in &open.seqs {
                    if !settled.contains(seq) && !refused.contains(seq) {
                        open.report.kept.push(*seq);
                    }
                }
                Ok(open.report)
            }
            Err(err) => Err(err),
        };
        if let Some(reply) = reply {
            let _ = reply.send(result);
        }
        self.close_courier_wire().await;
        self.raise_courier_candidates_if_changed(author)?;
        self.flush_courier_ranges().await?;
        Ok(None)
    }

    /// Take the server's whole-range refusal on the author's rows (R78
    /// decision 29): the deployment's refusals end or exclude the path, the
    /// writer's refusals take the rows the courier offered, and none of them
    /// touches a row the author still writes under.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the rows cannot be deleted.
    #[cfg(feature = "peer")]
    fn refuse_courier_range(
        &mut self,
        author: &[u8; 32],
        refusal: connetto_core::exchange::CourierRefusal,
    ) -> Result<(), ClientError> {
        use connetto_core::exchange::CourierRefusal as Refusal;
        match refusal {
            Refusal::Disabled => self.courier.enabled = false,
            Refusal::Uncertified => {
                tracing::warn!(
                    "the server refused the courier range as uncertified, \
                     excluding the author until the next session"
                );
                self.courier
                    .excluded
                    .insert(*author, CourierExclusion::NextSession);
            }
            Refusal::Malformed => {
                tracing::warn!("the server refused the courier range as malformed");
            }
            Refusal::NotEnrolled | Refusal::WriterRetired | Refusal::Unverified => {
                if refusal == Refusal::Unverified {
                    self.notices.push_back(ClientEvent::PeerChainInvalid {
                        author: author.to_vec(),
                    });
                }
                let _exempt = ExemptWrites::raise(&self.write_flags);
                peer::drop_courier_rows(&mut self.db, author)?;
                self.courier.marked.remove(author);
                self.courier
                    .excluded
                    .insert(*author, CourierExclusion::NextRuling);
            }
            Refusal::AuthorBanned => {
                self.courier
                    .excluded
                    .insert(*author, CourierExclusion::NextSession);
            }
            Refusal::SequenceGap { .. } => {
                self.courier
                    .excluded
                    .insert(*author, CourierExclusion::NewOffer);
            }
        }
        Ok(())
    }

    /// Restate the author's courier candidates once the session's view of its
    /// rows changed, raising `CourierCandidates` when the set moved (R78
    /// decisions 16 and 46), an empty set meaning nothing is left to courier.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the rows or the stored offer cannot be read.
    #[cfg(feature = "peer")]
    fn raise_courier_candidates_if_changed(&mut self, author: [u8; 32]) -> Result<(), ClientError> {
        let candidate = self.courier_candidate(author)?;
        match (candidate, self.courier.raised.get(&author)) {
            (Some(candidate), Some(raised)) if *raised == candidate => Ok(()),
            (Some(candidate), _) => {
                self.courier.raised.insert(author, candidate.clone());
                self.notices
                    .push_back(ClientEvent::CourierCandidates(candidate));
                Ok(())
            }
            (None, Some(raised)) => {
                let empty = CourierCandidate {
                    author: author.to_vec(),
                    account: raised.account,
                    seqs: Vec::new(),
                    bytes: 0,
                    last: None,
                };
                self.notices
                    .push_back(ClientEvent::CourierCandidates(empty));
                self.courier.raised.remove(&author);
                Ok(())
            }
            (None, None) => Ok(()),
        }
    }

    /// A new offer for the author stood, so its courier rows stand again:
    /// clear whatever waits hold them and restate the candidates (R78 slice
    /// 4).
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the rows or the stored offer cannot be read.
    #[cfg(feature = "peer")]
    fn courier_offer_stood(&mut self, author: &[u8]) -> Result<(), ClientError> {
        let Ok(key) = <[u8; 32]>::try_from(author) else {
            return Ok(());
        };
        self.courier.excluded.remove(&key);
        self.raise_courier_candidates_if_changed(key)
    }

    /// Settle a `WriterAnswer` for a bind or retirement this connection sent.
    async fn settle_writer_task(
        &mut self,
        answer: &WriterAnswer,
    ) -> Result<ClientEvent, ClientError> {
        let Some(task) = self.writer_in_flight.take() else {
            return Err(ClientError::Protocol(
                "a writer answer arrived with nothing in flight".to_owned(),
            ));
        };
        if task.request_id != answer.request_id {
            self.writer_in_flight = Some(task);
            return Err(ClientError::Protocol(
                "the writer answer names a foreign request".to_owned(),
            ));
        }
        match task.kind {
            #[cfg(feature = "device-identity")]
            WriterTaskKind::Bind { key_id, .. } => {
                self.answer_bind(key_id, answer.request_id.clone(), answer.outcome)
                    .await
            }
            WriterTaskKind::Retire(writer, _) => {
                {
                    let _suspended = ExemptWrites::raise(&self.write_flags);
                    clear_retire(&mut self.db, &writer)?;
                }
                self.flush_writer_tasks().await?;
                Ok(ClientEvent::NonFatal {
                    related_to: Some(answer.request_id.clone()),
                    detail: "a writer retirement was answered".to_owned(),
                })
            }
        }
    }

    #[cfg(feature = "device-identity")]
    /// Apply a bind's answer to the writer state.
    async fn answer_bind(
        &mut self,
        key_id: [u8; 32],
        request_id: String,
        outcome: WriterOutcome,
    ) -> Result<ClientEvent, ClientError> {
        let writer = WriterRef::Device(key_id);
        match outcome {
            WriterOutcome::Bound { frontier } => {
                // A completed retirement excludes the key before its answer
                // can arrive, so a late `Bound` cannot reactivate it.
                if self.retired_keys.contains(&key_id) {
                    tracing::warn!("a bind answer named a retired device key, dropping it");
                    self.flush_writer_tasks().await?;
                    return Ok(ClientEvent::NonFatal {
                        related_to: Some(request_id),
                        detail: "a stale bind answer for a retired key dropped".to_owned(),
                    });
                }
                // Only a restore lowers a frontier, and an unretained run retires the key (R70 decision 21).
                if self.rewound(&writer, frontier) && !self.arm_restore(writer, frontier)? {
                    return self.retire_device(Carry::Abandoned);
                }
                self.settle_after_catch_up(writer, frontier)?;
                self.end_caught_up()?;
                let queue = self
                    .writers
                    .entry(writer)
                    .or_insert_with(WriterQueue::fresh);
                let raised = frontier.saturating_add(1).max(queue.next_seq);
                if raised != queue.next_seq {
                    queue.next_seq = raised;
                }
                {
                    let _suspended = ExemptWrites::raise(&self.write_flags);
                    persist_writer_state(&mut self.db, &writer, queue.next_seq, &queue.head)?;
                }
                self.bound_writer = Some(writer);
                // A retirement re-enrols under a fresh key, and the tail the
                // retired device carried to a number re-queues under the
                // newly bound device, provenance intact.
                let stale: Vec<WriterRef> = self
                    .writers
                    .keys()
                    .filter(|w| !matches!(w, WriterRef::Device(_)))
                    .copied()
                    .collect();
                self.carry_writers(&stale, &writer, Carry::Named)?;
                self.flush_writer_tasks().await?;
                self.replay_pending().await?;
                // A courier call that held for this bind rides the wire now.
                #[cfg(feature = "peer")]
                self.flush_courier_ranges().await?;
                Ok(ClientEvent::NonFatal {
                    related_to: Some(request_id),
                    detail: "the device writer bind was answered".to_owned(),
                })
            }
            WriterOutcome::Retired | WriterOutcome::NotEnrolled | WriterOutcome::Unknown => {
                // The key is retired or not a live enrolment, so the tail
                // travels under a fresh number and the device enrols fresh.
                self.retire_device(Carry::Named)
            }
        }
    }

    #[cfg(feature = "device-identity")]
    /// Retire the number writer whose tail settled, its entries all answered,
    /// and drop its state, so the next handshake does not present it again.
    fn retire_number(&mut self, number: WriterRef) -> Result<(), ClientError> {
        let secret = self.writers.get(&number).and_then(|queue| queue.secret);
        let tracked = self.relay_notices.is_some();
        let _suspended = ExemptWrites::raise(&self.write_flags);
        let config = &self.config;
        let stale = store_transaction::<_, ClientError>(&mut self.db, config, |database| {
            let entries = [(writer_id(&number), dropped::EVERY_ENTRY)];
            let held = ProvisionalRows::read(database, config, tracked, entries, &[])?;
            persist_retire(database, &number, secret.as_ref())?;
            derived::drop_writer(database, &config.shared_tables, &writer_id(&number))?;
            drop_writer_state(database, &number)?;
            stale_tables(database, held, None)
        })?;
        self.note_dropped(stale);
        self.writer_tasks.push_back(WriterTask {
            kind: WriterTaskKind::Retire(number, secret),
            request_id: writer_request_id(),
            deadline: crate::away::SystemClock.monotonic() + WRITER_ANSWER_WAIT,
        });
        if let Some(queue) = self.writers.remove(&number)
            && let Some(notices) = &mut self.relay_notices
        {
            notices.push(RelayNotice::WritesSettled {
                writer: number,
                through_seq: queue.next_seq.saturating_sub(1),
                kind: SettlementKind::End,
            });
        }
        Ok(())
    }

    /// Send the held device bind once the number's tail has settled out,
    /// retiring the number behind the bind, so the device becomes the writer.
    #[cfg(feature = "device-identity")]
    async fn finish_number_tail(&mut self) -> Result<(), ClientError> {
        let Some(writer) = self.bound_writer else {
            return Ok(());
        };
        if !matches!(writer, WriterRef::Number(_)) {
            return Ok(());
        }
        let Some(queue) = self.writers.get(&writer) else {
            return Ok(());
        };
        if !queue.pending.is_empty() {
            return Ok(());
        }
        if let Some(bind) = self.pending_bind.take() {
            self.writer_tasks.push_back(bind);
            self.retire_number(writer)?;
            self.flush_writer_tasks().await?;
        }
        Ok(())
    }

    /// Atomically carries tails in append order and excludes retired device
    /// keys. Only this build's major's entries travel, so a tail never
    /// joins a chain ahead of an older major's entry its drain still owes,
    /// and a writer whose older-major entries stay behind keeps its state
    /// for the drain (R31).
    fn carry_writers(
        &mut self,
        dead: &[WriterRef],
        target: &WriterRef,
        carry: Carry,
    ) -> Result<(), ClientError> {
        let build = self.config.schema_major;
        self.carry_matching(dead, target, carry, |entry| entry.major == build)
    }

    /// Where each entry of `dead` that `carried` admits lands under `target`:
    /// in append order after the target's own entries, each re-chained, with
    /// the target's next sequence and head once they are all placed.
    fn carry_plan(
        &self,
        dead: &[WriterRef],
        target: &WriterRef,
        carry: Carry,
        carried: &impl Fn(&PendingEntry) -> bool,
    ) -> Result<(Vec<CarriedEntry>, u64, [u8; 32]), ClientError> {
        let mut plan = Vec::new();
        for source in dead {
            if let Some(queue) = self.writers.get(source) {
                for (original_seq, entry) in &queue.pending {
                    if carried(entry) {
                        // A carried entry keeps an earlier carry's provenance,
                        // and otherwise names the writer it was made under
                        // unless a restore rewound that writer.
                        let provenance = entry.provenance.or_else(|| {
                            (carry == Carry::Named && is_real_writer(source)).then_some(
                                Provenance {
                                    writer: *source,
                                    seq: *original_seq,
                                    secret: queue.secret,
                                },
                            )
                        });
                        plan.push(CarriedEntry {
                            source: *source,
                            original_seq: *original_seq,
                            position: entry.position,
                            seq: 0,
                            hash: GENESIS,
                            provenance,
                        });
                    }
                }
            }
        }
        plan.sort_unstable_by_key(|entry| entry.position);
        let (mut next_seq, mut head) = self
            .writers
            .get(target)
            .map_or((1, GENESIS), |queue| (queue.next_seq, queue.head));
        for placement in &mut plan {
            let entry = &self.writers[&placement.source].pending[&placement.original_seq];
            placement.seq = next_seq;
            placement.hash = entry_hash(
                &head,
                next_seq,
                entry.major,
                placement.provenance.map(Origin::from),
                &self.chain_bytes(entry)?,
            );
            next_seq += 1;
            head = placement.hash;
        }
        Ok((plan, next_seq, head))
    }

    /// Atomically carries the entries of `dead` that `carried` admits to
    /// `target`, in append order, re-chained after the target's own. A dead
    /// writer's state goes once nothing of it remains, and a dead device's
    /// key is excluded either way, the server's retirement of the writer owed
    /// beside it and queued to send.
    fn carry_matching(
        &mut self,
        dead: &[WriterRef],
        target: &WriterRef,
        carry: Carry,
        carried: impl Fn(&PendingEntry) -> bool,
    ) -> Result<(), ClientError> {
        debug_assert!(!dead.contains(target));
        let (plan, next_seq, head) = self.carry_plan(dead, target, carry, &carried)?;
        // A dead writer whose every entry travels leaves nothing behind.
        let emptied: Vec<WriterRef> = dead
            .iter()
            .filter(|writer| {
                self.writers
                    .get(writer)
                    .is_none_or(|queue| queue.pending.values().all(&carried))
            })
            .copied()
            .collect();
        let tracked = self.relay_notices.is_some();
        let _suspended = ExemptWrites::raise(&self.write_flags);
        let stale = self.db.transaction::<_, ClientError, _>(|db| {
            for placement in &plan {
                let entry = &self.writers[&placement.source].pending[&placement.original_seq];
                let record = EntryRecord {
                    hash: placement.hash,
                    provenance: placement.provenance,
                    ..entry.record()
                };
                persist_pending(db, target, placement.seq, &record)?;
                derived::move_entry(
                    db,
                    &writer_id(&placement.source),
                    seq_storage(placement.original_seq)?,
                    &writer_id(target),
                    seq_storage(placement.seq)?,
                )?;
                delete_pending(db, &placement.source, placement.original_seq)?;
            }
            if !plan.is_empty() {
                persist_writer_state(db, target, next_seq, &head)?;
            }
            let entries = emptied
                .iter()
                .map(|writer| (writer_id(writer), dropped::EVERY_ENTRY));
            let provisional = ProvisionalRows::read(db, &self.config, tracked, entries, &[])?;
            for writer in dead {
                if let WriterRef::Device(_) = writer {
                    // The owed retirement stands with the exclusion, so a
                    // crash leaves no writer the replica gave up unretired
                    // on the server.
                    persist_retire(db, writer, None)?;
                }
                #[cfg(feature = "device-identity")]
                if let WriterRef::Device(key) = writer {
                    persist_retired_key(db, *key)?;
                }
                if emptied.contains(writer) {
                    derived::drop_writer(db, &self.config.shared_tables, &writer_id(writer))?;
                    drop_writer_state(db, writer)?;
                }
            }
            stale_tables(db, provisional, None)
        })?;
        self.note_dropped(stale);
        if !plan.is_empty() {
            let mut queue = self
                .writers
                .remove(target)
                .unwrap_or_else(WriterQueue::fresh);
            queue.next_seq = next_seq;
            queue.head = head;
            for placement in plan {
                if let Some(rekeys) = &mut self.relay_notices {
                    rekeys.push(RelayNotice::MutationRekey(MutationRekey {
                        previous_writer: placement.source,
                        previous_seq: placement.original_seq,
                        writer: *target,
                        client_seq: placement.seq,
                    }));
                }
                let mut entry = self
                    .writers
                    .get_mut(&placement.source)
                    .expect("the planned source exists")
                    .pending
                    .remove(&placement.original_seq)
                    .expect("the planned entry exists");
                entry.hash = placement.hash;
                entry.provenance = placement.provenance;
                queue.pending.insert(placement.seq, entry);
            }
            self.writers.insert(*target, queue);
        }
        self.finish_carried_writers(dead, &emptied);
        Ok(())
    }

    fn finish_carried_writers(&mut self, dead: &[WriterRef], emptied: &[WriterRef]) {
        for writer in dead {
            if emptied.contains(writer)
                && let Some(queue) = self.writers.remove(writer)
                && let Some(notices) = &mut self.relay_notices
            {
                notices.push(RelayNotice::WritesSettled {
                    writer: *writer,
                    through_seq: queue.next_seq.saturating_sub(1),
                    kind: SettlementKind::End,
                });
            }
            if matches!(writer, WriterRef::Device(_)) {
                // The connection the exclusion ran on may die before the
                // answer, so the durable row re-queues the send on the next.
                self.writer_tasks.push_back(WriterTask {
                    kind: WriterTaskKind::Retire(*writer, None),
                    request_id: writer_request_id(),
                    deadline: crate::away::SystemClock.monotonic() + WRITER_ANSWER_WAIT,
                });
            }
            #[cfg(feature = "device-identity")]
            if let WriterRef::Device(key) = writer {
                self.retired_keys.insert(*key);
            }
        }
    }

    /// The writer a tail travels to when its writer dies: a live number when
    /// one holds, the unissued one until the server issues it, never a
    /// device queue, which would join the tail behind its own later entries,
    /// and never the dead writer itself.
    fn tail_target(&self, dead: &WriterRef) -> WriterRef {
        match self.number_identity() {
            Some(number) if WriterRef::Number(number) != *dead => WriterRef::Number(number),
            _ => unissued(),
        }
    }

    /// Carry a dead writer's tail to the live writer, tolerating the database
    /// the same way the fatal that drove the carry does.
    fn carry_to_live(&mut self, dead: WriterRef, carry: Carry) {
        let target = self.tail_target(&dead);
        if let Err(err) = self.carry_writers(&[dead], &target, carry) {
            tracing::warn!(error = %err, "the tail could not be re-queued");
        }
    }

    /// Whether `frontier`, the server's for `writer`, stands below what this
    /// replica saw settled, which only a restore can do (R70 decision 21).
    fn rewound(&self, writer: &WriterRef, frontier: u64) -> bool {
        frontier < self.settled_through(writer)
    }

    /// Abandon a writer a restore rewound (R70 decision 21). A number's queue
    /// moves to the unissued writer, and a device's key retires with its
    /// queue moving to a number, neither naming the writer it leaves.
    fn abandon_rewound(&mut self, writer: WriterRef) -> Result<(), ClientError> {
        if matches!(writer, WriterRef::Device(_)) {
            self.retire_device(Carry::Abandoned)?;
        } else {
            let target = self.tail_target(&writer);
            self.carry_writers(&[writer], &target, Carry::Abandoned)?;
        }
        Ok(())
    }

    /// Atomically appends an entry captured under `major`, its position and
    /// its writer frontier, and, with `outbox_through`, deletes the outbox's
    /// records up to that sequence, which are then the writes the entry
    /// carries. The keys of the
    /// shared rows every queued entry touches, this one included, and every
    /// write the outbox still holds are written in the same transaction, so
    /// another identity's pass spares the write from the moment it is queued,
    /// and a store that refuses them queues nothing.
    fn append_entry(
        &mut self,
        writer: &WriterRef,
        changeset: &[u8],
        local: LocalEffects<'_>,
        provenance: Option<Provenance>,
        major: Option<Major>,
        outbox_through: Option<i64>,
    ) -> Result<u64, ClientError> {
        let position = self.next_position;
        let (seq, head) = match self.writers.get(writer) {
            Some(queue) => (queue.next_seq, queue.head),
            None => (1, GENESIS),
        };
        let hash = entry_hash(
            &head,
            seq,
            major,
            provenance.map(Origin::from),
            &self.chain_bytes_of(changeset, major)?,
        );
        let entry = PendingEntry {
            changeset: changeset.to_vec(),
            hash,
            position,
            provenance,
            major,
        };
        let unsent = if self.config.shared_tables.is_empty() {
            None
        } else {
            let mut queued: Vec<Vec<u8>> = self
                .writers
                .values()
                .flat_map(|queue| queue.pending.values())
                .map(|entry| entry.changeset.clone())
                .collect();
            queued.extend(derived::all_changesets(&mut self.db)?);
            Some(spare_clauses(
                &mut self.db,
                queued.iter().map(Vec::as_slice).chain(
                    [changeset, local.derived]
                        .into_iter()
                        .filter(|changeset| !changeset.is_empty()),
                ),
            )?)
        };
        {
            let config = &self.config;
            let _suspended = ExemptWrites::raise(&self.write_flags);
            self.db.transaction::<(), ClientError, _>(|db| {
                persist_writer_state(db, writer, seq + 1, &hash)?;
                persist_pending(db, writer, seq, &entry.record())?;
                derived::store(
                    db,
                    &writer_id(writer),
                    seq_storage(seq)?,
                    seq_storage(position)?,
                    local.derived,
                )?;
                if let Some(changeset) = local.local_changeset {
                    derived::store_local_changeset(
                        db,
                        &writer_id(writer),
                        seq_storage(seq)?,
                        changeset,
                        &entry.changeset,
                    )?;
                }
                overlay_archive::import_entry(
                    db,
                    local.overlay,
                    &writer_id(writer),
                    seq_storage(seq)?,
                )?;
                if let Some(through) = outbox_through {
                    overlay::assign_pending(db, &writer_id(writer), seq_storage(seq)?)?;
                    outbox::clear_through(db, through)?;
                    derived::clear_unsent(db)?;
                }
                if let Some(mut unsent) = unsent {
                    merge_clauses(
                        &mut unsent,
                        outbox::spare_clauses(db, &config.shared_tables)?,
                    );
                    holdings::rewrite_unsent(db, config, &unsent)?;
                }
                Ok(())
            })?;
        }
        let queue = self
            .writers
            .entry(*writer)
            .or_insert_with(WriterQueue::fresh);
        queue.next_seq = seq + 1;
        queue.head = hash;
        queue.pending.insert(seq, entry);
        self.next_position = position + 1;
        self.offer_changed(writer);
        Ok(seq)
    }

    /// Whether an entry captured under `major` waits for that major's drain,
    /// its major being another than this build's (R31).
    fn held_major(&self, major: Option<Major>) -> bool {
        major != self.config.schema_major
    }

    /// The bytes the chain hashes an entry under, which are its upload bytes:
    /// a split table's wire name under this build's major, or the stored
    /// bytes as they stand for an entry an older major captured, which the
    /// rebuild already renamed (R31).
    fn chain_bytes_of<'a>(
        &'a self,
        changeset: &'a [u8],
        major: Option<Major>,
    ) -> Result<Cow<'a, [u8]>, ClientError> {
        if self.held_major(major) {
            Ok(Cow::Borrowed(changeset))
        } else {
            self.logical_for(changeset)
        }
    }

    /// [`chain_bytes_of`](Self::chain_bytes_of) for a queued entry.
    fn chain_bytes<'a>(&'a self, entry: &'a PendingEntry) -> Result<Cow<'a, [u8]>, ClientError> {
        self.chain_bytes_of(&entry.changeset, entry.major)
    }

    /// Every device writer this replica still holds, in id order.
    fn device_writers(&self) -> Vec<WriterRef> {
        self.writers
            .keys()
            .filter(|writer| matches!(writer, WriterRef::Device(_)))
            .copied()
            .collect()
    }

    /// Durably retires device queues, owing each writer a server retirement,
    /// before requesting fresh enrolment.
    ///
    /// # Errors
    ///
    /// [`ClientError`] if the carry and key exclusion cannot commit together.
    fn retire_device(&mut self, carry: Carry) -> Result<ClientEvent, ClientError> {
        self.exclude_device_writers(carry)?;
        #[cfg(feature = "device-identity")]
        if let Some(sender) = &self.steering {
            let _ = sender.send(crate::enrolment::Command::WriterRetired);
        }
        Ok(ClientEvent::NonFatal {
            related_to: None,
            detail: "the device's writer retired, a fresh key enrolls".to_owned(),
        })
    }

    /// Durably excludes held device keys and carries their tails.
    ///
    /// # Errors
    ///
    /// [`ClientError`] if the carry and key exclusion cannot commit together.
    fn exclude_device_writers(&mut self, carry: Carry) -> Result<(), ClientError> {
        let writers = self.device_writers();
        #[cfg(feature = "device-identity")]
        let writers = {
            let mut writers = writers;
            if writers.is_empty()
                && let Some(held) = self.device_certificate()?
            {
                writers.push(WriterRef::Device(*held.leaf.identity().key().as_bytes()));
            }
            writers
        };
        let target = self
            .number_identity()
            .map_or_else(unissued, WriterRef::Number);
        self.carry_writers(&writers, &target, carry)?;
        #[cfg(feature = "device-identity")]
        {
            self.pending_bind = None;
            self.writer_tasks.retain(|task| {
                !matches!(
                    &task.kind,
                    WriterTaskKind::Bind { key_id, .. }
                        if self.retired_keys.contains(key_id)
                )
            });
        }
        if self
            .bound_writer
            .is_some_and(|writer| matches!(writer, WriterRef::Device(_)))
        {
            self.bound_writer = Some(target);
        }
        Ok(())
    }

    /// The armed resend of writes the server deferred, when there is one.
    ///
    /// A pump that owns a timer sleeps for [`ResendTimer::wait`] and then calls
    /// [`resend_deferred`](Self::resend_deferred). One that does not leaves the
    /// writes pending until the next reconnect or [`replay_pending`](Self::replay_pending).
    #[must_use]
    pub const fn resend_timer(&self) -> Option<ResendTimer> {
        match &self.resend {
            Resend::Waiting { timer, .. } => Some(*timer),
            Resend::Idle | Resend::Resent { .. } => None,
        }
    }

    /// Send every pending write again, in order, when `timer` is still the armed resend.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when encoding or sending a queued mutation fails.
    pub async fn resend_deferred(&mut self, timer: ResendTimer) -> Result<(), ClientError> {
        match core::mem::replace(&mut self.resend, Resend::Idle) {
            Resend::Waiting {
                episode,
                timer: armed,
            } if armed == timer && self.is_connected() => {
                self.resend = Resend::Resent { episode };
                self.replay_pending().await
            }
            unchanged => {
                self.resend = unchanged;
                Ok(())
            }
        }
    }

    /// Note that the server deferred the bound writer's pending `seq`, so
    /// the unsynced snapshot shows it waiting for its resend.
    fn mark_deferred(&mut self, seq: u64) {
        if let Some(queue) = self
            .bound_writer
            .and_then(|writer| self.writers.get_mut(&writer))
            .filter(|queue| queue.pending.contains_key(&seq))
        {
            queue.deferred.insert(seq);
            self.unsynced_moved.store(true, Ordering::Relaxed);
        }
    }

    /// Arm a resend after the server deferred a pending write, `asked` being the wait it named.
    ///
    /// An armed resend stands, because it already sends every pending write.
    fn defer_pending(&mut self, asked: Option<Duration>) {
        let mut episode = match core::mem::replace(&mut self.resend, Resend::Idle) {
            waiting @ Resend::Waiting { .. } => {
                self.resend = waiting;
                return;
            }
            Resend::Resent { episode } => episode,
            Resend::Idle => RESEND_POLICY.start(),
        };
        let backoff = episode
            .next_wait()
            .unwrap_or_else(|| RESEND_POLICY.max_backoff());
        self.resends_armed += 1;
        self.resend = Resend::Waiting {
            episode,
            timer: ResendTimer {
                armed: self.resends_armed,
                wait: asked.unwrap_or(backoff),
            },
        };
    }

    /// The next keepalive deadline, `None` while no socket stands.
    ///
    /// A pump that owns a timer sleeps for its [`KeepaliveTimer::wait`] and
    /// then calls [`keepalive_fire`](Self::keepalive_fire). A frame that
    /// arrives in between arms a fresh one, which a pump reads on its next
    /// step and a fire rejects through the `armed` mark.
    #[must_use]
    pub fn keepalive_timer(&self) -> Option<KeepaliveTimer> {
        if !self.is_connected() {
            return None;
        }
        let deadline = match &self.keepalive {
            KeepalivePhase::Idle { last_inbound } => {
                last_inbound.after(self.config.tuning.probe_after())
            }
            KeepalivePhase::Probed { anchor, .. } => {
                anchor.after(self.config.tuning.answer_within())
            }
        };
        Some(KeepaliveTimer {
            armed: self.keepalive_armed,
            wait: Moment::now(&SystemClock).until(deadline),
        })
    }

    /// Fire one armed keepalive deadline, sending the probe the `probe_after`
    /// bound owes or dropping the transport the `answer_within` bound owes
    /// through the same path a transport error takes.
    ///
    /// A deadline a frame has re-armed is a no-op, and the fire compares real
    /// elapsed time, so a late fire from a throttled timer never touches a
    /// link that drew a frame in real time.
    ///
    /// # Errors
    ///
    /// [`ClientError::Transport`] when the probe cannot be sent.
    pub async fn keepalive_fire(&mut self, timer: KeepaliveTimer) -> Result<(), ClientError> {
        if timer.armed != self.keepalive_armed || !self.is_connected() {
            return Ok(());
        }
        match self.keepalive {
            KeepalivePhase::Idle { last_inbound } => {
                let due = last_inbound.after(self.config.tuning.probe_after());
                if !Moment::now(&SystemClock).until(due).is_zero() {
                    return Ok(());
                }
                self.send_probe().await
            }
            KeepalivePhase::Probed { anchor, .. } => {
                let due = anchor.after(self.config.tuning.answer_within());
                if !Moment::now(&SystemClock).until(due).is_zero() {
                    return Ok(());
                }
                self.disconnected();
                Ok(())
            }
        }
    }

    /// Probe the link now instead of when the `probe_after` silence runs out,
    /// so a link that died silently drops within the `answer_within` bound.
    ///
    /// A probe already out keeps its own answer deadline, and a client with
    /// no socket standing does nothing.
    ///
    /// # Errors
    ///
    /// [`ClientError::Transport`] when the probe cannot be sent.
    pub async fn probe_now(&mut self) -> Result<(), ClientError> {
        if !self.is_connected() || matches!(self.keepalive, KeepalivePhase::Probed { .. }) {
            return Ok(());
        }
        self.send_probe().await
    }

    /// Send one probe and move to its answer deadline, anchored at the send.
    async fn send_probe(&mut self) -> Result<(), ClientError> {
        let nonce = self.next_probe_nonce;
        self.next_probe_nonce += 1;
        match self
            .wire()?
            .transport
            .send_control(ControlMessage::Ping(Ping { nonce }))
            .await
        {
            // The probe send is the anchor a later frame would move.
            Ok(()) => {
                self.keepalive = KeepalivePhase::Probed {
                    nonce,
                    anchor: Moment::now(&SystemClock),
                };
                self.keepalive_armed += 1;
                Ok(())
            }
            // A probe that cannot be sent is the link dying, dropped like any
            // send failure.
            Err(error) => {
                self.disconnected();
                Err(ClientError::Transport(error.to_string()))
            }
        }
    }

    /// Note one inbound frame. The silence clock restarts from it, a probe
    /// answered by its own nonce clears, and a stale-nonce answer restarts the
    /// clock and leaves the probe out.
    fn note_inbound(&mut self, pong_nonce: Option<u64>) {
        let now = Moment::now(&SystemClock);
        self.keepalive = match self.keepalive {
            KeepalivePhase::Idle { .. } => KeepalivePhase::Idle { last_inbound: now },
            KeepalivePhase::Probed { nonce, .. } => {
                if Some(nonce) == pong_nonce {
                    KeepalivePhase::Idle { last_inbound: now }
                } else {
                    KeepalivePhase::Probed { nonce, anchor: now }
                }
            }
        };
        self.keepalive_armed += 1;
    }

    /// The live socket, or the not-connected refusal.
    ///
    /// Every method that speaks to the server goes through this, so the offline
    /// case is stated once rather than at each of them.
    fn wire(&mut self) -> Result<&mut Wire<T>, ClientError> {
        self.wire.as_mut().ok_or(ClientError::NotConnected)
    }

    /// Judge one transport result: a failure means this socket is gone, so the
    /// wire is dropped and the change is announced before the error surfaces.
    ///
    /// The run is deliberately kept, because the next attach presents its
    /// resume credential to continue rather than start over.
    fn judge<V, E: core::fmt::Display>(&mut self, result: Result<V, E>) -> Result<V, ClientError> {
        result.map_err(|err| {
            self.disconnected();
            ClientError::Transport(err.to_string())
        })
    }

    /// Forget what any writer sent, at a transport's end and at a new
    /// handshake, since the next transport starts with nothing sent.
    fn forget_sent(&mut self) {
        for queue in self.writers.values_mut() {
            queue.sent_through = 0;
        }
        self.unsynced_moved.store(true, Ordering::Relaxed);
    }

    /// Drop the live socket and announce it, once.
    fn disconnected(&mut self) {
        self.courier_audit.disconnected();
        self.attach_replay = AttachReplay::Idle;
        // A fresh transport replays every pending write, so no resend stays owed.
        self.resend = Resend::Idle;
        // No socket means no clock to keep, and no probe stays owed.
        self.keepalive = KeepalivePhase::Idle {
            last_inbound: Moment::now(&SystemClock),
        };
        self.keepalive_armed += 1;
        // The writer identity a connection bound to is per-connection; a fresh
        // handshake rebinds, and a held bind re-signs against the fresh nonce.
        self.bound_writer = None;
        self.forget_sent();
        self.writer_tasks.clear();
        self.writer_in_flight = None;
        #[cfg(feature = "peer")]
        {
            // The server's questions end with the session, so the sent asks go too.
            self.provisional.pending.clear();
            self.provisional.in_flight = None;
            self.provisional.sent.clear();
            // An open or queued range's answer no longer arrives, so each
            // wait ends lost and the session's courier state goes too.
            if let Some(open) = self.courier.open.take()
                && let Some(reply) = open.reply
            {
                let _ = reply.send(Err(CourierError::SessionLost));
            }
            for queued in self.courier.queued.drain(..) {
                if let Some(reply) = queued.reply {
                    let _ = reply.send(Err(CourierError::SessionLost));
                }
            }
            self.courier.enabled = false;
            self.courier.excluded.clear();
            self.courier.heard.clear();
            self.courier.marked.clear();
            self.courier.raised.clear();
            self.courier.drain_owed = None;
            self.courier_wire = None;
        }
        #[cfg(feature = "device-identity")]
        {
            self.pending_bind = None;
        }
        #[cfg(feature = "device-identity")]
        self.enrol_waiters.clear();
        // A relay answer can no longer arrive, so each waiting tab call fails now.
        self.relay_share_key_waits.clear();
        self.relay_storage_waits.clear();
        self.relay_dismiss_waits.clear();
        self.relay_reset_waits.clear();
        self.relay_declare_waits.clear();
        // The worker states every declaration again at the next handshake.
        self.relay_declarations.clear();
        self.durable_run.disconnected();
        // Desired keys and durable coverage survive a transport failure.
        self.share_key_request = None;
        self.declaration_fence = None;
        self.share_key_retry_at = None;
        self.open_snapshots.clear();
        self.ended.clear();
        self.outdated.clear();
        self.missed.clear();
        self.memberships.clear();
        self.membership_fence = None;
        self.catch_up_fence = None;
        self.unfenced_computed.clear();
        self.unfenced_count = 0;
        self.recompute_share_key_deadline();
        if self.wire.take().is_some() {
            self.notices
                .push_back(ClientEvent::SyncStatus(SyncStatus::Offline));
        }
    }

    /// Drop the current transport while preserving the resumable session.
    pub fn disconnect(&mut self) {
        self.disconnected();
    }

    /// Relay courier notices rather than acking them, for a connection that
    /// hands the server's frames to the connections an application drives,
    /// as the browser hub's worker does for its tabs (R78 decision 41 as
    /// amended). Each frame stays held, unacked, until
    /// [`Self::ack_courier_notice`] names it or its transport drops, after
    /// which the server sends its rows again at the next handshake.
    pub fn relay_courier_notices(&mut self) {
        self.relays_courier_notices = true;
    }

    /// The courier notice frames this relaying connection received on its
    /// current transport and has not acked, in arrival order, empty on a
    /// connection that acks at once or has no transport.
    #[must_use]
    pub fn held_courier_notices(&self) -> &[CourierNotice] {
        self.wire
            .as_ref()
            .map_or(&[], |wire| wire.held_notices.as_slice())
    }

    /// Ack the held courier notice frame `notice_id` to the server, which
    /// deletes its rows, and stop holding it. A frame this connection does
    /// not hold, already acked or received on an earlier transport, sends
    /// nothing.
    ///
    /// # Errors
    ///
    /// [`ClientError::Transport`] when the ack cannot be sent, the frame
    /// then no longer held and its rows coming again at the next handshake.
    pub async fn ack_courier_notice(&mut self, notice_id: &str) -> Result<(), ClientError> {
        let Some(wire) = self.wire.as_mut() else {
            return Ok(());
        };
        let Some(at) = wire
            .held_notices
            .iter()
            .position(|held| held.notice_id == notice_id)
        else {
            return Ok(());
        };
        let held = wire.held_notices.remove(at);
        wire.transport
            .send_control(ControlMessage::CourierNoticeAck(CourierNoticeAck {
                notice_id: held.notice_id,
            }))
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))
    }

    /// Prepare expiry, protocol work and live-wire coverage before a driver selects its wait, deferring secret writes while `persist` is `false`.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when checkpoint or secret persistence fails, or a replacement or fence cannot be sent.
    pub async fn process_share_keys(&mut self, persist: bool) -> Result<bool, ClientError> {
        self.check_share_key_deadlines();
        let due = self
            .share_key_deadline
            .is_some_and(|at| crate::away::SystemClock.monotonic() >= at);
        let changed = due && self.expire_share_keys(persist).await?;
        if persist
            && self.share_key_save_pending
            && let Some(store) = &self.share_key_persistence
        {
            let set = self.share_key_set();
            store.save(set).await?;
            self.share_key_save_pending = false;
        }
        self.send_share_key_protocol().await?;
        self.publish_coverage()?;
        self.send_durable_protocol().await?;
        self.check_drain_deadline().await;
        self.step_drain_share_keys().await?;
        Ok(changed)
    }

    /// The next share-key wake, if any, for a driver to sleep on and rerun
    /// [`process_share_keys`](Self::process_share_keys) when it lands.
    #[must_use]
    pub fn share_key_timer(&self) -> Option<ShareKeyTimer> {
        self.share_key_deadline
            .into_iter()
            .chain(self.drain.authorization_deadline())
            .min()
            .map(|deadline| ShareKeyTimer {
                armed: self.share_key_armed,
                deadline,
            })
    }

    /// Set the secret store before preparing the durable connection.
    pub(crate) fn initialize_share_key_store(&mut self, store: ShareKeyPersistence) {
        self.share_key_persistence = Some(store);
    }

    /// Merge stored and builder keys before exposing a durable replica.
    pub(crate) async fn prepare_share_keys(&mut self) -> Result<(), ClientError> {
        if self.share_key_loaded {
            return Ok(());
        }
        let now = clock::now_secs(&mut self.db)?;
        self.load_share_key_store(now).await?;
        self.share_key_loaded = true;
        Ok(())
    }

    /// The share keys this connection holds, as the durable set renders them.
    fn share_key_set(&self) -> &ShareKeySet {
        static EMPTY: ShareKeySet = ShareKeySet { keys: Vec::new() };
        self.config
            .links
            .as_ref()
            .map_or(&EMPTY, |source| &source.set)
    }

    /// Refresh the cached earliest expiry of a held key, at a set change
    /// alone, so an unrelated frame never parses a grant.
    fn refresh_share_key_expiry(&mut self) {
        self.share_key_expiry = self
            .config
            .links
            .iter()
            .flat_map(|subjects| subjects.set.keys.iter().map(|(grant, _)| grant))
            .filter_map(grant_expiry::expiry_of)
            .min();
    }

    /// Recompute the instant the next share-key work is due, arming the timer
    /// when it moves.
    fn recompute_share_key_deadline(&mut self) {
        let now = crate::away::SystemClock.monotonic();
        let mut deadline = self.share_key_retry_at.filter(|at| *at > now);
        if let Some(expiry) = self.share_key_expiry {
            let remaining = if expiry <= 0 {
                Duration::ZERO
            } else {
                let at =
                    Duration::from_secs(u64::try_from(expiry).expect("a positive i64 fits a u64"));
                let wall = crate::away::SystemClock.wall();
                match at.checked_sub(wall) {
                    Some(left) if !left.is_zero() => left,
                    _ if wall.as_secs() == at.as_secs() => SHARE_KEY_EXPIRY_RECHECK,
                    _ => Duration::ZERO,
                }
            };
            deadline = Some(match deadline {
                Some(armed) => armed.min(now + remaining),
                None => now + remaining,
            });
        }
        if let Some(request) = &self.share_key_request {
            deadline = match deadline {
                Some(armed) => Some(armed.min(request.deadline)),
                None => Some(request.deadline),
            };
        }
        if let Some(fence) = &self.declaration_fence {
            deadline = match deadline {
                Some(armed) => Some(armed.min(fence.deadline)),
                None => Some(fence.deadline),
            };
        }
        if let Some(durable) = self.durable_run.deadline() {
            deadline = Some(deadline.map_or(durable, |armed| armed.min(durable)));
        }
        if let Some(relay) = self
            .relay_share_key_waits
            .values()
            .map(|wait| wait.deadline)
            .chain(self.relay_storage_waits.values().map(|wait| wait.deadline))
            .chain(self.relay_dismiss_waits.values().map(|wait| wait.deadline))
            .chain(self.relay_reset_waits.values().map(|wait| wait.deadline))
            .chain(self.relay_declare_waits.values().map(|wait| wait.deadline))
            .min()
        {
            deadline = Some(deadline.map_or(relay, |armed| armed.min(relay)));
        }
        if deadline != self.share_key_deadline {
            self.share_key_deadline = deadline;
            self.share_key_armed += 1;
        }
    }

    /// Drop the connection when a share-key answer overran its bound, and end
    /// every relay wait past its own bound with an unknown outcome.
    fn check_share_key_deadlines(&mut self) {
        let now = crate::away::SystemClock.monotonic();
        let share_key_expired =
            expire_relay_waits(&mut self.relay_share_key_waits, now, "the share-key change");
        let storage_expired =
            expire_relay_waits(&mut self.relay_storage_waits, now, "the storage read");
        let dismiss_expired =
            expire_relay_waits(&mut self.relay_dismiss_waits, now, "the refusal dismissal");
        let reset_expired = expire_relay_waits(
            &mut self.relay_reset_waits,
            now,
            "the reset to the snapshot",
        );
        let declare_expired =
            expire_relay_waits(&mut self.relay_declare_waits, now, "the declaration change");
        let expired = share_key_expired
            || storage_expired
            || dismiss_expired
            || reset_expired
            || declare_expired;
        if self
            .share_key_request
            .as_ref()
            .is_some_and(|request| now >= request.deadline)
            || self
                .declaration_fence
                .as_ref()
                .is_some_and(|fence| now >= fence.deadline)
            || self.durable_run.overran(now)
        {
            tracing::warn!("a correlated answer overran its bound, dropping the connection");
            self.disconnected();
        } else if expired {
            self.recompute_share_key_deadline();
        }
    }

    /// Persist unknown coverage before authorization changes.
    fn invalidate_coverage(&mut self) -> Result<(), ClientError> {
        if self.cursor_subjects.is_some() {
            if let Some(cursor) = &self.last_cursor {
                let _suspended = ExemptWrites::raise(&self.write_flags);
                persist_cursor_and_subjects(&mut self.db, cursor, None)?;
            }
            self.cursor_subjects = None;
        }
        Ok(())
    }

    /// Whether a live wire has fenced every preceding delivery, so the replica holds every row sent before the last frame.
    fn rows_current(&self) -> bool {
        self.wire.is_some()
            && self.share_key_request.is_none()
            && self.declaration_fence.is_none()
            && self.unfenced_count == 0
            && self.unfenced_computed.is_empty()
            && self.share_key_generation == self.share_key_settled
            && self.resyncing.is_empty()
            && self.open_snapshots.is_empty()
    }

    /// Publish durable coverage only after a live wire has fenced every preceding delivery.
    fn publish_coverage(&mut self) -> Result<(), ClientError> {
        if self.cursor_subjects.is_some() || !self.rows_current() {
            return Ok(());
        }
        let Some(cursor) = &self.last_cursor else {
            return Ok(());
        };
        let subjects = if let Some(source) = &self.config.links {
            source
                .live_links(clock::now_secs(&mut self.db)?)
                .into_iter()
                .collect()
        } else {
            Vec::new()
        };
        let _suspended = ExemptWrites::raise(&self.write_flags);
        persist_cursor_and_subjects(&mut self.db, cursor, Some(&subjects))?;
        self.cursor_subjects = Some(subjects);
        self.durable_run.covered();
        Ok(())
    }

    /// Hide expired grants before attempting secret persistence.
    async fn expire_share_keys(&mut self, persist: bool) -> Result<bool, ClientError> {
        let now = clock::now_secs(&mut self.db)?;
        if self.config.links.as_ref().is_none_or(|subjects| {
            !subjects
                .set
                .keys
                .iter()
                .any(|(grant, _)| grant_expiry::has_expired(grant, now))
        }) {
            self.recompute_share_key_deadline();
            return Ok(false);
        }
        self.invalidate_coverage()?;
        if let Some(source) = &mut self.config.links {
            source
                .set
                .keys
                .retain(|(grant, _)| !grant_expiry::has_expired(grant, now));
        }
        self.share_key_generation += 1;
        self.refresh_share_key_expiry();
        self.rerender_subjects()?;
        self.recompute_share_key_deadline();
        if let Some(store) = &self.share_key_persistence {
            if persist {
                let set = self.share_key_set();
                if let Err(error) = store.save(set).await {
                    self.share_key_save_pending = true;
                    return Err(error);
                }
                self.share_key_save_pending = false;
            } else {
                self.share_key_save_pending = true;
            }
        }
        Ok(true)
    }

    /// Re-register the subjects function against the replica's clock and mark
    /// every table changed, so a query filtered on the keys re-runs.
    fn rerender_subjects(&mut self) -> Result<(), ClientError> {
        let Some(source) = &self.config.links else {
            return Ok(());
        };
        let rendered = source.rendered(clock::now_secs(&mut self.db)?);
        register_link_ids(&mut self.db, LINK_IDS_FUNCTION, rendered)?;
        let tables: Vec<String> = sqlite_catalog::table
            .select(sqlite_catalog::name)
            .filter(sqlite_catalog::kind.eq_any(["table", "view"]))
            .load(&mut self.db)?;
        self.changed
            .lock()
            .expect("the changed-tables lock")
            .entry("main".to_owned())
            .or_default()
            .extend(tables.into_iter().filter(|name| {
                !is_internal_table(name)
                    && !self
                        .internal_tables
                        .get("main")
                        .is_some_and(|tables| tables.contains(name))
            }));
        Ok(())
    }

    /// Persist and install an accepted key change before advancing its generation.
    async fn commit_share_key_change(&mut self) -> Result<(), ClientError> {
        self.invalidate_coverage()?;
        if let Some(store) = &self.share_key_persistence {
            let set = self.share_key_set();
            store.save(set).await?;
            self.share_key_save_pending = false;
        }
        self.rerender_subjects()?;
        self.share_key_generation += 1;
        self.refresh_share_key_expiry();
        self.recompute_share_key_deadline();
        Ok(())
    }

    /// Add `grant` for `subject` to the durable share-key set.
    ///
    /// # Errors
    ///
    /// [`ClientError::Session`] when the replica rejects the write or this
    /// connection is a relay tab's mirror, which changes keys through
    /// [`ConnettoClient`], and [`ClientError::Auth`]
    /// when the store refuses the save. A failed change leaves the held set
    /// unchanged.
    pub async fn add_share_key(
        &mut self,
        grant: &Grant,
        subject: &CapabilitySubject,
    ) -> Result<(), ClientError> {
        self.refuse_relay_mirror_change()?;
        self.refuse_standalone(StandaloneRefusal::ShareKeys)?;
        self.add_rendered_share_key(grant, *subject.key())
            .await
            .map(drop)
    }

    /// Drop every key `subject` renders as from the durable share-key set.
    ///
    /// # Errors
    ///
    /// As [`add_share_key`](Self::add_share_key).
    pub async fn remove_share_key(
        &mut self,
        subject: &CapabilitySubject,
    ) -> Result<(), ClientError> {
        self.refuse_relay_mirror_change()?;
        self.refuse_standalone(StandaloneRefusal::ShareKeys)?;
        self.remove_rendered_share_key(subject.key())
            .await
            .map(drop)
    }

    /// Apply a relay tab's change to the keys this worker holds, reporting
    /// whether the subjects its replica answers moved.
    ///
    /// # Errors
    ///
    /// As [`add_share_key`](Self::add_share_key).
    pub async fn apply_relay_share_key_change(
        &mut self,
        change: &ShareKeyChange,
    ) -> Result<bool, ClientError> {
        self.refuse_relay_mirror_change()?;
        self.refuse_standalone(StandaloneRefusal::ShareKeys)?;
        match change {
            ShareKeyChange::Add { grant, link } => self.add_rendered_share_key(grant, *link).await,
            ShareKeyChange::Remove { link } => self.remove_rendered_share_key(link).await,
        }
    }

    /// A count that moves whenever the held share-key set changes, so a relay
    /// restates its identity to its tabs only after it moved.
    #[must_use]
    pub fn share_key_generation(&self) -> u64 {
        self.share_key_generation
    }

    /// Whether this connection mirrors a relay's worker.
    pub(crate) fn is_relay_mirror(&self) -> bool {
        self.config.relay_mirror
    }

    fn refuse_relay_mirror_change(&self) -> Result<(), ClientError> {
        if self.config.relay_mirror {
            return Err(ClientError::Session(
                "a relay tab changes share keys through its ConnettoClient".to_owned(),
            ));
        }
        Ok(())
    }

    async fn add_rendered_share_key(
        &mut self,
        grant: &Grant,
        rendered: ShareLinkKey,
    ) -> Result<bool, ClientError> {
        let changed = match &mut self.config.links {
            Some(source) => {
                if source
                    .set
                    .keys
                    .iter()
                    .any(|(held, subject_held)| held == grant && subject_held == &rendered)
                {
                    false
                } else {
                    source.set.keys.push((grant.clone(), rendered));
                    true
                }
            }
            None => false,
        };
        if !changed {
            return Ok(false);
        }
        if let Err(error) = self.commit_share_key_change().await {
            if let Some(source) = &mut self.config.links {
                source.set.keys.pop();
            }
            return Err(error);
        }
        Ok(true)
    }

    async fn remove_rendered_share_key(
        &mut self,
        rendered: &ShareLinkKey,
    ) -> Result<bool, ClientError> {
        let removed: Vec<(Grant, ShareLinkKey)> = match &mut self.config.links {
            Some(source) => source
                .set
                .keys
                .extract_if(.., |(_, subject_held)| subject_held == rendered)
                .collect(),
            None => Vec::new(),
        };
        if removed.is_empty() {
            return Ok(false);
        }
        if let Err(error) = self.commit_share_key_change().await {
            if let Some(source) = &mut self.config.links {
                source.set.keys.extend(removed);
            }
            return Err(error);
        }
        Ok(true)
    }

    /// Remove invalidated links before persisting the remaining grants.
    async fn drop_share_links(&mut self, links: &[ShareLinkKey]) -> Result<(), ClientError> {
        let changed = self.config.links.as_mut().is_some_and(|source| {
            let before = source.set.keys.len();
            source.set.keys.retain(|(_, link)| !links.contains(link));
            before != source.set.keys.len()
        });
        if !changed {
            return Ok(());
        }
        self.invalidate_coverage()?;
        self.share_key_generation += 1;
        self.refresh_share_key_expiry();
        self.rerender_subjects()?;
        self.recompute_share_key_deadline();
        if let Some(store) = &self.share_key_persistence {
            self.share_key_save_pending = true;
            if let Err(error) = store.save(self.share_key_set()).await {
                self.notices.push_back(ClientEvent::ShareKeysDropped {
                    links: links.to_vec(),
                });
                return Err(error);
            }
            self.share_key_save_pending = false;
        }
        Ok(())
    }

    /// Send a relay tab's change to its worker and the receiver its outcome
    /// arrives on, within [`SHARE_KEY_REQUEST_WAIT`].
    ///
    /// The receiver fails at once when the connection drops.
    pub(crate) async fn ask_relay_share_key(
        &mut self,
        change: ShareKeyChange,
    ) -> Result<tokio::sync::oneshot::Receiver<Result<(), ClientError>>, ClientError> {
        self.refuse_standalone(StandaloneRefusal::ShareKeys)?;
        let request_id = share_key_request_id();
        self.wire()?
            .transport
            .send_control(ControlMessage::TabShareKeyChange(TabShareKeyChange {
                request_id: request_id.clone(),
                change,
            }))
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))?;
        let receiver = relay_wait(&mut self.relay_share_key_waits, request_id);
        self.recompute_share_key_deadline();
        Ok(receiver)
    }

    /// Ask a relay tab's worker what the account's data takes, and the
    /// receiver its answer arrives on, within [`SHARE_KEY_REQUEST_WAIT`].
    ///
    /// The receiver fails at once when the connection drops.
    pub(crate) async fn ask_relay_storage_use(
        &mut self,
    ) -> Result<tokio::sync::oneshot::Receiver<Result<StorageUse, ClientError>>, ClientError> {
        let request_id = storage_request_id();
        self.wire()?
            .transport
            .send_control(ControlMessage::TabStorageUse(TabStorageUse {
                request_id: request_id.clone(),
            }))
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))?;
        let receiver = relay_wait(&mut self.relay_storage_waits, request_id);
        self.recompute_share_key_deadline();
        Ok(receiver)
    }

    /// Ask a relay tab's worker to dismiss `writer`'s refused write `seq`,
    /// and the receiver its answer arrives on, within
    /// [`SHARE_KEY_REQUEST_WAIT`].
    ///
    /// The receiver fails at once when the connection drops.
    pub(crate) async fn ask_relay_dismiss(
        &mut self,
        writer: WriterRef,
        seq: u64,
    ) -> Result<tokio::sync::oneshot::Receiver<Result<(), ClientError>>, ClientError> {
        let request_id = dismiss_request_id();
        self.wire()?
            .transport
            .send_control(ControlMessage::TabDismissRefusal(TabDismissRefusal {
                request_id: request_id.clone(),
                writer,
                seq,
            }))
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))?;
        let receiver = relay_wait(&mut self.relay_dismiss_waits, request_id);
        self.recompute_share_key_deadline();
        Ok(receiver)
    }

    /// Ask a relay tab's standalone worker to put the replica back to its
    /// snapshot, and the receiver its answer arrives on, within
    /// [`SHARE_KEY_REQUEST_WAIT`] (R121).
    ///
    /// The receiver fails at once when the connection drops.
    ///
    /// # Errors
    ///
    /// [`ClientError::Standalone`] with [`StandaloneRefusal::NotStandalone`]
    /// before anything is sent when the hub stated a server, and
    /// [`ClientError::Transport`] when the request cannot be sent.
    pub(crate) async fn ask_relay_reset(
        &mut self,
    ) -> Result<tokio::sync::oneshot::Receiver<Result<(), ClientError>>, ClientError> {
        if !self.has_no_server() {
            return Err(ClientError::Standalone(StandaloneRefusal::NotStandalone));
        }
        let request_id = reset_request_id();
        self.wire()?
            .transport
            .send_control(ControlMessage::TabReset(TabReset {
                request_id: request_id.clone(),
            }))
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))?;
        let receiver = relay_wait(&mut self.relay_reset_waits, request_id);
        self.recompute_share_key_deadline();
        Ok(receiver)
    }

    /// Hand a relay's answer to the change waiting on it. An answer nobody
    /// waits for arrived after its wait ended, and is dropped.
    fn settle_relay_share_key(&mut self, answer: TabShareKeyAnswer) {
        let Some(wait) = self.relay_share_key_waits.remove(&answer.request_id) else {
            tracing::debug!(request_id = %answer.request_id, "a share-key answer arrived after its wait");
            return;
        };
        let outcome = match answer.outcome {
            TabShareKeyOutcome::Changed => Ok(()),
            TabShareKeyOutcome::Locked => Err(ClientError::Locked),
            TabShareKeyOutcome::StoreRefused(detail) => Err(ClientError::Auth(detail)),
            TabShareKeyOutcome::ReplicaRefused(detail) => Err(ClientError::Session(detail)),
        };
        let _ = wait.answer.send(outcome);
        self.recompute_share_key_deadline();
    }

    /// Hand a relay's storage answer to the read waiting on it. An answer
    /// nobody waits for arrived after its wait ended, and is dropped.
    fn settle_relay_storage(&mut self, answer: TabStorageAnswer) {
        let Some(wait) = self.relay_storage_waits.remove(&answer.request_id) else {
            tracing::debug!(request_id = %answer.request_id, "a storage answer arrived after its wait");
            return;
        };
        let outcome = match answer.outcome {
            TabStorageOutcome::Use(used) => Ok(used),
            TabStorageOutcome::Locked => Err(ClientError::Locked),
            TabStorageOutcome::Refused(detail) => Err(ClientError::Session(detail)),
        };
        let _ = wait.answer.send(outcome);
        self.recompute_share_key_deadline();
    }

    /// Hand a relay's dismissal answer to the call waiting on it. An answer
    /// nobody waits for arrived after its wait ended, and is dropped.
    fn settle_relay_dismiss(&mut self, answer: TabDismissAnswer) {
        let Some(wait) = self.relay_dismiss_waits.remove(&answer.request_id) else {
            tracing::debug!(request_id = %answer.request_id, "a dismissal answer arrived after its wait");
            return;
        };
        let outcome = match answer.outcome {
            TabDismissOutcome::Dismissed => Ok(()),
            TabDismissOutcome::Locked => Err(ClientError::Locked),
            TabDismissOutcome::Refused(detail) => Err(ClientError::Session(detail)),
        };
        let _ = wait.answer.send(outcome);
        self.recompute_share_key_deadline();
    }

    /// Hand a relay's reset answer to the call waiting on it. An answer
    /// nobody waits for arrived after its wait ended, and is dropped.
    fn settle_relay_reset(&mut self, answer: TabResetAnswer) {
        let Some(wait) = self.relay_reset_waits.remove(&answer.request_id) else {
            tracing::debug!(request_id = %answer.request_id, "a reset answer arrived after its wait");
            return;
        };
        let outcome = match answer.outcome {
            TabResetOutcome::Reset => Ok(()),
            TabResetOutcome::NotStandalone => {
                Err(ClientError::Standalone(StandaloneRefusal::NotStandalone))
            }
            TabResetOutcome::Refused(detail) => Err(ClientError::Session(detail)),
        };
        let _ = wait.answer.send(outcome);
        self.recompute_share_key_deadline();
    }

    /// Send the swap carrying every live held key, one in flight at a time.
    async fn send_share_key_replacement(&mut self) -> Result<(), ClientError> {
        let now = clock::now_secs(&mut self.db)?;
        let keys = live_share_grants(&self.config, now).cloned().collect();
        let request_id = share_key_request_id();
        let generation = self.share_key_generation;
        self.wire()?
            .transport
            .send_control(ControlMessage::ReplaceShareKeys(ReplaceShareKeys {
                request_id: request_id.clone(),
                keys,
            }))
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))?;
        self.share_key_request = Some(ShareKeyRequest {
            request_id,
            generation,
            deadline: crate::away::SystemClock.monotonic() + SHARE_KEY_REQUEST_WAIT,
        });
        self.share_key_retry_at = None;
        self.recompute_share_key_deadline();
        Ok(())
    }

    /// Fence every declaration preceding a correlated ping.
    async fn declare_fence(&mut self) -> Result<(), ClientError> {
        let nonce = declaration_fence_nonce();
        let sub_ids: Vec<String> = self.unfenced_computed.iter().cloned().collect();
        self.wire()?
            .transport
            .send_control(ControlMessage::Ping(Ping { nonce }))
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))?;
        self.declaration_fence = Some(DeclarationFence {
            nonce,
            deadline: crate::away::SystemClock.monotonic() + SHARE_KEY_REQUEST_WAIT,
            count: self.unfenced_count,
            sub_ids,
        });
        self.recompute_share_key_deadline();
        Ok(())
    }

    /// Drive replacements, declaration fences, expiry and checkpoint publication.
    async fn step_share_keys(&mut self) -> Result<(), ClientError> {
        self.send_share_key_protocol().await?;
        if self
            .share_key_deadline
            .is_some_and(|at| crate::away::SystemClock.monotonic() >= at)
        {
            self.expire_share_keys(false).await?;
        }
        self.publish_coverage()?;
        self.end_caught_up()
    }

    /// Send ready replacements or declaration fences without expiring the held set.
    async fn send_share_key_protocol(&mut self) -> Result<(), ClientError> {
        if self.wire.is_some() && matches!(self.attach_replay, AttachReplay::Idle) {
            if self.share_key_request.is_none()
                && self.share_key_generation > self.share_key_settled
                && self.unfenced_count == 0
                && self
                    .share_key_retry_at
                    .is_none_or(|at| crate::away::SystemClock.monotonic() >= at)
            {
                self.send_share_key_replacement().await?;
            } else if self.declaration_fence.is_none()
                && self.cursor_subjects.is_none()
                && self.unfenced_count > 0
            {
                self.declare_fence().await?;
            }
        }
        Ok(())
    }

    /// Settle only the key generation carried by this replacement.
    fn settle_share_key_replacement(&mut self, request_id: &str) -> Result<(), ClientError> {
        let Some(request) = self.share_key_request.take() else {
            return Err(ClientError::Protocol(
                "a share-key answer arrived with nothing in flight".to_owned(),
            ));
        };
        if request.request_id != request_id {
            self.share_key_request = Some(request);
            return Err(ClientError::Protocol(
                "the share-key answer names a foreign request".to_owned(),
            ));
        }
        self.share_key_settled = request.generation;
        self.recompute_share_key_deadline();
        self.publish_coverage()?;
        Ok(())
    }

    /// Merge stored and builder keys before exposing the durable replica.
    async fn load_share_key_store(&mut self, now: i64) -> Result<(), ClientError> {
        let Some(store) = &self.share_key_persistence else {
            return Ok(());
        };
        let stored = store.load().await?;
        let mut set = match (&self.config.links, &stored) {
            (None, Some(_)) => ShareKeySet::rendered(Vec::new()),
            _ => self.share_key_set().clone(),
        };
        if let Some(stored) = &stored {
            set.union(stored.pairs());
        }
        set.remove_expired(now);
        if stored.as_ref() != Some(&set) {
            self.invalidate_coverage()?;
            self.share_key_persistence
                .as_ref()
                .expect("a durable store was loaded")
                .save(&set)
                .await?;
            self.share_key_save_pending = false;
        }
        self.config.links = Some(LinkSource { set });
        self.refresh_share_key_expiry();
        self.rerender_subjects()?;
        self.recompute_share_key_deadline();
        Ok(())
    }

    /// Whether a handshake currently stands.
    ///
    /// False before the first [`attach`](Self::attach) and after a transport
    /// drops. Local reads and writes work either way.
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        self.wire.is_some()
    }

    /// The oldest state change waiting for the application, for a driver
    /// that stops stepping the connection and hands them on itself.
    pub(crate) fn take_notice(&mut self) -> Option<ClientEvent> {
        self.notices.pop_front()
    }

    /// The per-connection routing label from the handshake ack, or `None` while
    /// no server has been reached. This is not identity and must not be treated
    /// as such.
    #[must_use]
    pub fn connection_id(&self) -> Option<&str> {
        self.wire.as_ref().map(|wire| wire.connection_id.as_str())
    }

    /// The attached connection's handshake identity, or `None` without a server transport.
    #[cfg(feature = "device-identity")]
    pub fn connection_number(&self) -> Option<ConnectionNumber> {
        self.wire.as_ref().map(|wire| wire.number)
    }

    /// The durable session handle from the handshake ack, or `None` while no
    /// server has been reached.
    ///
    /// One unbroken run of one caller, and the key the server's resume, its
    /// per-subscription cursors, and the exactly-once watermark all address.
    /// Unlike [`connection_id`](Self::connection_id), it survives a reconnect.
    #[must_use]
    pub fn session_handle(&self) -> Option<&str> {
        self.run.as_ref().map(|run| run.session_handle.as_str())
    }

    /// End this run because somebody is signing in, handing back the handle it
    /// wrote under.
    ///
    /// Pushes whatever is queued first and refuses the switch when anything is
    /// still unsent, because signing in mints a new handle and the old run's
    /// queued writes would be stranded under one nobody presents again. This is
    /// the unsynced guard the teardown primitives already apply, moved to the
    /// one other moment where writes can still be uploaded.
    ///
    /// Nothing is carried across. Synced rows are discarded and re-snapshotted
    /// under the new identity, and the local copy is changing from in memory to
    /// identity-named at the same moment, so a fresh snapshot happens anyway.
    /// The caller therefore opens a new connection against the identity's own
    /// replica rather than mutating this one, which is why no adoption
    /// primitive exists.
    ///
    /// What connetto hands over is the handle, and it performs no merge. A row
    /// the run wrote before anybody signed in, a shopping cart being the
    /// canonical one, is attributed to this handle on the server, and only the
    /// application knows which of its tables hold such rows, what to do when
    /// one already exists for the incoming user, and what a cart even is.
    ///
    /// # Errors
    ///
    /// [`SignInRefused::Unsent`] when writes remain queued after the push, in
    /// which case nothing has changed and the caller may retry once the
    /// connection is healthy. [`SignInRefused::Push`] when the push itself
    /// failed.
    pub async fn end_run_for_sign_in(&mut self) -> Result<String, SignInRefused> {
        self.push()
            .await
            .map_err(|err| SignInRefused::Push(err.to_string()))?;
        let unsent = self.unsynced();
        if !unsent.is_empty() {
            return Err(SignInRefused::Unsent(unsent));
        }
        self.session_handle()
            .map(ToOwned::to_owned)
            .ok_or(SignInRefused::NotConnected)
    }

    /// The server's schema version from the handshake ack, or `None` when no
    /// server has been reached or the server declared none.
    #[must_use]
    pub fn schema_version(&self) -> Option<&SchemaVersion> {
        self.run
            .as_ref()
            .and_then(|run| run.schema_version.as_ref())
    }

    /// The application schema major this build declares, which a relay hub
    /// holds its tabs to (R31).
    #[must_use]
    pub const fn schema_major(&self) -> Option<Major> {
        self.config.schema_major
    }

    /// The shared store's layout, absent when this replica keeps its shared
    /// tables in `main`.
    ///
    /// An embedder that serves a shared table's rows from this replica (the
    /// relay hub) lays the account's overlay over the store's rows.
    #[must_use]
    pub fn shared_layout(&self) -> Option<Arc<connetto_core::schema::SharedLayout>> {
        self.config.shared_layout.clone()
    }

    /// The logical-to-physical table map this connection renames with.
    ///
    /// An embedder that serves other consumers from this replica (the relay
    /// hub) must read a split table through the same map the connection
    /// applies with, or the two disagree silently.
    #[must_use]
    pub fn policy_tables(&self) -> &PolicyTables {
        &self.config.policy_tables
    }

    /// The physical tables held in the device-wide public store.
    #[must_use]
    pub fn shared_tables(&self) -> &HashSet<String> {
        &self.config.shared_tables
    }

    /// The deferred checks a transaction writing this replica runs before its
    /// commit. An embedder that commits a write to the replica itself (the
    /// relay hub) runs them last in that transaction, or the commit fails
    /// while a check is queued.
    #[must_use]
    pub fn commit_checks(&self) -> CommitChecks {
        self.config.commit_checks.clone()
    }

    /// Who this connection answers its policy views as, which a relay states
    /// to each tab so the tab's mirror answers them the same way.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the replica's clock cannot be read to decide
    /// which share keys are still alive.
    pub fn relay_identity(&mut self) -> Result<TabIdentity, ClientError> {
        let caller = self
            .config
            .caller
            .as_ref()
            .and_then(|(_, identity)| *identity);
        let subjects = match &self.config.links {
            Some(subjects) => subjects.rendered(crate::clock::now_secs(&mut self.db)?),
            None => None,
        };
        Ok(TabIdentity {
            caller,
            link_ids: subjects,
            verified_email: self.config.verified_email.clone(),
        })
    }

    /// The application's local connection, for ordinary diesel reads. Writes
    /// here are captured for upload on the next [`push`](Self::push), and
    /// [`write`](Self::write) is the one to make them through, since it names
    /// what the kind may not write and runs the checks of the schema's
    /// deferred constraint triggers, without which a write firing one fails
    /// at its commit with `FOREIGN KEY constraint failed`. `CREATE`, `ALTER`
    /// and `DROP` of a synced table are refused here and go through
    /// [`change_schema`](Self::change_schema).
    /// The replica connection's SQLite trace callback belongs to connetto.
    pub const fn conn(&mut self) -> &mut SqliteConnection {
        &mut self.db
    }

    /// Run the application's diesel write `f` as one transaction, captured
    /// for upload on the next [`push`](Self::push). The checks the schema's
    /// deferred constraint triggers queued run before the commit.
    ///
    /// # Errors
    ///
    /// [`ClientError::NotGranted`] with this connection's kind when the write
    /// needs a privilege the kind lacks on a table (R108),
    /// and [`ClientError::Db`] for every other failure, a policy refusal or a
    /// deferred check included. The transaction is rolled back either way.
    pub fn write<O, F>(&mut self, f: F) -> Result<O, ClientError>
    where
        F: FnOnce(&mut SqliteConnection) -> diesel::QueryResult<O>,
    {
        let commit_checks = &self.config.commit_checks;
        store_transaction(&mut self.db, &self.config, |db| {
            let written = f(db)?;
            commit_checks.run(db)?;
            Ok(written)
        })
        .map_err(|err| {
            privilege_refusal(&self.acting.refusals, self.config.kind, &err)
                .unwrap_or(ClientError::Db(err))
        })
    }

    /// Run `sql`, DDL that creates, alters or drops synced tables, and
    /// recreate the outbox triggers in the same transaction, so every write
    /// to the changed tables is recorded from the first.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the DDL fails or the catalog cannot be read,
    /// [`ClientError::WritesNotRecorded`] when it leaves a synced table
    /// connetto cannot record changes to, and
    /// [`ClientError::UnpushedWrites`] when it drops or renames a table the
    /// outbox holds writes to. Nothing changes on any error.
    pub fn change_schema(&mut self, sql: &str) -> Result<(), ClientError> {
        let unrecorded = &self.config.unrecorded_tables;
        let shared = &self.config.shared_tables;
        let _open = outbox::SchemaWindow::new(&self.schema_open);
        let helpers = self.config.helper_tables();
        let internal_tables = self.db.transaction(|db| {
            outbox::drop_triggers(db)?;
            db.batch_execute(sql)?;
            let tables = outbox::stranded_tables(db, shared)?;
            if !tables.is_empty() {
                return Err(ClientError::UnpushedWrites { tables });
            }
            check_recorded_tables(db, "main", unrecorded)?;
            if self.config.standalone.is_none() {
                outbox::install(db)?;
            }
            internal_tables_in(db, "main", helpers)
        })?;
        self.internal_tables
            .insert("main".to_owned(), internal_tables);
        Ok(())
    }

    /// The resume cursor the caught-up subscriptions share, if any.
    #[must_use]
    pub const fn cursor(&self) -> Option<&Cursor> {
        self.last_cursor.as_ref()
    }

    /// Whether this replica has ever received data from a server, or from the
    /// snapshot a standalone replica was booted from.
    ///
    /// False on a first run that has never reached one. An empty read then
    /// means the rows were never fetched, not that there are none, and only
    /// the application knows which of those two sentences to show. Device
    /// private tables are unaffected: their rows are authoritative with or
    /// without a server.
    #[must_use]
    pub const fn has_ever_synced(&self) -> bool {
        self.last_cursor.is_some() || self.config.standalone.is_some()
    }
    /// The writer selected for the next locally queued mutation.
    pub fn mutation_writer(&mut self) -> WriterRef {
        self.choose_writer()
    }

    /// The writer bound to the current upstream session.
    #[must_use]
    pub const fn bound_writer(&self) -> Option<WriterRef> {
        self.bound_writer
    }
    /// Enable relay bookkeeping notifications.
    #[doc(hidden)]
    pub fn track_relay_notices(&mut self) {
        self.relay_notices.get_or_insert_with(Vec::new);
    }

    /// Whether a snapshot read now can hold a row that a refusal or a
    /// settlement later drops.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the store cannot be read.
    #[doc(hidden)]
    pub fn holds_unsettled(&mut self) -> Result<bool, ClientError> {
        Ok(self.writers.values().any(|queue| !queue.pending.is_empty())
            || outbox::holds_writes(&mut self.db)?
            || derived::holds_any(&mut self.db)?)
    }

    /// Tell the relay hub which tables a drop of provisional rows changed.
    fn note_dropped(&mut self, tables: HashSet<String>) {
        if !tables.is_empty()
            && let Some(notices) = &mut self.relay_notices
        {
            notices.push(RelayNotice::ProvisionalDropped { tables });
        }
    }

    /// Drain relay bookkeeping after each protocol step, before forwarding its event.
    #[doc(hidden)]
    pub fn take_relay_notices(&mut self) -> Vec<RelayNotice> {
        self.relay_notices
            .as_mut()
            .map(core::mem::take)
            .unwrap_or_default()
    }

    /// The (writer, sequence) pairs of entries captured locally but not yet
    /// confirmed durable by the server. Non-empty means a teardown would lose
    /// data, so logout and expiry surface these before purging the replica.
    #[must_use]
    pub fn unsynced(&self) -> Vec<UnsyncedWrite> {
        self.writers
            .iter()
            .flat_map(|(writer, queue)| {
                queue.pending.iter().map(move |(seq, entry)| UnsyncedWrite {
                    writer: *writer,
                    seq: *seq,
                    major: entry.major,
                })
            })
            .collect()
    }

    /// Every write and staged file of this device that has not reached the
    /// server, each with where it stands, and every refused write the
    /// application has not dismissed.
    ///
    /// A relay tab's mirror holds no outbox, so it answers with the latest
    /// snapshot its worker stated.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if a queued changeset, a retained refusal or
    /// the content outbox does not read back.
    pub fn unsynced_work(&mut self) -> Result<UnsyncedWork, ClientError> {
        if self.config.relay_mirror {
            return Ok(self.relayed_unsynced.clone());
        }
        let mut writes = Vec::new();
        for refusal in acked::refusals(&mut self.db)? {
            writes.push(TrackedWrite {
                write: UnsyncedWrite {
                    writer: refusal.writer,
                    seq: refusal.seq,
                    major: refusal.major,
                },
                state: WriteState::Refused(refusal.refused),
                rows: written_rows(&refusal.changeset, &self.config.policy_tables)?,
            });
        }
        for (writer, queue) in &self.writers {
            for (seq, entry) in &queue.pending {
                let state = if queue.deferred.contains(seq) {
                    WriteState::Deferred
                } else if *seq <= queue.sent_through || self.drain_sent(writer, *seq) {
                    WriteState::Sent
                } else {
                    WriteState::Queued
                };
                writes.push(TrackedWrite {
                    write: UnsyncedWrite {
                        writer: *writer,
                        seq: *seq,
                        major: entry.major,
                    },
                    state,
                    rows: written_rows(&entry.changeset, &self.config.policy_tables)?,
                });
            }
        }
        let files = (self.config.content_hooks.unsynced)(&mut self.db)?;
        Ok(UnsyncedWork { writes, files })
    }

    /// Whether [`unsynced_work`](Self::unsynced_work) may answer differently
    /// since the last call, clearing the mark. A driver that follows the
    /// snapshot rebuilds it only when this is true.
    pub fn take_unsynced_moved(&self) -> bool {
        self.unsynced_moved.swap(false, Ordering::Relaxed)
    }

    /// Dismiss `writer`'s refused write `seq`, so the unsynced snapshot no
    /// longer lists it. Dismissing a write that is not refused, or was
    /// dismissed before, changes nothing.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the replica refuses the write, or on a
    /// relay tab's mirror, whose worker holds the refusals.
    pub fn dismiss_refusal(&mut self, writer: &WriterRef, seq: u64) -> Result<(), ClientError> {
        self.refuse_relay_mirror_change()?;
        let now = clock::now_secs(&mut self.db)?;
        acked::dismiss(&mut self.db, writer, seq, now)
    }

    /// The provenance of a peer-applied row, standing it back from the table,
    /// since the broadcast event stream can drop events (R77). The key is the
    /// row's primary-key column values, in key order, and the table is named
    /// as the application writes it.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the replica cannot be read.
    #[cfg(feature = "peer")]
    pub fn provenance(
        &mut self,
        table: &str,
        key: &[KeyValue],
    ) -> Result<Option<provisional::ProvisionalRow>, ClientError> {
        let table = self.config.policy_tables.stored(table);
        Ok(provisional::row_of_key(&mut self.db, &table, key)?
            .map(|row| self.config.policy_tables.named_row(row)))
    }

    /// Every provenance row the replica holds, keyed order (R77).
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the replica cannot be read.
    #[cfg(feature = "peer")]
    pub fn provisional_rows(&mut self) -> Result<Vec<provisional::ProvisionalRow>, ClientError> {
        Ok(provisional::rows(&mut self.db)?
            .into_iter()
            .map(|row| self.config.policy_tables.named_row(row))
            .collect())
    }

    /// The value of the content column `column` on every row of `table` whose
    /// record still awaits a verdict, with the record's author, in key order
    /// (R79 decision 6). Only BLOB values count, since a file id is one.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the replica cannot be read or the build lacks the
    /// column.
    #[cfg(feature = "peer")]
    pub fn provisional_blobs(
        &mut self,
        table: &str,
        column: &str,
    ) -> Result<Vec<provisional::ProvisionalBlob>, ClientError> {
        let physical = self.config.policy_tables.stored(table);
        let backing = backing_of(&self.config.shared_tables, &physical);
        provisional::provisional_blobs(&mut self.db, backing.schema, &physical, column)
    }

    /// Whether this replica holds a completed delivery, every snapshot and
    /// resync of its subscriptions ended and fenced, so a synced row missing
    /// from it is gone rather than not yet delivered, as on a device restored
    /// from an archive that has not synced (R79 decision 18). A resume cursor
    /// alone does not count, since a sibling's snapshot stamps one while
    /// another still owes its rows, and an authorization change reads as not
    /// synced until its replacement snapshots end.
    #[must_use]
    pub fn has_synced(&mut self) -> bool {
        matches!(load_cursor_and_subjects(&mut self.db), Some((_, Some(_))))
    }

    /// Whether the certificate `author`'s cursor last carried ended
    /// [`DEVICE_SKEW`](connetto_core::clock::DEVICE_SKEW) or more before now,
    /// so its provisional rows can no longer reach the server through a
    /// courier (R79 decision 15). An author this replica holds no cursor for
    /// is not known to have lapsed.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the cursor or the clock cannot be read.
    #[cfg(feature = "peer")]
    pub fn courier_lapsed(&mut self, author: &[u8]) -> Result<bool, ClientError> {
        exchange::courier_lapsed(&mut self.db, author)
    }

    /// When, in Unix seconds, the certificate `author`'s cursor last carried
    /// lies [`DEVICE_SKEW`](connetto_core::clock::DEVICE_SKEW) in the past,
    /// the instant [`courier_lapsed`](Self::courier_lapsed) turns true,
    /// `None` for an author this replica holds no cursor for.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the cursor cannot be read.
    #[cfg(feature = "peer")]
    pub fn courier_lapse_at(&mut self, author: &[u8]) -> Result<Option<i64>, ClientError> {
        exchange::courier_lapse_at(&mut self.db, author)
    }

    /// The account `author`'s certificate named when this replica last
    /// stored its cursor, the owner a carried upload of its files credits
    /// (R79 decision 17), `None` for an author this replica holds no cursor
    /// for.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the cursor cannot be read.
    #[cfg(feature = "peer")]
    pub fn author_account(
        &mut self,
        author: &[u8],
    ) -> Result<Option<rosetta_uuid::Uuid>, ClientError> {
        Ok(exchange::offer_and_account(&mut self.db, author)?.map(|(_, account)| account))
    }

    /// Whether `requester`, a linked peer, reads a row of `table` whose
    /// `column` names `value`, judged through the policy views with the
    /// requester's account, `NULL` subjects and the bot list its certificate
    /// carries bound for the one statement, and this device's own values
    /// bound again afterwards (R79 decision 2). A build with no caller
    /// mapping judges nobody and refuses every requester.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the build lacks the table or the column, or the
    /// statement fails, which the caller refuses as it refuses a `false`.
    #[cfg(feature = "peer")]
    pub fn peer_may_read(
        &mut self,
        requester: &peer::PeerAuthor,
        table: &str,
        column: &str,
        value: &[u8],
    ) -> Result<bool, ClientError> {
        let Some(caller) = self.config.caller.as_ref() else {
            return Ok(false);
        };
        let now = crate::clock::now_secs(&mut self.db)?;
        let subjects = self.config.bound_link_ids(now);
        let physical = self.config.policy_tables.stored(table);
        let backing = backing_of(&self.config.shared_tables, &physical);
        let bound = caller_binding::AuthorBinding::new(
            &mut self.db,
            Some(&requester.account),
            None,
            requester.bot_list.as_deref(),
            Some(caller),
            subjects.as_ref(),
            self.config.verified_email.as_deref(),
        )?;
        replay::view_shows(bound.db, table, backing.schema, column, value)
    }

    /// The keys the pending, un-acknowledged writes hold, each by its
    /// lowercased physical table and encoded key, naming the writer and
    /// sequence of the latest position that holds it (R77).
    #[cfg(feature = "peer")]
    fn pending_key_set(&mut self) -> Result<HeldKeys, ClientError> {
        let mut entries: Vec<(u64, &WriterRef, u64, &PendingEntry)> = self
            .writers
            .iter()
            .flat_map(|(writer, queue)| {
                queue
                    .pending
                    .iter()
                    .map(move |(seq, entry)| (entry.position, writer, *seq, entry))
            })
            .collect();
        entries.sort_unstable_by_key(|(position, _, _, _)| *position);
        let mut held = HeldKeys::new();
        for (_, writer, seq, entry) in entries {
            for WrittenRow { table, key, .. } in
                crate::op_keys(&entry.changeset).map_err(|err| {
                    ClientError::Apply(format!(
                        "parsing a pending changeset to filter a peer apply: {err:?}"
                    ))
                })?
            {
                held.insert(
                    (table.to_lowercase(), provisional::encode_key(&key)),
                    (writer_id(writer), i64::try_from(seq).unwrap_or(i64::MAX)),
                );
            }
        }
        Ok(held)
    }

    /// Apply one verified peer entry as its author (R77 decisions 3 to 6):
    /// the entry's ops run through the policy views with the author bound
    /// and capture off, the keys the receiver's own unsent writes hold are
    /// filtered, and the records and the entry land in one transaction.
    ///
    /// An author this path alone applies, which stores no verified offer, is
    /// never asked by the server, and its rows wait for the author's frontier
    /// over a link (R77 decision 11).
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the body cannot be parsed, a statement the view
    /// neither let through nor refused fails, or the bookkeeping cannot be
    /// written; a refused entry and a skipped one are outcomes, not errors.
    #[cfg(feature = "peer")]
    pub fn apply_peer_entry(
        &mut self,
        author: &peer::PeerAuthor,
        row: &connetto_core::exchange::ManifestRow,
        body: &[u8],
    ) -> Result<peer::PeerApplyOutcome, ClientError> {
        self.apply_peer_entry_at(author, row, body, None)
    }

    /// [`apply_peer_entry`](Self::apply_peer_entry), storing `cursor` as
    /// the author's in the transaction that applies the entry (R77 slice
    /// 6b).
    #[cfg(feature = "peer")]
    pub(crate) fn apply_peer_entry_at(
        &mut self,
        author: &peer::PeerAuthor,
        row: &connetto_core::exchange::ManifestRow,
        body: &[u8],
        cursor: Option<&connetto_core::exchange::Frontier>,
    ) -> Result<peer::PeerApplyOutcome, ClientError> {
        // An entry another build captured crosses as its manifest row only,
        // the version half of the test being the offer's (R77 slice 6), and
        // is kept digest-only (R78 decision 3).
        if Some(row.major) != self.config.schema_major {
            self.hold_peer_entry(author, row, peer::HeldState::DigestOnly, None, cursor)?;
            return Ok(peer::PeerApplyOutcome::Skipped);
        }
        let mut hasher = Sha256::new();
        hasher.update(body);
        let digest: [u8; 32] = hasher.finalize().into();
        if digest != row.digest {
            return Ok(peer::PeerApplyOutcome::Refused {
                cause: peer::PeerRefusal::DigestMismatch,
                rows: Vec::new(),
            });
        }
        let diff = peer_changeset(&self.config.policy_tables, body, "a peer entry")?;
        let frame = self.peer_apply_frame()?;
        let seq = i64::try_from(row.seq).unwrap_or(i64::MAX);
        let cx = peer::OpsContext {
            config: &self.config,
            held: &frame.held,
            author,
            seq,
            receiver: frame.receiver,
            now: frame.now,
            refusals: &frame.refusals,
        };
        let store = EntryToStore {
            row,
            body,
            received_at: frame.now,
            position: i64::try_from(self.peer_next_position).unwrap_or(i64::MAX),
            write_flags: &frame.write_flags,
        };
        // The author's ops are judged by the guards and never uploaded as this
        // device's own.
        let unrecorded = UnrecordedWrites::raise(&self.write_flags);
        let landed = land_peer_entry(
            &mut self.db,
            &cx,
            frame.subjects.as_ref(),
            &diff,
            &store,
            cursor,
        )?;
        drop(unrecorded);
        match landed {
            Ok((rows, position)) => {
                let position = u64::try_from(position).unwrap_or(u64::MAX);
                self.peer_next_position = self.peer_next_position.max(position + 1);
                let tables = &self.config.policy_tables;
                let rows: Vec<_> = rows.into_iter().map(|row| tables.named_row(row)).collect();
                self.notices.push_back(ClientEvent::ProvisionalApplied {
                    author: author.key_id.clone(),
                    seq,
                    rows: rows.clone(),
                });
                Ok(peer::PeerApplyOutcome::Applied { rows })
            }
            Err(cause) => {
                // The refused body is still the author's signed entry, kept
                // courier-only for a courier to carry (R78 decision 3).
                self.hold_peer_entry(
                    author,
                    row,
                    peer::HeldState::CourierOnly,
                    Some(body),
                    cursor,
                )?;
                let rows = peer::entry_rows(diff.iter());
                self.notices.push_back(ClientEvent::PeerWriteRefused {
                    author: author.key_id.clone(),
                    seq,
                    rows: rows.clone(),
                });
                Ok(peer::PeerApplyOutcome::Refused { cause, rows })
            }
        }
    }

    /// Keep `author`'s entry `row` unapplied as `state`, with `body` when one
    /// crossed, unless the receiver holds its sequence already, and store
    /// `cursor` as the author's in the same transaction (R78 decision 3).
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the clock cannot be read or the entry or the
    /// cursor cannot be written.
    #[cfg(feature = "peer")]
    fn hold_peer_entry(
        &mut self,
        author: &peer::PeerAuthor,
        row: &connetto_core::exchange::ManifestRow,
        state: peer::HeldState,
        body: Option<&[u8]>,
        cursor: Option<&connetto_core::exchange::Frontier>,
    ) -> Result<(), ClientError> {
        let received_at = crate::clock::now_secs(&mut self.db)?;
        let position = i64::try_from(self.peer_next_position).unwrap_or(i64::MAX);
        let _exempt = ExemptWrites::raise(&self.write_flags);
        let written = self.db.transaction::<_, ClientError, _>(|db| {
            let written = peer::store_entry(
                db,
                author,
                &peer::NewEntry {
                    row,
                    state,
                    body,
                    received_at,
                    position,
                },
            )?;
            if let Some(cursor) = cursor {
                exchange::store_cursor(db, &author.key_id, cursor)?;
            }
            Ok(written)
        })?;
        if written {
            self.peer_next_position += 1;
        }
        Ok(())
    }

    /// The frame a peer apply judges its ops against. The receiver's own
    /// writes still in the outbox queue first, so every unsent write holds
    /// its key under a writer and sequence.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the outbox cannot be queued or the keys and the
    /// clock cannot be read.
    #[cfg(feature = "peer")]
    fn peer_apply_frame(&mut self) -> Result<PeerApplyFrame, ClientError> {
        self.queue_outbox()?;
        let held = self.pending_key_set()?;
        let now = crate::clock::now_secs(&mut self.db)?;
        let subjects = self.config.bound_link_ids(now);
        Ok(PeerApplyFrame {
            held,
            now,
            receiver: self
                .account()
                .ok_or_else(|| ClientError::Session("peer apply requires an account".to_owned()))?,
            subjects,
            write_flags: Arc::clone(&self.write_flags),
            refusals: Arc::clone(&self.acting.refusals),
        })
    }

    /// Retract one stored peer entry (R77): the ops whose record still names
    /// the entry are inverted, a displaced author's provenance stands back
    /// from its stored entry, and the entry goes. A retraction of an entry
    /// the receiver never stored is a no-op that raises nothing. One undo the
    /// store refuses fails the retraction whole, leaving every row, record
    /// and the entry as they were, so a later retraction can try again.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the stored entry cannot be parsed, an undo is
    /// refused, or the inversion cannot be written.
    #[cfg(feature = "peer")]
    pub fn retract_peer_entry(
        &mut self,
        author: &[u8],
        retraction: &connetto_core::exchange::Retraction,
    ) -> Result<(), ClientError> {
        let seq = i64::try_from(retraction.seq).unwrap_or(i64::MAX);
        match peer::state_of(&mut self.db, author, seq)? {
            // Nothing of the entry applied, so it goes with nothing to invert
            // (R78 held-row table).
            Some(peer::HeldState::CourierOnly | peer::HeldState::DigestOnly) => {
                let _exempt = ExemptWrites::raise(&self.write_flags);
                return peer::delete_entry(&mut self.db, author, seq);
            }
            // An adjudicated entry settled for good, so no retraction reaches it.
            None | Some(peer::HeldState::Retained) => return Ok(()),
            Some(peer::HeldState::Provisional) => {}
        }
        let Some(entry) = peer::entry_of(&mut self.db, author, seq)? else {
            return Ok(());
        };
        let diff = peer_changeset(
            &self.config.policy_tables,
            &entry.changeset,
            "a stored peer entry",
        )?;
        let ops: Vec<replay::PeerOp> = diff.iter().collect();
        let tables = &self.config.policy_tables;
        // The entry's ops by the key they touch, the inversion's lookup. A
        // key-less op holds no record, so it is never looked up.
        let mut op_of: HashMap<(String, Vec<u8>), (usize, String)> = HashMap::new();
        for (index, op) in ops.iter().enumerate() {
            let table_logical = op.table().name().to_owned();
            let physical = tables.stored(&table_logical);
            let blob = provisional::encode_key(&peer::key_of(op));
            op_of.insert((physical, blob), (index, table_logical));
        }
        let records = provisional::records_of_entry(&mut self.db, author, seq)?
            .into_iter()
            .filter(|record| record.state == provisional::ProvisionalState::Provisional)
            .collect::<Vec<_>>();
        let mut inverted_rows: Vec<(String, Vec<KeyValue>)> = Vec::new();
        let _exempt = ExemptWrites::raise(&self.write_flags);
        let config = &self.config;
        let refusals = &*self.acting.refusals;
        store_transaction::<_, ClientError>(&mut self.db, config, |db| {
            // Each inverted key's holding goes while its row is still stored,
            // so the stored key text matches, and a key standing a displaced
            // author back is held again once the undo has put its row back.
            let mut still: Vec<(String, Vec<KeyValue>)> = Vec::new();
            for record in &records {
                let blob = provisional::encode_key(&record.key);
                let Some(&(index, ref logical_table)) = op_of.get(&(record.table.clone(), blob))
                else {
                    continue;
                };
                holdings::release_provisional(
                    db,
                    config,
                    &[(record.table.clone(), record.key.clone())],
                )?;
                let backing = peer_backing(config, &record.table);
                if replay::undo_peer_op(db, refusals, logical_table, backing, &ops[index])?
                    == replay::PeerVerdict::Refused
                {
                    return Err(ClientError::Apply(format!(
                        "the store refused putting back {} {:?} for a retraction",
                        record.table, record.key
                    )));
                }
                inverted_rows.push((record.table.clone(), record.key.clone()));
                match (&record.displaced_author, record.displaced_seq) {
                    (Some(displaced_author), Some(displaced_seq)) => {
                        match peer::entry_of(db, displaced_author, displaced_seq)? {
                            Some(displaced) => {
                                // The displaced author's entry is still
                                // stored, so its provenance stands back from
                                // its own account and arrival.
                                let record = provisional::ProvisionalRow {
                                    table: record.table.clone(),
                                    key: record.key.clone(),
                                    author: displaced_author.clone(),
                                    seq: displaced_seq,
                                    account: displaced.account,
                                    received_at: displaced.received_at,
                                    state: provisional::ProvisionalState::Provisional,
                                    displaced_author: None,
                                    displaced_seq: None,
                                };
                                provisional::upsert_record(db, &record)?;
                                still.push((record.table, record.key));
                            }
                            // The displaced author's entry is gone, so the
                            // key keeps no record and the row stands as the
                            // inversion left it.
                            None => provisional::delete_record(db, &record.table, &record.key)?,
                        }
                    }
                    _ => provisional::delete_record(db, &record.table, &record.key)?,
                }
            }
            holdings::hold_provisional(db, config, &still)?;
            peer::delete_entry(db, author, seq)
        })?;
        let inverted_rows: Vec<_> = inverted_rows
            .into_iter()
            .map(|(table, key)| (self.config.policy_tables.named(table), key))
            .collect();
        if !inverted_rows.is_empty() {
            self.notices.push_back(ClientEvent::ProvisionalRetracted {
                author: author.to_vec(),
                seq,
                cause: retraction.cause.clone(),
                rows: inverted_rows,
            });
        }
        Ok(())
    }

    /// Adjudicate the author's held entries at or below a frontier (R77): a
    /// provisional entry's records move to adjudicated, the rows handing to
    /// ordinary coverage, and every entry is retained until its author's
    /// certificate ends (R78 decision 17).
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the entries or records cannot be read or
    /// written.
    #[cfg(feature = "peer")]
    pub fn adjudicate_peer_frontier(
        &mut self,
        author: &[u8],
        frontier: u64,
    ) -> Result<(), ClientError> {
        let frontier = i64::try_from(frontier).unwrap_or(i64::MAX);
        let _exempt = ExemptWrites::raise(&self.write_flags);
        let config = &self.config;
        let settled = store_transaction::<_, ClientError>(&mut self.db, config, |db| {
            let mut settled = Vec::new();
            for held in peer::unsettled_at_or_below(db, author, frontier)? {
                if held.state == peer::HeldState::Provisional
                    && adjudicate_provisional(db, config, &held.author, held.seq)?
                {
                    settled.push(held.seq);
                }
                peer::retain(db, &held.author, held.seq)?;
            }
            peer::prune_retained(db)?;
            Ok(settled)
        })?;
        for seq in settled {
            self.notices.push_back(ClientEvent::ProvisionalSettled {
                author: author.to_vec(),
                seq,
                by_courier: false,
            });
        }
        self.settle_pruned_marks()
    }

    /// Re-apply the stored peer entries after a resync's replacement
    /// snapshot ends, in append-position order, ahead of the receiver's own
    /// unsent writes (R77 decision 13).
    ///
    /// # Errors
    ///
    /// [`ClientError`] when a stored entry cannot be re-applied.
    #[cfg(feature = "peer")]
    fn reapply_peer_entries(&mut self) -> Result<(), ClientError> {
        let entries = peer::all_entries(&mut self.db)?;
        for entry in entries {
            let author = peer::PeerAuthor {
                key_id: entry.author.clone(),
                account: entry.account,
                bot_list: entry.bot_list.clone(),
            };
            let major = u32::try_from(entry.major)
                .ok()
                .and_then(Major::new)
                .ok_or_else(|| {
                    ClientError::Session(
                        "a stored peer entry holds a major the build cannot express".to_owned(),
                    )
                })?;
            let row = connetto_core::exchange::ManifestRow {
                seq: u64::try_from(entry.seq).unwrap_or(u64::MAX),
                major,
                origin: entry.origin,
                digest: entry.digest,
            };
            let _ = self.apply_peer_entry(&author, &row, &entry.changeset)?;
        }
        Ok(())
    }

    /// The lowercased names of the tables in the attached local tier, empty
    /// when no tier is attached.
    #[must_use]
    pub const fn local_tables(&self) -> &HashSet<String> {
        &self.local_tables
    }

    /// Write an archive of this device's local data into `sink`, which
    /// [`import_local_data`](Self::import_local_data) reads back.
    ///
    /// The archive is written through as it is made, so a file sink costs a
    /// file and no copy of it. The sink comes back, which is how a caller
    /// reaches a buffer it passed in.
    ///
    /// `scope` decides how much travels: [`ExportScope::Everything`] carries
    /// the synced replica and the device-private tier, and
    /// [`ExportScope::Unsynced`] carries only what an import restores, which is
    /// the device-private tier and the writes that never reached the server.
    /// Authentication state and sync cursors are never exported.
    /// Writes committed and not yet pushed are queued first, as a push
    /// queues them, so the archive carries them too and the next push sends
    /// them.
    ///
    /// Rows use connetto's SQLite change-record format, while optional client layers may add declared attachments.
    ///
    /// **The archive is not encrypted.** It holds every row this device can
    /// read, in the clear, so it is a bearer document: whoever holds the file
    /// holds the data. That is deliberate, and it is why this is the only place
    /// that says so. Put it somewhere you would put the data itself.
    ///
    /// # Errors
    ///
    /// [`ClientError::Export`] when a table has no declared primary key and
    /// was not named in
    /// [`SyncSchema::with_unrecorded_tables`](crate::SyncSchema::with_unrecorded_tables), since SQLite
    /// records no changes for one and its rows would be silently absent. A
    /// named one is skipped, which is what the declaration means. Also when
    /// the sink refuses a write, and [`ClientError`] when the writes not yet
    /// pushed cannot be read or queued.
    pub fn export_local_data<W: std::io::Write>(
        &mut self,
        scope: ExportScope,
        sink: W,
    ) -> Result<W, ClientError> {
        self.export_local_data_with_attachments(scope, &[], sink)?
            .finish()
    }

    /// Starts a local-data archive that declares `attachments` at their relative paths.
    ///
    /// The returned export owes one
    /// [`write_attachment`](LocalDataExport::write_attachment) per declaration
    /// and is closed by [`finish`](LocalDataExport::finish), so the caller
    /// holds one attachment at a time and the archive is never assembled in
    /// memory.
    ///
    /// # Errors
    ///
    /// Returns the errors from [`Self::export_local_data`] and refuses unsafe
    /// or repeated attachment paths, one declaration above the per-entry
    /// ceiling, or declarations above the aggregate ceiling.
    pub fn export_local_data_with_attachments<W: std::io::Write>(
        &mut self,
        scope: ExportScope,
        attachments: &[ArchiveAttachment],
        sink: W,
    ) -> Result<LocalDataExport<W>, ClientError> {
        // A write not yet pushed is queued first, which needs no server, so
        // the archive carries it with its writer and sequence. The next push
        // sends it.
        self.queue_outbox()?;
        let synced_rows = match scope {
            ExportScope::Everything => Some(export_rows(
                &mut self.db,
                "main",
                None,
                &self.hidden_tables,
                &self.config.unrecorded_tables,
            )?),
            ExportScope::Unsynced => None,
        };
        let local_rows = if self.local_tables.is_empty() {
            None
        } else {
            Some(export_rows(
                &mut self.db,
                LOCAL_SCHEMA,
                Some(&self.local_tables),
                &HashSet::new(),
                &self.config.unrecorded_tables,
            )?)
        };
        // The retraction log and provisional records are never exported (R77 decision 16).
        #[cfg(feature = "peer")]
        let (peer_entries, peer_cursors) = {
            let entries = peer::all_held(&mut self.db)?;
            let cursors = exchange::all_cursors(&mut self.db)?;
            (entries, cursors)
        };
        #[cfg(not(feature = "peer"))]
        let (peer_entries, peer_cursors) = (Vec::new(), Vec::new());
        archive::start(
            sink,
            &archive::Archive {
                scope,
                fingerprint: self.schema_fingerprint()?,
                major: self.config.schema_major,
                account: self.account(),
                synced_rows,
                local_rows,
                derived_marks: derived::all_marks(&mut self.db)?,
                held_overlays: overlay_archive::export_held(&mut self.db)?,
                pending: {
                    let mut queued: Vec<_> = self
                        .writers
                        .iter()
                        .flat_map(|(writer, queue)| {
                            queue.pending.iter().map(move |(seq, entry)| {
                                (
                                    entry.position,
                                    archive::ArchivedEntry {
                                        writer: *writer,
                                        seq: *seq,
                                        hash: entry.hash,
                                        major: entry.major,
                                        changeset: entry.changeset.clone(),
                                        derived: Vec::new(),
                                        overlay: Vec::new(),
                                        local_changeset: None,
                                        secret: queue.secret,
                                        provenance: entry.provenance,
                                    },
                                )
                            })
                        })
                        .collect();
                    queued.sort_unstable_by_key(|(position, _)| *position);
                    for (_, entry) in &mut queued {
                        entry.derived = derived::load(
                            &mut self.db,
                            &writer_id(&entry.writer),
                            seq_storage(entry.seq)?,
                        )?
                        .unwrap_or_default();
                        entry.overlay = overlay_archive::export_entry(
                            &mut self.db,
                            &writer_id(&entry.writer),
                            seq_storage(entry.seq)?,
                        )?;
                        entry.local_changeset = derived::load_local_changeset(
                            &mut self.db,
                            &writer_id(&entry.writer),
                            seq_storage(entry.seq)?,
                        )?;
                    }
                    queued.into_iter().map(|(_, entry)| entry).collect()
                },
                peer_entries,
                peer_cursors,
                attachments,
            },
        )
    }

    /// The fingerprint of the schema this replica runs, over both tiers.
    fn schema_fingerprint(&mut self) -> Result<String, ClientError> {
        let local = if self.local_tables.is_empty() {
            None
        } else {
            Some(self.local_tables.clone())
        };
        let schemas: Vec<(&str, Option<&HashSet<String>>)> = match &local {
            Some(tables) => vec![("main", None), (LOCAL_SCHEMA, Some(tables))],
            None => vec![("main", None)],
        };
        archive::fingerprint(&mut self.db, &schemas, &self.hidden_tables)
    }

    /// The account this replica is signed in as.
    fn account(&self) -> Option<rosetta_uuid::Uuid> {
        self.config
            .caller
            .as_ref()
            .and_then(|(_, identity)| *identity)
    }

    /// Read an archive from a seekable `source`, check it against this replica,
    /// and report what applying it would overwrite. Nothing is written.
    ///
    /// The plan holds `source` open, because the attachments it names are read
    /// from it one at a time rather than carried, so a `2 GiB` archive costs
    /// the largest attachment in it and never the whole file.
    ///
    /// Only what the server does not have is ever restored: the device-private
    /// tier and the writes that never reached it. The cache of rows the server
    /// already holds is skipped even when the archive carries it, because the
    /// server sends those again and writing them back would have them deleted
    /// without warning at the next refresh.
    ///
    /// Answer the plan's collisions with [`ImportChoices`] and hand both to
    /// [`apply_import`](Self::apply_import). The file wins by default, and
    /// never silently: the clashes are in the plan before anything is
    /// overwritten.
    ///
    /// # Errors
    ///
    /// [`ClientError::Import`] naming the refusal: an archive of another
    /// format or version, one made under a different schema, one belonging to
    /// another account, a queue longer than this build holds, or a table this
    /// build does not have.
    /// [`ClientError::Standalone`] on a standalone replica, whose writes have
    /// no server to go to.
    pub fn import_local_data<R: std::io::Read + std::io::Seek>(
        &mut self,
        source: R,
    ) -> Result<ImportPlan<R>, ClientError> {
        self.refuse_standalone(StandaloneRefusal::Import)?;
        let (archive, reader) = archive::open(source)?;
        validate_archive_compat(
            &archive,
            self.config.schema_major,
            &self.schema_fingerprint()?,
            self.account(),
        )?;
        let (local_columns, replica_columns) = resolve_import_columns(
            &mut self.db,
            &self.local_tables,
            &self.config.shared_tables,
            &self.hidden_tables,
        )?;
        for entry in &archive.pending {
            pending_tables(&entry.changeset, &replica_columns)?;
        }
        let (incoming, held) = build_import_index(
            &mut self.db,
            &archive,
            &local_columns,
            &self.local_tables,
            &self.config.unrecorded_tables,
        )?;
        let (rows, collisions) = plan_import_rows(incoming, &held);
        Ok(ImportPlan {
            archive,
            rows,
            collisions,
            reader,
        })
    }

    /// Apply a plan, honouring `choices` for every clash it reported.
    ///
    /// The device-private rows land in this build's schema, and each restored
    /// write is applied locally **and** put back in the queue, which is the
    /// pair an offline write already produces, so the replica ends where it
    /// would have been had those writes been made here. The next connection
    /// replays them through the ordinary path.
    ///
    /// The restored writes are numbered above this replica's own. A number
    /// means something only inside one durable session handle and an archive
    /// arrives under a different one, so the file's numbers would collide here
    /// and say nothing to the server.
    ///
    /// The whole apply is one transaction, so an import is all or nothing.
    /// SQLite rolls back a single failed apply on its own, measured in
    /// `tests/apply_behaviour.rs`, but an import is a sequence of them and a
    /// half-restored replica is exactly what this phase exists to avoid.
    ///
    /// A build that exchanges with peers re-applies the archived peer entries
    /// through the peer apply and merges the archived cursors per author in
    /// the same transaction, ahead of the restored writes (R77 decision 16),
    /// raising `PeerChainInvalid` for an author whose archived cursor
    /// contradicts the one it verified at the same sequence.
    ///
    /// # Errors
    ///
    /// [`ClientError::Import`] when rows, queued writes, or attachment handling fail, and [`ClientError::Db`] on a local database failure.
    pub fn apply_import<R>(
        &mut self,
        plan: &ImportPlan<R>,
        choices: &ImportChoices,
    ) -> Result<ImportOutcome, ClientError> {
        if !plan.attachments().is_empty() {
            return Err(ClientError::Import(
                "the archive carries attachments that require an attachment-aware importer"
                    .to_owned(),
            ));
        }
        self.apply_import_with_bookkeeping(plan, choices, |_| Ok(()))
    }

    /// Applies imported rows and writes before running `bookkeeping` in the same transaction.
    ///
    /// # Errors
    ///
    /// Returns the errors from [`Self::apply_import`] or `bookkeeping`.
    pub fn apply_import_with_bookkeeping<R, F>(
        &mut self,
        plan: &ImportPlan<R>,
        choices: &ImportChoices,
        bookkeeping: F,
    ) -> Result<ImportOutcome, ClientError>
    where
        F: FnOnce(&mut SqliteConnection) -> Result<(), ClientError>,
    {
        let mut outcome = ImportOutcome::default();
        {
            // Gathered ahead of the apply's shared borrows, so the gather's
            // mutable borrow of the replica ends before any of them start.
            #[cfg(feature = "peer")]
            let peer = self.import_peer_plan(plan)?;
            let shared = &self.config.shared_tables;
            #[cfg(feature = "peer")]
            let write_flags = &self.write_flags;
            #[cfg(feature = "peer")]
            let config = &self.config;
            #[cfg(feature = "peer")]
            let mut peer_state = None;
            // Suspended for the whole apply, so restoring a write does not
            // capture a second write of the same rows.
            let _suspended = ExemptWrites::raise(&self.write_flags);
            store_transaction::<(), ClientError>(&mut self.db, &self.config, |db| {
                // Checked at the commit, so neither table order nor row order
                // inside a self-referencing table can refuse a whole archive,
                // and an orphan still aborts the import (R92 decision 3).
                db.batch_execute("PRAGMA defer_foreign_keys = ON")?;
                for (writer, through) in &plan.archive.derived_marks {
                    derived::drop_through(db, shared, &writer_id(writer), seq_storage(*through)?)?;
                }
                overlay_archive::import_held(db, &plan.archive.held_overlays)?;
                for row in &plan.rows {
                    if choices.answer(row.collision) == Keep::Mine {
                        outcome.rows_kept += 1;
                        continue;
                    }
                    archive::write_row(
                        db,
                        &archive::rows::RowWrite {
                            schema: LOCAL_SCHEMA,
                            table: &row.table,
                            columns: &row.columns,
                            key_columns: &row.key_columns,
                            values: &row.values,
                        },
                    )?;
                    outcome.rows_restored += 1;
                }
                // The peer apply judges its ops as the author, so the
                // exemption stands down for its duration and the outbox
                // records nothing of it, both standing back where they were.
                #[cfg(feature = "peer")]
                if let Some(peer) = peer.as_ref() {
                    let _unrecorded = UnrecordedWrites::raise(write_flags);
                    write_flags.exempt.store(false, Ordering::Relaxed);
                    let applied = reapply_imported_peer_state(
                        db,
                        config,
                        peer,
                        &plan.archive.peer_entries,
                        &plan.archive.peer_cursors,
                    );
                    write_flags.exempt.store(true, Ordering::Relaxed);
                    peer_state = Some(applied?);
                }
                for entry in &plan.archive.pending {
                    // A row this changeset updates or deletes that the replica
                    // never held is omitted rather than failing: the cache is
                    // not imported, so it may not be here, and the server
                    // settles the write when it goes up.
                    let primary = entry.local_changeset.as_deref().unwrap_or(&entry.changeset);
                    for changeset in [primary, entry.derived.as_slice()] {
                        if changeset.is_empty() {
                            continue;
                        }
                        db.apply_changeset(changeset, rollback_omit)
                            .map_err(|error| ClientError::Import(error.to_string()))?;
                        if !shared.is_empty() {
                            replay::apply(
                                db,
                                changeset,
                                replay::Policy::Omit,
                                &shared_route(shared),
                            )?;
                        }
                    }
                    outcome.writes_restored += 1;
                }
                bookkeeping(db)?;
                Ok(())
            })?;
            #[cfg(feature = "peer")]
            if let Some(state) = peer_state {
                self.emit_peer_import_state(state)?;
            }
        }
        let restored = self.restore_archived_writes(&plan.archive.pending)?;
        debug_assert_eq!(outcome.writes_restored, restored);
        Ok(outcome)
    }

    /// The events one import's peer state leaves on the notice queue, the
    /// receiver's position moving past every entry the archive landed.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the position cannot be read.
    #[cfg(feature = "peer")]
    fn emit_peer_import_state(&mut self, state: PeerImportState) -> Result<(), ClientError> {
        for (author, seq, rows) in state.applied {
            self.notices.push_back(ClientEvent::ProvisionalApplied {
                author,
                seq,
                rows: rows
                    .into_iter()
                    .map(|row| self.config.policy_tables.named_row(row))
                    .collect(),
            });
        }
        for (author, seq, rows) in state.refused {
            self.notices
                .push_back(ClientEvent::PeerWriteRefused { author, seq, rows });
        }
        for author in state.invalid {
            self.notices
                .push_back(ClientEvent::PeerChainInvalid { author });
        }
        self.peer_next_position = peer::load_next_position(&mut self.db)?;
        Ok(())
    }

    /// Re-queue archived writes in causal order while retaining their original identities.
    ///
    /// # Errors
    ///
    /// [`ClientError`] on a local database failure while persisting the queue.
    fn restore_archived_writes(
        &mut self,
        entries: &[archive::ArchivedEntry],
    ) -> Result<usize, ClientError> {
        if entries.is_empty() {
            return Ok(0);
        }
        let current = self.choose_writer();
        let mut archived: BTreeMap<WriterRef, Option<WriterSecret>> = BTreeMap::new();
        for entry in entries.iter().filter(|entry| is_real_writer(&entry.writer)) {
            let secret = archived.entry(entry.writer).or_default();
            *secret = secret.or(entry.secret);
        }
        {
            let _suspended = ExemptWrites::raise(&self.write_flags);
            for (writer, secret) in &archived {
                persist_retire(&mut self.db, writer, secret.as_ref())?;
            }
        }
        let target = if archived.contains_key(&current) {
            // The archived writer is this replica's own, so it is retired and
            // its tail, restored entries included, travels to the live writer.
            let live = self.tail_target(&current);
            self.carry_writers(&[current], &live, Carry::Named)?;
            #[cfg(feature = "device-identity")]
            if matches!(current, WriterRef::Device(_))
                && let Some(sender) = &self.steering
            {
                let _ = sender.send(crate::enrolment::Command::WriterRetired);
            }
            live
        } else {
            current
        };
        let mut restored = 0;
        for entry in entries {
            let provenance = entry.provenance.or_else(|| {
                is_real_writer(&entry.writer).then_some(Provenance {
                    writer: entry.writer,
                    seq: entry.seq,
                    secret: entry.secret,
                })
            });
            self.append_entry(
                &target,
                &entry.changeset,
                LocalEffects {
                    derived: &entry.derived,
                    overlay: &entry.overlay,
                    local_changeset: entry.local_changeset.as_deref(),
                },
                provenance,
                entry.major,
                None,
            )?;
            restored += 1;
        }
        Ok(restored)
    }

    /// The frame an import's peer re-apply runs in, gathered ahead of the
    /// apply's single transaction (R77 decision 16), with the keys the
    /// archive's own unsent writes hold added to the receiver's. Absent when
    /// the archive carries no peer state.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the receiver's unsent writes cannot be queued or
    /// a restored write's keys cannot be parsed.
    #[cfg(feature = "peer")]
    fn import_peer_plan<R>(
        &mut self,
        plan: &ImportPlan<R>,
    ) -> Result<Option<PeerApplyFrame>, ClientError> {
        if plan.archive.peer_entries.is_empty() && plan.archive.peer_cursors.is_empty() {
            return Ok(None);
        }
        let mut frame = self.peer_apply_frame()?;
        for entry in &plan.archive.pending {
            for WrittenRow { table, key, .. } in
                crate::op_keys(&entry.changeset).map_err(|err| {
                    ClientError::Import(format!(
                        "parsing a restored write to filter the peer apply: {err:?}"
                    ))
                })?
            {
                frame.held.insert(
                    (table.to_lowercase(), provisional::encode_key(&key)),
                    (
                        writer_id(&entry.writer),
                        i64::try_from(entry.seq).unwrap_or(i64::MAX),
                    ),
                );
            }
        }
        Ok(Some(frame))
    }

    /// How the key protecting this replica is held.
    ///
    /// Returns [`Custody::Ephemeral`] whenever the replica is in-memory,
    /// regardless of what was configured, because an in-memory replica has no
    /// durable key by construction.
    #[must_use]
    pub const fn custody(&self) -> Custody {
        if self.durable {
            self.config.custody
        } else {
            Custody::Ephemeral
        }
    }

    /// The grace a watcher may outlive this connection, from the config.
    #[must_use]
    pub(crate) const fn watch_grace(&self) -> Duration {
        self.config.tuning.watch_grace()
    }

    /// Update the custody level, for example after a gate is enrolled while the
    /// process runs. Has no effect on an in-memory replica: `custody()` still
    /// reports `Ephemeral` for one, because no durable key was ever written.
    pub fn set_custody(&mut self, custody: Custody) {
        self.config.custody = custody;
    }

    /// Declare a row subscription from a SQLite-dialect `SELECT`, whose
    /// patchsets stream into the local replica (observe
    /// [`ClientEvent::LivePatch`] and read rows with diesel). An aggregate
    /// declares its shape through [`subscribe_spec`](Self::subscribe_spec). A
    /// query that cannot be translated, that `subql` rejects or that is no
    /// row query surfaces as a [`ClientEvent::NonFatal`] with the session
    /// intact.
    ///
    /// # Errors
    ///
    /// [`ClientError::Transport`] when the subscribe frame cannot be sent.
    pub async fn subscribe(&mut self, sub_id: &str, query: &str) -> Result<(), ClientError> {
        self.subscribe_spec(sub_id, SubscriptionSpec::new(query))
            .await
    }

    /// Declare a subscription from a full [`SubscriptionSpec`], carrying the
    /// query's `?` placeholder bind values alongside the SQLite-dialect SQL.
    /// [`subscribe`](Self::subscribe) is the plain-string form of this.
    ///
    /// # Errors
    ///
    /// [`ClientError::Transport`] when the subscribe frame cannot be sent.
    pub async fn subscribe_spec(
        &mut self,
        sub_id: &str,
        spec: SubscriptionSpec,
    ) -> Result<(), ClientError> {
        self.subscribe_spec_with_grace(sub_id, spec, subscriptions::DEFAULT_GRACE)
            .await
    }

    /// Declare a subscription that outlives its last handle by `grace` rather
    /// than by the default.
    ///
    /// Clamped to [`MAX_GRACE`]: wanting to outlive
    /// the cap is by definition a `Kept` declaration, and the cap is what enforces that
    /// boundary mechanically rather than by documentation.
    ///
    /// # Errors
    ///
    /// [`ClientError::Transport`] when the subscribe frame cannot be sent.
    pub async fn subscribe_spec_with_grace(
        &mut self,
        sub_id: &str,
        spec: SubscriptionSpec,
        grace: Duration,
    ) -> Result<(), ClientError> {
        // Recorded before it is sent, so it takes effect on the first connection.
        // One the kind may not read is refused, since no server would serve it.
        if let Err(refused @ ClientError::NotGranted { .. }) = self.subscription_tables(&spec) {
            return Err(refused);
        }
        self.prune_expired_holders()?;
        self.change_subscriptions(|db| subscriptions::remember(db, sub_id, &spec, grace))?;
        if self.is_connected() {
            self.send_subscribe(sub_id, spec).await?;
        }
        Ok(())
    }

    /// Put one `Subscribe` frame on the wire.
    async fn send_subscribe(
        &mut self,
        sub_id: &str,
        spec: SubscriptionSpec,
    ) -> Result<(), ClientError> {
        // A computed declaration carries no coverage to prove it, so it owes
        // its replay until a fence or a swap settles it (R95).
        let computed = spec.shape != SubscriptionShape::Rows;
        self.invalidate_coverage()?;
        if computed {
            if self.unfenced_computed.insert(sub_id.to_owned()) {
                self.unfenced_count += 1;
            }
        } else {
            self.open_snapshots
                .insert(sub_id.to_owned(), SnapshotPhase::Declared);
            self.stop_following(sub_id)?;
        }
        let snapshot_complete =
            !computed && subscriptions::snapshot_complete(&mut self.db, sub_id)?;
        self.wire()?
            .transport
            .send_control(ControlMessage::Subscribe(Subscribe {
                sub_id: sub_id.to_owned(),
                spec,
                snapshot_complete,
            }))
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))?;
        Ok(())
    }

    /// Start the grace countdown on `sub_id`, because its last handle dropped.
    /// The subscription stays declared and stays on the wire until the grace
    /// runs out, so re-watching the same query inside the window costs no
    /// fresh snapshot.
    ///
    /// # Errors
    ///
    /// [`ClientError::Session`] when the replica rejects the write.
    pub fn release_subscription(&mut self, sub_id: &str) -> Result<(), ClientError> {
        self.change_subscriptions(|db| subscriptions::release(db, sub_id))
    }

    /// Stop the grace countdown on `sub_id`, because a handle holds it again.
    ///
    /// # Errors
    ///
    /// [`ClientError::Session`] when the replica rejects the write.
    pub fn hold_subscription(&mut self, sub_id: &str) -> Result<(), ClientError> {
        self.change_subscriptions(|db| subscriptions::hold(db, sub_id))
    }

    /// Every subscription whose grace has run out. Reading this ends nothing:
    /// the caller unsubscribes each and drops its record.
    ///
    /// # Errors
    ///
    /// [`ClientError::Session`] when the replica cannot be read or written.
    pub fn expired_subscriptions(&mut self) -> Result<Vec<String>, ClientError> {
        self.reanchor_subscriptions()?;
        subscriptions::expired(&mut self.db)
    }

    /// Re-anchor every stop moment a stepped-back wall clock left ahead of the
    /// replica clock.
    fn reanchor_subscriptions(&mut self) -> Result<(), ClientError> {
        let _suspended = ExemptWrites::raise(&self.write_flags);
        subscriptions::reanchor_ahead(&mut self.db).map(drop)
    }

    fn prune_expired_holders(&mut self) -> Result<(), ClientError> {
        if !self.expired_subscriptions()?.is_empty() {
            let _suspended = ExemptWrites::raise(&self.write_flags);
            let config = &self.config;
            self.released
                .absorb(store_transaction(&mut self.db, config, |database| {
                    holdings::prune(database, config)
                })?);
        }
        Ok(())
    }

    /// Change the subscription record under the write exemption, releasing
    /// in the same transaction the holdings no live record keeps any longer,
    /// whose tables the next pass reads.
    fn change_subscriptions<R>(
        &mut self,
        change: impl FnOnce(&mut SqliteConnection) -> Result<R, ClientError>,
    ) -> Result<R, ClientError> {
        let _suspended = ExemptWrites::raise(&self.write_flags);
        let config = &self.config;
        let (changed, released) = store_transaction(&mut self.db, config, |db| {
            let changed = change(db)?;
            Ok::<_, ClientError>((changed, holdings::prune(db, config)?))
        })?;
        self.released.absorb(released);
        Ok(changed)
    }

    /// The current wall time in seconds since the epoch, from the replica's
    /// own clock, so the resting table's as-of stamps and the expiry
    /// comparisons agree on one clock.
    ///
    /// # Errors
    ///
    /// [`ClientError::Session`] when the replica cannot be read.
    pub(crate) fn now_secs(&mut self) -> Result<i64, ClientError> {
        clock::now_secs(&mut self.db)
    }

    /// Declare the resting table of a computed subscription's answer with the
    /// columns the server sent.
    ///
    /// The frame carries only its run-local subscription id, so the statistic
    /// is resolved from the persisted subscription record that same id names.
    /// A frame whose subscription is not on record declares nothing.
    ///
    /// # Errors
    ///
    /// [`ClientError::Session`] when the replica rejects the statements.
    fn declare_aggregate(
        &mut self,
        sub_id: &str,
        columns: &[connetto_core::messages::ColumnType],
    ) -> Result<(), ClientError> {
        let Some((query_id, _)) = subscriptions::identity_of(&mut self.db, sub_id)? else {
            return Ok(());
        };
        let _suspended = ExemptWrites::raise(&self.write_flags);
        aggregates::declare(&mut self.db, query_id, columns)?;
        Ok(())
    }

    /// Rest one movement of a server-computed answer in its statistic's
    /// resting table, then evict down to the configured cap.
    ///
    /// The frame carries only its run-local subscription id, so the query
    /// identity that keys the rested rows (query text and binds) is resolved
    /// from the persisted subscription record that same id names. A frame
    /// whose subscription is not on record rests nothing: there is no identity
    /// to key it on, and a live frame always has one. The write is a
    /// `_connetto_*` write, so it runs under capture suspension and never rides
    /// a mutation upload.
    ///
    /// # Errors
    ///
    /// [`ClientError::Session`] when the replica rejects the write, or when the
    /// answer's columns never arrived.
    fn rest_aggregate(
        &mut self,
        sub_id: &str,
        change: &connetto_core::messages::AggregateChange,
    ) -> Result<(), ClientError> {
        let Some((query_id, binds)) = subscriptions::identity_of(&mut self.db, sub_id)? else {
            return Ok(());
        };
        let now = clock::now_secs(&mut self.db)?;
        // The statistics still on record are the ones a handle still watches,
        // so the cap never evicts a value in use.
        let protected = subscriptions::live_identities(&mut self.db)?;
        let _suspended = ExemptWrites::raise(&self.write_flags);
        aggregates::apply(&mut self.db, query_id, &binds, change, now)?;
        // A removal cannot add a statistic, so only a write needs the cap.
        if !matches!(
            change,
            connetto_core::messages::AggregateChange::Remove { .. }
        ) {
            aggregates::enforce_cap(
                &mut self.db,
                self.config.tuning.rested_statistics_cap(),
                &protected,
            )?;
        }
        Ok(())
    }

    /// The rested answer of a computed subscription's query and binds as the
    /// server sent it, or `None` when its columns never arrived. A relay
    /// answers a tab's watch from it while its worker is offline, replaying
    /// the frames the server would have sent.
    ///
    /// # Errors
    ///
    /// [`ClientError::Session`] when the replica cannot be read.
    pub fn rested_answer(
        &mut self,
        query: &str,
        binds: &[SqliteValue],
    ) -> Result<Option<aggregates::RestedAnswer>, ClientError> {
        aggregates::answer(&mut self.db, query, binds)
    }

    /// Every subscription this replica has declared and not dropped, whether
    /// or not a server has ever seen them.
    ///
    /// # Errors
    ///
    /// [`ClientError::Session`] when the replica cannot be read or written.
    pub fn declared_subscriptions(
        &mut self,
    ) -> Result<Vec<(String, SubscriptionSpec)>, ClientError> {
        self.reanchor_subscriptions()?;
        Ok(subscriptions::declared(&mut self.db)?
            .into_iter()
            .map(|record| (record.sub_id, record.spec))
            .collect())
    }

    /// Declare every persisted subscription on a freshly attached transport.
    ///
    /// One rule covers both cases the set can hold: subscriptions this run
    /// declared while alone, and subscriptions a previous run declared and
    /// never dropped. `docs/architecture/15-replica-retention.md` decides that
    /// the second kind is live at launch and re-claimed as screens mount, so
    /// there is no second case to write here.
    ///
    /// A record past its grace is forgotten rather than re-declared, and the
    /// server never saw it on this connection, so there is nothing to
    /// unsubscribe. Its holdings went while it was offline, perhaps before a
    /// restart, so this first connected moment passes over every synced
    /// table (B2).
    ///
    /// The server opens the memberships the declared terms need while it
    /// answers each one, so the answer to a ping behind them says which
    /// membership rows nothing needs any longer.
    async fn replay_subscriptions(&mut self) -> Result<(), ClientError> {
        self.reanchor_subscriptions()?;
        let mut ended = false;
        let mut replayed = false;
        for record in subscriptions::declared(&mut self.db)? {
            if record.live {
                self.send_subscribe(&record.sub_id, record.spec).await?;
                replayed = true;
            } else {
                self.change_subscriptions(|db| subscriptions::forget(db, &record.sub_id))?;
                self.resyncing.remove(&record.sub_id);
                ended = true;
            }
        }
        if ended {
            self.released.absorb(holdings::Released::every());
            self.pass_released()?;
        }
        if !holdings::membership_holders(&mut self.db, &self.config)?.is_empty() {
            let nonce = declaration_fence_nonce();
            self.wire()?
                .transport
                .send_control(ControlMessage::Ping(Ping { nonce }))
                .await
                .map_err(|e| ClientError::Transport(e.to_string()))?;
            self.membership_fence = Some(nonce);
        }
        if replayed && !self.catch_up_ends.is_empty() {
            let nonce = declaration_fence_nonce();
            self.wire()?
                .transport
                .send_control(ControlMessage::Ping(Ping { nonce }))
                .await
                .map_err(|e| ClientError::Transport(e.to_string()))?;
            self.catch_up_fence = Some(nonce);
        }
        Ok(())
    }

    /// Cancel a subscription (row or aggregate) by its client-assigned id. The
    /// server tolerates an unknown id silently.
    ///
    /// Connected, the record goes with its holdings, and the pass that
    /// follows deletes every row no holding or unsent write keeps any longer.
    /// Offline, deletion is barred (a row discarded offline cannot be
    /// re-fetched, B2), so the record is ended rather than forgotten: its
    /// holdings go now, the next connected attach forgets it and deletes the
    /// rows, and an ended record is never replayed as a subscription.
    ///
    /// # Errors
    ///
    /// [`ClientError::Transport`] when the unsubscribe frame cannot be sent,
    /// the wire then gone.
    pub async fn unsubscribe(&mut self, sub_id: &str) -> Result<(), ClientError> {
        if self.is_connected() {
            self.change_subscriptions(|db| subscriptions::forget(db, sub_id))?;
            self.pass_released()?;
            if let Err(error) = self
                .wire()?
                .transport
                .send_control(ControlMessage::Unsubscribe(Unsubscribe {
                    sub_id: sub_id.to_owned(),
                }))
                .await
            {
                self.disconnected();
                return Err(ClientError::Transport(error.to_string()));
            }
        } else {
            self.change_subscriptions(|db| subscriptions::end(db, sub_id))?;
        }
        self.refused.remove(sub_id);
        self.open_snapshots.remove(sub_id);
        self.ended.remove(sub_id);
        self.missed.remove(sub_id);
        self.resyncing.remove(sub_id);
        self.unfenced_computed.remove(sub_id);
        Ok(())
    }

    /// The subscriptions the server has refused with the one fixed phrase and
    /// not served or released since, as of this connection's last frame.
    #[must_use]
    pub fn refused_subscriptions(&self) -> &HashMap<String, Refused> {
        &self.refused
    }

    /// Read one inbound frame, apply it if it is a patch, and report what
    /// happened. Applying a bulk patch replenishes one delivery credit. A
    /// frame on the drain wire settles held work and reports through the
    /// notices (R31).
    ///
    /// # Errors
    ///
    /// [`ClientError`] on a transport, apply, or protocol failure.
    pub async fn pump_one(&mut self) -> Result<ClientEvent, ClientError> {
        loop {
            if let Some(event) = self.pump_relay_step().await? {
                return Ok(event);
            }
        }
    }

    /// Reads one protocol step, allowing relay bookkeeping to drain between frames.
    ///
    /// # Errors
    ///
    /// Same as [`pump_one`](Self::pump_one).
    #[doc(hidden)]
    pub async fn pump_relay_step(&mut self) -> Result<Option<ClientEvent>, ClientError> {
        self.step_protocol_deadlines().await?;
        if let Some(notice) = self.notices.pop_front() {
            return Ok(Some(notice));
        }
        #[cfg(feature = "peer")]
        let arrived = match (
            self.wire.as_mut(),
            self.drain.wire_mut(),
            self.courier_wire.as_mut(),
        ) {
            (None, None, None) => return Err(ClientError::NotConnected),
            (Some(wire), None, None) => Arrived::Main(wire.transport.recv().await),
            (None, Some(drain), None) => Arrived::Drain(drain.recv().await),
            (None, None, Some(courier)) => Arrived::Courier(courier.recv().await),
            (Some(wire), Some(drain), None) => tokio::select! {
                frame = wire.transport.recv() => Arrived::Main(frame),
                frame = drain.recv() => Arrived::Drain(frame),
            },
            (Some(wire), None, Some(courier)) => tokio::select! {
                frame = wire.transport.recv() => Arrived::Main(frame),
                frame = courier.recv() => Arrived::Courier(frame),
            },
            (None, Some(drain), Some(courier)) => tokio::select! {
                frame = drain.recv() => Arrived::Drain(frame),
                frame = courier.recv() => Arrived::Courier(frame),
            },
            (Some(wire), Some(drain), Some(courier)) => tokio::select! {
                frame = wire.transport.recv() => Arrived::Main(frame),
                frame = drain.recv() => Arrived::Drain(frame),
                frame = courier.recv() => Arrived::Courier(frame),
            },
        };
        #[cfg(not(feature = "peer"))]
        let arrived = match (self.wire.as_mut(), self.drain.wire_mut()) {
            (None, None) => return Err(ClientError::NotConnected),
            (Some(wire), None) => Arrived::Main(wire.transport.recv().await),
            (None, Some(drain)) => Arrived::Drain(drain.recv().await),
            (Some(wire), Some(drain)) => tokio::select! {
                frame = wire.transport.recv() => Arrived::Main(frame),
                frame = drain.recv() => Arrived::Drain(frame),
            },
        };
        self.on_arrival(arrived).await
    }

    /// Reads one cancel-safe protocol step, returning `None` on cancellation or a frame without a client event.
    ///
    /// # Errors
    ///
    /// Same as [`pump_one`](Self::pump_one).
    pub async fn pump_one_or(
        &mut self,
        cancel: impl core::future::Future<Output = ()>,
    ) -> Result<Option<ClientEvent>, ClientError> {
        self.step_protocol_deadlines().await?;
        // Ahead of the transport, and ahead of the cancel, because a state
        // change already happened and holding it back would leave a caller
        // showing stale data with nothing to tell it otherwise.
        if let Some(notice) = self.notices.pop_front() {
            return Ok(Some(notice));
        }
        #[cfg(feature = "peer")]
        let arrived = match (
            self.wire.as_mut(),
            self.drain.wire_mut(),
            self.courier_wire.as_mut(),
        ) {
            (None, None, None) => {
                cancel.await;
                return Ok(None);
            }
            (Some(wire), None, None) => tokio::select! {
                biased;
                () = cancel => return Ok(None),
                frame = wire.transport.recv() => Arrived::Main(frame),
            },
            (None, Some(drain), None) => tokio::select! {
                biased;
                () = cancel => return Ok(None),
                frame = drain.recv() => Arrived::Drain(frame),
            },
            (None, None, Some(courier)) => tokio::select! {
                biased;
                () = cancel => return Ok(None),
                frame = courier.recv() => Arrived::Courier(frame),
            },
            (Some(wire), Some(drain), None) => tokio::select! {
                biased;
                () = cancel => return Ok(None),
                frame = wire.transport.recv() => Arrived::Main(frame),
                frame = drain.recv() => Arrived::Drain(frame),
            },
            (Some(wire), None, Some(courier)) => tokio::select! {
                biased;
                () = cancel => return Ok(None),
                frame = wire.transport.recv() => Arrived::Main(frame),
                frame = courier.recv() => Arrived::Courier(frame),
            },
            (None, Some(drain), Some(courier)) => tokio::select! {
                biased;
                () = cancel => return Ok(None),
                frame = drain.recv() => Arrived::Drain(frame),
                frame = courier.recv() => Arrived::Courier(frame),
            },
            (Some(wire), Some(drain), Some(courier)) => tokio::select! {
                biased;
                () = cancel => return Ok(None),
                frame = wire.transport.recv() => Arrived::Main(frame),
                frame = drain.recv() => Arrived::Drain(frame),
                frame = courier.recv() => Arrived::Courier(frame),
            },
        };
        #[cfg(not(feature = "peer"))]
        let arrived = match (self.wire.as_mut(), self.drain.wire_mut()) {
            (None, None) => {
                cancel.await;
                return Ok(None);
            }
            (Some(wire), None) => tokio::select! {
                biased;
                () = cancel => return Ok(None),
                frame = wire.transport.recv() => Arrived::Main(frame),
            },
            (None, Some(drain)) => tokio::select! {
                biased;
                () = cancel => return Ok(None),
                frame = drain.recv() => Arrived::Drain(frame),
            },
            (Some(wire), Some(drain)) => tokio::select! {
                biased;
                () = cancel => return Ok(None),
                frame = wire.transport.recv() => Arrived::Main(frame),
                frame = drain.recv() => Arrived::Drain(frame),
            },
        };
        self.on_arrival(arrived).await
    }

    async fn step_protocol_deadlines(&mut self) -> Result<(), ClientError> {
        self.check_writer_deadlines();
        #[cfg(feature = "peer")]
        {
            self.check_provisional_deadlines()?;
            self.flush_provisional_asks().await?;
            self.check_courier_deadline().await?;
            self.flush_courier_ranges().await?;
        }
        self.check_share_key_deadlines();
        self.step_share_keys().await?;
        self.check_drain_deadline().await;
        self.step_drain_share_keys().await
    }

    /// Act on whatever one wait produced, on either wire.
    async fn on_arrival(
        &mut self,
        arrived: Arrived<Result<Option<IncomingFrame>, T::Error>>,
    ) -> Result<Option<ClientEvent>, ClientError> {
        match arrived {
            Arrived::Main(frame) => {
                let frame = self.judge(frame)?;
                self.handle_frame(frame).await
            }
            Arrived::Drain(Ok(frame)) => {
                self.handle_drain_frame(frame).await?;
                Ok(self.notices.pop_front())
            }
            Arrived::Drain(Err(err)) => {
                tracing::warn!(error = %err, "the drain wire failed");
                self.drain_wire_failed().await;
                Ok(self.notices.pop_front())
            }
            #[cfg(feature = "peer")]
            Arrived::Courier(Ok(frame)) => self.handle_courier_wire_frame(frame).await,
            #[cfg(feature = "peer")]
            Arrived::Courier(Err(err)) => {
                tracing::warn!(error = %err, "the courier wire failed");
                self.drop_courier_wire().await?;
                Ok(self.notices.pop_front())
            }
        }
    }

    /// Apply one received frame: bulk patches mutate the replica and advance
    /// flow control, control frames map onto their [`ClientEvent`]s, and an
    /// enrolment answer goes to its waiter with nothing to report.
    async fn handle_frame(
        &mut self,
        frame: Option<IncomingFrame>,
    ) -> Result<Option<ClientEvent>, ClientError> {
        // Any inbound frame, a Pong among them, restarts the silence clock.
        let pong_nonce = match &frame {
            Some(IncomingFrame::Control(ControlMessage::Pong(pong))) => Some(pong.nonce),
            _ => None,
        };
        if frame.is_some() {
            self.note_inbound(pong_nonce);
        }
        let event = match frame {
            // A peer that closed cleanly is as gone as one that failed, so the
            // wire goes and the change is announced behind this event.
            None => {
                self.disconnected();
                ClientEvent::Closed
            }
            Some(IncomingFrame::Bulk(BulkMessage::SnapshotPatch(patch))) => {
                if let Err(error) = self.apply_patch(&patch.patchset_zstd, None, &patch.sub_id) {
                    self.interrupt_snapshot(&patch.sub_id);
                    return Err(error);
                }
                self.ack_one().await?;
                ClientEvent::SnapshotApplied {
                    sub_id: patch.sub_id,
                }
            }
            Some(IncomingFrame::Bulk(BulkMessage::LivePatch(patch))) => {
                self.apply_patch(&patch.patchset_zstd, Some(&patch.cursor), &patch.sub_id)?;
                self.ack_one().await?;
                if self.ended.contains_key(&patch.sub_id) {
                    self.read_outdated(&patch.sub_id).await?;
                }
                ClientEvent::LivePatch {
                    sub_id: patch.sub_id,
                    cursor: patch.cursor,
                    patchset_zstd: patch.patchset_zstd.into(),
                }
            }
            Some(IncomingFrame::Bulk(_)) => {
                return Err(ClientError::Protocol(
                    "unexpected bulk frame from server".into(),
                ));
            }
            // Lists a server with device certificates pushes. A build without a
            // device identity has nothing to check them with.
            Some(IncomingFrame::Control(ControlMessage::RevocationUpdate(update))) => {
                #[cfg(feature = "device-identity")]
                self.push_revocations(update.lists);
                #[cfg(not(feature = "device-identity"))]
                drop(update);
                return Ok(None);
            }
            Some(IncomingFrame::Control(ControlMessage::TabShareKeyAnswer(answer))) => {
                self.settle_relay_share_key(answer);
                return Ok(None);
            }
            Some(IncomingFrame::Control(ControlMessage::TabStorageAnswer(answer))) => {
                self.settle_relay_storage(answer);
                return Ok(None);
            }
            Some(IncomingFrame::Control(ControlMessage::TabDismissAnswer(answer))) => {
                self.settle_relay_dismiss(answer);
                return Ok(None);
            }
            Some(IncomingFrame::Control(ControlMessage::TabResetAnswer(answer))) => {
                self.settle_relay_reset(answer);
                return Ok(None);
            }
            Some(IncomingFrame::Control(ControlMessage::TabDeclareAnswer(answer))) => {
                self.settle_relay_declare(answer);
                return Ok(None);
            }
            Some(IncomingFrame::Control(ControlMessage::TabDeclaration(declaration))) => {
                self.relayed_declaration(declaration)
            }
            Some(IncomingFrame::Control(ControlMessage::TabDeclarationConflict(conflict))) => {
                ClientEvent::DeclarationConflict {
                    name: conflict.name,
                    key: conflict.key,
                    current: conflict.current,
                }
            }
            // The worker's snapshot of its outbox, which a mirror answers
            // `unsynced_work` from.
            Some(IncomingFrame::Control(ControlMessage::TabUnsynced(work))) => {
                self.relayed_unsynced = work;
                self.unsynced_moved.store(true, Ordering::Relaxed);
                return Ok(None);
            }
            Some(IncomingFrame::Control(ControlMessage::CourierAuditAnswer(answer))) => {
                self.settle_courier_audit(&answer);
                return Ok(None);
            }
            Some(IncomingFrame::Control(msg)) => {
                #[cfg(feature = "device-identity")]
                if enrolment::Answer::is_answer(&msg) {
                    if let Some((request_id, answer)) = enrolment::Answer::of(msg) {
                        self.answer_enrolment(&request_id, answer);
                    }
                    return Ok(None);
                }
                return self.handle_control(msg).await;
            }
        };
        Ok(Some(event))
    }

    /// Send a lower-63-bit keepalive whose matching [`ClientEvent::Pong`] fences preceding requests.
    ///
    /// # Errors
    ///
    /// [`ClientError::Transport`] when the ping cannot be sent and
    /// [`ClientError::Protocol`] when its nonce uses the reserved high bit.
    pub async fn ping(&mut self, nonce: u64) -> Result<(), ClientError> {
        let wire = self.wire()?;
        if nonce & (1_u64 << 63) != 0 {
            return Err(ClientError::Protocol(
                "the ping nonce uses the reserved high bit".to_owned(),
            ));
        }
        wire.transport
            .send_control(ControlMessage::Ping(Ping { nonce }))
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))
    }

    /// Ask the server for a content ticket naming one file and one verb,
    /// with `for_owner` naming the account a carried upload credits (R79
    /// decision 17).
    ///
    /// The answer arrives on a later [`pump_one`](Self::pump_one) as
    /// [`ClientEvent::ContentTicket`] carrying `request_id`, or as a refusal
    /// ([`ClientEvent::NonFatal`], [`ClientEvent::RateLimited`]) carrying it
    /// in `related_to`. The caller owns the id and its uniqueness.
    ///
    /// # Errors
    ///
    /// [`ClientError::Transport`] when the request cannot be sent, which
    /// includes having no transport at all: a ticket is the server's to grant
    /// and there is nothing to queue offline.
    pub async fn request_content_ticket(
        &mut self,
        request_id: String,
        file_id: [u8; 32],
        verb: ContentVerb,
        for_owner: Option<rosetta_uuid::Uuid>,
    ) -> Result<(), ClientError> {
        self.wire()?
            .transport
            .send_control(ControlMessage::ContentTicketRequest(ContentTicketRequest {
                request_id,
                file_id,
                verb,
                for_owner,
            }))
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))
    }

    /// Commit connetto's own bookkeeping and the application's writes as one
    /// transaction, where only the second is uploaded.
    ///
    /// `bookkeeping` runs under the write exemption, so the outbox records
    /// none of its writes, and `app` runs without it, so its writes upload as
    /// an ordinary mutation. Both are inside one SQLite transaction on one
    /// file, which is what makes a bookkeeping record and the row that
    /// depends on it survive or vanish together rather than by convention.
    /// The exemption is orthogonal to the transaction: lowering it does not
    /// end it.
    ///
    /// The pair exists because the alternative cannot be enforced. A caller
    /// writing its own record and then the row, or handed a recorder to call
    /// inside a transaction it opens itself, has a happy path that works and
    /// a crash that leaves a row pointing at a record that was never written.
    ///
    /// Both closures return a value, so a pass whose whole result is
    /// bookkeeping (a sweep counting what it evicted) uses the same primitive
    /// as a write whose result is the application's, with `()` on the side it
    /// does not use.
    ///
    /// # Errors
    ///
    /// Whatever either closure returns, with the transaction rolled back, and
    /// [`ClientError::Session`] when the transaction itself fails.
    pub fn transact_with_bookkeeping<B, A, P, O, E>(
        &mut self,
        bookkeeping: B,
        app: A,
    ) -> Result<(P, O), E>
    where
        B: FnOnce(&mut SqliteConnection) -> Result<P, E>,
        A: FnOnce(&mut SqliteConnection) -> Result<O, E>,
        E: From<diesel::result::Error>,
    {
        // Prepared here so the closure below captures this field rather than
        // all of `self`, which `db` is borrowed out of for the duration.
        let exempt = &self.write_flags;
        store_transaction(&mut self.db, &self.config, |conn| {
            let private = {
                let _suspended = ExemptWrites::raise(exempt);
                bookkeeping(conn)?
            };
            Ok((private, app(conn)?))
        })
    }

    /// Re-run the key check for a schema whose DDL moved since the last look.
    ///
    /// A table the outbox cannot record would otherwise lose every write to
    /// it without a word. The gate is one integer read per schema, and the
    /// tier is read too even though nothing there uploads, because a tier
    /// table nobody records is invisible to every sibling browser tab (R62
    /// decisions 1 and 4).
    fn recheck_changed_schemas(&mut self) -> Result<(), ClientError> {
        let main = schema_cookie(&mut self.db, "main")?;
        if main != self.main_schema {
            check_recorded_tables(&mut self.db, "main", &self.config.unrecorded_tables)?;
            self.internal_tables.insert(
                "main".to_owned(),
                internal_tables_in(&mut self.db, "main", self.config.helper_tables())?,
            );
            self.main_schema = main;
        }
        if let Some(seen) = self.tier_schema {
            let tier = schema_cookie(&mut self.db, LOCAL_SCHEMA)?;
            if tier != seen {
                check_recorded_tables(&mut self.db, LOCAL_SCHEMA, &self.config.unrecorded_tables)?;
                self.internal_tables.insert(
                    LOCAL_SCHEMA.to_owned(),
                    internal_tables_in(&mut self.db, LOCAL_SCHEMA, self.config.helper_tables())?,
                );
                self.tier_schema = Some(tier);
            }
        }
        Ok(())
    }

    /// Upload the writes the outbox recorded since the last push as one
    /// mutation under the writer this run writes as.
    ///
    /// Returns the assigned `client_seq`, or `None` when the outbox held
    /// nothing or its writes cancel out. The entry is queued and the outbox
    /// rows it covers deleted in one transaction BEFORE any frame leaves, and
    /// from that point the pending table alone owns this mutation. A send
    /// failure replays it on the next resume, and a process death replays it
    /// on the next boot of the same replica. While
    /// connected, every entry of the bound writer not yet sent on this
    /// transport goes out in sequence order, so an entry queued without being
    /// sent, as an export queues one, never leaves the server a gap.
    ///
    /// # Errors
    ///
    /// [`ClientError`] on an outbox, compression, or transport failure, and
    /// [`ClientError::WritesNotRecorded`] when the application created a table
    /// connetto cannot record changes to since the last write.
    pub async fn push(&mut self) -> Result<Option<u64>, ClientError> {
        self.recheck_changed_schemas()?;
        let queued = self.queue_outbox()?;
        // With no server the write stays queued, which is the designed offline
        // state rather than a failure: it is already durable in
        // `_connetto_pending` above, and `attach` replays it. Returning an
        // error here would make every caller treat working offline as a fault.
        // A caller that needs to know asks `unsynced`, or reads the
        // connection-state event. A write under a writer the connection is
        // not bound to waits for the connection to bind it, and a write behind
        // another major's entry waits for that entry to settle, the replay
        // sending it then.
        if self.is_connected() {
            self.send_unsent().await?;
        }
        Ok(queued)
    }

    /// Queue the writes the outbox holds as one entry under the writer this
    /// run writes as, deleting the rows it covers in the same transaction,
    /// and return its sequence, absent when the outbox held nothing or its
    /// writes cancel out, whose rows go then too.
    fn queue_outbox(&mut self) -> Result<Option<u64>, ClientError> {
        let Some(built) = outbox::build(&mut self.db, &self.config.shared_tables)? else {
            return Ok(None);
        };
        if built.changeset.is_empty() {
            let _exempt = ExemptWrites::raise(&self.write_flags);
            let shared = &self.config.shared_tables;
            store_transaction::<_, ClientError>(&mut self.db, &self.config, |database| {
                derived::invert(database, shared, &built.marked)?;
                derived::invert(database, shared, &built.cancelled_overlay)?;
                overlay::drop_unqueued(database)?;
                outbox::clear_through(database, built.through)?;
                derived::clear_unsent(database)
            })?;
            return Ok(None);
        }
        let writer = self.choose_writer();
        self.append_entry(
            &writer,
            &built.changeset,
            LocalEffects {
                derived: &built.marked,
                overlay: &[],
                local_changeset: built.local_changeset.as_deref(),
            },
            None,
            self.config.schema_major,
            Some(built.through),
        )
        .map(Some)
    }

    /// The writer a new local write queues under: the enrolled device's key
    /// when the device holds a certificate a completed retirement has not
    /// excluded, the number otherwise, the unissued one until the server
    /// issues it.
    fn choose_writer(&mut self) -> WriterRef {
        #[cfg(feature = "device-identity")]
        if let Ok(Some(held)) = self.device_certificate() {
            let key_id = *held.leaf.identity().key().as_bytes();
            if !self.retired_keys.contains(&key_id) {
                return WriterRef::Device(key_id);
            }
        }
        match self.number_identity() {
            Some(number) => WriterRef::Number(number),
            None => unissued(),
        }
    }

    /// Ask the enrolment task for a fresh offer when `writer`, the device
    /// writer peers are offered, changed its queue, its settled frontier or
    /// its retraction log (R77).
    #[cfg_attr(
        not(feature = "peer"),
        expect(
            clippy::unused_self,
            unused_variables,
            reason = "only a peer build offers its device writer"
        )
    )]
    fn offer_changed(&self, writer: &WriterRef) {
        #[cfg(feature = "peer")]
        if matches!(writer, WriterRef::Device(_))
            && let Some(sender) = &self.steering
        {
            let _ = sender.send(crate::enrolment::Command::OfferChanged);
        }
    }

    /// Send one mutation as its header and patchset frame pair, as `writer`'s
    /// sequence `seq`, and remember it as sent on this transport. Shared by
    /// [`push`](Self::push) and the replay in
    /// [`replay_pending`](Self::replay_pending).
    ///
    /// This is the one place a captured changeset leaves for the server, so it
    /// is where a split table's backing name goes back to the logical Postgres
    /// name the wire speaks. The durable pending record keeps the physical
    /// names it was captured under, because that is what a rollback has to
    /// apply locally, and a replay renames again on its way out.
    async fn send_mutation(
        &mut self,
        writer: WriterRef,
        seq: u64,
        changeset: &[u8],
        provenance: Option<&Provenance>,
    ) -> Result<(), ClientError> {
        if self.bound_writer != Some(writer) {
            return Err(ClientError::Protocol(
                "a mutation left for a writer the connection is not bound to".to_owned(),
            ));
        }
        let logical = self.to_logical(changeset.to_vec())?;
        // An entry a restore re-sends declares the refusal it settled with before.
        let refused = self
            .restore
            .as_ref()
            .filter(|restore| restore.writer == writer)
            .and_then(|restore| restore.entries.get(&seq))
            .and_then(|entry| entry.refused.clone())
            .map(Box::new);
        send_wire_changeset(
            &mut self.wire()?.transport,
            seq,
            &logical,
            provenance,
            refused,
        )
        .await?;
        if let Some(queue) = self.writers.get_mut(&writer) {
            queue.sent_through = queue.sent_through.max(seq);
            queue.deferred.remove(&seq);
        }
        self.unsynced_moved.store(true, Ordering::Relaxed);
        Ok(())
    }

    /// Undo `writer`'s refused `client_seq` in both schemas under the write
    /// exemption, leaving a row a later change touched, settle it with
    /// `refused`, and return its rows.
    fn rollback(
        &mut self,
        writer: WriterRef,
        client_seq: u64,
        refused: &PriorRefusal,
    ) -> Result<Vec<AffectedRow>, ClientError> {
        self.queue_outbox()?;
        let Some(queue) = self.writers.get_mut(&writer) else {
            return Ok(Vec::new());
        };
        let Some(entry) = queue.pending.remove(&client_seq) else {
            return Ok(Vec::new());
        };
        let rows = affected_rows(&entry.changeset, &self.config.policy_tables)?;
        let local = derived::local_changeset(
            &mut self.db,
            &writer_id(&writer),
            seq_storage(client_seq)?,
            &entry.changeset,
        )?;
        let inverse = if local.is_empty() {
            Vec::new()
        } else {
            invert_changeset(&local)
                .map_err(|err| ClientError::Apply(format!("inverting rejected changeset: {err}")))?
        };
        let shared = &self.config.shared_tables;
        let settled = Settled {
            refused: Some(refused),
            retention: self.config.tuning.acked_retention(),
            version: self.config.schema_version.as_ref(),
        };
        let tracked = self.relay_notices.is_some();
        let config = &self.config;
        let stale = {
            let _suspended = ExemptWrites::raise(&self.write_flags);
            store_transaction::<_, ClientError>(&mut self.db, config, |db| {
                let sequence = seq_storage(client_seq)?;
                let entries = [(writer_id(&writer), sequence..=sequence)];
                let held = ProvisionalRows::read(db, config, tracked, entries, &local)?;
                derived::drop_entry(db, shared, &writer_id(&writer), sequence)?;
                settle_pending(db, &writer, client_seq, &entry, &settled)?;
                if !inverse.is_empty() {
                    db.apply_changeset(&inverse, rollback_omit)
                        .map_err(|err| ClientError::Apply(err.to_string()))?;
                    if !shared.is_empty() {
                        replay::apply(db, &inverse, replay::Policy::Omit, &shared_route(shared))?;
                    }
                }
                stale_tables(db, held, None)
            })?
        };
        self.note_dropped(stale);
        self.offer_changed(&writer);
        self.record_unsent()?;
        Ok(rows)
    }

    /// Flush the outbox's writes as one mutation when a write committed
    /// since the last flush.
    ///
    /// Returns the assigned `client_seq`, or `None` when nothing was pending.
    /// This is the automatic submit: writes made on [`conn`](Self::conn) are
    /// uploaded here without an explicit [`push`](Self::push).
    ///
    /// # Errors
    ///
    /// [`ClientError`] on a session, compression, or transport failure.
    pub async fn flush(&mut self) -> Result<Option<u64>, ClientError> {
        if self.dirty.swap(false, Ordering::Relaxed) {
            self.push().await
        } else {
            Ok(None)
        }
    }

    /// Drive one step of the sync loop: flush pending local writes, apply one
    /// inbound server frame, and report the event with the tables that changed.
    ///
    /// This is the app-facing driver. The application writes ordinary diesel
    /// queries on [`conn`](Self::conn) and awaits `next_event` in a loop, using
    /// [`Reactive::changed_tables`] to re-query what changed.
    ///
    /// # Errors
    ///
    /// [`ClientError`] on a transport, apply, or protocol failure.
    pub async fn next_event(&mut self) -> Result<Reactive, ClientError> {
        self.flush().await?;
        let event = self.pump_one().await?;
        Ok(Reactive {
            event,
            changed_tables: self.take_changed(),
        })
    }

    /// Drain the set of tables whose rows changed since the last call, sorted.
    ///
    /// connetto's own bookkeeping is dropped here rather than at the update
    /// hook, so the tracker stays a plain record of what the connection wrote
    /// and this one boundary decides what counts as an application table for
    /// both consumers, [`Reactive::changed_tables`] and the live-query refresh.
    ///
    /// A split table is reported under its logical name for the same reason.
    /// SQLite's update hook never fires for a view, so a write through the
    /// `INSTEAD OF` triggers and a server patch applied underneath them both
    /// report the backing table, while a live query names the table its own SQL
    /// names. Reporting the physical name would leave every live query over a
    /// policy-bearing table never refreshing, silently.
    pub fn take_changed(&mut self) -> Vec<String> {
        let mut named = self.take_changed_unfiltered();
        // R27 decisions 4 and 7: a membership table served by a hidden
        // subscription stays out of the application-facing signal,
        // unconditionally, even when the application also subscribed to it.
        named.retain(|name| !self.hidden_tables.contains(&name.to_lowercase()));
        named
    }

    /// Answer the caller, subjects and verified email functions with a
    /// relay's worker's values, and mark every table changed so each live
    /// query re-reads through the views they filter.
    fn adopt_relay_identity(&mut self, identity: TabIdentity) -> Result<(), ClientError> {
        register_caller(
            &mut self.db,
            connetto_core::CALLER_FUNCTION,
            identity.caller,
        )?;
        register_link_ids(&mut self.db, LINK_IDS_FUNCTION, identity.link_ids)?;
        register_verified_email(&mut self.db, identity.verified_email.clone())?;
        self.config.verified_email = identity.verified_email;
        let tables: Vec<String> = sqlite_catalog::table
            .select(sqlite_catalog::name)
            .filter(sqlite_catalog::kind.eq_any(["table", "view"]))
            .load(&mut self.db)?;
        self.changed
            .lock()
            .expect("the changed-tables lock")
            .entry("main".to_owned())
            .or_default()
            .extend(tables.into_iter().filter(|name| {
                !is_internal_table(name)
                    && !self
                        .internal_tables
                        .get("main")
                        .is_some_and(|tables| tables.contains(name))
            }));
        Ok(())
    }

    /// [`take_changed`](Self::take_changed) without the hidden-table filter,
    /// for the live-query refresh: a query narrowed through a membership
    /// still has to re-run when the membership moves (R27).
    pub(crate) fn take_changed_unfiltered(&mut self) -> Vec<String> {
        let this: &Self = self;
        let mut named: Vec<String> = this
            .changed
            .lock()
            .map(|mut set| {
                set.iter_mut()
                    .flat_map(|(schema, names)| {
                        names
                            .drain()
                            .filter_map(move |name| this.application_name(schema, name))
                    })
                    .collect()
            })
            .unwrap_or_default();
        named.sort();
        named.dedup();
        named
    }

    /// The name the application reads table `name` of `schema` by, or `None`
    /// for a table the replica keeps for itself.
    fn application_name(&self, schema: &str, name: String) -> Option<String> {
        if is_internal_table(&name)
            || self
                .internal_tables
                .get(schema)
                .is_some_and(|tables| tables.contains(&name))
        {
            return None;
        }
        if let Some(logical) = self.config.policy_tables.logical(&name) {
            return Some(logical.to_owned());
        }
        let overlays = self
            .config
            .shared_layout
            .as_ref()
            .map_or(&[][..], |layout| layout.overlays());
        Some(
            overlays
                .iter()
                .find(|overlay| overlay.overlay().eq_ignore_ascii_case(&name))
                .map_or(name, |overlay| overlay.logical().to_owned()),
        )
    }

    /// The lowercased application tables SQLite reads to answer `sql`, a
    /// statement taking `parameters`, through every view and policy it
    /// expands and every policy helper those call.
    /// A helper runs its body as a statement of its own, so each helper a
    /// statement reads adds the reads of its body.
    /// A helper body reading what this connection's kind may not adds no
    /// reads, since that statement is prepared only when the helper is called
    /// and is then refused, as a branch taken for another kind never calls it.
    /// A `temp` table is the connection's own and never among them.
    ///
    /// # Errors
    ///
    /// [`ClientError::NotGranted`] when `sql` reads what this connection's
    /// kind may not, and [`ClientError`] when a statement cannot be prepared
    /// or the catalog read.
    pub(crate) fn tables_read(
        &mut self,
        sql: &str,
        parameters: usize,
    ) -> Result<HashSet<String>, ClientError> {
        let mut reads = self.reads_with(sql, parameters)?;
        let facts = Arc::clone(&self.config.policy_tables.facts);
        let helpers = &facts.helpers;
        let mut called = vec![false; helpers.len()];
        let mut next = 0;
        while let Some(read) = reads.get(next) {
            next += 1;
            let Some(index) = helpers
                .iter()
                .position(|helper| helper.name.eq_ignore_ascii_case(&read.relation))
            else {
                continue;
            };
            if core::mem::replace(&mut called[index], true) {
                continue;
            }
            let helper = &helpers[index];
            let body = match self.reads_with(&helper.body, helper.parameters.len()) {
                Ok(body) => body,
                Err(ClientError::NotGranted { .. }) => continue,
                Err(error) => return Err(error),
            };
            for read in body {
                if !reads.contains(&read) {
                    reads.push(read);
                }
            }
        }
        self.application_tables(reads)
    }

    /// The lowercased relations `spec` names itself, as SQLite reports
    /// reading them while it prepares its query. A relation SQLite reads only
    /// through a view is left out, since the view's own reads reach it.
    ///
    /// A wildcard over a table this connection's kind may read in part stands
    /// for the columns it may read, as the server serves it.
    ///
    /// # Errors
    ///
    /// [`ClientError::NotGranted`] when `spec` reads a table or names a column
    /// this connection's kind may not, and [`ClientError`] when SQLite cannot
    /// prepare its query or the catalog cannot be read.
    pub fn subscription_tables(
        &mut self,
        spec: &SubscriptionSpec,
    ) -> Result<HashSet<String>, ClientError> {
        let (reads, narrowed) = self.declared_reads(&spec.query, spec.binds.len())?;
        let mut views = HashSet::new();
        for database in database_names(&mut self.db)? {
            views.extend(
                listed_tables(&mut self.db, &database)?
                    .into_iter()
                    .filter(|table| table.kind == "view")
                    .map(|table| table.name.to_ascii_lowercase()),
            );
        }
        let mut named = authorizer::named_relations(&reads, &views);
        named.extend(narrowed);
        Ok(named)
    }

    /// The relations SQLite reads to answer `sql`, a statement taking
    /// `parameters`, with each table refused for some of its columns narrowed
    /// to the ones this connection's kind may read, beside the lowercased
    /// names of the tables so narrowed.
    ///
    /// # Errors
    ///
    /// [`ClientError::NotGranted`] when `sql` still reads what the kind may
    /// not, and [`ClientError`] when SQLite cannot prepare it.
    fn declared_reads(
        &mut self,
        sql: &str,
        parameters: usize,
    ) -> Result<(Vec<authorizer::Read>, HashSet<String>), ClientError> {
        let mut refused = match self.reads_with(sql, parameters) {
            Ok(reads) => return Ok((reads, HashSet::new())),
            Err(refused) => refused,
        };
        let query = sql.trim_end().trim_end_matches(';');
        let mut narrowed = HashSet::new();
        let mut readable = Vec::new();
        loop {
            let ClientError::NotGranted { table, .. } = &refused else {
                return Err(refused);
            };
            let Some(columns) = self.readable_columns(table)? else {
                return Err(refused);
            };
            if !narrowed.insert(table.to_ascii_lowercase()) {
                return Err(refused);
            }
            readable.push(columns);
            // A `WITH` query hides the table of its name, so a wildcard expands to its columns.
            let narrow = format!("WITH {} SELECT * FROM ({query}\n)", readable.join(", "));
            match self.reads_with(&narrow, parameters) {
                Ok(reads) => return Ok((reads, narrowed)),
                Err(next @ ClientError::NotGranted { .. }) => refused = next,
                Err(_) => return Err(refused),
            }
        }
    }

    /// The `WITH` query naming `table` after the columns of it this
    /// connection's kind may read, `None` when it may read none.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when a catalog cannot be read.
    fn readable_columns(&mut self, table: &str) -> Result<Option<String>, ClientError> {
        let mut databases = database_names(&mut self.db)?;
        // SQLite resolves an unqualified name in `temp` first.
        databases.sort_by_key(|database| database != "temp");
        for database in databases {
            let declared = replay::declared_columns(&mut self.db, &database, table)?;
            if declared.is_empty() {
                continue;
            }
            let source = format!("{}.{}", quote_ident(&database), quote_ident(table));
            let readable: Vec<String> = declared
                .iter()
                .map(|column| quote_ident(&column.name))
                .filter(|column| {
                    self.reads_with(&format!("SELECT {column} FROM {source}"), 0)
                        .is_ok()
                })
                .collect();
            return Ok((!readable.is_empty()).then(|| {
                format!(
                    "{} AS (SELECT {} FROM {source})",
                    quote_ident(table),
                    readable.join(", ")
                )
            }));
        }
        Ok(None)
    }

    /// The relations SQLite reads to answer `sql`, a statement taking
    /// `parameters`, which is never run.
    ///
    /// # Errors
    ///
    /// [`ClientError::NotGranted`] when `sql` reads what this connection's
    /// kind may not, and [`ClientError`] when SQLite cannot prepare it.
    fn reads_with(
        &mut self,
        sql: &str,
        parameters: usize,
    ) -> Result<Vec<authorizer::Read>, ClientError> {
        self.read_capture
            .reads(&mut self.db, sql, parameters)
            .map_err(|err| {
                privilege_refusal(&self.acting.refusals, self.config.kind, &err)
                    .unwrap_or_else(|| err.into())
            })
    }

    /// The lowercased application tables among `reads`, leaving out views,
    /// virtual tables and every relation in `temp`. A read naming no
    /// database resolves as SQLite resolves an unqualified name, in `temp`,
    /// then `main`, then each attached database.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when a catalog cannot be read.
    fn application_tables(
        &mut self,
        reads: Vec<authorizer::Read>,
    ) -> Result<HashSet<String>, ClientError> {
        let mut databases = database_names(&mut self.db)?;
        if let Some(temp) = databases.iter().position(|name| name == "temp") {
            let temp = databases.remove(temp);
            databases.insert(0, temp);
        }
        let mut held: HashMap<String, HashSet<String>> = HashMap::new();
        let mut tables = HashSet::new();
        for read in reads {
            let candidates = match &read.database {
                Some(database) => core::slice::from_ref(database),
                None => databases.as_slice(),
            };
            let mut holder = None;
            for database in candidates {
                if !held.contains_key(database) {
                    let listed = listed_tables(&mut self.db, database)?
                        .into_iter()
                        .filter(|table| table.kind == "table")
                        .map(|table| table.name.to_ascii_lowercase())
                        .collect();
                    held.insert(database.clone(), listed);
                }
                if held[database].contains(&read.relation) {
                    holder = Some(database);
                    break;
                }
            }
            if let Some(database) = holder.filter(|database| *database != "temp") {
                tables.extend(
                    self.application_name(database, read.relation)
                        .map(|name| name.to_lowercase()),
                );
            }
        }
        Ok(tables)
    }

    /// Close the transport.
    ///
    /// # Errors
    ///
    /// [`ClientError::Transport`] when the close fails.
    pub async fn close(&mut self) -> Result<(), ClientError> {
        self.finish_courier_audit();
        self.wire()?
            .transport
            .close()
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))
    }

    fn interrupt_snapshot(&mut self, label: &str) {
        if let Some(phase) = self.open_snapshots.get_mut(label) {
            *phase = SnapshotPhase::Declared;
        }
    }

    fn begin_snapshot(&mut self, label: &str) -> Result<(), ClientError> {
        self.interrupt_snapshot(label);
        self.ended.remove(label);
        self.missed.remove(label);
        let _suspended = ExemptWrites::raise(&self.write_flags);
        let config = &self.config;
        let served = self.memberships.contains_key(label);
        let released = store_transaction::<_, ClientError>(&mut self.db, config, |database| {
            let released = holdings::release_holder(database, config, label)?;
            if served || subscriptions::is_declared(database, label)? {
                subscriptions::begin_snapshot(database, label)?;
            }
            Ok(released)
        })?;
        if !released.is_empty() {
            self.released.absorb(released);
            self.resyncing.insert(label.to_owned());
        }
        self.open_snapshots
            .insert(label.to_owned(), SnapshotPhase::Receiving);
        Ok(())
    }

    /// Record that the delivery of `label` ended at `cursor`. Live patches of
    /// the other subscriptions can still be queued behind this end with a
    /// lower position, so the shared cursor moves only when none follows it.
    fn finish_snapshot(&mut self, label: &str, cursor: Cursor) -> Result<(), ClientError> {
        let receiving = self.open_snapshots.get(label) == Some(&SnapshotPhase::Receiving);
        let _suspended = ExemptWrites::raise(&self.write_flags);
        let coverage = self.cursor_subjects.as_deref();
        let (own, moves_shared) = self.db.transaction::<_, ClientError, _>(|database| {
            if receiving {
                subscriptions::finish_snapshot(database, label)?;
            }
            subscriptions::end_replay(database, label)?;
            if cursor.is_empty() {
                return Ok((subscriptions::own_cursor(database, label)?, false));
            }
            if subscriptions::followed_beside(database, label)? {
                subscriptions::set_own_cursor(database, label, &cursor)?;
                return Ok((Some(cursor.clone()), false));
            }
            persist_cursor_and_subjects(database, &cursor, coverage)?;
            subscriptions::follow(database, [label])?;
            Ok((None, true))
        })?;
        self.missed.insert(label.to_owned(), cursor.clone());
        if moves_shared {
            self.last_cursor = Some(cursor);
        }
        self.ended.insert(label.to_owned(), own);
        self.open_snapshots.remove(label);
        Ok(())
    }

    /// Read whole again the subscriptions the delivery of `label` left with a
    /// row that may be older than what they received. The server opens the
    /// hidden memberships, so one of those is read on a new connection.
    async fn read_outdated(&mut self, label: &str) -> Result<(), ClientError> {
        let Some(mut outdated) = self.outdated.remove(label) else {
            return Ok(());
        };
        for holder in core::mem::take(&mut outdated) {
            if self.open_snapshots.get(&holder) != Some(&SnapshotPhase::Receiving)
                && !subscriptions::snapshot_complete(&mut self.db, &holder)?
            {
                outdated.insert(holder);
            }
        }
        if outdated
            .iter()
            .any(|holder| self.memberships.contains_key(holder))
        {
            tracing::info!("dropping the connection to read a hidden membership again");
            self.disconnected();
            return Ok(());
        }
        for record in subscriptions::declared(&mut self.db)? {
            if record.live && outdated.contains(&record.sub_id) {
                self.send_subscribe(&record.sub_id, record.spec).await?;
            }
        }
        Ok(())
    }

    /// Keep `label` at the position it reached, since the server no longer
    /// delivers its changes in step with the others'.
    fn stop_following(&mut self, label: &str) -> Result<(), ClientError> {
        if let (Some(None), Some(shared)) = (self.ended.remove(label), &self.last_cursor) {
            let _suspended = ExemptWrites::raise(&self.write_flags);
            subscriptions::set_own_cursor(&mut self.db, label, shared)?;
        }
        Ok(())
    }

    fn refuse_declaration(&mut self, related_to: Option<&str>) -> Result<(), ClientError> {
        let Some(label) = related_to else {
            return Ok(());
        };
        self.interrupt_snapshot(label);
        if let Some(fence) = &mut self.declaration_fence {
            fence.sub_ids.retain(|sub_id| sub_id != label);
        }
        self.stop_following(label)
    }

    /// A server throttle, deferring the pending write it names.
    fn rate_limited(
        &mut self,
        limited: connetto_core::messages::RateLimited,
    ) -> Result<ClientEvent, ClientError> {
        self.refuse_declaration(limited.related_to.as_deref())?;
        // A deferred subscription's memberships stay unknown on this connection.
        if limited
            .related_to
            .as_ref()
            .is_some_and(|related| self.open_snapshots.contains_key(related))
        {
            self.membership_fence = None;
        }
        // A deferral names the provisional ask, the next session re-asking (R77).
        #[cfg(feature = "peer")]
        self.drop_provisional_ask(limited.related_to.as_deref(), true);
        // A mutation is correlated by its sequence, and one still pending waits for its resend.
        let throttled_write = limited
            .related_to
            .as_deref()
            .and_then(|related| related.parse::<u64>().ok())
            .filter(|seq| {
                self.writers
                    .values()
                    .any(|queue| queue.pending.contains_key(seq))
            });
        if let Some(seq) = throttled_write {
            self.mark_deferred(seq);
            self.defer_pending(Some(Duration::from_millis(limited.retry_after_ms)));
        }
        // A swap its limit refused is deferred by the server's bound, not
        // dropped.
        if limited.related_to.as_deref().is_some_and(|related| {
            self.share_key_request
                .as_ref()
                .is_some_and(|request| request.request_id == related)
        }) {
            self.share_key_request = None;
            self.share_key_retry_at = Some(
                crate::away::SystemClock.monotonic()
                    + Duration::from_millis(limited.retry_after_ms),
            );
            self.recompute_share_key_deadline();
        }
        Ok(ClientEvent::RateLimited {
            related_to: limited.related_to,
            retry_after_ms: limited.retry_after_ms,
        })
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Each control frame has one explicit protocol dispatch arm."
    )]
    async fn handle_control(
        &mut self,
        msg: ControlMessage,
    ) -> Result<Option<ClientEvent>, ClientError> {
        match msg {
            ControlMessage::SnapshotBegin(begin) => {
                self.begin_snapshot(&begin.sub_id)?;
                Ok(Some(ClientEvent::SnapshotBegin {
                    sub_id: begin.sub_id,
                }))
            }
            ControlMessage::SnapshotEnd(end) => {
                // This records a resume position for rows delivered on the
                // other plane, so it depends on the server having sent them
                // first: see the invariant on `persist_cursor_and_subjects`.
                //
                // An empty cursor carries no resume information: never let
                // it regress a real one, in memory or in the replica.
                self.finish_snapshot(&end.sub_id, end.cursor)?;
                if self.resyncing.remove(&end.sub_id) {
                    // The last outstanding replacement has delivered what
                    // its subscriptions still hold, so the rows the resync
                    // notices released and nothing took back go now.
                    if self.resyncing.is_empty() {
                        self.pass_released()?;
                    }
                    self.reapply_unsettled()?;
                }
                // A plain end means the read was served, so a refusal
                // correlated to this sub is answered.
                self.refused.remove(&end.sub_id);
                self.read_outdated(&end.sub_id).await?;
                self.publish_coverage()?;
                self.end_caught_up()?;
                Ok(Some(ClientEvent::SnapshotEnd { sub_id: end.sub_id }))
            }
            ControlMessage::AggregateColumns(columns) => {
                self.declare_aggregate(&columns.sub_id, &columns.columns)?;
                Ok(Some(ClientEvent::AggregateColumns {
                    sub_id: columns.sub_id,
                    columns: columns.columns,
                }))
            }
            ControlMessage::AggregateUpdate(update) => {
                // Resting is a durable consequence of receiving a server frame,
                // the same class as the cursor and patch writes above, so it
                // happens here on the one frame-application path every pump
                // driver shares, not in a driver's own loop (R83).
                self.rest_aggregate(&update.sub_id, &update.change)?;
                Ok(Some(ClientEvent::Aggregate {
                    sub_id: update.sub_id,
                    change: update.change,
                }))
            }
            ControlMessage::FullResyncRequired(resync) => {
                if resync.reason == FullResyncReason::AuthorizationChange {
                    // The swap re-renders the coverage, so the durable claim
                    // is unknown again before the clear runs.
                    self.invalidate_coverage()?;
                }
                self.interrupt_snapshot(&resync.sub_id);
                self.ended.remove(&resync.sub_id);
                let aggregate = self.clear_subscription_rows(&resync.sub_id, &resync.reason)?;
                // The replacement snapshot lands after this, so the pending writes
                // this clear took off the replica go back on its `SnapshotEnd`, not
                // now: a snapshot row under `server_wins` would take a local edit off
                // screen (R48 decision 3). An aggregate names no snapshot.
                if !aggregate {
                    self.resyncing.insert(resync.sub_id.clone());
                }
                Ok(Some(ClientEvent::FullResync {
                    sub_id: resync.sub_id,
                    reason: resync.reason,
                }))
            }
            ControlMessage::MutationApplied(ack) => {
                self.mutation_applied(ack.client_seq).await.map(Some)
            }
            ControlMessage::WritesSettled(settled) => {
                match settled.kind {
                    SettlementKind::Ahead => {
                        self.note_settling(settled.writer, settled.through_seq)?;
                    }
                    SettlementKind::End => {
                        self.drop_derived_through(settled.writer, settled.through_seq)?;
                    }
                }
                self.note_relay_settlement(settled.writer, settled.through_seq, settled.kind);
                Ok(None)
            }
            ControlMessage::MutationReject(reject) => {
                self.mutation_rejected(&reject).await.map(Some)
            }
            ControlMessage::MutationConflict(conflict) => {
                let refused = PriorRefusal::Conflict {
                    table: conflict.table.clone(),
                };
                if let Some(event) = self.restore_answered(conflict.client_seq, Some(&refused))? {
                    return Ok(Some(event));
                }
                self.settle_resend();
                let writer = self
                    .bound_writer
                    .expect("a conflict arrives for the bound writer");
                let rows = self.rollback(writer, conflict.client_seq, &refused)?;
                #[cfg(feature = "device-identity")]
                self.finish_number_tail().await?;
                Ok(Some(ClientEvent::MutationConflict {
                    writer,
                    client_seq: conflict.client_seq,
                    rows,
                    server_row: conflict.server_row,
                }))
            }
            ControlMessage::WriterAnswer(answer) => {
                self.settle_writer_task(&answer).await.map(Some)
            }
            #[cfg(feature = "peer")]
            ControlMessage::ProvisionalVerdicts(answer) => {
                self.settle_provisional_ask(&answer).await
            }
            #[cfg(feature = "peer")]
            ControlMessage::CourierAnswer(answer) => self.settle_courier_answer(&answer).await,
            ControlMessage::Pong(pong) => {
                if self.catch_up_fence == Some(pong.nonce) {
                    self.catch_up_fence = None;
                }
                if self.membership_fence == Some(pong.nonce) {
                    self.membership_fence = None;
                    let mut ended = holdings::membership_holders(&mut self.db, &self.config)?;
                    ended.retain(|label| !self.memberships.contains_key(label));
                    self.release_memberships(&ended)?;
                }
                let fence = if self
                    .declaration_fence
                    .as_ref()
                    .is_some_and(|fence| fence.nonce == pong.nonce)
                {
                    self.declaration_fence.take()
                } else {
                    None
                };
                if let Some(fence) = fence {
                    // Refused declarations remain outstanding after this fence.
                    self.unfenced_count = self.unfenced_count.saturating_sub(fence.count);
                    self.unfenced_computed
                        .retain(|sub_id| !fence.sub_ids.contains(sub_id));
                    self.recompute_share_key_deadline();
                    self.publish_coverage()?;
                }
                self.end_caught_up()?;
                Ok(Some(ClientEvent::Pong { nonce: pong.nonce }))
            }
            ControlMessage::ContentTicketGrant(grant) => Ok(Some(ClientEvent::ContentTicket {
                request_id: grant.request_id,
                url: grant.url,
            })),
            ControlMessage::NonFatalError(err) => {
                if let Some(id) = &err.related_to
                    && refuses_subscription(&err.detail)
                {
                    self.refused.insert(id.clone(), Refused::Fixed);
                }
                // A refusal names a provisional ask the server opened nothing of (R77).
                #[cfg(feature = "peer")]
                {
                    if let Some(author) = self.drop_provisional_ask(err.related_to.as_deref(), true)
                    {
                        self.raise_courier_candidates_if_changed(author)?;
                    }
                }
                self.refuse_declaration(err.related_to.as_deref())?;
                Ok(Some(ClientEvent::NonFatal {
                    related_to: err.related_to,
                    detail: err.detail,
                }))
            }
            ControlMessage::SubscriptionNotGranted(refusal) => {
                self.refused.insert(
                    refusal.sub_id.clone(),
                    Refused::NotGranted {
                        table: refusal.table.clone(),
                        kind: refusal.kind,
                    },
                );
                self.refuse_declaration(Some(&refusal.sub_id))?;
                Ok(Some(ClientEvent::SubscriptionNotGranted {
                    sub_id: refusal.sub_id,
                    table: refusal.table,
                    kind: refusal.kind,
                }))
            }
            ControlMessage::RateLimited(limited) => self.rate_limited(limited).map(Some),
            // A relay's reachability rides this connection's own state event, a tab reading its world through it.
            ControlMessage::SyncStatus(status) => {
                if status == SyncStatus::Standalone {
                    self.standalone_hub = true;
                }
                Ok(Some(ClientEvent::SyncStatus(status)))
            }
            // The worker's gate state rides the client's own gate event, the application acting on it.
            ControlMessage::GateState(state) => Ok(Some(match state {
                GateState::Locked => ClientEvent::Locked,
                GateState::Unlocked => ClientEvent::Unlocked,
                GateState::UnlockDismissed => ClientEvent::UnlockDismissed,
            })),
            // The worker's held-work drain settles (R31), the application acting on it wherever it runs.
            ControlMessage::HeldWork(held) => Ok(Some(ClientEvent::Held(held))),
            // The worker's major sunset reaches the tab (R107), the worker's ack having raised it natively.
            ControlMessage::TabSunset(at_secs) => Ok(Some(ClientEvent::Sunset { at_secs })),
            // The worker's identity, the tab's mirror views filtering on both values.
            ControlMessage::TabIdentity(identity) => {
                self.adopt_relay_identity(identity)?;
                Ok(Some(ClientEvent::IdentityStated))
            }
            // The server's reason for closing, surfaced rather than treated as a violation.
            ControlMessage::FatalError(fatal) => self.server_closed(fatal.reason).map(Some),
            ControlMessage::DeliveryPaused { cause } => {
                Ok(Some(ClientEvent::DeliveryPaused { cause }))
            }
            ControlMessage::DeliveryResumed => Ok(Some(ClientEvent::DeliveryResumed)),
            ControlMessage::MembershipOpened(opened) => {
                // R27: the server opened a membership subscription here, its data applying while the table stays out of the changed-tables signal.
                let table = opened.member_table.to_lowercase();
                self.hidden_tables.insert(table.clone());
                self.memberships.insert(
                    opened.sub_id.clone(),
                    ServedMembership {
                        table,
                        terms: opened.terms,
                    },
                );
                Ok(Some(ClientEvent::MembershipOpened {
                    sub_id: opened.sub_id,
                    member_table: opened.member_table,
                }))
            }
            ControlMessage::MembershipClosed(closed) => {
                self.memberships.remove(&closed.sub_id);
                self.refused.remove(&closed.sub_id);
                self.open_snapshots.remove(&closed.sub_id);
                self.release_memberships(core::slice::from_ref(&closed.sub_id))?;
                self.publish_coverage()?;
                Ok(Some(ClientEvent::MembershipClosed {
                    sub_id: closed.sub_id,
                }))
            }
            ControlMessage::ShareKeysDropped { links } => {
                self.drop_share_links(&links).await?;
                Ok(Some(ClientEvent::ShareKeysDropped { links }))
            }
            ControlMessage::ShareKeysReplaced(ack) => {
                self.settle_share_key_replacement(&ack.request_id)?;
                Ok(Some(ClientEvent::ShareKeysReplaced {
                    request_id: ack.request_id,
                }))
            }
            // The receipt goes ahead of the event, so the rows are deleted
            // while the connection still stands to carry the event, and a
            // relaying connection holds the frame for the receipt of the
            // connection it relays to (R78 decision 41 as amended).
            ControlMessage::CourierNotice(notice) => {
                let relays = self.relays_courier_notices;
                let wire = self.wire()?;
                if relays {
                    wire.held_notices.push(notice.clone());
                } else {
                    wire.transport
                        .send_control(ControlMessage::CourierNoticeAck(CourierNoticeAck {
                            notice_id: notice.notice_id.clone(),
                        }))
                        .await
                        .map_err(|e| ClientError::Transport(e.to_string()))?;
                }
                Ok(Some(ClientEvent::WritesCouriered {
                    notice_id: notice.notice_id,
                    notices: notice.notices,
                }))
            }
            ControlMessage::DurableAnswer(answer) => {
                self.settle_durable_answer(answer)?;
                Ok(None)
            }
            ControlMessage::DurableListAnswer(answer) => {
                self.settle_durable_list(answer)?;
                Ok(None)
            }
            ControlMessage::DurableRetired(retired) => {
                self.durable_retired(&retired)?;
                Ok(None)
            }
            ControlMessage::DurableChanged(changed) => {
                self.durable_run.changed(changed.instance, changed.through);
                Ok(None)
            }
            other => Err(ClientError::Protocol(format!(
                "unexpected control frame from server: {other:?}"
            ))),
        }
    }

    /// Apply the writer-state change a writer fatal carries, then surface the
    /// close, the pump redialing under the fresh writer.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when a device retirement cannot be made durable; the
    /// queues then stand as they did before the transition.
    fn server_closed(&mut self, reason: FatalErrorReason) -> Result<ClientEvent, ClientError> {
        match &reason {
            FatalErrorReason::WriterRetired | FatalErrorReason::WriterUnknown => {
                match self.bound_writer {
                    Some(WriterRef::Device(_)) => {
                        // The device's writer is gone, so its tails travel
                        // under a number, the key is excluded before the
                        // cleanup runs, and a fresh key enrols.
                        self.retire_device(Carry::Named)?;
                    }
                    Some(writer) => {
                        // A number died, so its tail travels to the live
                        // writer, the key untouched.
                        self.carry_to_live(writer, carry_after(&reason));
                    }
                    None => {}
                }
            }
            FatalErrorReason::SequenceGap { expected, .. } => {
                // Only a restore lowers a frontier, and the redial re-sends a retained run (R78 decision 17).
                if let Some(writer) = self.bound_writer
                    && self.rewound(&writer, expected.saturating_sub(1))
                    && self
                        .retained_run(&writer, expected.saturating_sub(1))?
                        .is_none()
                {
                    self.abandon_rewound(writer)?;
                }
            }
            FatalErrorReason::DeviceRevoked => {
                self.exclude_device_writers(Carry::Named)?;
            }
            _ => {}
        }
        // The server ended the session, so the wire goes now and the loss is
        // announced before any redial.
        self.disconnected();
        Ok(ClientEvent::ServerClosed { reason })
    }

    /// Retire an entry the server applied durably, under the bound writer.
    #[cfg_attr(
        not(feature = "device-identity"),
        expect(
            clippy::unused_async,
            clippy::unused_async_trait_impl,
            reason = "the device build awaits the number's bind release here"
        )
    )]
    async fn mutation_applied(&mut self, client_seq: u64) -> Result<ClientEvent, ClientError> {
        if let Some(event) = self.restore_answered(client_seq, None)? {
            return Ok(event);
        }
        let writer = self.bound_writer;
        if let Some(writer) = writer {
            let removed = self
                .writers
                .get_mut(&writer)
                .and_then(|queue| queue.pending.remove(&client_seq));
            if let Some(entry) = removed {
                let settled = Settled {
                    refused: None,
                    retention: self.config.tuning.acked_retention(),
                    version: self.config.schema_version.as_ref(),
                };
                {
                    let _suspended = ExemptWrites::raise(&self.write_flags);
                    self.db.transaction::<_, ClientError, _>(|db| {
                        settle_pending(db, &writer, client_seq, &entry, &settled)
                    })?;
                }
                self.offer_changed(&writer);
                self.record_unsent()?;
            }
        }
        self.settle_resend();
        #[cfg(feature = "device-identity")]
        self.finish_number_tail().await?;
        Ok(ClientEvent::MutationApplied {
            writer: writer.ok_or_else(|| {
                ClientError::Protocol(
                    "an application answer arrived without a bound writer".to_owned(),
                )
            })?,
            client_seq,
        })
    }

    fn drop_derived_through(&mut self, writer: WriterRef, through: u64) -> Result<(), ClientError> {
        if self
            .settling
            .get(&writer)
            .is_some_and(|settling| *settling <= through)
        {
            self.settling.remove(&writer);
        }
        let writer = writer_id(&writer);
        let through = seq_storage(through)?;
        if through <= derived::dropped_mark(&mut self.db, &writer)?
            || !derived::has_held_through(&mut self.db, &writer, through)?
        {
            return Ok(());
        }
        let tracked = self.relay_notices.is_some();
        // A row undoing a delete puts back goes when no subscription serves it,
        // which only a connected replica knows.
        let restored = if self.is_connected() {
            derived::deleted_rows(&mut self.db, &self.config.shared_tables, &writer, through)?
        } else {
            BTreeMap::new()
        };
        let config = &self.config;
        let writers = &self.writers;
        let exemption = ExemptWrites::raise(&self.write_flags);
        let stale = store_transaction::<_, ClientError>(&mut self.db, config, |database| {
            let entries = [(writer.clone(), i64::MIN..=through)];
            let held = ProvisionalRows::read(database, config, tracked, entries, &[])?;
            derived::drop_through(database, &config.shared_tables, &writer, through)?;
            if !restored.is_empty() {
                let keep = spare_rows(database, &config.shared_tables, writers)?;
                for (table, rows) in &restored {
                    holdings::delete_unheld_rows(database, config, table, rows, &keep)?;
                }
            }
            stale_tables(database, held, None)
        })?;
        drop(exemption);
        self.note_dropped(stale);
        self.record_unsent()
    }

    /// Roll back an entry the server refused, or keep it for a resend when the
    /// server could not settle it, under the bound writer.
    #[cfg_attr(
        not(feature = "device-identity"),
        expect(
            clippy::unused_async,
            clippy::unused_async_trait_impl,
            reason = "the device build awaits the number's bind release here"
        )
    )]
    async fn mutation_rejected(
        &mut self,
        reject: &MutationReject,
    ) -> Result<ClientEvent, ClientError> {
        let client_seq = reject.client_seq;
        let writer = self.bound_writer;
        // Rolling back a write the server could not settle would lose it for good.
        if reject.reason == MutationRejectReason::Indeterminate {
            let held = writer
                .and_then(|writer| {
                    self.writers
                        .get(&writer)
                        .map(|queue| queue.pending.contains_key(&client_seq))
                })
                .unwrap_or(false)
                || self.restoring(client_seq);
            if held {
                self.mark_deferred(client_seq);
                self.defer_pending(None);
            }
            return Ok(ClientEvent::MutationDeferred {
                writer: writer.ok_or_else(|| {
                    ClientError::Protocol("a deferral arrived without a bound writer".to_owned())
                })?,
                client_seq,
            });
        }
        // Another entry stands at a sequence the restore re-sent, so the run
        // is not this writer's history any more and the writer moves on.
        if reject.reason == MutationRejectReason::Forked
            && self.restoring(client_seq)
            && let Some(writer) = writer
        {
            self.move_rewound_writer_on(writer)?;
            return Ok(ClientEvent::WriteRestored {
                writer,
                client_seq,
                refused: Some(PriorRefusal::Rejected(MutationRejectReason::Forked)),
            });
        }
        let refused = PriorRefusal::Rejected(reject.reason.clone());
        if let Some(event) = self.restore_answered(client_seq, Some(&refused))? {
            return Ok(event);
        }
        self.settle_resend();
        let rows = match writer {
            Some(writer) => self.rollback(writer, client_seq, &refused)?,
            None => Vec::new(),
        };
        #[cfg(feature = "device-identity")]
        self.finish_number_tail().await?;
        Ok(ClientEvent::MutationRejected {
            writer: writer.ok_or_else(|| {
                ClientError::Protocol("a refusal arrived without a bound writer".to_owned())
            })?,
            client_seq,
            reason: reject.reason.clone(),
            rows,
        })
    }

    /// Whether `client_seq` is an unanswered entry of the bound writer's
    /// restore run.
    fn restoring(&self, client_seq: u64) -> bool {
        self.bound_writer
            .is_some_and(|writer| self.restoring_for(writer, client_seq))
    }

    /// Whether `client_seq` is an unanswered entry of `writer`'s restore run.
    fn restoring_for(&self, writer: WriterRef, client_seq: u64) -> bool {
        self.restore.as_ref().is_some_and(|restore| {
            restore.writer == writer && restore.entries.contains_key(&client_seq)
        })
    }

    /// Settle the restored server's answer on the main wire to an entry the
    /// restore re-sent, as [`restore_answered_for`](Self::restore_answered_for) does.
    fn restore_answered(
        &mut self,
        client_seq: u64,
        refused: Option<&PriorRefusal>,
    ) -> Result<Option<ClientEvent>, ClientError> {
        match self.bound_writer {
            Some(writer) => self.restore_answered_for(writer, client_seq, refused),
            None => Ok(None),
        }
    }

    /// Settle the restored server's answer to `writer`'s entry the restore
    /// re-sent, `refused` naming its refusal and absent for an application,
    /// `None` when `client_seq` is no such entry. Nothing rolls back, since
    /// the write was answered before the restore. An entry applied before and
    /// refused now keeps the refusal, so a later restore re-sends it declared,
    /// and enters the device writer's retraction log (R77 decision 9).
    fn restore_answered_for(
        &mut self,
        writer: WriterRef,
        client_seq: u64,
        refused: Option<&PriorRefusal>,
    ) -> Result<Option<ClientEvent>, ClientError> {
        if !self.restoring_for(writer, client_seq) {
            return Ok(None);
        }
        let Some(restore) = self.restore.as_mut() else {
            return Ok(None);
        };
        let entry = restore.entries.remove(&client_seq);
        if restore.entries.is_empty() {
            self.restore = None;
        }
        self.settle_resend();
        if let (Some(refused), Some(entry)) = (refused, entry)
            && entry.refused.is_none()
        {
            let _suspended = ExemptWrites::raise(&self.write_flags);
            self.db.transaction::<_, ClientError, _>(|db| {
                acked::refuse(db, &writer, client_seq, refused)?;
                #[cfg(feature = "peer")]
                author::retract(db, &writer, client_seq, &retract_cause(refused))?;
                Ok(())
            })?;
            self.offer_changed(&writer);
        }
        Ok(Some(ClientEvent::WriteRestored {
            writer,
            client_seq,
            refused: refused.cloned(),
        }))
    }

    /// Arm the re-send of the run a restore rewound `writer` below, from
    /// `frontier + 1` through what this replica saw settled, when it retains
    /// every entry of it (R78 decisions 17 and 27). A run reaching into an
    /// older major opens the drain's batch for it when the drain is idle.
    /// Returns whether it did, the writer retiring otherwise.
    fn arm_restore(&mut self, writer: WriterRef, frontier: u64) -> Result<bool, ClientError> {
        let Some(entries) = self.retained_run(&writer, frontier)? else {
            return Ok(false);
        };
        {
            let _exemption = ExemptWrites::raise(&self.write_flags);
            derived::record_mark(&mut self.db, &writer_id(&writer), seq_storage(frontier)?)?;
        }
        self.restore = Some(Box::new(Restore {
            writer,
            entries: entries.into_iter().collect(),
        }));
        if self.run_holds_older_major(writer) && self.drain.batch_idle() {
            self.load_drain()?;
        }
        Ok(true)
    }

    /// Whether `writer`'s armed run still holds an entry an older major
    /// captured, which the main wire waits behind (R78 decision 27).
    fn run_holds_older_major(&self, writer: WriterRef) -> bool {
        self.restore.as_ref().is_some_and(|restore| {
            restore.writer == writer
                && restore
                    .entries
                    .values()
                    .any(|entry| entry.major != self.config.schema_major)
        })
    }

    /// The retained run from `frontier + 1` through what this replica saw
    /// settled for `writer`, when it holds every entry of it and each one a
    /// wire can present, this build's major or an older one with its bundle
    /// hash (R78 decision 26).
    fn retained_run(
        &mut self,
        writer: &WriterRef,
        frontier: u64,
    ) -> Result<Option<Vec<(u64, acked::AckedEntry)>>, ClientError> {
        let through = self.settled_through(writer);
        let Some(run) = acked::run(&mut self.db, writer, frontier.saturating_add(1), through)?
        else {
            return Ok(None);
        };
        let build = self.config.schema_major;
        let presentable = run.iter().all(|(_, entry)| {
            entry.major == build
                || matches!(
                    (entry.major, build, &entry.version),
                    (Some(major), Some(build), Some(_)) if major < build
                )
        });
        Ok(presentable.then_some(run))
    }

    /// The server gave a resent write a final answer, so whatever deferred it has passed and the next deferral starts its schedule afresh.
    fn settle_resend(&mut self) {
        if matches!(self.resend, Resend::Resent { .. }) {
            self.resend = Resend::Idle;
        }
    }

    /// Release the rows the membership subscriptions `labels` name held, and
    /// end the replacements still outstanding for them. The rows wait for the
    /// last outstanding replacement when another is still streaming, as a
    /// resync's own do.
    fn release_memberships(&mut self, labels: &[String]) -> Result<(), ClientError> {
        let mut resyncing = false;
        for label in labels {
            resyncing |= self.resyncing.remove(label);
            self.ended.remove(label);
        }
        let released = {
            let _suspended = ExemptWrites::raise(&self.write_flags);
            let config = &self.config;
            store_transaction(&mut self.db, config, |db| {
                let mut released = holdings::Released::default();
                for label in labels {
                    released.absorb(holdings::release_holder(db, config, label)?);
                }
                Ok::<_, ClientError>(released)
            })?
        };
        self.released.absorb(released);
        if self.resyncing.is_empty() {
            self.pass_released()?;
        }
        if resyncing {
            self.reapply_unsettled()?;
        }
        Ok(())
    }

    /// The lowercased physical tables whose rows `sub_id` itself answers for,
    /// or `None` when SQLite cannot prepare its query. A table a membership
    /// serves the subscription is that membership's to answer for.
    fn answered_tables(&mut self, sub_id: &str, spec: &SubscriptionSpec) -> Option<Vec<String>> {
        let tables = self.subscription_tables(spec).ok()?;
        let policy = &self.config.policy_tables;
        Some(
            tables
                .into_iter()
                .filter(|table| {
                    !self.memberships.values().any(|membership| {
                        membership.table == *table
                            && membership.terms.iter().any(|term| term == sub_id)
                    })
                })
                .map(|table| match policy.physical(&table) {
                    Some(physical) => physical.to_lowercase(),
                    None => table,
                })
                .collect(),
        )
    }

    /// Put back the writes a resync's clear took off the replica, the stored
    /// peer entries ahead of the receiver's own unsent writes, in their
    /// append-position order (R77 decision 13).
    fn reapply_unsettled(&mut self) -> Result<(), ClientError> {
        #[cfg(feature = "peer")]
        self.reapply_peer_entries()?;
        self.reapply_pending()
    }

    /// Release the holdings a full-resync snapshot will deliver again, or, for
    /// a named aggregate, drop its whole resting answer (R95). Returns whether
    /// the notice named an aggregate, so the caller keeps its label out of
    /// `resyncing`.
    ///
    /// The notified subscription's holdings go, every holding of this
    /// identity at a connection's first beyond-history notice, since every
    /// subscription resyncs then (R73), and every subscription's holding on a
    /// truncated table whoever holds it (O5). The rows wait for the pass the
    /// last outstanding replacement's `SnapshotEnd` runs, except a truncated
    /// table's, which go at once, sparing this identity's unsent writes. That
    /// pass reads the subscription's own tables besides the released ones,
    /// since its replacement is the server's whole answer for them, so a row
    /// there nothing delivered again goes even when nothing ever held it. A
    /// query SQLite cannot prepare names no table, so every one is read.
    fn clear_subscription_rows(
        &mut self,
        sub_id: &str,
        reason: &FullResyncReason,
    ) -> Result<bool, ClientError> {
        let declared = subscriptions::declared(&mut self.db)?;
        let named = declared.iter().find(|record| record.sub_id == sub_id);
        let aggregate = named.is_some_and(|record| record.spec.shape != SubscriptionShape::Rows);
        if aggregate {
            self.clear_aggregate_resting(sub_id)?;
        } else if let Some(record) = named {
            let answered = self
                .answered_tables(sub_id, &record.spec)
                .map_or_else(holdings::Released::every, holdings::Released::of);
            self.released.absorb(answered);
        }
        let every_holding =
            *reason == FullResyncReason::CursorBeyondHistory && !self.history_cleared;
        self.history_cleared |= every_holding;
        // Compared case-insensitively because the server names it from the
        // catalog, and a split table's holdings name its backing table.
        let truncated = match reason {
            FullResyncReason::TableTruncated { table }
            | FullResyncReason::TableRefused { table } => {
                let table = table.to_lowercase();
                Some(
                    self.config
                        .policy_tables
                        .physical(&table)
                        .map_or(table.clone(), str::to_lowercase),
                )
            }
            _ => None,
        };
        // Every subscription answering for the emptied table lost rows with it.
        let mut emptied = Vec::new();
        if let Some(table) = &truncated {
            for record in declared {
                if record.spec.shape == SubscriptionShape::Rows
                    && self
                        .answered_tables(&record.sub_id, &record.spec)
                        .is_none_or(|tables| tables.contains(table))
                {
                    emptied.push(record.sub_id);
                }
            }
        }
        let released = {
            let _suspended = ExemptWrites::raise(&self.write_flags);
            let config = &self.config;
            store_transaction(&mut self.db, config, |db| {
                if every_holding {
                    return holdings::release_all(db, config);
                }
                let released = holdings::release_holder(db, config, sub_id)?;
                for emptied in &emptied {
                    subscriptions::invalidate_snapshot(db, emptied)?;
                }
                if let Some(table) = &truncated {
                    holdings::release_table(db, config, table)?;
                }
                Ok(released)
            })?
        };
        self.released.absorb(released);
        if let Some(table) = truncated {
            // Every row of an emptied table is stale, so only an unsent write
            // keeps one, and the provenance records of the table go with the
            // rows in one transaction, whatever their verdict.
            let keep = self.pending_spare()?;
            let tables = BTreeSet::from([table]);
            let _suspended = ExemptWrites::raise(&self.write_flags);
            let config = &self.config;
            store_transaction::<_, ClientError>(&mut self.db, config, |conn| {
                holdings::delete_unheld(conn, config, &tables, &keep)?;
                #[cfg(feature = "peer")]
                for table in &tables {
                    provisional::drop_table(conn, table)?;
                }
                Ok(())
            })?;
        }
        Ok(aggregate)
    }

    /// Drop every row of the aggregate `sub_id` names, under the query identity
    /// its frames rest under (R95). A notice with no subscription on record
    /// clears nothing.
    ///
    /// # Errors
    ///
    /// [`ClientError::Session`] when the replica cannot be read or written.
    fn clear_aggregate_resting(&mut self, sub_id: &str) -> Result<(), ClientError> {
        let Some((query_id, binds)) = subscriptions::identity_of(&mut self.db, sub_id)? else {
            return Ok(());
        };
        let _suspended = ExemptWrites::raise(&self.write_flags);
        aggregates::clear(&mut self.db, query_id, &binds)?;
        Ok(())
    }

    /// Delete every row of `tables` no holding names and no clause of `keep`
    /// matches, under the write exemption so the outbox records none of the
    /// deletes (R11 Part B). A shared table reads every identity's holdings,
    /// and the transaction waits for any other identity's writer. A
    /// provenance record must not outlive the row it describes (R77), so the
    /// records of the rows a pass took go with them. Returns the rows removed.
    fn delete_unheld(
        &mut self,
        tables: &BTreeSet<String>,
        keep: &HashMap<String, Vec<String>>,
    ) -> Result<usize, ClientError> {
        if tables.is_empty() {
            return Ok(0);
        }
        let _suspended = ExemptWrites::raise(&self.write_flags);
        let config = &self.config;
        store_transaction(&mut self.db, config, |conn| {
            let removed = holdings::delete_unheld(conn, config, tables, keep)?;
            #[cfg(feature = "peer")]
            for table in tables {
                provisional::drop_gone(conn, table)?;
            }
            Ok(removed)
        })
    }

    /// The pass the released holdings owe, once connected (B2): every row of
    /// the released tables no holding names and no unsent write keeps goes,
    /// and the freed pages are trimmed. Offline the released tables wait for
    /// the next connected pass.
    fn pass_released(&mut self) -> Result<(), ClientError> {
        if !self.is_connected() || self.released.is_empty() {
            return Ok(());
        }
        let tables = holdings::tables_of(&mut self.db, &self.config, &self.released)?;
        let keep = self.pending_spare()?;
        let removed = self.delete_unheld(&tables, &keep)?;
        self.released = holdings::Released::default();
        if removed > 0 {
            self.trim_replica()?;
        }
        Ok(())
    }

    /// This client's own writes the server has not acknowledged, as per-table
    /// primary-key match clauses, so the eviction pass spares a row this
    /// client wrote whether or not the write was pushed yet.
    ///
    /// Keyed by the lowercased physical table the delete runs against, each
    /// value a list of `(col IS literal AND ...)` clauses. Decoded from every
    /// writer queue's pending entries the same way [`affected_rows`] reads a
    /// changeset's touched keys, so the protection is bounded by the queue's
    /// cap and clears itself when an ack retires the mutation, and from every
    /// write the outbox holds, its old key and its new one, so a row written
    /// and not yet pushed stays as the application left it. A queued mutation is a
    /// changeset, whose op carries the backing table's own schema, so the
    /// primary-key columns and ordinals come straight from it.
    fn pending_spare(&mut self) -> Result<HashMap<String, Vec<String>>, ClientError> {
        spare_rows(&mut self.db, &self.config.shared_tables, &self.writers)
    }

    /// Rewrite the holdings this identity's unacknowledged shared writes keep
    /// in the shared store, so another identity's pass spares their rows.
    fn record_unsent(&mut self) -> Result<(), ClientError> {
        if self.config.shared_tables.is_empty() {
            return Ok(());
        }
        let unsent = self.pending_spare()?;
        let _suspended = ExemptWrites::raise(&self.write_flags);
        let config = &self.config;
        store_transaction(&mut self.db, config, |db| {
            holdings::rewrite_unsent(db, config, &unsent)
        })
    }

    /// Take this identity out of the shared store before its replica is
    /// wiped (R11 decision 7). Its unpushed and queued shared writes are
    /// undone first, newest first, when `discard_unsent`, leaving a row a
    /// later change touched as a rollback does, then its presence and every
    /// holding it has in the store go, and every shared row no remaining
    /// holding names is deleted, online or not. All of it is one
    /// transaction, so a store that refuses any part keeps the identity as
    /// it was.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the store cannot be read or written.
    pub fn leave_shared_store(
        &mut self,
        discard_unsent: bool,
    ) -> Result<SharedDeparture, ClientError> {
        if self.config.shared_tables.is_empty() {
            return Ok(SharedDeparture::NotShared);
        }
        let unpushed = if discard_unsent {
            outbox::build(&mut self.db, &self.config.shared_tables)?
        } else {
            None
        };
        let mut queued: Vec<_> = self
            .writers
            .iter()
            .filter(|_| discard_unsent)
            .flat_map(|(writer, queue)| {
                queue
                    .pending
                    .iter()
                    .map(move |(sequence, entry)| (writer, sequence, entry))
            })
            .collect();
        queued.sort_by_key(|(_, _, entry)| core::cmp::Reverse(entry.position));
        let config = &self.config;
        let _suspended = ExemptWrites::raise(&self.write_flags);
        let remain = self.db.immediate_transaction(|db| {
            if let Some(captured) = unpushed {
                derived::invert(db, &config.shared_tables, &captured.marked)?;
                let primary = captured
                    .local_changeset
                    .as_deref()
                    .unwrap_or(&captured.changeset);
                if !primary.is_empty() {
                    undo_shared(db, &config.shared_tables, [primary])?;
                }
                outbox::clear_through(db, captured.through)?;
                derived::clear_unsent(db)?;
                overlay::drop_unqueued(db)?;
            }
            for (writer, sequence, entry) in queued {
                derived::drop_entry(
                    db,
                    &config.shared_tables,
                    &writer_id(writer),
                    seq_storage(*sequence)?,
                )?;
                let local = derived::local_changeset(
                    db,
                    &writer_id(writer),
                    seq_storage(*sequence)?,
                    &entry.changeset,
                )?;
                undo_shared(db, &config.shared_tables, [local.as_ref()])?;
                derived::delete_local_changeset(db, &writer_id(writer), seq_storage(*sequence)?)?;
            }
            for (writer, sequence) in derived::acknowledged(db)? {
                derived::drop_entry(db, &config.shared_tables, &writer, sequence)?;
            }
            overlay::clear(db)?;
            presence::depart(db, config, &config.client_id)
        })?;
        Ok(if remain {
            SharedDeparture::Kept
        } else {
            SharedDeparture::LastOut
        })
    }

    /// Take `identity` out of the shared store as its own
    /// [`leave_shared_store`](Self::leave_shared_store) would have, for an
    /// identity whose departure failed before its replica was wiped. An
    /// identity naming this connection is left alone, since this open
    /// rejoined the store already.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the store cannot be read or written.
    pub fn retire_shared_identity(&mut self, identity: &str) -> Result<(), ClientError> {
        if self.config.shared_tables.is_empty() || identity == self.config.client_id {
            return Ok(());
        }
        let _suspended = ExemptWrites::raise(&self.write_flags);
        let config = &self.config;
        self.db
            .immediate_transaction(|db| presence::depart(db, config, identity))
            .map(drop)
    }

    /// Undo a closed identity's queued shared writes and remove its holdings.
    ///
    /// Supply changesets newest first. A failed transaction preserves the
    /// identity and all shared rows. The live identity cannot be removed.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the identity is live or the shared transaction fails.
    pub fn forget_shared_identity<'changeset>(
        &mut self,
        identity: &str,
        newest_first: impl IntoIterator<Item = &'changeset [u8]>,
    ) -> Result<(), ClientError> {
        if identity == self.config.client_id {
            return Err(ClientError::Session(
                "cannot forget the live shared identity".to_owned(),
            ));
        }
        if self.config.shared_tables.is_empty() {
            return Ok(());
        }
        let _suspended = ExemptWrites::raise(&self.write_flags);
        let config = &self.config;
        self.db.immediate_transaction(|database| {
            undo_shared(database, &config.shared_tables, newest_first)?;
            presence::depart(database, config, identity).map(drop)
        })
    }

    /// Return freelist pages to the filesystem: reclaim in
    /// bounded `incremental_vacuum` steps once the freelist is a large enough
    /// fraction of the file (D1), then truncate the write-ahead log so the pages
    /// leave the file rather than reappearing inside a grown WAL.
    ///
    /// Self-gates on the freelist ratio, so calling it after a pass that freed
    /// little costs two pragma reads. Runs outside any transaction, since
    /// `wal_checkpoint` fails inside one. A checkpoint a reader blocks reports
    /// busy and is left for the next pass rather than spun on.
    fn trim_replica(&mut self) -> Result<(), ClientError> {
        let total = PageCount::get::<i64>(None, &mut self.db)?;
        if total == 0 {
            return Ok(());
        }
        let free = FreelistCount::get::<i64>(None, &mut self.db)?;
        if free.saturating_mul(100)
            < i64::from(self.config.tuning.trim_threshold()).saturating_mul(total)
        {
            return Ok(());
        }
        // Each call frees up to the budget and runs to completion for that
        // bound, so a large freelist drains over several calls without one
        // stalling step. Stop when the freelist stops shrinking, which also ends
        // the loop if a page cannot be reclaimed.
        let budget = self.config.tuning.trim_budget();
        loop {
            let before = FreelistCount::get::<i64>(None, &mut self.db)?;
            if before == 0 {
                break;
            }
            IncrementalVacuum::set(core::num::NonZeroU32::new(budget), None, &mut self.db)?;
            let after = FreelistCount::get::<i64>(None, &mut self.db)?;
            if after >= before {
                break;
            }
        }
        // Move the reclaimed pages out of the WAL and shrink it to zero so the
        // file actually contracts. Busy means a reader held it, which the next
        // pass retries, so it is not treated as an error here.
        let _ = self.db.wal_checkpoint(None, WalCheckpointMode::Truncate)?;
        Ok(())
    }

    /// The callable free-up-space pass: delete every row of every synced table
    /// no holding names and no unsent write keeps (O8), then trim the
    /// freelist.
    ///
    /// The trim runs whether or not the pass removed a row, so pages an
    /// application freed by deleting rows are returned to the filesystem too.
    /// The trim keeps its own ratio gate, reclaiming only once the freelist is
    /// a large enough fraction of the file.
    ///
    /// Only the deletion waits on the transport, because a row discarded
    /// offline cannot be re-fetched (B2). Trimming discards nothing and
    /// reclaims local pages, so it runs whether or not a server is reachable.
    ///
    /// # Errors
    ///
    /// [`ClientError`] on a replica read or write failure.
    pub fn tidy(&mut self) -> Result<(), ClientError> {
        if self.is_connected() {
            let tables = holdings::synced_tables(&mut self.db, &self.config)?;
            let keep = self.pending_spare()?;
            self.delete_unheld(&tables, &keep)?;
            self.released = holdings::Released::default();
        }
        self.trim_replica()?;
        // The pass is the residual measure's reset point (R60 decision 4):
        // counters cleared, crossing event re-armed.
        if let Ok(mut counts) = self.applied_rows.lock() {
            counts.clear();
        }
        self.residual_warned = false;
        Ok(())
    }

    /// The accumulation measure (R60 decision 4): rows applied per table
    /// since the last `tidy`, and the freelist's share of the file the trim
    /// gate reads. Queryable at any time; [`ClientEvent::TidyDue`] fires when
    /// the row sum crosses the configured threshold.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the replica's page statistics cannot be read.
    pub fn residual_pressure(&mut self) -> Result<ResidualPressure, ClientError> {
        let mut rows_applied: Vec<(String, u64)> = self.applied_rows.lock().map_or_else(
            |_| Vec::new(),
            |counts| counts.iter().map(|(t, n)| (t.clone(), *n)).collect(),
        );
        rows_applied.sort();
        let total = PageCount::get::<i64>(None, &mut self.db)?;
        let free = FreelistCount::get::<i64>(None, &mut self.db)?;
        let freelist_percent = if total > 0 {
            u8::try_from(free.saturating_mul(100) / total).unwrap_or(100)
        } else {
            0
        };
        Ok(ResidualPressure {
            rows_applied,
            freelist_percent,
        })
    }

    /// What this account's data takes on the device: its replica and, when
    /// the build shares tables, the shared store with the number of
    /// identities using it (R11 slice 7). Constant time, since it reads page
    /// counts and never scans a table. Which identities use the store is not
    /// said.
    ///
    /// # Errors
    ///
    /// [`ClientError::Session`] on a relay tab, whose database mirrors its
    /// worker's, so a tab asks through
    /// [`ConnettoClient::storage_use`](crate::live::ConnettoClient::storage_use).
    /// [`ClientError`] when a page statistic cannot be read.
    pub fn storage_use(&mut self) -> Result<StorageUse, ClientError> {
        if self.config.relay_mirror {
            return Err(ClientError::Session(
                "a relay tab's storage is its worker's, read through the client".to_owned(),
            ));
        }
        let replica = store_bytes(&mut self.db, None)?;
        let shared = if self.config.shared_layout.is_some() {
            Some(SharedStoreUse {
                bytes: store_bytes(&mut self.db, Some(SHARED_SCHEMA))?,
                identities: presence::count(&mut self.db)?,
            })
        } else {
            None
        };
        Ok(StorageUse { replica, shared })
    }

    /// Put this replica's own unacknowledged writes back after a replacement
    /// snapshot has landed, the queued ones in append-position order across
    /// every writer and then the ones the outbox holds, not yet pushed.
    ///
    /// **The clear ahead of a resync deletes rows the server has never seen.**
    /// A local insert that is still queued or not yet pushed lives in the
    /// replica and in `_connetto_pending` or the outbox, and the replacement
    /// snapshot cannot carry it back
    /// because the server does not have it yet, so without this the user watches
    /// their own unsaved work vanish and it returns only if and when the write is
    /// acknowledged. This is R15's un-acked rule, which until R48 was written
    /// down and not enforced.
    ///
    /// **After the snapshot ends rather than right after the clear**, or a
    /// snapshot row for the same key lands on top under `server_wins` and takes
    /// the local edit off the screen again. An emptied table's snapshot is empty
    /// so the order would not show there, which is exactly why this belongs on
    /// the resync path rather than on the truncate branch (R48 decision 3), where
    /// it also repairs the same loss under `CursorOutsideRetention` and
    /// `AuthorizationChange`.
    ///
    /// A queued update or delete whose row the resync did not restore applies to
    /// nothing and is omitted, which is correct: there is no row left to change,
    /// and the server refuses the upload for the same reason. The write
    /// exemption is raised, so re-applying records nothing and the outbox
    /// keeps the unpushed writes for the push that uploads them.
    fn reapply_pending(&mut self) -> Result<(), ClientError> {
        let mut ordered = Vec::new();
        for (writer, queue) in &self.writers {
            for (sequence, entry) in &queue.pending {
                let marked =
                    derived::load(&mut self.db, &writer_id(writer), seq_storage(*sequence)?)?
                        .unwrap_or_default();
                let local = derived::local_changeset(
                    &mut self.db,
                    &writer_id(writer),
                    seq_storage(*sequence)?,
                    &entry.changeset,
                )?
                .into_owned();
                ordered.push((entry.position, local, marked));
            }
        }
        ordered.sort_unstable_by_key(|(position, _, _)| *position);
        let mut queued: Vec<Vec<u8>> = ordered
            .into_iter()
            .flat_map(|(_, changeset, marked)| [changeset, marked])
            .filter(|changeset| !changeset.is_empty())
            .collect();
        if let Some(built) = outbox::build(&mut self.db, &self.config.shared_tables)?
            && !built.changeset.is_empty()
        {
            let local = built.local_changeset.unwrap_or(built.changeset);
            if !local.is_empty() {
                queued.push(local);
            }
            if !built.marked.is_empty() {
                queued.push(built.marked);
            }
        }
        if queued.is_empty() {
            return Ok(());
        }
        let shared = &self.config.shared_tables;
        let _suspended = ExemptWrites::raise(&self.write_flags);
        store_transaction::<_, ClientError>(&mut self.db, &self.config, |conn| {
            for changeset in &queued {
                conn.apply_changeset(changeset, server_wins)
                    .map_err(|err| ClientError::Apply(err.to_string()))?;
                if !shared.is_empty() {
                    replay::apply(
                        conn,
                        changeset,
                        replay::Policy::ServerWins,
                        &shared_route(shared),
                    )?;
                }
            }
            Ok(())
        })
    }

    /// What a live patch for `label` at `cursor` lets this replica resume
    /// past, `None` when it moves no position, as the rows a snapshot missed
    /// do, which carry that snapshot's own cursor.
    fn cursor_move<'a>(&self, label: &str, cursor: &'a Cursor) -> Option<CursorMove<'a>> {
        let Some(own) = self.ended.get(label) else {
            return Some(CursorMove::Own(cursor));
        };
        (own.as_ref().or(self.last_cursor.as_ref()) != Some(cursor))
            .then_some(CursorMove::Shared(cursor))
    }

    /// Whether a patch for `label` at `cursor` can carry rows its last snapshot
    /// missed.
    fn among_missed(
        &mut self,
        label: &str,
        cursor: Option<&Cursor>,
        moved: Option<CursorMove<'_>>,
    ) -> bool {
        if let Some(CursorMove::Own(first)) = moved
            && !self.missed.contains_key(label)
        {
            self.missed.insert(label.to_owned(), first.clone());
        }
        cursor.is_some() && self.missed.get(label) == cursor
    }

    /// Apply one compressed server patchset to the replica, recording what
    /// `cursor` moves in the same transaction when one accompanies it, so a crash
    /// never separates an applied change from its resume point. The write
    /// exemption is raised throughout, so the outbox never records what the
    /// server already knows.
    ///
    /// The wire speaks logical Postgres names, so a split table's rows are
    /// rewritten onto its backing table before the apply. Applying them to the
    /// view instead is silent loss rather than an error:
    /// `sqlite3changeset_apply` resolves the view, synthesizes an implicit
    /// rowid key because a view declares no primary key, passes its shape
    /// checks, and then fails every row as a per-row `Constraint` conflict,
    /// which `server_wins` maps to Omit. Server data is authoritative, so it
    /// lands underneath the policy triggers rather than through them.
    ///
    /// The same transaction moves the holdings: a departure releases
    /// `addressed_to`'s holding of the row, a delete upstream releases every
    /// holding of it, and every row the patch writes is held by
    /// `addressed_to` while a record names it. A departure batch, the server's
    /// patchset of indirect deletes and nothing else (R44), is not applied
    /// natively: each departed row goes only once no holding names it and no
    /// unsent write of this identity keeps it. A departure carries no values,
    /// so one ending the hold on a row a catch-up or a snapshot's missed rows may
    /// have put an older value on leaves its other holders to be read whole.
    ///
    /// A server write on a provisional key confirms it, except a resync's
    /// replacement snapshot, which reports the server's state without the
    /// peer entry and so is no verdict: the record and its holding stay, and
    /// the re-apply at the replacement's end puts the author's value back
    /// (R77 decision 13).
    fn apply_patch(
        &mut self,
        payload_zstd: &[u8],
        cursor: Option<&Cursor>,
        addressed_to: &str,
    ) -> Result<(), ClientError> {
        // An unsent derived op enters the held captures, where a live patch
        // absorbs it.
        if !self.settling.is_empty() || (cursor.is_some() && outbox::holds_derived(&mut self.db)?) {
            self.queue_outbox()?;
        }
        let bytes = zstd::decode_all(payload_zstd)?;
        let parsed = ParsedDiffSet::parse(&bytes).ok();
        let set = match &parsed {
            Some(ParsedDiffSet::Patchset(set)) => Some(set),
            _ => None,
        };
        let departures = set.is_some_and(|set| {
            !set.is_empty()
                && set
                    .iter()
                    .all(|op| matches!(op, PatchsetOp::Delete { .. }) && op.indirect())
        });
        let keep = if departures {
            self.pending_spare()?
        } else {
            HashMap::new()
        };
        let suspended = ExemptWrites::raise(&self.write_flags);
        // The counting gate makes the update hook tally each row into
        // `apply_staging` (R60 decision 4). Cleared before any error propagates
        // so a failed apply never leaves the gate up. The staging map merges
        // into `applied_rows` only after the transaction commits and is cleared
        // on rollback, so a failed apply leaves no phantom counts.
        self.apply_counting.store(true, Ordering::Relaxed);
        let moved = cursor.and_then(|cursor| self.cursor_move(addressed_to, cursor));
        let missed = self.among_missed(addressed_to, cursor, moved);
        // The coverage the cursor carries, materialized before the closure so
        // the pair writes in the same statement as the cursor.
        let coverage = self.cursor_subjects.as_deref();
        let config = &self.config;
        let shared = &config.shared_tables;
        let open_snapshots = &self.open_snapshots;
        #[cfg(feature = "peer")]
        let mut confirmed: Option<Vec<provisional::ProvisionalRow>> = None;
        #[cfg(feature = "peer")]
        let replacing = cursor.is_none() && self.resyncing.contains(addressed_to);
        let tracked = self.relay_notices.is_some();
        let applied = store_transaction::<_, ClientError>(&mut self.db, config, |conn| {
            let provisional = set
                .map(|set| settle_patched_rows(conn, config, &self.settling, set, cursor, tracked))
                .transpose()?
                .flatten();
            let held = match set {
                Some(set) => Some(holdings::PatchHoldings::read(conn, config, set)?),
                None => None,
            };
            if let Some(held) = &held {
                held.release(conn, addressed_to)?;
            }
            let mut outdated = Vec::new();
            match &held {
                Some(held) if departures => {
                    if behind_others(conn, moved, addressed_to, missed)? {
                        let others = held.left_to_others(conn, config, addressed_to)?;
                        outdated = invalidate_holders(conn, others, open_snapshots)?;
                    }
                    held.delete_departed(conn, &keep)?;
                }
                _ => {
                    let bytes = Self::to_physical(config, bytes)?;
                    conn.apply_patchset(&bytes, server_wins)
                        .map_err(|e| ClientError::Apply(e.to_string()))?;
                    // The native apply reaches `main` only.
                    if !shared.is_empty() {
                        replay::apply(
                            conn,
                            &bytes,
                            replay::Policy::ServerWins,
                            &shared_route(shared),
                        )?;
                    }
                    // A server write confirms the keys it lands on, and their
                    // rows stand on the subscriptions holding them, unless it
                    // is a resync's replacement (R77 decisions 13 and 14).
                    #[cfg(feature = "peer")]
                    if !replacing {
                        confirmed = Some(confirm_written_rows(conn, config, &bytes)?);
                    }
                    if let Some(held) = &held
                        && holdings::is_holder(conn, addressed_to)?
                    {
                        held.take(conn, addressed_to)?;
                    }
                }
            }
            persist_cursor_move(conn, moved, addressed_to, coverage, &self.ended)?;
            stale_tables(conn, provisional, set).map(|stale| (outdated, stale))
        });
        self.apply_counting.store(false, Ordering::Relaxed);
        drop(suspended);
        self.settle_staged_rows(applied.is_ok());
        let (outdated, stale) = applied?;
        if let Some(CursorMove::Shared(cursor)) = moved {
            self.last_cursor = Some(cursor.clone());
            self.ended.values_mut().for_each(|own| *own = None);
        }
        self.note_outdated(addressed_to, outdated);
        self.note_dropped(stale);
        #[cfg(feature = "peer")]
        if let Some(rows) = confirmed.filter(|rows| !rows.is_empty()) {
            let rows = rows
                .into_iter()
                .map(|row| self.config.policy_tables.named_row(row))
                .collect();
            self.notices
                .push_back(ClientEvent::ProvisionalConfirmed { rows });
        }
        self.residual_check()
    }

    /// Count the rows a server patch staged, or drop them when it rolled back.
    fn settle_staged_rows(&self, applied: bool) {
        if !applied {
            if let Ok(mut stage) = self.apply_staging.lock() {
                stage.clear();
            }
        } else if let (Ok(mut stage), Ok(mut rows)) =
            (self.apply_staging.lock(), self.applied_rows.lock())
        {
            for (table, n) in stage.drain() {
                *rows.entry(table).or_insert(0) += n;
            }
        }
    }

    /// Keep `outdated` to be read whole once the catch-up of `label` ends, and
    /// let no snapshot of theirs still arriving complete them.
    fn note_outdated(&mut self, label: &str, outdated: Vec<String>) {
        if outdated.is_empty() {
            return;
        }
        for holder in &outdated {
            self.interrupt_snapshot(holder);
        }
        self.outdated
            .entry(label.to_owned())
            .or_default()
            .extend(outdated);
    }

    /// After a server patch lands: run the pass under
    /// [`ResidualPass::Automatic`] when the applied-rows sum crosses the
    /// configured threshold, then fire [`ClientEvent::TidyDue`], once per
    /// crossing (R60 decision 3). A failed automatic pass queues nothing and
    /// re-arms, so the event never claims a pass that did not happen and the
    /// next apply retries. `tidy` resets the measure and re-arms the event,
    /// whoever calls it.
    fn residual_check(&mut self) -> Result<(), ClientError> {
        if self.residual_warned {
            return Ok(());
        }
        let total: u64 = self
            .applied_rows
            .lock()
            .map_or(0, |counts| counts.values().sum());
        if total < self.config.tuning.residual_threshold() {
            return Ok(());
        }
        self.residual_warned = true;
        if self.config.tuning.residual_pass() == ResidualPass::Automatic
            && let Err(err) = self.tidy()
        {
            self.residual_warned = false;
            return Err(err);
        }
        self.notices.push_back(ClientEvent::TidyDue {
            rows_applied: total,
        });
        Ok(())
    }

    /// Rewrite a payload from the wire's logical names onto the replica's
    /// physical ones. A schema with no split table skips the parse entirely.
    fn to_physical(config: &ClientConfig, bytes: Vec<u8>) -> Result<Vec<u8>, ClientError> {
        let tables = &config.policy_tables;
        if tables.is_empty() {
            return Ok(bytes);
        }
        rename_diffset(bytes, |name| tables.physical(name).map(str::to_owned))
    }

    /// Rewrite a captured payload from the replica's physical names back onto
    /// the logical ones the wire and Postgres use.
    fn to_logical(&self, bytes: Vec<u8>) -> Result<Vec<u8>, ClientError> {
        let tables = &self.config.policy_tables;
        if tables.is_empty() {
            return Ok(bytes);
        }
        rename_diffset(bytes, |name| tables.logical(name).map(str::to_owned))
    }

    /// The canonical bytes the queue chain hashes a payload under, the
    /// logical table names the wire uploads. A payload no split table
    /// touches borrows its captured bytes, only the split path re-encodes.
    fn logical_for<'a>(&'a self, changeset: &'a [u8]) -> Result<Cow<'a, [u8]>, ClientError> {
        let tables = &self.config.policy_tables;
        if tables.is_empty() {
            return Ok(Cow::Borrowed(changeset));
        }
        let mut parsed = ParsedDiffSet::parse(changeset)
            .map_err(|err| ClientError::Apply(format!("parsing a diffset to hash it: {err:?}")))?;
        let rename = |name: &str| tables.logical(name).map(str::to_owned);
        if parsed.rename_tables(rename) == 0 {
            return Ok(Cow::Borrowed(changeset));
        }
        Ok(Cow::Owned(parsed.into()))
    }

    async fn ack_one(&mut self) -> Result<(), ClientError> {
        self.wire()?
            .transport
            .send_control(ControlMessage::AckCredits(AckCredits { credits: 1 }))
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))
    }
}

impl<T: Transport> SimpleConnection for ConnettoConnection<T> {
    fn batch_execute(&mut self, query: &str) -> QueryResult<()> {
        self.db.batch_execute(query)
    }
}

impl<T: Transport> ConnectionSealed for ConnettoConnection<T> {}

/// `ConnettoConnection` is a diesel `Connection` over the managed local SQLite,
/// so applications run ordinary diesel queries on `&mut conn`. Execution
/// delegates to the captured connection `db`, so local writes are recorded and
/// auto-submitted by the driver. `establish` is unsupported, since a client
/// builder owns the transport and handshake, and diesel's query methods never
/// call `establish`.
impl<T: Transport + Send> Connection for ConnettoConnection<T> {
    type Backend = Sqlite;
    type TransactionManager = AnsiTransactionManager;

    fn establish(_database_url: &str) -> ConnectionResult<Self> {
        Err(ConnectionError::BadConnection(
            "ConnettoConnection is built with a client builder, not establish".to_owned(),
        ))
    }

    fn execute_returning_count<Q>(&mut self, source: &Q) -> QueryResult<usize>
    where
        Q: QueryFragment<Self::Backend> + QueryId,
    {
        self.db.execute_returning_count(source)
    }

    fn transaction_state(&mut self) -> &mut AnsiTransactionManager {
        &mut self.transaction_state
    }

    fn instrumentation(&mut self) -> &mut dyn Instrumentation {
        self.db.instrumentation()
    }

    fn set_instrumentation(&mut self, instrumentation: impl Instrumentation) {
        self.db.set_instrumentation(instrumentation);
    }

    fn set_prepared_statement_cache_size(&mut self, size: CacheSize) {
        self.db.set_prepared_statement_cache_size(size);
    }
}

impl<T: Transport + Send> LoadConnection<DefaultLoadingMode> for ConnettoConnection<T> {
    type Cursor<'conn, 'query>
        = <SqliteConnection as LoadConnection<DefaultLoadingMode>>::Cursor<'conn, 'query>
    where
        T: 'conn;
    type Row<'conn, 'query>
        = <SqliteConnection as LoadConnection<DefaultLoadingMode>>::Row<'conn, 'query>
    where
        T: 'conn;

    fn load<'conn, 'query, Q>(
        &'conn mut self,
        source: Q,
    ) -> QueryResult<Self::Cursor<'conn, 'query>>
    where
        Q: Query + QueryFragment<Self::Backend> + QueryId + 'query,
        Self::Backend: QueryMetadata<Q::SqlType>,
    {
        self.db.load(source)
    }
}

#[cfg(test)]
mod courier_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use connetto_core::test_support::FakeTransport;

    const DDL: &str = "CREATE TABLE t (id INTEGER PRIMARY KEY)";

    #[test]
    fn helper_inventory_uses_placement_and_sqlite_shadow_types() {
        let mut database = SqliteConnection::establish(":memory:").expect("open database");
        database
            .batch_execute(
                "CREATE TABLE marker (id INTEGER PRIMARY KEY);
                 CREATE TEMP TABLE marker (id INTEGER PRIMARY KEY);
                 CREATE TABLE effects_pg2sqlite_reentries (id INTEGER PRIMARY KEY);
                 CREATE VIRTUAL TABLE search USING fts5(body);",
            )
            .expect("create tables");
        let helpers = [("TEMP".to_owned(), "MARKER".to_owned())];
        let mut main = internal_tables_in(&mut database, "main", &helpers)
            .expect("read main inventory")
            .into_iter()
            .collect::<Vec<_>>();
        main.sort();
        assert_eq!(
            main,
            [
                "search_config",
                "search_content",
                "search_data",
                "search_docsize",
                "search_idx"
            ]
        );
        assert_eq!(
            internal_tables_in(&mut database, "temp", &helpers).expect("read temp inventory"),
            HashSet::from(["marker".to_owned()])
        );
    }

    #[test]
    fn derived_capture_separates_rows_and_resets_after_failed_trigger() {
        let schema = "CREATE TABLE t (id INTEGER PRIMARY KEY);
            CREATE TABLE audit (id INTEGER PRIMARY KEY);
            CREATE TRIGGER derive AFTER INSERT ON t
            WHEN NOT connetto_write_exempt() BEGIN
                SELECT connetto_derived_write(1);
                INSERT INTO audit VALUES (NEW.id);
                SELECT CASE WHEN NEW.id = 2 THEN RAISE(ABORT, 'refused') END;
                SELECT connetto_derived_write(-1);
            END;";
        let mut connection = ConnettoConnection::<FakeTransport>::open(
            &Replica::in_memory(),
            schema,
            &ClientConfig::new("derived"),
            None,
        )
        .expect("open");
        connection
            .batch_execute("INSERT INTO t VALUES (1)")
            .expect("write");
        assert!(
            connection
                .batch_execute("INSERT INTO t VALUES (2)")
                .is_err()
        );
        connection
            .batch_execute("INSERT INTO t VALUES (3)")
            .expect("next write");
        let captured = outbox::build(&mut connection.db, &HashSet::new())
            .expect("capture")
            .expect("writes");
        let uploaded =
            affected_rows(&captured.changeset, &connection.config.policy_tables).expect("rows");
        assert_eq!(uploaded.len(), 2);
        assert!(uploaded.iter().all(|row| row.table == "t"));
    }

    #[test]
    fn a_nested_statement_keeps_the_derived_mark() {
        let schema = "CREATE TABLE t (id INTEGER PRIMARY KEY);
            CREATE TABLE audit (id INTEGER PRIMARY KEY);
            CREATE TRIGGER derive AFTER INSERT ON t
            WHEN NOT connetto_write_exempt() BEGIN
                SELECT connetto_derived_write(1);
                SELECT value FROM nested_probe();
                INSERT INTO audit VALUES (NEW.id);
                SELECT connetto_derived_write(-1);
            END;";
        let mut connection = ConnettoConnection::<FakeTransport>::open(
            &Replica::in_memory(),
            schema,
            &ClientConfig::new("nested"),
            None,
        )
        .expect("open");
        let probe = diesel::sqlite::SqliteTableFunction::builder("nested_probe")
            .column("value")
            .behavior(SqliteFunctionBehavior::INNOCUOUS)
            .implementation(|nested, _, rows| {
                diesel::sql_query("SELECT 1").execute(nested)?;
                rows.push([diesel::sqlite::SqliteBindValue::from(1_i32)])
            })
            .build()
            .expect("probe");
        connection
            .db
            .register_table_function(&probe)
            .expect("register probe");
        connection
            .batch_execute("INSERT INTO t VALUES (1)")
            .expect("write");
        let captured = outbox::build(&mut connection.db, &HashSet::new())
            .expect("capture")
            .expect("writes");
        let uploaded =
            affected_rows(&captured.changeset, &connection.config.policy_tables).expect("rows");
        assert_eq!(
            uploaded
                .iter()
                .map(|row| row.table.as_str())
                .collect::<Vec<_>>(),
            ["t"]
        );
        let marked =
            affected_rows(&captured.marked, &connection.config.policy_tables).expect("marked");
        assert_eq!(
            marked
                .iter()
                .map(|row| row.table.as_str())
                .collect::<Vec<_>>(),
            ["audit"]
        );
    }

    fn acknowledged_derived_writer() -> ConnettoConnection<FakeTransport> {
        let mut connection = ConnettoConnection::open(
            &Replica::in_memory(),
            "CREATE TABLE source (id INTEGER PRIMARY KEY);
             CREATE TABLE effect (id INTEGER PRIMARY KEY, value INTEGER NOT NULL);
             INSERT INTO effect VALUES (1, 0);
             CREATE TRIGGER derive AFTER INSERT ON source
             WHEN NOT connetto_write_exempt() BEGIN
                 SELECT connetto_derived_write(1);
                 UPDATE effect SET value = NEW.id WHERE id = 1;
                 SELECT connetto_derived_write(-1);
             END;",
            &ClientConfig::new("retiring-derived"),
            None,
        )
        .expect("open");
        for sequence in 1..=2 {
            connection
                .batch_execute(&format!("INSERT INTO source VALUES ({sequence})"))
                .expect("derive");
            let captured = outbox::build(&mut connection.db, &HashSet::new())
                .expect("capture")
                .expect("entry");
            derived::store(
                &mut connection.db,
                &writer_id(&WriterRef::Number(7)),
                sequence,
                sequence,
                &captured.marked,
            )
            .expect("persist marked rows");
            outbox::clear_through(&mut connection.db, captured.through).expect("clear capture");
        }
        let mut queue = WriterQueue::fresh();
        queue.next_seq = 3;
        connection.writers.insert(WriterRef::Number(7), queue);
        connection.next_position = 3;
        connection
    }

    #[test]
    fn carried_pending_entry_keeps_derived_capture_and_rekey_notice() {
        let mut connection = acknowledged_derived_writer();
        connection.track_relay_notices();
        connection
            .batch_execute("INSERT INTO source VALUES (3)")
            .expect("third write");
        let sequence = connection.queue_outbox().expect("queue").expect("entry");
        connection
            .carry_matching(
                &[WriterRef::Number(7)],
                &WriterRef::Number(8),
                Carry::Named,
                |_| true,
            )
            .expect("carry");
        assert_eq!(
            connection.take_relay_notices(),
            vec![
                RelayNotice::MutationRekey(MutationRekey {
                    previous_writer: WriterRef::Number(7),
                    previous_seq: sequence,
                    writer: WriterRef::Number(8),
                    client_seq: 1,
                }),
                RelayNotice::WritesSettled {
                    writer: WriterRef::Number(7),
                    through_seq: sequence,
                    kind: SettlementKind::End,
                },
            ]
        );
        assert_eq!(connection.take_relay_notices(), Vec::<RelayNotice>::new());
        connection
            .drop_derived_through(WriterRef::Number(8), 1)
            .expect("carried mark");
        assert_retired_derived_rows(&mut connection);
    }

    #[test]
    fn rekeyed_writer_keeps_its_derived_high_water() {
        let mut connection = acknowledged_derived_writer();
        connection
            .drop_derived_through(WriterRef::Number(7), 1)
            .expect("first mark");
        derived::rekey(&mut connection.db, "number:7", "number:8").expect("rekey");
        assert_eq!(
            derived::dropped_mark(&mut connection.db, "number:7").expect("old"),
            0
        );
        assert_eq!(
            derived::dropped_mark(&mut connection.db, "number:8").expect("new"),
            1
        );
        connection
            .drop_derived_through(WriterRef::Number(8), 2)
            .expect("second mark");
        assert_retired_derived_rows(&mut connection);
    }

    #[test]
    fn sequential_marks_compose_derived_insert_update_and_delete_insert() {
        for (initial, first, second, expected) in [
            (
                "",
                "INSERT INTO effect VALUES (1, 1)",
                "UPDATE effect SET value = 2",
                None,
            ),
            (
                "INSERT INTO effect VALUES (1, 0);",
                "DELETE FROM effect",
                "INSERT INTO effect VALUES (1, 2)",
                Some(0_i64),
            ),
        ] {
            let schema = format!(
                "CREATE TABLE source (id INTEGER PRIMARY KEY);
                 CREATE TABLE effect (id INTEGER PRIMARY KEY, value INTEGER NOT NULL);
                 {initial}
                 CREATE TRIGGER first_write AFTER INSERT ON source
                 WHEN NEW.id = 1 AND NOT connetto_write_exempt() BEGIN
                     SELECT connetto_derived_write(1);
                     {first};
                     SELECT connetto_derived_write(-1);
                 END;
                 CREATE TRIGGER second_write AFTER INSERT ON source
                 WHEN NEW.id = 2 AND NOT connetto_write_exempt() BEGIN
                     SELECT connetto_derived_write(1);
                     {second};
                     SELECT connetto_derived_write(-1);
                 END;"
            );
            let mut connection = ConnettoConnection::<FakeTransport>::open(
                &Replica::in_memory(),
                &schema,
                &ClientConfig::new("composed-derived"),
                None,
            )
            .expect("open");
            for sequence in 1..=2 {
                connection
                    .batch_execute(&format!("INSERT INTO source VALUES ({sequence})"))
                    .expect("derive");
                let captured = outbox::build(&mut connection.db, &HashSet::new())
                    .expect("capture")
                    .expect("entry");
                derived::store(
                    &mut connection.db,
                    "number:7",
                    sequence,
                    sequence,
                    &captured.marked,
                )
                .expect("store");
                outbox::clear_through(&mut connection.db, captured.through).expect("clear");
            }
            connection
                .drop_derived_through(WriterRef::Number(7), 1)
                .expect("first mark");
            connection
                .drop_derived_through(WriterRef::Number(7), 2)
                .expect("second mark");
            let value: Option<i64> =
                diesel::select(diesel::dsl::sql::<
                    diesel::sql_types::Nullable<diesel::sql_types::BigInt>,
                >("(SELECT value FROM effect WHERE id = 1)"))
                .get_result(&mut connection.db)
                .expect("value");
            assert_eq!(value, expected);
        }
    }

    fn assert_retired_derived_rows(connection: &mut ConnettoConnection<FakeTransport>) {
        let value: i64 = diesel::select(diesel::dsl::sql::<diesel::sql_types::BigInt>(
            "(SELECT value FROM effect WHERE id = 1)",
        ))
        .get_result(&mut connection.db)
        .expect("effect value");
        assert_eq!(
            value, 0,
            "retirement inverts acknowledged runs newest first"
        );
        assert_eq!(
            derived::all_changesets(&mut connection.db).expect("marks"),
            Vec::<Vec<u8>>::new(),
        );
    }

    #[test]
    #[cfg(feature = "device-identity")]
    fn number_retirement_inverts_acknowledged_derived_rows() {
        let mut connection = acknowledged_derived_writer();
        connection.track_relay_notices();
        connection
            .retire_number(WriterRef::Number(7))
            .expect("retire");
        assert_retired_derived_rows(&mut connection);
        assert_eq!(
            connection.take_relay_notices(),
            vec![
                RelayNotice::ProvisionalDropped {
                    tables: std::iter::once("effect".to_owned()).collect(),
                },
                RelayNotice::WritesSettled {
                    writer: WriterRef::Number(7),
                    through_seq: 2,
                    kind: SettlementKind::End,
                },
            ]
        );
    }

    #[test]
    fn carried_writer_retirement_inverts_acknowledged_derived_rows() {
        let mut connection = acknowledged_derived_writer();
        connection
            .carry_matching(
                &[WriterRef::Number(7)],
                &WriterRef::Number(8),
                Carry::Named,
                |_| true,
            )
            .expect("carry");
        assert_retired_derived_rows(&mut connection);
    }

    /// Damages the changeset of every derived entry.
    const BAD_CAPTURE: &str = "UPDATE _connetto_derived SET changeset = x'00'";
    /// Tags the newest derived entry of each writer with a key no query can read.
    const BAD_TAG: &str = "INSERT INTO _connetto_overlay_tags (tbl, key, writer, seq) \
         SELECT 'effect', 'bad(', writer, max(seq) FROM _connetto_derived GROUP BY writer";

    /// A server patch writing the `effect` row the derived writes change.
    fn effect_patch() -> holdings::ParsedPatch {
        let table = TableSchema::new("effect".to_owned(), 2, vec![1, 0]);
        let update =
            sqlite_diff_rs::Update::<_, sqlite_diff_rs::PatchsetFormat, String, Vec<u8>>::from(
                table,
            )
            .set(0, Value::Integer(1))
            .expect("the key")
            .set(1, Value::Integer(9))
            .expect("the value");
        sqlite_diff_rs::DiffOps::update(sqlite_diff_rs::PatchSet::new(), update).into()
    }

    fn effect_value(connection: &mut ConnettoConnection<FakeTransport>) -> i64 {
        diesel::select(diesel::dsl::sql::<diesel::sql_types::BigInt>(
            "(SELECT value FROM effect WHERE id = 1)",
        ))
        .get_result(&mut connection.db)
        .expect("effect value")
    }

    #[test]
    #[cfg(feature = "device-identity")]
    fn a_drop_that_cannot_read_its_provisional_rows_changes_nothing() {
        type Drop = fn(&mut ConnettoConnection<FakeTransport>) -> Result<(), ClientError>;
        let writer = WriterRef::Number(7);
        let drops: [(&str, Drop); 4] = [
            ("retire", |connection| {
                connection.retire_number(WriterRef::Number(7))
            }),
            ("carry", |connection| {
                connection.carry_matching(
                    &[WriterRef::Number(7)],
                    &WriterRef::Number(8),
                    Carry::Named,
                    |_| true,
                )
            }),
            ("mark", |connection| {
                connection.drop_derived_through(WriterRef::Number(7), 2)
            }),
            ("patch", |connection| {
                let tracked = connection.relay_notices.is_some();
                let settling = HashMap::from([(WriterRef::Number(7), 2)]);
                let patch = effect_patch();
                let config = &connection.config;
                store_transaction(&mut connection.db, config, |db| {
                    settle_patched_rows(db, config, &settling, &patch, None, tracked).map(drop)
                })
            }),
        ];
        for (damage, tracked) in [
            (BAD_CAPTURE, true),
            (BAD_CAPTURE, false),
            (BAD_TAG, true),
            ("DROP TABLE _connetto_overlay_tags", true),
            ("DROP TABLE _connetto_derived", true),
        ] {
            for (name, run) in drops {
                // The patch writes no shared table, so it reads no overlay tag.
                if name == "patch"
                    && ![BAD_CAPTURE, "DROP TABLE _connetto_derived"].contains(&damage)
                {
                    continue;
                }
                let mut connection = acknowledged_derived_writer();
                if tracked {
                    connection.track_relay_notices();
                }
                connection.batch_execute(damage).expect("damage the store");
                assert!(run(&mut connection).is_err(), "{name} after {damage}");
                assert_eq!(effect_value(&mut connection), 2, "{name} after {damage}");
                assert!(connection.writers.contains_key(&writer));
                assert_eq!(connection.take_relay_notices(), Vec::new());
            }
        }
    }

    #[test]
    fn a_refusal_that_cannot_read_its_provisional_rows_changes_nothing() {
        let mut connection = acknowledged_derived_writer();
        connection.track_relay_notices();
        connection
            .batch_execute("INSERT INTO source VALUES (3)")
            .expect("third write");
        let sequence = connection.queue_outbox().expect("queue").expect("entry");
        connection.batch_execute(BAD_TAG).expect("damage the store");
        let refused = PriorRefusal::Rejected(MutationRejectReason::Unauthorized);
        connection
            .rollback(WriterRef::Number(7), sequence, &refused)
            .expect_err("the overlay tag names no readable row");
        assert_eq!(effect_value(&mut connection), 3);
        assert_eq!(connection.take_relay_notices(), Vec::new());
    }

    #[test]
    fn a_store_that_cannot_be_read_is_not_reported_as_settled() {
        for table in [
            "_connetto_outbox",
            "_connetto_derived",
            "_connetto_overlay_tags",
        ] {
            let mut connection = acknowledged_derived_writer();
            connection
                .batch_execute(&format!(
                    "DELETE FROM _connetto_derived; DROP TABLE {table}"
                ))
                .expect("damage the store");
            assert!(connection.holds_unsettled().is_err(), "without {table}");
        }
    }

    #[test]
    fn derived_high_water_is_persisted_and_older_marks_are_noops() {
        let mut connection = acknowledged_derived_writer();
        assert_eq!(load_writer_queues(&mut connection.db).expect("reload").1, 3);
        let writer = WriterRef::Number(7);
        connection.drop_derived_through(writer, 2).expect("drop");
        assert_retired_derived_rows(&mut connection);
        assert_eq!(
            derived::dropped_mark(&mut connection.db, &writer_id(&writer)).unwrap(),
            2
        );
        connection
            .drop_derived_through(writer, 1)
            .expect("older mark");
        connection
            .drop_derived_through(writer, 2)
            .expect("duplicate mark");
        assert_eq!(
            derived::dropped_mark(&mut connection.db, &writer_id(&writer)).unwrap(),
            2
        );
        assert_retired_derived_rows(&mut connection);
    }

    #[test]
    fn sequential_marks_compose_overlapping_derived_updates() {
        let mut connection = acknowledged_derived_writer();
        connection
            .drop_derived_through(WriterRef::Number(7), 1)
            .expect("first mark");
        connection
            .drop_derived_through(WriterRef::Number(7), 2)
            .expect("second mark");
        assert_retired_derived_rows(&mut connection);
    }

    #[test]
    fn composed_derived_inverse_preserves_an_intervening_echo() {
        let mut connection = acknowledged_derived_writer();
        connection
            .drop_derived_through(WriterRef::Number(7), 1)
            .expect("first mark");
        {
            let _exemption = ExemptWrites::raise(&connection.write_flags);
            connection
                .db
                .batch_execute("UPDATE effect SET value = 1 WHERE id = 1")
                .unwrap();
        }
        connection
            .drop_derived_through(WriterRef::Number(7), 2)
            .expect("second mark");
        let value: i64 = diesel::select(diesel::dsl::sql::<diesel::sql_types::BigInt>(
            "(SELECT value FROM effect WHERE id = 1)",
        ))
        .get_result(&mut connection.db)
        .unwrap();
        assert_eq!(value, 1);
    }

    #[test]
    fn writer_id_round_trips_through_writer_from_id() {
        let device = [0xab; 32];
        let spelled = writer_id(&WriterRef::Device(device));
        assert_eq!(spelled, format!("device:{}", "ab".repeat(32)));
        assert_eq!(writer_from_id(&spelled), Some(WriterRef::Device(device)));
        assert_eq!(
            writer_from_id(&writer_id(&WriterRef::Number(7))),
            Some(WriterRef::Number(7))
        );
    }

    #[test]
    fn writer_from_id_refuses_ids_it_cannot_parse() {
        assert_eq!(writer_from_id("garbage"), None);
        assert_eq!(writer_from_id("number:x"), None);
        assert_eq!(writer_from_id("device:ab"), None);
        let bad = format!("device:{}", "a".repeat(63));
        assert_eq!(writer_from_id(&bad), None);
        let bad = format!("device:g{}", "a".repeat(63));
        assert_eq!(writer_from_id(&bad), None);
    }

    #[test]
    fn tables_read_names_tables_through_views_and_leaves_temp_out() {
        let config = ClientConfig::new("tables-read");
        let mut conn =
            ConnettoConnection::<FakeTransport>::open(&Replica::in_memory(), DDL, &config, None)
                .expect("open in-memory replica");
        conn.db
            .batch_execute("CREATE VIEW v AS SELECT id FROM t; CREATE TEMP TABLE scratch (x)")
            .expect("declare the view and the temp table");
        let only_t = HashSet::from(["t".to_owned()]);
        assert_eq!(
            conn.tables_read("SELECT count(*) FROM t", 0)
                .expect("count"),
            only_t
        );
        assert_eq!(
            conn.tables_read("SELECT * FROM v", 0).expect("view"),
            only_t
        );
        assert_eq!(
            conn.tables_read("SELECT count(*) FROM scratch", 0)
                .expect("temp"),
            HashSet::new()
        );
    }

    #[test]
    fn subscription_tables_leave_out_relations_read_only_through_views() {
        let config = ClientConfig::new("subscription-tables");
        let mut conn = ConnettoConnection::<FakeTransport>::open(
            &Replica::in_memory(),
            "CREATE TABLE t (id INTEGER PRIMARY KEY, a);
             CREATE TABLE u (id INTEGER PRIMARY KEY, b)",
            &config,
            None,
        )
        .expect("open in-memory replica");
        conn.db
            .batch_execute(
                "CREATE VIEW v AS SELECT id, a FROM t;
                 CREATE VIEW w AS SELECT t.id, count(*) n FROM t JOIN u ON u.id = t.id GROUP BY t.id;
                 CREATE VIEW vv AS SELECT * FROM v;
                 CREATE VIEW vu AS SELECT u.id, u.b FROM u WHERE EXISTS (SELECT 1 FROM v WHERE v.id = u.id)",
            )
            .expect("declare the views");
        for (sql, named) in [
            ("SELECT count(*) FROM t", &["t"][..]),
            ("SELECT * FROM v", &["v"]),
            ("SELECT * FROM u JOIN v ON v.id = u.id", &["u", "v"]),
            (
                "WITH x AS (SELECT id FROM t) SELECT * FROM u JOIN x USING (id)",
                &["t", "u"],
            ),
            (
                "WITH x AS MATERIALIZED (SELECT id FROM t) SELECT * FROM u JOIN x USING (id)",
                &["t", "u"],
            ),
            (
                "SELECT * FROM u WHERE id IN (SELECT id FROM v)",
                &["u", "v"],
            ),
            (
                "SELECT * FROM u WHERE EXISTS (SELECT 1 FROM v WHERE v.id = u.id)",
                &["u", "v"],
            ),
            // A view read for no column is no read SQLite reports, and its
            // table counts as read through it.
            ("SELECT *, (SELECT count(*) FROM v) FROM u", &["u"]),
            ("SELECT * FROM u JOIN w USING (id)", &["u", "w"]),
            ("SELECT * FROM vv", &["vv"]),
            ("SELECT * FROM vu", &["vu"]),
            ("SELECT * FROM u WHERE id = ? AND b = ?", &["u"]),
            (
                "SELECT * FROM u WHERE id IN (SELECT id FROM vv)",
                &["u", "vv"],
            ),
            ("SELECT * FROM t JOIN v USING (id)", &["t", "v"]),
            // `t`, named only by `count(*)` and read through `v` too, counts
            // as read through the view, so it is subscribed whole.
            ("SELECT count(*) FROM t WHERE EXISTS (SELECT 1 FROM v)", &[]),
            ("SELECT * FROM (SELECT id FROM t) sub", &["t"]),
            ("SELECT * FROM u UNION ALL SELECT id, a FROM v", &["u", "v"]),
            ("SELECT `T`.`id` FROM `T` WHERE (`T`.`a` > ?)", &["t"]),
            (
                "SELECT * FROM t WHERE a IN (SELECT b FROM u WHERE id = ?)",
                &["t", "u"],
            ),
        ] {
            let named: HashSet<String> = named.iter().map(|table| (*table).to_owned()).collect();
            let binds = vec![SqliteValue::Integer(1); sql.matches('?').count()];
            assert_eq!(
                conn.subscription_tables(&SubscriptionSpec::new(sql).with_binds(binds))
                    .expect("prepare the query"),
                named,
                "{sql}"
            );
        }
        assert!(
            conn.tables_read("SELECT count(*) FROM t WHERE EXISTS (SELECT 1 FROM v)", 0)
                .expect("prepare the query")
                .contains("t"),
            "the table left out of the named ones is still read"
        );
    }

    #[test]
    fn in_memory_replica_is_always_ephemeral() {
        // Even when the config explicitly asks for Verified, an in-memory
        // replica reports Ephemeral: nothing durable is ever written.
        let config = ClientConfig::new("custody-test").with_custody(Custody::Verified);
        let conn =
            ConnettoConnection::<FakeTransport>::open(&Replica::in_memory(), DDL, &config, None)
                .expect("open in-memory replica");
        assert_eq!(conn.custody(), Custody::Ephemeral);
    }

    #[test]
    fn durable_replica_reports_configured_custody_and_respects_set_custody() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("custody.db");
        let path_str = path.to_str().expect("path is utf-8");
        let key = ReplicaKey::from_bytes([0x42; ReplicaKey::LEN]);
        let replica = Replica::encrypted_file(path_str, Some(key)).expect("replica");
        let config =
            ClientConfig::new("custody-test").with_custody(Custody::Unverified(NoGate::Offerable));
        let mut conn = ConnettoConnection::<FakeTransport>::open(&replica, DDL, &config, None)
            .expect("open durable replica");
        assert_eq!(conn.custody(), Custody::Unverified(NoGate::Offerable));
        conn.set_custody(Custody::Verified);
        assert_eq!(conn.custody(), Custody::Verified);
    }

    #[test]
    fn a_replica_path_sqlite_cannot_open_is_a_connect_error() {
        let dir = tempfile::tempdir().expect("temp dir");
        let key = ReplicaKey::from_bytes([0x42; ReplicaKey::LEN]);
        let replica = Replica::encrypted_file(dir.path().to_str().expect("utf-8"), Some(key))
            .expect("replica");
        let config = ClientConfig::new("unopenable-test");
        let opened = ConnettoConnection::<FakeTransport>::open(&replica, DDL, &config, None);
        assert!(matches!(opened, Err(ClientError::Connect(_))));
    }

    /// A first boot whose schema fails partway leaves none of its earlier tables in the file.
    #[test]
    fn a_schema_failing_partway_leaves_no_table_behind() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("partial.db");
        let path_str = path.to_str().expect("path is utf-8");
        let key = || ReplicaKey::from_bytes([0x42; ReplicaKey::LEN]);
        let replica = Replica::encrypted_file(path_str, Some(key())).expect("replica");
        let failing = "CREATE TABLE first (id INTEGER PRIMARY KEY);
             CREATE TABLE first (id INTEGER PRIMARY KEY);";
        let config = ClientConfig::new("partial-test");
        assert!(
            ConnettoConnection::<FakeTransport>::open(&replica, failing, &config, None).is_err(),
            "a schema naming one table twice fails the open"
        );
        let mut db = SqliteConnection::establish(path_str).expect("reopen the file");
        cipher::unlock(&mut db, &key()).expect("unlock");
        let left = sqlite_catalog::table
            .filter(sqlite_catalog::name.eq("first"))
            .count()
            .get_result::<i64>(&mut db)
            .expect("read the catalogue");
        assert_eq!(
            left, 0,
            "the first statement was rolled back with the second"
        );
    }

    /// A resent write the server refuses settles the deferral, so the next outage starts its resend from the first wait.
    #[tokio::test]
    async fn a_settled_resend_restarts_the_next_deferral_from_the_first_wait() {
        let config = ClientConfig::new("resend-test");
        let mut conn =
            ConnettoConnection::<FakeTransport>::open(&Replica::in_memory(), DDL, &config, None)
                .expect("open in-memory replica");
        conn.attach(FakeTransport::accepting())
            .await
            .expect("attach");
        let writer = conn
            .bound_writer
            .expect("the handshake bound the issued number");
        conn.db
            .batch_execute("INSERT INTO t (id) VALUES (1)")
            .expect("local write");
        let built = outbox::build(&mut conn.db, &conn.config.shared_tables)
            .expect("read the outbox")
            .expect("the write is recorded");
        let first = conn
            .append_entry(
                &writer,
                &built.changeset,
                LocalEffects {
                    derived: &built.marked,
                    overlay: &[],
                    local_changeset: built.local_changeset.as_deref(),
                },
                None,
                None,
                Some(built.through),
            )
            .expect("queue the write");
        conn.db
            .batch_execute("INSERT INTO t (id) VALUES (2)")
            .expect("second local write");
        let built = outbox::build(&mut conn.db, &conn.config.shared_tables)
            .expect("read the outbox")
            .expect("the second write is recorded");
        let second = conn
            .append_entry(
                &writer,
                &built.changeset,
                LocalEffects {
                    derived: &built.marked,
                    overlay: &[],
                    local_changeset: built.local_changeset.as_deref(),
                },
                None,
                None,
                Some(built.through),
            )
            .expect("queue the second write");
        // A deferral whose writes went out again after its schedule had grown.
        let mut episode = RESEND_POLICY.start();
        for _ in 0..6 {
            let _ = episode.next_wait();
        }
        conn.resend = Resend::Resent { episode };

        let _ = conn
            .handle_control(ControlMessage::MutationReject(MutationReject {
                client_seq: first,
                reason: MutationRejectReason::Unauthorized,
            }))
            .await
            .expect("the refusal settles");
        let _ = conn
            .handle_control(ControlMessage::MutationReject(MutationReject {
                client_seq: second,
                reason: MutationRejectReason::Indeterminate,
            }))
            .await
            .expect("the next outage defers");
        let wait = conn.resend_timer().expect("a resend is armed").wait();
        assert!(
            wait <= RESEND_POLICY.initial_backoff(),
            "the new deferral starts from the first wait"
        );
    }

    /// A write under the unrecorded switch stays out of the outbox while the
    /// write exemption stays down, so the policy guards still judge it, and
    /// the next write after the switch drops is recorded again.
    #[test]
    fn an_unrecorded_write_is_judged_and_kept_out_of_the_outbox() {
        let config = ClientConfig::new("unrecorded-test");
        let mut conn =
            ConnettoConnection::<FakeTransport>::open(&Replica::in_memory(), DDL, &config, None)
                .expect("open in-memory replica");
        {
            let _unrecorded = UnrecordedWrites::raise(&conn.write_flags);
            let exempt: bool = diesel::select(diesel::dsl::sql::<diesel::sql_types::Bool>(
                &format!("{}()", connetto_core::WRITE_EXEMPTION_FUNCTION),
            ))
            .get_result(&mut conn.db)
            .expect("read the exemption");
            assert!(!exempt, "the policy guards still judge the write");
            conn.db
                .batch_execute("INSERT INTO t (id) VALUES (1)")
                .expect("a peer's row");
        }
        assert!(
            outbox::build(&mut conn.db, &conn.config.shared_tables)
                .expect("read the outbox")
                .is_none(),
            "nothing was recorded"
        );
        conn.db
            .batch_execute("INSERT INTO t (id) VALUES (2)")
            .expect("an application write");
        assert!(
            outbox::build(&mut conn.db, &conn.config.shared_tables)
                .expect("read the outbox")
                .is_some(),
            "recording is back once the switch drops"
        );
    }

    /// The clause an unpushed write's key is spared under selects exactly
    /// the row written, whatever storage class the key holds, a `NULL` key
    /// SQLite admits outside an `INTEGER PRIMARY KEY` included.
    #[test]
    fn a_spare_clause_selects_the_row_its_key_names() {
        let ddl = "CREATE TABLE notes (k PRIMARY KEY, body TEXT)";
        let config = ClientConfig::new("spare-test");
        let mut conn =
            ConnettoConnection::<FakeTransport>::open(&Replica::in_memory(), ddl, &config, None)
                .expect("open in-memory replica");
        conn.db
            .batch_execute(
                "INSERT INTO notes VALUES (NULL, 'null'), (7, 'integer'), (0.1, 'real'), \
                 ('it''s', 'text'), (x'00ff', 'blob')",
            )
            .expect("one row per storage class");
        let clauses = outbox::spare_clauses(&mut conn.db, &conn.config.shared_tables)
            .expect("read the outbox")
            .remove("notes")
            .expect("the writes are spared");
        let mut bodies = Vec::new();
        for clause in &clauses {
            let matched: Vec<String> = notes_matching(&mut conn.db, clause);
            assert_eq!(matched.len(), 1, "{clause} selects one row: {matched:?}");
            bodies.extend(matched);
        }
        bodies.sort();
        assert_eq!(bodies, ["blob", "integer", "null", "real", "text"]);
    }

    /// The bodies of the `notes` rows `clause` selects.
    fn notes_matching(db: &mut SqliteConnection, clause: &str) -> Vec<String> {
        #[derive(diesel::QueryableByName)]
        struct Body {
            #[diesel(sql_type = diesel::sql_types::Text)]
            body: String,
        }
        diesel::sql_query(format!("SELECT body FROM notes WHERE {clause}"))
            .load::<Body>(db)
            .expect("run the clause")
            .into_iter()
            .map(|row| row.body)
            .collect()
    }

    /// A write to a connetto table never becomes an upload, and the application writes beside it still do.
    #[tokio::test]
    async fn connetto_tables_are_never_captured() {
        let mut config = ClientConfig::new("capture-test");
        config.shared_layout = Some(Arc::new(connetto_core::schema::SharedLayout::new(
            "CREATE TABLE t (id INTEGER PRIMARY KEY); \
                 CREATE TABLE connetto_shared.albums (id INTEGER PRIMARY KEY)",
            "",
            "",
            "",
        )));
        config.shared_tables = HashSet::from(["albums".to_owned()]);
        let mut conn =
            ConnettoConnection::<FakeTransport>::open(&Replica::in_memory(), DDL, &config, None)
                .expect("open in-memory replica");
        conn.db
            .batch_execute(
                "CREATE TABLE _connetto_content_outbox (file_id BLOB PRIMARY KEY); \
                 CREATE TABLE connetto_shared._connetto_content_outbox (file_id BLOB PRIMARY KEY)",
            )
            .expect("bookkeeping tables");
        for (main_id, shared_id) in [(1, 2), (3, 4)] {
            conn.db
                .batch_execute(&format!(
                    "INSERT INTO _connetto_content_outbox (file_id) VALUES (x'0{main_id}'); \
                     INSERT INTO connetto_shared._connetto_content_outbox (file_id) VALUES (x'0{shared_id}')"
                ))
                .expect("bookkeeping writes");
            assert_eq!(
                conn.push().await.expect("push"),
                None,
                "bookkeeping uploads nothing before or after a push"
            );
            conn.db
                .batch_execute(&format!(
                    "INSERT INTO t (id) VALUES ({main_id}); \
                     INSERT INTO connetto_shared.albums (id) VALUES ({shared_id})"
                ))
                .expect("application writes");
            let rows = affected_rows(
                &outbox::build(&mut conn.db, &conn.config.shared_tables)
                    .expect("read the outbox")
                    .expect("the application writes are recorded")
                    .changeset,
                conn.policy_tables(),
            )
            .expect("decode the upload");
            assert_eq!(
                rows,
                vec![
                    AffectedRow {
                        table: "t".to_owned(),
                        key: vec![KeyValue::Int(main_id)],
                    },
                    AffectedRow {
                        table: "albums".to_owned(),
                        key: vec![KeyValue::Int(shared_id)],
                    },
                ],
                "both stores record exactly their application rows"
            );
            assert!(
                conn.push().await.expect("push").is_some(),
                "the application writes upload"
            );
        }
    }

    /// A device with a device-private tier, for the two refusals an honest
    /// export of the same build cannot produce.
    fn tiered_connection(dir: &tempfile::TempDir) -> ConnettoConnection<FakeTransport> {
        let replica_path = dir.path().join("replica.db");
        let replica = Replica::encrypted_file(
            replica_path.to_str().expect("path is utf-8"),
            Some(ReplicaKey::from_bytes([0x11; ReplicaKey::LEN])),
        )
        .expect("replica")
        .with_tier("CREATE TABLE drafts (id INTEGER PRIMARY KEY, body TEXT)");
        ConnettoConnection::<FakeTransport>::open(
            &replica,
            DDL,
            &ClientConfig::new("refusal-test"),
            None,
        )
        .expect("open replica")
    }

    /// An archive naming a table this build does not have is refused.
    ///
    /// It cannot arrive from an honest export of the same build, because the
    /// schema fingerprint would differ first, so the archive is built here.
    /// The check stays because the file is not authenticated and SQLite skips
    /// an absent table in silence rather than reporting it.
    #[test]
    fn an_archive_naming_an_unknown_table_is_refused() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut conn = tiered_connection(&dir);
        let fingerprint = conn.schema_fingerprint().expect("fingerprint");
        let rows = {
            // A record naming a table that exists nowhere, built the way the
            // export builds one.
            let mut other = SqliteConnection::establish(":memory:").expect("scratch");
            install_helper_tables(&mut other, &[]).expect("helper inventory");
            other
                .batch_execute(
                    "CREATE TABLE ghosts (id INTEGER PRIMARY KEY, body TEXT);
                     INSERT INTO ghosts (id, body) VALUES (1, 'boo');",
                )
                .expect("scratch schema");
            export_rows(&mut other, "main", None, &HashSet::new(), &HashSet::new()).expect("record")
        };
        let bytes = archive_bytes(&archive::Archive {
            scope: ExportScope::Unsynced,
            fingerprint,
            major: conn.schema_major(),
            account: None,
            synced_rows: None,
            local_rows: Some(rows),
            pending: Vec::new(),
            derived_marks: Vec::new(),
            held_overlays: Vec::new(),
            peer_entries: Vec::new(),
            peer_cursors: Vec::new(),
            attachments: &[],
        });
        match conn.import_local_data(std::io::Cursor::new(&bytes)) {
            Err(ClientError::Import(message)) => {
                assert!(
                    message.contains("ghosts"),
                    "the refusal names it: {message}"
                );
            }
            other => panic!("expected a refusal, got {}", other.is_ok()),
        }
    }

    /// One archive in a buffer, for the refusal cases that build a file by hand.
    fn archive_bytes(archive: &archive::Archive<'_>) -> Vec<u8> {
        archive::start(Vec::new(), archive)
            .expect("start archive")
            .finish()
            .expect("finish archive")
    }

    /// The faults that name a build the peer can never attach under are
    /// terminal; the rest are not.
    #[test]
    fn a_build_mismatch_fault_is_terminal_and_the_rest_is_not() {
        let terminal = [
            ClientError::UpdateRequired {
                client: None,
                server: Major::new(2).expect("two is a major"),
            },
            ClientError::ServerBehind {
                client: Major::new(3).expect("three is a major"),
                server: Major::new(2).expect("two is a major"),
            },
            ClientError::SchemaOutdated {
                client: None,
                server: SchemaVersion::from_hash(vec![0xAA; 24]),
            },
            ClientError::Refused {
                reason: FatalErrorReason::MajorMismatch {
                    server: Major::new(2).expect("two is a major"),
                    client: None,
                },
            },
        ];
        for fault in &terminal {
            assert!(fault.is_build_mismatch(), "{fault:?}");
        }
        let non_terminal = [
            ClientError::Refused {
                reason: FatalErrorReason::RateLimited { retry_after_ms: 10 },
            },
            ClientError::Locked,
        ];
        for fault in &non_terminal {
            assert!(!fault.is_build_mismatch(), "{fault:?}");
        }
    }

    /// The major the build declares is read back, so a relay hub can hold its
    /// tabs to it.
    #[test]
    fn the_connection_reports_the_major_its_config_declares() {
        let major = Major::new(3).expect("three is a major");
        let config = ClientConfig::new("major-test").with_schema_major(Some(major));
        let conn =
            ConnettoConnection::<FakeTransport>::open(&Replica::in_memory(), DDL, &config, None)
                .expect("open in-memory replica");
        assert_eq!(conn.schema_major(), Some(major));

        let config = ClientConfig::new("major-test");
        let conn =
            ConnettoConnection::<FakeTransport>::open(&Replica::in_memory(), DDL, &config, None)
                .expect("open in-memory replica");
        assert_eq!(conn.schema_major(), None);
    }

    /// One tier `user_version` reading, which no `table!` can name.
    #[derive(diesel::QueryableByName)]
    struct TierMajor {
        /// The major the tier records.
        #[diesel(sql_type = diesel::sql_types::Integer)]
        user_version: i32,
    }

    /// A replica that never recorded a major still attaches the tier file beside it, and a build
    /// carrying no tier plan leaves the tier as it found it.
    #[test]
    fn an_unrecorded_replica_attaches_a_surviving_tier_without_a_plan() {
        let dir = tempfile::tempdir().expect("temp dir");
        let replica_path = dir.path().join("replica.db");
        let key_bytes = [0x11; ReplicaKey::LEN];
        {
            let replica = Replica::encrypted_file(
                replica_path.to_str().expect("path is utf-8"),
                Some(ReplicaKey::from_bytes(key_bytes)),
            )
            .expect("replica")
            .with_tier("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)");
            let mut first = ConnettoConnection::<FakeTransport>::open(
                &replica,
                DDL,
                &ClientConfig::new("unrecorded-tier"),
                None,
            )
            .expect("first boot");
            first
                .db
                .batch_execute("INSERT INTO notes (id, body) VALUES (7, 'kept')")
                .expect("tier row");
        }
        let replica = Replica::encrypted_file(
            replica_path.to_str().expect("path is utf-8"),
            Some(ReplicaKey::from_bytes(key_bytes)),
        )
        .expect("replica")
        .with_existing_tier();
        let mut conn = ConnettoConnection::<FakeTransport>::open_existing(
            &replica,
            DDL,
            &ClientConfig::new("unrecorded-tier"),
            None,
        )
        .expect("open the unrecorded replica");
        assert!(
            conn.local_tables.contains("notes"),
            "the surviving tier is attached, not truncated"
        );
        // A vendor pragma, which the typed DSL cannot express.
        let version = diesel::sql_query("PRAGMA connetto_local.user_version")
            .get_result::<TierMajor>(&mut conn.db)
            .expect("read the tier's major");
        assert_eq!(
            version.user_version, 0,
            "a build without a tier plan stamps nothing"
        );
    }

    /// A tier created with no DDL and no plan rests empty and unstamped beside the replica.
    #[test]
    fn a_create_tier_without_ddl_and_without_a_plan_rests_empty() {
        let dir = tempfile::tempdir().expect("temp dir");
        let replica_path = dir.path().join("replica.db");
        let replica = Replica::encrypted_file(
            replica_path.to_str().expect("path is utf-8"),
            Some(ReplicaKey::from_bytes([0x11; ReplicaKey::LEN])),
        )
        .expect("replica");
        let mut conn = ConnettoConnection::<FakeTransport>::open(
            &replica,
            DDL,
            &ClientConfig::new("empty-tier"),
            None,
        )
        .expect("open the replica");
        conn.create_tier(
            dir.path().join("replica.db-tier").to_str().expect("utf-8"),
            None,
            replica.key(),
        )
        .expect("create the tier");
        // A vendor pragma, which the typed DSL cannot express.
        let version = diesel::sql_query("PRAGMA connetto_local.user_version")
            .get_result::<TierMajor>(&mut conn.db)
            .expect("read the tier's major");
        assert_eq!(version.user_version, 0, "a planless create stamps nothing");
    }

    /// A device-writer connection whose key `[7; 32]` queued three writes and
    /// settled the first two, built with `tuning`.
    #[cfg(feature = "device-identity")]
    async fn device_settled_two_of_three(
        tuning: SyncTuning,
    ) -> (ConnettoConnection<FakeTransport>, [u8; 32], WriterRef) {
        let mut config = ClientConfig::new("rebase-test");
        config.tuning = tuning;
        let mut conn =
            ConnettoConnection::<FakeTransport>::open(&Replica::in_memory(), DDL, &config, None)
                .expect("open in-memory replica");
        let key = [7; 32];
        let device = WriterRef::Device(key);
        for id in 1..=3 {
            conn.db
                .batch_execute(&format!("INSERT INTO t (id) VALUES ({id})"))
                .expect("local write");
            let built = outbox::build(&mut conn.db, &conn.config.shared_tables)
                .expect("read the outbox")
                .expect("the write is recorded");
            conn.append_entry(
                &device,
                &built.changeset,
                LocalEffects {
                    derived: &built.marked,
                    overlay: &[],
                    local_changeset: built.local_changeset.as_deref(),
                },
                None,
                None,
                Some(built.through),
            )
            .expect("queue the write");
        }
        conn.bound_writer = Some(device);
        for client_seq in [1, 2] {
            let _ = conn
                .handle_control(ControlMessage::MutationApplied(
                    connetto_core::messages::MutationApplied { client_seq },
                ))
                .await
                .expect("the write settles");
        }
        conn.bound_writer = None;
        (conn, key, device)
    }

    /// R78 decision 17's device row: a `Bound` below the settled prefix whose
    /// run the replica retains binds the key and arms that run's re-send.
    #[cfg(feature = "device-identity")]
    #[tokio::test]
    async fn a_bind_below_a_retained_run_binds_the_key_and_arms_the_resend() {
        let (mut conn, key, device) = device_settled_two_of_three(SyncTuning::default()).await;
        conn.answer_bind(
            key,
            "below".to_owned(),
            WriterOutcome::Bound { frontier: 1 },
        )
        .await
        .expect("the bind is answered");
        assert_eq!(conn.bound_writer, Some(device), "the key binds");
        assert!(!conn.retired_keys.contains(&key), "the key stays");
        let armed: Vec<u64> = conn
            .restore
            .as_ref()
            .map(|restore| restore.entries.keys().copied().collect())
            .unwrap_or_default();
        assert_eq!(armed, vec![2], "the run past the frontier is armed");
    }

    /// R78 decision 17 on R77 decision 9: a device's entry applied before the
    /// restore and refused by the restored server enters the retraction log
    /// peers read, and keeps the refusal for a later restore.
    #[cfg(all(feature = "device-identity", feature = "peer"))]
    #[tokio::test]
    async fn a_device_entry_refused_after_a_restore_enters_the_retraction_log() {
        let (mut conn, key, device) = device_settled_two_of_three(SyncTuning::default()).await;
        conn.answer_bind(
            key,
            "below".to_owned(),
            WriterOutcome::Bound { frontier: 1 },
        )
        .await
        .expect("the bind is answered");
        let event = conn
            .handle_control(ControlMessage::MutationReject(
                connetto_core::messages::MutationReject {
                    client_seq: 2,
                    reason: MutationRejectReason::Unauthorized,
                },
            ))
            .await
            .expect("the answer settles");
        let refused = PriorRefusal::Rejected(MutationRejectReason::Unauthorized);
        assert_eq!(
            event,
            Some(ClientEvent::WriteRestored {
                writer: device,
                client_seq: 2,
                refused: Some(refused.clone()),
            })
        );
        let logged: Vec<i64> = author::_connetto_retraction::table
            .filter(author::_connetto_retraction::writer.eq(writer_id(&device)))
            .select(author::_connetto_retraction::seq)
            .load(&mut conn.db)
            .expect("read the retraction log");
        assert_eq!(logged, vec![2], "peers learn the refusal");
        let run = acked::run(&mut conn.db, &device, 2, 2)
            .expect("read the retained entry")
            .expect("the entry stays retained");
        assert_eq!(
            run[0].1.refused,
            Some(refused),
            "a later restore declares it"
        );
    }

    /// Decision 21's device rows, with no retained run: a `Bound` whose
    /// frontier stands at what the replica saw settled keeps the device, and
    /// one below it can only come from a restore, so the key is retired and
    /// its queue moves to a number without naming the key.
    #[cfg(feature = "device-identity")]
    #[tokio::test]
    async fn a_bind_below_the_settled_prefix_without_a_retained_run_retires_the_key() {
        let (mut conn, key, device) =
            device_settled_two_of_three(SyncTuning::default().with_acked_retention(Duration::ZERO))
                .await;
        conn.answer_bind(
            key,
            "at-prefix".to_owned(),
            WriterOutcome::Bound { frontier: 2 },
        )
        .await
        .expect("the bind is answered");
        assert_eq!(
            conn.bound_writer,
            Some(device),
            "a frontier at the settled prefix binds the key"
        );
        conn.bound_writer = None;

        conn.answer_bind(
            key,
            "below".to_owned(),
            WriterOutcome::Bound { frontier: 1 },
        )
        .await
        .expect("the bind is answered");
        assert!(
            conn.retired_keys.contains(&key),
            "the rewound key is retired"
        );
        assert_eq!(conn.bound_writer, None, "the rewound key never binds");
        assert_eq!(
            conn.unsynced(),
            vec![UnsyncedWrite {
                writer: unissued(),
                seq: 1,
                major: None,
            }],
            "the key's queue waits for a fresh number"
        );
        assert_eq!(
            conn.writers[&unissued()].pending[&1].provenance,
            None,
            "nothing past the restored frontier is named"
        );
    }

    /// Decision 53's device row: the same retirement owes the old writer a
    /// server retirement, durable in the replica and queued to send.
    #[cfg(feature = "device-identity")]
    #[tokio::test]
    async fn a_rewound_device_retirement_owes_the_writers_retirement() {
        let (mut conn, key, device) =
            device_settled_two_of_three(SyncTuning::default().with_acked_retention(Duration::ZERO))
                .await;
        conn.answer_bind(
            key,
            "below".to_owned(),
            WriterOutcome::Bound { frontier: 1 },
        )
        .await
        .expect("the bind is answered");
        let owed: Vec<String> = _connetto_retire::table
            .select(_connetto_retire::writer)
            .load(&mut conn.db)
            .expect("read the owed retirements");
        assert_eq!(
            owed,
            vec![writer_id(&device)],
            "the old writer owes a retirement, durable for a restart"
        );
        assert!(
            conn.writer_tasks.iter().any(|task| {
                matches!(
                    &task.kind,
                    WriterTaskKind::Retire(writer, secret)
                        if *writer == device && secret.is_none()
                )
            }),
            "the retirement is queued to go up"
        );
    }

    /// A held key whose expiry second the wall clock has reached is checked
    /// again later rather than handed to a driver as a deadline already
    /// passed. The replica's clock can still read the second before, so the
    /// key outlives the check, and a driver that already woke on that deadline
    /// would wait on it for ever.
    #[test]
    fn a_held_key_at_its_expiry_second_is_checked_again_later() {
        use crate::away::Clock as _;

        let mut conn = ConnettoConnection::<FakeTransport>::open(
            &Replica::in_memory(),
            DDL,
            &ClientConfig::new("expiry-recheck"),
            None,
        )
        .expect("open replica");
        let reached = crate::away::SystemClock.wall().as_secs();
        conn.share_key_expiry = Some(i64::try_from(reached).expect("a wall second fits an i64"));
        conn.recompute_share_key_deadline();
        let timer = conn.share_key_timer().expect("the held key arms the timer");
        assert!(
            !timer.wait().is_zero(),
            "the next check lies after now: {timer:?}"
        );
    }

    /// A payload that is no changeset and no patchset is refused, so an event
    /// naming its affected rows is never built on garbage.
    #[test]
    fn affected_rows_refuses_a_payload_it_cannot_parse() {
        let err = affected_rows(b"not a changeset", &PolicyTables::default())
            .expect_err("the payload parses as neither");
        assert!(
            err.to_string().contains("parsing pushed changeset"),
            "the refusal names the parse: {err}"
        );
    }
}
