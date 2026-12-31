//! The platform-neutral client builder, the one construction path every
//! platform layer builds over.
//!
//! The builder composes the shared pieces, the schema, the tuning, the
//! reconnect policy, the content seam and the share keys, over an injected
//! dialer and an injected backoff sleep, forks on a held credential, and ends
//! in a durable step that names the replica location, the key store and the
//! share-key store the platform uses. No stage spawns anything, because
//! spawning is the platform layer's job. Every stage ends in the client and
//! its pump future, or in the connected, unstarted connection a caller
//! drives frame by frame.
//!
//! `RUST_LOG=connetto_client::builder=debug` enables durable startup-stage records.

use core::fmt::Display;
use core::pin::Pin;
use core::time::Duration;
use std::sync::Arc;

use connetto_core::CallerKind;
use connetto_core::auth::CapabilitySubject;
use connetto_core::custody::Custody;
use connetto_core::messages::Grant;
use connetto_core::schema::CALLER_FUNCTION;
use connetto_core::traits::{MaybeSend, ReplicaKeyStore, Transport};

use crate::Replica;
use crate::ReplicaStorage;
use crate::TransportFactory;
use crate::builder::content::{AttachContent, ContentPlace};
use crate::builder::gate::Gate;
use crate::builder::schema::SyncSchema;
use crate::builder::sign_in::HeldCredential;
use crate::builder::tuning::SyncTuning;
use crate::cipher::ReplicaKey;
use crate::live::ConnettoClient;
use crate::reconnect::ReconnectPolicy;
use crate::replica::Encrypted;
#[cfg(feature = "native-transport")]
use crate::replica::provision_replica_key;
use crate::share_keys::{
    ErasedShareKeyStore, ShareKeyPersistence, ShareKeySet, ShareKeyStore, share_key_record,
};
use crate::standalone::Found;
use crate::standalone::{Snapshot, SnapshotSeed, StandaloneRefusal};
use crate::{AccessTokenSource, ClientConfig, ClientError, ConnettoConnection, ContentHooks};
use crate::{GateAskOutcome, GateMechanism};

/// The replica name a build with no identity uses for its client id, and the
/// prefix every durable replica record is named under. Fixed, because the
/// name is the recovery contract between one run and the next.
pub const REPLICA_PREFIX: &str = "connetto";

/// The pump future a build's terminal hands back, owned so it borrows
/// nothing. The platform drives it on its executor, spawning it natively or
/// polling it by hand.
#[cfg(feature = "native-transport")]
pub type CorePump = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;
/// The pump future a build's terminal hands back, owned so it borrows
/// nothing. The platform polls it by hand on its single-threaded runtime.
#[cfg(not(feature = "native-transport"))]
pub type CorePump = Pin<Box<dyn Future<Output = ()> + 'static>>;

/// A dial failure the builder surfaces before it can name a transport error.
/// `InsecureWebSocket` carries the core's typed refusal of a plain `ws` URL
/// aimed at a non-loopback host, and `Other` flattens any other dial failure.
#[derive(Debug, thiserror::Error)]
pub(crate) enum DialFailure {
    /// A plain `ws` URL named a non-loopback host, refused before a socket opens.
    #[cfg(feature = "native-transport")]
    #[error("insecure websocket: {host} is not a loopback host")]
    InsecureWebSocket { host: String },
    /// Any other dial failure.
    #[error("dial failed: {0}")]
    Other(String),
    /// A TLS-layer refusal the platform verifier will not pass on a retry,
    /// such as a certificate it does not trust.
    #[cfg(feature = "native-transport")]
    #[error("tls refused: {0}")]
    Tls(String),
}

impl DialFailure {
    /// Whether a retry could succeed, which decides whether a first dial that
    /// fails starts the client offline or refuses the build.
    fn is_permanent(&self) -> bool {
        match self {
            #[cfg(feature = "native-transport")]
            Self::InsecureWebSocket { .. } | Self::Tls(_) => true,
            Self::Other(_) => false,
        }
    }
}

/// The build's surface for a dial failure.
fn dial_error(err: DialFailure) -> ClientError {
    match err {
        #[cfg(feature = "native-transport")]
        DialFailure::InsecureWebSocket { host } => ClientError::InsecureWebSocket { host },
        #[cfg(feature = "native-transport")]
        DialFailure::Tls(msg) => ClientError::Transport(msg),
        DialFailure::Other(msg) => ClientError::Transport(msg),
    }
}

/// The dialer closure the build owns. `MaybeSend` is a marker trait rather
/// than an auto trait, so the platform's `Send` half is stated on the
/// object itself.
#[cfg(feature = "native-transport")]
type DialFn<T> = Box<
    dyn FnMut() -> Pin<Box<dyn Future<Output = Result<T, DialFailure>> + Send + 'static>>
        + Send
        + 'static,
>;
#[cfg(not(feature = "native-transport"))]
type DialFn<T> =
    Box<dyn FnMut() -> Pin<Box<dyn Future<Output = Result<T, DialFailure>> + 'static>> + 'static>;

/// The lock that serializes the dialer's factory across concurrent dials.
/// `tokio::sync::Mutex` yields on any executor, so it holds across the dial
/// on wasm without blocking the single-threaded runtime.
type Slot<T> = tokio::sync::Mutex<T>;

/// The dialer a builder owns, one closure that hands out a fresh transport
/// on every call, the same closure the first dial and every reconnect use.
pub(crate) struct BoxedDialer<T: Transport> {
    pub(crate) dial: DialFn<T>,
}

impl<T: Transport + MaybeSend + 'static> BoxedDialer<T> {
    /// Wrap a caller-supplied factory.
    pub(crate) fn injected<F>(factory: F) -> Self
    where
        F: TransportFactory<Transport = T> + MaybeSend + 'static,
        F::Error: Display,
    {
        let slot = Arc::new(Slot::new(Some(factory)));
        Self {
            dial: Box::new(move || {
                let slot = Arc::clone(&slot);
                Box::pin(async move {
                    let mut guard = slot.lock_owned().await;
                    guard
                        .as_mut()
                        .expect("the dialer slot is never emptied")
                        .connect()
                        .await
                        .map_err(|err| DialFailure::Other(err.to_string()))
                })
            }),
        }
    }

    async fn connect(&mut self) -> Result<T, DialFailure> {
        (self.dial)().await
    }
}

impl<T: Transport + MaybeSend + 'static> TransportFactory for BoxedDialer<T> {
    type Transport = T;
    type Error = DialFailure;

    fn connect(&mut self) -> impl Future<Output = Result<T, DialFailure>> + MaybeSend {
        (self.dial)()
    }
}

/// The backoff sleep a build injects, owned so the pump can hold one.
/// `MaybeSend` is a marker trait rather than an auto trait, so the
/// platform's `Send` half is stated on the object itself.
#[cfg(feature = "native-transport")]
type SleeperFn =
    Box<dyn FnMut(Duration) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> + Send + 'static>;
#[cfg(not(feature = "native-transport"))]
type SleeperFn = Box<dyn FnMut(Duration) -> Pin<Box<dyn Future<Output = ()> + 'static>> + 'static>;

/// The backoff sleep a build that named none rides, the platform timer the
/// handshake bound waits on. An instant sleep would turn the backoff and the
/// keepalive wait into a loop that never yields.
fn default_sleeper() -> SleeperFn {
    Box::new(|d| Box::pin(crate::timer_wait(d)))
}

/// The fields every stage carries and moves into the next.
pub(crate) struct Base<T: Transport, C> {
    /// The schema the build presents and applies on a fresh replica.
    pub(crate) schema: SyncSchema,
    /// The tuning levers.
    pub(crate) tuning: SyncTuning,
    /// The reconnect policy the pump drives.
    pub(crate) policy: ReconnectPolicy,
    /// The content piece, when the build names one.
    pub(crate) content: Option<C>,
    /// The share keys the build presents, when it holds any. The build applies
    /// them to the replica's subjects function and the handshake on every
    /// platform, so an anonymous and a signed-in client hold the same keys.
    pub(crate) share_keys: Option<ShareKeySet>,
    /// The dialer the first dial and every reconnect use.
    pub(crate) dialer: BoxedDialer<T>,
    /// The backoff sleep the platform injected, when it named one.
    pub(crate) sleeper: Option<SleeperFn>,
    /// The client id an anonymous build presents, when the app named one.
    pub(crate) client_id: Option<String>,
    /// The held-content holder a rebuild calls, when one was named (R31).
    pub(crate) content_hooks: Option<ContentHooks>,
}

impl<T: Transport, C> Base<T, C> {
    /// The same build with `content` as its content piece.
    pub(crate) fn with_content<A>(self, content: A) -> Base<T, A> {
        Base {
            schema: self.schema,
            tuning: self.tuning,
            policy: self.policy,
            content: Some(content),
            share_keys: self.share_keys,
            dialer: self.dialer,
            sleeper: self.sleeper,
            client_id: self.client_id,
            content_hooks: self.content_hooks,
        }
    }

    /// The same build dialing through `dialer`.
    #[cfg(feature = "native-transport")]
    pub(crate) fn with_dialer<U: Transport>(self, dialer: BoxedDialer<U>) -> Base<U, C> {
        Base {
            schema: self.schema,
            tuning: self.tuning,
            policy: self.policy,
            content: self.content,
            share_keys: self.share_keys,
            dialer,
            sleeper: self.sleeper,
            client_id: self.client_id,
            content_hooks: self.content_hooks,
        }
    }
}

/// The setters the core builder and the native layer over it share before
/// the sign-in fork, written once for both.
macro_rules! base_setters {
    ($builder:ident) => {
        /// The tuning levers the build carries.
        #[must_use]
        pub fn with_tuning(mut self, tuning: SyncTuning) -> Self {
            self.base.tuning = tuning;
            self
        }

        /// The reconnect policy the pump drives.
        #[must_use]
        pub fn with_reconnect(mut self, policy: ReconnectPolicy) -> Self {
            self.base.policy = policy;
            self
        }

        /// The client id an anonymous build presents, replacing the core
        /// prefix. A signed-in build presents the replica name the credential
        /// carries, so this names nothing there.
        #[must_use]
        pub fn with_client_id(mut self, id: impl Into<String>) -> Self {
            self.base.client_id = Some(id.into());
            self
        }

        /// Attach content handling, the platform's file layer plugged in
        /// through [`AttachContent`].
        #[must_use]
        pub fn with_content<A>(self, content: A) -> $builder<T, A>
        where
            A: AttachContent<T>,
        {
            $builder {
                base: self.base.with_content(content),
            }
        }

        /// Present held share links to the server and replica.
        #[must_use]
        pub fn with_share_keys(
            mut self,
            keys: impl IntoIterator<Item = (Grant, CapabilitySubject)>,
        ) -> Self {
            self.base.share_keys = Some($crate::ShareKeySet::new(keys));
            self
        }

        /// The content layer's hooks a rebuild and the unsynced snapshot call, named here by a browser worker before content attaches (R31).
        #[must_use]
        pub fn with_content_hooks(mut self, content_hooks: ContentHooks) -> Self {
            self.base.content_hooks = Some(content_hooks);
            self
        }
    };
}
#[cfg(feature = "native-transport")]
pub(crate) use base_setters;

/// The resolved inputs a connect runs, owned so the pump it returns borrows
/// nothing.
pub(crate) struct RunInputs {
    /// The stable client id, the replica name when signed in.
    pub(crate) client_id: String,
    /// The login grant, absent for an anonymous build.
    pub(crate) login: Option<Grant>,
    /// The caller identity, absent for an anonymous build.
    pub(crate) caller: Option<rosetta_uuid::Uuid>,
    /// A source of fresh access tokens, consulted on every reconnect.
    pub(crate) token_source: Option<AccessTokenSource>,
    /// The verified email the login kept, absent when it names none.
    pub(crate) verified_email: Option<String>,
    /// The root key the content store encrypts under.
    pub(crate) root_key: [u8; 32],
    /// Where the content store sits.
    pub(crate) place: ContentPlace,
    /// The custody the build reports.
    pub(crate) custody: Custody,
    /// The away-and-return gate and its mechanism, when the gate is on.
    pub(crate) gate: Option<(Gate, Arc<dyn GateMechanism>)>,
    /// Whether the replica is fresh, which decides connect from open.
    pub(crate) fresh: bool,
    /// The share keys the build presents, absent for in-memory builds.
    pub(crate) share_key_store: Option<ShareKeyPersistence>,
}

/// The custody a build reports, the weakest claim of the stores it uses. An
/// `Ephemeral` claim dominates, because a key that dies with the process
/// protects nothing after it, and an `Unverified` claim beats `Verified`.
pub(crate) fn custody_of(claims: &[Custody]) -> Custody {
    if claims
        .iter()
        .any(|claim| matches!(claim, Custody::Ephemeral))
    {
        return Custody::Ephemeral;
    }
    claims
        .iter()
        .copied()
        .find(|claim| matches!(claim, Custody::Unverified(_)))
        .unwrap_or(Custody::Verified)
}

/// The in-memory replica a build with nothing at rest opens, with the
/// device-private tier attached when the build has one. The DDL is the
/// caller's to keep alive beside the replica it borrows.
pub(crate) fn in_memory_replica(local_tier_ddl: Option<&str>) -> Replica<'_, crate::InMemory> {
    match local_tier_ddl {
        Some(ddl) => Replica::in_memory().with_tier(ddl),
        None => Replica::in_memory(),
    }
}

/// Build the client config from the shared pieces.
pub(crate) fn build_config(
    schema: &SyncSchema,
    tuning: &SyncTuning,
    client_id: &str,
    login: Option<Grant>,
    caller: Option<&rosetta_uuid::Uuid>,
    verified_email: Option<String>,
    custody: Custody,
) -> ClientConfig {
    storage_config(schema, client_id)
        .with_login(login)
        .with_caller(CALLER_FUNCTION, caller.copied())
        .with_verified_email(verified_email)
        .with_tuning(*tuning)
        .with_custody(custody)
}

/// The config every replica of `schema` opens under as `client_id`, made of
/// the parts the schema decides. A replica opened without the live build,
/// such as a stored account's, opens under it so its checks agree.
pub(crate) fn storage_config(schema: &SyncSchema, client_id: &str) -> ClientConfig {
    ClientConfig::new(client_id.to_owned())
        .with_schema_version(Some(schema.version()))
        .with_schema_major(Some(schema.major()))
        .with_tier_plan(schema.tier_plan())
        .with_sql_functions(schema.sql_functions().clone())
        .with_policy_tables(schema.policy_tables().clone())
        .with_unrecorded_tables(schema.unrecorded_tables().iter().cloned())
        .with_storage_schema(schema)
        .with_relay_mirror(schema.is_relay_mirror())
}

/// The share keys the build folds into the base config after it, applied on
/// every platform so the replica's subjects function and the handshake agree
/// about the keys held.
pub(crate) fn fold_config_aspects(
    config: ClientConfig,
    share_keys: Option<ShareKeySet>,
) -> ClientConfig {
    // The subjects function is registered even for a build holding no key,
    // because a translated view calls it whatever the caller holds.
    let keys = share_keys.unwrap_or_else(|| ShareKeySet { keys: Vec::new() });
    config.with_share_keys_rendered(keys.keys)
}

/// A running connetto client a build's terminal returns.
///
/// Holds the shared client and, when the build named content, the content
/// handle the build attached on the same root key. The custody the build
/// reports is fixed at connect, since the stores are the ones the build chose
/// and the gate changes only when the key is closed, never how it is held.
pub struct CoreClient<T: Transport, C = ()> {
    client: ConnettoClient<T>,
    content: Option<C>,
    custody: Custody,
}

impl<T, C> CoreClient<T, C>
where
    T: Transport + MaybeSend + 'static,
    T::Error: Display,
{
    /// The shared client.
    #[must_use]
    pub fn client(&self) -> &ConnettoClient<T> {
        &self.client
    }

    /// The content handle, when the build named content.
    #[must_use]
    pub fn content(&self) -> Option<&C> {
        self.content.as_ref()
    }

    /// How the key protecting this client's data is held.
    #[must_use]
    pub fn custody(&self) -> Custody {
        self.custody
    }

    /// Restate the custody after a launch adopting a background client read
    /// the secrets through its own gate.
    #[cfg(feature = "native-transport")]
    pub(crate) fn set_custody(&mut self, custody: Custody) {
        self.custody = custody;
    }

    /// End the pump and close the transport while the clones stay alive.
    ///
    /// The pump exits as the last clone's drop would end it. The transport
    /// closes with the proper handshake and no reconnect is attempted.
    pub async fn close(&self) {
        self.client.close().await;
    }
}

/// The platform-neutral connetto client builder, before a sign-in is chosen.
///
/// The build names its schema and its dialer and tunes the rest. `T` is the
/// transport the dialer hands out, so a build is only as platform-specific as
/// the dialer it is given. `connect_with_pump` runs the build anonymously and
/// in memory, `connect_driven` returns the connected, unstarted connection a
/// caller drives frame by frame, and `signed_in` forks the build toward a
/// credential the caller already holds.
///
/// The platform layers add their own dialing and sign-in on top of this
/// builder. The native layer dials a server URL and forks the provider
/// sign-in into its keyring stores, and the web layer injects the browser
/// socket and resolves the browser sign-in into a held credential.
///
/// ```no_run
/// use connetto_client::{ClientBuilder, SyncSchema};
/// use connetto_core::{LoopbackError, LoopbackTransport, SchemaBundle};
/// # let bundle = SchemaBundle::new(
/// #     "-- connetto:major 1", "POLICIES",
/// #     connetto_core::ReplicaCopy::new("DDL", Vec::<(String, String)>::new(), Vec::<String>::new()),
/// #     None::<&str>,
/// # ).expect("the source declares major 1");
/// // `connect_with_pump` returns a future. Await it on your platform's
/// // executor, and drive the pump future it hands back.
/// let _pending = ClientBuilder::new(
///     SyncSchema::new(bundle),
///     || core::future::pending::<Result<LoopbackTransport, LoopbackError>>(),
/// )
/// .connect_with_pump();
/// ```
///
/// The anonymous builder has no gate and no durable step, because a build
/// that connects anonymous keeps nothing at rest, and those pieces have
/// nothing to act on.
///
/// ```compile_fail
/// # use connetto_client::{ClientBuilder, Gate, MemoryKeyStore, SyncSchema};
/// # use connetto_core::{LoopbackError, LoopbackTransport, SchemaBundle};
/// # let bundle = SchemaBundle::new(
/// #     "-- connetto:major 1", "POLICIES",
/// #     connetto_core::ReplicaCopy::new("DDL", Vec::<(String, String)>::new(), Vec::<String>::new()),
/// #     None::<&str>,
/// # ).expect("the source declares major 1");
/// let builder = ClientBuilder::new(
///     SyncSchema::new(bundle),
///     || core::future::pending::<Result<LoopbackTransport, LoopbackError>>(),
/// );
/// builder.durable("/data", MemoryKeyStore::default());
/// ```
///
/// ```compile_fail
/// # use connetto_client::{ClientBuilder, Gate, SyncSchema};
/// # use connetto_core::{LoopbackError, LoopbackTransport, SchemaBundle};
/// # let bundle = SchemaBundle::new(
/// #     "-- connetto:major 1", "POLICIES",
/// #     connetto_core::ReplicaCopy::new("DDL", Vec::<(String, String)>::new(), Vec::<String>::new()),
/// #     None::<&str>,
/// # ).expect("the source declares major 1");
/// let builder = ClientBuilder::new(
///     SyncSchema::new(bundle),
///     || core::future::pending::<Result<LoopbackTransport, LoopbackError>>(),
/// );
/// builder.with_gate(Gate::off());
/// ```
pub struct ClientBuilder<T: Transport, C = ()> {
    pub(crate) base: Base<T, C>,
}

impl<T: Transport + MaybeSend + 'static> ClientBuilder<T, ()> {
    /// Start a platform-neutral build over `schema`, dialing through
    /// `dialer`, which hands out a fresh `T` on every call.
    ///
    /// The dialer has no honest default on a platform-neutral build, so it is
    /// stated here rather than named later. The platform layers wrap this with
    /// their own dialing, the native layer over a server URL and the web
    /// layer over the browser socket.
    #[must_use]
    pub fn new<F>(schema: SyncSchema, dialer: F) -> Self
    where
        F: TransportFactory<Transport = T> + MaybeSend + 'static,
        F::Error: Display,
    {
        Self {
            base: Base {
                schema,
                tuning: SyncTuning::default(),
                policy: ReconnectPolicy::default(),
                content: None,
                share_keys: None,
                dialer: BoxedDialer::injected(dialer),
                sleeper: None,
                client_id: None,
                content_hooks: None,
            },
        }
    }
}

impl<T, C> ClientBuilder<T, C>
where
    T: Transport + MaybeSend + 'static,
    T::Error: Display,
    C: AttachContent<T>,
{
    base_setters!(ClientBuilder);

    /// The backoff sleep the reconnect driver waits on, replacing the
    /// platform default. The closure resolves a fresh future per pause, so a
    /// browser build wires the platform timer through it.
    #[must_use]
    pub fn with_sleeper<F, Fut>(mut self, mut sleeper: F) -> Self
    where
        F: FnMut(Duration) -> Fut + MaybeSend + 'static,
        Fut: Future<Output = ()> + MaybeSend + 'static,
    {
        let boxed: SleeperFn = Box::new(move |d| Box::pin(sleeper(d)));
        self.base.sleeper = Some(boxed);
        self
    }

    /// Sign in with a credential the caller already holds, moving the build
    /// to the signed-in stage, whose replica acts as the signed-in kind.
    ///
    /// The platform layers fork the provider sign-in into their own stores
    /// before reaching this builder, and hand the result here as a held
    /// credential.
    #[must_use]
    pub fn signed_in(mut self, credential: HeldCredential) -> CoreSignedIn<T, C> {
        self.base.schema = self.base.schema.acting_as(CallerKind::Authenticated);
        CoreSignedIn {
            base: self.base,
            credential,
        }
    }

    /// Connect anonymous and in memory, returning the running client beside
    /// the pump future that keeps it running.
    ///
    /// The build reads whatever the deployment's policy shows an anonymous
    /// caller and writes only where a capability says it may. Nothing is
    /// named at rest, so the custody is `Ephemeral`. The pump is the
    /// application's to drive, spawned on the platform's executor or polled
    /// by hand.
    ///
    /// # Errors
    ///
    /// [`ClientError`] on a dial, database, or handshake failure.
    pub async fn connect_with_pump(
        self,
    ) -> Result<(CoreClient<T, C::Handle>, CorePump), ClientError> {
        let mut base = self.base;
        let client_id = base
            .client_id
            .take()
            .unwrap_or_else(|| REPLICA_PREFIX.to_owned());
        let tier = base.schema.local_tier_ddl().map(str::to_owned);
        let replica = in_memory_replica(tier.as_deref());
        Box::pin(run_core(
            &replica,
            base,
            RunInputs {
                client_id,
                login: None,
                caller: None,
                token_source: None,
                verified_email: None,
                root_key: [0u8; 32],
                place: ContentPlace::InMemory,
                custody: Custody::Ephemeral,
                gate: None,
                fresh: true,
                share_key_store: None,
            },
        ))
        .await
    }
}

impl<T> ClientBuilder<T, ()>
where
    T: Transport + MaybeSend + 'static,
    T::Error: Display,
{
    /// Connect anonymous and in memory, returning the connected, unstarted
    /// connection for a caller that drives it frame by frame.
    ///
    /// The replica opens offline first, so local reads answer at once, and a
    /// failed dial leaves the connection usable offline. The driver API is
    /// the frame-by-frame surface, one `pump_one` per frame with the
    /// subscription declared in between. A build that names content cannot
    /// use this terminal, because the content handle attaches to a running
    /// client and there is none here.
    ///
    /// # Errors
    ///
    /// [`ClientError`] on a dial, database, or handshake failure.
    pub async fn connect_driven(self) -> Result<ConnettoConnection<T>, ClientError> {
        self.driven().connect().await
    }

    /// Open anonymous and in memory with no transport, returning the
    /// unstarted, offline connection for a caller that attaches one by hand
    /// later. [`connect_driven`](Self::connect_driven) without the dial.
    ///
    /// # Errors
    ///
    /// [`ClientError`] on a database or cipher failure.
    pub fn open_driven(self) -> Result<ConnettoConnection<T>, ClientError> {
        self.driven().open()
    }

    /// The anonymous build's driven inputs.
    fn driven(self) -> Driven<T> {
        let mut base = self.base;
        let client_id = base
            .client_id
            .take()
            .unwrap_or_else(|| REPLICA_PREFIX.to_owned());
        Driven {
            base,
            client_id,
            login: None,
            caller: None,
            verified_email: None,
            custody: Custody::Ephemeral,
            token_source: None,
            replica: DrivenReplica::InMemory,
            share_key_store: None,
        }
    }

    /// Boot from `snapshot` with no server, moving the build to the
    /// standalone stage, whose replica acts as the signed-in kind under the
    /// snapshot's identity (R121).
    ///
    /// The dialer is never called. The shared store is off, its tables
    /// living in the replica, since one identity has nothing to share.
    #[must_use]
    pub fn standalone(mut self, snapshot: Snapshot) -> CoreStandalone<T> {
        self.base.schema = self
            .base
            .schema
            .acting_as(CallerKind::Authenticated)
            .with_shared_store(false);
        CoreStandalone {
            base: self.base,
            snapshot,
        }
    }

    /// Build the snapshot a standalone replica of this build boots from,
    /// acting as `user_id`, seeded with the rows `seed` writes (R121).
    ///
    /// `seed` runs on a standalone replica of this build opened in memory with
    /// no row. It writes through [`SnapshotSeed::write_as`], as many colleagues
    /// as the seed names, and through [`SnapshotSeed::write_as_owner`] the
    /// rows no caller may write, so the schema's triggers stamp and derive the
    /// rows as the server would. Every row it leaves in a synced table becomes the
    /// snapshot's seed under its logical table name.
    ///
    /// # Errors
    ///
    /// What `seed` answers, [`ClientError::Session`] when `user_id` cannot be
    /// serialized, and [`ClientError`] on a database failure or when the rows
    /// cannot be captured.
    pub fn build_snapshot<F>(
        self,
        user_id: &rosetta_uuid::Uuid,
        seed: F,
    ) -> Result<Snapshot, ClientError>
    where
        F: FnOnce(&mut SnapshotSeed<'_, T>) -> Result<(), ClientError>,
    {
        let bundle = self.base.schema.version();
        let empty = zstd::encode_all(&[][..], crate::ZSTD_LEVEL)?;
        let mut connection = self
            .standalone(Snapshot::new(user_id, bundle.clone(), empty)?)
            .open_driven()?;
        let rows = connection.capture_seed(seed)?;
        Snapshot::new(user_id, bundle, rows)
    }
}

/// The signed-in stage of a platform-neutral build, with a credential named
/// and the replica still in process.
///
/// The credential signs the login and names the replica, and its token source
/// rides every reconnect. `durable` moves the build to the durable stage, and
/// the terminals connect in memory.
pub struct CoreSignedIn<T: Transport, C = ()> {
    pub(crate) base: Base<T, C>,
    pub(crate) credential: HeldCredential,
}

impl<T, C> CoreSignedIn<T, C>
where
    T: Transport + MaybeSend + 'static,
    T::Error: Display,
    C: AttachContent<T>,
{
    /// Connect signed in, in memory, returning the running client beside the
    /// pump future that keeps it running.
    ///
    /// The credential signs the login and names the replica, and the token
    /// source rides every reconnect. The replica is in process, so the
    /// custody is `Ephemeral`.
    ///
    /// # Errors
    ///
    /// [`ClientError`] on a dial, database, or handshake failure.
    pub async fn connect_with_pump(
        self,
    ) -> Result<(CoreClient<T, C::Handle>, CorePump), ClientError> {
        #[cfg(feature = "native-transport")]
        return registered(None, Box::pin(self.connect_unregistered())).await;
        #[cfg(not(feature = "native-transport"))]
        self.connect_unregistered().await
    }

    /// [`connect_with_pump`](Self::connect_with_pump) for a caller that holds the process registry entry itself.
    pub(crate) async fn connect_unregistered(
        self,
    ) -> Result<(CoreClient<T, C::Handle>, CorePump), ClientError> {
        let (name, caller, login, token_source, verified_email) = self.credential.into_parts();
        let tier = self.base.schema.local_tier_ddl().map(str::to_owned);
        let replica = in_memory_replica(tier.as_deref());
        run_core(
            &replica,
            self.base,
            RunInputs {
                client_id: name,
                login: Some(login),
                caller: Some(caller),
                token_source,
                verified_email,
                root_key: [0u8; 32],
                place: ContentPlace::InMemory,
                custody: Custody::Ephemeral,
                gate: None,
                fresh: true,
                share_key_store: None,
            },
        )
        .await
    }

    /// Move to the durable stage, naming where the replica lives and the key
    /// store and share-key store the build will use.
    ///
    /// `place` locates the replica file from the name the credential carries,
    /// and says whether one is already there, so two identities on one
    /// device keep separate files and keys. A platform without a platform
    /// RNG, the browser among them, holds the key of a fresh replica in the
    /// store before this step runs. The share-key store persists the build's
    /// share keys beside its other records, and a restart reloads them
    /// before the dial.
    #[must_use]
    pub fn durable<P, KS, SS>(
        self,
        place: P,
        key_store: KS,
        share_key_store: SS,
    ) -> CoreDurable<T, C, KS, P>
    where
        P: ReplicaPlace,
        KS: ReplicaKeyStore<Error = ClientError> + MaybeSend + 'static,
        SS: ShareKeyStore<Error = ClientError> + MaybeSend + 'static,
    {
        let share_key_store: ErasedShareKeyStore = Arc::new(share_key_store);
        CoreDurable {
            base: self.base,
            credential: self.credential,
            place,
            key_store,
            share_key_store,
            claims: Vec::new(),
            gate: Gate::default(),
            mechanism: None,
        }
    }
}

impl<T> CoreSignedIn<T, ()>
where
    T: Transport + MaybeSend + 'static,
    T::Error: Display,
{
    /// Connect signed in, in memory, returning the connected, unstarted
    /// connection for a caller that drives it frame by frame.
    ///
    /// The replica opens offline first, so local reads answer at once, and a
    /// failed dial leaves the connection usable offline.
    ///
    /// The driver API is the frame-by-frame surface, one `pump_one` per
    /// frame with the subscription declared in between. A build that names
    /// content cannot use this terminal, because the content handle attaches
    /// to a running client and there is none here.
    ///
    /// # Errors
    ///
    /// [`ClientError`] on a dial, database, or handshake failure.
    pub async fn connect_driven(self) -> Result<ConnettoConnection<T>, ClientError> {
        self.driven().connect().await
    }

    /// Open signed in, in memory, with no transport, returning the unstarted,
    /// offline connection for a caller that attaches one by hand later.
    /// [`connect_driven`](Self::connect_driven) without the dial.
    ///
    /// # Errors
    ///
    /// [`ClientError`] on a database or cipher failure.
    pub fn open_driven(self) -> Result<ConnettoConnection<T>, ClientError> {
        self.driven().open()
    }

    /// The signed-in build's driven inputs.
    fn driven(self) -> Driven<T> {
        let (name, caller, login, token_source, verified_email) = self.credential.into_parts();
        Driven {
            base: self.base,
            client_id: name,
            login: Some(login),
            caller: Some(caller),
            verified_email,
            custody: Custody::Ephemeral,
            token_source,
            replica: DrivenReplica::InMemory,
            share_key_store: None,
        }
    }
}

/// The standalone stage of a platform-neutral build, a replica booted from a
/// snapshot with no server (R121).
///
/// The replica acts as the snapshot's identity, a write its policies and
/// triggers accept is final where it commits, and the connection states
/// [`SyncStatus::Standalone`](connetto_core::messages::SyncStatus::Standalone).
/// The terminals open in memory, so every open starts from the seed, and
/// `durable` moves the build to a replica file that keeps the visitor's
/// writes.
pub struct CoreStandalone<T: Transport> {
    base: Base<T, ()>,
    snapshot: Snapshot,
}

impl<T> CoreStandalone<T>
where
    T: Transport + MaybeSend + 'static,
    T::Error: Display,
{
    /// Open in memory, returning the running client beside the pump future
    /// that keeps it running. The pump dials nothing.
    ///
    /// # Errors
    ///
    /// As [`open_driven`](Self::open_driven).
    pub fn open_with_pump(self) -> Result<(CoreClient<T>, CorePump), ClientError> {
        let (client, pump) = ConnettoClient::with_pump(self.open_driven()?);
        Ok((
            CoreClient {
                client,
                content: None,
                custody: Custody::Ephemeral,
            },
            Box::pin(pump),
        ))
    }

    /// Open in memory with the seed applied, returning the unstarted
    /// connection for a caller that drives it frame by frame.
    ///
    /// # Errors
    ///
    /// [`ClientError::Standalone`] with [`StandaloneRefusal::AnotherBundle`]
    /// when the snapshot was built for another bundle, and [`ClientError`] on
    /// a database failure or a seed the replica cannot apply.
    pub fn open_driven(self) -> Result<ConnettoConnection<T>, ClientError> {
        let (schema, config) = self.parts(Custody::Ephemeral)?;
        let tier = schema.local_tier_ddl().map(str::to_owned);
        let replica = in_memory_replica(tier.as_deref());
        let mut connection = open_driven_core(&replica, &schema, &config, true, None, None)?;
        connection.apply_seed()?;
        Ok(connection)
    }

    /// Move to the durable stage, a replica file located by `place` under a
    /// key `key_store` holds or the first boot mints where the platform can.
    #[must_use]
    pub fn durable<P, KS>(self, place: P, key_store: KS) -> CoreStandaloneDurable<T, KS, P>
    where
        P: ReplicaPlace,
        KS: ReplicaKeyStore<Error = ClientError> + MaybeSend + 'static,
    {
        CoreStandaloneDurable {
            standalone: self,
            place,
            key_store,
        }
    }

    /// The schema this build opens and the config the snapshot's identity
    /// makes under `custody`, its client id the replica name.
    ///
    /// # Errors
    ///
    /// [`ClientError::Standalone`] with [`StandaloneRefusal::AnotherBundle`]
    /// when the snapshot was built for another bundle.
    fn parts(self, custody: Custody) -> Result<(SyncSchema, ClientConfig), ClientError> {
        let Self { base, snapshot } = self;
        let (caller, replica_name, bundle, seed) = snapshot.into_parts();
        let build = base.schema.version();
        if bundle != build {
            return Err(ClientError::Standalone(StandaloneRefusal::AnotherBundle {
                snapshot: bundle,
                build,
            }));
        }
        let config = build_config(
            &base.schema,
            &base.tuning,
            &replica_name,
            None,
            Some(&caller),
            None,
            custody,
        );
        let config = fold_config_aspects(config, base.share_keys)
            .with_optional_content_hooks(base.content_hooks)
            .with_standalone(seed);
        Ok((base.schema, config))
    }
}

/// The durable stage of a standalone build, a replica file under a key
/// minted on the device, booted from the snapshot it records (R121).
///
/// A boot opens a replica recording this snapshot as it is, lands a changed
/// seed of the same bundle as a delivery, lands the seed on a replica whose
/// first boot stopped before it, and wipes a replica of another bundle or
/// one whose key is gone before landing the seed afresh, since a standalone
/// replica holds no unsynced write. A replica with a server at the same
/// place is refused, since its unsynced writes would be lost.
pub struct CoreStandaloneDurable<T: Transport, KS, P> {
    standalone: CoreStandalone<T>,
    place: P,
    key_store: KS,
}

impl<T, KS, P> CoreStandaloneDurable<T, KS, P>
where
    T: Transport + MaybeSend + 'static,
    T::Error: Display,
    KS: ReplicaKeyStore<Error = ClientError> + MaybeSend + 'static,
    P: ReplicaPlace,
{
    /// Boot the replica file, returning the running client beside the pump
    /// future that keeps it running. The pump dials nothing.
    ///
    /// # Errors
    ///
    /// As [`open_driven`](Self::open_driven).
    pub async fn open_with_pump(self) -> Result<(CoreClient<T>, CorePump), ClientError> {
        #[cfg(feature = "native-transport")]
        {
            let path = self
                .place
                .locate(self.standalone.snapshot.replica_name())?
                .url;
            registered(Some(path), Box::pin(self.open_unregistered())).await
        }
        #[cfg(not(feature = "native-transport"))]
        self.open_unregistered().await
    }

    /// [`open_with_pump`](Self::open_with_pump) for a caller that holds the
    /// process registry entry itself.
    async fn open_unregistered(self) -> Result<(CoreClient<T>, CorePump), ClientError> {
        let custody = custody_of(&[self.key_store.protection()]);
        let (client, pump) = ConnettoClient::with_pump(self.open_driven().await?);
        Ok((
            CoreClient {
                client,
                content: None,
                custody,
            },
            Box::pin(pump),
        ))
    }

    /// Boot the replica file, returning the unstarted connection for a
    /// caller that drives it frame by frame.
    ///
    /// # Errors
    ///
    /// [`ClientError::Standalone`] with [`StandaloneRefusal::AnotherBundle`]
    /// when the snapshot was built for another bundle, with
    /// [`StandaloneRefusal::NotStandalone`] when a replica with a server is
    /// at the place, [`ClientError::ReplicaUndecryptable`] when the file
    /// does not open under the key the store holds, and [`ClientError`] on a
    /// key, database or wipe failure or a seed the replica cannot apply.
    pub async fn open_driven(self) -> Result<ConnettoConnection<T>, ClientError> {
        let Self {
            standalone,
            place,
            key_store,
        } = self;
        let (schema, config) = standalone.parts(custody_of(&[key_store.protection()]))?;
        let replica_name = &config.client_id;
        let mut located = place.locate(replica_name)?;
        let stored = match key_store.load(&located.record).await {
            Err(ClientError::ReplicaKeyLost) => None,
            stored => stored?,
        };
        let key = if let Some(key) = stored {
            key
        } else {
            if located.exists {
                wipe_standalone(&place, &located, "its key is gone")?;
                located = place.locate(replica_name)?;
            }
            mint_key(&key_store, &located.record).await?
        };
        let found = if located.exists {
            Some(crate::standalone::inspect(
                &located.url,
                &key,
                &schema.version(),
            )?)
        } else {
            None
        };
        // Outer `Some` for a standalone replica of this bundle to open as it
        // is, inner `Some` for the seed it recorded.
        let recorded = match found {
            Some(Found::WithServer) => {
                return Err(ClientError::Standalone(StandaloneRefusal::NotStandalone));
            }
            Some(Found::Rebuild) => {
                wipe_standalone(
                    &place,
                    &located,
                    "it holds no standalone replica of this bundle",
                )?;
                None
            }
            Some(Found::Unseeded) => Some(None),
            Some(Found::Seeded(recorded)) => Some(Some(recorded)),
            None => None,
        };
        let fresh = recorded.is_none();
        let tier = schema.local_tier_ddl().map(str::to_owned);
        let replica = open_encrypted_replica(&located.url, &key, fresh, tier.as_ref(), None)?;
        let mut connection = open_driven_core(&replica, &schema, &config, fresh, None, None)?;
        match recorded.flatten() {
            Some(recorded) => connection.merge_seed(&recorded)?,
            None => connection.apply_seed()?,
        }
        Ok(connection)
    }
}

/// Delete a standalone replica its boot cannot open as it is, which loses
/// nothing, since a standalone replica holds no unsynced write.
fn wipe_standalone<P: ReplicaPlace>(
    place: &P,
    located: &Located,
    reason: &str,
) -> Result<(), ClientError> {
    tracing::info!(
        replica = %located.url,
        reason,
        "starting the standalone replica again from its snapshot"
    );
    place.remove(located)
}

/// Where a durable replica lives on one platform.
///
/// The build knows the replica's name only once a credential names it, so
/// the platform locates the file from that name, a file under a data
/// directory natively and an OPFS pool entry in the browser. The platform alone
/// knows whether the file is there, which decides between opening an
/// existing replica and creating one.
pub trait ReplicaPlace {
    /// Locate the replica called `name`.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the platform cannot name a location for it.
    fn locate(&self, name: &str) -> Result<Located, ClientError>;

    /// Delete the replica at `located` with its tier and every file under its
    /// key, keeping its key record.
    ///
    /// # Errors
    ///
    /// [`ClientError::Session`] when a delete fails or the platform cannot
    /// delete here.
    fn remove(&self, located: &Located) -> Result<(), ClientError> {
        #[cfg(feature = "native-transport")]
        return crate::teardown::purge_replica(std::path::Path::new(&located.url), &[], true)
            .map_err(|err| ClientError::Session(format!("deleting a replica: {err}")));
        #[cfg(not(feature = "native-transport"))]
        Err(ClientError::Session(format!(
            "this place cannot delete the replica at {}",
            located.url
        )))
    }
}

/// A located replica, naming where its key record goes, the location
/// `Replica::encrypted_file` takes, whether a replica is already there, and
/// where its content lives.
#[derive(Debug, Clone)]
pub struct Located {
    record: String,
    url: String,
    exists: bool,
    content: ContentPlace,
}

impl Located {
    /// A replica whose key is recorded under `record`, at `url`, present when
    /// `exists`, with content at `content`.
    ///
    /// The record is the file's own name wherever the key store is shared
    /// more widely than the place, as the browser's is across an origin, so
    /// two places never share a key record.
    #[must_use]
    pub fn new(
        record: impl Into<String>,
        url: impl Into<String>,
        exists: bool,
        content: ContentPlace,
    ) -> Self {
        Self {
            record: record.into(),
            url: url.into(),
            exists,
            content,
        }
    }

    /// The name the replica's key record goes under.
    #[must_use]
    pub fn record(&self) -> &str {
        &self.record
    }

    /// Whether a replica is already at this location.
    #[must_use]
    pub const fn exists(&self) -> bool {
        self.exists
    }
}

/// The durable stage of a platform-neutral build, a replica file under a
/// key beside its share keys and its content, gated on the away input when
/// the gate is on.
///
/// Only this stage has the place, the key store, the share-key store and
/// the gate, because a build that names a file names its key, its keys and
/// its lock together.
pub struct CoreDurable<T: Transport, C, KS, P> {
    pub(crate) base: Base<T, C>,
    pub(crate) credential: HeldCredential,
    pub(crate) place: P,
    pub(crate) key_store: KS,
    /// The share-key store erased to the trait, the keys a durable build
    /// presents on every run.
    pub(crate) share_key_store: ErasedShareKeyStore,
    /// Protection claims from stores beside the key store, which a platform
    /// layer adds for the refresh store it signed in through.
    pub(crate) claims: Vec<Custody>,
    pub(crate) gate: Gate,
    pub(crate) mechanism: Option<Arc<dyn GateMechanism>>,
}

/// The resolved inputs a durable build's terminals run.
struct DurableResolved<T: Transport, C> {
    /// The fields every stage carries.
    base: Base<T, C>,
    /// The replica name the credential carries, which the handshake presents as the client id.
    name: String,
    /// The caller value the server binds.
    caller: rosetta_uuid::Uuid,
    /// The login grant.
    login: Grant,
    /// A source of fresh access tokens, consulted on every reconnect.
    token_source: Option<AccessTokenSource>,
    /// The verified email the login kept.
    verified_email: Option<String>,
    /// The replica key the store hands over.
    key: ReplicaKey,
    /// The located replica.
    located: Located,
    /// The device-private tier, when the build has one.
    ddl: Option<String>,
    /// The device-wide public file and its independent key.
    shared: Option<(Located, ReplicaKey)>,
    /// The custody the stores' claims fold into.
    custody: Custody,
    /// The away-and-return gate and its mechanism, when the gate is on.
    gate: Option<(Gate, Arc<dyn GateMechanism>)>,
    /// The share keys the build presents, persisted with the credential.
    share_key_store: ShareKeyPersistence,
}

impl<T, C, KS, P> CoreDurable<T, C, KS, P>
where
    T: Transport + MaybeSend + 'static,
    T::Error: Display,
    C: AttachContent<T>,
    KS: ReplicaKeyStore<Error = ClientError> + MaybeSend + 'static,
    P: ReplicaPlace,
{
    /// The away-and-return gate, on by default.
    #[must_use]
    pub fn with_gate(mut self, gate: Gate) -> Self {
        self.gate = gate;
        self
    }

    /// The mechanism the gate's lock and ask ride on. The platform's
    /// biometric ceremony implements it, and the one tests use to approve or
    /// dismiss a check.
    #[must_use]
    pub fn with_gate_mechanism(mut self, mechanism: impl GateMechanism + 'static) -> Self {
        self.mechanism = Some(Arc::new(mechanism));
        self
    }

    /// Connect with the durable replica, returning the running client beside
    /// the pump future that keeps it running.
    ///
    /// An existing replica opens under the key the store holds for it. A
    /// fresh one takes the stored key, or one minted where the platform can
    /// mint. Content attaches where the place put it, on the same root key.
    /// The custody is the weakest of the stores' claims.
    ///
    /// # Errors
    ///
    /// [`ClientError`] on a key, dial, database, or handshake failure, and
    /// [`ClientError::ReplicaKeyMissing`] when the store holds no key for an
    /// existing replica, or for a fresh one on a platform that cannot mint.
    pub async fn connect_with_pump(
        self,
    ) -> Result<(CoreClient<T, C::Handle>, CorePump), ClientError> {
        #[cfg(feature = "native-transport")]
        {
            let path = self.place.locate(self.credential.replica_name())?.url;
            registered(Some(path), Box::pin(self.connect_unregistered())).await
        }
        #[cfg(not(feature = "native-transport"))]
        self.connect_unregistered().await
    }

    /// [`connect_with_pump`](Self::connect_with_pump) for a caller that holds the process registry entry itself.
    #[tracing::instrument(
        name = "client_startup",
        level = "debug",
        skip_all,
        fields(startup_id = tracing::field::Empty)
    )]
    pub(crate) async fn connect_unregistered(
        self,
    ) -> Result<(CoreClient<T, C::Handle>, CorePump), ClientError> {
        if tracing::enabled!(tracing::Level::DEBUG) {
            let startup_span = tracing::Span::current();
            if let Some(startup_identifier) = startup_span.id() {
                startup_span.record("startup_id", startup_identifier.into_u64());
            }
        }
        let log_error = |error: &ClientError| tracing::error!(%error);
        tracing::debug!(stage = "resolve", "client startup");
        let DurableResolved {
            base,
            name,
            caller,
            login,
            token_source,
            verified_email,
            key,
            located,
            ddl,
            shared,
            custody,
            gate,
            share_key_store,
        } = self.resolve().await.inspect_err(log_error)?;
        tracing::debug!(stage = "replica_open", "client startup");
        let replica =
            open_encrypted_replica(&located.url, &key, !located.exists, ddl.as_ref(), shared)
                .inspect_err(log_error)?;
        run_core(
            &replica,
            base,
            RunInputs {
                client_id: name,
                login: Some(login),
                caller: Some(caller),
                token_source,
                verified_email,
                root_key: *key.as_bytes(),
                place: located.content,
                custody,
                gate,
                fresh: !located.exists,
                share_key_store: Some(share_key_store),
            },
        )
        .await
        .inspect_err(log_error)
    }

    async fn resolve(self) -> Result<DurableResolved<T, C>, ClientError> {
        let (name, caller, login, token_source, verified_email) = self.credential.into_parts();
        let mut located = self.place.locate(&name)?;
        let stored = match self.key_store.load(&located.record).await {
            Err(ClientError::ReplicaKeyLost) => {
                wipe_lost(&located)?;
                located = self.place.locate(&name)?;
                None
            }
            stored => stored?,
        };
        let key = match stored {
            Some(key) => key,
            None if located.exists => return Err(ClientError::ReplicaKeyMissing),
            None => mint_key(&self.key_store, &located.record).await?,
        };
        let shared = if self.base.schema.shared_layout().is_some() {
            let located = self
                .place
                .locate(&crate::shared_store_name(REPLICA_PREFIX))?;
            let key = if let Some(key) = self.key_store.load(&located.record).await? {
                key
            } else {
                if located.exists {
                    wipe_keyless_shared(&located)?;
                }
                mint_key(&self.key_store, &located.record).await?
            };
            Some((located, key))
        } else {
            None
        };
        let mut claims = self.claims;
        claims.push(self.key_store.protection());
        claims.push(self.share_key_store.protection());
        let custody = custody_of(&claims);
        let share_key_store =
            ShareKeyPersistence::new(Arc::clone(&self.share_key_store), share_key_record(&name));
        let gate = if self.gate.on() {
            self.mechanism.map(|mechanism| (self.gate, mechanism))
        } else {
            None
        };
        let ddl = self.base.schema.local_tier_ddl().map(str::to_owned);
        Ok(DurableResolved {
            base: self.base,
            name,
            caller,
            login,
            token_source,
            verified_email,
            key,
            located,
            ddl,
            shared,
            custody,
            gate,
            share_key_store,
        })
    }
}

/// Wipe a replica whose key the platform lost, with its tier and content,
/// since nothing can open it again. Its unsynced writes went with the key.
#[cfg(feature = "native-transport")]
fn wipe_lost(located: &Located) -> Result<(), ClientError> {
    tracing::warn!(
        replica = %located.url,
        "the platform lost the replica key, starting a fresh replica"
    );
    crate::teardown::purge_replica(std::path::Path::new(&located.url), &[], true)
        .map_err(|err| ClientError::Session(format!("wiping a replica whose key was lost: {err}")))
}

/// Delete a shared store whose key record is gone, which is what a last
/// identity's removal leaves when the key went and the file did not, and what
/// a platform that lost the key leaves. Nothing can open it again either way.
#[cfg(feature = "native-transport")]
fn wipe_keyless_shared(located: &Located) -> Result<(), ClientError> {
    tracing::warn!(
        store = %located.url,
        "the shared store has no key, starting a fresh one"
    );
    crate::teardown::purge_replica(std::path::Path::new(&located.url), &[], true)
        .map_err(|err| ClientError::Session(format!("wiping a shared store with no key: {err}")))
}

/// The browser removes its shared store at boot, key and database together,
/// so a store without its key is refused there.
#[cfg(not(feature = "native-transport"))]
fn wipe_keyless_shared(_located: &Located) -> Result<(), ClientError> {
    Err(ClientError::ReplicaKeyMissing)
}

/// The browser keeps its keys in its own storage, which never reports a lost
/// key, so the refusal stands there.
#[cfg(not(feature = "native-transport"))]
fn wipe_lost(_located: &Located) -> Result<(), ClientError> {
    Err(ClientError::ReplicaKeyLost)
}

/// Mint and store the key of a fresh replica, where the platform has an RNG.
#[cfg(feature = "native-transport")]
async fn mint_key<KS>(key_store: &KS, name: &str) -> Result<ReplicaKey, ClientError>
where
    KS: ReplicaKeyStore<Error = ClientError>,
{
    provision_replica_key(key_store, name).await
}

/// A platform without an RNG here mints the key before the durable step, so
/// a fresh replica with no stored key is refused.
#[cfg(not(feature = "native-transport"))]
#[expect(
    clippy::unused_async,
    reason = "the native twin awaits the store, and both are awaited alike"
)]
async fn mint_key<KS>(_key_store: &KS, _name: &str) -> Result<ReplicaKey, ClientError> {
    Err(ClientError::ReplicaKeyMissing)
}

/// Open the replica file at `location` under `key`, with the device-private
/// tier when the build has one. The replica owns its copy of the key, and
/// the caller keeps its own for the content root key.
pub(crate) fn open_encrypted_replica<'a>(
    location: &'a str,
    key: &ReplicaKey,
    fresh: bool,
    ddl: Option<&'a String>,
    shared: Option<(Located, ReplicaKey)>,
) -> Result<Replica<'a, Encrypted>, ClientError> {
    let replica = Replica::encrypted_file(location, Some(key.clone()))?;
    let replica = match (fresh, ddl) {
        (true, Some(ddl)) => replica.with_tier(ddl),
        (false, Some(_)) => replica.with_existing_tier(),
        (_, None) => replica,
    };
    Ok(match shared {
        Some((located, key)) => replica.with_shared_store(located.url, key),
        None => replica,
    })
}

impl<T, KS, P> CoreDurable<T, (), KS, P>
where
    T: Transport + MaybeSend + 'static,
    T::Error: Display,
    KS: ReplicaKeyStore<Error = ClientError> + MaybeSend + 'static,
    P: ReplicaPlace,
{
    /// Connect with the durable replica, returning the connected, unstarted
    /// connection for a caller that drives it frame by frame.
    ///
    /// The driver API is the frame-by-frame surface, one `pump_one` per
    /// frame with the subscription declared in between. A build that names
    /// content cannot use this terminal, because the content handle attaches
    /// to a running client and there is none here.
    ///
    /// # Errors
    ///
    /// [`ClientError`] on a key, dial, database, or handshake failure,
    /// including a first dial that fails, since nothing here retries it.
    pub async fn connect_driven(self) -> Result<ConnettoConnection<T>, ClientError> {
        Box::pin(async move { self.driven().await?.connect().await }).await
    }

    /// Open the durable replica with no transport, loading and merging the
    /// durable share-key store before the unstarted connection is returned
    /// for a caller that attaches one by hand later.
    /// [`connect_driven`](Self::connect_driven) without the dial.
    ///
    /// # Errors
    ///
    /// [`ClientError`] on a key, database, or cipher failure.
    pub async fn open_driven(self) -> Result<ConnettoConnection<T>, ClientError> {
        self.driven().await?.open_prepared().await
    }

    /// The durable build's driven inputs, once its key is resolved.
    async fn driven(self) -> Result<Driven<T>, ClientError> {
        let DurableResolved {
            base,
            name,
            caller,
            login,
            token_source,
            verified_email,
            key,
            located,
            shared,
            custody,
            share_key_store,
            ..
        } = self.resolve().await?;
        Ok(Driven {
            base,
            client_id: name,
            login: Some(login),
            caller: Some(caller),
            verified_email,
            custody,
            token_source,
            replica: DrivenReplica::Encrypted {
                located,
                key,
                shared: shared.map(Box::new),
            },
            share_key_store: Some(share_key_store),
        })
    }
}

/// Where a driven terminal opens its replica.
enum DrivenReplica {
    /// In process, with the device-private tier when the schema has one.
    InMemory,
    /// The located file under its key.
    Encrypted {
        located: Located,
        key: ReplicaKey,
        shared: Option<Box<(Located, ReplicaKey)>>,
    },
}

/// The owned inputs every driven terminal runs, so the connect and the open
/// build the replica and the config one way on every stage.
struct Driven<T: Transport> {
    base: Base<T, ()>,
    client_id: String,
    login: Option<Grant>,
    caller: Option<rosetta_uuid::Uuid>,
    verified_email: Option<String>,
    custody: Custody,
    token_source: Option<AccessTokenSource>,
    replica: DrivenReplica,
    /// The share keys the build presents, when the build is durable.
    share_key_store: Option<ShareKeyPersistence>,
}

impl<T> Driven<T>
where
    T: Transport + MaybeSend + 'static,
    T::Error: Display,
{
    /// The client config the stage's identity and custody make.
    fn config(&self) -> ClientConfig {
        let config = build_config(
            &self.base.schema,
            &self.base.tuning,
            &self.client_id,
            self.login.clone(),
            self.caller.as_ref(),
            self.verified_email.clone(),
            self.custody,
        );
        fold_config_aspects(config, self.base.share_keys.clone())
            .with_optional_content_hooks(self.base.content_hooks)
    }

    /// Open the replica, then dial once, failing when the dial fails.
    async fn connect(self) -> Result<ConnettoConnection<T>, ClientError> {
        let config = self.config();
        let Self {
            mut base,
            token_source,
            replica,
            share_key_store,
            ..
        } = self;
        let tier = base.schema.local_tier_ddl().map(str::to_owned);
        match replica {
            DrivenReplica::InMemory => {
                let replica = in_memory_replica(tier.as_deref());
                offline_connect_core(
                    &replica,
                    &base.schema,
                    &config,
                    true,
                    token_source,
                    &mut base.dialer,
                    FirstDial::Required,
                    share_key_store,
                )
                .await
            }
            DrivenReplica::Encrypted {
                located,
                key,
                shared,
            } => {
                let fresh = !located.exists;
                let replica = open_encrypted_replica(
                    &located.url,
                    &key,
                    fresh,
                    tier.as_ref(),
                    shared.map(|shared| *shared),
                )?;
                offline_connect_core(
                    &replica,
                    &base.schema,
                    &config,
                    fresh,
                    token_source,
                    &mut base.dialer,
                    FirstDial::Required,
                    share_key_store,
                )
                .await
            }
        }
    }

    /// Open the replica with no transport.
    fn open(self) -> Result<ConnettoConnection<T>, ClientError> {
        let config = self.config();
        let Self {
            base,
            token_source,
            replica,
            share_key_store,
            ..
        } = self;
        let tier = base.schema.local_tier_ddl().map(str::to_owned);
        match replica {
            DrivenReplica::InMemory => {
                let replica = in_memory_replica(tier.as_deref());
                open_driven_core(
                    &replica,
                    &base.schema,
                    &config,
                    true,
                    token_source,
                    share_key_store,
                )
            }
            DrivenReplica::Encrypted {
                located,
                key,
                shared,
            } => {
                let fresh = !located.exists;
                let replica = open_encrypted_replica(
                    &located.url,
                    &key,
                    fresh,
                    tier.as_ref(),
                    shared.map(|shared| *shared),
                )?;
                open_driven_core(
                    &replica,
                    &base.schema,
                    &config,
                    fresh,
                    token_source,
                    share_key_store,
                )
            }
        }
    }

    /// Load durable authorization before exposing the offline replica.
    async fn open_prepared(self) -> Result<ConnettoConnection<T>, ClientError> {
        let persistent = self.share_key_store.is_some();
        let mut conn = self.open()?;
        if persistent {
            conn.prepare_share_keys().await?;
        }
        Ok(conn)
    }
}

/// What the shared connect does when its one dial fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FirstDial {
    /// A running client starts offline and its reconnect loop attaches later.
    MayFail,
    /// A driven connection has no loop to retry, so the build fails.
    Required,
}

/// The shared connect opens the replica so local reads answer at once, then
/// tries one dial and attaches it on success. A refusal no retry can cure
/// fails the build either way, an unanswered handshake or an attach that moved
/// a writer to a fresh one starts offline when a reconnect loop will redial,
/// and any other failure follows `first_dial`.
/// The replica is opened by the caller, which knows its storage.
#[expect(
    clippy::too_many_arguments,
    reason = "Replica, credentials and first-dial policy are independent inputs."
)]
pub(crate) async fn offline_connect_core<T, S>(
    replica: &Replica<'_, S>,
    schema: &SyncSchema,
    config: &ClientConfig,
    fresh: bool,
    token_source: Option<AccessTokenSource>,
    dialer: &mut BoxedDialer<T>,
    first_dial: FirstDial,
    share_key_store: Option<ShareKeyPersistence>,
) -> Result<ConnettoConnection<T>, ClientError>
where
    T: Transport + MaybeSend + 'static,
    T::Error: Display,
    S: ReplicaStorage,
{
    tracing::debug!(stage = "connection_open", "client startup");
    let mut conn = if fresh {
        ConnettoConnection::open(replica, schema.replica_ddl(), config, None)
    } else {
        ConnettoConnection::open_existing(replica, schema.replica_ddl(), config, None)
    }?;
    // The durable share keys load before the first dial, so a build that
    // starts offline already carries the durable set when its first query
    // runs.
    let persistent = share_key_store.is_some();
    if let Some(store) = share_key_store {
        conn.initialize_share_key_store(store);
    }
    if persistent {
        tracing::debug!(stage = "share_keys", "client startup");
        conn.prepare_share_keys().await?;
    }
    tracing::debug!(stage = "dial", "client startup");
    match dialer.connect().await {
        Ok(transport) => {
            tracing::debug!(stage = "attach", "client startup");
            match conn.attach(transport).await {
                // A handshake that drew no answer, or a writer the attach moved
                // to a fresh one (R70 decision 21), starts a running client
                // offline, its reconnect loop redialing.
                Err(err)
                    if (matches!(err, ClientError::HandshakeUnanswered)
                        || err.is_writer_rebase())
                        && first_dial == FirstDial::MayFail =>
                {
                    tracing::warn!(error = %err, "the first attach failed, starting offline");
                }
                Err(err) => return Err(err),
                Ok(()) => {}
            }
        }
        Err(err) => {
            if err.is_permanent() || first_dial == FirstDial::Required {
                return Err(dial_error(err));
            }
            tracing::warn!(
                error = %err,
                "no server reachable on the first dial, starting offline"
            );
        }
    }
    Ok(match token_source {
        Some(source) => conn.with_token_source(source),
        None => conn,
    })
}

/// The shared driven open, which opens the replica offline with no transport
/// at all for a caller that attaches one by hand later. [`offline_connect_core`]
/// minus the dial.
pub(crate) fn open_driven_core<T, S>(
    replica: &Replica<'_, S>,
    schema: &SyncSchema,
    config: &ClientConfig,
    fresh: bool,
    token_source: Option<AccessTokenSource>,
    share_key_store: Option<ShareKeyPersistence>,
) -> Result<ConnettoConnection<T>, ClientError>
where
    T: Transport,
    S: ReplicaStorage,
{
    let mut conn = if fresh {
        ConnettoConnection::open(replica, schema.replica_ddl(), config, None)
    } else {
        ConnettoConnection::open_existing(replica, schema.replica_ddl(), config, None)
    }?;
    if let Some(store) = share_key_store {
        conn.initialize_share_key_store(store);
    }
    Ok(match token_source {
        Some(source) => conn.with_token_source(source),
        None => conn,
    })
}

/// Dial, connect, start the pump, gate and attach content. The replica is
/// opened by the caller, which knows its storage.
pub(crate) async fn run_core<T, C, S>(
    replica: &Replica<'_, S>,
    base: Base<T, C>,
    inputs: RunInputs,
) -> Result<(CoreClient<T, C::Handle>, CorePump), ClientError>
where
    T: Transport + MaybeSend + 'static,
    T::Error: Display,
    C: AttachContent<T>,
    S: ReplicaStorage,
{
    let Base {
        schema,
        tuning,
        policy,
        content,
        share_keys,
        mut dialer,
        sleeper,
        // Taken by the signed-in and durable stages before run_core.
        client_id: _,
        content_hooks,
    } = base;
    let config = build_config(
        &schema,
        &tuning,
        &inputs.client_id,
        inputs.login,
        inputs.caller.as_ref(),
        inputs.verified_email,
        inputs.custody,
    );
    // A browser worker names the hooks before its hub installs content.
    let content_hooks = content_hooks.or_else(|| content.is_some().then(C::content_hooks));
    let config = fold_config_aspects(config, share_keys).with_optional_content_hooks(content_hooks);
    // Boxed, so the open's frames never sit beside the pump in this future.
    let conn = Box::pin(offline_connect_core(
        replica,
        &schema,
        &config,
        inputs.fresh,
        inputs.token_source,
        &mut dialer,
        FirstDial::MayFail,
        inputs.share_key_store,
    ))
    .await?;
    let sleeper = sleeper.unwrap_or_else(default_sleeper);
    let (client, pump) = ConnettoClient::with_reconnect(conn, dialer, sleeper, policy);
    // Content attaches before the gate arms, since its heal pass reads the
    // replica through the client.
    let content = match content {
        Some(content) => {
            tracing::debug!(stage = "content", "client startup");
            Some(
                content
                    .attach(client.clone(), inputs.root_key, inputs.place)
                    .await?,
            )
        }
        None => None,
    };
    if let Some((gate, mechanism)) = inputs.gate {
        arm_launch_gate(&client, gate, mechanism).await?;
    }
    let pump: CorePump = Box::pin(pump);
    tracing::debug!(stage = "complete", "client startup");
    Ok((
        CoreClient {
            client,
            content,
            custody: inputs.custody,
        },
        pump,
    ))
}

/// Open a client through `open` while holding an entry in the process registry, keyed by the replica at `path`.
#[cfg(feature = "native-transport")]
async fn registered<T, H>(
    path: Option<String>,
    open: impl Future<Output = Result<(CoreClient<T, H>, CorePump), ClientError>>,
) -> Result<(CoreClient<T, H>, CorePump), ClientError>
where
    T: Transport + MaybeSend + 'static,
    T::Error: Display,
    H: 'static,
{
    let super::background::LaunchClaim::Open(slot) = super::background::PROCESS
        .claim_launch::<CoreClient<T, H>>(path.as_deref())
        .await?
    else {
        unreachable!("a run only hands over a native client")
    };
    let (client, pump) = open.await?;
    slot.opened(path, client.client().catch_up_target());
    Ok((client, slot.held_by(pump)))
}

/// Resolve the launch prompt before the client is handed back, as the
/// browser's boot waits on its unlock, so nothing the application starts
/// meets the lock, then arm the client's re-check. A launch whose sign-in
/// already read the secrets behind the platform's verification asks nothing
/// more.
///
/// # Errors
///
/// [`ClientError::Locked`] when the user dismisses the prompt.
pub(crate) async fn arm_launch_gate<T>(
    client: &ConnettoClient<T>,
    gate: Gate,
    mechanism: Arc<dyn GateMechanism>,
) -> Result<(), ClientError>
where
    T: Transport + MaybeSend + 'static,
    T::Error: Display,
{
    if !mechanism.is_open() {
        tracing::debug!(stage = "gate_prompt", "client startup");
        if mechanism.ask().await == GateAskOutcome::Dismissed {
            return Err(ClientError::Locked);
        }
    }
    tracing::debug!(stage = "gate_enable", "client startup");
    client.enable_verified_gate(gate.recheck(), mechanism).await;
    Ok(())
}

/// The no-content seam. A build that names no content still rides the same
/// `with_content`-typed path, with the identity attach.
impl<T: Transport> AttachContent<T> for () {
    type Handle = ();

    #[expect(
        clippy::manual_async_fn,
        reason = "the body must stay a no-capture async block: `client` is `ConnettoClient<T>` under a bare `T: Transport` bound, which is not `Send`, so an `async fn` (which captures its parameters into the future) would make the returned future non-`Send` and violate the `MaybeSend` bound"
    )]
    fn attach(
        self,
        _client: ConnettoClient<T>,
        _root_key: [u8; 32],
        _place: ContentPlace,
    ) -> impl Future<Output = Result<(), ClientError>> + MaybeSend {
        async { Ok(()) }
    }
}

#[cfg(test)]
mod tests {
    use connetto_core::custody::{Custody, NoGate};

    use super::custody_of;

    #[test]
    fn a_build_reports_the_weakest_claim_of_the_stores_it_uses() {
        let offerable = Custody::Unverified(NoGate::Offerable);
        let unsupported = Custody::Unverified(NoGate::Unsupported);
        assert_eq!(
            custody_of(&[Custody::Verified, Custody::Verified]),
            Custody::Verified
        );
        assert_eq!(custody_of(&[Custody::Verified, offerable]), offerable);
        assert_eq!(custody_of(&[unsupported, Custody::Verified]), unsupported);
        assert_eq!(
            custody_of(&[offerable, Custody::Ephemeral]),
            Custody::Ephemeral
        );
    }
}
