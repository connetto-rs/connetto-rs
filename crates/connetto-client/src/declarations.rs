//! The `Kept` and `Waking` declarations a caller stores on the device, and
//! what the connection tells the server about the `Waking` ones (R101).
//!
//! A declaration lives in the replica beside the subscription set, keyed by
//! its spec's name and serialized value, and holds the wire subscriptions
//! that keep its rows covered. The replica belongs to one caller, so the rows
//! of another caller wait in its own replica. Every event against every
//! situation is the R101 table in `plans/master-implementation-plan.md`.
//!
//! A relay tab stores nothing of its own. It asks its worker, which stores
//! the declaration in the worker's replica and states every cause to every
//! tab.

use core::time::Duration;
use std::collections::{BTreeMap, HashMap, HashSet};

use connetto_core::messages::{
    ControlMessage, DurableAcknowledge, DurableAlert, DurableAnswer, DurableBoundary, DurableCause,
    DurableDeclare, DurableEnd, DurableList, DurableListAnswer, DurableListed, DurableOutcome,
    DurableRefusal, DurableRetired, DurableState, Lifetime, Retirement, SubscriptionSpec,
    TabDeclaration, TabDeclare, TabDeclareAnswer, TabDeclareOutcome, TabRelease,
};
use connetto_core::traits::Transport;
use diesel::prelude::*;
use diesel::sqlite::SqliteConnection;

use crate::away::{Clock, SystemClock};
use crate::{ClientError, ClientEvent, ConnettoConnection, ExemptWrites, subscriptions};

/// DDL for the stored declarations and the subscriptions each holds. Written
/// only under capture suspension, like the rest of `_connetto_*`.
pub(crate) const DECLARATION_DDL: &str = "CREATE TABLE IF NOT EXISTS _connetto_declaration \
    (id INTEGER PRIMARY KEY, name TEXT NOT NULL, key TEXT NOT NULL, \
    waking BOOLEAN NOT NULL, alert TEXT, spec TEXT NOT NULL, instance BIGINT, \
    owed INTEGER, cause TEXT, generation BIGINT NOT NULL, UNIQUE (name, key)); \
    CREATE TABLE IF NOT EXISTS _connetto_declaration_hold \
    (declaration_id INTEGER NOT NULL, subscription_id TEXT NOT NULL, \
    PRIMARY KEY (declaration_id, subscription_id))";

diesel::table! {
    /// One stored declaration.
    #[sql_name = "_connetto_declaration"]
    declaration (id) {
        /// Surrogate key.
        id -> Integer,
        /// The spec's stable name.
        name -> Text,
        /// The spec's serialized value.
        key -> Text,
        /// Whether it is declared `Waking`, false for `Kept`.
        waking -> Bool,
        /// The alert it was last declared `Waking` with, as JSON.
        alert -> Nullable<Text>,
        /// The query the server holds, as JSON.
        spec -> Text,
        /// The instance the server last answered.
        instance -> Nullable<BigInt>,
        /// The operation the server is owed.
        owed -> Nullable<Integer>,
        /// The cause its handles report, as JSON.
        cause -> Nullable<Text>,
        /// Bumped at every change the application makes, so an answer to an
        /// operation the application has since changed settles nothing more.
        generation -> BigInt,
    }
}

diesel::table! {
    /// One subscription a declaration holds.
    #[sql_name = "_connetto_declaration_hold"]
    hold (declaration_id, subscription_id) {
        /// The declaration.
        declaration_id -> Integer,
        /// The wire subscription it keeps live.
        subscription_id -> Text,
    }
}

/// The operation a stored declaration owes the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Owed {
    /// Declare it.
    Declare,
    /// Release its instance and forget it.
    Release,
    /// End its instance and keep it on the device.
    Keep,
}

impl Owed {
    const fn code(self) -> i32 {
        match self {
            Self::Declare => 0,
            Self::Release => 1,
            Self::Keep => 2,
        }
    }

    fn of(code: i32) -> Result<Self, ClientError> {
        match code {
            0 => Ok(Self::Declare),
            1 => Ok(Self::Release),
            2 => Ok(Self::Keep),
            _ => Err(malformed()),
        }
    }
}

/// One stored declaration, decoded.
#[derive(Debug, Clone)]
pub(crate) struct Stored {
    id: i32,
    name: String,
    key: String,
    waking: bool,
    alert: Option<DurableAlert>,
    spec: SubscriptionSpec,
    instance: Option<u64>,
    owed: Option<Owed>,
    cause: Option<Retirement>,
    generation: i64,
}

impl Stored {
    /// The cause its handles report.
    const fn retirement(&self) -> Option<Retirement> {
        self.cause
    }

    /// A declaration event naming this row's current cause.
    fn event(&self) -> ClientEvent {
        ClientEvent::Declaration {
            name: self.name.clone(),
            key: self.key.clone(),
            retirement: self.retirement(),
        }
    }
}

type Row = (
    i32,
    String,
    String,
    bool,
    Option<String>,
    String,
    Option<i64>,
    Option<i32>,
    Option<String>,
    i64,
);

fn malformed() -> ClientError {
    ClientError::Session("a stored declaration is malformed".to_owned())
}

fn decode(row: Row) -> Result<Stored, ClientError> {
    let (id, name, key, waking, alert, spec, instance, owed, cause, generation) = row;
    Ok(Stored {
        id,
        name,
        key,
        waking,
        alert: alert
            .map(|alert| serde_json::from_str(&alert))
            .transpose()
            .map_err(|_| malformed())?,
        spec: serde_json::from_str(&spec).map_err(|_| malformed())?,
        instance: instance
            .map(|instance| u64::try_from(instance).map_err(|_| malformed()))
            .transpose()?,
        owed: owed.map(Owed::of).transpose()?,
        cause: cause
            .map(|cause| serde_json::from_str(&cause))
            .transpose()
            .map_err(|_| malformed())?,
        generation,
    })
}

fn encode<V: serde::Serialize>(value: &V) -> Result<String, ClientError> {
    serde_json::to_string(value).map_err(|error| ClientError::Session(error.to_string()))
}

fn columns() -> (
    declaration::id,
    declaration::name,
    declaration::key,
    declaration::waking,
    declaration::alert,
    declaration::spec,
    declaration::instance,
    declaration::owed,
    declaration::cause,
    declaration::generation,
) {
    (
        declaration::id,
        declaration::name,
        declaration::key,
        declaration::waking,
        declaration::alert,
        declaration::spec,
        declaration::instance,
        declaration::owed,
        declaration::cause,
        declaration::generation,
    )
}

/// Every stored declaration, in insertion order.
fn all(db: &mut SqliteConnection) -> Result<Vec<Stored>, ClientError> {
    declaration::table
        .select(columns())
        .order(declaration::id)
        .load::<Row>(db)?
        .into_iter()
        .map(decode)
        .collect()
}

/// The declaration under `name` and `key`.
fn find(db: &mut SqliteConnection, name: &str, key: &str) -> Result<Option<Stored>, ClientError> {
    declaration::table
        .filter(declaration::name.eq(name))
        .filter(declaration::key.eq(key))
        .select(columns())
        .first::<Row>(db)
        .optional()?
        .map(decode)
        .transpose()
}

/// The declaration with `id`.
fn by_id(db: &mut SqliteConnection, id: i32) -> Result<Option<Stored>, ClientError> {
    declaration::table
        .find(id)
        .select(columns())
        .first::<Row>(db)
        .optional()?
        .map(decode)
        .transpose()
}

/// Write every column of `stored` but its identity.
fn save(db: &mut SqliteConnection, stored: &Stored) -> Result<(), ClientError> {
    diesel::update(declaration::table.find(stored.id))
        .set((
            declaration::waking.eq(stored.waking),
            declaration::alert.eq(stored.alert.as_ref().map(encode).transpose()?),
            declaration::spec.eq(encode(&stored.spec)?),
            declaration::instance.eq(stored
                .instance
                .map(|instance| i64::try_from(instance).map_err(|_| malformed()))
                .transpose()?),
            declaration::owed.eq(stored.owed.map(Owed::code)),
            declaration::cause.eq(stored.cause.as_ref().map(encode).transpose()?),
            declaration::generation.eq(stored.generation),
        ))
        .execute(db)?;
    Ok(())
}

/// Insert a fresh declaration, answering it with its id.
fn insert(
    db: &mut SqliteConnection,
    name: &str,
    key: &str,
    alert: Option<&DurableAlert>,
    spec: &SubscriptionSpec,
) -> Result<Stored, ClientError> {
    diesel::insert_into(declaration::table)
        .values((
            declaration::name.eq(name),
            declaration::key.eq(key),
            declaration::waking.eq(alert.is_some()),
            declaration::alert.eq(alert.map(encode).transpose()?),
            declaration::spec.eq(encode(spec)?),
            declaration::owed.eq(alert.map(|_| Owed::Declare.code())),
            declaration::generation.eq(0_i64),
        ))
        .execute(db)?;
    find(db, name, key)?.ok_or_else(malformed)
}

/// Hold `subscriptions` for the declaration `id`, so none of them expires
/// while it stands.
fn add_holds(
    db: &mut SqliteConnection,
    id: i32,
    subscriptions: &[String],
) -> Result<(), ClientError> {
    for subscription in subscriptions {
        diesel::insert_or_ignore_into(hold::table)
            .values((
                hold::declaration_id.eq(id),
                hold::subscription_id.eq(subscription),
            ))
            .execute(db)?;
        subscriptions::hold(db, subscription)?;
    }
    Ok(())
}

/// The subscription a declaration `id` holding [`Holds::Own`] opens for itself.
fn own_subscription(id: i32) -> String {
    format!("declared-{id}")
}

/// Drop every hold of the declaration `id`, and answer its own subscription,
/// which no other declaration holds, for the caller to end. A subscription a
/// handle follows starts its grace when its last handle drops.
fn drop_holds(db: &mut SqliteConnection, id: i32) -> Result<Option<String>, ClientError> {
    let own = own_subscription(id);
    let held: Vec<String> = diesel::delete(hold::table.filter(hold::declaration_id.eq(id)))
        .returning(hold::subscription_id)
        .get_results(db)?;
    Ok(held.contains(&own).then_some(own))
}

/// Forget the declaration `id` and its holds.
fn delete(db: &mut SqliteConnection, id: i32) -> Result<(), ClientError> {
    drop_holds(db, id)?;
    diesel::delete(declaration::table.find(id)).execute(db)?;
    Ok(())
}

/// The subscriptions some declaration holds, which never expire.
pub(crate) fn held(db: &mut SqliteConnection) -> Result<HashSet<String>, ClientError> {
    Ok(hold::table
        .select(hold::subscription_id)
        .distinct()
        .load::<String>(db)?
        .into_iter()
        .collect())
}

/// Whether a cause is one a fresh server engine caused, so the client
/// declares it again by itself (R101 decision 5).
const fn redeclared(cause: DurableCause) -> bool {
    matches!(
        cause,
        DurableCause::Context | DurableCause::FeedGap | DurableCause::Engine
    )
}

/// The bound a declaration, an end or a list waits on its answer for.
const ANSWER_WAIT: Duration = Duration::from_secs(30);

static NEXT_REQUEST: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

fn request_id() -> String {
    format!(
        "durable-{}",
        NEXT_REQUEST.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
    )
}

/// A declaration, release or move to `Kept` on the wire.
#[derive(Debug)]
struct Sent {
    declaration: i32,
    op: Owed,
    generation: i64,
    deadline: Duration,
}

/// The list on the wire, naming the declarations in its order.
#[derive(Debug)]
struct ListSent {
    request_id: String,
    declarations: Vec<(i32, i64)>,
    deadline: Duration,
}

/// What a connection's current wire owes and awaits for its declarations.
/// None of it outlives the wire, the stored rows carrying what is owed.
#[derive(Debug, Default)]
pub(crate) struct DurableRun {
    sent: HashMap<String, Sent>,
    list: Option<ListSent>,
    /// The attach still owes its list.
    list_owed: bool,
    /// The list of this attach was answered.
    listed: bool,
    /// Coverage was published on this attach.
    covered: bool,
    /// The newest unread boundary of each instance, acknowledged once the
    /// replica holds its rows and the application is on screen.
    unread: BTreeMap<u64, DurableBoundary>,
    /// Declarations whose answer was unsettled, waiting for the next attach.
    parked: HashSet<i32>,
    /// A rate limit's end, before which nothing is declared or ended.
    retry_at: Option<Duration>,
}

impl DurableRun {
    fn is_sent(&self, id: i32) -> bool {
        self.sent.values().any(|sent| sent.declaration == id)
    }

    /// The earliest answer bound or retry, for the connection's timer.
    pub(crate) fn deadline(&self) -> Option<Duration> {
        self.sent
            .values()
            .map(|sent| sent.deadline)
            .chain(self.list.as_ref().map(|list| list.deadline))
            .chain(self.retry_at)
            .min()
    }

    /// Whether an answer overran its bound at `now`.
    pub(crate) fn overran(&self, now: Duration) -> bool {
        self.sent.values().any(|sent| now >= sent.deadline)
            || self.list.as_ref().is_some_and(|list| now >= list.deadline)
    }

    /// Forget everything the wire carried, its operations owed again.
    pub(crate) fn disconnected(&mut self) {
        self.sent.clear();
        self.list = None;
        self.list_owed = false;
        self.listed = false;
        self.covered = false;
        self.unread.clear();
    }

    /// Hold `through` as `instance`'s unread boundary unless a newer one is
    /// held, since a list read before a change can be answered after it.
    pub(crate) fn changed(&mut self, instance: u64, through: DurableBoundary) {
        let held = self.unread.entry(instance).or_insert(through);
        *held = through.max(*held);
    }

    /// Coverage was published.
    pub(crate) const fn covered(&mut self) {
        self.covered = true;
    }
}

/// How a stored declaration holds its subscriptions.
pub(crate) enum Holds {
    /// These wire subscriptions, which a handle already declared.
    These(Vec<String>),
    /// One subscription of the declaration's own query, which the connection
    /// declares, or none for a query reading a device-private table.
    Own,
}

impl<T> ConnettoConnection<T>
where
    T: Transport,
    T::Error: core::fmt::Display,
{
    /// Store `spec` as a `Kept` or `Waking` declaration under `name` and
    /// `key`, holding `holds`, and answer the cause its handles report.
    ///
    /// # Errors
    ///
    /// [`ClientError::DeclarationNeedsLogin`] for a caller with no login,
    /// [`ClientError::WakingReadsLocal`] for a `Waking` query reading a
    /// device-private table, and [`ClientError`] when the replica rejects
    /// the write or a subscription cannot be sent.
    pub(crate) async fn declare_stored(
        &mut self,
        name: &str,
        key: &str,
        spec: SubscriptionSpec,
        lifetime: &Lifetime,
        holds: Holds,
    ) -> Result<Option<Retirement>, ClientError> {
        if self.config.login.is_none() && self.token_source.is_none() {
            return Err(ClientError::DeclarationNeedsLogin);
        }
        let alert = match lifetime {
            Lifetime::Kept => None,
            Lifetime::Waking(alert) => Some(alert.clone()),
            Lifetime::Element | Lifetime::App => {
                return Err(ClientError::Session(
                    "only a Kept or Waking declaration is stored".to_owned(),
                ));
            }
        };
        let reads_local = self
            .subscription_tables(&spec)?
            .iter()
            .any(|table| self.local_tables().contains(table));
        if alert.is_some() && reads_local {
            return Err(ClientError::WakingReadsLocal);
        }
        let existing = find(&mut self.db, name, key)?;
        let sent = existing
            .as_ref()
            .is_some_and(|stored| self.durable_run.is_sent(stored.id));
        let opens_own = matches!(holds, Holds::Own) && !reads_local;
        self.prune_expired_holders()?;
        let stored = self.change_subscriptions(|db| {
            let stored = match existing {
                None => insert(db, name, key, alert.as_ref(), &spec)?,
                Some(mut stored) => {
                    if apply_declare(&mut stored, alert, spec, sent) {
                        stored.generation += 1;
                        save(db, &stored)?;
                    }
                    stored
                }
            };
            match &holds {
                Holds::These(subscriptions) => add_holds(db, stored.id, subscriptions)?,
                Holds::Own if opens_own => {
                    let subscription = own_subscription(stored.id);
                    subscriptions::remember(
                        db,
                        &subscription,
                        &stored.spec,
                        subscriptions::DEFAULT_GRACE,
                    )?;
                    add_holds(db, stored.id, &[subscription])?;
                }
                Holds::Own => {}
            }
            Ok(stored)
        })?;
        if opens_own && self.is_connected() {
            self.send_subscribe(&own_subscription(stored.id), stored.spec.clone())
                .await?;
        }
        self.notices.push_back(stored.event());
        self.send_durable_protocol().await?;
        Ok(stored.retirement())
    }

    /// Release the stored declaration under `name` and `key`, its handles
    /// reporting [`DurableCause::Released`]. Unknown declarations are a
    /// no-op.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the replica rejects the write.
    pub(crate) async fn release_stored(
        &mut self,
        name: &str,
        key: &str,
    ) -> Result<(), ClientError> {
        let Some(mut stored) = find(&mut self.db, name, key)? else {
            return Ok(());
        };
        if stored.owed == Some(Owed::Release) {
            return Ok(());
        }
        let sent = self.durable_run.is_sent(stored.id);
        let own = self.change_subscriptions(|db| {
            let own = drop_holds(db, stored.id)?;
            if stored.instance.is_some() || sent {
                stored.waking = false;
                stored.owed = Some(Owed::Release);
                stored.cause = Some(Retirement::Retired(DurableCause::Released));
                stored.generation += 1;
                save(db, &stored)?;
            } else {
                delete(db, stored.id)?;
            }
            Ok(own)
        })?;
        self.notices.push_back(ClientEvent::Declaration {
            name: stored.name,
            key: stored.key,
            retirement: Some(Retirement::Retired(DurableCause::Released)),
        });
        if let Some(own) = own {
            self.unsubscribe(&own).await?;
        }
        self.send_durable_protocol().await
    }

    /// Every stored declaration the application has not released, as name
    /// and key, in the order they were first declared.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the replica cannot be read.
    pub fn declarations(&mut self) -> Result<Vec<(String, String)>, ClientError> {
        if self.is_relay_mirror() {
            return Ok(self.relay_declarations.clone());
        }
        Ok(all(&mut self.db)?
            .into_iter()
            .filter(|stored| stored.owed != Some(Owed::Release))
            .map(|stored| (stored.name, stored.key))
            .collect())
    }

    /// Every stored declaration the application has not released, with the
    /// cause its handles report, as a worker states them to a fresh tab.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the replica cannot be read.
    pub fn declaration_causes(&mut self) -> Result<Vec<TabDeclaration>, ClientError> {
        Ok(all(&mut self.db)?
            .into_iter()
            .filter(|stored| stored.owed != Some(Owed::Release))
            .map(|stored| TabDeclaration {
                retirement: stored.retirement(),
                name: stored.name,
                key: stored.key,
            })
            .collect())
    }

    /// Store `spec` as a `Kept` or `Waking` declaration for a relay tab,
    /// holding a subscription of its own query, and answer the tab.
    pub async fn declare_for_tab(&mut self, request: TabDeclare) -> TabDeclareAnswer {
        let outcome = match self
            .declare_stored(
                &request.name,
                &request.key,
                request.spec,
                &request.lifetime,
                Holds::Own,
            )
            .await
        {
            Ok(retirement) => TabDeclareOutcome::Stored(retirement),
            Err(ClientError::Locked) => TabDeclareOutcome::Locked,
            Err(ClientError::DeclarationNeedsLogin) => TabDeclareOutcome::Anonymous,
            Err(other) => TabDeclareOutcome::Refused(other.to_string()),
        };
        TabDeclareAnswer {
            request_id: request.request_id,
            outcome,
        }
    }

    /// Release a relay tab's stored declaration and answer the tab.
    pub async fn release_for_tab(&mut self, request: TabRelease) -> TabDeclareAnswer {
        let outcome = match self.release_stored(&request.name, &request.key).await {
            Ok(()) => TabDeclareOutcome::Stored(Some(Retirement::Retired(DurableCause::Released))),
            Err(ClientError::Locked) => TabDeclareOutcome::Locked,
            Err(other) => TabDeclareOutcome::Refused(other.to_string()),
        };
        TabDeclareAnswer {
            request_id: request.request_id,
            outcome,
        }
    }

    /// Ask a relay tab's worker to store a declaration, and the receiver
    /// the cause it holds arrives on, within the relay request bound.
    ///
    /// The receiver fails at once when the connection drops.
    pub(crate) async fn ask_relay_declare(
        &mut self,
        name: &str,
        key: &str,
        spec: SubscriptionSpec,
        lifetime: Lifetime,
    ) -> Result<tokio::sync::oneshot::Receiver<Result<Option<Retirement>, ClientError>>, ClientError>
    {
        let request_id = crate::declare_request_id();
        self.send_relay_declaration(ControlMessage::TabDeclare(TabDeclare {
            request_id: request_id.clone(),
            name: name.to_owned(),
            key: key.to_owned(),
            spec,
            lifetime,
        }))
        .await?;
        Ok(self.wait_relay_declaration(request_id))
    }

    /// Ask a relay tab's worker to release a declaration, and the receiver
    /// its answer arrives on, within the relay request bound.
    ///
    /// The receiver fails at once when the connection drops.
    pub(crate) async fn ask_relay_release(
        &mut self,
        name: &str,
        key: &str,
    ) -> Result<tokio::sync::oneshot::Receiver<Result<Option<Retirement>, ClientError>>, ClientError>
    {
        let request_id = crate::declare_request_id();
        self.send_relay_declaration(ControlMessage::TabRelease(TabRelease {
            request_id: request_id.clone(),
            name: name.to_owned(),
            key: key.to_owned(),
        }))
        .await?;
        Ok(self.wait_relay_declaration(request_id))
    }

    async fn send_relay_declaration(&mut self, request: ControlMessage) -> Result<(), ClientError> {
        self.wire()?
            .transport
            .send_control(request)
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))
    }

    fn wait_relay_declaration(
        &mut self,
        request_id: String,
    ) -> tokio::sync::oneshot::Receiver<Result<Option<Retirement>, ClientError>> {
        let receiver = crate::relay_wait(&mut self.relay_declare_waits, request_id);
        self.recompute_share_key_deadline();
        receiver
    }

    /// Hand a worker's declaration answer to the call waiting on it. An
    /// answer nobody waits for arrived after its wait ended, and is dropped.
    pub(crate) fn settle_relay_declare(&mut self, answer: TabDeclareAnswer) {
        let Some(wait) = self.relay_declare_waits.remove(&answer.request_id) else {
            tracing::debug!(request_id = %answer.request_id, "a declaration answer arrived after its wait");
            return;
        };
        let outcome = match answer.outcome {
            TabDeclareOutcome::Stored(retirement) => Ok(retirement),
            TabDeclareOutcome::Locked => Err(ClientError::Locked),
            TabDeclareOutcome::Anonymous => Err(ClientError::DeclarationNeedsLogin),
            TabDeclareOutcome::Refused(detail) => Err(ClientError::Session(detail)),
        };
        let _ = wait.answer.send(outcome);
        self.recompute_share_key_deadline();
    }

    /// Record a cause the worker stated, listing the declaration until it
    /// is released.
    pub(crate) fn relayed_declaration(&mut self, declaration: TabDeclaration) -> ClientEvent {
        let TabDeclaration {
            name,
            key,
            retirement,
        } = declaration;
        let listed = self
            .relay_declarations
            .iter()
            .position(|(listed_name, listed_key)| *listed_name == name && *listed_key == key);
        let released = retirement == Some(Retirement::Retired(DurableCause::Released));
        match (listed, released) {
            (Some(position), true) => {
                self.relay_declarations.remove(position);
            }
            (None, false) => self.relay_declarations.push((name.clone(), key.clone())),
            (Some(_), false) | (None, true) => {}
        }
        ClientEvent::Declaration {
            name,
            key,
            retirement,
        }
    }

    /// Start a fresh wire's declaration work, `hosted` saying whether its
    /// server hosts the durable engine.
    pub(crate) fn durable_attached(&mut self, hosted: bool) -> Result<(), ClientError> {
        self.durable_run.disconnected();
        self.durable_run.parked.clear();
        self.durable_run.list_owed = hosted;
        let mut rows = all(&mut self.db)?;
        for stored in &mut rows {
            let unhosted = Some(Retirement::Refused(DurableRefusal::Unhosted));
            if hosted && !stored.waking && stored.cause == unhosted {
                stored.waking = true;
                stored.cause = None;
                stored.owed = Some(Owed::Declare);
                let _suspended = ExemptWrites::raise(&self.write_flags);
                save(&mut self.db, stored)?;
            }
            if stored.waking {
                self.notices.push_back(ClientEvent::Declaration {
                    name: stored.name.clone(),
                    key: stored.key.clone(),
                    retirement: if hosted { None } else { unhosted },
                });
            }
        }
        Ok(())
    }

    /// Send what the declarations owe on the current wire: the attach's list,
    /// every owed declaration and end, and the acknowledgements a covered
    /// list allows.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the replica cannot be read or a frame cannot be
    /// sent.
    pub(crate) async fn send_durable_protocol(&mut self) -> Result<(), ClientError> {
        if !self.wire.as_ref().is_some_and(|wire| wire.durable) {
            return Ok(());
        }
        let now = SystemClock.monotonic();
        let rows = all(&mut self.db)?;
        let mut frames = Vec::new();
        if self.durable_run.list_owed {
            self.durable_run.list_owed = false;
            let listed: Vec<&Stored> = rows
                .iter()
                .filter(|stored| stored.waking && stored.instance.is_some())
                .filter(|stored| stored.owed.is_none())
                .collect();
            if listed.is_empty() {
                self.durable_run.listed = true;
            } else {
                let request_id = request_id();
                let declarations = listed
                    .iter()
                    .map(|stored| DurableListed {
                        name: stored.name.clone(),
                        binds: stored.spec.binds.clone(),
                    })
                    .collect();
                self.durable_run.list = Some(ListSent {
                    request_id: request_id.clone(),
                    declarations: listed
                        .iter()
                        .map(|stored| (stored.id, stored.generation))
                        .collect(),
                    deadline: now + ANSWER_WAIT,
                });
                frames.push(ControlMessage::DurableList(DurableList {
                    request_id,
                    declarations,
                }));
            }
        }
        let waiting = self.durable_run.retry_at.is_some_and(|at| now < at);
        if !waiting {
            self.durable_run.retry_at = None;
            for stored in rows {
                let Some(op) = stored.owed else {
                    continue;
                };
                if self.durable_run.is_sent(stored.id)
                    || self.durable_run.parked.contains(&stored.id)
                {
                    continue;
                }
                frames.extend(self.owed_frame(stored, op, now)?);
            }
        }
        self.recompute_share_key_deadline();
        for frame in frames {
            self.send_durable(frame).await?;
        }
        self.acknowledge_unread().await
    }

    /// Acknowledge every unread boundary whose rows the replica holds, while
    /// the application is on screen.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when a frame cannot be sent.
    pub(crate) async fn acknowledge_unread(&mut self) -> Result<(), ClientError> {
        if !self.foreground
            || !self.durable_run.listed
            || !self.durable_run.covered
            || !self.rows_current()
        {
            return Ok(());
        }
        for (instance, through) in core::mem::take(&mut self.durable_run.unread) {
            self.send_durable(ControlMessage::DurableAcknowledge(DurableAcknowledge {
                instance,
                through,
            }))
            .await?;
        }
        Ok(())
    }

    /// The frame carrying `op` for `stored`, marked sent, or none once it is
    /// settled on the device because the server holds no instance to end.
    fn owed_frame(
        &mut self,
        mut stored: Stored,
        op: Owed,
        now: Duration,
    ) -> Result<Option<ControlMessage>, ClientError> {
        let request_id = request_id();
        let message = match (op, stored.instance) {
            (Owed::Declare, observed) => ControlMessage::DurableDeclare(DurableDeclare {
                request_id: request_id.clone(),
                name: stored.name.clone(),
                spec: stored.spec.clone(),
                observed,
                alert: stored.alert.clone().unwrap_or(DurableAlert::App),
            }),
            (Owed::Release, None) => {
                self.change_subscriptions(|db| delete(db, stored.id))?;
                return Ok(None);
            }
            (Owed::Keep, None) => {
                stored.owed = None;
                self.change_subscriptions(|db| save(db, &stored))?;
                return Ok(None);
            }
            (Owed::Release | Owed::Keep, Some(observed)) => {
                let end = DurableEnd {
                    request_id: request_id.clone(),
                    name: stored.name.clone(),
                    binds: stored.spec.binds.clone(),
                    observed,
                };
                if op == Owed::Release {
                    ControlMessage::DurableRelease(end)
                } else {
                    ControlMessage::DurableKeep(end)
                }
            }
        };
        self.durable_run.sent.insert(
            request_id,
            Sent {
                declaration: stored.id,
                op,
                generation: stored.generation,
                deadline: now + ANSWER_WAIT,
            },
        );
        Ok(Some(message))
    }

    async fn send_durable(&mut self, message: ControlMessage) -> Result<(), ClientError> {
        let wire = self.wire()?;
        if let Err(error) = wire.transport.send_control(message).await {
            self.disconnected();
            return Err(ClientError::Transport(error.to_string()));
        }
        Ok(())
    }

    /// Apply the server's answer to a declaration or an end.
    ///
    /// # Errors
    ///
    /// [`ClientError::Protocol`] for an outcome the operation cannot have,
    /// and [`ClientError`] when the replica rejects the write.
    pub(crate) fn settle_durable_answer(
        &mut self,
        answer: DurableAnswer,
    ) -> Result<(), ClientError> {
        let Some(sent) = self.durable_run.sent.remove(&answer.request_id) else {
            tracing::debug!(
                request_id = answer.request_id,
                "an answer to no declaration in flight"
            );
            return Ok(());
        };
        self.recompute_share_key_deadline();
        let Some(mut stored) = by_id(&mut self.db, sent.declaration)? else {
            return Ok(());
        };
        let unchanged = stored.generation == sent.generation;
        let before = stored.retirement();
        let mut forget = false;
        match (sent.op, answer.outcome) {
            (_, DurableOutcome::RateLimited { retry_after_ms }) => {
                self.durable_run.retry_at =
                    Some(SystemClock.monotonic() + Duration::from_millis(retry_after_ms));
                return Ok(());
            }
            (_, DurableOutcome::Unsettled)
            | (Owed::Release | Owed::Keep, DurableOutcome::Refused(_)) => {
                self.durable_run.parked.insert(stored.id);
                return Ok(());
            }
            (Owed::Declare, DurableOutcome::Declared { instance }) => {
                stored.instance = Some(instance);
                if unchanged {
                    stored.owed = None;
                    stored.cause = None;
                }
            }
            (Owed::Declare, DurableOutcome::Refused(refusal)) => {
                stored.instance = None;
                if unchanged {
                    stored.waking = false;
                    stored.owed = None;
                    stored.cause = Some(Retirement::Refused(refusal));
                }
            }
            (
                op @ (Owed::Release | Owed::Keep),
                outcome @ (DurableOutcome::Ended | DurableOutcome::Conflict { .. }),
            ) => {
                if let DurableOutcome::Conflict { current } = outcome {
                    self.notices.push_back(ClientEvent::DeclarationConflict {
                        name: stored.name.clone(),
                        key: stored.key.clone(),
                        current,
                    });
                }
                stored.instance = None;
                if unchanged {
                    stored.owed = None;
                    forget = op == Owed::Release;
                }
            }
            (op, outcome) => {
                return Err(ClientError::Protocol(format!(
                    "a {op:?} answered {outcome:?}"
                )));
            }
        }
        self.change_subscriptions(|db| {
            if forget {
                delete(db, stored.id)
            } else {
                save(db, &stored)
            }
        })?;
        if !forget && stored.retirement() != before {
            self.notices.push_back(stored.event());
        }
        Ok(())
    }

    /// Apply the server's answer to the attach's list.
    ///
    /// # Errors
    ///
    /// [`ClientError::Protocol`] for an answer of another length, and
    /// [`ClientError`] when the replica rejects the write.
    pub(crate) fn settle_durable_list(
        &mut self,
        answer: DurableListAnswer,
    ) -> Result<(), ClientError> {
        let Some(list) = self
            .durable_run
            .list
            .take_if(|list| list.request_id == answer.request_id)
        else {
            tracing::debug!(
                request_id = answer.request_id,
                "an answer to no list in flight"
            );
            return Ok(());
        };
        if list.declarations.len() != answer.states.len() {
            return Err(ClientError::Protocol(
                "the list answer names another number of declarations".to_owned(),
            ));
        }
        for ((id, generation), state) in list.declarations.into_iter().zip(answer.states) {
            let Some(mut stored) = by_id(&mut self.db, id)? else {
                continue;
            };
            if stored.generation != generation {
                continue;
            }
            match state {
                DurableState::Live { instance, unread } => {
                    stored.instance = Some(instance);
                    if let Some(through) = unread {
                        self.durable_run.changed(instance, through);
                    }
                    self.change_subscriptions(|db| save(db, &stored))?;
                }
                DurableState::Retired(cause) => self.retire(stored, cause)?,
                DurableState::Unknown => {
                    stored.instance = None;
                    stored.owed = Some(Owed::Declare);
                    self.change_subscriptions(|db| save(db, &stored))?;
                }
            }
        }
        self.durable_run.listed = true;
        self.recompute_share_key_deadline();
        Ok(())
    }

    /// Apply the server telling of a retired instance.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the replica rejects the write.
    pub(crate) fn durable_retired(&mut self, retired: &DurableRetired) -> Result<(), ClientError> {
        self.durable_run.unread.remove(&retired.instance);
        let Some(stored) = all(&mut self.db)?
            .into_iter()
            .find(|stored| stored.instance == Some(retired.instance))
        else {
            return Ok(());
        };
        if self.durable_run.is_sent(stored.id) {
            return Ok(());
        }
        self.retire(stored, retired.cause)
    }

    /// Settle `stored`'s instance as retired with `cause`.
    fn retire(&mut self, mut stored: Stored, cause: DurableCause) -> Result<(), ClientError> {
        stored.instance = None;
        match stored.owed {
            Some(Owed::Release) => return self.change_subscriptions(|db| delete(db, stored.id)),
            Some(Owed::Keep) => stored.owed = None,
            Some(Owed::Declare) => {}
            None if redeclared(cause) => stored.owed = Some(Owed::Declare),
            None => {
                stored.waking = false;
                stored.cause = Some(Retirement::Retired(cause));
                self.notices.push_back(stored.event());
            }
        }
        self.change_subscriptions(|db| save(db, &stored))
    }
}

/// Apply the application declaring `stored` again, `alert` present for
/// `Waking`, and answer whether the row changed.
fn apply_declare(
    stored: &mut Stored,
    alert: Option<DurableAlert>,
    spec: SubscriptionSpec,
    sent: bool,
) -> bool {
    let Some(alert) = alert else {
        let was = (stored.waking, stored.cause, stored.owed);
        let server_side = stored.instance.is_some() || sent;
        stored.waking = false;
        stored.cause = None;
        stored.owed = server_side.then_some(Owed::Keep);
        let respec = stored.spec != spec;
        stored.spec = spec;
        return respec || was != (stored.waking, stored.cause, stored.owed);
    };
    let held = !stored.waking && stored.cause.is_some() && stored.owed != Some(Owed::Release);
    let same = stored.spec == spec && stored.alert.as_ref() == Some(&alert);
    if same && held {
        return false;
    }
    if same && stored.waking {
        return match stored.owed {
            Some(Owed::Release | Owed::Keep) if sent => {
                stored.owed = Some(Owed::Declare);
                true
            }
            Some(Owed::Release | Owed::Keep) => {
                stored.owed = None;
                true
            }
            Some(Owed::Declare) | None => false,
        };
    }
    if same && stored.owed == Some(Owed::Release) {
        stored.waking = true;
        stored.cause = None;
        stored.owed = if sent || stored.instance.is_none() {
            Some(Owed::Declare)
        } else {
            None
        };
        return true;
    }
    stored.waking = true;
    stored.alert = Some(alert);
    stored.spec = spec;
    stored.cause = None;
    stored.owed = Some(Owed::Declare);
    true
}
