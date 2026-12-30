//! The drain of the writes and files an older application schema major
//! captured (R31).
//!
//! An older major's queued write stays in its writer's chain under the major
//! it was captured with, and leaves only over a second wire beside the
//! connection's own, presenting that major, its bundle hash and the write's
//! writer, with no subscription and no resume state. The server keeps each
//! writer's frontier in the deployment's Postgres across majors, so the drain
//! and the connection's own wire settle one chain between them, each sending
//! only its own major's entries and neither passing an earlier entry of the
//! other's. The connection owns the drain and the replica it reads from,
//! because the browser's storage pool allows one handle per file. The
//! connection owns no dialer, so it says when a dial is owed through
//! [`DrainTimer`] and whoever pumps it dials with the factory it already
//! holds, exactly as it arms the resend of a deferred write.
//!
//! The oldest held major drains first, one writer at a time. A writer the old
//! major no longer knows, or one no server ever issued, hands its entries of
//! that major to a number the drain is issued, and the rest of its tail to
//! the live writer. A batch ends when every write and file of its major is
//! settled, or at once when its major is gone, and then the next one starts.

use std::collections::{BTreeMap, BTreeSet};

use connetto_core::exchange::Origin;
use connetto_core::messages::{
    ContentTicketRequest, ContentVerb, ControlMessage, FatalErrorReason, HeldWork, HeldWrite,
    MutationRejectReason, PriorRefusal, Provenance, ReplaceShareKeys, WriterRef, WriterRequest,
};
#[cfg(feature = "device-identity")]
use connetto_core::messages::{WriterAnswer, WriterOutcome};
use connetto_core::traits::{IncomingFrame, Transport};
use connetto_core::{Backoff, Major, RetryPolicy, SchemaVersion};
use core::sync::atomic::Ordering;
use core::time::Duration;
use diesel::prelude::*;
use diesel::sqlite::SqliteConnection;

use crate::away::Clock as _;
use crate::majors::held_batch;
use crate::{
    ClientError, ClientEvent, ConnettoConnection, EntryRecord, ExemptWrites, HandshakeInput,
    HandshakeOk, PendingEntry, SHARE_KEY_REQUEST_WAIT, Settled, ShareKeyRequest, WriterQueue,
    clock, delete_pending, delete_writer_pending, exchange_handshake, is_real_writer,
    live_share_grants, persist_pending, persist_retire, persist_writer_state, settle_pending,
    share_key_request_id, unissued,
};

/// How a drain dial backs off, the reconnect loop's own shape: 200 ms first,
/// doubling to 5 s, for ever.
static DRAIN_POLICY: std::sync::LazyLock<RetryPolicy> = std::sync::LazyLock::new(RetryPolicy::new);

/// The class of a refused drain or courier dial, the outcomes each caller
/// maps to its own state.
pub(crate) enum DrainRefusal {
    /// The server no longer serves the major at the build's schema.
    MajorGone,
    /// The session the dial rode was revoked.
    SessionRevoked,
    /// The device's key was revoked.
    DeviceRevoked,
    /// The asked writer is unknown or retired, carrying the reason.
    WriterRefused(FatalErrorReason),
    /// Anything else, the dial backing off.
    BackOff,
}

/// Classify a refused dial's error into its [`DrainRefusal`].
pub(crate) fn drain_refusal_class(err: &ClientError) -> DrainRefusal {
    match err {
        ClientError::UpdateRequired { .. }
        | ClientError::ServerBehind { .. }
        | ClientError::SchemaOutdated { .. } => DrainRefusal::MajorGone,
        ClientError::Refused { reason } => match reason {
            FatalErrorReason::SessionRevoked => DrainRefusal::SessionRevoked,
            FatalErrorReason::DeviceRevoked => DrainRefusal::DeviceRevoked,
            FatalErrorReason::WriterUnknown | FatalErrorReason::WriterRetired => {
                DrainRefusal::WriterRefused(reason.clone())
            }
            _ => DrainRefusal::BackOff,
        },
        _ => DrainRefusal::BackOff,
    }
}

/// A dial the drain owes, identified so a stale one is recognized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrainTimer {
    armed: u64,
    wait: Duration,
}

impl DrainTimer {
    /// A fresh dial identity with its wait.
    #[must_use]
    pub const fn new(armed: u64, wait: Duration) -> Self {
        Self { armed, wait }
    }

    /// How long to wait before dialing.
    #[must_use]
    pub const fn wait(&self) -> Duration {
        self.wait
    }

    /// The arm count the dial rode on.
    #[must_use]
    pub const fn armed(&self) -> u64 {
        self.armed
    }
}

/// The backoff a courier dial owes, the drain's own shape (R78 decision 47).
#[cfg(feature = "peer")]
#[derive(Debug)]
pub(crate) struct OwedDial {
    /// The wait before the next dial.
    wait: Duration,
    /// The backoff the failed dials count on.
    episode: Backoff<'static>,
}

#[cfg(feature = "peer")]
impl OwedDial {
    /// A fresh dial, waiting nothing, on a fresh episode.
    pub(crate) fn fresh() -> Self {
        Self {
            wait: Duration::ZERO,
            episode: DRAIN_POLICY.start(),
        }
    }

    /// The wait before the next dial.
    pub(crate) fn wait(&self) -> Duration {
        self.wait
    }

    /// Owe the next dial on the backoff.
    pub(crate) fn back_off(&mut self) {
        self.wait = self
            .episode
            .next_wait()
            .unwrap_or_else(|| DRAIN_POLICY.max_backoff());
    }
}

/// One write the drain sends: its sequence, changeset and provenance, and
/// the refusal a restore's re-sent entry declares.
type DrainSend = (u64, Vec<u8>, Option<Provenance>, Option<Box<PriorRefusal>>);

/// The older major whose work is draining, with the bundle hash its server
/// was built from.
struct HeldBatch {
    major: Major,
    version: SchemaVersion,
}

/// A device bind the drain sent and the old major has not answered, bounded
/// by a monotonic deadline.
#[cfg(feature = "device-identity")]
struct DrainBind {
    request_id: String,
    key_id: [u8; 32],
    deadline: Duration,
}

enum DrainAuthorization {
    NoWire,
    Current(u64),
    Replacing(ShareKeyRequest),
    Deferred(Duration),
}

/// The drain's state beside the connection's own wire.
pub(crate) struct Drain<T> {
    batch: Option<HeldBatch>,
    wire: Option<T>,
    authorization: DrainAuthorization,
    /// The writer the drain wire writes as, once the old major bound it.
    writer: Option<WriterRef>,
    /// The sequences sent on the drain wire and not yet answered.
    in_flight: BTreeSet<u64>,
    #[cfg(feature = "device-identity")]
    bind: Option<DrainBind>,
    /// Writers the old major refused, whose entries a number the drain is
    /// issued takes over, each with whether those entries still name it.
    dead: BTreeMap<WriterRef, crate::Carry>,
    /// The arm count the attached wire's dial carried, so a held content
    /// ticket told on one wire recognizes the wire it rode on.
    dial: u64,
    timer: Option<DrainTimer>,
    episode: Backoff<'static>,
    armed: u64,
}

impl<T> Drain<T> {
    /// No held work.
    pub(crate) fn idle() -> Self {
        Self {
            batch: None,
            wire: None,
            authorization: DrainAuthorization::NoWire,
            writer: None,
            in_flight: BTreeSet::new(),
            #[cfg(feature = "device-identity")]
            bind: None,
            dead: BTreeMap::new(),
            dial: 0,
            timer: None,
            episode: DRAIN_POLICY.start(),
            armed: 0,
        }
    }

    /// Whether no batch is draining.
    pub(crate) const fn batch_idle(&self) -> bool {
        self.batch.is_none()
    }

    /// The live drain wire, if any.
    pub(crate) fn wire_mut(&mut self) -> Option<&mut T> {
        self.wire.as_mut()
    }
    pub(crate) fn authorization_deadline(&self) -> Option<Duration> {
        match &self.authorization {
            DrainAuthorization::Replacing(request) => Some(request.deadline),
            DrainAuthorization::Deferred(at) => Some(*at),
            DrainAuthorization::NoWire | DrainAuthorization::Current(_) => None,
        }
    }

    /// Owe a dial after `wait`.
    fn arm(&mut self, wait: Duration) {
        self.armed += 1;
        self.timer = Some(DrainTimer {
            armed: self.armed,
            wait,
        });
    }

    /// Owe the next dial on the backoff.
    fn back_off(&mut self) {
        let wait = self
            .episode
            .next_wait()
            .unwrap_or_else(|| DRAIN_POLICY.max_backoff());
        self.arm(wait);
    }

    /// Forget what the drain wire was bound to and had in flight.
    fn unbind(&mut self) {
        self.authorization = DrainAuthorization::NoWire;
        self.writer = None;
        self.in_flight.clear();
        #[cfg(feature = "device-identity")]
        {
            self.bind = None;
        }
    }
}

/// The oldest major a rebuild left work for, or an armed run's older major
/// presented with the hash its rows carry (R78 decision 27).
fn oldest_batch(
    db: &mut SqliteConnection,
    run: impl IntoIterator<Item = (Major, SchemaVersion)>,
) -> Result<Option<HeldBatch>, ClientError> {
    Ok(crate::majors::held_builds(db)?
        .into_iter()
        .chain(run)
        .min_by_key(|(major, _)| *major)
        .map(|(major, version)| HeldBatch { major, version }))
}

impl<T> ConnettoConnection<T>
where
    T: Transport,
    T::Error: core::fmt::Display,
{
    /// Forget what the drain wire was bound to and had in flight, which
    /// moves its sent writes back to queued in the unsynced snapshot.
    fn unbind_drain(&mut self) {
        self.drain.unbind();
        self.unsynced_moved.store(true, Ordering::Relaxed);
    }

    /// Whether the drain wire sent `writer`'s held `seq` and awaits its answer.
    pub(crate) fn drain_sent(&self, writer: &WriterRef, seq: u64) -> bool {
        self.drain.writer.as_ref() == Some(writer) && self.drain.in_flight.contains(&seq)
    }

    /// Load the oldest held batch and owe a dial for it at once.
    pub(crate) fn load_drain(&mut self) -> Result<(), ClientError> {
        let build = self.config.schema_major;
        let run: Vec<(Major, SchemaVersion)> = self
            .restore
            .iter()
            .flat_map(|restore| restore.entries.values())
            .filter(|entry| entry.major != build)
            .filter_map(|entry| Some((entry.major?, entry.version.clone()?)))
            .collect();
        self.drain.batch = oldest_batch(&mut self.db, run)?;
        self.drain.timer = None;
        if self.drain.batch.is_some() {
            self.drain.episode = DRAIN_POLICY.start();
            self.drain.arm(Duration::ZERO);
        }
        Ok(())
    }

    /// The dial the drain owes, if any (R31). Whoever pumps the connection
    /// sleeps [`DrainTimer::wait`], dials with its factory, and hands the
    /// transport to [`attach_drain`](Self::attach_drain), or reports a failed
    /// dial to [`drain_dial_failed`](Self::drain_dial_failed).
    #[must_use]
    pub const fn drain_timer(&self) -> Option<DrainTimer> {
        self.drain.timer
    }

    /// The dial generation the attached drain wire rode on, so a held
    /// content ticket told on one wire recognizes the redial (R31).
    #[must_use]
    pub const fn drain_dial_generation(&self) -> u64 {
        self.drain.dial
    }

    /// The major whose held work is draining, if any.
    #[must_use]
    pub fn draining_major(&self) -> Option<Major> {
        self.drain.batch.as_ref().map(|batch| batch.major)
    }

    /// A dial for `timer` failed, so the drain backs off.
    pub fn drain_dial_failed(&mut self, timer: DrainTimer) {
        if self.drain.timer == Some(timer) {
            self.drain.back_off();
        }
    }

    /// Cancel the matching dial or attachment and back off its retained work.
    ///
    /// Stale timers leave the current attempt unchanged.
    pub fn cancel_drain_dial(&mut self, timer: DrainTimer) {
        if self.drain.batch.is_some() && self.drain.armed == timer.armed {
            self.drain.wire = None;
            self.unbind_drain();
            self.drain.back_off();
        }
    }

    /// The writer the draining major's next write is queued under: the one
    /// holding its entry of the lowest append position.
    pub(crate) fn drain_writer(&self, major: Major) -> Option<WriterRef> {
        // A run's entries of the major precede its writer's pending ones.
        if let Some(restore) = self.restore.as_ref()
            && restore
                .entries
                .values()
                .any(|entry| entry.major == Some(major))
        {
            return Some(restore.writer);
        }
        self.writers
            .iter()
            .flat_map(|(writer, queue)| {
                queue
                    .pending
                    .values()
                    .filter(|entry| entry.major == Some(major))
                    .map(move |entry| (entry.position, *writer))
            })
            .min_by_key(|(position, _)| *position)
            .map(|(_, writer)| writer)
    }

    /// Whether any writer still queues an entry `major` captured.
    fn holds_major(&self, major: Major) -> bool {
        self.run_entries_of(None, major).next().is_some()
            || self.writers.values().any(|queue| {
                queue
                    .pending
                    .values()
                    .any(|entry| entry.major == Some(major))
            })
    }

    /// The armed run's unanswered sequences `major` captured, of `writer`
    /// when one is named.
    fn run_entries_of(
        &self,
        writer: Option<WriterRef>,
        major: Major,
    ) -> impl Iterator<Item = u64> + '_ {
        self.restore
            .iter()
            .filter(move |restore| writer.is_none_or(|writer| restore.writer == writer))
            .flat_map(|restore| restore.entries.iter())
            .filter(move |(_, entry)| entry.major == Some(major))
            .map(|(seq, _)| *seq)
    }

    /// The lowest append position among the queued entries captured under a
    /// major other than `major`. A wire for `major` sends nothing queued at
    /// or after it, so no write lands ahead of an earlier one only another
    /// major can apply (R31).
    pub(crate) fn lowest_position_outside(&self, major: Option<Major>) -> Option<u64> {
        self.writers
            .values()
            .flat_map(|queue| queue.pending.values())
            .filter(|entry| entry.major != major)
            .map(|entry| entry.position)
            .min()
    }

    /// What the drain presents for `writer`, or `None` while it is a device
    /// whose bind cannot be signed yet.
    pub(crate) fn drain_request(
        &mut self,
        writer: Option<WriterRef>,
    ) -> Result<Option<WriterRequest>, ClientError> {
        let Some(writer) = writer else {
            // Files alone ride a wire that names no writer, which a device
            // request does until a bind follows it, and none does.
            return Ok(Some(WriterRequest::Device));
        };
        if self.drain.dead.contains_key(&writer) || !is_real_writer(&writer) {
            return Ok(Some(crate::issue_request()));
        }
        match writer {
            WriterRef::Number(number) => {
                if let Some(secret) = self.number_secret(number) {
                    return Ok(Some(WriterRequest::Number { number, secret }));
                }
                // A number this replica holds no secret for is never named
                // again (R70 decision 22), so it takes a fresh number and its
                // entries name nothing.
                self.drain.dead.insert(writer, crate::Carry::Abandoned);
                Ok(Some(crate::issue_request()))
            }
            WriterRef::Device(key_id) => self.drain_device_request(key_id),
        }
    }

    /// The request for a device writer: a bind when this device still holds
    /// that key in standing, an issued number when the key is gone, and a
    /// wait while the certificate is outside its window.
    #[cfg(feature = "device-identity")]
    pub(crate) fn drain_device_request(
        &mut self,
        key_id: [u8; 32],
    ) -> Result<Option<WriterRequest>, ClientError> {
        if self.retired_keys.contains(&key_id) {
            return Ok(Some(crate::issue_request()));
        }
        let Some(held) = self.device_certificate()? else {
            return Ok(Some(crate::issue_request()));
        };
        if *held.leaf.identity().key().as_bytes() != key_id {
            return Ok(Some(crate::issue_request()));
        }
        let standing = crate::enrolment::Standing::of(Some(&held), (self.device_clock)());
        let bindable = self.writer_keys.is_some()
            && matches!(
                standing,
                crate::enrolment::Standing::Fresh | crate::enrolment::Standing::Aging
            );
        Ok(bindable.then_some(WriterRequest::Device))
    }

    /// A build without a device identity holds no device writer to bind, so
    /// an entry under one moves to an issued number.
    #[cfg(not(feature = "device-identity"))]
    #[expect(
        clippy::unnecessary_wraps,
        clippy::unused_self,
        reason = "the device build's body reads the certificate and can fail"
    )]
    pub(crate) fn drain_device_request(
        &mut self,
        _key_id: [u8; 32],
    ) -> Result<Option<WriterRequest>, ClientError> {
        Ok(Some(crate::issue_request()))
    }

    /// Present the held major `major` at `version` over `transport`, the
    /// writer asked as `request` and `settled_through` on, the handshake
    /// answering with the major's ack.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the clock cannot be read or the handshake cannot
    /// be exchanged.
    pub(crate) async fn handshake_majored_wire(
        &mut self,
        transport: &mut T,
        major: Major,
        version: SchemaVersion,
        request: WriterRequest,
        settled_through: Option<u64>,
    ) -> Result<HandshakeOk, ClientError> {
        let now = clock::now_secs(&mut self.db)?;
        let presented = self
            .config
            .clone()
            .with_schema_major(Some(major))
            .with_schema_version(Some(version));
        exchange_handshake(
            transport,
            HandshakeInput {
                config: &presented,
                token_source: self.token_source.as_ref(),
                resume: None,
                resume_token: None,
                writer: request,
                settled_through,
                now,
                cursor_subjects: None,
                completed_memberships: Vec::new(),
                resume_cursors: Vec::new(),
            },
        )
        .await
    }

    /// Present the held major over `transport`, bound to the writer of its
    /// oldest write, and upload that writer's writes of the major.
    ///
    /// A stale `timer` drops the transport unused. A refusal saying the held
    /// major is gone, or a server at that major built from another schema,
    /// ends the batch with [`HeldWork::Lost`]. A refused writer hands its
    /// entries to a number the next dial is issued. A revoked session stops
    /// the drain and keeps the rows for teardown. Anything else backs off and
    /// dials again.
    ///
    /// After cancelling this future, call [`Self::cancel_drain_dial`] with its timer.
    ///
    /// # Errors
    ///
    /// A failure to read or write the queued rows.
    pub async fn attach_drain(
        &mut self,
        timer: DrainTimer,
        mut transport: T,
    ) -> Result<(), ClientError> {
        if self.drain.timer != Some(timer) {
            return Ok(());
        }
        self.drain.timer = None;
        let Some((major, version)) = self
            .drain
            .batch
            .as_ref()
            .map(|batch| (batch.major, batch.version.clone()))
        else {
            return Ok(());
        };
        let writer = self.drain_writer(major);
        let Some(request) = self.drain_request(writer)? else {
            // The device's certificate is outside its window, so the bind
            // waits for the enrolment to stand again.
            let _ = transport.close().await;
            self.drain.back_off();
            return Ok(());
        };
        let settled_through = match request {
            WriterRequest::Number { number, .. } => {
                Some(self.settled_through(&WriterRef::Number(number)))
            }
            WriterRequest::Issue { .. } | WriterRequest::Device => None,
        };
        let outcome = self
            .handshake_majored_wire(&mut transport, major, version, request, settled_through)
            .await;
        match outcome {
            Ok(ack) => {
                self.drain.dial = timer.armed;
                self.drain.wire = Some(transport);
                self.unbind_drain();
                self.drain.authorization = DrainAuthorization::Current(self.share_key_generation);
                self.drain_bound(major, writer, request, ack).await
            }
            Err(err) => match drain_refusal_class(&err) {
                DrainRefusal::MajorGone => self.lose_major(major).await,
                DrainRefusal::WriterRefused(reason) => {
                    if let Some(writer) = writer {
                        self.drain.dead.insert(writer, crate::carry_after(&reason));
                    }
                    self.drain.arm(Duration::ZERO);
                    Ok(())
                }
                DrainRefusal::SessionRevoked => Ok(()),
                DrainRefusal::DeviceRevoked => {
                    self.exclude_device_writers(crate::Carry::Named)?;
                    self.drain.arm(Duration::ZERO);
                    Ok(())
                }
                DrainRefusal::BackOff => {
                    self.drain.back_off();
                    Ok(())
                }
            },
        }
    }

    /// Act on the old major's acknowledgement of the drain handshake.
    async fn drain_bound(
        &mut self,
        major: Major,
        writer: Option<WriterRef>,
        request: WriterRequest,
        ack: HandshakeOk,
    ) -> Result<(), ClientError> {
        match request {
            WriterRequest::Issue { secret } => {
                let Some(grant) = ack.writer else {
                    self.drop_drain_wire().await;
                    return Ok(());
                };
                let issued = WriterRef::Number(grant.number);
                if let Some(writer) = writer {
                    // This major's entries move to the issued number, and the
                    // rest of the tail goes to the live writer, each naming
                    // the writer only while its record stands.
                    let carry = self
                        .drain
                        .dead
                        .remove(&writer)
                        .unwrap_or(crate::Carry::Named);
                    self.carry_matching(&[writer], &issued, carry, |entry| {
                        entry.major == Some(major)
                    })?;
                    if self.writers.contains_key(&writer) {
                        self.carry_to_live(writer, carry);
                    }
                }
                // The issued number keeps the secret it was asked under, so a
                // later handshake names it (R70 decision 22).
                if let Some(queue) = self.writers.get_mut(&issued) {
                    queue.secret = secret;
                    let _suspended = ExemptWrites::raise(&self.write_flags);
                    crate::persist_writer_secret(&mut self.db, &issued, secret.as_ref())?;
                }
                self.drain_reconcile(major, issued, grant.frontier).await
            }
            WriterRequest::Number { number, .. } => {
                let frontier = ack.writer.map_or(0, |grant| grant.frontier);
                self.drain_reconcile(major, WriterRef::Number(number), frontier)
                    .await
            }
            WriterRequest::Device => match writer {
                Some(WriterRef::Device(key_id)) => self.drain_bind(key_id, &ack).await,
                // Files alone, so nothing binds and the content layer asks for its tickets.
                _ => self.after_drain_settle(major).await,
            },
        }
    }

    /// Sign the old major's challenge with the device's key and ask it to
    /// bind the device writer on the drain wire, bounded by the writer answer
    /// wait.
    #[cfg(feature = "device-identity")]
    async fn drain_bind(&mut self, key_id: [u8; 32], ack: &HandshakeOk) -> Result<(), ClientError> {
        let (Some(challenge), Some(keys)) = (ack.challenge, self.writer_keys.clone()) else {
            self.drop_drain_wire().await;
            return Ok(());
        };
        let Some((request_id, signature)) =
            Self::sign_device_bind(&keys, &challenge, key_id).await?
        else {
            // The device holds another key now, so the old one's entries move.
            self.drain
                .dead
                .insert(WriterRef::Device(key_id), crate::Carry::Named);
            self.drop_drain_wire().await;
            self.drain.arm(Duration::ZERO);
            return Ok(());
        };
        let Some(wire) = self.drain.wire.as_mut() else {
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
            tracing::warn!(error = %err, "the drain wire failed while binding the device");
            self.drop_drain_wire().await;
            return Ok(());
        }
        self.drain.bind = Some(DrainBind {
            request_id,
            key_id,
            deadline: crate::away::SystemClock.monotonic() + crate::WRITER_ANSWER_WAIT,
        });
        Ok(())
    }

    /// A build without a device identity never queues under a device writer.
    #[cfg(not(feature = "device-identity"))]
    async fn drain_bind(
        &mut self,
        _key_id: [u8; 32],
        _ack: &HandshakeOk,
    ) -> Result<(), ClientError> {
        self.drop_drain_wire().await;
        Ok(())
    }

    /// Recover a drain whose device or share-key answer exceeded its deadline.
    pub(crate) async fn check_drain_deadline(&mut self) {
        #[cfg(feature = "device-identity")]
        {
            if self
                .drain
                .bind
                .as_ref()
                .is_some_and(|bind| crate::away::SystemClock.monotonic() >= bind.deadline)
            {
                tracing::warn!(
                    "the drain's device bind overran its bound, dropping the drain wire"
                );
                self.drop_drain_wire().await;
            }
        }
        if matches!(
            &self.drain.authorization,
            DrainAuthorization::Replacing(request)
                if crate::away::SystemClock.monotonic() >= request.deadline
        ) {
            tracing::warn!("the drain's share-key answer overran its bound");
            self.drop_drain_wire().await;
        }
    }

    fn drain_authorized(&self) -> bool {
        matches!(
            self.drain.authorization,
            DrainAuthorization::Current(generation) if generation == self.share_key_generation
        ) && self.share_key_expiry.is_none_or(|expiry| {
            u64::try_from(expiry)
                .is_ok_and(|expiry| crate::away::SystemClock.wall().as_secs() < expiry)
        })
    }

    pub(crate) async fn step_drain_share_keys(&mut self) -> Result<(), ClientError> {
        let owed = match self.drain.authorization {
            DrainAuthorization::Current(generation) => generation != self.share_key_generation,
            DrainAuthorization::Deferred(at) => crate::away::SystemClock.monotonic() >= at,
            DrainAuthorization::NoWire | DrainAuthorization::Replacing(_) => false,
        };
        if !owed {
            return Ok(());
        }
        let now = clock::now_secs(&mut self.db)?;
        let keys = live_share_grants(&self.config, now).cloned().collect();
        let request_id = share_key_request_id();
        let deadline = crate::away::SystemClock.monotonic() + SHARE_KEY_REQUEST_WAIT;
        let Some(wire) = self.drain.wire.as_mut() else {
            self.drain.authorization = DrainAuthorization::NoWire;
            return Ok(());
        };
        if let Err(error) = wire
            .send_control(ControlMessage::ReplaceShareKeys(ReplaceShareKeys {
                request_id: request_id.clone(),
                keys,
            }))
            .await
        {
            tracing::warn!(error = %error, "the drain wire failed while replacing share keys");
            self.drop_drain_wire().await;
            return Ok(());
        }
        self.drain.authorization = DrainAuthorization::Replacing(ShareKeyRequest {
            request_id,
            generation: self.share_key_generation,
            deadline,
        });
        Ok(())
    }

    /// Bind the drain wire to `writer`, settle what the old major reports at
    /// or below `frontier` for it, then send the rest of the major's writes
    /// in sequence order.
    async fn drain_reconcile(
        &mut self,
        major: Major,
        writer: WriterRef,
        frontier: u64,
    ) -> Result<(), ClientError> {
        self.drain.writer = Some(writer);
        // Only a restore lowers a frontier, and a run retained whole is re-sent (R78 decision 27).
        let armed = self
            .restore
            .as_ref()
            .is_some_and(|restore| restore.writer == writer);
        if self.rewound(&writer, frontier) && !armed && !self.arm_restore(writer, frontier)? {
            // The next dial takes a fresh number naming nothing past the restored frontier.
            self.drain.dead.insert(writer, crate::Carry::Abandoned);
            self.drop_drain_wire().await;
            self.drain.arm(Duration::ZERO);
            return Ok(());
        }
        self.drop_run_through(writer, frontier);
        let settled: Vec<(u64, Option<Major>)> = self
            .writers
            .get(&writer)
            .map(|queue| {
                queue
                    .pending
                    .range(..=frontier)
                    .map(|(seq, entry)| (*seq, entry.major))
                    .collect()
            })
            .unwrap_or_default();
        for (seq, captured) in settled {
            self.settle_entry(writer, seq, None)?;
            if captured == Some(major) {
                self.notices.push_back(ClientEvent::Held(HeldWork::Applied {
                    major,
                    write: HeldWrite { writer, seq },
                }));
            }
        }
        if let Some(queue) = self.writers.get_mut(&writer) {
            let raised = frontier.saturating_add(1).max(queue.next_seq);
            if raised != queue.next_seq {
                queue.next_seq = raised;
                let (next_seq, head) = (queue.next_seq, queue.head);
                let _suspended = ExemptWrites::raise(&self.write_flags);
                persist_writer_state(&mut self.db, &writer, next_seq, &head)?;
            }
        }
        self.send_held(major).await
    }

    /// Send the bound writer's writes of `major` the wire has not sent, in
    /// sequence order, stopping at the first entry another major captured or
    /// an earlier entry of another major holds back.
    async fn send_held(&mut self, major: Major) -> Result<(), ClientError> {
        if !self.drain_authorized() {
            return self.finish_batch().await;
        }
        #[cfg(feature = "device-identity")]
        if self.drain.bind.is_some() {
            return Ok(());
        }
        let Some(writer) = self.drain.writer else {
            return self.after_drain_settle(major).await;
        };
        // The run's entries of the major go first, since its sequences precede the queue's.
        let mut sends: Vec<DrainSend> = self
            .restore
            .iter()
            .filter(|restore| restore.writer == writer)
            .flat_map(|restore| restore.entries.iter())
            .filter(|(seq, entry)| {
                entry.major == Some(major) && !self.drain.in_flight.contains(seq)
            })
            .map(|(seq, entry)| {
                (
                    *seq,
                    entry.changeset.clone(),
                    entry.provenance,
                    entry.refused.clone().map(Box::new),
                )
            })
            .collect();
        let limit = self.lowest_position_outside(Some(major));
        if let Some(queue) = self.writers.get(&writer) {
            sends.extend(
                queue
                    .pending
                    .iter()
                    .take_while(|(_, entry)| {
                        entry.major == Some(major)
                            && limit.is_none_or(|position| entry.position < position)
                    })
                    .filter(|(seq, _)| !self.drain.in_flight.contains(seq))
                    .map(|(seq, entry)| (*seq, entry.changeset.clone(), entry.provenance, None)),
            );
        }
        for (seq, changeset, provenance, refused) in sends {
            let Some(wire) = self.drain.wire.as_mut() else {
                return Ok(());
            };
            if let Err(err) =
                crate::send_wire_changeset(wire, seq, &changeset, provenance.as_ref(), refused)
                    .await
            {
                tracing::warn!(error = %err, "the drain wire failed while sending held writes");
                self.drop_drain_wire().await;
                return Ok(());
            }
            self.drain.in_flight.insert(seq);
            self.unsynced_moved.store(true, Ordering::Relaxed);
        }
        self.after_drain_settle(major).await
    }

    /// Retire one entry of the drain's writer that the old major answered
    /// for good, `cause` naming a refusal (R77 decision 9).
    fn settle_entry(
        &mut self,
        writer: WriterRef,
        seq: u64,
        refused: Option<&PriorRefusal>,
    ) -> Result<(), ClientError> {
        if let Some(entry) = self.take_entry(writer, seq) {
            let settled = Settled {
                refused,
                retention: self.config.tuning.acked_retention(),
                version: self.drain.batch.as_ref().map(|batch| &batch.version),
            };
            {
                let _suspended = ExemptWrites::raise(&self.write_flags);
                self.db.transaction::<_, ClientError, _>(|db| {
                    settle_pending(db, &writer, seq, &entry, &settled)
                })?;
            }
            self.offer_changed(&writer);
        }
        Ok(())
    }

    /// Retire one entry of a major no deployment serves any more, which no
    /// server answered.
    fn lose_entry(&mut self, writer: WriterRef, seq: u64) -> Result<(), ClientError> {
        if self.take_entry(writer, seq).is_some() {
            let _suspended = ExemptWrites::raise(&self.write_flags);
            delete_pending(&mut self.db, &writer, seq)?;
        }
        Ok(())
    }

    /// Take one entry of `writer` off its queue and out of the drain's
    /// flight.
    fn take_entry(&mut self, writer: WriterRef, seq: u64) -> Option<PendingEntry> {
        self.drain.in_flight.remove(&seq);
        self.writers
            .get_mut(&writer)
            .and_then(|queue| queue.pending.remove(&seq))
    }

    /// Decide what follows a settled write: the batch finishes once nothing
    /// of its major is left, files aside, and the wire moves to the next
    /// writer once nothing of the major is left on its own or can still go up.
    async fn after_drain_settle(&mut self, major: Major) -> Result<(), ClientError> {
        if !self.holds_major(major) {
            if (self.config.content_hooks.count)(&mut self.db, major)? > 0 {
                // The content layer's held files still ask for tickets on this wire.
                return Ok(());
            }
            return self.finish_batch().await;
        }
        let Some(writer) = self.drain.writer else {
            self.drop_drain_wire().await;
            return Ok(());
        };
        #[cfg(feature = "device-identity")]
        if self.drain.bind.is_some() {
            return Ok(());
        }
        let left_here = self.run_entries_of(Some(writer), major).next().is_some()
            || self.writers.get(&writer).is_some_and(|queue| {
                queue
                    .pending
                    .values()
                    .any(|entry| entry.major == Some(major))
            });
        if !left_here {
            // Another writer holds the major's next write, so the next dial binds it.
            self.drop_drain_wire().await;
            self.drain.arm(Duration::ZERO);
        } else if self.drain.in_flight.is_empty() {
            // What is left waits behind another major's earlier write, so the
            // drain looks again after a backoff.
            self.drop_drain_wire().await;
        }
        Ok(())
    }

    /// Lose every write and file `major` captured, its server being gone or
    /// serving another schema: report them, retire each writer they were
    /// queued under, whose chain now has a gap, and carry its remaining tail
    /// to the live writer.
    async fn lose_major(&mut self, major: Major) -> Result<(), ClientError> {
        let lost: Vec<HeldWrite> = self
            .writers
            .iter()
            .flat_map(|(writer, queue)| {
                queue
                    .pending
                    .iter()
                    .filter(|(_, entry)| entry.major == Some(major))
                    .map(move |(seq, _)| HeldWrite {
                        writer: *writer,
                        seq: *seq,
                    })
            })
            .collect();
        for write in &lost {
            self.lose_entry(write.writer, write.seq)?;
        }
        // A run's entries of the gone major leave a gap no wire can fill (R78 decision 27).
        let mut lost = lost;
        let mut hit: BTreeSet<WriterRef> = lost.iter().map(|write| write.writer).collect();
        let mut rewound = None;
        if let Some(writer) = self.restore.as_ref().map(|restore| restore.writer) {
            let run: Vec<u64> = self.run_entries_of(Some(writer), major).collect();
            if !run.is_empty() {
                self.restore = None;
                hit.remove(&writer);
                rewound = Some(writer);
                lost.extend(run.into_iter().map(|seq| HeldWrite { writer, seq }));
            }
        }
        let files = {
            let _suspended = ExemptWrites::raise(&self.write_flags);
            crate::majors::forget_batch(&mut self.db, major, self.config.content_hooks)?
        };
        let mut device_retired = false;
        for writer in hit {
            match writer {
                WriterRef::Device(_) if !device_retired => {
                    device_retired = true;
                    let event = self.retire_device(crate::Carry::Named)?;
                    self.notices.push_back(event);
                }
                WriterRef::Device(_) => {}
                number @ WriterRef::Number(_) if !is_real_writer(&number) => {
                    self.rechain_unissued()?;
                }
                number @ WriterRef::Number(_) => {
                    self.owe_retire(number).await?;
                    self.carry_to_live(number, crate::Carry::Named);
                    self.drain.dead.insert(number, crate::Carry::Named);
                }
            }
        }
        // The restored frontier stands below the lost run, so nothing past it is named.
        if let Some(writer) = rewound {
            self.move_rewound_writer_on(writer)?;
        }
        self.notices.push_back(ClientEvent::Held(HeldWork::Lost {
            major,
            writes: lost,
            files,
        }));
        self.drop_drain_wire().await;
        self.load_drain()?;
        self.release_held().await
    }

    /// Record that `writer` is owed a retirement and send it now when the
    /// connection's own wire is up.
    async fn owe_retire(&mut self, writer: WriterRef) -> Result<(), ClientError> {
        let secret = self.writers.get(&writer).and_then(|queue| queue.secret);
        {
            let _suspended = ExemptWrites::raise(&self.write_flags);
            persist_retire(&mut self.db, &writer, secret.as_ref())?;
        }
        if self.is_connected() {
            self.writer_tasks.push_back(crate::WriterTask {
                kind: crate::WriterTaskKind::Retire(writer, secret),
                request_id: crate::writer_request_id(),
                deadline: crate::away::SystemClock.monotonic() + crate::WRITER_ANSWER_WAIT,
            });
            self.flush_writer_tasks().await?;
        }
        Ok(())
    }

    /// Re-chain the unissued queue from sequence one after entries left it.
    /// No server ever saw an unissued sequence, so renumbering it reuses
    /// nothing a frontier counted.
    fn rechain_unissued(&mut self) -> Result<(), ClientError> {
        let writer = unissued();
        let Some(queue) = self.writers.remove(&writer) else {
            return Ok(());
        };
        let mut rechained = WriterQueue::fresh();
        let mut placed: BTreeMap<u64, crate::PendingEntry> = BTreeMap::new();
        for (_, mut entry) in queue.pending {
            let seq = rechained.next_seq;
            entry.hash = connetto_core::chain::entry_hash(
                &rechained.head,
                seq,
                entry.major,
                entry.provenance.map(Origin::from),
                &self.chain_bytes(&entry)?,
            );
            rechained.head = entry.hash;
            rechained.next_seq = seq + 1;
            placed.insert(seq, entry);
        }
        {
            let _suspended = ExemptWrites::raise(&self.write_flags);
            self.db.transaction::<(), ClientError, _>(|db| {
                delete_writer_pending(db, &writer)?;
                for (seq, entry) in &placed {
                    let record: EntryRecord<'_> = entry.record();
                    persist_pending(db, &writer, *seq, &record)?;
                }
                persist_writer_state(db, &writer, rechained.next_seq, &rechained.head)
            })?;
        }
        rechained.pending = placed;
        self.writers.insert(writer, rechained);
        Ok(())
    }

    /// The batch is settled once no write and no held file of its major is
    /// left: forget it, close the drain wire, start the next batch, and let
    /// the connection's own wire send what waited behind it.
    async fn finish_batch(&mut self) -> Result<(), ClientError> {
        let Some(major) = self.draining_major() else {
            return Ok(());
        };
        if self.holds_major(major) || (self.config.content_hooks.count)(&mut self.db, major)? > 0 {
            return Ok(());
        }
        {
            let _suspended = ExemptWrites::raise(&self.write_flags);
            crate::majors::forget_batch(&mut self.db, major, self.config.content_hooks)?;
        }
        // A range riding the shared wire settles on it after the batch's
        // own writes, so its wire stands (R78 decision 47).
        #[cfg(feature = "peer")]
        let rides = self.courier_rides_the_drain();
        #[cfg(not(feature = "peer"))]
        let rides = false;
        if !rides {
            self.drop_drain_wire().await;
        }
        self.notices
            .push_back(ClientEvent::Held(HeldWork::Drained { major }));
        self.load_drain()?;
        self.release_held().await
    }

    /// Hand the connection's own wire what an older major's writes held
    /// back: a number tail now settled lets a waiting device bind go, and the
    /// queue replays.
    async fn release_held(&mut self) -> Result<(), ClientError> {
        if !self.is_connected() {
            return Ok(());
        }
        #[cfg(feature = "device-identity")]
        self.finish_number_tail().await?;
        self.replay_pending().await
    }

    /// The content layer settled a held file, uploaded or lost, so the batch
    /// may now be done.
    ///
    /// # Errors
    ///
    /// A failure to read or forget the held rows.
    pub async fn held_file_settled(&mut self) -> Result<(), ClientError> {
        self.finish_batch().await
    }

    /// Close and forget the drain wire, owing a redial when work remains.
    /// Say on the event stream that the wire is gone when it still carried
    /// held work, so a held content ticket told on it settles as abandoned
    /// (R31).
    async fn drop_drain_wire(&mut self) {
        let major = self.drain.batch.as_ref().map(|batch| batch.major);
        if let Some(mut wire) = self.drain.wire.take() {
            let _ = wire.close().await;
        }
        self.unbind_drain();
        if self.drain.batch.is_some() && self.drain.timer.is_none() {
            self.drain.back_off();
        }
        let Some(major) = major else {
            return;
        };
        if self.holds_major(major)
            || (self.config.content_hooks.count)(&mut self.db, major).unwrap_or(0) > 0
        {
            self.notices
                .push_back(ClientEvent::Held(HeldWork::WireLost { major }));
        }
    }

    /// Act on one frame from the drain wire.
    ///
    /// # Errors
    ///
    /// A failure to update the queued rows.
    #[expect(
        clippy::too_many_lines,
        reason = "one match routes the drain's correlated protocol frames"
    )]
    pub(crate) async fn handle_drain_frame(
        &mut self,
        frame: Option<IncomingFrame>,
    ) -> Result<(), ClientError> {
        let Some(major) = self.draining_major() else {
            // The batch's own writes can settle before the shared range's
            // answer, which this wire still carries (R78 decision 47).
            #[cfg(feature = "peer")]
            if self.courier_rides_the_drain() {
                if let Some(IncomingFrame::Control(ControlMessage::CourierAnswer(answer))) = frame {
                    self.settle_courier_answer_and_queue(&answer).await?;
                    return Ok(());
                }
                self.drop_drain_wire().await;
                return Ok(());
            }
            self.drop_drain_wire().await;
            return Ok(());
        };
        match frame {
            Some(IncomingFrame::Control(ControlMessage::MutationApplied(ack))) => {
                if let Some(write) = self.settle_held(ack.client_seq, None)? {
                    self.notices
                        .push_back(ClientEvent::Held(HeldWork::Applied { major, write }));
                }
            }
            Some(IncomingFrame::Control(ControlMessage::MutationReject(reject)))
                if reject.reason == MutationRejectReason::Indeterminate =>
            {
                // The old server could not settle it yet, so the wire is
                // dropped and the redial sends the writer's writes again.
                self.drop_drain_wire().await;
                return Ok(());
            }
            // Another entry stands where the run re-sent one, so the writer moves on.
            Some(IncomingFrame::Control(ControlMessage::MutationReject(reject)))
                if reject.reason == MutationRejectReason::Forked
                    && self
                        .drain
                        .writer
                        .is_some_and(|writer| self.restoring_for(writer, reject.client_seq)) =>
            {
                if let Some(writer) = self.drain.writer {
                    self.move_rewound_writer_on(writer)?;
                }
                self.drop_drain_wire().await;
                self.drain.arm(Duration::ZERO);
                return Ok(());
            }
            Some(IncomingFrame::Control(ControlMessage::MutationReject(reject))) => {
                let refused = PriorRefusal::Rejected(reject.reason.clone());
                if let Some(write) = self.settle_held(reject.client_seq, Some(&refused))? {
                    self.notices
                        .push_back(ClientEvent::Held(HeldWork::Rejected {
                            major,
                            write,
                            reason: Some(reject.reason),
                        }));
                }
            }
            Some(IncomingFrame::Control(ControlMessage::MutationConflict(conflict))) => {
                let refused = PriorRefusal::Conflict {
                    table: conflict.table.clone(),
                };
                if let Some(write) = self.settle_held(conflict.client_seq, Some(&refused))? {
                    self.notices
                        .push_back(ClientEvent::Held(HeldWork::Rejected {
                            major,
                            write,
                            reason: None,
                        }));
                }
            }
            // Only a device-identity build binds a device writer on the drain wire.
            #[cfg(feature = "device-identity")]
            Some(IncomingFrame::Control(ControlMessage::WriterAnswer(answer))) => {
                return self.drain_writer_answer(major, answer).await;
            }
            Some(IncomingFrame::Control(ControlMessage::FatalError(fatal))) => {
                return self.drain_fatal(major, fatal.reason).await;
            }
            Some(IncomingFrame::Control(ControlMessage::ShareKeysReplaced(answer))) => {
                let DrainAuthorization::Replacing(request) = &self.drain.authorization else {
                    return Err(ClientError::Protocol(
                        "a share-key answer arrived with nothing in flight".to_owned(),
                    ));
                };
                if request.request_id != answer.request_id {
                    return Err(ClientError::Protocol(
                        "the share-key answer names a foreign request".to_owned(),
                    ));
                }
                self.drain.authorization = DrainAuthorization::Current(request.generation);
                self.step_drain_share_keys().await?;
                return self.send_held(major).await;
            }
            // The content layer's held-file tickets, answered on this wire.
            Some(IncomingFrame::Control(ControlMessage::ContentTicketGrant(grant))) => {
                self.notices.push_back(ClientEvent::ContentTicket {
                    request_id: grant.request_id,
                    url: grant.url,
                });
                return Ok(());
            }
            Some(IncomingFrame::Control(ControlMessage::NonFatalError(err))) => {
                self.notices.push_back(ClientEvent::NonFatal {
                    related_to: err.related_to,
                    detail: err.detail,
                });
                return Ok(());
            }
            Some(IncomingFrame::Control(ControlMessage::RateLimited(limited))) => {
                if matches!(
                    &self.drain.authorization,
                    DrainAuthorization::Replacing(request)
                        if limited.related_to.as_deref() == Some(request.request_id.as_str())
                ) {
                    self.drain.authorization = DrainAuthorization::Deferred(
                        crate::away::SystemClock.monotonic()
                            + Duration::from_millis(limited.retry_after_ms),
                    );
                    self.notices.push_back(ClientEvent::RateLimited {
                        related_to: limited.related_to,
                        retry_after_ms: limited.retry_after_ms,
                    });
                    return Ok(());
                }
                // A held write we sent on this wire and have not settled yet
                // could never come back on the main wire, so the wire is
                // dropped and the redial sends it again.
                if limited
                    .related_to
                    .as_deref()
                    .and_then(|related| related.parse::<u64>().ok())
                    .is_some_and(|seq| self.drain.in_flight.contains(&seq))
                {
                    self.drop_drain_wire().await;
                    return Ok(());
                }
                let event = self.rate_limited(limited)?;
                self.notices.push_back(event);
                return Ok(());
            }
            // A shared courier range the device's own drain settled (R78
            // decision 47), correlated by request id like the main wire.
            #[cfg(feature = "peer")]
            Some(IncomingFrame::Control(ControlMessage::CourierAnswer(answer))) => {
                self.settle_courier_answer_and_queue(&answer).await?;
                return Ok(());
            }
            // Nothing else concerns a session with no subscription.
            Some(_) => return Ok(()),
            None => {
                self.drop_drain_wire().await;
                return Ok(());
            }
        }
        self.after_drain_settle(major).await
    }

    /// Settle one answered write of the drain's writer, `cause` naming a
    /// refusal, returning it named for the report.
    fn settle_held(
        &mut self,
        seq: u64,
        refused: Option<&PriorRefusal>,
    ) -> Result<Option<HeldWrite>, ClientError> {
        let Some(writer) = self.drain.writer else {
            return Ok(None);
        };
        if self.restoring_for(writer, seq) {
            self.drain.in_flight.remove(&seq);
            if let Some(event) = self.restore_answered_for(writer, seq, refused)? {
                self.notices.push_back(event);
            }
            return Ok(None);
        }
        self.settle_entry(writer, seq, refused)?;
        Ok(Some(HeldWrite { writer, seq }))
    }

    /// Move a rewound `writer` on when its run can never complete, a re-sent
    /// entry answered `Forked` or an older major with no server: its run and
    /// retained entries go, so nothing re-arms it, its current-major queue
    /// moves as an unretained run's does, and the drain's next dial takes a
    /// fresh number for its older-major entries.
    pub(crate) fn move_rewound_writer_on(&mut self, writer: WriterRef) -> Result<(), ClientError> {
        self.restore = None;
        {
            let _suspended = ExemptWrites::raise(&self.write_flags);
            crate::acked::forget(&mut self.db, &writer)?;
        }
        self.drain.dead.insert(writer, crate::Carry::Abandoned);
        self.abandon_rewound(writer)
    }

    /// Drop `writer`'s run entries at or below `frontier`, which the server
    /// already holds.
    fn drop_run_through(&mut self, writer: WriterRef, frontier: u64) {
        let Some(restore) = self
            .restore
            .as_mut()
            .filter(|restore| restore.writer == writer)
        else {
            return;
        };
        restore.entries = restore.entries.split_off(&frontier.saturating_add(1));
        if restore.entries.is_empty() {
            self.restore = None;
        }
    }

    /// The old major's answer to the drain's device bind.
    #[cfg(feature = "device-identity")]
    async fn drain_writer_answer(
        &mut self,
        major: Major,
        answer: WriterAnswer,
    ) -> Result<(), ClientError> {
        let Some(bind) = self
            .drain
            .bind
            .take_if(|bind| bind.request_id == answer.request_id)
        else {
            return Ok(());
        };
        let writer = WriterRef::Device(bind.key_id);
        if let WriterOutcome::Bound { frontier } = answer.outcome {
            return self.drain_reconcile(major, writer, frontier).await;
        }
        // Retired, unknown or not enrolled there, so its entries move.
        self.drain.dead.insert(writer, crate::Carry::Named);
        self.drop_drain_wire().await;
        self.drain.arm(Duration::ZERO);
        Ok(())
    }

    /// A fatal frame on the drain wire.
    async fn drain_fatal(
        &mut self,
        major: Major,
        reason: FatalErrorReason,
    ) -> Result<(), ClientError> {
        match reason {
            FatalErrorReason::MajorMismatch { .. } => self.lose_major(major).await,
            FatalErrorReason::SessionRevoked => {
                self.drain.wire = None;
                self.unbind_drain();
                self.drain.timer = None;
                Ok(())
            }
            FatalErrorReason::DeviceRevoked => {
                self.exclude_device_writers(crate::Carry::Named)?;
                self.drop_drain_wire().await;
                self.drain.arm(Duration::ZERO);
                Ok(())
            }
            reason @ (FatalErrorReason::WriterUnknown | FatalErrorReason::WriterRetired) => {
                if let Some(writer) = self.drain.writer {
                    self.drain.dead.insert(writer, crate::carry_after(&reason));
                }
                self.drop_drain_wire().await;
                self.drain.arm(Duration::ZERO);
                Ok(())
            }
            _ => {
                self.drop_drain_wire().await;
                Ok(())
            }
        }
    }

    /// Ask the held major's server, over the drain wire, for a content ticket
    /// naming one held file (R31). The answer arrives as
    /// [`ClientEvent::ContentTicket`] carrying `request_id`, or as a refusal
    /// carrying it in `related_to`, exactly as
    /// [`request_content_ticket`](Self::request_content_ticket) is answered.
    ///
    /// # Errors
    ///
    /// [`ClientError::NotConnected`] without a drain wire, [`ClientError::ShareKeysPending`] while its authority is pending, or [`ClientError::Transport`] when sending fails.
    pub async fn request_held_ticket(
        &mut self,
        request_id: String,
        file_id: [u8; 32],
        verb: ContentVerb,
    ) -> Result<(), ClientError> {
        if self.drain.wire.is_none() {
            return Err(ClientError::NotConnected);
        }
        if !self.drain_authorized() {
            return Err(ClientError::ShareKeysPending);
        }
        let wire = self.drain.wire.as_mut().ok_or(ClientError::NotConnected)?;
        wire.send_control(ControlMessage::ContentTicketRequest(ContentTicketRequest {
            request_id,
            file_id,
            verb,
            for_owner: None,
        }))
        .await
        .map_err(|e| ClientError::Transport(e.to_string()))
    }

    /// The authorized drain major whose writes have settled and whose files may request tickets.
    #[must_use]
    pub fn held_files_ready(&self) -> Option<Major> {
        let batch = self.drain.batch.as_ref()?;
        (self.drain.wire.is_some() && self.drain_authorized() && !self.holds_major(batch.major))
            .then_some(batch.major)
    }

    /// Whether the draining major still holds files, whatever the wire state
    /// (R31), so a content driver knows it must keep walking.
    ///
    /// # Errors
    ///
    /// A failure to read the held rows.
    pub fn held_files_pending(&mut self) -> Result<bool, ClientError> {
        let Some(major) = self.draining_major() else {
            return Ok(false);
        };
        Ok((self.config.content_hooks.count)(&mut self.db, major)? > 0)
    }

    /// The total held files across every held major (R31), the pending-work
    /// reading a teardown guard consults.
    ///
    /// # Errors
    ///
    /// A failure to read the held rows.
    pub fn held_files_total(&mut self) -> Result<u64, ClientError> {
        if !crate::majors::has_held(&mut self.db)? {
            return Ok(0);
        }
        let majors: Vec<i64> = held_batch::table
            .select(held_batch::major)
            .load(&mut self.db)?;
        let mut total = 0u64;
        for stored in majors {
            let major = u32::try_from(stored)
                .ok()
                .and_then(Major::new)
                .ok_or_else(|| {
                    ClientError::Session(format!("a held batch records major {stored}"))
                })?;
            total = total.saturating_add((self.config.content_hooks.count)(&mut self.db, major)?);
        }
        Ok(total)
    }

    /// The content layer gave up on one held file of `major` for good, a
    /// refused ticket or a refused upload, after deleting its held rows. The
    /// loss is reported and the batch may now be done.
    ///
    /// # Errors
    ///
    /// A failure to read or forget the held rows.
    pub async fn held_file_lost(&mut self, major: Major) -> Result<(), ClientError> {
        self.notices.push_back(ClientEvent::Held(HeldWork::Lost {
            major,
            writes: Vec::new(),
            files: 1,
        }));
        self.finish_batch().await
    }

    /// A drain wire receive failed, so the drain backs off and dials again.
    pub(crate) async fn drain_wire_failed(&mut self) {
        self.drop_drain_wire().await;
    }
}

#[cfg(test)]
pub(crate) mod tests;
