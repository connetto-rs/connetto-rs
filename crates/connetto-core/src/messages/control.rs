//! Control-plane wire enum.
//!
//! Every message that carries only structured metadata (no bulk `PatchSet` or
//! schema payload) rides here. Control frames are `MessagePack`-encoded and
//! uncompressed per Q2.5. The bulk enum in [`super::bulk`] carries the payload
//! blobs that reference these frames.

use serde::{Deserialize, Serialize};

/// Whether a connection can currently reach a server.
///
/// The only thing that carries connection state. A value handed back once
/// cannot report a server arriving minutes later, so this travels on the same
/// stream every other event does.
///
/// Defaults to [`Offline`](Self::Offline), because nothing has said otherwise
/// yet and claiming a server is reachable before one has answered is the one
/// answer that is certainly wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SyncStatus {
    /// A handshake stands and frames flow.
    Connected,
    /// No server is reachable. Local reads and writes are unaffected and
    /// queued writes go up when one arrives.
    #[default]
    Offline,
    /// No server exists. The replica was booted from a snapshot, its writes
    /// are final where they commit and nothing is ever pending. Stated at
    /// open and never changed.
    Standalone,
}

/// Why live delivery has paused.
///
/// Carried by [`ControlMessage::DeliveryPaused`] so the client can show a
/// precise status rather than a generic message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PauseCause {
    /// The authorization service cannot be reached.
    ///
    /// Change delivery requires authorization checks, so the server holds
    /// new rows rather than forwarding them without verifying the caller.
    AuthServiceUnreachable,
    /// The change stream is connected but no events are arriving.
    ///
    /// This is an absence of events rather than an event, which is why no
    /// log line catches it: the stream is alive but silent.
    ChangeStreamStalled,
    /// The database cannot serve a read the pipeline needs, so delivery is held (R89 decision 2).
    /// The change stream itself stays connected, which is what separates this from [`Self::ChangeStreamStalled`].
    DatabaseUnreachable,
}

/// The worker's gate state, which a relay states to a tab so the tab can
/// refuse application access while the gate is locked.
///
/// A relay states the current value right after each tab's handshake and
/// pushes every change to the tabs that have finished theirs, the way
/// [`SyncStatus`] carries the relay's connection state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GateState {
    /// The gate is locked. Application reads, writes, and new watches are
    /// refused, and live-handle refreshes are held.
    Locked,
    /// The gate is unlocked, and application access has resumed.
    Unlocked,
    /// The gate's prompt was dismissed or failed and the gate stays locked.
    UnlockDismissed,
}

/// Who a relay's worker is signed in as, which a relay states to a tab so the
/// tab's mirror answers its policy views as the worker's replica does.
///
/// A tab holds no credential, the worker having signed in, while the tab's
/// mirror runs the same translated schema, whose views filter on the caller
/// and the subjects the caller holds. The relay states both right after each
/// tab's handshake. Neither is secret on the origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabIdentity {
    /// The caller value the worker's replica answers, `None` when nobody is
    /// signed in.
    pub caller: Option<rosetta_uuid::Uuid>,
    /// The held links encoded for the replica's caller binding.
    pub link_ids: Option<String>,
    /// The verified email the worker's replica answers, `None` when its
    /// login kept none.
    pub verified_email: Option<String>,
}

use super::{
    aggregate::{AggregateColumns, AggregateUpdate},
    content::{ContentTicketGrant, ContentTicketRequest},
    courier::{
        CourierAnswer, CourierAuditAnswer, CourierAuditCancel, CourierAuditRequest, CourierNotice,
        CourierNoticeAck, CourierRange,
    },
    durable::{
        DurableAcknowledge, DurableAnswer, DurableChanged, DurableDeclare, DurableEnd, DurableList,
        DurableListAnswer, DurableRetired, TabDeclaration, TabDeclarationConflict, TabDeclare,
        TabDeclareAnswer, TabRelease,
    },
    enrolment::{
        DeviceRevokedAck, DevicesList, DevicesRequest, EnrolChallenge, EnrolChallengeRequest,
        EnrolGrant, EnrolRefused, EnrolRequest, RevocationUpdate, RevokeDeviceRequest,
    },
    error::{FatalError, NonFatalError, RateLimited},
    flow::{AckCredits, Ping, Pong},
    handshake::{Handshake, HandshakeAck},
    mutation::{
        HeldWork, MutationApplied, MutationConflict, MutationHeader, MutationReject, WritesSettled,
    },
    provisional::{ProvisionalStatus, ProvisionalVerdicts},
    push::{Presence, PushBinding},
    reconnect::FullResyncRequired,
    registration::{BotRegistered, Challenge, RegisterBot},
    share_keys::{ReplaceShareKeys, ShareKeysReplaced, TabShareKeyAnswer, TabShareKeyChange},
    standalone::{TabReset, TabResetAnswer},
    storage::{TabStorageAnswer, TabStorageUse},
    subscription::{
        MembershipClosed, MembershipOpened, SnapshotBegin, SnapshotEnd, Subscribe,
        SubscriptionNotGranted, Unsubscribe,
    },
    suggestions::{
        AcceptProposal, DismissProposal, ForkRoot, PublishRoot, RefreshFork, SubmitFork,
        SuggestionAnswer, WithdrawFork,
    },
    unsynced::{TabDismissAnswer, TabDismissRefusal, UnsyncedWork},
    writer::{BindDevice, RetireWriter, WriterAnswer},
};

/// Every control-plane frame flowing between client and server.
///
/// Direction (client-originated vs. server-originated) is enforced at the
/// endpoints, not by the type system, so the same enum represents both halves
/// of the conversation. A server-side dispatcher that receives a
/// [`ControlMessage::HandshakeAck`] treats it as a protocol violation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ControlMessage {
    /// Client opens a session.
    Handshake(Handshake),
    /// Server acknowledges an opened session.
    HandshakeAck(HandshakeAck),
    /// The server's opening frame of every connection (R91), the random bytes
    /// the first frame of the connection signs.
    Challenge(Challenge),
    /// A bot answers a challenge with a registration (R91).
    RegisterBot(RegisterBot),
    /// The server settles a registration with the bot id (R91).
    BotRegistered(BotRegistered),
    /// The server refuses a registration without saying why (R91).
    RegistrationRefused,

    /// Client registers a subscription.
    Subscribe(Subscribe),
    /// Client cancels a subscription.
    Unsubscribe(Unsubscribe),
    /// Server marks the start of an initial snapshot.
    SnapshotBegin(SnapshotBegin),
    /// Server marks the end of an initial snapshot.
    SnapshotEnd(SnapshotEnd),
    /// Server refuses a subscription, or ends a live one, because the
    /// caller's kind may not read a table it names (R108).
    SubscriptionNotGranted(SubscriptionNotGranted),

    /// Client announces a mutation upload. The matching bulk frame carries
    /// the patchset bytes.
    MutationHeader(MutationHeader),
    /// Server confirms a mutation is durably applied, retiring the client's
    /// pending record.
    MutationApplied(MutationApplied),
    /// Server rejects a mutation before applying it.
    MutationReject(MutationReject),
    /// Server reports that a mutation collided with a newer server-side row.
    MutationConflict(MutationConflict),
    /// Server marks the writer's settled frontier in the ordered row stream.
    WritesSettled(WritesSettled),

    /// Server declares a computed subscription's columns, once per
    /// registration and ahead of its first `AggregateUpdate`.
    AggregateColumns(AggregateColumns),
    /// Server moves a computed subscription's answer.
    AggregateUpdate(AggregateUpdate),

    /// Server tells the client the subscription cannot resume incrementally.
    FullResyncRequired(FullResyncRequired),
    /// Server announces a membership subscription it opened on the client's
    /// behalf (R27). Precedes that subscription's `SnapshotBegin`.
    MembershipOpened(MembershipOpened),
    /// Server ends a membership subscription it opened (R27).
    MembershipClosed(MembershipClosed),

    /// Client asks for a content ticket naming one file and one verb.
    ContentTicketRequest(ContentTicketRequest),
    /// Server hands back the address that ticket authorizes.
    ContentTicketGrant(ContentTicketGrant),

    /// Client asks for a nonce to enrol its device key (R74).
    EnrolChallengeRequest(EnrolChallengeRequest),
    /// Server hands back that nonce.
    EnrolChallenge(EnrolChallenge),
    /// Client asks for its device certificate.
    EnrolRequest(EnrolRequest),
    /// Server hands back the device certificate.
    EnrolGrant(EnrolGrant),
    /// Server refuses a challenge or an enrolment.
    EnrolRefused(EnrolRefused),
    /// Server hands a device the current revocation lists.
    RevocationUpdate(RevocationUpdate),
    /// Client asks for its account's devices.
    DevicesRequest(DevicesRequest),
    /// Server answers with the account's devices.
    DevicesList(DevicesList),
    /// Client reports one of its account's devices lost.
    RevokeDeviceRequest(RevokeDeviceRequest),
    /// Server confirms the device is revoked.
    DeviceRevokedAck(DeviceRevokedAck),

    /// Client replaces the share keys its session holds (R95).
    ReplaceShareKeys(ReplaceShareKeys),
    /// Server confirms the swap, every later frame filtered by the new set.
    ShareKeysReplaced(ShareKeysReplaced),
    /// The server removed links that no longer authorize this caller.
    ShareKeysDropped {
        /// Links the client must stop presenting.
        links: Vec<crate::auth::ShareLinkKey>,
    },

    /// Client forks a live root.
    ForkRoot(ForkRoot),
    /// Client merges the live root into its fork.
    RefreshFork(RefreshFork),
    /// Client submits its fork for review.
    SubmitFork(SubmitFork),
    /// Client accepts the proposal it reviewed.
    AcceptProposal(AcceptProposal),
    /// Client dismisses the proposal it reviewed.
    DismissProposal(DismissProposal),
    /// Client withdraws the open submission of its fork.
    WithdrawFork(WithdrawFork),
    /// Client publishes a live root.
    PublishRoot(PublishRoot),
    /// Server answers a fork, refresh, submission, acceptance, dismissal,
    /// withdrawal or publication.
    SuggestionAnswer(SuggestionAnswer),

    /// Client proves its device key to write as it (R75).
    BindDevice(BindDevice),
    /// Client retires the writer an archive it imported was made under (R75).
    RetireWriter(RetireWriter),
    /// Server answers a bind or a retirement.
    WriterAnswer(WriterAnswer),

    /// Client asks how the server stood to one author's sequences, the
    /// ruling of its provisional rows (R77).
    ProvisionalStatus(ProvisionalStatus),
    /// Server answers the ask, one ruling per sequence.
    ProvisionalVerdicts(ProvisionalVerdicts),

    /// Client opens a courier range for another author's entries, its
    /// bodies following on the bulk plane (R78).
    CourierRange(CourierRange),
    /// Server answers the range once, after its last counted body.
    CourierAnswer(CourierAnswer),
    /// Server tells the session's account what couriers settled for it.
    CourierNotice(CourierNotice),
    /// Client receipt of a notice, which deletes its rows.
    CourierNoticeAck(CourierNoticeAck),

    /// Client observes committed courier audit receipts separately from settlement.
    CourierAuditRequest(CourierAuditRequest),
    /// Server answers a courier audit observation without exposing audit fields.
    CourierAuditAnswer(CourierAuditAnswer),
    /// Client cancels a courier audit observation.
    CourierAuditCancel(CourierAuditCancel),

    /// Client heartbeat probe.
    Ping(Ping),
    /// Server heartbeat reply.
    Pong(Pong),
    /// Client replenishes the server's delivery credit window.
    AckCredits(AckCredits),

    /// Client binds the device's push token to its session, only on a server
    /// whose acknowledgement offered push.
    BindPush(PushBinding),
    /// Client reports whether it is in the foreground, only on a server whose
    /// acknowledgement offered push.
    Presence(Presence),

    /// Client declares a waking query, only on a server whose
    /// acknowledgement offered durable declarations (R101).
    DurableDeclare(DurableDeclare),
    /// Client releases a declaration's live instance.
    DurableRelease(DurableEnd),
    /// Client moves a declaration's live instance to `Kept`, ending it at the
    /// server and keeping the declaration on the client.
    DurableKeep(DurableEnd),
    /// Server answers a declaration, a release or a move to `Kept`.
    DurableAnswer(DurableAnswer),
    /// Client lists its waking declarations at attach.
    DurableList(DurableList),
    /// Server answers the list.
    DurableListAnswer(DurableListAnswer),
    /// Server tells the session an instance of its retired.
    DurableRetired(DurableRetired),
    /// Server tells the session an instance of its changed.
    DurableChanged(DurableChanged),
    /// Client acknowledges an instance's changes through a boundary.
    DurableAcknowledge(DurableAcknowledge),

    /// Non-fatal error attached to a specific request.
    NonFatalError(NonFatalError),
    /// Server refuses one request for exceeding a rate limit. The session
    /// stays open and the caller may retry after the stated delay.
    RateLimited(RateLimited),
    /// A relay tells a tab whether the relay itself can reach the server, so a
    /// tab knows whether what it is showing is current. Never sent by a real
    /// server, which cannot say this to a client it is not reaching.
    SyncStatus(SyncStatus),
    /// A relay tells a tab the worker's gate state, so a tab can refuse
    /// application access while the gate is locked. Never sent by a real
    /// server, which has no gate of this kind.
    GateState(GateState),
    /// A relay tells a tab who its worker is signed in as. Never sent by a
    /// real server, which answers the caller's identity through the rows it
    /// serves.
    TabIdentity(TabIdentity),
    /// A relay tab asks its worker to change the worker's share keys. Never
    /// sent to a real server, which ignores it.
    TabShareKeyChange(TabShareKeyChange),
    /// A relay answers a tab's share-key change. Never sent by a real server.
    TabShareKeyAnswer(TabShareKeyAnswer),
    /// A relay tab asks its worker what the account's data takes on the
    /// device. Never sent to a real server, which ignores it.
    TabStorageUse(TabStorageUse),
    /// A relay answers a tab's storage read. Never sent by a real server.
    TabStorageAnswer(TabStorageAnswer),
    /// A relay tab asks its standalone worker to put the replica back to its
    /// snapshot (R121). Never sent to a real server, which ignores it.
    TabReset(TabReset),
    /// A relay answers a tab's reset. Never sent by a real server.
    TabResetAnswer(TabResetAnswer),
    /// A relay tells a tab how work held from an older application schema
    /// major settled, since the worker owns the drain (R31). Never sent by a
    /// real server.
    HeldWork(HeldWork),
    /// A relay tells a tab the worker's major's sunset, in seconds since the
    /// Unix epoch, since the worker owns the announcement (R107). Never sent
    /// by a real server, which says it in its own acknowledgement.
    TabSunset(u64),
    /// A relay tells a tab every write and file of the worker that has not
    /// reached the server, and every refusal not yet dismissed, since the
    /// worker owns the outbox. Never sent by a real server.
    TabUnsynced(UnsyncedWork),
    /// A relay tab asks its worker to dismiss a refused write. Never sent to
    /// a real server, which ignores it.
    TabDismissRefusal(TabDismissRefusal),
    /// A relay answers a tab's dismissal. Never sent by a real server.
    TabDismissAnswer(TabDismissAnswer),
    /// A relay tab asks its worker to store a `Kept` or `Waking` declaration.
    /// Never sent to a real server, which ignores it.
    TabDeclare(TabDeclare),
    /// A relay tab asks its worker to release a stored declaration. Never
    /// sent to a real server, which ignores it.
    TabRelease(TabRelease),
    /// A relay answers a tab's declaration or release. Never sent by a real
    /// server.
    TabDeclareAnswer(TabDeclareAnswer),
    /// A relay tells a tab the cause a stored declaration holds. Never sent
    /// by a real server.
    TabDeclaration(TabDeclaration),
    /// A relay tells a tab the server kept another process's instance of a
    /// declaration. Never sent by a real server.
    TabDeclarationConflict(TabDeclarationConflict),
    /// Session-terminating error.
    FatalError(FatalError),
    /// Server reports that live delivery is temporarily paused.
    DeliveryPaused {
        /// Why delivery is paused.
        cause: PauseCause,
    },
    /// Server reports that live delivery has resumed after a pause.
    DeliveryResumed,
}
