//! Wire message types split by conceptual group.
//!
//! Two top-level enums assemble every kind of frame the protocol exchanges:
//! [`ControlMessage`] for structured control traffic and [`BulkMessage`] for the
//! Zstd-compressed payload frames that ride alongside it. Sub-modules hold the
//! individual struct types so each concept lives in one file.

pub mod aggregate;
pub mod bulk;
pub mod content;
pub mod control;
pub mod courier;
pub mod durable;
pub mod enrolment;
pub mod error;
pub mod flow;
pub mod handshake;
pub mod mutation;
pub mod provisional;
pub mod push;
pub mod reconnect;
pub mod registration;
pub mod share_keys;
pub mod standalone;
pub mod storage;
pub mod subscription;
pub mod suggestions;
pub mod unsynced;
pub mod writer;

pub use crate::exchange::Verdict;
pub use aggregate::{AggregateChange, AggregateColumns, AggregateUpdate, ColumnType};
pub use bulk::{BulkMessage, CourierBody, LivePatch, MutationPatch, SnapshotPatch};
pub use content::{ContentTicketGrant, ContentTicketRequest, ContentVerb};
pub use control::{ControlMessage, GateState, PauseCause, SyncStatus, TabIdentity};
pub use courier::{
    CourierAnswer, CourierAuditAnswer, CourierAuditCancel, CourierAuditOutcome,
    CourierAuditRequest, CourierNotice, CourierNoticeAck, CourierNoticeRow, CourierRange,
};
pub use durable::{
    DurableAcknowledge, DurableAlert, DurableAnswer, DurableBoundary, DurableCause, DurableChanged,
    DurableDeclare, DurableEnd, DurableList, DurableListAnswer, DurableListed, DurableOutcome,
    DurableRefusal, DurableRetired, DurableState, Lifetime, Retirement, TabDeclaration,
    TabDeclarationConflict, TabDeclare, TabDeclareAnswer, TabDeclareOutcome, TabRelease,
};
pub use enrolment::{
    DeviceAttestation, DeviceRevokedAck, DeviceSummary, DevicesList, DevicesRequest,
    EnrolChallenge, EnrolChallengeRequest, EnrolGrant, EnrolRefusal, EnrolRefused, EnrolRequest,
    RevocationUpdate, RevokeDeviceRequest, SignedList,
};
pub use error::{
    CONTENT_TICKET_REFUSED, CONTENT_TICKET_SIGNER_ERROR, FatalError, FatalErrorReason,
    NonFatalError, RateLimited, SUBSCRIPTION_REFUSED, SUBSCRIPTION_REFUSED_SCHEMA,
    refuses_subscription, subscription_refused_shape,
};
pub use flow::{AckCredits, Ping, Pong};
pub use handshake::{Grant, Handshake, HandshakeAck, SubscriptionCursor};
pub use mutation::{
    ConflictRow, HeldWork, HeldWrite, MutationApplied, MutationConflict, MutationHeader,
    MutationReject, MutationRejectReason, PriorRefusal, SettlementKind, WritesSettled,
};
pub use provisional::{PROVISIONAL_ASK_REFUSED, ProvisionalStatus, ProvisionalVerdicts};
pub use push::{PUSH_NOTE_PADDED_LEN, Presence, PushBinding, PushNote};
pub use reconnect::{FullResyncReason, FullResyncRequired};
pub use registration::{
    BOT_REGISTRATION_DOMAIN, BotListEntry, BotRegistered, Challenge, RegisterBot,
    bot_registration_message,
};
pub use share_keys::{
    ReplaceShareKeys, ShareKeyChange, ShareKeysReplaced, TabShareKeyAnswer, TabShareKeyChange,
    TabShareKeyOutcome,
};
pub use standalone::{TabReset, TabResetAnswer, TabResetOutcome};
pub use storage::{
    SharedStoreUse, StorageUse, StoreBytes, TabStorageAnswer, TabStorageOutcome, TabStorageUse,
};
pub use subscription::{
    MembershipClosed, MembershipOpened, SnapshotBegin, SnapshotEnd, SqliteValue, Subscribe,
    SubscriptionNotGranted, SubscriptionShape, SubscriptionSpec, Unsubscribe,
};
pub use suggestions::{
    AcceptProposal, ConflictingCell, DismissProposal, ForkRoot, PublishRoot, RefreshFork,
    ResourceKey, SubmitFork, SuggestionAnswer, SuggestionOutcome, SuggestionRefusal, WithdrawFork,
};
pub use unsynced::{
    FileState, KeyValue, RowOp, TabDismissAnswer, TabDismissOutcome, TabDismissRefusal,
    TrackedWrite, UnsyncedFile, UnsyncedWork, UnsyncedWrite, WriteState, WrittenRow,
};
pub use writer::{
    BindDevice, Provenance, RetireWriter, WRITER_BIND_DOMAIN, WriterAnswer, WriterGrant,
    WriterOutcome, WriterRef, WriterRequest, WriterSecret, writer_bind_message,
};
