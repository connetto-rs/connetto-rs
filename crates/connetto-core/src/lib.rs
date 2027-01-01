#![doc = include_str!("../README.md")]

pub mod auth;
pub mod backoff;
pub mod bots;
pub mod chain;
pub mod clock;
pub mod codec;
pub mod cursor;
pub mod custody;
#[cfg(feature = "device-cert")]
pub mod device_cert;
pub mod error;
pub mod exchange;
#[cfg(feature = "logging")]
pub mod logging;
pub mod messages;
pub mod percent;
pub mod replica_key;
pub mod schema;
pub mod session_id;
pub mod sql;
#[cfg(feature = "test-support")]
pub mod test_support;
#[cfg(feature = "sqlite-shape")]
pub mod tier_shape;
pub mod traits;
#[cfg(feature = "loopback")]
pub mod transport;
pub mod version;
pub mod write;

pub use auth::{
    AmbiguousIdentity, AuthContext, CallerKind, CapabilitySubject, ContentCaller, ContentCarry,
    KindRoles, Principal, Subject, VerifiedSession,
};
pub use backoff::{Backoff, RetryPolicy};
pub use cursor::Cursor;
pub use custody::{Custody, NoGate};
pub use error::CodecError;
pub use messages::{BulkMessage, ControlMessage};
pub use percent::{percent_decode, percent_encode};
pub use replica_key::{ReplicaKey, ReplicaKeyParseError};
pub use schema::{
    ACTING_APP_SETTINGS, APP_NAMESPACE_SETTING, APP_SETTING, BOT_LIST_FUNCTION, BOT_LIST_SEPARATOR,
    BOT_LIST_SETTING, BOT_LIST_WILDCARD, CALLER_FUNCTION, DELIVERY_FUNCTION,
    DERIVED_WRITE_FUNCTION, DeferredChecks, HelperFunction, INSTALLATION_NAMESPACE_SETTING,
    INSTALLATION_SETTING, LINK_IDS_FUNCTION, LINK_IDS_SETTING, MAJOR_DIRECTIVE, Major, MajorError,
    ReplicaCopy, SchemaBundle, SchemaVersion, SharedLayout, SharedOverlay, TierBoundary,
    TierHistory, TierHistoryError, UUID_FUNCTION, VERIFIED_EMAIL_FUNCTION, VERIFIED_EMAIL_SETTING,
    WRITE_EXEMPTION_FUNCTION, schema_hash,
};
pub use session_id::{SessionId, SessionIdParseError};
pub use sql::quote_ident;
#[cfg(feature = "sqlite-shape")]
pub use tier_shape::{
    ShapeDifference, ShapeError, TierColumn, TierIndex, TierShape, TierTable, read_tier_shape,
};
pub use traits::{
    CheckedGrant, ContentTicketSigner, GrantCheckFuture, GrantRefused, HandleError,
    HandshakeAuthority, IncomingFrame, LivenessFuture, LivenessUnknown, PendingMutation,
    RefreshFuture, RefreshTokenStore, ReplicaKeyStore, SessionLiveness, Store, Transport,
};
#[cfg(feature = "native-transport")]
pub use transport::{
    DialError, NativeStream, WebSocketError, WebSocketTransport, dial, ws_host_is_loopback,
};
#[cfg(feature = "loopback")]
pub use transport::{LoopbackError, LoopbackTransport, loopback};
pub use version::PROTOCOL_VERSION;
pub use write::{VersionColumn, WritableCatalog};
