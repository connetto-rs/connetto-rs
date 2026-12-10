//! The push token a client binds to its session and the presence it reports,
//! the inputs a server's push sender reads (R101 decisions 2 and 5).
//!
//! A client sends either only to a server whose
//! [`HandshakeAck::push`](super::HandshakeAck::push) is set. A binding rides
//! every attach and every change of token or notification permission, and
//! presence rides every attach and every move to or from the foreground.

pub use pushups_token::{EncryptionKeys, Token};
use serde::{Deserialize, Serialize};

/// Client binds the device's push token to its session, replacing whatever
/// token the session held.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushBinding {
    /// The token the platform's push service reported, with the keys a push
    /// to it is sealed for.
    pub token: Token,
    /// Whether the user lets pushes show notifications. A server sends a
    /// silent wake to a binding without alerts, never a visible one.
    pub alerts: bool,
}

/// Client reports whether the user is looking at it.
///
/// A server suppresses a wake only while a foreground client of the session
/// is receiving (R101 decision 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Presence {
    /// The application is in the foreground.
    pub foreground: bool,
}

/// What a push carries to a device, sealed for the token's keys and zero
/// padded to [`PUSH_NOTE_PADDED_LEN`], so every push of a deployment has one
/// length.
///
/// It names what changed and never carries a row. A device catches up over its
/// own connection either way.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushNote {
    /// The changed instances, by name.
    pub instances: Vec<String>,
    /// The text a visible push shows once the device decrypts it.
    pub alert: Option<String>,
}

/// The plaintext length every sealed [`PushNote`] is padded to.
///
/// It leaves about a thousand bytes of the 4096-byte APNs and FCM payload
/// limits for the fallback alert beside it.
pub const PUSH_NOTE_PADDED_LEN: usize = 2048;
