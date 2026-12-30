//! Handshake and handshake acknowledgement.
//!
//! The handshake carries the client-declared protocol version, a client-chosen
//! correlation label, zero or more grants the server checks independently, and
//! optionally the signed resume blob and last cursor the server issued on a
//! prior connection. On acceptance the server replies with the resume blob for
//! next time, the current cursor, the schema version, and the initial
//! flow-control credit budget. See `docs/architecture/02-protocol.md` and
//! `docs/architecture/12-identity-session-capability.md`.

use serde::{Deserialize, Serialize};

use super::writer::{WriterGrant, WriterRequest};
use crate::{
    cursor::Cursor,
    schema::{Major, SchemaVersion},
};

/// One grant on a handshake: a connetto-signed token asserting that the bearer
/// is a named subject, either a person or a key.
///
/// Opaque to the client with one exception: it reads `exp` out of the payload
/// so it does not present a key it can already tell is dead, which is advisory
/// because the server checks the expiry regardless (`02-protocol.md`). It says
/// nothing about what the subject may do, because the authorization model
/// answers that from a row the application owns.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Grant(String);

impl Grant {
    /// Wrap a token the client received from connetto.
    pub fn new(token: impl Into<String>) -> Self {
        Self(token.into())
    }

    /// The token to check, the only thing the server does with it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Where one subscription resumes when it does not resume from
/// [`Handshake::last_cursor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionCursor {
    /// The subscription's wire label, a hidden membership's included.
    pub sub_id: String,
    /// The position this subscription received everything up to.
    pub cursor: Cursor,
}

/// First message a client sends after opening the connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Handshake {
    /// Wire protocol version. Must match [`crate::version::PROTOCOL_VERSION`] on
    /// the server or the session is terminated with
    /// [`crate::messages::FatalErrorReason::ProtocolVersionMismatch`].
    pub protocol_version: u32,
    /// Client-chosen stable id, purely a logging and correlation label. It is
    /// NEVER a server trust input or a durable-state key: the server resolves
    /// identity and the exactly-once watermark key from the checked grants and
    /// the signed resume blob, never from this field. The browser relay reuses
    /// it as a tab-local id for lock naming and hub routing, a client-side
    /// concern only.
    pub client_id: String,
    /// Zero or more grants, each checked on its own. An empty list is a caller
    /// with no identity, which is a supported arrival case rather than an
    /// error, and a grant that fails to check neither ends the connection nor
    /// appears on the reply.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<Grant>,
    /// The signed resume credential from a prior connection, absent on a first
    /// connect. It names the durable handle of a run with no identity, and the
    /// server refuses one it did not sign, so a caller can neither invent a
    /// handle nor resume as a visitor whose handle it guessed. An identified
    /// run takes its handle from its login grant, so this is ignored there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_token: Option<String>,
    /// Cursor from a prior connection when resuming. Opaque to the client and
    /// echoed back verbatim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_cursor: Option<Cursor>,
    /// The completed subscriptions that resume from a position of their own.
    /// Any other resumes from `last_cursor`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resume_cursors: Vec<SubscriptionCursor>,
    /// Completed subject coverage for `last_cursor`, or `None` while unknown or unfinished.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor_subjects: Option<Vec<String>>,
    /// Membership tables whose snapshots completed on the replica, by catalog name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub completed_memberships: Vec<String>,
    /// The writer this connection writes as (R75).
    #[serde(default)]
    pub writer: WriterRequest,
    /// The highest sequence of the requested number writer at or below which
    /// the client has retired every pending entry, so the server may drop its
    /// record of those writes. Absent for a device writer, whose records live
    /// as long as its enrolment can still vouch for them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settled_through: Option<u64>,
    /// The application schema major this client was built against. The server
    /// refuses a connection whose major is not its own with
    /// [`crate::messages::FatalErrorReason::MajorMismatch`], and a proxy in
    /// front of several servers routes on it. Absent only from a client built
    /// before majors existed, which every server refuses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_major: Option<Major>,
}

impl Handshake {
    /// Build a handshake presenting nothing: no grant, no resume state and no
    /// major.
    pub fn new(protocol_version: u32, client_id: impl Into<String>) -> Self {
        Self {
            protocol_version,
            client_id: client_id.into(),
            grants: Vec::new(),
            resume_token: None,
            last_cursor: None,
            resume_cursors: Vec::new(),
            cursor_subjects: None,
            completed_memberships: Vec::new(),
            writer: WriterRequest::default(),
            settled_through: None,
            schema_major: None,
        }
    }

    /// Present the application schema major this client was built against.
    #[must_use]
    pub fn with_major(mut self, major: Major) -> Self {
        self.schema_major = Some(major);
        self
    }

    /// Present one more grant.
    #[must_use]
    pub fn with_grant(mut self, grant: impl Into<Grant>) -> Self {
        self.grants.push(grant.into());
        self
    }

    /// Present several grants.
    #[must_use]
    pub fn with_grants(mut self, grants: impl IntoIterator<Item = Grant>) -> Self {
        self.grants.extend(grants);
        self
    }

    /// Attach the signed resume credential from a prior connection.
    #[must_use]
    pub fn with_resume_token(mut self, token: impl Into<String>) -> Self {
        self.resume_token = Some(token.into());
        self
    }

    /// Attach the resume cursor from a prior connection.
    #[must_use]
    pub fn with_cursor(mut self, cursor: Cursor) -> Self {
        self.last_cursor = Some(cursor);
        self
    }

    /// Present the completed subscriptions that resume from a position of their own.
    #[must_use]
    pub fn with_resume_cursors(
        mut self,
        cursors: impl IntoIterator<Item = SubscriptionCursor>,
    ) -> Self {
        self.resume_cursors.extend(cursors);
        self
    }

    /// Add subjects whose delivery durably covers the resume cursor, including a known empty set.
    #[must_use]
    pub fn with_cursor_subjects(
        mut self,
        subjects: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.cursor_subjects
            .get_or_insert_with(Vec::new)
            .extend(subjects.into_iter().map(Into::into));
        self
    }

    /// Ask to write as `writer`.
    #[must_use]
    pub fn with_writer(mut self, writer: WriterRequest) -> Self {
        self.writer = writer;
        self
    }

    /// Report every entry of the requested number writer at or below `seq`
    /// retired.
    #[must_use]
    pub fn with_settled_through(mut self, seq: u64) -> Self {
        self.settled_through = Some(seq);
        self
    }
}

/// Server acknowledgement of a successful handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandshakeAck {
    /// Per-connection routing label the server assigns at handshake. This is
    /// not identity and must not be trusted as such: it is distinct from both
    /// the run's durable handle and the credential that proves it. Used for
    /// logging and routing.
    pub connection_id: String,
    /// The run's durable handle, in the clear.
    ///
    /// An identifier, not a credential. The application needs to read it,
    /// because a synced row written before anybody signed in is attributed to
    /// it and only the application knows which of its own rows to re-key at the
    /// sign-in switch. Presenting it proves nothing: what proves it is
    /// [`resume_token`](Self::resume_token).
    pub session_token: String,
    /// The credential to persist and present on the next connect, proving the
    /// handle above is this caller's.
    ///
    /// A bearer secret, unlike the handle, so it goes wherever the refresh
    /// token goes and never into the local replica, which for a run with no
    /// identity is in memory and would lose it on every reload.
    pub resume_token: String,
    /// Server's current cursor. Clients replay from here on a clean start.
    pub current_cursor: Cursor,
    /// Schema version in force server-side, or `None` when the server declares
    /// no version (staleness detection off).
    pub schema_version: Option<SchemaVersion>,
    /// This major's sunset, in seconds since the Unix epoch, when the
    /// deployment set one (R107). The client raises an event carrying it so
    /// the application can prompt an update before the server enforces it,
    /// and absent, like `schema_version`, when the server set none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sunset_at_secs: Option<u64>,
    /// Initial flow-control credit granted to the server for delivery.
    pub initial_credits: u32,
    /// The number writer the handshake confirmed or issued, with its
    /// frontier, `None` when it asked to write as a device key, whose
    /// frontier the bind answers. The client retires every pending entry at
    /// or below the frontier and replays the rest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writer: Option<WriterGrant>,
    /// Whether the deployment accepts courier ranges (R78 decision 1), so a
    /// courier learns before uploading anything whether a range can land.
    /// Absent when off, like `sunset_at_secs`.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub courier: bool,
    /// Whether the server takes a push binding and presence from this session
    /// (R101), so a client sends neither to a server that would only drop
    /// them. Absent when off, like `courier`.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub push: bool,
    /// Whether the server takes waking declarations from this session (R101),
    /// so a client sends none to a server that hosts no durable engine.
    /// Absent when off, like `courier`.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub durable: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_new_presents_nothing() {
        let hs = Handshake::new(1, "client-a");
        assert_eq!(hs.grants, []);
        assert!(hs.resume_token.is_none());
        assert!(hs.last_cursor.is_none());
    }

    #[test]
    fn handshake_builders_populate_grants_and_resume_state() {
        let cursor = Cursor::new(vec![1, 2, 3]);
        let hs = Handshake::new(1, "client-a")
            .with_grant(Grant::new("login"))
            .with_grants([Grant::new("key-one"), Grant::new("key-two")])
            .with_resume_token("resume-credential")
            .with_cursor(cursor.clone());
        assert_eq!(hs.grants.len(), 3);
        assert_eq!(hs.grants[0].as_str(), "login");
        assert_eq!(hs.resume_token.as_deref(), Some("resume-credential"));
        assert_eq!(hs.last_cursor.as_ref(), Some(&cursor));
    }

    #[test]
    fn a_grant_is_transparent_on_the_wire() {
        let encoded = serde_json::to_string(&Grant::new("tok")).unwrap();
        assert_eq!(encoded, "\"tok\"");
    }

    fn ack(sunset_at_secs: Option<u64>) -> HandshakeAck {
        HandshakeAck {
            connection_id: "connection-1".to_owned(),
            session_token: "00000000-0000-4000-8000-000000000000".to_owned(),
            resume_token: "run:00000000-0000-4000-8000-000000000000".to_owned(),
            current_cursor: Cursor::new(Vec::new()),
            schema_version: None,
            sunset_at_secs,
            initial_credits: 64,
            writer: None,
            courier: false,
            push: false,
            durable: false,
        }
    }

    /// The acknowledgement as it rode the wire before the sunset field (R107),
    /// what an older server sends to a newer client.
    #[derive(Serialize)]
    struct LegacyAck {
        connection_id: String,
        session_token: String,
        resume_token: String,
        current_cursor: Cursor,
        schema_version: Option<SchemaVersion>,
        initial_credits: u32,
        #[serde(skip_serializing_if = "Option::is_none")]
        writer: Option<WriterGrant>,
    }

    fn legacy_ack() -> LegacyAck {
        LegacyAck {
            connection_id: "connection-1".to_owned(),
            session_token: "00000000-0000-4000-8000-000000000000".to_owned(),
            resume_token: "run:00000000-0000-4000-8000-000000000000".to_owned(),
            current_cursor: Cursor::new(Vec::new()),
            schema_version: None,
            initial_credits: 64,
            writer: None,
        }
    }

    #[test]
    fn an_ack_with_a_sunset_round_trips_and_a_server_without_one_sends_no_field() {
        let with_sunset = ack(Some(1_900_000_000));
        let encoded = rmp_serde::to_vec_named(&with_sunset).expect("encode the ack");
        let decoded: HandshakeAck = rmp_serde::from_slice(&encoded).expect("decode the ack");
        assert_eq!(decoded, with_sunset, "the seconds ride the ack");

        // A server that set no sunset omits the field, so the named payload
        // it sends is byte for byte the pre-sunset payload, which a client
        // built before the field existed decodes unchanged.
        let plain = ack(None);
        let payload = rmp_serde::to_vec_named(&plain).expect("encode the ack");
        assert_eq!(
            payload,
            rmp_serde::to_vec_named(&legacy_ack()).expect("encode the legacy payload"),
            "the absent sunset leaves the payload unchanged"
        );
        let decoded: HandshakeAck = rmp_serde::from_slice(&payload).expect("decode the ack");
        assert_eq!(decoded, plain);
    }

    #[test]
    fn an_ack_payload_without_the_sunset_field_reads_none() {
        // A payload an older server sends, the field never in it.
        let payload = rmp_serde::to_vec_named(&legacy_ack()).expect("encode the old payload");
        let decoded: HandshakeAck = rmp_serde::from_slice(&payload).expect("decode the ack");
        assert_eq!(decoded, ack(None), "the absent field reads as none");
    }

    /// An ack from a server accepting couriers carries the flag, and one from
    /// a server that does not omits it, so a payload from a server built
    /// before the field reads it off.
    #[test]
    fn the_courier_flag_rides_the_ack_only_when_on() {
        let on = HandshakeAck {
            courier: true,
            push: false,
            ..ack(None)
        };
        let encoded = rmp_serde::to_vec_named(&on).expect("encode the ack");
        let decoded: HandshakeAck = rmp_serde::from_slice(&encoded).expect("decode the ack");
        assert_eq!(decoded, on, "the flag rides the ack");
        assert_ne!(
            encoded,
            rmp_serde::to_vec_named(&legacy_ack()).expect("encode the legacy payload"),
            "the flag is on the wire when set"
        );
    }

    /// An ack from a server taking push bindings carries the flag, and one
    /// from a server that does not omits it, so a server built before the
    /// field reads as one without push.
    #[test]
    fn the_push_flag_rides_the_ack_only_when_on() {
        let on = HandshakeAck {
            push: true,
            ..ack(None)
        };
        let encoded = rmp_serde::to_vec_named(&on).expect("encode the ack");
        let decoded: HandshakeAck = rmp_serde::from_slice(&encoded).expect("decode the ack");
        assert_eq!(decoded, on, "the flag rides the ack");
        assert_ne!(
            encoded,
            rmp_serde::to_vec_named(&legacy_ack()).expect("encode the legacy payload"),
            "the flag is on the wire when set"
        );
        let old: HandshakeAck = rmp_serde::from_slice(
            &rmp_serde::to_vec_named(&legacy_ack()).expect("encode the legacy payload"),
        )
        .expect("decode the old payload");
        assert!(!old.push, "an old server's ack reads as one without push");
    }
}
