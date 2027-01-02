//! Round-trip integration tests for every wire variant.
//!
//! Each variant is encoded with `rmp-serde` (via the crate's [`codec`] helpers)
//! and decoded back through both the raw payload path and the length-prefixed
//! framed path. Any change to a serde annotation or a field type that would
//! silently break the wire will fail one of these tests.

use connetto_core::auth::NamespacedId;
use connetto_core::{
    Cursor, Major, SchemaVersion,
    codec::{
        DEFAULT_MAX_FRAME_LEN, decode_bulk, decode_bulk_framed, decode_control,
        decode_control_framed, encode_bulk, encode_bulk_framed, encode_control,
        encode_control_framed,
    },
    exchange::{
        CourierEntryOutcome, CourierOutcome, CourierRefusal, Frontier, ManifestRow, Offer, Origin,
        RetractCause, Retraction, SignedOffer,
    },
    messages::{
        AcceptProposal, AckCredits, AggregateChange, AggregateColumns, AggregateUpdate, BindDevice,
        BotListEntry, BotRegistered, BulkMessage, Challenge, ColumnType, ConflictRow,
        ConflictingCell, ControlMessage, CourierAnswer, CourierBody, CourierNotice,
        CourierNoticeAck, CourierNoticeRow, CourierRange, DeviceAttestation, DeviceRevokedAck,
        DeviceSummary, DevicesList, DevicesRequest, DismissProposal, DurableBoundary,
        DurableChanged, EnrolChallenge, EnrolChallengeRequest, EnrolGrant, EnrolRefusal,
        EnrolRefused, EnrolRequest, FatalError, FatalErrorReason, ForkRoot, FullResyncReason,
        FullResyncRequired, Grant, Handshake, HandshakeAck, LivePatch, MembershipClosed,
        MembershipOpened, MutationApplied, MutationConflict, MutationHeader, MutationPatch,
        MutationReject, MutationRejectReason, NonFatalError, PauseCause, Ping, Pong, Presence,
        Provenance, ProvisionalStatus, ProvisionalVerdicts, PublishRoot, PushBinding, RateLimited,
        RefreshFork, RegisterBot, ReplaceShareKeys, ResourceKey, RetireWriter, RevocationUpdate,
        RevokeDeviceRequest, SettlementKind, ShareKeysReplaced, SignedList, SnapshotBegin,
        SnapshotEnd, SnapshotPatch, SqliteValue, SubmitFork, Subscribe, SubscriptionCursor,
        SubscriptionShape, SubscriptionSpec, SuggestionAnswer, SuggestionOutcome,
        SuggestionRefusal, TabReset, TabResetAnswer, TabResetOutcome, Unsubscribe, Verdict,
        WithdrawFork, WriterAnswer, WriterGrant, WriterOutcome, WriterRef, WriterRequest,
        WriterSecret, WritesSettled,
    },
    version::PROTOCOL_VERSION,
};

fn round_trip_control(message: &ControlMessage) {
    let payload = encode_control(message).expect("encode_control");
    let decoded = decode_control(&payload).expect("decode_control");
    assert_eq!(
        *message, decoded,
        "raw MessagePack payload round-trip mismatch"
    );

    let framed = encode_control_framed(message).expect("encode_control_framed");
    let (framed_back, consumed) = decode_control_framed(&framed).expect("decode_control_framed");
    assert_eq!(
        consumed,
        framed.len(),
        "framed decoder must consume everything"
    );
    assert_eq!(*message, framed_back, "framed round-trip mismatch");
    assert!(consumed <= DEFAULT_MAX_FRAME_LEN);
}

fn round_trip_bulk(message: &BulkMessage) {
    let payload = encode_bulk(message).expect("encode_bulk");
    let decoded = decode_bulk(&payload).expect("decode_bulk");
    assert_eq!(*message, decoded, "raw bulk payload round-trip mismatch");

    let framed = encode_bulk_framed(message).expect("encode_bulk_framed");
    let (framed_back, consumed) = decode_bulk_framed(&framed).expect("decode_bulk_framed");
    assert_eq!(
        consumed,
        framed.len(),
        "framed bulk decoder must consume everything"
    );
    assert_eq!(*message, framed_back, "framed bulk round-trip mismatch");
}

#[test]
fn number_writer_settled_high_water_round_trips() {
    for kind in [SettlementKind::Ahead, SettlementKind::End] {
        round_trip_control(&ControlMessage::WritesSettled(WritesSettled {
            writer: WriterRef::Number(42),
            through_seq: u64::MAX,
            kind,
        }));
    }
}

#[test]
fn device_writer_settled_high_water_round_trips() {
    for kind in [SettlementKind::Ahead, SettlementKind::End] {
        round_trip_control(&ControlMessage::WritesSettled(WritesSettled {
            writer: WriterRef::Device([0xa5; 32]),
            through_seq: 0,
            kind,
        }));
    }
}

#[test]
fn mutation_applied_sequence_only_round_trips() {
    round_trip_control(&ControlMessage::MutationApplied(MutationApplied {
        client_seq: 42,
    }));
}

#[test]
fn registration_frames_round_trip() {
    // The verb word passes through as bare text, so a spelling outside the
    // four decodes and is refused by the server instead of failing the frame.
    round_trip_control(&ControlMessage::Challenge(Challenge { nonce: [0x11; 32] }));
    round_trip_control(&ControlMessage::RegisterBot(RegisterBot {
        code: "K7QX-2M9P-WF4D-8H3T-6CRN-A5".into(),
        public_key: [0x02; 32],
        list: vec![
            BotListEntry {
                table: "orders".into(),
                verb: "read".into(),
                optional: false,
            },
            BotListEntry {
                table: "invoices".into(),
                verb: "drop".into(),
                optional: true,
            },
        ],
        signature: vec![0x03; 64],
    }));
    round_trip_control(&ControlMessage::BotRegistered(BotRegistered {
        app: NamespacedId {
            namespace_id: uuid::Uuid::from_u128(0x6ba7_b810_9dad_11d1_80b4_00c0_4fd4_30c8).into(),
            id: uuid::Uuid::from_u128(0x6ba7_b811_9dad_11d1_80b4_00c0_4fd4_30c8).into(),
        },
    }));
    round_trip_control(&ControlMessage::RegistrationRefused);
}

#[test]
fn handshake_and_ack_round_trip() {
    round_trip_control(&ControlMessage::Handshake(
        Handshake::new(PROTOCOL_VERSION, "client-a")
            .with_grants([Grant::new("login-token"), Grant::new("share-key")])
            .with_resume_token("prior-run")
            .with_cursor(Cursor::new(vec![0xde, 0xad, 0xbe, 0xef]))
            .with_cursor_subjects([
                connetto_core::test_support::share_link("first"),
                connetto_core::test_support::share_link("second"),
            ])
            .with_major(Major::new(3).expect("three is a major")),
    ));
    round_trip_control(&ControlMessage::Handshake(Handshake::new(
        PROTOCOL_VERSION,
        "client-a",
    )));
    for writer in [
        WriterRequest::Issue { secret: None },
        WriterRequest::Issue {
            secret: Some(WriterSecret::from_bytes([6; 32])),
        },
        WriterRequest::Number {
            number: 12,
            secret: WriterSecret::from_bytes([6; 32]),
        },
        WriterRequest::Device,
    ] {
        round_trip_control(&ControlMessage::Handshake(
            Handshake::new(PROTOCOL_VERSION, "client-a")
                .with_writer(writer)
                .with_settled_through(9),
        ));
    }
    for writer in [
        Some(WriterGrant {
            number: 12,
            frontier: 41,
        }),
        None,
    ] {
        round_trip_control(&ControlMessage::HandshakeAck(HandshakeAck {
            connection_id: "connection-1".into(),
            session_token: "opaque-handle".into(),
            resume_token: "opaque-credential".into(),
            current_cursor: Cursor::new(vec![1, 2, 3, 4]),
            schema_version: Some(SchemaVersion::from_hash(vec![0xab, 0xcd])),
            sunset_at_secs: None,
            courier: false,
            push: false,
            durable: false,
            initial_credits: 128,
            writer,
        }));
    }
}

#[test]
fn a_known_empty_subject_checkpoint_survives_the_wire_distinct_from_an_unspecified_one() {
    // A client that states the share-key set covering its resume cursor (here
    // none, because it held no share key) holds a different checkpoint from
    // one that states nothing, and the wire must keep the two apart.
    let unspecified = ControlMessage::Handshake(
        Handshake::new(PROTOCOL_VERSION, "client-a")
            .with_cursor(Cursor::new(vec![0xde, 0xad, 0xbe, 0xef])),
    );
    // An empty array literal cannot name the element type, so the stated
    // empty set goes in as a typed empty iterator.
    let known_empty = ControlMessage::Handshake(
        Handshake::new(PROTOCOL_VERSION, "client-a")
            .with_cursor(Cursor::new(vec![0xde, 0xad, 0xbe, 0xef]))
            .with_cursor_subjects(core::iter::empty::<connetto_core::auth::ShareLinkKey>()),
    );
    let unspecified_payload = encode_control(&unspecified).expect("encode_control");
    let known_empty_payload = encode_control(&known_empty).expect("encode_control");
    assert_ne!(
        unspecified_payload, known_empty_payload,
        "the stated empty checkpoint must serialize differently from the unstated one"
    );
    let decoded = decode_control(&known_empty_payload).expect("decode_control");
    assert_eq!(
        known_empty, decoded,
        "the stated empty checkpoint must survive a round trip"
    );
    assert_ne!(
        decoded, unspecified,
        "decoding the stated empty checkpoint must not yield the unstated one"
    );
}

#[test]
fn completed_memberships_round_trip_and_default_empty() {
    let mut handshake = Handshake::new(PROTOCOL_VERSION, "client-a");
    let empty = serde_json::to_value(&handshake).expect("encode handshake");
    assert!(empty.get("completed_memberships").is_none());
    assert_eq!(
        serde_json::from_value::<Handshake>(empty).expect("decode handshake"),
        handshake,
    );
    handshake.completed_memberships = vec!["team_members".into(), "project_members".into()];
    round_trip_control(&ControlMessage::Handshake(handshake));
}

#[test]
fn resume_cursors_round_trip_and_default_empty() {
    let handshake = Handshake::new(PROTOCOL_VERSION, "client-a");
    let empty = serde_json::to_value(&handshake).expect("encode handshake");
    assert!(empty.get("resume_cursors").is_none());
    assert_eq!(
        serde_json::from_value::<Handshake>(empty).expect("decode handshake"),
        handshake,
    );
    round_trip_control(&ControlMessage::Handshake(handshake.with_resume_cursors([
        SubscriptionCursor {
            sub_id: "orders".into(),
            cursor: Cursor::new(vec![0xde, 0xad]),
        },
        SubscriptionCursor {
            sub_id: "connetto-membership:team_members".into(),
            cursor: Cursor::new(vec![0xbe, 0xef]),
        },
    ])));
}

#[test]
fn subscription_requires_snapshot_completion() {
    let missing = serde_json::json!({
        "sub_id": "orders",
        "spec": { "query": "SELECT * FROM orders" }
    });
    assert!(serde_json::from_value::<Subscribe>(missing).is_err());
    for snapshot_complete in [false, true] {
        round_trip_control(&ControlMessage::Subscribe(Subscribe {
            sub_id: "orders".into(),
            spec: SubscriptionSpec::new("SELECT * FROM orders"),
            snapshot_complete,
        }));
    }
}

#[test]
fn writer_frames_round_trip() {
    round_trip_control(&ControlMessage::BindDevice(BindDevice {
        request_id: "bind-1".into(),
        key_id: [3; 32],
        signature: vec![0x30, 0x45, 0x02],
    }));
    for (writer, secret) in [
        (WriterRef::Device([4; 32]), None),
        (
            WriterRef::Number(7),
            Some(WriterSecret::from_bytes([8; 32])),
        ),
    ] {
        round_trip_control(&ControlMessage::RetireWriter(RetireWriter {
            request_id: "retire-1".into(),
            writer,
            secret,
        }));
    }
    for outcome in [
        WriterOutcome::Bound { frontier: 5 },
        WriterOutcome::Retired,
        WriterOutcome::NotEnrolled,
        WriterOutcome::Unknown,
    ] {
        round_trip_control(&ControlMessage::WriterAnswer(WriterAnswer {
            request_id: "bind-1".into(),
            outcome,
        }));
    }
}

#[test]
fn tab_identity_carries_the_email() {
    round_trip_control(&ControlMessage::TabIdentity(
        connetto_core::messages::TabIdentity {
            caller: Some(uuid::Uuid::from_u128(3).into()),
            link_ids: None,
            verified_email: Some("b@example.com".to_owned()),
        },
    ));
}

#[test]
fn share_key_frames_round_trip() {
    let link = connetto_core::auth::ShareLinkKey {
        namespace_id: uuid::Uuid::from_u128(1).into(),
        id: uuid::Uuid::from_u128(2).into(),
    };
    round_trip_control(&ControlMessage::ShareKeysDropped { links: vec![link] });
    round_trip_control(&ControlMessage::ShareKeysDropped { links: Vec::new() });
    round_trip_control(&ControlMessage::TabIdentity(
        connetto_core::messages::TabIdentity {
            caller: None,
            link_ids: Some(serde_json::to_string(&[link]).unwrap()),
            verified_email: None,
        },
    ));
    for change in [
        connetto_core::messages::ShareKeyChange::Add {
            grant: Grant::new("signed-link"),
            link,
        },
        connetto_core::messages::ShareKeyChange::Remove { link },
    ] {
        round_trip_control(&ControlMessage::TabShareKeyChange(
            connetto_core::messages::TabShareKeyChange {
                request_id: "links-1".to_owned(),
                change,
            },
        ));
    }
    round_trip_control(&ControlMessage::ReplaceShareKeys(ReplaceShareKeys {
        request_id: "keys-1".into(),
        keys: vec![Grant::new("share-key-a"), Grant::new("share-key-b")],
    }));
    // An empty set removes every key the session holds.
    round_trip_control(&ControlMessage::ReplaceShareKeys(ReplaceShareKeys {
        request_id: "keys-2".into(),
        keys: Vec::new(),
    }));
    round_trip_control(&ControlMessage::ShareKeysReplaced(ShareKeysReplaced {
        request_id: "keys-1".into(),
    }));
}

fn resource_key(name: &str) -> ResourceKey {
    let id = |part: &str| {
        uuid::Uuid::new_v5(
            &uuid::Uuid::NAMESPACE_OID,
            format!("{part} {name}").as_bytes(),
        )
        .into()
    };
    ResourceKey {
        namespace_id: id("namespace"),
        id: id("id"),
    }
}

#[test]
fn suggestion_requests_round_trip() {
    let request_id = || "suggestion-1".to_owned();
    let root_table = || "recipes".to_owned();
    for message in [
        ControlMessage::ForkRoot(ForkRoot {
            request_id: request_id(),
            root_table: root_table(),
            live: resource_key("live"),
        }),
        ControlMessage::RefreshFork(RefreshFork {
            request_id: request_id(),
            root_table: root_table(),
            fork: resource_key("fork"),
        }),
        ControlMessage::SubmitFork(SubmitFork {
            request_id: request_id(),
            root_table: root_table(),
            fork: resource_key("fork"),
            users: vec![resource_key("user").id],
            grantees: vec![resource_key("team"), resource_key("installation")],
        }),
        // A later submission of a fork names no recipient.
        ControlMessage::SubmitFork(SubmitFork {
            request_id: request_id(),
            root_table: root_table(),
            fork: resource_key("fork"),
            users: Vec::new(),
            grantees: Vec::new(),
        }),
        ControlMessage::AcceptProposal(AcceptProposal {
            request_id: request_id(),
            root_table: root_table(),
            proposal: resource_key("proposal"),
        }),
        ControlMessage::DismissProposal(DismissProposal {
            request_id: request_id(),
            root_table: root_table(),
            proposal: resource_key("proposal"),
        }),
        ControlMessage::WithdrawFork(WithdrawFork {
            request_id: request_id(),
            root_table: root_table(),
            fork: resource_key("fork"),
        }),
        ControlMessage::PublishRoot(PublishRoot {
            request_id: request_id(),
            root_table: root_table(),
            live: resource_key("live"),
        }),
    ] {
        round_trip_control(&message);
    }
}

#[test]
fn suggestion_answers_round_trip() {
    let detail = || "fork holds conflicts".to_owned();
    for outcome in [
        SuggestionOutcome::Forked(resource_key("fork")),
        SuggestionOutcome::Refreshed(resource_key("savepoint")),
        SuggestionOutcome::Submitted(resource_key("proposal")),
        SuggestionOutcome::Accepted,
        SuggestionOutcome::Conflicts(vec![
            ConflictingCell {
                table: "recipes".to_owned(),
                row_key: Vec::new(),
                column: Some("name".to_owned()),
            },
            ConflictingCell {
                table: "recipe_steps".to_owned(),
                row_key: vec!["namespace".to_owned(), "id".to_owned()],
                column: None,
            },
        ]),
        SuggestionOutcome::Dismissed,
        SuggestionOutcome::Withdrawn,
        SuggestionOutcome::Published(resource_key("revision")),
        SuggestionOutcome::Refused(SuggestionRefusal::NotFound),
        SuggestionOutcome::Refused(SuggestionRefusal::NotAllowed),
        SuggestionOutcome::Refused(SuggestionRefusal::NotReady { detail: detail() }),
        SuggestionOutcome::Refused(SuggestionRefusal::Invalid { detail: detail() }),
        SuggestionOutcome::Refused(SuggestionRefusal::OpenForkCap { cap: 100 }),
        SuggestionOutcome::Refused(SuggestionRefusal::Constraint { detail: detail() }),
        SuggestionOutcome::Refused(SuggestionRefusal::Unavailable),
        SuggestionOutcome::Refused(SuggestionRefusal::Failed),
    ] {
        round_trip_control(&ControlMessage::SuggestionAnswer(SuggestionAnswer {
            request_id: "suggestion-1".to_owned(),
            outcome,
        }));
    }
}

#[test]
fn subscription_lifecycle_round_trips() {
    round_trip_control(&ControlMessage::Subscribe(Subscribe {
        sub_id: "sub-orders".into(),
        spec: SubscriptionSpec::new("SELECT * FROM orders WHERE user_id = 1"),
        snapshot_complete: false,
    }));
    round_trip_control(&ControlMessage::Subscribe(Subscribe {
        sub_id: "sub-count".into(),
        spec: SubscriptionSpec::new("SELECT region, COUNT(*) FROM orders GROUP BY region")
            .with_shape(SubscriptionShape::Groups),
        snapshot_complete: false,
    }));
    round_trip_control(&ControlMessage::Unsubscribe(Unsubscribe {
        sub_id: "sub-orders".into(),
    }));
    round_trip_control(&ControlMessage::SnapshotBegin(SnapshotBegin {
        sub_id: "sub-orders".into(),
    }));
    round_trip_control(&ControlMessage::SnapshotEnd(SnapshotEnd {
        sub_id: "sub-orders".into(),
        cursor: Cursor::new(vec![9, 8, 7]),
    }));
}

#[test]
fn membership_frames_round_trip() {
    let sub_id = "connetto-membership:team_members";
    round_trip_control(&ControlMessage::MembershipOpened(MembershipOpened {
        sub_id: sub_id.into(),
        member_table: "team_members".into(),
        terms: vec!["sub-docs".into(), "sub-notes".into()],
    }));
    round_trip_control(&ControlMessage::MembershipClosed(MembershipClosed {
        sub_id: sub_id.into(),
    }));
}

#[test]
fn mutation_control_frames_round_trip() {
    round_trip_control(&ControlMessage::MutationHeader(MutationHeader::new(17, 4)));
    round_trip_control(&ControlMessage::MutationHeader(
        MutationHeader::new(18, 1).with_provenance(Provenance {
            writer: WriterRef::Device([5; 32]),
            seq: 3,
            secret: None,
        }),
    ));
    round_trip_control(&ControlMessage::MutationHeader(
        MutationHeader::new(19, 1).with_provenance(Provenance {
            writer: WriterRef::Number(4),
            seq: 2,
            secret: Some(WriterSecret::from_bytes([9; 32])),
        }),
    ));
    round_trip_control(&ControlMessage::MutationReject(MutationReject {
        client_seq: 17,
        reason: MutationRejectReason::Constraint {
            detail: "unique_violation on orders.uid".into(),
        },
    }));
    round_trip_control(&ControlMessage::MutationConflict(MutationConflict {
        client_seq: 17,
        table: "orders".into(),
        server_row: Some(ConflictRow {
            updated_at: "2026-07-09T10:44:00Z".into(),
            row_json: r#"{"id":1,"amount":42}"#.into(),
        }),
    }));
    // The row is gone, which is the case an empty string used to stand in for.
    round_trip_control(&ControlMessage::MutationConflict(MutationConflict {
        client_seq: 18,
        table: "orders".into(),
        server_row: None,
    }));
    round_trip_control(&ControlMessage::MutationReject(MutationReject {
        client_seq: 18,
        reason: MutationRejectReason::Indeterminate,
    }));
    round_trip_control(&ControlMessage::MutationReject(MutationReject {
        client_seq: 19,
        reason: MutationRejectReason::Forked,
    }));
}

#[test]
fn aggregate_frames_round_trip() {
    round_trip_control(&ControlMessage::AggregateColumns(AggregateColumns {
        sub_id: "sub-count".into(),
        columns: vec![ColumnType::Blob, ColumnType::Integer, ColumnType::Any],
    }));
    round_trip_control(&ControlMessage::AggregateUpdate(AggregateUpdate {
        sub_id: "sub-count".into(),
        change: AggregateChange::Upsert {
            key: vec![0xff, 0x00],
            row: vec![
                SqliteValue::Blob(vec![0xff, 0x00]),
                SqliteValue::Integer(42),
                SqliteValue::Null,
            ],
        },
    }));
    round_trip_control(&ControlMessage::AggregateUpdate(AggregateUpdate {
        sub_id: "sub-count".into(),
        change: AggregateChange::Remove {
            key: vec![0xff, 0x00],
        },
    }));
    round_trip_control(&ControlMessage::AggregateUpdate(AggregateUpdate {
        sub_id: "sub-total".into(),
        change: AggregateChange::Replace {
            rows: vec![
                vec![SqliteValue::Real(9001.5)],
                vec![SqliteValue::Text("t".into())],
            ],
        },
    }));
}

/// Every [`FullResyncReason`], each one a replacement the server actually
/// asks for. The wildcard-free match is the guard: adding a variant stops this
/// file compiling until it is listed here, and listing it is the moment to
/// notice that nothing sends it.
fn every_resync_reason() -> Vec<FullResyncReason> {
    let reasons = vec![
        // SessionManager::subscribe_row, when the resume cursor has fallen out
        // of the retained window.
        FullResyncReason::CursorOutsideRetention,
        // SessionManager::announce_grant_moves, when a grant reaching the
        // subscription's table moved (R7).
        FullResyncReason::AuthorizationChange,
        // SessionManager::fan_out_rows and catch_up_row, when a table the
        // subscription reads was emptied and the patchset folded for it carries
        // no operations (R48).
        FullResyncReason::TableTruncated {
            table: "orders".to_owned(),
        },
        // SessionManager::restart_or_refuse, when a page of an initial read
        // failed part way through and the read starts again (R58).
        FullResyncReason::SnapshotInterrupted,
        // SessionManager::subscribe_row, when the resume cursor lies beyond
        // where its timeline ended in the database's history (R73).
        FullResyncReason::CursorBeyondHistory,
        // SessionManager catchup, when a missed record says the table was
        // refused because its live schema drifted from the catalog.
        FullResyncReason::TableRefused {
            table: "orders".to_owned(),
        },
        // The relay hub's tab reset, when a tab asks its standalone worker to
        // put the replica back to its snapshot (R121).
        FullResyncReason::SnapshotReset,
    ];
    for reason in &reasons {
        match reason {
            FullResyncReason::CursorOutsideRetention
            | FullResyncReason::AuthorizationChange
            | FullResyncReason::SnapshotInterrupted
            | FullResyncReason::CursorBeyondHistory
            | FullResyncReason::TableTruncated { .. }
            | FullResyncReason::TableRefused { .. }
            | FullResyncReason::SnapshotReset => {}
        }
    }
    reasons
}

#[test]
fn resync_control_round_trips() {
    for reason in every_resync_reason() {
        round_trip_control(&ControlMessage::FullResyncRequired(FullResyncRequired {
            sub_id: "sub-orders".into(),
            reason,
        }));
    }
}

#[test]
fn durable_changed_control_round_trips() {
    round_trip_control(&ControlMessage::DurableChanged(DurableChanged {
        instance: 7,
        through: DurableBoundary::new(700, 9),
    }));
}

#[test]
fn tab_reset_control_round_trips() {
    round_trip_control(&ControlMessage::TabReset(TabReset {
        request_id: "reset-1".into(),
    }));
    for outcome in [
        TabResetOutcome::Reset,
        TabResetOutcome::NotStandalone,
        TabResetOutcome::Refused("the seed does not land".into()),
    ] {
        round_trip_control(&ControlMessage::TabResetAnswer(TabResetAnswer {
            request_id: "reset-1".into(),
            outcome,
        }));
    }
}

#[test]
fn flow_control_round_trip() {
    round_trip_control(&ControlMessage::Ping(Ping { nonce: 1 }));
    round_trip_control(&ControlMessage::Pong(Pong { nonce: 1 }));
    round_trip_control(&ControlMessage::AckCredits(AckCredits { credits: 32 }));
}

/// A binding for every transport a shipping target reports, keys present and
/// absent, and presence both ways.
#[test]
fn push_frames_round_trip() {
    use std::time::{Duration, UNIX_EPOCH};

    use connetto_core::messages::push::{EncryptionKeys, Token};

    let keys = EncryptionKeys {
        p256dh: [4; 65],
        auth: [9; 16],
    };
    for (token, alerts) in [
        (
            Token::Apns {
                device_token: vec![0xab; 32],
                keys: Some(keys),
            },
            true,
        ),
        (
            Token::Fcm {
                token: "fcm-registration".to_owned(),
                keys: None,
            },
            false,
        ),
        (
            Token::WebPush {
                endpoint: "https://push.example/subscription".to_owned(),
                p256dh: [4; 65],
                auth: [9; 16],
                expires: Some(UNIX_EPOCH + Duration::from_secs(1_900_000_000)),
            },
            true,
        ),
        (
            Token::WebPush {
                endpoint: "https://push.example/other".to_owned(),
                p256dh: [5; 65],
                auth: [8; 16],
                expires: None,
            },
            false,
        ),
    ] {
        round_trip_control(&ControlMessage::BindPush(PushBinding { token, alerts }));
    }
    for foreground in [true, false] {
        round_trip_control(&ControlMessage::Presence(Presence { foreground }));
    }
}

/// Every `FatalErrorReason`, each one a close the server actually performs.
///
/// The wildcard-free match is the guard: adding a variant to the enum stops
/// this file compiling until it is listed here, and listing it is the moment
/// to notice that nothing sends it. The comment beside each names where the
/// server constructs it, so an unsendable variant cannot be added quietly.
fn every_fatal_reason() -> Vec<FatalErrorReason> {
    let reasons = vec![
        // SessionManager::run_handshake, on a version the server cannot speak.
        FatalErrorReason::ProtocolVersionMismatch {
            expected: PROTOCOL_VERSION,
            got: 999,
        },
        // SessionManager::run_handshake, on a major that is not the server's
        // (R31), and on a handshake from before majors existed.
        FatalErrorReason::MajorMismatch {
            server: Major::new(2).expect("two is a major"),
            client: Major::new(1),
        },
        FatalErrorReason::MajorMismatch {
            server: Major::new(2).expect("two is a major"),
            client: None,
        },
        // SessionManager::close_session, from the auth service's revoke hook.
        FatalErrorReason::SessionRevoked,
        // DeviceEnrolment::revoke, closing a reported device's connections (R74).
        FatalErrorReason::DeviceRevoked,
        // SessionManager::register_connection, on a second live handshake.
        FatalErrorReason::ConnectionSuperseded,
        // SessionManager::serve, on a duplicate handshake mid-session.
        FatalErrorReason::ProtocolViolation {
            detail: "duplicate handshake".into(),
        },
        // SessionManager::shutdown, walking the connection registry.
        FatalErrorReason::ServerShuttingDown,
        // SessionManager::run_handshake, on a caller over its connection or
        // credential-refusal limit (R19).
        FatalErrorReason::RateLimited {
            retry_after_ms: 30_000,
        },
        // SessionManager::reconcile_stream, when the change feed resumed past
        // what it had delivered (R32).
        FatalErrorReason::ChangeStreamGap,
        // SessionManager::reconcile_history, when the database's timeline
        // changed under a running server (R73).
        FatalErrorReason::DatabaseTimelineChanged,
        // SessionManager::handle_mutation, on a write past its writer's
        // frontier plus one (R75).
        FatalErrorReason::SequenceGap {
            expected: 4,
            got: 6,
        },
        // SessionManager::retire_writer, closing a connection bound to the
        // retired writer, and run_handshake on a retired number (R75).
        FatalErrorReason::WriterRetired,
        // SessionManager::run_handshake, on a number no writer of the
        // account carries (R75).
        FatalErrorReason::WriterUnknown,
        // SessionManager::run_handshake, on the major's configured sunset
        // having been reached (R107), and SessionManager::close_at_sunset,
        // closing the live connections at the instant.
        FatalErrorReason::Sunset {
            server: Major::new(1).expect("one is a major"),
            client: Some(Major::new(1).expect("one is a major")),
            sunset_at_secs: 1_900_000_000,
        },
        FatalErrorReason::Sunset {
            server: Major::new(1).expect("one is a major"),
            client: None,
            sunset_at_secs: 1_900_000_000,
        },
        // A route admitting a live patch past its connection's send budget (G10).
        FatalErrorReason::SendQueueExceeded,
    ];
    for reason in &reasons {
        match reason {
            FatalErrorReason::ProtocolVersionMismatch { .. }
            | FatalErrorReason::MajorMismatch { .. }
            | FatalErrorReason::SessionRevoked
            | FatalErrorReason::DeviceRevoked
            | FatalErrorReason::ConnectionSuperseded
            | FatalErrorReason::ProtocolViolation { .. }
            | FatalErrorReason::ServerShuttingDown
            | FatalErrorReason::RateLimited { .. }
            | FatalErrorReason::ChangeStreamGap
            | FatalErrorReason::DatabaseTimelineChanged
            | FatalErrorReason::SequenceGap { .. }
            | FatalErrorReason::WriterRetired
            | FatalErrorReason::WriterUnknown
            | FatalErrorReason::Sunset { .. }
            | FatalErrorReason::SendQueueExceeded => {}
        }
    }
    reasons
}

#[test]
fn error_control_round_trips() {
    round_trip_control(&ControlMessage::NonFatalError(NonFatalError {
        related_to: Some("sub-orders".into()),
        detail: "malformed WHERE".into(),
    }));
    round_trip_control(&ControlMessage::RateLimited(RateLimited {
        related_to: Some("sub-orders".into()),
        retry_after_ms: 1_500,
    }));
    round_trip_control(&ControlMessage::RateLimited(RateLimited {
        related_to: None,
        retry_after_ms: 0,
    }));
    for reason in every_fatal_reason() {
        round_trip_control(&ControlMessage::FatalError(FatalError::new(reason)));
    }
}

/// Every [`PauseCause`] value. The wildcard-free match below ensures a new
/// variant stops this file compiling until it is listed here, and listing it
/// is the moment to add its round-trip assertion.
fn every_pause_cause() -> Vec<PauseCause> {
    let causes = vec![
        // R5b: authorization service unreachable during the change path.
        PauseCause::AuthServiceUnreachable,
        // R5b: change feed connected but silent (absence of events).
        PauseCause::ChangeStreamStalled,
        // R89: re-execution reads cannot reach the database.
        PauseCause::DatabaseUnreachable,
    ];
    for cause in &causes {
        match cause {
            PauseCause::AuthServiceUnreachable
            | PauseCause::ChangeStreamStalled
            | PauseCause::DatabaseUnreachable => {}
        }
    }
    causes
}

#[test]
fn delivery_pause_round_trips() {
    for cause in every_pause_cause() {
        round_trip_control(&ControlMessage::DeliveryPaused { cause });
    }
    round_trip_control(&ControlMessage::DeliveryResumed);
}

#[test]
fn bulk_frames_round_trip() {
    round_trip_bulk(&BulkMessage::SnapshotPatch(SnapshotPatch::new(
        "sub-orders",
        vec![0xff; 128],
    )));
    round_trip_bulk(&BulkMessage::LivePatch(LivePatch::new(
        "sub-orders",
        Cursor::new(vec![0xa1, 0xa2, 0xa3]),
        vec![0x11, 0x22, 0x33],
    )));
    round_trip_bulk(&BulkMessage::MutationPatch(MutationPatch::new(
        99,
        vec![0x77, 0x88],
    )));
}

#[test]
fn enrolment_control_round_trips() {
    round_trip_control(&ControlMessage::EnrolChallengeRequest(
        EnrolChallengeRequest {
            request_id: "enrol-1".into(),
        },
    ));
    round_trip_control(&ControlMessage::EnrolChallenge(EnrolChallenge {
        request_id: "enrol-1".into(),
        nonce: [7; 32],
        expires_in_ms: 60_000,
    }));
    let attestations = [
        None,
        Some(DeviceAttestation::AndroidKeyChain(vec![
            serde_bytes::ByteBuf::from(vec![0x30, 0x06]),
            serde_bytes::ByteBuf::from(vec![0x30, 0x07]),
        ])),
        Some(DeviceAttestation::AppleAppAttest {
            key_id: vec![8; 32],
            attestation: vec![0xa3, 0x63],
        }),
    ];
    for (lifetime_secs, attestation) in [None, Some(86_400)]
        .into_iter()
        .flat_map(|lifetime| attestations.iter().map(move |at| (lifetime, at.clone())))
    {
        round_trip_control(&ControlMessage::EnrolRequest(EnrolRequest {
            request_id: "enrol-2".into(),
            csr: vec![0x30, 0x82, 0x01],
            lifetime_secs,
            attestation,
        }));
    }
    round_trip_control(&ControlMessage::EnrolGrant(EnrolGrant {
        request_id: "enrol-2".into(),
        chain: vec![
            serde_bytes::ByteBuf::from(vec![0x30, 0x01]),
            serde_bytes::ByteBuf::from(vec![0x30, 0x02]),
        ],
        revocation_lists: vec![SignedList {
            list: vec![0x30, 0x03],
            signer: vec![0x30, 0x02],
        }],
    }));
    for reason in every_enrol_refusal() {
        round_trip_control(&ControlMessage::EnrolRefused(EnrolRefused {
            request_id: "enrol-2".into(),
            reason,
        }));
    }
    round_trip_control(&ControlMessage::RevocationUpdate(RevocationUpdate {
        lists: vec![SignedList {
            list: vec![0x30, 0x04],
            signer: vec![0x30, 0x05],
        }],
    }));
    round_trip_control(&ControlMessage::DevicesRequest(DevicesRequest {
        request_id: "devices-1".into(),
    }));
    for revoked_at_secs in [None, Some(1_900_000_000)] {
        round_trip_control(&ControlMessage::DevicesList(DevicesList {
            request_id: "devices-1".into(),
            devices: vec![DeviceSummary {
                key_id: [9; 32],
                enrolled_at_secs: 1_800_000_000,
                last_seen_secs: 1_800_086_400,
                revoked_at_secs,
            }],
        }));
    }
    round_trip_control(&ControlMessage::RevokeDeviceRequest(RevokeDeviceRequest {
        request_id: "revoke-1".into(),
        key_id: [9; 32],
    }));
    round_trip_control(&ControlMessage::DeviceRevokedAck(DeviceRevokedAck {
        request_id: "revoke-1".into(),
    }));
}

/// Every [`EnrolRefusal`]. The wildcard-free match stops this file compiling
/// when a variant is added and not listed here.
fn every_enrol_refusal() -> Vec<EnrolRefusal> {
    let all = vec![
        EnrolRefusal::Unidentified,
        EnrolRefusal::IssuerUnavailable,
        EnrolRefusal::ChallengeExpired,
        EnrolRefusal::InvalidRequest,
        EnrolRefusal::OverCeiling {
            ceiling_secs: 2_592_000,
        },
        EnrolRefusal::Revoked,
        EnrolRefusal::AttestationRequired,
        EnrolRefusal::Refused {
            reason: "the account is closed".into(),
        },
    ];
    for reason in &all {
        match reason {
            EnrolRefusal::Unidentified
            | EnrolRefusal::IssuerUnavailable
            | EnrolRefusal::ChallengeExpired
            | EnrolRefusal::InvalidRequest
            | EnrolRefusal::OverCeiling { .. }
            | EnrolRefusal::Revoked
            | EnrolRefusal::AttestationRequired
            | EnrolRefusal::Refused { .. } => {}
        }
    }
    all
}

#[test]
fn provisional_frames_round_trip() {
    // The offer travels as the cursor's stored MessagePack bytes.
    let signed = SignedOffer {
        offer: Offer {
            builds: vec![(
                Major::new(3).expect("a major"),
                SchemaVersion::from_hash(vec![1]),
            )],
            settled: Some(Frontier {
                seq: 2,
                head: [7; 32],
            }),
            newest: Some(Frontier {
                seq: 3,
                head: [8; 32],
            }),
            retractions: vec![Retraction {
                seq: 2,
                cause: RetractCause::Rejected(MutationRejectReason::Unauthorized),
            }],
        },
        signature: vec![0x30, 0x44, 0x02],
    };
    let offer = rmp_serde::to_vec_named(&signed).expect("a signed offer encodes");
    round_trip_control(&ControlMessage::ProvisionalStatus(ProvisionalStatus {
        request_id: "ask-1".into(),
        author: [9; 32],
        offer,
        seqs: vec![1, 2, 3],
    }));
    for verdict in [
        Verdict::Applied,
        Verdict::Settled,
        Verdict::Refused(RetractCause::Rejected(MutationRejectReason::Unauthorized)),
        Verdict::Refused(RetractCause::Conflict),
        Verdict::Refused(RetractCause::Abandoned),
        Verdict::Pending,
    ] {
        round_trip_control(&ControlMessage::ProvisionalVerdicts(ProvisionalVerdicts {
            request_id: "ask-1".into(),
            verdicts: vec![(3, verdict)],
        }));
    }
    // An ask with no sequences round-trips the same way.
    round_trip_control(&ControlMessage::ProvisionalStatus(ProvisionalStatus {
        request_id: "ask-2".into(),
        author: [10; 32],
        offer: rmp_serde::to_vec_named(&signed).expect("a signed offer encodes"),
        seqs: vec![],
    }));
}

/// Every courier frame and every outcome its answer can carry round-trip.
#[test]
fn courier_frames_round_trip() {
    let major = Major::new(2).expect("a major");
    round_trip_control(&ControlMessage::CourierRange(CourierRange {
        request_id: "c1".into(),
        author: [4; 32],
        offer: vec![0x81, 0xa1, 0x6f],
        rows: vec![
            ManifestRow {
                seq: 5,
                major,
                origin: None,
                digest: [1; 32],
            },
            ManifestRow {
                seq: 6,
                major,
                origin: Some(Origin {
                    writer: WriterRef::Number(9),
                    seq: 2,
                }),
                digest: [2; 32],
            },
        ],
        bodies: 1,
    }));
    round_trip_bulk(&BulkMessage::CourierBody(CourierBody {
        request_id: "c1".into(),
        seq: 5,
        changeset_zstd: vec![0x28, 0xb5, 0x2f, 0xfd],
    }));
    for refusal in [
        CourierRefusal::Disabled,
        CourierRefusal::Uncertified,
        CourierRefusal::Malformed,
        CourierRefusal::NotEnrolled,
        CourierRefusal::AuthorBanned,
        CourierRefusal::WriterRetired,
        CourierRefusal::Unverified,
        CourierRefusal::SequenceGap {
            expected: 3,
            got: 5,
        },
    ] {
        round_trip_control(&ControlMessage::CourierAnswer(CourierAnswer {
            request_id: "c1".into(),
            outcome: CourierOutcome::Refused(refusal),
        }));
    }
    round_trip_control(&ControlMessage::CourierAnswer(CourierAnswer {
        request_id: "c1".into(),
        outcome: CourierOutcome::Entries(vec![
            (5, CourierEntryOutcome::Ruled(Verdict::Applied)),
            (6, CourierEntryOutcome::Ruled(Verdict::Settled)),
            (
                7,
                CourierEntryOutcome::Ruled(Verdict::Refused(RetractCause::Conflict)),
            ),
            (
                8,
                CourierEntryOutcome::Retry {
                    retry_after_ms: 250,
                },
            ),
            (9, CourierEntryOutcome::NotCouriered),
        ]),
    }));
}

/// The author's notices and their ack round-trip.
#[test]
fn courier_notice_frames_round_trip() {
    round_trip_control(&ControlMessage::CourierNotice(CourierNotice {
        notice_id: "n1".into(),
        notices: vec![
            CourierNoticeRow {
                courier: "bruno".into(),
                writer: WriterRef::Device([3; 32]),
                seq: 5,
                verdict: Verdict::Applied,
            },
            CourierNoticeRow {
                courier: "bruno".into(),
                writer: WriterRef::Device([3; 32]),
                seq: 6,
                verdict: Verdict::Refused(RetractCause::Rejected(
                    MutationRejectReason::Unauthorized,
                )),
            },
        ],
    }));
    round_trip_control(&ControlMessage::CourierNoticeAck(CourierNoticeAck {
        notice_id: "n1".into(),
    }));
}

#[test]
fn courier_audit_frames_round_trip() {
    use connetto_core::messages::{
        CourierAuditAnswer, CourierAuditCancel, CourierAuditOutcome, CourierAuditRequest,
    };

    round_trip_control(&ControlMessage::CourierAuditRequest(CourierAuditRequest {
        request_id: "audit-1".into(),
        author: [7; 32],
        seqs: vec![1, i64::MAX.unsigned_abs()],
        remaining_ms: u64::MAX,
    }));
    for outcome in [
        CourierAuditOutcome::Confirmed,
        CourierAuditOutcome::Expired,
        CourierAuditOutcome::Refused,
        CourierAuditOutcome::Failed,
    ] {
        round_trip_control(&ControlMessage::CourierAuditAnswer(CourierAuditAnswer {
            request_id: "audit-1".into(),
            outcome,
        }));
    }
    round_trip_control(&ControlMessage::CourierAuditCancel(CourierAuditCancel {
        request_id: "audit-1".into(),
    }));
}

#[test]
fn courier_audit_requests_enforce_their_wire_bounds() {
    use connetto_core::exchange::MAX_MANIFEST_ROWS;
    use connetto_core::messages::CourierAuditRequest;

    let sequence_count = u64::try_from(MAX_MANIFEST_ROWS).expect("the manifest bound fits");
    let mut request = CourierAuditRequest {
        request_id: "é".repeat(64),
        author: [7; 32],
        seqs: (1..=sequence_count).collect(),
        remaining_ms: u64::MAX,
    };
    assert!(request.is_well_formed());
    request.request_id.push('a');
    assert!(!request.is_well_formed());
    request.request_id.clear();
    assert!(!request.is_well_formed());
    request.request_id = "audit-1".into();
    request.seqs.push(sequence_count + 1);
    assert!(!request.is_well_formed());
    for seqs in [
        vec![],
        vec![0],
        vec![2, 1],
        vec![1, 1],
        vec![i64::MAX.unsigned_abs() + 1],
    ] {
        request.seqs = seqs;
        assert!(!request.is_well_formed(), "{:?}", request.seqs);
    }
    request.seqs = vec![i64::MAX.unsigned_abs()];
    request.remaining_ms = 0;
    assert!(!request.is_well_formed());
    request.remaining_ms = 1;
    assert!(request.is_well_formed());
}
