//! Needs Docker: the fixture starts its own Postgres.
//!
//! A server the builder assembles with device identity enrols a signed-in
//! device into the deployment's own enrolment tables (R74 step 3).

use chrono::Utc;
use connetto_core::device_cert::{AttestationLevel, CertificateRequest, DeviceCertificate, KeyId};
use connetto_core::messages::{
    ControlMessage, DevicesList, DevicesRequest, EnrolChallenge, EnrolChallengeRequest, EnrolGrant,
    EnrolRefusal, EnrolRequest,
};
use connetto_core::traits::Transport;
use connetto_server::defaults::ConnettoDefaults;
use connetto_server::device_cert::{AndroidStatus, DeviceCertConfig};
use connetto_server::{CommittedNotice, WebSocketTransport};
use connetto_test_harness::{Fixture, isolated_session_keyring};
use diesel::QueryableByName;
use diesel::{ExpressionMethods as _, OptionalExtension as _, QueryDsl as _};
use diesel_async::RunQueryDsl as _;
use rcgen::PublicKeyData as _;
use tokio::net::{TcpListener, TcpStream};

use super::enrolment::{android_evidence, chip_attestation, device_key, rooted_issuer};
use super::lifecycle::{admin_pool, builder_over, live_session, next_control, wait_ready};
use connetto_test_harness::server_fixture::{PG_SERIAL, mint_token, reset_fixture};

#[derive(QueryableByName)]
struct Count {
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    n: i64,
}

// The deployment's enrolment table as this test reads and seeds it.
diesel::table! {
    connetto_device_enrolments (key_id) {
        key_id -> Binary,
        user_id -> rosetta_uuid::sql_types::Uuid,
        session_id -> Uuid,
        enrolled_at -> Timestamptz,
        last_seen -> Timestamptz,
        revoked_at -> Nullable<Timestamptz>,
        public_key -> Binary,
        attestation -> Text,
    }
}

/// The next control frame that is not a pushed revocation list.
pub(super) async fn reply(client: &mut WebSocketTransport<TcpStream>) -> ControlMessage {
    loop {
        match next_control(client).await {
            ControlMessage::RevocationUpdate(_) => {}
            other => return other,
        }
    }
}

/// A fresh enrolment nonce the server hands to the session.
pub(super) async fn challenge_nonce(client: &mut WebSocketTransport<TcpStream>) -> [u8; 32] {
    client
        .send_control(ControlMessage::EnrolChallengeRequest(
            EnrolChallengeRequest {
                request_id: "c".into(),
            },
        ))
        .await
        .expect("ask for a challenge");
    let ControlMessage::EnrolChallenge(EnrolChallenge { nonce, .. }) = reply(client).await else {
        panic!("the server handed no challenge");
    };
    nonce
}

/// Enrol `key` with `attestation` against the challenge `nonce` carries.
pub(super) async fn enrol_request(
    client: &mut WebSocketTransport<TcpStream>,
    key: &rcgen::KeyPair,
    nonce: [u8; 32],
    attestation: Option<connetto_core::messages::DeviceAttestation>,
) -> ControlMessage {
    client
        .send_control(ControlMessage::EnrolRequest(EnrolRequest {
            request_id: "e".into(),
            csr: CertificateRequest::build(key, &nonce).expect("csr"),
            lifetime_secs: None,
            descriptor: rmp_serde::to_vec_named(&()).expect("encode"),
            attestation,
        }))
        .await
        .expect("enrol");
    reply(client).await
}

#[tokio::test]
async fn a_built_server_enrols_a_device_into_the_deployment_tables() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let pool = admin_pool(&fixture).await;
    reset_fixture(&pool, &fixture).await;
    fixture.provision_auth_tables().await;
    connetto_test_harness::stack::provision_enrolment_tables(&fixture).await;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind a listener");
    let port = listener.local_addr().expect("local address").port();
    let (builder, _idp, _keys) = builder_over(&fixture, port).await;
    let (_, _, issuer) = rooted_issuer();
    let issuer_key = issuer.key_id();
    let parts = builder
        .device_identity(Some(DeviceCertConfig::new(issuer)))
        .build()
        .await
        .expect("the deployment with device identity assembles");
    let stream = tokio::spawn(parts.change_stream);
    let http = tokio::spawn(async move { axum::serve(listener, parts.router).await });
    let base = format!("http://127.0.0.1:{port}");
    wait_ready(&base).await;

    let (token, user_id) = mint_token(&base).await;
    let mut client = live_session(&format!("127.0.0.1:{port}"), &token).await;
    client
        .send_control(ControlMessage::EnrolChallengeRequest(
            EnrolChallengeRequest {
                request_id: "c".into(),
            },
        ))
        .await
        .expect("ask for a challenge");
    let ControlMessage::EnrolChallenge(EnrolChallenge { nonce, .. }) = reply(&mut client).await
    else {
        panic!("the server handed no challenge");
    };
    let key = device_key();
    client
        .send_control(ControlMessage::EnrolRequest(EnrolRequest {
            request_id: "e".into(),
            csr: CertificateRequest::build(&key, &nonce).expect("csr"),
            lifetime_secs: None,
            descriptor: rmp_serde::to_vec_named(&()).expect("encode"),
            attestation: None,
        }))
        .await
        .expect("enrol");
    match reply(&mut client).await {
        ControlMessage::EnrolGrant(EnrolGrant {
            revocation_lists, ..
        }) => assert_eq!(revocation_lists.len(), 1, "the issuer's own list"),
        other => panic!("the enrolment answered {other:?}"),
    }

    let mut conn = pool.get().await.expect("a connection");
    let enrolled: Count = diesel::sql_query(
        "SELECT count(*) AS n FROM connetto_device_enrolments WHERE user_id = $1 AND key_id = $2",
    )
    .bind::<rosetta_uuid::sql_types::Uuid, _>(&user_id)
    .bind::<diesel::sql_types::Bytea, _>(
        KeyId::of_public_key(&key.subject_public_key_info())
            .as_bytes()
            .to_vec(),
    )
    .get_result(&mut conn)
    .await
    .expect("read the enrolment");
    assert_eq!(
        enrolled.n, 1,
        "the key is enrolled under the signed-in account"
    );
    let numbered: Count =
        diesel::sql_query("SELECT last_number AS n FROM connetto_device_lists WHERE issuer = $1")
            .bind::<diesel::sql_types::Bytea, _>(issuer_key.as_bytes().to_vec())
            .get_result(&mut conn)
            .await
            .expect("read the list number");
    assert_eq!(
        numbered.n, 1,
        "the published list took the issuer's first number"
    );

    client
        .send_control(ControlMessage::DevicesRequest(DevicesRequest {
            request_id: "d".into(),
        }))
        .await
        .expect("list devices");
    match reply(&mut client).await {
        ControlMessage::DevicesList(DevicesList { devices, .. }) => {
            assert_eq!(devices.len(), 1);
            assert_eq!(
                devices[0].key_id,
                *KeyId::of_public_key(&key.subject_public_key_info()).as_bytes()
            );
        }
        other => panic!("the device list answered {other:?}"),
    }
    stream.abort();
    http.abort();
}

/// The application hears of a key's first enrolment with the session it
/// enrolled during, the one its sign-in notice named (R105 decision 9).
#[tokio::test]
async fn a_built_server_tells_the_application_of_a_first_enrolment() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let pool = admin_pool(&fixture).await;
    reset_fixture(&pool, &fixture).await;
    fixture.provision_auth_tables().await;
    connetto_test_harness::stack::provision_enrolment_tables(&fixture).await;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind a listener");
    let port = listener.local_addr().expect("local address").port();
    let (builder, _idp, _keys) = builder_over(&fixture, port).await;
    let (_, _, issuer) = rooted_issuer();
    let (told, mut notices) = crate::auth_hooks::Told::<ConnettoDefaults>::channel();
    let parts = builder
        .device_identity(Some(DeviceCertConfig::new(issuer)))
        .auth_hooks(told)
        .build()
        .await
        .expect("the deployment with device identity assembles");
    let stream = tokio::spawn(parts.change_stream);
    let http = tokio::spawn(async move { axum::serve(listener, parts.router).await });
    let base = format!("http://127.0.0.1:{port}");
    wait_ready(&base).await;

    let (token, user_id) = mint_token(&base).await;
    let mut client = live_session(&format!("127.0.0.1:{port}"), &token).await;
    let key = device_key();
    let nonce = challenge_nonce(&mut client).await;
    let reply = enrol_request(&mut client, &key, nonce, None).await;
    assert!(matches!(reply, ControlMessage::EnrolGrant(_)), "{reply:?}");

    let bound = std::time::Duration::from_secs(10);
    let signed_in = tokio::time::timeout(bound, notices.recv())
        .await
        .expect("the sign-in is told within the bound")
        .expect("the server keeps its hooks");
    let CommittedNotice::SignedIn {
        session: signed_in, ..
    } = signed_in
    else {
        panic!("expected the sign-in first");
    };
    // The enrolment notice reads the session on a spawned task.
    let enrolled = tokio::time::timeout(bound, notices.recv())
        .await
        .expect("the first enrolment is told within the bound")
        .expect("the server keeps its hooks");
    let CommittedNotice::DeviceEnrolled {
        session,
        key: enrolled,
        device,
        ..
    } = enrolled
    else {
        panic!("expected the enrolment after the sign-in");
    };
    assert_eq!(
        session, signed_in,
        "the enrolment names its sign-in's session"
    );
    assert_eq!(session.user_id, user_id);
    assert_eq!(
        enrolled,
        KeyId::of_public_key(&key.subject_public_key_info())
    );
    assert_eq!(
        device,
        rmp_serde::to_vec_named(&()).expect("encode"),
        "the device's own descriptor"
    );
    stream.abort();
    http.abort();
}

#[tokio::test]
async fn a_chip_proven_enrolment_records_its_level_and_a_renewal_keeps_it() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let pool = admin_pool(&fixture).await;
    reset_fixture(&pool, &fixture).await;
    fixture.provision_auth_tables().await;
    connetto_test_harness::stack::provision_enrolment_tables(&fixture).await;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind a listener");
    let port = listener.local_addr().expect("local address").port();
    let (builder, _idp, _keys) = builder_over(&fixture, port).await;
    let (_, _, issuer) = rooted_issuer();
    let key = device_key();
    let (root, chain, _) = chip_attestation(&key);
    let list = tempfile::NamedTempFile::new().expect("a status list file");
    std::fs::write(list.path(), r#"{"entries": {}}"#).expect("a clean status list");
    let config = DeviceCertConfig::new(issuer)
        .with_android_roots(vec![root])
        .with_android_status(AndroidStatus::File(list.path().to_path_buf()))
        .with_accepted_attestation([AttestationLevel::ChipProven]);
    let parts = builder
        .device_identity(Some(config))
        .build()
        .await
        .expect("the deployment with device identity assembles");
    let stream = tokio::spawn(parts.change_stream);
    let http = tokio::spawn(async move { axum::serve(listener, parts.router).await });
    let base = format!("http://127.0.0.1:{port}");
    wait_ready(&base).await;

    let (token, user_id) = mint_token(&base).await;
    let mut client = live_session(&format!("127.0.0.1:{port}"), &token).await;

    // A key whose stored level the deployment does not accept: renewing it is
    // refused, no attestation sent to try again.
    let seeded = device_key();
    let mut conn = pool.get().await.expect("a connection");
    diesel::insert_into(connetto_device_enrolments::table)
        .values((
            connetto_device_enrolments::key_id.eq(KeyId::of_public_key(
                &seeded.subject_public_key_info(),
            )
            .as_bytes()
            .to_vec()),
            connetto_device_enrolments::user_id.eq(&user_id),
            connetto_device_enrolments::session_id.eq(uuid::Uuid::nil()),
            connetto_device_enrolments::enrolled_at.eq(Utc::now()),
            connetto_device_enrolments::last_seen.eq(Utc::now()),
            connetto_device_enrolments::public_key.eq(seeded.subject_public_key_info()),
            connetto_device_enrolments::attestation.eq(AttestationLevel::Unproven.as_str()),
        ))
        .execute(&mut conn)
        .await
        .expect("seed the stored level");
    let nonce = challenge_nonce(&mut client).await;
    let reply = enrol_request(&mut client, &seeded, nonce, None).await;
    match reply {
        ControlMessage::EnrolRefused(refused) => {
            assert_eq!(refused.reason, EnrolRefusal::AttestationRequired);
        }
        other => panic!("a stored unproven renewal was answered {other:?}"),
    }

    // A fresh key that attests nothing: the deployment accepts only
    // chip-proven keys, so the enrolment is refused.
    let nonce = challenge_nonce(&mut client).await;
    let reply = enrol_request(&mut client, &device_key(), nonce, None).await;
    match reply {
        ControlMessage::EnrolRefused(refused) => {
            assert_eq!(refused.reason, EnrolRefusal::AttestationRequired);
        }
        other => panic!("an unattested enrolment was answered {other:?}"),
    }

    // A fresh key with a chip-proven chain: granted, and recorded as
    // `chip-proven` in the deployment's own table.
    let nonce = challenge_nonce(&mut client).await;
    let reply = enrol_request(&mut client, &key, nonce, Some(android_evidence(chain))).await;
    let ControlMessage::EnrolGrant(EnrolGrant { chain: granted, .. }) = reply else {
        panic!("the chip enrolment answered no grant");
    };
    let leaf = DeviceCertificate::parse(&granted[0]).expect("the leaf meets the profile");
    assert_eq!(leaf.attestation(), AttestationLevel::ChipProven);
    let stored: Option<String> = connetto_device_enrolments::table
        .select(connetto_device_enrolments::attestation)
        .filter(connetto_device_enrolments::user_id.eq(&user_id))
        .filter(
            connetto_device_enrolments::key_id.eq(KeyId::of_public_key(
                &key.subject_public_key_info(),
            )
            .as_bytes()
            .to_vec()),
        )
        .first(&mut conn)
        .await
        .optional()
        .expect("read the stored level");
    assert_eq!(stored.as_deref(), Some("chip-proven"));

    // A renewal of the chip key that attests nothing: the recorded level
    // stands and the enrolment is still granted.
    let nonce = challenge_nonce(&mut client).await;
    let reply = enrol_request(&mut client, &key, nonce, None).await;
    let ControlMessage::EnrolGrant(EnrolGrant { chain: renewed, .. }) = reply else {
        panic!("the renewal answered no grant");
    };
    let renewed = DeviceCertificate::parse(&renewed[0]).expect("the renewal meets the profile");
    assert_eq!(renewed.attestation(), AttestationLevel::ChipProven);

    stream.abort();
    http.abort();
}
