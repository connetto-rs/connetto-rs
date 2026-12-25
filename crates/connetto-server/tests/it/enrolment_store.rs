//! Core device service integration tests.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use connetto_core::SessionId;
use connetto_core::device_cert::{AttestationLevel, KeyId};
use connetto_schema::device_certificates;
use connetto_server::DefaultAuthHooks;
use connetto_server::device_cert::{Enrolment, EnrolmentStore, Recorded, Revocation};
use connetto_test_harness::{Fixture, ids};
use diesel::{ExpressionMethods as _, QueryDsl as _};
use diesel_async::{AsyncConnection as _, RunQueryDsl as _};

const HOUR: Duration = Duration::from_hours(1);

diesel::table! {
    pg_stat_activity (pid) {
        pid -> Integer,
        wait_event_type -> Nullable<Text>,
    }
}

diesel::define_sql_function! {
    /// Identify the connection requesting revocation.
    fn pg_backend_pid() -> diesel::sql_types::Integer;
}

/// Wait until the identified revocation is blocked on the owner's row.
async fn wait_for_owner_lock(fixture: &Fixture, backend: i32) {
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut observer = fixture.admin().get().await.expect("observer");
        loop {
            let waiting: bool = diesel::select(diesel::dsl::exists(
                pg_stat_activity::table
                    .filter(pg_stat_activity::pid.eq(backend))
                    .filter(pg_stat_activity::wait_event_type.eq("Lock")),
            ))
            .get_result(&mut *observer)
            .await
            .expect("backend lock");
            if waiting {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("revocation reaches the owner's lock");
}

/// Provision the authentication store used by enrolment callers.
async fn store(fixture: &Fixture) -> EnrolmentStore {
    fixture.enrolment_auth(Arc::new(DefaultAuthHooks)).await;
    for serial in 1..=4 {
        fixture
            .live_session(&ids::user("alice"), session(serial))
            .await;
    }
    EnrolmentStore
}

/// Hash the test key's public bytes.
fn key(byte: u8) -> KeyId {
    KeyId::of_public_key(&[byte; 32])
}

/// Name the enrolling session.
fn session(number: u128) -> SessionId {
    SessionId::from_uuid(uuid::Uuid::from_u128(number))
}

/// Build a live certificate record for the test key.
fn enrolment(user: &str, public_key: u8, serial: u8, issuer: KeyId) -> Enrolment {
    Enrolment {
        user: ids::user(user),
        key: key(public_key),
        serial: [serial; 16],
        issuer,
        expires_at: SystemTime::now() + HOUR,
        session: session(u128::from(serial)),
        public_key: vec![public_key; 32],
        attestation: AttestationLevel::Unproven,
        bot_list: connetto_core::BOT_LIST_WILDCARD.to_owned(),
    }
}

/// Age an issued certificate without waiting for its lifetime to elapse.
async fn expire(fixture: &Fixture, serial: u8, ago: Duration) {
    let mut expires = rosetta_utc::TimestampUTC::now();
    *expires.as_mut() -= ago;
    diesel::update(device_certificates::table.filter(device_certificates::id.eq(vec![serial; 16])))
        .set(device_certificates::expires_at.eq(expires))
        .execute(&mut *fixture.admin().get().await.expect("connection"))
        .await
        .expect("age certificate");
}

#[tokio::test]
async fn a_key_enrols_renews_and_lists_its_sessions() {
    let fixture = Fixture::acquire().await;
    let store = store(&fixture).await;
    let mut connection = fixture.admin().get().await.expect("connection");
    let issuer = key(9);
    assert_eq!(
        store
            .record(&mut connection, enrolment("alice", 1, 1, issuer))
            .await
            .expect("first"),
        Recorded::Granted { first: true }
    );
    let first = store
        .devices(&mut connection, &ids::user("alice"))
        .await
        .expect("first devices");
    assert_eq!(
        store
            .record(&mut connection, enrolment("alice", 1, 2, issuer))
            .await
            .expect("renewal"),
        Recorded::Granted { first: false }
    );
    let devices = store
        .devices(&mut connection, &ids::user("alice"))
        .await
        .expect("devices");
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].key, key(1));
    assert_eq!(devices[0].enrolled_at, first[0].enrolled_at);
    assert!(devices[0].last_seen >= first[0].last_seen);
    assert_eq!(devices[0].session, session(2));
    assert_eq!(devices[0].revoked_at, None);
    assert_eq!(
        store
            .devices(&mut connection, &ids::user("bob"))
            .await
            .expect("bob"),
        Vec::new()
    );
}

#[tokio::test]
async fn a_key_held_by_one_account_is_refused_to_another() {
    let fixture = Fixture::acquire().await;
    let store = store(&fixture).await;
    fixture.live_session(&ids::user("bob"), session(5)).await;
    let mut connection = fixture.admin().get().await.expect("connection");
    store
        .record(&mut connection, enrolment("alice", 1, 1, key(9)))
        .await
        .expect("alice");
    assert_eq!(
        store
            .record(&mut connection, enrolment("bob", 1, 5, key(9)))
            .await
            .expect("bob"),
        Recorded::HeldElsewhere
    );
    assert_eq!(
        store
            .revoke(&mut connection, Some(&ids::user("bob")), key(1))
            .await
            .expect("bob revokes"),
        Revocation::NotFound
    );
    assert_eq!(
        store
            .devices(&mut connection, &ids::user("bob"))
            .await
            .expect("bob"),
        Vec::new()
    );
}

#[tokio::test]
async fn a_revoked_key_names_its_session_once_and_never_enrols_again() {
    let fixture = Fixture::acquire().await;
    let store = store(&fixture).await;
    let mut connection = fixture.admin().get().await.expect("connection");
    store
        .record(&mut connection, enrolment("alice", 1, 1, key(9)))
        .await
        .expect("first");
    store
        .record(&mut connection, enrolment("alice", 1, 2, key(9)))
        .await
        .expect("renewal");
    assert_eq!(
        store
            .revoke(&mut connection, Some(&ids::user("alice")), key(1))
            .await
            .expect("revoke"),
        Revocation::Revoked {
            user: ids::user("alice"),
            session: Some(session(2)),
            enrolment_session: session(2),
        }
    );
    assert_eq!(
        store
            .revoke(&mut connection, None, key(1))
            .await
            .expect("again"),
        Revocation::AlreadyRevoked {
            session: session(2)
        }
    );
    assert_eq!(
        store
            .record(&mut connection, enrolment("alice", 1, 3, key(9)))
            .await
            .expect("after"),
        Recorded::Revoked
    );
    assert_eq!(
        store
            .revoke(&mut connection, None, key(2))
            .await
            .expect("unknown"),
        Revocation::NotFound
    );
}

#[tokio::test]
async fn a_list_names_every_unexpired_serial_of_its_issuer_for_a_revoked_key() {
    let fixture = Fixture::acquire().await;
    let store = store(&fixture).await;
    let mut connection = fixture.admin().get().await.expect("connection");
    let (issuer, other) = (key(9), key(8));
    for record in [
        enrolment("alice", 1, 1, issuer),
        enrolment("alice", 1, 2, issuer),
        enrolment("alice", 1, 3, other),
        enrolment("alice", 2, 4, issuer),
    ] {
        store.record(&mut connection, record).await.expect("record");
    }
    expire(&fixture, 2, HOUR).await;
    assert_eq!(
        store
            .revoked_serials(&mut connection, issuer)
            .await
            .expect("before"),
        Vec::new()
    );
    store
        .revoke(&mut connection, None, key(1))
        .await
        .expect("revoke");
    let named = store
        .revoked_serials(&mut connection, issuer)
        .await
        .expect("after");
    assert_eq!(
        named
            .iter()
            .map(|revoked| revoked.serial.as_slice())
            .collect::<Vec<_>>(),
        vec![&[1; 16][..]]
    );
}

#[tokio::test]
async fn a_revoked_serial_stays_named_until_device_skew_past_expiry() {
    let fixture = Fixture::acquire().await;
    let store = store(&fixture).await;
    let mut connection = fixture.admin().get().await.expect("connection");
    let issuer = key(9);
    for serial in [1, 2] {
        store
            .record(&mut connection, enrolment("alice", serial, serial, issuer))
            .await
            .expect("record");
    }
    expire(&fixture, 1, Duration::from_secs(61)).await;
    expire(&fixture, 2, Duration::from_secs(361)).await;
    for key in [key(1), key(2)] {
        store
            .revoke(&mut connection, None, key)
            .await
            .expect("revoke");
    }
    let named = store
        .revoked_serials(&mut connection, issuer)
        .await
        .expect("named");
    assert_eq!(
        named
            .iter()
            .map(|revoked| revoked.serial.as_slice())
            .collect::<Vec<_>>(),
        vec![&[1; 16][..]]
    );
}

#[tokio::test]
async fn list_numbers_rise_per_issuer_from_one() {
    let fixture = Fixture::acquire().await;
    let store = EnrolmentStore;
    let mut connection = fixture.admin().get().await.expect("connection");
    let (issuer, other) = (key(9), key(8));
    assert_eq!(
        store
            .next_list_number(&mut connection, issuer)
            .await
            .expect("first"),
        1
    );
    assert_eq!(
        store
            .next_list_number(&mut connection, issuer)
            .await
            .expect("second"),
        2
    );
    assert_eq!(
        store
            .next_list_number(&mut connection, other)
            .await
            .expect("other"),
        1
    );
    assert_eq!(
        store
            .next_list_number(&mut connection, issuer)
            .await
            .expect("third"),
        3
    );
}

#[tokio::test]
async fn unknown_devices_have_no_records_or_revocations() {
    let fixture = Fixture::acquire().await;
    let store = EnrolmentStore;
    let mut connection = fixture.admin().get().await.expect("connection");
    assert_eq!(
        store
            .devices(&mut connection, &ids::user("alice"))
            .await
            .expect("devices"),
        Vec::new()
    );
    assert!(
        store
            .key_record(&mut connection, None, key(1))
            .await
            .expect("key")
            .is_none()
    );
    assert!(
        store
            .stored_attestation(&mut connection, &ids::user("alice"), key(1))
            .await
            .expect("attestation")
            .is_none()
    );
    assert_eq!(
        store
            .revoked_serials(&mut connection, key(9))
            .await
            .expect("revocations"),
        Vec::new()
    );
    assert_eq!(
        store
            .revoke(&mut connection, None, key(1))
            .await
            .expect("revoke"),
        Revocation::NotFound
    );
}

#[tokio::test]
async fn a_key_record_reports_its_account_revocation_and_liveness() {
    let fixture = Fixture::acquire().await;
    let store = store(&fixture).await;
    let mut connection = fixture.admin().get().await.expect("connection");
    store
        .record(&mut connection, enrolment("alice", 1, 1, key(9)))
        .await
        .expect("record");
    let found = store
        .key_record(&mut connection, Some(&ids::user("alice")), key(1))
        .await
        .expect("record")
        .expect("enrolled");
    assert_eq!(found.user, ids::user("alice"));
    assert!(!found.revoked);
    assert!(found.certificate_live);
    assert_eq!(found.public_key, vec![1; 32]);
    assert!(
        store
            .key_record(&mut connection, Some(&ids::user("bob")), key(1))
            .await
            .expect("bob")
            .is_none()
    );
    assert!(
        store
            .key_record(&mut connection, None, key(1))
            .await
            .expect("no account")
            .is_some()
    );
    assert!(
        store
            .key_record(&mut connection, None, key(2))
            .await
            .expect("unknown")
            .is_none()
    );
    expire(&fixture, 1, HOUR).await;
    let expired = store
        .key_record(&mut connection, None, key(1))
        .await
        .expect("expired")
        .expect("enrolled");
    assert!(!expired.certificate_live);
    assert!(!expired.certificate_live_past_skew);
    store
        .revoke(&mut connection, Some(&ids::user("alice")), key(1))
        .await
        .expect("revoke");
    let revoked = store
        .key_record(&mut connection, None, key(1))
        .await
        .expect("after")
        .expect("enrolled");
    assert!(revoked.revoked);
    assert_eq!(revoked.public_key, vec![1; 32]);
}

/// An ownership change rolls back the device and session revocations together.
#[tokio::test]
async fn an_ownership_change_rolls_back_revocation_of_the_new_owners_device() {
    use connetto_schema::{login_sessions, users};

    let fixture = Fixture::acquire().await;
    let store = store(&fixture).await;
    fixture.live_session(&ids::user("bob"), session(5)).await;
    let mut connection = fixture.admin().get().await.expect("connection");
    store
        .record(&mut connection, enrolment("alice", 1, 1, key(9)))
        .await
        .expect("alice enrols");
    let revocation = connection
        .transaction::<_, diesel::result::Error, _>(async |transaction| {
            users::table
                .filter(users::id.eq(ids::user("alice")))
                .select(users::id)
                .for_update()
                .first::<rosetta_uuid::Uuid>(transaction)
                .await?;
            let pool = fixture.admin().clone();
            let (backend_sender, backend_receiver) = tokio::sync::oneshot::channel();
            let revocation = tokio::spawn(async move {
                let mut connection = pool.get().await.expect("revocation connection");
                let backend = diesel::select(pg_backend_pid())
                    .get_result::<i32>(&mut *connection)
                    .await
                    .expect("backend");
                backend_sender.send(backend).expect("observer");
                EnrolmentStore
                    .revoke(&mut connection, Some(&ids::user("alice")), key(1))
                    .await
            });
            let backend = tokio::time::timeout(Duration::from_secs(10), backend_receiver)
                .await
                .expect("backend deadline")
                .expect("backend identity");
            wait_for_owner_lock(&fixture, backend).await;
            diesel::delete(users::table.filter(users::id.eq(ids::user("alice"))))
                .execute(transaction)
                .await?;
            store
                .record(transaction, enrolment("bob", 1, 5, key(9)))
                .await
                .expect("bob enrols the same key");
            Ok(revocation)
        })
        .await
        .expect("ownership replacement");
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), revocation)
            .await
            .expect("revocation deadline")
            .expect("revocation task")
            .expect("revocation result"),
        Revocation::NotFound
    );
    let device = store
        .key_record(&mut connection, Some(&ids::user("bob")), key(1))
        .await
        .expect("bob's device")
        .expect("enrolled");
    assert!(!device.revoked);
    let revoked_at: Option<rosetta_utc::TimestampUTC> = login_sessions::table
        .filter(login_sessions::id.eq(rosetta_uuid::Uuid::from(*session(5).as_uuid())))
        .select(login_sessions::revoked_at)
        .first(&mut *connection)
        .await
        .expect("bob's session");
    assert_eq!(revoked_at, None);
    let revoked = store
        .revoked_serials(&mut connection, key(9))
        .await
        .expect("revocations");
    assert!(
        revoked
            .iter()
            .all(|certificate| certificate.serial != [5; 16])
    );
}

#[tokio::test]
async fn every_attestation_level_reads_back_as_recorded() {
    let fixture = Fixture::acquire().await;
    let store = store(&fixture).await;
    let mut connection = fixture.admin().get().await.expect("connection");
    for (number, level) in (1..).zip(AttestationLevel::ALL) {
        let mut record = enrolment("alice", number, number, key(9));
        record.attestation = level;
        store.record(&mut connection, record).await.expect("record");
        assert_eq!(
            store
                .stored_attestation(&mut connection, &ids::user("alice"), key(number))
                .await
                .expect("attestation"),
            Some(level)
        );
    }
}

#[tokio::test]
async fn a_key_record_carries_the_last_certificates_bot_list() {
    let fixture = Fixture::acquire().await;
    let store = store(&fixture).await;
    let mut connection = fixture.admin().get().await.expect("connection");
    for (serial, scope, expected) in [
        (1, "orders:read", "orders:read"),
        (
            2,
            "orders:read,orders:insert,orders:update,orders:delete",
            "orders:delete,orders:insert,orders:read,orders:update",
        ),
        (3, "", ""),
        (4, "*", "*"),
    ] {
        let mut record = enrolment("alice", 1, serial, key(9));
        scope.clone_into(&mut record.bot_list);
        assert_eq!(
            store.record(&mut connection, record).await.expect("record"),
            Recorded::Granted { first: serial == 1 }
        );
        let enrolled = store
            .key_record(&mut connection, None, key(1))
            .await
            .expect("read")
            .expect("enrolled");
        assert_eq!(enrolled.bot_list.as_deref(), Some(expected));
    }
}
