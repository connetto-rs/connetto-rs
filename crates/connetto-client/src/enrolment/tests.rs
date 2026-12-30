use core::future::Future;
use core::pin::Pin;
use core::time::Duration;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use base64::Engine as _;
use connetto_core::clock::DEVICE_SKEW;
use connetto_core::device_cert::{
    AttestationLevel, CertificateRequest, CertificateSerial, CertificateSigner, DeploymentId,
    DeviceCertificate, DeviceIssuer, DeviceKey, DeviceKeyError, KeyHome, RevocationList, Revoked,
    RootCa, public_key_info,
};
use connetto_core::messages::{
    ControlMessage, DeviceAttestation, EnrolRefusal, SignedList, SyncStatus,
};
use diesel::Connection as _;
use diesel::connection::SimpleConnection as _;
use diesel::sqlite::SqliteConnection;
use parking_lot::Mutex;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use serde_bytes::ByteBuf;
use tokio::sync::{broadcast, mpsc, oneshot, watch};

#[cfg(feature = "peer")]
use super::Peer;
use super::task::next_look;
use super::{
    Answer, CERTIFICATE_DDL, CertificateError, DeviceKeys, EnrolHandle, Enroller, Held, Intake,
    KeptList, Link, ListInbox, Standing, delete, intake, load, run, store,
};
use crate::ClientError;
use crate::ClientEvent;
use crate::ConnectionNumber;
#[cfg(feature = "peer")]
use crate::PeerError;
use crate::device_key::{KeyRecords, OpenedKey, open_software_key};
#[cfg(feature = "peer")]
use connetto_peer::test_support::loopback_multicast;

#[cfg(feature = "peer")]
mod exchange;

const HOUR: Duration = Duration::from_hours(1);
const MINUTE: Duration = Duration::from_mins(1);
const ALICE: &str = "alice";

#[derive(Default)]
pub(crate) struct Memory(pub(crate) Mutex<HashMap<String, String>>);

impl KeyRecords for Memory {
    fn read(&self, name: &str) -> impl Future<Output = Result<Option<String>, ClientError>> + Send {
        std::future::ready(Ok(self.0.lock().get(name).cloned()))
    }

    fn write(
        &self,
        name: &str,
        secret: &str,
    ) -> impl Future<Output = Result<(), ClientError>> + Send {
        self.0.lock().insert(name.to_owned(), secret.to_owned());
        std::future::ready(Ok(()))
    }

    fn delete(&self, name: &str) -> impl Future<Output = Result<(), ClientError>> + Send {
        self.0.lock().remove(name);
        std::future::ready(Ok(()))
    }
}

/// A certificate for a fresh software key, valid from `not_before` for `lifetime`.
async fn held(not_before: SystemTime, lifetime: Duration) -> Held {
    let records = Memory::default();
    let issuer_key = open_software_key(&records, "issuer")
        .await
        .expect("issuer key");
    let issuer_pkcs8 = base64::engine::general_purpose::STANDARD
        .decode(
            records
                .0
                .lock()
                .get(&crate::device_key_record("issuer"))
                .expect("stored"),
        )
        .expect("base64");
    let device = open_software_key(&records, "device")
        .await
        .expect("device key");
    let root = RootCa::create(
        DeploymentId::from_uuid(uuid::Uuid::from_u128(7)),
        not_before - 10 * HOUR,
        3650 * 24 * HOUR,
    )
    .expect("root");
    let issuer_der = root
        .sign_issuer(
            &public_key_info(&issuer_key.key),
            not_before - 10 * HOUR,
            400 * 24 * HOUR,
            CertificateSerial::new([2; 16]).expect("the serial is positive"),
        )
        .expect("issuer");
    let issuer = DeviceIssuer::from_pkcs8(issuer_der.clone(), &issuer_pkcs8, root.certificate())
        .expect("load issuer");
    let key: &dyn DeviceKey = &device.key;
    let csr = CertificateRequest::build(&CertificateSigner::new(key), &[1; 32]).expect("csr");
    let request = CertificateRequest::parse(&csr).expect("parse");
    let certificate = issuer
        .issue(
            &request,
            connetto_test_harness::ids::user("alice"),
            not_before,
            lifetime,
            CertificateSerial::new([3; 16]).expect("the serial is positive"),
            AttestationLevel::Unproven,
            connetto_core::BOT_LIST_WILDCARD,
        )
        .expect("issue");
    Held {
        leaf: DeviceCertificate::parse(&certificate).expect("profile"),
        certificate,
        issuer: issuer_der,
        lifetime: Some(lifetime),
    }
}

/// The start of a certificate, on a whole second as X.509 carries it.
fn whole_second() -> SystemTime {
    let secs = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs();
    SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
}

#[tokio::test]
async fn standing_follows_the_lifecycle_boundaries() {
    let start = whole_second();
    let held = held(start, 24 * HOUR).await;
    let at = |offset: Duration| Standing::of(Some(&held), start + offset);
    let before = |offset: Duration| Standing::of(Some(&held), start - offset);
    assert_eq!(Standing::of(None, start), Standing::NoKey);
    assert_eq!(at(Duration::ZERO), Standing::Fresh);
    assert_eq!(at(Duration::from_secs(12 * 3600 - 1)), Standing::Fresh);
    assert_eq!(at(12 * HOUR), Standing::Aging, "half-life is the boundary");
    assert_eq!(
        at(24 * HOUR + DEVICE_SKEW),
        Standing::Aging,
        "within the tolerance past its end"
    );
    assert_eq!(
        at(24 * HOUR + DEVICE_SKEW + Duration::from_secs(1)),
        Standing::Expired
    );
    assert_eq!(
        before(DEVICE_SKEW),
        Standing::Fresh,
        "within the tolerance before its start"
    );
    assert_eq!(
        before(DEVICE_SKEW + Duration::from_secs(1)),
        Standing::ClockOff
    );
}

#[tokio::test]
async fn a_fresh_certificate_is_looked_at_again_at_half_life_or_within_the_hour() {
    let start = whole_second();
    let short = held(start, 4 * HOUR).await;
    assert_eq!(next_look(Some(&short), start + HOUR), HOUR);
    assert_eq!(
        next_look(Some(&short), start + Duration::from_secs(7_000)),
        Duration::from_secs(200)
    );
    let long = held(start, 30 * 24 * HOUR).await;
    assert_eq!(
        next_look(Some(&long), start),
        HOUR,
        "never sleeps past the hourly look"
    );
    assert_eq!(next_look(None, start), HOUR);
    assert_eq!(
        next_look(Some(&short), start + 3 * HOUR + HOUR / 2),
        HOUR / 2 + DEVICE_SKEW,
        "an aging one wakes at its expiry plus the tolerance"
    );
    // An aging certificate far from its expiry is still looked at within
    // the hour, so a failed renewal is retried and a jumped clock caught,
    // and a not-yet-valid one wakes at its window's open (decision 9).
    let long_aging = held(start, 30 * 24 * HOUR).await;
    let at = start + 15 * 24 * HOUR + HOUR;
    assert_eq!(
        next_look(Some(&long_aging), at),
        HOUR,
        "an aging certificate is looked at again within the hour"
    );
    let behind = held(at + 10 * MINUTE, 12 * HOUR).await;
    assert_eq!(
        next_look(Some(&behind), at),
        5 * MINUTE,
        "a not-yet-valid one wakes at its window's open"
    );
    let far_behind = held(at + 2 * HOUR, 12 * HOUR).await;
    assert_eq!(
        next_look(Some(&far_behind), at),
        HOUR,
        "the window's open is never slept past the hourly look"
    );
}

#[tokio::test]
async fn the_replica_keeps_one_certificate_and_forgets_it() {
    let mut db = SqliteConnection::establish(":memory:").expect("open");
    db.batch_execute(CERTIFICATE_DDL).expect("ddl");
    assert!(load(&mut db).expect("empty").is_none());
    let first = held(whole_second(), 24 * HOUR).await;
    store(&mut db, &first).expect("store");
    let second = Held {
        lifetime: None,
        ..held(whole_second(), 2 * HOUR).await
    };
    store(&mut db, &second).expect("replace");
    let loaded = load(&mut db).expect("load").expect("held");
    assert_eq!(loaded.certificate, second.certificate);
    assert_eq!(loaded.issuer, second.issuer);
    assert_eq!(loaded.lifetime, None);
    assert_eq!(loaded.leaf, second.leaf);
    delete(&mut db).expect("delete");
    assert!(load(&mut db).expect("emptied").is_none());
}

#[tokio::test]
async fn a_lower_number_never_replaces_a_higher_and_an_equal_one_with_other_content_is_ignored() {
    let start = whole_second();
    let records = Memory::default();
    let issuer_key = open_software_key(&records, "issuer")
        .await
        .expect("issuer key");
    let pkcs8 = base64::engine::general_purpose::STANDARD
        .decode(
            records
                .0
                .lock()
                .get(&crate::device_key_record("issuer"))
                .expect("stored"),
        )
        .expect("base64");
    let root = RootCa::create(
        DeploymentId::from_uuid(uuid::Uuid::from_u128(9)),
        start - HOUR,
        3650 * 24 * HOUR,
    )
    .expect("root");
    let issuer_der = root
        .sign_issuer(
            &public_key_info(&issuer_key.key),
            start - HOUR,
            400 * 24 * HOUR,
            CertificateSerial::new([4; 16]).expect("the serial is positive"),
        )
        .expect("issuer");
    let issuer =
        DeviceIssuer::from_pkcs8(issuer_der.clone(), &pkcs8, root.certificate()).expect("load");
    let roots = [root.certificate().to_vec()];
    let list = |number: u64, serial: u8| {
        let der = issuer
            .sign_list(
                number,
                &[Revoked {
                    serial: vec![serial; 16],
                    at: start,
                }],
                start,
                start + HOUR,
            )
            .expect("sign");
        RevocationList::verify(&der, &issuer_der, &roots).expect("verifies")
    };
    let kept_of = |list: &RevocationList| KeptList {
        signer_key: list.issuer().as_bytes().to_vec(),
        number: list.number(),
        list: list.der().to_vec(),
        signer: issuer_der.clone(),
    };
    let five = list(5, 1);
    assert_eq!(
        intake(None, &five),
        Intake::Newer,
        "the first list from a signer"
    );
    let kept = kept_of(&five);
    assert_eq!(intake(Some(&kept), &list(6, 1)), Intake::Newer);
    assert_eq!(
        intake(Some(&kept), &list(4, 2)),
        Intake::Stale,
        "a lower number"
    );
    assert_eq!(
        intake(Some(&kept), &five),
        Intake::Stale,
        "the kept list again"
    );
    assert_eq!(
        intake(Some(&kept), &list(5, 2)),
        Intake::Conflicting,
        "the kept number with other content"
    );
}

// The run loop over a fake link (R74 step 4).

/// The evidence the fake key offers.
fn evidence() -> DeviceAttestation {
    DeviceAttestation::AndroidKeyChain(vec![ByteBuf::from(vec![0x30, 0x06])])
}

/// A real ring key and the PKCS #8 bytes the fake store reopens.
pub(crate) fn attesting_key() -> (AttestingKey, Vec<u8>) {
    let rng = SystemRandom::new();
    let der = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .expect("the key generates");
    (
        AttestingKey::from_pkcs8(der.as_ref()),
        der.as_ref().to_vec(),
    )
}

/// A key that signs with ring and offers Android-style evidence.
pub(crate) struct AttestingKey {
    pair: EcdsaKeyPair,
    point: [u8; 65],
    rng: SystemRandom,
}

impl AttestingKey {
    fn from_pkcs8(der: &[u8]) -> Self {
        let rng = SystemRandom::new();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, der, &rng)
            .expect("the key reads back");
        let point = pair
            .public_key()
            .as_ref()
            .try_into()
            .expect("a P-256 point");
        Self { pair, point, rng }
    }
}

impl DeviceKey for AttestingKey {
    fn public_point(&self) -> [u8; 65] {
        self.point
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, DeviceKeyError> {
        self.pair
            .sign(&self.rng, message)
            .map(|signature| signature.as_ref().to_vec())
            .map_err(|err| DeviceKeyError::Platform(Box::new(err)))
    }

    fn home(&self) -> KeyHome {
        KeyHome::Software
    }

    fn attestation(&self, _csr: &[u8]) -> Result<Option<DeviceAttestation>, DeviceKeyError> {
        Ok(Some(evidence()))
    }
}

/// The keys the run opens, always the same attesting key.
pub(crate) struct RunKeys {
    pub(crate) der: Vec<u8>,
}

impl DeviceKeys for RunKeys {
    fn open(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<OpenedKey<Box<dyn DeviceKey>>, ClientError>> + Send + '_>>
    {
        let der = self.der.clone();
        Box::pin(async move {
            let key: Box<dyn DeviceKey> = Box::new(AttestingKey::from_pkcs8(&der));
            Ok(OpenedKey {
                key,
                created: false,
            })
        })
    }

    fn delete(&self) -> Pin<Box<dyn Future<Output = Result<(), ClientError>> + Send + '_>> {
        Box::pin(async { Ok(()) })
    }
}

/// The keys the run opens from a record map, like the real store. An open
/// with no stored record creates a fresh key and writes the record back.
struct StoredKeys {
    records: Arc<Memory>,
}

impl DeviceKeys for StoredKeys {
    fn open(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<OpenedKey<Box<dyn DeviceKey>>, ClientError>> + Send + '_>>
    {
        let records = Arc::clone(&self.records);
        Box::pin(async move {
            let opened = open_software_key(records.as_ref(), ALICE).await?;
            let key: Box<dyn DeviceKey> = Box::new(opened.key);
            Ok(OpenedKey {
                key,
                created: opened.created,
            })
        })
    }

    fn delete(&self) -> Pin<Box<dyn Future<Output = Result<(), ClientError>> + Send + '_>> {
        let records = Arc::clone(&self.records);
        Box::pin(async move { records.delete(&crate::device_key_record(ALICE)).await })
    }
}

/// What the fake link observes, in order.
#[derive(Default)]
struct FakeState {
    /// The attestation each `EnrolRequest` carried.
    requests: Vec<Option<DeviceAttestation>>,
    /// The enrolment answers scripted in order, before the link's own answer.
    script: VecDeque<Ask>,
    /// The events the run emitted.
    emitted: Vec<ClientEvent>,
    /// The certificates the run stored.
    stored: Vec<Held>,
    /// The lists the run stored.
    lists: Vec<KeptList>,
    serials: u64,
    /// The lists a grant hands over beside its chain.
    grant_lists: Vec<SignedList>,
    /// Storing a list waits on it first, so a test sees what the run
    /// published while the list is not yet kept.
    list_gate: Option<Arc<tokio::sync::Notify>>,
    /// How many list stores have started.
    list_stores: usize,
    /// The number of the connection the fake stands on, moved by a test to
    /// stand for a new connection.
    connection: u64,
    detached: bool,
    connections: VecDeque<Option<ConnectionNumber>>,
    /// The device writer's offer the replica states, `None` for a retired
    /// writer.
    #[cfg(feature = "peer")]
    offer: Option<connetto_core::exchange::Offer>,
    /// How many times the run read the offer.
    #[cfg(feature = "peer")]
    offer_reads: usize,
    /// Whether reading the offer fails, as unreadable bookkeeping does.
    #[cfg(feature = "peer")]
    offer_fails: bool,
    /// What each requested range reads as, in order, nothing held once the
    /// script runs out. `Err` stands for unreadable bookkeeping.
    #[cfg(feature = "peer")]
    ranges: VecDeque<Result<Option<crate::exchange::Served>, ()>>,
    /// What each requested body reads as, in order, gone once the script
    /// runs out. `Err` stands for unreadable bookkeeping.
    #[cfg(feature = "peer")]
    bodies: VecDeque<Result<Option<Vec<u8>>, ()>>,
    /// Whether reading a peer's cursor fails.
    #[cfg(feature = "peer")]
    cursor_fails: bool,
}

/// The fake's stand-in for unreadable bookkeeping.
#[cfg(feature = "peer")]
fn unreadable() -> ClientError {
    ClientError::Session("the bookkeeping is unreadable".to_owned())
}

/// How the fake link drives one enrolment.
#[derive(Clone)]
enum Ask {
    /// Grant the enrolment.
    Grant,
    /// Refuse the enrolment with this reason.
    Refused(EnrolRefusal),
    /// The enrolment goes out and no answer comes.
    Silent,
    /// The message is lost on the wire.
    Lost,
    /// The transport reports a protocol violation.
    Violated,
}

/// A link the run drives, answering enrolment as configured and recording
/// what it sees.
#[derive(Clone)]
struct FakeLink {
    state: Arc<Mutex<FakeState>>,
    events: broadcast::Sender<ClientEvent>,
    end: watch::Receiver<()>,
    issuer: Arc<DeviceIssuer>,
    certificate: Vec<u8>,
    ask: Ask,
    /// An answer waits on it first, so a test holds the enrolment open.
    gate: Option<Arc<tokio::sync::Notify>>,
    /// A granted leaf's `not_before`, so a test's clock can stand past
    /// `not_after` when the grant lands.
    grant_from: Option<SystemTime>,
}

impl Link for FakeLink {
    fn alive(&self) -> bool {
        true
    }

    fn events(&self) -> broadcast::Receiver<ClientEvent> {
        self.events.subscribe()
    }

    fn emit(&self, event: ClientEvent) {
        self.state.lock().emitted.push(event);
    }

    fn ended(&self) -> impl Future<Output = ()> + Send {
        let mut end = self.end.clone();
        Box::pin(async move {
            let _ = end.changed().await;
        })
    }

    fn connection(&self) -> impl Future<Output = Option<ConnectionNumber>> + Send {
        let mut state = self.state.lock();
        let connection = state
            .connections
            .pop_front()
            .unwrap_or_else(|| (!state.detached).then(|| ConnectionNumber::new(state.connection)));
        std::future::ready(connection)
    }

    fn ask(
        &self,
        _request_id: String,
        msg: ControlMessage,
    ) -> impl Future<Output = Result<oneshot::Receiver<Answer>, ClientError>> + Send {
        let state = Arc::clone(&self.state);
        let issuer = Arc::clone(&self.issuer);
        let certificate = self.certificate.clone();
        let ask = self.ask.clone();
        let gate = self.gate.clone();
        Box::pin(async move {
            match (&ask, msg) {
                (Ask::Lost, _) => Err(ClientError::NotConnected),
                (Ask::Violated, _) => Err(ClientError::Protocol("the fake transport fails".into())),
                (_, ControlMessage::EnrolChallengeRequest(_)) => {
                    let (tx, rx) = oneshot::channel();
                    let _ = tx.send(Answer::Challenge([7; 32]));
                    Ok(rx)
                }
                (_, ControlMessage::EnrolRequest(request)) => {
                    let (tx, rx) = oneshot::channel();
                    let ask = {
                        let mut state = state.lock();
                        state.requests.push(request.attestation);
                        state.script.pop_front().unwrap_or(ask)
                    };
                    let answer = match ask {
                        Ask::Refused(refusal) => {
                            if let Some(gate) = &gate {
                                gate.notified().await;
                            }
                            Answer::Refused(refusal)
                        }
                        Ask::Silent => {
                            // The request went out and no answer comes.
                            drop(tx);
                            return Ok(rx);
                        }
                        _ => {
                            if let Some(gate) = &gate {
                                gate.notified().await;
                            }
                            let request =
                                CertificateRequest::parse(&request.csr).expect("the csr parses");
                            let mut state = state.lock();
                            let mut bytes = [0x21_u8; 16];
                            bytes[8..].copy_from_slice(&state.serials.to_be_bytes());
                            state.serials += 1;
                            let serial =
                                CertificateSerial::new(bytes).expect("the serial is positive");
                            let leaf = issuer
                                .issue(
                                    &request,
                                    connetto_test_harness::ids::user("alice"),
                                    self.grant_from.unwrap_or_else(SystemTime::now),
                                    12 * HOUR,
                                    serial,
                                    AttestationLevel::Unproven,
                                    connetto_core::BOT_LIST_WILDCARD,
                                )
                                .expect("the grant issues");
                            Answer::Grant(vec![leaf, certificate], state.grant_lists.clone())
                        }
                    };
                    let _ = tx.send(answer);
                    Ok(rx)
                }
                _ => {
                    let (tx, rx) = oneshot::channel();
                    let _ = tx.send(Answer::Refused(EnrolRefusal::InvalidRequest));
                    Ok(rx)
                }
            }
        })
    }

    fn store(&self, held: Held) -> impl Future<Output = Result<(), ClientError>> + Send {
        let state = Arc::clone(&self.state);
        Box::pin(async move {
            state.lock().stored.push(held);
            Ok(())
        })
    }

    fn forget(&self) -> impl Future<Output = Result<(), ClientError>> + Send {
        let state = Arc::clone(&self.state);
        Box::pin(async move {
            state.lock().stored.clear();
            Ok(())
        })
    }

    fn store_list(&self, kept: KeptList) -> impl Future<Output = Result<(), ClientError>> + Send {
        let state = Arc::clone(&self.state);
        Box::pin(async move {
            let gate = {
                let mut state = state.lock();
                state.list_stores += 1;
                state.list_gate.clone()
            };
            if let Some(gate) = gate {
                gate.notified().await;
            }
            state.lock().lists.push(kept);
            Ok(())
        })
    }

    #[cfg(feature = "peer")]
    fn offer(
        &self,
        _key_id: [u8; 32],
    ) -> impl Future<Output = Result<Option<connetto_core::exchange::Offer>, ClientError>> + Send
    {
        let state = Arc::clone(&self.state);
        Box::pin(async move {
            let mut state = state.lock();
            state.offer_reads += 1;
            if state.offer_fails {
                return Err(ClientError::Session(
                    "the bookkeeping is unreadable".to_owned(),
                ));
            }
            Ok(state.offer.clone())
        })
    }

    #[cfg(feature = "peer")]
    fn build(
        &self,
    ) -> impl Future<Output = Option<(connetto_core::Major, connetto_core::SchemaVersion)>> + Send
    {
        core::future::ready(None)
    }

    #[cfg(feature = "peer")]
    fn serve_range(
        &self,
        _key_id: [u8; 32],
        _from: u64,
        _to: u64,
        _build: (connetto_core::Major, connetto_core::SchemaVersion),
    ) -> impl Future<Output = Result<Option<crate::exchange::Served>, ClientError>> + Send {
        let next = self.state.lock().ranges.pop_front().unwrap_or(Ok(None));
        core::future::ready(next.map_err(|()| unreadable()))
    }

    #[cfg(feature = "peer")]
    fn serve_body(
        &self,
        _key_id: [u8; 32],
        _seq: u64,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, ClientError>> + Send {
        let next = self.state.lock().bodies.pop_front().unwrap_or(Ok(None));
        core::future::ready(next.map_err(|()| unreadable()))
    }

    #[cfg(feature = "peer")]
    fn peer_cursor(
        &self,
        _author: Vec<u8>,
    ) -> impl Future<Output = Result<connetto_core::exchange::Frontier, ClientError>> + Send {
        let fails = self.state.lock().cursor_fails;
        core::future::ready(if fails {
            Err(unreadable())
        } else {
            Ok(crate::exchange::FRESH_CURSOR)
        })
    }

    #[cfg(feature = "peer")]
    fn adopt(
        &self,
        _author: crate::peer::PeerAuthor,
        _offer: connetto_core::exchange::SignedOffer,
        _cursor: connetto_core::exchange::Frontier,
        _expires_at: std::time::SystemTime,
    ) -> impl Future<Output = Result<(), ClientError>> + Send {
        core::future::ready(Ok(()))
    }

    fn renew(
        &self,
        _author: Vec<u8>,
        _expires_at: std::time::SystemTime,
    ) -> impl Future<Output = Result<(), ClientError>> + Send {
        core::future::ready(Ok(()))
    }

    #[cfg(feature = "peer")]
    fn take_row(
        &self,
        _author: crate::peer::PeerAuthor,
        _row: connetto_core::exchange::ManifestRow,
        _body: Option<Vec<u8>>,
        _cursor: connetto_core::exchange::Frontier,
    ) -> impl Future<Output = Result<(), ClientError>> + Send {
        core::future::ready(Ok(()))
    }
}

/// The root, an issuer under it and the issuer's certificate.
struct Authority {
    root: Vec<u8>,
    issuer: DeviceIssuer,
    certificate: Vec<u8>,
    root_ca: RootCa,
}

async fn authority(not_before: SystemTime) -> Authority {
    let records = Memory::default();
    let issuer_key = open_software_key(&records, "issuer")
        .await
        .expect("the issuer key");
    let issuer_pkcs8 = base64::engine::general_purpose::STANDARD
        .decode(
            records
                .0
                .lock()
                .get(&crate::device_key_record("issuer"))
                .expect("stored")
                .as_bytes(),
        )
        .expect("base64");
    let root = RootCa::create(
        DeploymentId::from_uuid(uuid::Uuid::from_u128(7)),
        not_before - 10 * HOUR,
        3650 * 24 * HOUR,
    )
    .expect("the root");
    let certificate = root
        .sign_issuer(
            &public_key_info(&issuer_key.key),
            not_before - 10 * HOUR,
            400 * 24 * HOUR,
            CertificateSerial::new([2; 16]).expect("the serial is positive"),
        )
        .expect("the issuer signs");
    let issuer = DeviceIssuer::from_pkcs8(certificate.clone(), &issuer_pkcs8, root.certificate())
        .expect("the issuer loads");
    Authority {
        root: root.certificate().to_vec(),
        issuer,
        certificate,
        root_ca: root,
    }
}

/// A test serial of sixteen `byte`s, positive for any byte from 1 to 127.
fn positive_serial(byte: u8) -> CertificateSerial {
    CertificateSerial::new([byte; 16]).expect("the test serial is positive")
}

/// A certificate `authority` issued for `key`, valid from `not_before` for
/// `lifetime`.
fn issue_for(
    authority: &Authority,
    key: &dyn DeviceKey,
    not_before: SystemTime,
    lifetime: Duration,
    serial: CertificateSerial,
) -> Held {
    let csr =
        CertificateRequest::build(&CertificateSigner::new(key), &[1; 32]).expect("the csr builds");
    let request = CertificateRequest::parse(&csr).expect("the csr parses");
    let certificate = authority
        .issuer
        .issue(
            &request,
            connetto_test_harness::ids::user("alice"),
            not_before,
            lifetime,
            serial,
            AttestationLevel::Unproven,
            connetto_core::BOT_LIST_WILDCARD,
        )
        .expect("the issuer signs");
    Held {
        leaf: DeviceCertificate::parse(&certificate).expect("the profile"),
        certificate,
        issuer: authority.certificate.clone(),
        lifetime: Some(lifetime),
    }
}

/// Poll `is` until it holds, bounded.
async fn poll_until(mut is: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if is() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the condition never held within the bound"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn inbox() -> ListInbox {
    let (_, inbox) = mpsc::unbounded_channel();
    inbox
}

/// A deployment that refuses the device's level raises the event once, keeps
/// the device certificate-less, and the device asks again only on its next
/// connection, never on the hourly look (decision 33).
#[tokio::test(start_paused = true)]
async fn a_refused_attestation_is_raised_once_and_asks_again_only_on_the_next_connection() {
    let (_, der) = attesting_key();
    let authority = authority(SystemTime::now()).await;
    let state = Arc::new(Mutex::new(FakeState::default()));
    let (events, _events_rx) = broadcast::channel(64);
    let events_tx = events.clone();
    let (end_tx, end_rx) = watch::channel(());
    #[cfg(feature = "peer")]
    let peer = peer(&authority);
    let link = FakeLink {
        state: Arc::clone(&state),
        events,
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Refused(EnrolRefusal::AttestationRequired),
        gate: None,
        grant_from: None,
    };
    #[cfg(feature = "peer")]
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    #[cfg(feature = "peer")]
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, _handle) = Enroller::new(
        Arc::new(RunKeys { der }),
        Some(HOUR),
        vec![authority.root.clone()],
        None,
        Vec::new(),
        inbox(),
        SystemTime::now,
        #[cfg(feature = "peer")]
        peer,
        #[cfg(feature = "peer")]
        hotspot_tx,
        #[cfg(feature = "peer")]
        bluetooth_tx,
    );
    let run = tokio::spawn(run(link, enroller));

    poll_until(|| state.lock().requests.len() == 1).await;
    {
        let state = state.lock();
        assert_eq!(
            state.requests[0].as_ref(),
            Some(&evidence()),
            "the first enrolment carries the evidence"
        );
        assert_eq!(
            state.emitted,
            [ClientEvent::AttestationRequired],
            "the refusal is raised once"
        );
        assert!(
            state.stored.is_empty(),
            "a refused enrolment stores nothing"
        );
    }

    tokio::time::advance(HOUR).await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(
        state.lock().requests.len(),
        1,
        "the hourly look asks nothing"
    );

    events_tx
        .send(ClientEvent::SyncStatus(SyncStatus::Connected))
        .expect("the run listens");
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(
        state.lock().requests.len(),
        1,
        "a notice of the connection already asked on asks nothing"
    );

    state.lock().connection += 1;
    events_tx
        .send(ClientEvent::SyncStatus(SyncStatus::Connected))
        .expect("the run listens");
    poll_until(|| state.lock().requests.len() == 2).await;
    {
        let state = state.lock();
        assert_eq!(
            state.requests[1].as_ref(),
            Some(&evidence()),
            "the next connection asks again, with the evidence"
        );
        assert_eq!(state.emitted.len(), 2, "the refusal is raised again");
        assert!(state.stored.is_empty());
    }

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// A task that ends without finding the device's own key revoked never asks
/// the client to wipe, so closing a client wipes nothing (R105 decision 10).
#[tokio::test]
async fn a_task_that_ends_unrevoked_never_asks_for_a_wipe() {
    let (_, der) = attesting_key();
    let authority = authority(SystemTime::now()).await;
    let state = Arc::new(Mutex::new(FakeState::default()));
    let (events, _events_rx) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    #[cfg(feature = "peer")]
    let peer = peer(&authority);
    let link = FakeLink {
        state: Arc::clone(&state),
        events,
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Grant,
        gate: None,
        grant_from: None,
    };
    #[cfg(feature = "peer")]
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    #[cfg(feature = "peer")]
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, handle) = Enroller::new(
        Arc::new(RunKeys { der }),
        Some(HOUR),
        vec![authority.root.clone()],
        None,
        Vec::new(),
        inbox(),
        SystemTime::now,
        #[cfg(feature = "peer")]
        peer,
        #[cfg(feature = "peer")]
        hotspot_tx,
        #[cfg(feature = "peer")]
        bluetooth_tx,
    );
    let run = tokio::spawn(run(link, enroller));
    poll_until(|| !state.lock().stored.is_empty()).await;
    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");

    assert!(
        tokio::time::timeout(Duration::from_millis(200), handle.revoked())
            .await
            .is_err(),
        "an ended task holds no revocation, so the wipe never runs"
    );
}

/// A grant the local clock puts before its window leaves the device off the
/// clock, and the device asks again on its next connection, never on a
/// notice of the connection it already asked on.
#[tokio::test(start_paused = true)]
async fn a_clock_behind_grant_asks_again_only_on_the_next_connection() {
    let (_, der) = attesting_key();
    let now = SystemTime::now();
    let authority = authority(now).await;
    let state = Arc::new(Mutex::new(FakeState::default()));
    let (events, _events_rx) = broadcast::channel(64);
    let events_tx = events.clone();
    let (end_tx, end_rx) = watch::channel(());
    #[cfg(feature = "peer")]
    let peer = peer(&authority);
    let link = FakeLink {
        state: Arc::clone(&state),
        events,
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Grant,
        gate: None,
        grant_from: Some(now + 2 * HOUR),
    };
    #[cfg(feature = "peer")]
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    #[cfg(feature = "peer")]
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, handle) = Enroller::new(
        Arc::new(RunKeys { der }),
        Some(HOUR),
        vec![authority.root.clone()],
        None,
        Vec::new(),
        inbox(),
        SystemTime::now,
        #[cfg(feature = "peer")]
        peer,
        #[cfg(feature = "peer")]
        hotspot_tx,
        #[cfg(feature = "peer")]
        bluetooth_tx,
    );
    let mut decisions = handle.watch_enrolment();
    let connection = ConnectionNumber::new(state.lock().connection);
    let run = tokio::spawn(run(link, enroller));

    assert_enrolment_decision(&mut decisions, connection, |outcome| {
        matches!(outcome, Ok(super::EnrolmentOutcome::Enrolled))
    })
    .await;
    assert!(
        state
            .lock()
            .emitted
            .contains(&ClientEvent::ClockOutsideWindow { ahead: false }),
        "the grant says the clock is behind"
    );

    events_tx
        .send(ClientEvent::SyncStatus(SyncStatus::Connected))
        .expect("the run listens");
    {
        let decision = tokio::time::timeout(
            HOUR + Duration::from_secs(10),
            decisions.wait_for(|decision| {
                decision.as_ref().is_some_and(|decision| {
                    matches!(&decision.outcome, Ok(super::EnrolmentOutcome::Retained))
                })
            }),
        )
        .await
        .expect("the hourly look completes")
        .expect("the enrolment task stays alive");
        assert_eq!(
            decision.as_ref().expect("a decision").connection,
            connection
        );
    }
    {
        let state = state.lock();
        assert_eq!(state.requests.len(), 1, "no duplicate enrolment");
        assert_eq!(state.stored.len(), 1, "no second certificate is kept");
    }

    let reconnected = {
        let mut state = state.lock();
        state.connection += 1;
        ConnectionNumber::new(state.connection)
    };
    events_tx
        .send(ClientEvent::SyncStatus(SyncStatus::Connected))
        .expect("the run listens");
    assert_enrolment_decision(&mut decisions, reconnected, |outcome| {
        matches!(outcome, Ok(super::EnrolmentOutcome::Enrolled))
    })
    .await;
    assert_eq!(
        state.lock().requests.len(),
        2,
        "the next connection asks again"
    );

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// A device that holds a certificate renews on connect and sends no
/// attestation, since the level is the enrolment's (decision 13).
#[tokio::test]
async fn a_renewal_sends_no_attestation() {
    let (key, der) = attesting_key();
    let now = SystemTime::now();
    let authority = authority(now).await;
    let held = issue_for(
        &authority,
        &key,
        now - 6 * HOUR,
        12 * HOUR,
        CertificateSerial::new([3; 16]).expect("the serial is positive"),
    );
    let old_serial = held.leaf.serial().to_vec();
    let state = Arc::new(Mutex::new(FakeState::default()));
    let (events, _events) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    #[cfg(feature = "peer")]
    let peer = peer(&authority);
    let link = FakeLink {
        state: Arc::clone(&state),
        events,
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Grant,
        gate: None,
        grant_from: None,
    };
    #[cfg(feature = "peer")]
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    #[cfg(feature = "peer")]
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, _handle) = Enroller::new(
        Arc::new(RunKeys { der }),
        Some(HOUR),
        vec![authority.root.clone()],
        Some(held),
        Vec::new(),
        inbox(),
        SystemTime::now,
        #[cfg(feature = "peer")]
        peer,
        #[cfg(feature = "peer")]
        hotspot_tx,
        #[cfg(feature = "peer")]
        bluetooth_tx,
    );
    let run = tokio::spawn(run(link, enroller));

    poll_until(|| state.lock().stored.len() == 1).await;
    {
        let state = state.lock();
        assert_eq!(state.requests.len(), 1, "the connection renews once");
        assert!(
            state.requests[0].is_none(),
            "a renewal carries no attestation"
        );
        assert_ne!(
            state.stored[0].leaf.serial(),
            old_serial.as_slice(),
            "the renewal replaces the certificate"
        );
    }

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// A grant's lists are kept before its certificate is published, so a
/// caller that sees the certificate also finds the lists the handshake
/// handed over, and the peer link starts with them.
#[tokio::test]
async fn a_grant_keeps_its_lists_before_publishing_the_certificate() {
    let (_, der) = attesting_key();
    let now = SystemTime::now();
    let authority = authority(now).await;
    let list = authority
        .issuer
        .sign_list(
            1,
            &[Revoked {
                serial: positive_serial(9).as_bytes().to_vec(),
                at: now,
            }],
            now,
            now + 12 * HOUR,
        )
        .expect("the list signs");
    let gate = Arc::new(tokio::sync::Notify::new());
    let state = Arc::new(Mutex::new(FakeState {
        grant_lists: vec![SignedList {
            list,
            signer: authority.certificate.clone(),
        }],
        list_gate: Some(Arc::clone(&gate)),
        ..FakeState::default()
    }));
    let (events, _events) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    #[cfg(feature = "peer")]
    let peer = peer(&authority);
    let link = FakeLink {
        state: Arc::clone(&state),
        events,
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Grant,
        gate: None,
        grant_from: None,
    };
    #[cfg(feature = "peer")]
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    #[cfg(feature = "peer")]
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, handle) = Enroller::new(
        Arc::new(RunKeys { der }),
        Some(HOUR),
        vec![authority.root.clone()],
        None,
        Vec::new(),
        inbox(),
        SystemTime::now,
        #[cfg(feature = "peer")]
        peer,
        #[cfg(feature = "peer")]
        hotspot_tx,
        #[cfg(feature = "peer")]
        bluetooth_tx,
    );
    let run = tokio::spawn(run(link, enroller));

    poll_until(|| state.lock().list_stores == 1).await;
    assert!(
        handle.certificate().is_none(),
        "the certificate stays unpublished while the grant's list is being kept"
    );
    gate.notify_one();
    poll_until(|| handle.certificate().is_some()).await;
    assert_eq!(state.lock().lists.len(), 1, "the grant's list is kept");

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// A grant whose own lists revoke the certificate it carries revokes the
/// device, and that certificate is never published.
#[tokio::test]
async fn a_grant_listing_its_own_certificate_revokes_the_device_unpublished() {
    let (_, der) = attesting_key();
    let now = SystemTime::now();
    let authority = authority(now).await;
    // The fake link's first grant carries this serial.
    let mut granted = [0x21_u8; 16];
    granted[8..].fill(0);
    let list = authority
        .issuer
        .sign_list(
            1,
            &[Revoked {
                serial: granted.to_vec(),
                at: now,
            }],
            now,
            now + 12 * HOUR,
        )
        .expect("the list signs");
    let gate = Arc::new(tokio::sync::Notify::new());
    let state = Arc::new(Mutex::new(FakeState {
        grant_lists: vec![SignedList {
            list,
            signer: authority.certificate.clone(),
        }],
        list_gate: Some(Arc::clone(&gate)),
        ..FakeState::default()
    }));
    let (events, _events) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    #[cfg(feature = "peer")]
    let peer = peer(&authority);
    let link = FakeLink {
        state: Arc::clone(&state),
        events,
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Grant,
        gate: None,
        grant_from: None,
    };
    #[cfg(feature = "peer")]
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    #[cfg(feature = "peer")]
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, handle) = Enroller::new(
        Arc::new(RunKeys { der }),
        Some(HOUR),
        vec![authority.root.clone()],
        None,
        Vec::new(),
        inbox(),
        SystemTime::now,
        #[cfg(feature = "peer")]
        peer,
        #[cfg(feature = "peer")]
        hotspot_tx,
        #[cfg(feature = "peer")]
        bluetooth_tx,
    );
    let run = tokio::spawn(run(link, enroller));

    poll_until(|| state.lock().list_stores == 1).await;
    assert!(
        handle.certificate().is_none(),
        "the grant stays unpublished while its list is being kept"
    );
    gate.notify_one();
    tokio::time::timeout(std::time::Duration::from_secs(10), handle.revoked())
        .await
        .expect("the task hands the device's wipe to the client");
    assert!(
        handle.certificate().is_none(),
        "the device holds no certificate"
    );
    assert!(
        state.lock().stored.is_empty(),
        "the stored certificate is deleted"
    );

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

#[tokio::test]
async fn a_grant_with_a_revoked_issuer_completes_as_withdrawn() {
    let (_, der) = attesting_key();
    let now = SystemTime::now();
    let authority = authority(now).await;
    let list = authority
        .root_ca
        .sign_list(
            1,
            &[Revoked {
                serial: positive_serial(2).as_bytes().to_vec(),
                at: now,
            }],
            now,
            now + 12 * HOUR,
        )
        .expect("the root list signs");
    let state = Arc::new(Mutex::new(FakeState {
        grant_lists: vec![SignedList {
            list,
            signer: authority.root.clone(),
        }],
        ..FakeState::default()
    }));
    let (events, _events) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    #[cfg(feature = "peer")]
    let peer = peer(&authority);
    let link = FakeLink {
        state: Arc::clone(&state),
        events,
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Grant,
        gate: None,
        grant_from: None,
    };
    #[cfg(feature = "peer")]
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    #[cfg(feature = "peer")]
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, handle) = Enroller::new(
        Arc::new(RunKeys { der }),
        Some(HOUR),
        vec![authority.root],
        None,
        Vec::new(),
        inbox(),
        SystemTime::now,
        #[cfg(feature = "peer")]
        peer,
        #[cfg(feature = "peer")]
        hotspot_tx,
        #[cfg(feature = "peer")]
        bluetooth_tx,
    );
    let mut decisions = handle.watch_enrolment();
    let connection = ConnectionNumber::new(state.lock().connection);
    let run = tokio::spawn(run(link, enroller));
    assert_enrolment_decision(&mut decisions, connection, |outcome| {
        matches!(outcome, Ok(super::EnrolmentOutcome::Withdrawn))
    })
    .await;
    assert!(handle.certificate().is_none());
    assert!(state.lock().stored.is_empty());
    assert_eq!(state.lock().lists.len(), 1);
    end_tx.send(()).expect("the run ends");
    tokio::time::timeout(Duration::from_secs(10), run)
        .await
        .expect("the run stops")
        .expect("the run succeeds");
}

/// A reissue refused as revoked deletes the device's key, says so, and the
/// caller gets the revocation.
#[tokio::test]
async fn a_reissue_refused_as_revoked_deletes_the_key_and_reports_revoked() {
    let (_, der) = attesting_key();
    let authority = authority(SystemTime::now()).await;
    let state = Arc::new(Mutex::new(FakeState::default()));
    let (events, _events) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    #[cfg(feature = "peer")]
    let peer = peer(&authority);
    let link = FakeLink {
        state: Arc::clone(&state),
        events,
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Refused(EnrolRefusal::Revoked),
        gate: None,
        grant_from: None,
    };
    #[cfg(feature = "peer")]
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    #[cfg(feature = "peer")]
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, handle) = Enroller::new(
        Arc::new(RunKeys { der }),
        Some(HOUR),
        vec![authority.root.clone()],
        None,
        Vec::new(),
        inbox(),
        SystemTime::now,
        #[cfg(feature = "peer")]
        peer,
        #[cfg(feature = "peer")]
        hotspot_tx,
        #[cfg(feature = "peer")]
        bluetooth_tx,
    );
    let run = tokio::spawn(run(link, enroller));

    poll_until(|| !state.lock().requests.is_empty()).await;
    let outcome = handle.reissue(HOUR).await;
    assert!(
        matches!(outcome, Err(CertificateError::Revoked)),
        "the caller gets the revocation"
    );
    tokio::time::timeout(std::time::Duration::from_secs(10), handle.revoked())
        .await
        .expect("the task hands the device's wipe to the client");
    assert!(
        state.lock().stored.is_empty(),
        "a revoked device stores nothing"
    );

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// Await and check the automatic enrolment result for one connection.
async fn assert_enrolment_decision(
    decisions: &mut watch::Receiver<Option<super::EnrolmentDecision>>,
    connection: ConnectionNumber,
    matches: impl FnOnce(&Result<super::EnrolmentOutcome, CertificateError>) -> bool,
) {
    let decision = tokio::time::timeout(
        Duration::from_secs(10),
        decisions.wait_for(|decision| {
            decision
                .as_ref()
                .is_some_and(|decision| decision.connection == connection)
        }),
    )
    .await
    .expect("the connection's enrolment decision completes")
    .expect("the enrolment task stays alive");
    let decision = decision.as_ref().expect("a completed decision");
    assert!(matches(&decision.outcome), "{decision:?}");
}

/// Revocation prevents enrolment and key writes until the client is rebuilt.
#[tokio::test]
async fn a_revoked_device_stays_spectator_when_its_pump_says_connected_again() {
    let authority = authority(SystemTime::now()).await;
    let records = Arc::new(Memory::default());
    let record = crate::device_key_record(ALICE);
    let state = Arc::new(Mutex::new(FakeState::default()));
    let (events_tx, _events_rx) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    #[cfg(feature = "peer")]
    let peer = peer(&authority);
    let link = FakeLink {
        state: Arc::clone(&state),
        events: events_tx.clone(),
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Grant,
        gate: None,
        grant_from: None,
    };
    #[cfg(feature = "peer")]
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    #[cfg(feature = "peer")]
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, handle) = Enroller::new(
        Arc::new(StoredKeys {
            records: Arc::clone(&records),
        }),
        Some(HOUR),
        vec![authority.root.clone()],
        None,
        Vec::new(),
        inbox(),
        SystemTime::now,
        #[cfg(feature = "peer")]
        peer,
        #[cfg(feature = "peer")]
        hotspot_tx,
        #[cfg(feature = "peer")]
        bluetooth_tx,
    );
    state
        .lock()
        .script
        .extend([Ask::Grant, Ask::Refused(EnrolRefusal::Revoked), Ask::Grant]);
    let mut decisions = handle.watch_enrolment();
    let initial_connection = ConnectionNumber::new(state.lock().connection);
    let run = tokio::spawn(run(link, enroller));

    assert_enrolment_decision(&mut decisions, initial_connection, |outcome| {
        matches!(outcome, Ok(super::EnrolmentOutcome::Enrolled))
    })
    .await;
    assert_eq!(state.lock().requests.len(), 1);
    assert!(records.0.lock().contains_key(&record));

    let outcome = handle.reissue(HOUR).await;
    assert!(matches!(outcome, Err(CertificateError::Revoked)));
    tokio::time::timeout(Duration::from_secs(10), handle.revoked())
        .await
        .expect("the task hands the device's wipe to the client");
    assert!(!records.0.lock().contains_key(&record));
    assert!(state.lock().stored.is_empty());
    assert!(handle.certificate().is_none());

    let reconnected = {
        let mut state = state.lock();
        state.connection += 1;
        ConnectionNumber::new(state.connection)
    };
    events_tx
        .send(ClientEvent::SyncStatus(SyncStatus::Connected))
        .expect("the run listens");
    assert_enrolment_decision(&mut decisions, reconnected, |outcome| {
        matches!(outcome, Err(CertificateError::Revoked))
    })
    .await;
    {
        let late = handle.watch_enrolment();
        let retained = late.borrow();
        let decision = retained
            .as_ref()
            .expect("late observers retain the decision");
        assert_eq!(decision.connection, reconnected);
        assert!(matches!(&decision.outcome, Err(CertificateError::Revoked)));
    }
    assert_eq!(state.lock().requests.len(), 2);
    assert!(!records.0.lock().contains_key(&record));
    assert!(handle.certificate().is_none());

    let again = handle.reissue(HOUR).await;
    assert!(matches!(again, Err(CertificateError::Revoked)));
    assert_eq!(state.lock().requests.len(), 2);
    assert!(!records.0.lock().contains_key(&record));
    assert!(handle.certificate().is_none());

    end_tx.send(()).expect("the run ends");
    tokio::time::timeout(Duration::from_secs(10), run)
        .await
        .expect("the enrolment task stops")
        .expect("the run ends");
}

/// A reissue refused over the ceiling keeps the ceiling the server named, so
/// the caller can shorten its request.
#[tokio::test]
async fn a_reissue_refused_over_the_ceiling_reports_the_ceiling() {
    let (_, der) = attesting_key();
    let authority = authority(SystemTime::now()).await;
    let state = Arc::new(Mutex::new(FakeState::default()));
    let (events, _events) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    #[cfg(feature = "peer")]
    let peer = peer(&authority);
    let link = FakeLink {
        state: Arc::clone(&state),
        events,
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Refused(EnrolRefusal::OverCeiling { ceiling_secs: 600 }),
        gate: None,
        grant_from: None,
    };
    #[cfg(feature = "peer")]
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    #[cfg(feature = "peer")]
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, handle) = Enroller::new(
        Arc::new(RunKeys { der }),
        Some(HOUR),
        vec![authority.root.clone()],
        None,
        Vec::new(),
        inbox(),
        SystemTime::now,
        #[cfg(feature = "peer")]
        peer,
        #[cfg(feature = "peer")]
        hotspot_tx,
        #[cfg(feature = "peer")]
        bluetooth_tx,
    );
    let run = tokio::spawn(run(link, enroller));

    poll_until(|| state.lock().requests.len() >= 2).await;
    let outcome = handle.reissue(HOUR).await;
    assert!(
        matches!(
            outcome,
            Err(CertificateError::OverCeiling { ceiling })
                if ceiling == Duration::from_secs(600)
        ),
        "the caller gets the ceiling the server named"
    );

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// A reissue refused for any other reason keeps that reason, so the caller
/// knows what to act on.
#[tokio::test]
async fn a_reissue_refused_for_another_reason_reports_that_reason() {
    let (_, der) = attesting_key();
    let authority = authority(SystemTime::now()).await;
    let state = Arc::new(Mutex::new(FakeState::default()));
    let (events, _events) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    #[cfg(feature = "peer")]
    let peer = peer(&authority);
    let link = FakeLink {
        state: Arc::clone(&state),
        events,
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Refused(EnrolRefusal::ChallengeExpired),
        gate: None,
        grant_from: None,
    };
    #[cfg(feature = "peer")]
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    #[cfg(feature = "peer")]
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, handle) = Enroller::new(
        Arc::new(RunKeys { der }),
        Some(HOUR),
        vec![authority.root.clone()],
        None,
        Vec::new(),
        inbox(),
        SystemTime::now,
        #[cfg(feature = "peer")]
        peer,
        #[cfg(feature = "peer")]
        hotspot_tx,
        #[cfg(feature = "peer")]
        bluetooth_tx,
    );
    let run = tokio::spawn(run(link, enroller));

    poll_until(|| !state.lock().requests.is_empty()).await;
    let outcome = handle.reissue(HOUR).await;
    assert!(
        matches!(
            outcome,
            Err(CertificateError::Refused(EnrolRefusal::ChallengeExpired))
        ),
        "the refusal keeps its reason"
    );

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// A reissue the server never answers is offline, so the caller learns there
/// is no server and asks again when there is.
#[tokio::test]
async fn a_reissue_with_no_answer_is_offline() {
    let (_, der) = attesting_key();
    let authority = authority(SystemTime::now()).await;
    let state = Arc::new(Mutex::new(FakeState::default()));
    let (events, _events) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    #[cfg(feature = "peer")]
    let peer = peer(&authority);
    let link = FakeLink {
        state: Arc::clone(&state),
        events,
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Silent,
        gate: None,
        grant_from: None,
    };
    #[cfg(feature = "peer")]
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    #[cfg(feature = "peer")]
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, handle) = Enroller::new(
        Arc::new(RunKeys { der }),
        Some(HOUR),
        vec![authority.root.clone()],
        None,
        Vec::new(),
        inbox(),
        SystemTime::now,
        #[cfg(feature = "peer")]
        peer,
        #[cfg(feature = "peer")]
        hotspot_tx,
        #[cfg(feature = "peer")]
        bluetooth_tx,
    );
    let run = tokio::spawn(run(link, enroller));

    poll_until(|| !state.lock().requests.is_empty()).await;
    let outcome = handle.reissue(HOUR).await;
    assert!(
        matches!(outcome, Err(CertificateError::Offline)),
        "no answer reads as no server"
    );
    assert_eq!(
        state.lock().requests.len(),
        2,
        "the request went out once per enrolment"
    );

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// A reissue lost on the wire is offline, the same read as a server that
/// never answers.
#[tokio::test]
async fn a_reissue_lost_on_the_wire_is_offline() {
    let (_, der) = attesting_key();
    let authority = authority(SystemTime::now()).await;
    let state = Arc::new(Mutex::new(FakeState::default()));
    let (events, _events) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    #[cfg(feature = "peer")]
    let peer = peer(&authority);
    let link = FakeLink {
        state: Arc::clone(&state),
        events,
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Lost,
        gate: None,
        grant_from: None,
    };
    #[cfg(feature = "peer")]
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    #[cfg(feature = "peer")]
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, handle) = Enroller::new(
        Arc::new(RunKeys { der }),
        Some(HOUR),
        vec![authority.root.clone()],
        None,
        Vec::new(),
        inbox(),
        SystemTime::now,
        #[cfg(feature = "peer")]
        peer,
        #[cfg(feature = "peer")]
        hotspot_tx,
        #[cfg(feature = "peer")]
        bluetooth_tx,
    );
    let run = tokio::spawn(run(link, enroller));

    let outcome = tokio::time::timeout(Duration::from_secs(10), handle.reissue(HOUR))
        .await
        .expect("the offline reissue finishes");
    assert!(
        matches!(outcome, Err(CertificateError::Offline)),
        "a lost message reads as no server"
    );
    assert!(
        state.lock().requests.is_empty(),
        "nothing reached the server"
    );
    assert!(matches!(
        handle
            .watch_enrolment()
            .borrow()
            .as_ref()
            .expect("automatic decision")
            .outcome,
        Err(CertificateError::Offline)
    ));

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

#[tokio::test]
async fn a_connection_lost_before_enrolment_publishes_no_decision() {
    let (_, der) = attesting_key();
    let authority = authority(SystemTime::now()).await;
    let state = Arc::new(Mutex::new(FakeState {
        detached: true,
        connections: VecDeque::from([Some(ConnectionNumber::new(0))]),
        ..FakeState::default()
    }));
    let (events, _events) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    #[cfg(feature = "peer")]
    let peer = peer(&authority);
    let link = FakeLink {
        state: Arc::clone(&state),
        events,
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Lost,
        gate: None,
        grant_from: None,
    };
    #[cfg(feature = "peer")]
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    #[cfg(feature = "peer")]
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, handle) = Enroller::new(
        Arc::new(RunKeys { der }),
        Some(HOUR),
        vec![authority.root],
        None,
        Vec::new(),
        inbox(),
        SystemTime::now,
        #[cfg(feature = "peer")]
        peer,
        #[cfg(feature = "peer")]
        hotspot_tx,
        #[cfg(feature = "peer")]
        bluetooth_tx,
    );
    let run = tokio::spawn(run(link, enroller));
    let outcome = tokio::time::timeout(Duration::from_secs(10), handle.reissue(HOUR))
        .await
        .expect("the offline reissue finishes after the automatic decision");
    assert!(matches!(outcome, Err(CertificateError::Offline)));
    assert!(handle.watch_enrolment().borrow().is_none());
    assert!(handle.certificate().is_none());
    assert!(state.lock().stored.is_empty());
    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// A reissue the transport reports as a protocol violation keeps its device
/// kind, so the caller acts on the device and not the server.
#[tokio::test]
async fn a_reissue_violating_the_protocol_is_a_device_error() {
    let (_, der) = attesting_key();
    let authority = authority(SystemTime::now()).await;
    let state = Arc::new(Mutex::new(FakeState::default()));
    let (events, _events) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    #[cfg(feature = "peer")]
    let peer = peer(&authority);
    let link = FakeLink {
        state: Arc::clone(&state),
        events,
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Violated,
        gate: None,
        grant_from: None,
    };
    #[cfg(feature = "peer")]
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    #[cfg(feature = "peer")]
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, handle) = Enroller::new(
        Arc::new(RunKeys { der }),
        Some(HOUR),
        vec![authority.root.clone()],
        None,
        Vec::new(),
        inbox(),
        SystemTime::now,
        #[cfg(feature = "peer")]
        peer,
        #[cfg(feature = "peer")]
        hotspot_tx,
        #[cfg(feature = "peer")]
        bluetooth_tx,
    );
    let run = tokio::spawn(run(link, enroller));

    let outcome = handle.reissue(HOUR).await;
    assert!(
        matches!(
            outcome,
            Err(CertificateError::Device(ClientError::Protocol(_)))
        ),
        "a device failure keeps its device kind"
    );

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// A loopback port the discovery's mDNS daemon binds, free at the probe.
#[cfg(feature = "peer")]
fn fresh_mdns_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .expect("the loopback binds")
        .local_addr()
        .expect("the bound address")
        .port()
}

/// A peer node the run drives, on the suite's root and a loopback port (R76),
/// whose discovery autolinks `autolink` on the mDNS `port`.
#[cfg(feature = "peer")]
fn peer_with(authority: &Authority, autolink: bool, port: u16) -> Peer {
    let (tx, rx) = mpsc::unbounded_channel();
    let node = connetto_peer::Node::new(
        connetto_peer::Trust {
            roots: vec![authority.root.clone()],
            accepted: AttestationLevel::ALL.to_vec(),
        },
        Arc::new(connetto_peer::SystemClock),
        tx,
    )
    .expect("the roots hold keys");
    let (discovery_events, discovery_events_rx) = mpsc::unbounded_channel();
    Peer {
        node: node.clone(),
        discovery: connetto_peer::Discovery::new(node, autolink, discovery_events)
            .with_mdns_port(port)
            .loopback_only(),
        listen: "127.0.0.1:0".parse().expect("a loopback address"),
        events: rx,
        discovery_events: discovery_events_rx,
        #[cfg(all(feature = "peer", target_os = "android"))]
        java: None,
    }
}

/// A peer node the run drives, on the suite's root and a loopback port (R76).
#[cfg(feature = "peer")]
fn peer(authority: &Authority) -> Peer {
    peer_with(authority, true, fresh_mdns_port())
}

/// A second node holding its own identity under the same root, served on a
/// loopback port, to link against the task's node (R76).
#[cfg(feature = "peer")]
fn far_peer(
    authority: &Authority,
    serial: CertificateSerial,
) -> (
    connetto_peer::Node,
    tokio::sync::mpsc::UnboundedReceiver<connetto_peer::PeerEvent>,
) {
    let (key, _der) = attesting_key();
    let held = issue_for(authority, &key, whole_second(), 12 * HOUR, serial);
    let (tx, rx) = mpsc::unbounded_channel();
    let node = connetto_peer::Node::new(
        connetto_peer::Trust {
            roots: vec![authority.root.clone()],
            accepted: AttestationLevel::ALL.to_vec(),
        },
        Arc::new(connetto_peer::SystemClock),
        tx,
    )
    .expect("the roots hold keys");
    let key: Arc<dyn DeviceKey> = Arc::new(key);
    node.serve(
        std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
        connetto_peer::Identity {
            certificate: held.certificate,
            issuer: held.issuer,
            key,
        },
    )
    .expect("the far node serves");
    (node, rx)
}

/// The close reasons a far node reports for its links, drained for `bound`.
#[cfg(feature = "peer")]
async fn far_closes(
    rx: &mut tokio::sync::mpsc::UnboundedReceiver<connetto_peer::PeerEvent>,
    bound: Duration,
) -> Vec<connetto_peer::CloseReason> {
    let until = Instant::now() + bound;
    let mut reasons = Vec::new();
    loop {
        let remaining = until.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        // The drain waits out the whole bound, so a close that arrives
        // after a long gap still lands.
        let Ok(Some(event)) = tokio::time::timeout(remaining, rx.recv()).await else {
            // The bound ran out or the sender dropped, so nothing else is
            // in time.
            break;
        };
        if let connetto_peer::PeerEvent::Unlinked { reason, .. } = event {
            reasons.push(reason);
        }
    }
    reasons
}

/// The far drain runs for the whole bound, so a close that arrives after a
/// long gap still lands.
#[cfg(feature = "peer")]
#[tokio::test]
async fn far_closes_drains_for_the_whole_bound() {
    use connetto_core::device_cert::{DeploymentId, DeviceIdentity, KeyId};
    let (tx, mut rx) = mpsc::unbounded_channel();
    let peer = DeviceIdentity::new(
        DeploymentId::from_uuid(uuid::Uuid::from_u128(1)),
        connetto_test_harness::ids::user("peer"),
        KeyId::from_bytes([1; 32]),
    );
    let late = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let _ = tx.send(connetto_peer::PeerEvent::Unlinked {
            peer,
            reason: connetto_peer::CloseReason::Closed,
        });
    });
    let reasons = far_closes(&mut rx, Duration::from_secs(3)).await;
    late.await.expect("the sender ends");
    assert_eq!(reasons, [connetto_peer::CloseReason::Closed]);
}

/// The open of a fresh device serves the peer listener (R76 proof 1).
#[cfg(feature = "peer")]
#[tokio::test]
async fn a_fresh_device_serves_its_peer_listener_at_open() {
    for cancel in [false, true] {
        let (key, der) = attesting_key();
        let now = whole_second();
        let authority = authority(now).await;
        let held = issue_for(&authority, &key, now, 12 * HOUR, positive_serial(5));
        let state = Arc::new(Mutex::new(FakeState::default()));
        let (events, _events) = broadcast::channel(64);
        let (end_tx, end_rx) = watch::channel(());
        let peer = peer(&authority);
        let link = FakeLink {
            state: Arc::clone(&state),
            events,
            end: end_rx,
            issuer: Arc::new(authority.issuer),
            certificate: authority.certificate,
            ask: Ask::Lost,
            gate: None,
            grant_from: None,
        };
        let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
        let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
        let (enroller, handle) = Enroller::new(
            Arc::new(RunKeys { der }),
            Some(HOUR),
            vec![authority.root.clone()],
            Some(held),
            Vec::new(),
            inbox(),
            SystemTime::now,
            peer,
            hotspot_tx,
            bluetooth_tx,
        );
        let run = tokio::spawn(run(link, enroller));
        poll_until(|| handle.peer_address().is_some()).await;

        if cancel {
            run.abort();
            assert!(
                run.await
                    .expect_err("the task was cancelled")
                    .is_cancelled()
            );
        } else {
            end_tx.send(()).expect("the run ends");
            run.await.expect("the run ends");
        }
        assert!(
            handle.peer_address().is_none(),
            "an ended task retains no listener"
        );
    }
}

/// The refusal of a device past its expiry, which also raises the event
/// (R76 proof 2).
#[cfg(feature = "peer")]
#[tokio::test]
async fn an_expired_device_refuses_to_link_and_raises_the_event() {
    let (key, der) = attesting_key();
    let now = SystemTime::now();
    let authority = authority(now).await;
    // Past its end plus the tolerance, so the window no longer holds it.
    let held = issue_for(
        &authority,
        &key,
        now - 22 * HOUR,
        12 * HOUR,
        positive_serial(5),
    );
    let state = Arc::new(Mutex::new(FakeState::default()));
    let (events, _events) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    #[cfg(feature = "peer")]
    let peer = peer(&authority);
    let link = FakeLink {
        state: Arc::clone(&state),
        events,
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Lost,
        gate: None,
        grant_from: None,
    };
    #[cfg(feature = "peer")]
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    #[cfg(feature = "peer")]
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, handle) = Enroller::new(
        Arc::new(RunKeys { der }),
        Some(HOUR),
        vec![authority.root.clone()],
        Some(held),
        Vec::new(),
        inbox(),
        SystemTime::now,
        peer,
        #[cfg(feature = "peer")]
        hotspot_tx,
        #[cfg(feature = "peer")]
        bluetooth_tx,
    );
    let run = tokio::spawn(run(link, enroller));

    let err = handle
        .link_peer("127.0.0.1:0".parse().expect("loopback"))
        .await
        .expect_err("the expiry refuses the link");
    assert!(
        matches!(err, PeerError::CertificateExpired),
        "the refusal names the expiry, got {err:?}"
    );
    poll_until(|| {
        state
            .lock()
            .emitted
            .contains(&ClientEvent::CertificateExpired)
    })
    .await;
    assert!(
        handle.peer_address().is_none(),
        "nothing serves an expired identity"
    );

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// The refusal of a device whose clock puts its certificate outside its
/// window (R76 proof 3).
#[cfg(feature = "peer")]
#[tokio::test]
async fn a_clock_off_device_refuses_to_link_outside_its_window() {
    let (key, der) = attesting_key();
    let now = SystemTime::now();
    let authority = authority(now).await;
    // Not yet valid by more than the tolerance, so the local clock is off.
    let held = issue_for(
        &authority,
        &key,
        now + 10 * MINUTE,
        12 * HOUR,
        positive_serial(5),
    );
    let state = Arc::new(Mutex::new(FakeState::default()));
    let (events, _events) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    #[cfg(feature = "peer")]
    let peer = peer(&authority);
    let link = FakeLink {
        state: Arc::clone(&state),
        events,
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Lost,
        gate: None,
        grant_from: None,
    };
    #[cfg(feature = "peer")]
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    #[cfg(feature = "peer")]
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, handle) = Enroller::new(
        Arc::new(RunKeys { der }),
        Some(HOUR),
        vec![authority.root.clone()],
        Some(held),
        Vec::new(),
        inbox(),
        SystemTime::now,
        peer,
        #[cfg(feature = "peer")]
        hotspot_tx,
        #[cfg(feature = "peer")]
        bluetooth_tx,
    );
    let run = tokio::spawn(run(link, enroller));

    let err = handle
        .link_peer("127.0.0.1:0".parse().expect("loopback"))
        .await
        .expect_err("the window refuses the link");
    assert!(
        matches!(err, PeerError::ClockOutsideWindow),
        "the refusal names the window, got {err:?}"
    );
    // The only window event is the task's own, raised once at open.
    poll_until(|| {
        state
            .lock()
            .emitted
            .iter()
            .filter(|event| matches!(event, ClientEvent::ClockOutsideWindow { .. }))
            .count()
            == 1
    })
    .await;
    assert!(
        state
            .lock()
            .emitted
            .iter()
            .all(|event| !matches!(event, ClientEvent::CertificateExpired)),
        "a window refusal is not an expiry"
    );
    assert!(
        handle.peer_address().is_none(),
        "nothing serves a window-out identity"
    );

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// A grant the local clock already puts past `not_after` lands the task in
/// the window refusal, so a dial is refused by the window, not the expiry,
/// and no expiry event joins the task's own (R76 proof 3).
#[cfg(feature = "peer")]
#[tokio::test]
async fn a_grant_past_its_window_refuses_the_dial_as_a_window() {
    let (_, der) = attesting_key();
    let now = SystemTime::now();
    let authority = authority(now).await;
    let state = Arc::new(Mutex::new(FakeState::default()));
    let (events, _events) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    #[cfg(feature = "peer")]
    let peer = peer(&authority);
    // The server just granted it, so a window that does not hold it now says
    // the local clock runs ahead of `not_after`.
    let link = FakeLink {
        state: Arc::clone(&state),
        events,
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Grant,
        gate: None,
        grant_from: Some(now - 13 * HOUR),
    };
    #[cfg(feature = "peer")]
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    #[cfg(feature = "peer")]
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, handle) = Enroller::new(
        Arc::new(RunKeys { der }),
        Some(HOUR),
        vec![authority.root.clone()],
        None,
        Vec::new(),
        inbox(),
        SystemTime::now,
        peer,
        #[cfg(feature = "peer")]
        hotspot_tx,
        #[cfg(feature = "peer")]
        bluetooth_tx,
    );
    let run = tokio::spawn(run(link, enroller));

    poll_until(|| !state.lock().stored.is_empty()).await;
    let err = handle
        .link_peer("127.0.0.1:0".parse().expect("loopback"))
        .await
        .expect_err("the window refuses the dial");
    assert!(
        matches!(err, PeerError::ClockOutsideWindow),
        "the refusal names the window, got {err:?}"
    );
    // The window event is the task's own, raised once at the grant.
    poll_until(|| {
        state
            .lock()
            .emitted
            .iter()
            .any(|event| matches!(event, ClientEvent::ClockOutsideWindow { ahead: true }))
    })
    .await;
    assert!(
        state
            .lock()
            .emitted
            .iter()
            .all(|event| !matches!(event, ClientEvent::CertificateExpired)),
        "a window refusal is not an expiry"
    );
    assert!(
        handle.peer_address().is_none(),
        "nothing serves a window-out identity"
    );

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// A dial by a certified device whose task has yet to serve completes once
/// the listener serves.
#[cfg(feature = "peer")]
#[tokio::test]
async fn a_dial_before_the_listener_serves_links_once_it_does() {
    let (key, der) = attesting_key();
    let now = whole_second();
    let authority = authority(now).await;
    let held = issue_for(&authority, &key, now, 12 * HOUR, positive_serial(5));
    let (events, _events) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    let peer = peer(&authority);
    let (far, _far_events) = far_peer(&authority, positive_serial(9));
    let far_address = far.local_addr().expect("the far node serves");
    let link = FakeLink {
        state: Arc::new(Mutex::new(FakeState::default())),
        events,
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Lost,
        gate: None,
        grant_from: None,
    };
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, handle) = Enroller::new(
        Arc::new(RunKeys { der }),
        Some(HOUR),
        vec![authority.root.clone()],
        Some(held),
        Vec::new(),
        inbox(),
        SystemTime::now,
        peer,
        hotspot_tx,
        bluetooth_tx,
    );
    assert!(
        handle.certificate().is_some(),
        "the stored certificate is published before the task runs"
    );

    // The test runs on one thread, so the dial is polled before the task.
    let run = tokio::spawn(run(link, enroller));
    handle
        .link_peer(far_address)
        .await
        .expect("a certified device links");

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// A certified device that never serves refuses the dial once the wait ends,
/// and at once with its links off.
#[cfg(feature = "peer")]
#[tokio::test(start_paused = true)]
async fn a_dial_by_a_device_that_never_serves_ends_with_the_wait() {
    let (key, _der) = attesting_key();
    let now = whole_second();
    let authority = authority(now).await;
    let held = issue_for(&authority, &key, now, 12 * HOUR, positive_serial(5));
    let (events, _events) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    let peer = peer(&authority);
    let link = FakeLink {
        state: Arc::new(Mutex::new(FakeState::default())),
        events,
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Lost,
        gate: None,
        grant_from: None,
    };
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, handle) = Enroller::new(
        Arc::new(RefusingKeys),
        Some(HOUR),
        vec![authority.root.clone()],
        Some(held),
        Vec::new(),
        inbox(),
        SystemTime::now,
        peer,
        hotspot_tx,
        bluetooth_tx,
    );
    let run = tokio::spawn(run(link, enroller));
    let address = "127.0.0.1:9".parse().expect("loopback");

    let asked = tokio::time::Instant::now();
    let refused = handle.link_peer(address).await;
    assert!(
        matches!(
            refused,
            Err(PeerError::Link(connetto_peer::LinkError::NotServing))
        ),
        "the refusal names the node that does not serve, got {refused:?}"
    );
    assert_eq!(
        asked.elapsed().as_secs(),
        30,
        "the dial waits for the whole bound"
    );

    handle.set_peer_links(false);
    let asked = tokio::time::Instant::now();
    let refused = handle.link_peer(address).await;
    assert!(
        matches!(refused, Err(PeerError::LinksOff)),
        "links off refuse the dial, got {refused:?}"
    );
    assert_eq!(asked.elapsed(), Duration::ZERO, "links off never wait");

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// The refusal of a device that holds no certificate (R76 proof 4).
#[cfg(feature = "peer")]
#[tokio::test]
async fn a_certificate_less_device_refuses_to_link() {
    let (_, der) = attesting_key();
    let authority = authority(SystemTime::now()).await;
    let state = Arc::new(Mutex::new(FakeState::default()));
    let (events, _events) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    #[cfg(feature = "peer")]
    let peer = peer(&authority);
    let link = FakeLink {
        state: Arc::clone(&state),
        events,
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Lost,
        gate: None,
        grant_from: None,
    };
    #[cfg(feature = "peer")]
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    #[cfg(feature = "peer")]
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, handle) = Enroller::new(
        Arc::new(RunKeys { der }),
        Some(HOUR),
        vec![authority.root.clone()],
        None,
        Vec::new(),
        inbox(),
        SystemTime::now,
        peer,
        #[cfg(feature = "peer")]
        hotspot_tx,
        #[cfg(feature = "peer")]
        bluetooth_tx,
    );
    let run = tokio::spawn(run(link, enroller));

    let err = handle
        .link_peer("127.0.0.1:0".parse().expect("loopback"))
        .await
        .expect_err("no certificate refuses the link");
    assert!(
        matches!(err, PeerError::NoIdentity),
        "the refusal names the missing identity, got {err:?}"
    );
    assert!(
        handle.peer_address().is_none(),
        "nothing serves an identity-less device"
    );

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// The look that wakes at the expiry plus the tolerance closes the live peer
/// links and the listener (R76 proof 5).
#[cfg(feature = "peer")]
#[tokio::test]
async fn a_look_at_the_expiry_closes_the_live_peer_links() {
    let (key, der) = attesting_key();
    let now = SystemTime::now();
    let authority = authority(now).await;
    // Within the tolerance of its end, so the window holds the link for a
    // short while, the expiry plus the tolerance landing 30 s after the open.
    let held = issue_for(
        &authority,
        &key,
        now + Duration::from_secs(30) - 7 * MINUTE,
        2 * MINUTE,
        positive_serial(5),
    );
    let task_identity = held.leaf.identity().clone();
    let deadline = held.leaf.not_after() + DEVICE_SKEW;
    let state = Arc::new(Mutex::new(FakeState::default()));
    let (events, _events) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    let peer = peer(&authority);
    let (far, mut far_events) = far_peer(&authority, positive_serial(9));
    let link = FakeLink {
        state: Arc::clone(&state),
        events,
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Lost,
        gate: None,
        grant_from: None,
    };
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, handle) = Enroller::new(
        Arc::new(RunKeys { der }),
        Some(HOUR),
        vec![authority.root.clone()],
        Some(held),
        Vec::new(),
        inbox(),
        SystemTime::now,
        peer,
        hotspot_tx,
        bluetooth_tx,
    );
    let run = tokio::spawn(run(link, enroller));

    // The open serves the aging identity.
    poll_until(|| handle.peer_address().is_some()).await;
    let addr = handle.peer_address().expect("the open bound a listener");
    // A live peer dials it.
    let peer_identity = far.link(addr).await.expect("the link completes");
    assert_eq!(
        peer_identity, task_identity,
        "the link answers the device's identity"
    );
    poll_until(|| {
        state
            .lock()
            .emitted
            .iter()
            .any(|event| matches!(event, ClientEvent::PeerLinked { .. }))
    })
    .await;
    let linked_peer = state
        .lock()
        .emitted
        .iter()
        .find_map(|event| match event {
            ClientEvent::PeerLinked { peer } => Some(peer.clone()),
            _ => None,
        })
        .expect("the link reports its peer");
    let links = handle.linked_peers();
    assert_eq!(
        links.iter().map(|link| &link.peer).collect::<Vec<_>>(),
        [&linked_peer],
        "the device's node reports its live peer"
    );
    assert!(
        links[0]
            .remote
            .is_some_and(|remote| remote.ip().is_loopback()),
        "the live link names its remote address"
    );

    // The look wakes at the expiry plus the tolerance and closes the link. A late
    // wake can make this task and the look ready at once, so the close is polled for.
    tokio::time::sleep(
        deadline
            .duration_since(SystemTime::now())
            .unwrap_or_default(),
    )
    .await;
    poll_until(|| handle.peer_address().is_none()).await;
    let task_reason = state.lock().emitted.iter().find_map(|event| {
        if let ClientEvent::PeerUnlinked { reason, .. } = event {
            Some(*reason)
        } else {
            None
        }
    });
    let far_reasons = far_closes(&mut far_events, Duration::from_secs(3)).await;
    assert!(
        task_reason == Some(connetto_peer::CloseReason::CertificateExpired)
            || far_reasons.contains(&connetto_peer::CloseReason::PeerExpired),
        "one end closed the link with its own deadline reason, task {task_reason:?} far {far_reasons:?}"
    );

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// The wake a held renewal answer takes back closes the live peer links at
/// once when it lands past the window (R76 proof 5).
#[cfg(feature = "peer")]
#[tokio::test]
async fn a_wake_past_the_expiry_closes_the_live_peer_links() {
    let (key, der) = attesting_key();
    let now = SystemTime::now();
    let authority = authority(now).await;
    // The window ends 29 s after the open, within its tolerance, so the link holds a short while.
    let held = issue_for(
        &authority,
        &key,
        now + Duration::from_secs(29) - 7 * MINUTE,
        2 * MINUTE,
        positive_serial(5),
    );
    let task_identity = held.leaf.identity().clone();
    let deadline = held.leaf.not_after() + DEVICE_SKEW;
    let state = Arc::new(Mutex::new(FakeState::default()));
    let (events, _events) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    let peer = peer(&authority);
    let (far, mut far_events) = far_peer(&authority, positive_serial(9));
    let gate = Arc::new(tokio::sync::Notify::new());
    let link = FakeLink {
        state: Arc::clone(&state),
        events,
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Refused(EnrolRefusal::IssuerUnavailable),
        gate: Some(Arc::clone(&gate)),
        grant_from: None,
    };
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, handle) = Enroller::new(
        Arc::new(RunKeys { der }),
        Some(HOUR),
        vec![authority.root.clone()],
        Some(held),
        Vec::new(),
        inbox(),
        SystemTime::now,
        peer,
        hotspot_tx,
        bluetooth_tx,
    );
    let run = tokio::spawn(run(link, enroller));
    // The open is connected, so the renewal answer waits on the gate across the expiry.
    // The open serves the aging identity, and a live peer dials it.
    poll_until(|| handle.peer_address().is_some()).await;
    let addr = handle.peer_address().expect("the open bound a listener");
    let peer_identity = far.link(addr).await.expect("the link completes");
    assert_eq!(
        peer_identity, task_identity,
        "the link answers the device's identity"
    );
    // The node reports the live link while the task stands on the renewal answer.
    poll_until(|| !handle.linked_peers().is_empty()).await;

    tokio::time::sleep(
        (deadline + Duration::from_secs(1))
            .duration_since(SystemTime::now())
            .unwrap_or_default(),
    )
    .await;
    gate.notify_one();

    // The wake the refusal takes back must close the links at once (R76 proof 5).
    poll_until(|| handle.peer_address().is_none()).await;
    let far_reasons = far_closes(&mut far_events, Duration::from_secs(3)).await;
    assert!(
        far_reasons.contains(&connetto_peer::CloseReason::PeerExpired),
        "the far end closed the link at the window's end, got {far_reasons:?}"
    );

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// A renewal granted to an aging device keeps the peer port and the live
/// link, whose deadline the granted chain moves (R76 proof 6).
#[cfg(feature = "peer")]
#[tokio::test]
async fn a_granted_renewal_keeps_the_peer_port_and_the_live_link() {
    let (key, der) = attesting_key();
    let now = SystemTime::now();
    let authority = authority(now).await;
    // Aging with a short window, so the old chain's deadline lands 30 s
    // after the open.
    let held = issue_for(
        &authority,
        &key,
        now + Duration::from_secs(30) - 7 * MINUTE,
        2 * MINUTE,
        positive_serial(5),
    );
    let deadline = held.leaf.not_after() + DEVICE_SKEW;
    let state = Arc::new(Mutex::new(FakeState::default()));
    let (events, _events) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    let gate = Arc::new(tokio::sync::Notify::new());
    #[cfg(feature = "peer")]
    let peer = peer(&authority);
    let (far, mut far_events) = far_peer(&authority, positive_serial(9));
    let link = FakeLink {
        state: Arc::clone(&state),
        events,
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Grant,
        gate: Some(gate.clone()),
        grant_from: None,
    };
    #[cfg(feature = "peer")]
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    #[cfg(feature = "peer")]
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, handle) = Enroller::new(
        Arc::new(RunKeys { der }),
        Some(HOUR),
        vec![authority.root.clone()],
        Some(held),
        Vec::new(),
        inbox(),
        SystemTime::now,
        peer,
        #[cfg(feature = "peer")]
        hotspot_tx,
        #[cfg(feature = "peer")]
        bluetooth_tx,
    );
    let run = tokio::spawn(run(link, enroller));

    poll_until(|| handle.peer_address().is_some()).await;
    let addr = handle.peer_address().expect("the open bound a listener");
    let _ = far.link(addr).await.expect("the link completes");
    // The renewal is open on the gate while the link lives on the old
    // chain's deadline.
    poll_until(|| state.lock().requests.len() == 1).await;
    gate.notify_waiters();
    poll_until(|| state.lock().stored.len() == 1).await;
    poll_until(|| {
        state
            .lock()
            .emitted
            .iter()
            .any(|event| matches!(event, ClientEvent::PeerLinked { .. }))
    })
    .await;

    // Past the old deadline, the link is still live on both ends.
    tokio::time::sleep(
        (deadline + Duration::from_secs(5))
            .duration_since(SystemTime::now())
            .unwrap_or_default(),
    )
    .await;
    {
        let state = state.lock();
        assert!(
            state
                .emitted
                .iter()
                .all(|event| !matches!(event, ClientEvent::PeerUnlinked { .. })),
            "the link outlived the old deadline, so its deadline moved"
        );
    }
    assert_eq!(handle.peer_address(), Some(addr), "the grant kept the port");
    let far_reasons = far_closes(&mut far_events, Duration::from_secs(2)).await;
    assert!(
        far_reasons.is_empty(),
        "the far end kept the link, reasons {far_reasons:?}"
    );

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// The off standing closes the live links with the client's close, refuses
/// the call before a socket, and hands the machine its standing, which the
/// coming back dials again (R77 slice 8).
#[cfg(feature = "peer")]
#[tokio::test]
async fn the_off_standing_refuses_the_call_and_closes_the_live_links() {
    let (key, der) = attesting_key();
    let now = whole_second();
    let authority = authority(now).await;
    let held = issue_for(&authority, &key, now, 12 * HOUR, positive_serial(5));
    let state = Arc::new(Mutex::new(FakeState::default()));
    let (events, _events) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    let peer = peer(&authority);
    let (far, mut far_events) = far_peer(&authority, positive_serial(9));
    let link = FakeLink {
        state: Arc::clone(&state),
        events,
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Lost,
        gate: None,
        grant_from: None,
    };
    let (hotspot_tx, mut hotspot_rx) = mpsc::unbounded_channel();
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, handle) = Enroller::new(
        Arc::new(RunKeys { der }),
        Some(HOUR),
        vec![authority.root.clone()],
        Some(held),
        Vec::new(),
        inbox(),
        SystemTime::now,
        peer,
        hotspot_tx,
        bluetooth_tx,
    );
    let run = tokio::spawn(run(link, enroller));

    poll_until(|| handle.peer_address().is_some()).await;
    let addr = handle.peer_address().expect("the open bound a listener");
    assert!(handle.peer_links_on(), "every start begins with links on");
    // A live peer dials it.
    far.link(addr).await.expect("the link completes");
    poll_until(|| reports_linked(&state)).await;

    // The off standing closes the live link with the client's close and
    // refuses the call before a socket.
    handle.set_peer_links(false);
    assert!(
        !handle.peer_links_on(),
        "the standing reads off as soon as the switch returns"
    );
    poll_until(|| {
        state.lock().emitted.iter().any(|event| {
            matches!(
                event,
                ClientEvent::PeerUnlinked {
                    reason: connetto_peer::CloseReason::Closed,
                    ..
                }
            )
        })
    })
    .await;
    let far_reasons = far_closes(&mut far_events, Duration::from_secs(2)).await;
    assert!(
        far_reasons.contains(&connetto_peer::CloseReason::Closed),
        "the far end sees the client's close, reasons {far_reasons:?}"
    );
    let refused = handle.link_peer(addr).await;
    assert!(
        matches!(refused, Err(crate::PeerError::LinksOff)),
        "the call refuses with the standing's refusal"
    );
    let command = hotspot_rx
        .recv()
        .await
        .expect("the machine's channel stays");
    assert!(
        matches!(command, crate::hotspot::Command::Links { on: false }),
        "the machine takes the off standing"
    );

    // The coming back dials again.
    handle.set_peer_links(true);
    assert!(
        handle.peer_links_on(),
        "the standing reads on as soon as the switch returns"
    );
    far.link(addr).await.expect("the link completes again");
    poll_until(|| {
        state
            .lock()
            .emitted
            .iter()
            .filter(|event| matches!(event, ClientEvent::PeerLinked { .. }))
            .count()
            >= 2
    })
    .await;

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// The off standing survives a renewal's re-serve, refusing on the renewed
/// listener, and the coming back dials again (R77 slice 8).
#[cfg(feature = "peer")]
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the stop, the refused renewal, the grant and the resume run in order on one enrolment"
)]
async fn the_off_standing_survives_a_renewals_re_serve() {
    let (key, der) = attesting_key();
    let now = SystemTime::now();
    let authority = authority(now).await;
    // Aging with a short window, so the look at the expiry plus the
    // tolerance stops the node 30 s after the open.
    let held = issue_for(
        &authority,
        &key,
        now + Duration::from_secs(30) - 7 * MINUTE,
        2 * MINUTE,
        positive_serial(5),
    );
    let deadline = held.leaf.not_after() + DEVICE_SKEW;
    let state = Arc::new(Mutex::new(FakeState::default()));
    // The open's renewal and the deadline's look are refused, so the stop
    // holds, and the next connection's renewal is the re-serve's grant.
    state.lock().script.extend([
        Ask::Refused(EnrolRefusal::IssuerUnavailable),
        Ask::Refused(EnrolRefusal::IssuerUnavailable),
    ]);
    let (events_tx, _events_rx) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    let peer = peer(&authority);
    let (far, mut far_events) = far_peer(&authority, positive_serial(9));
    let link = FakeLink {
        state: Arc::clone(&state),
        events: events_tx.clone(),
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Grant,
        gate: None,
        grant_from: None,
    };
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, handle) = Enroller::new(
        Arc::new(RunKeys { der }),
        Some(HOUR),
        vec![authority.root.clone()],
        Some(held),
        Vec::new(),
        inbox(),
        SystemTime::now,
        peer,
        hotspot_tx,
        bluetooth_tx,
    );
    let run = tokio::spawn(run(link, enroller));

    poll_until(|| handle.peer_address().is_some()).await;
    let addr = handle.peer_address().expect("the open bound a listener");
    far.link(addr).await.expect("the link completes");
    poll_until(|| reports_linked(&state)).await;

    // The off standing, to keep across the stop and the re-serve.
    handle.set_peer_links(false);
    poll_until(|| !handle.peer_links_on()).await;
    poll_until(|| {
        state.lock().emitted.iter().any(|event| {
            matches!(
                event,
                ClientEvent::PeerUnlinked {
                    reason: connetto_peer::CloseReason::Closed,
                    ..
                }
            )
        })
    })
    .await;

    // The look at the expiry plus the tolerance stops the node.
    tokio::time::sleep(
        deadline
            .duration_since(SystemTime::now())
            .unwrap_or_default()
            + Duration::from_secs(1),
    )
    .await;
    poll_until(|| handle.peer_address().is_none()).await;

    // The next connection asks again, and the grant re-serves the same node.
    state.lock().connection += 1;
    events_tx
        .send(ClientEvent::SyncStatus(SyncStatus::Connected))
        .expect("the run listens");
    poll_until(|| !state.lock().stored.is_empty()).await;
    poll_until(|| handle.peer_address().is_some()).await;
    assert!(
        !handle.peer_links_on(),
        "the re-serve keeps the off standing"
    );

    // The renewed listener still refuses, and the call still refuses.
    let fresh = handle
        .peer_address()
        .expect("the re-serve bound a listener");
    far.link(fresh)
        .await
        .expect("the dial registers on its end");
    let far_reasons = far_closes(&mut far_events, Duration::from_secs(3)).await;
    assert!(
        far_reasons.contains(&connetto_peer::CloseReason::Closed),
        "the renewed listener refuses before it registers, reasons {far_reasons:?}"
    );
    let refused = handle.link_peer(fresh).await;
    assert!(
        matches!(refused, Err(crate::PeerError::LinksOff)),
        "the call refuses with the standing's refusal"
    );

    // The coming back dials again on the renewed listener.
    handle.set_peer_links(true);
    poll_until(|| handle.peer_links_on()).await;
    far.link(fresh).await.expect("the link lands");
    poll_until(|| {
        state
            .lock()
            .emitted
            .iter()
            .filter(|event| matches!(event, ClientEvent::PeerLinked { .. }))
            .count()
            >= 2
    })
    .await;

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// Holds back the device key's signature over the messages it names until a
/// test opens it, counting those signatures and failing them as scripted, so
/// an offer's signature stays in flight or fails while the link's own
/// handshakes sign freely (R77).
#[cfg(feature = "peer")]
#[derive(Default)]
struct Gate {
    /// The messages held back, and whether the gate is open.
    held: Mutex<(Vec<Vec<u8>>, bool)>,
    opened: parking_lot::Condvar,
    /// How the next held-back signatures fail, in order, before they sign.
    fates: Mutex<VecDeque<Fate>>,
    /// How many held-back messages were signed.
    signed: core::sync::atomic::AtomicUsize,
}

/// How a held-back signature fails.
#[cfg(feature = "peer")]
#[derive(Clone, Copy)]
enum Fate {
    /// The chip refuses it.
    Refused,
    /// The signing thread panics.
    Panics,
}

#[cfg(feature = "peer")]
impl Gate {
    fn holding(messages: Vec<Vec<u8>>) -> Arc<Self> {
        Arc::new(Self {
            held: Mutex::new((messages, false)),
            ..Self::default()
        })
    }

    /// An open gate whose next signatures over `messages` meet `fates`.
    fn failing(messages: Vec<Vec<u8>>, fates: Vec<Fate>) -> Arc<Self> {
        Arc::new(Self {
            held: Mutex::new((messages, true)),
            fates: Mutex::new(fates.into()),
            ..Self::default()
        })
    }

    fn open(&self) {
        self.held.lock().1 = true;
        self.opened.notify_all();
    }

    /// Wait at a closed gate, then the scripted fate, if any, of a held-back
    /// message.
    fn pass(&self, message: &[u8]) -> Option<Fate> {
        let mut held = self.held.lock();
        if !held.0.iter().any(|gated| gated == message) {
            return None;
        }
        while !held.1 {
            self.opened.wait(&mut held);
        }
        drop(held);
        let fate = self.fates.lock().pop_front();
        if fate.is_none() {
            self.signed
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
        fate
    }

    fn signed(&self) -> usize {
        self.signed.load(core::sync::atomic::Ordering::Relaxed)
    }
}

/// The attesting key behind a [`Gate`].
#[cfg(feature = "peer")]
struct GatedKey {
    inner: AttestingKey,
    gate: Arc<Gate>,
}

#[cfg(feature = "peer")]
impl DeviceKey for GatedKey {
    fn public_point(&self) -> [u8; 65] {
        self.inner.public_point()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, DeviceKeyError> {
        match self.gate.pass(message) {
            None => self.inner.sign(message),
            Some(Fate::Refused) => Err(DeviceKeyError::Platform(Box::new(std::io::Error::other(
                "the chip refused the signature",
            )))),
            Some(Fate::Panics) => panic!("the signing thread fails"),
        }
    }

    fn home(&self) -> KeyHome {
        self.inner.home()
    }

    fn attestation(&self, csr: &[u8]) -> Result<Option<DeviceAttestation>, DeviceKeyError> {
        self.inner.attestation(csr)
    }
}

/// The keys the run opens, the attesting key behind `gate`.
#[cfg(feature = "peer")]
struct GatedKeys {
    der: Vec<u8>,
    gate: Arc<Gate>,
}

#[cfg(feature = "peer")]
impl DeviceKeys for GatedKeys {
    fn open(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<OpenedKey<Box<dyn DeviceKey>>, ClientError>> + Send + '_>>
    {
        let key: Box<dyn DeviceKey> = Box::new(GatedKey {
            inner: AttestingKey::from_pkcs8(&self.der),
            gate: Arc::clone(&self.gate),
        });
        Box::pin(async move {
            Ok(OpenedKey {
                key,
                created: false,
            })
        })
    }

    fn delete(&self) -> Pin<Box<dyn Future<Output = Result<(), ClientError>> + Send + '_>> {
        Box::pin(async { Ok(()) })
    }
}

/// A device writer's offer whose every field moves with `step`.
#[cfg(feature = "peer")]
fn offer_at(step: u8) -> connetto_core::exchange::Offer {
    use connetto_core::exchange::{Frontier, Offer, RetractCause, Retraction};
    Offer {
        builds: vec![(
            connetto_core::Major::new(2).expect("a major"),
            connetto_core::SchemaVersion::from_hash(vec![step; 32]),
        )],
        settled: Some(Frontier {
            seq: u64::from(step),
            head: [step; 32],
        }),
        newest: Some(Frontier {
            seq: u64::from(step) + 1,
            head: [step + 1; 32],
        }),
        retractions: vec![Retraction {
            seq: u64::from(step),
            cause: RetractCause::Conflict,
        }],
    }
}

/// The next offer a far node receives, bounded, after checking that it
/// states `expected` under the device key `spki` of writer `key_id`.
#[cfg(feature = "peer")]
async fn offer_received(
    rx: &mut tokio::sync::mpsc::UnboundedReceiver<connetto_peer::PeerEvent>,
    key_id: [u8; 32],
    expected: &connetto_core::exchange::Offer,
    spki: &[u8],
) {
    let message = loop {
        let event = tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("an offer within the bound")
            .expect("the far node lives");
        if let connetto_peer::PeerEvent::Exchange { message, .. } = event {
            break message;
        }
    };
    let connetto_exchange::Message::Offer(signed) = message else {
        panic!("the first exchange message is the offer, got {message:?}");
    };
    assert_eq!(
        &signed.offer, expected,
        "the offer states the replica's offer"
    );
    assert!(
        connetto_core::chain::verify_offer(spki, &key_id, &signed),
        "the device key signs the offer"
    );
}

/// A device holding `held` under `keys`, its run, the fake link's state, the
/// task's handle and the switch that ends the run, with its peer listener
/// up (R77).
#[cfg(feature = "peer")]
async fn offering_device(
    authority: Authority,
    keys: Arc<dyn DeviceKeys>,
    held: Held,
    offer: Option<connetto_core::exchange::Offer>,
) -> (
    tokio::task::JoinHandle<()>,
    Arc<Mutex<FakeState>>,
    EnrolHandle,
    watch::Sender<()>,
) {
    let state = Arc::new(Mutex::new(FakeState {
        offer,
        ..FakeState::default()
    }));
    let (events, _events) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    let peer = peer(&authority);
    let link = FakeLink {
        state: Arc::clone(&state),
        events,
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Lost,
        gate: None,
        grant_from: None,
    };
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, handle) = Enroller::new(
        keys,
        Some(HOUR),
        vec![authority.root.clone()],
        Some(held),
        Vec::new(),
        inbox(),
        SystemTime::now,
        peer,
        hotspot_tx,
        bluetooth_tx,
    );
    let run = tokio::spawn(run(link, enroller));
    poll_until(|| handle.peer_address().is_some()).await;
    (run, state, handle, end_tx)
}

/// R77 slice 6a: a peer linking gets the device writer's offer signed by the
/// device key, and the next change to the replica's offer reaches it as a
/// fresh signed offer, while a device whose writer offers nothing sends
/// nothing.
#[cfg(feature = "peer")]
#[tokio::test]
async fn a_linked_peer_gets_the_signed_offer_and_a_fresh_one_on_change() {
    let (key, der) = attesting_key();
    let spki = public_key_info(&key);
    let key_id = *connetto_core::device_cert::key_id(&key).as_bytes();
    let now = whole_second();
    let authority = authority(now).await;
    let held = issue_for(&authority, &key, now, 12 * HOUR, positive_serial(5));
    let (far, mut far_events) = far_peer(&authority, positive_serial(9));
    let (run, state, handle, end_tx) = offering_device(
        authority,
        Arc::new(RunKeys { der }),
        held,
        Some(offer_at(1)),
    )
    .await;

    far.link(handle.peer_address().expect("the listener"))
        .await
        .expect("the link completes");
    offer_received(&mut far_events, key_id, &offer_at(1), &spki).await;

    state.lock().offer = Some(offer_at(2));
    handle
        .steering()
        .send(super::Command::OfferChanged)
        .expect("the run steers");
    offer_received(&mut far_events, key_id, &offer_at(2), &spki).await;

    // A retired writer offers nothing, and its return offers again.
    state.lock().offer = None;
    handle
        .steering()
        .send(super::Command::OfferChanged)
        .expect("the run steers");
    let _ = handle.devices().await;
    state.lock().offer = Some(offer_at(3));
    handle
        .steering()
        .send(super::Command::OfferChanged)
        .expect("the run steers");
    offer_received(&mut far_events, key_id, &offer_at(3), &spki).await;

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// The next media message a far node receives, bounded.
#[cfg(feature = "peer")]
async fn media_received(
    rx: &mut tokio::sync::mpsc::UnboundedReceiver<connetto_peer::PeerEvent>,
) -> connetto_exchange::media::Media {
    loop {
        let event = tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("a media message within the bound")
            .expect("the far node lives");
        if let connetto_peer::PeerEvent::Media { message, .. } = event {
            return message;
        }
    }
}

/// The number of `far`'s live link to `device`.
#[cfg(feature = "peer")]
fn far_link(far: &connetto_peer::Node, device: &connetto_core::device_cert::DeviceIdentity) -> u64 {
    far.linked()
        .into_iter()
        .find(|link| &link.peer == device)
        .and_then(|link| link.link)
        .expect("the device is linked")
}

/// The next event a media port hands over, bounded.
#[cfg(feature = "peer")]
async fn port_event(port: &mut crate::media::MediaPort) -> crate::media::MediaEvent {
    tokio::time::timeout(Duration::from_secs(10), port.recv())
        .await
        .expect("an event within the bound")
        .expect("the client lives")
}

/// R79 slice 3: with no media port taken, a linked peer's media request is
/// refused at once rather than left to lapse.
#[cfg(feature = "peer")]
#[tokio::test]
async fn a_media_request_with_no_port_is_refused_at_once() {
    use connetto_exchange::media::Media;

    let (key, der) = attesting_key();
    let now = whole_second();
    let authority = authority(now).await;
    let held = issue_for(&authority, &key, now, 12 * HOUR, positive_serial(5));
    let (far, mut far_events) = far_peer(&authority, positive_serial(9));
    let (run, _state, handle, end_tx) =
        offering_device(authority, Arc::new(RunKeys { der }), held, None).await;

    let device = far
        .link(handle.peer_address().expect("the listener"))
        .await
        .expect("the link completes");
    far.send_media(
        &device,
        far_link(&far, &device),
        Media::Want {
            request_id: 4,
            file_id: [1; 32],
        },
    )
    .await
    .expect("the request queues");
    assert_eq!(
        media_received(&mut far_events).await,
        Media::Refused { request_id: 4 }
    );

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// R79 slice 3: one live port at a time takes the links, the unlinks and the
/// media frames, and answers through the link, and a dropped port hands the
/// requests back to the refusal.
#[cfg(feature = "peer")]
#[tokio::test]
async fn a_media_port_takes_the_links_and_frames_and_answers_through_the_link() {
    use crate::media::MediaEvent;
    use connetto_exchange::media::Media;

    let (key, der) = attesting_key();
    let now = whole_second();
    let authority = authority(now).await;
    let held = issue_for(&authority, &key, now, 12 * HOUR, positive_serial(5));
    let (far, mut far_events) = far_peer(&authority, positive_serial(9));
    let (run, _state, handle, end_tx) =
        offering_device(authority, Arc::new(RunKeys { der }), held, None).await;
    let mut port = handle.media_port().expect("the first port");
    assert!(handle.media_port().is_none(), "one port lives at a time");

    let device = far
        .link(handle.peer_address().expect("the listener"))
        .await
        .expect("the link completes");
    let MediaEvent::Linked {
        peer,
        link,
        bot_list,
    } = port_event(&mut port).await
    else {
        panic!("the link comes first");
    };
    assert_eq!(bot_list.as_deref(), Some(connetto_core::BOT_LIST_WILDCARD));
    assert_eq!(
        port.sender()
            .linked()
            .into_iter()
            .map(|linked| linked.link)
            .collect::<Vec<_>>(),
        vec![link]
    );

    let want = Media::Want {
        request_id: 4,
        file_id: [1; 32],
    };
    far.send_media(&device, far_link(&far, &device), want.clone())
        .await
        .expect("the request queues");
    assert_eq!(
        port_event(&mut port).await,
        MediaEvent::Message {
            peer: peer.clone(),
            link,
            message: want
        }
    );
    port.sender()
        .send(&peer, link, Media::Busy { request_id: 4 })
        .await
        .expect("the answer queues");
    assert_eq!(
        media_received(&mut far_events).await,
        Media::Busy { request_id: 4 }
    );

    drop(port);
    far.send_media(
        &device,
        far_link(&far, &device),
        Media::Want {
            request_id: 5,
            file_id: [1; 32],
        },
    )
    .await
    .expect("the request queues");
    assert_eq!(
        media_received(&mut far_events).await,
        Media::Refused { request_id: 5 }
    );
    let mut again = handle
        .media_port()
        .expect("a port again once the first is gone");

    far.stop(connetto_peer::CloseReason::Closed);
    assert_eq!(port_event(&mut again).await, MediaEvent::Unlinked { peer });

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// R77 slice 6a: changes arriving while the offer's signature is in flight
/// fold into one fresh signature, and the peer gets only the offer stating
/// the replica as it stands.
#[cfg(feature = "peer")]
#[tokio::test]
async fn changes_during_a_signature_fold_into_one_fresh_offer() {
    let (key, der) = attesting_key();
    let spki = public_key_info(&key);
    let key_id = *connetto_core::device_cert::key_id(&key).as_bytes();
    let now = whole_second();
    let authority = authority(now).await;
    let held = issue_for(&authority, &key, now, 12 * HOUR, positive_serial(5));
    let gate = Gate::holding(vec![
        connetto_core::chain::offer_message(&key_id, &offer_at(1)),
        connetto_core::chain::offer_message(&key_id, &offer_at(4)),
    ]);
    let (far, mut far_events) = far_peer(&authority, positive_serial(9));
    let (run, state, handle, end_tx) = offering_device(
        authority,
        Arc::new(GatedKeys {
            der,
            gate: Arc::clone(&gate),
        }),
        held,
        Some(offer_at(1)),
    )
    .await;

    far.link(handle.peer_address().expect("the listener"))
        .await
        .expect("the link completes");
    poll_until(|| state.lock().offer_reads == 1).await;
    for step in 2..=4 {
        state.lock().offer = Some(offer_at(step));
        handle
            .steering()
            .send(super::Command::OfferChanged)
            .expect("the run steers");
    }
    // The run takes its commands in order, so this answer comes after it
    // read every change.
    let _ = handle.devices().await;
    assert_eq!(
        state.lock().offer_reads,
        1,
        "no change drafts again while the signature is in flight"
    );

    gate.open();
    offer_received(&mut far_events, key_id, &offer_at(4), &spki).await;
    assert_eq!(
        (state.lock().offer_reads, gate.signed()),
        (2, 2),
        "the stale signature is followed by exactly one fresh one"
    );

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// R77 slice 6a: a peer linking after the offer was signed gets that offer
/// without a second signature, so one chip operation serves every peer.
#[cfg(feature = "peer")]
#[tokio::test]
async fn a_later_peer_gets_the_signed_offer_without_a_new_signature() {
    let (key, der) = attesting_key();
    let spki = public_key_info(&key);
    let key_id = *connetto_core::device_cert::key_id(&key).as_bytes();
    let now = whole_second();
    let authority = authority(now).await;
    let held = issue_for(&authority, &key, now, 12 * HOUR, positive_serial(5));
    let gate = Gate::failing(
        vec![connetto_core::chain::offer_message(&key_id, &offer_at(1))],
        Vec::new(),
    );
    let (first, mut first_events) = far_peer(&authority, positive_serial(9));
    let (second, mut second_events) = far_peer(&authority, positive_serial(10));
    let (run, _state, handle, end_tx) = offering_device(
        authority,
        Arc::new(GatedKeys {
            der,
            gate: Arc::clone(&gate),
        }),
        held,
        Some(offer_at(1)),
    )
    .await;
    let addr = handle.peer_address().expect("the listener");

    first.link(addr).await.expect("the first link completes");
    offer_received(&mut first_events, key_id, &offer_at(1), &spki).await;
    second.link(addr).await.expect("the second link completes");
    offer_received(&mut second_events, key_id, &offer_at(1), &spki).await;
    assert_eq!(gate.signed(), 1, "one signature served both peers");

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// R77 slice 6a: an offer the replica cannot read, a signature the chip
/// refuses and a signing thread that dies each send nothing, and the next
/// change offers again.
#[cfg(feature = "peer")]
#[tokio::test]
async fn a_failed_read_or_signature_sends_nothing_until_the_next_change() {
    let (key, der) = attesting_key();
    let spki = public_key_info(&key);
    let key_id = *connetto_core::device_cert::key_id(&key).as_bytes();
    let now = whole_second();
    let authority = authority(now).await;
    let held = issue_for(&authority, &key, now, 12 * HOUR, positive_serial(5));
    let gate = Gate::failing(
        vec![connetto_core::chain::offer_message(&key_id, &offer_at(1))],
        vec![Fate::Refused, Fate::Panics],
    );
    let (far, mut far_events) = far_peer(&authority, positive_serial(9));
    let (run, state, handle, end_tx) = offering_device(
        authority,
        Arc::new(GatedKeys {
            der,
            gate: Arc::clone(&gate),
        }),
        held,
        Some(offer_at(1)),
    )
    .await;
    state.lock().offer_fails = true;

    far.link(handle.peer_address().expect("the listener"))
        .await
        .expect("the link completes");
    poll_until(|| state.lock().offer_reads == 1).await;
    state.lock().offer_fails = false;
    // The refused signature, then the dead signing thread, then a signature.
    for reads in 2..=4 {
        handle
            .steering()
            .send(super::Command::OfferChanged)
            .expect("the run steers");
        poll_until(|| state.lock().offer_reads == reads).await;
    }
    offer_received(&mut far_events, key_id, &offer_at(1), &spki).await;
    assert_eq!(gate.signed(), 1, "only the last attempt signed");

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// R77 state table, own device writer retired: a retired writer reads no
/// offer and signs nothing, whatever changes after.
#[cfg(feature = "peer")]
#[tokio::test]
async fn a_retired_writer_stops_offering() {
    let (key, der) = attesting_key();
    let spki = public_key_info(&key);
    let key_id = *connetto_core::device_cert::key_id(&key).as_bytes();
    let now = whole_second();
    let authority = authority(now).await;
    let held = issue_for(&authority, &key, now, 12 * HOUR, positive_serial(5));
    let (far, mut far_events) = far_peer(&authority, positive_serial(9));
    let (run, state, handle, end_tx) = offering_device(
        authority,
        Arc::new(RunKeys { der }),
        held,
        Some(offer_at(1)),
    )
    .await;
    far.link(handle.peer_address().expect("the listener"))
        .await
        .expect("the link completes");
    offer_received(&mut far_events, key_id, &offer_at(1), &spki).await;

    let steering = handle.steering();
    steering
        .send(super::Command::WriterRetired)
        .expect("the run steers");
    state.lock().offer = Some(offer_at(2));
    steering
        .send(super::Command::OfferChanged)
        .expect("the run steers");
    // The run takes its commands in order, so this answer comes after both.
    let _ = handle.devices().await;
    assert_eq!(
        state.lock().offer_reads,
        1,
        "nothing was read after the retirement"
    );

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// A peer-received list that revokes this device's own serial ends in
/// `ClientEvent::DeviceRevoked` with every peer link closed (R76 proof 7).
#[cfg(feature = "peer")]
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the two far links and the kept list are one scenario, in the order the revocation crosses them"
)]
async fn a_peer_list_revoking_the_own_serial_revokes_the_device() {
    let (key, der) = attesting_key();
    let now = SystemTime::now();
    let authority = authority(now).await;
    let held = issue_for(&authority, &key, now, 12 * HOUR, positive_serial(5));
    let own_serial = held.leaf.serial().to_vec();
    // The list revoking the device's own serial, signed before the fake
    // link takes the issuer.
    let list = authority
        .issuer
        .sign_list(
            1,
            &[Revoked {
                serial: own_serial.clone(),
                at: now,
            }],
            now,
            now + 12 * HOUR,
        )
        .expect("the list signs");
    let signer = authority.certificate.clone();
    let state = Arc::new(Mutex::new(FakeState::default()));
    let (events, _events) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    #[cfg(feature = "peer")]
    let peer = peer(&authority);
    let (keeper, mut keeper_events) = far_peer(&authority, positive_serial(9));
    let (other, mut other_events) = far_peer(&authority, positive_serial(10));
    let link = FakeLink {
        state: Arc::clone(&state),
        events,
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Lost,
        gate: None,
        grant_from: None,
    };
    #[cfg(feature = "peer")]
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    #[cfg(feature = "peer")]
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, handle) = Enroller::new(
        Arc::new(RunKeys { der }),
        Some(HOUR),
        vec![authority.root.clone()],
        Some(held),
        Vec::new(),
        inbox(),
        SystemTime::now,
        peer,
        #[cfg(feature = "peer")]
        hotspot_tx,
        #[cfg(feature = "peer")]
        bluetooth_tx,
    );
    let run = tokio::spawn(run(link, enroller));

    poll_until(|| handle.peer_address().is_some()).await;
    let addr = handle.peer_address().expect("the open bound a listener");
    let _ = keeper.link(addr).await.expect("the first link");
    let _ = other.link(addr).await.expect("the second link");
    poll_until(|| {
        state
            .lock()
            .emitted
            .iter()
            .filter(|event| matches!(event, ClientEvent::PeerLinked { .. }))
            .count()
            == 2
    })
    .await;

    // The list-keeping peer keeps the list revoking the device's own serial.
    keeper.keep_list(list, signer);

    tokio::time::timeout(std::time::Duration::from_secs(10), handle.revoked())
        .await
        .expect("the task hands the device's wipe to the client");
    poll_until(|| {
        state
            .lock()
            .emitted
            .iter()
            .filter(|event| matches!(event, ClientEvent::PeerUnlinked { .. }))
            .count()
            == 2
    })
    .await;
    assert!(handle.peer_address().is_none(), "the listener closed");
    {
        let state = state.lock();
        let task_reasons = state
            .emitted
            .iter()
            .filter_map(|event| {
                if let ClientEvent::PeerUnlinked { reason, .. } = event {
                    Some(*reason)
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        assert!(
            task_reasons.contains(&connetto_peer::CloseReason::Revoked),
            "the device's own close names the revocation, reasons {task_reasons:?}"
        );
    }
    // The list-keeping peer closed the link with its own reason.
    let keeper_reasons = far_closes(&mut keeper_events, Duration::from_secs(3)).await;
    assert!(
        keeper_reasons.contains(&connetto_peer::CloseReason::PeerRevoked),
        "the list-keeping peer names its revocation, reasons {keeper_reasons:?}"
    );
    // The other link went as the device's own stop says, and its end
    // sees the close as the device's.
    let other_reasons = far_closes(&mut other_events, Duration::from_secs(3)).await;
    assert_eq!(
        other_reasons,
        vec![connetto_peer::CloseReason::Closed],
        "the other end sees the close as the device's"
    );

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// A peer-received list the device already keeps changes nothing (R76
/// proof 8).
#[cfg(feature = "peer")]
#[tokio::test]
async fn a_stale_peer_list_changes_nothing() {
    let (key, der) = attesting_key();
    let now = SystemTime::now();
    let authority = authority(now).await;
    let held = issue_for(&authority, &key, now, 12 * HOUR, positive_serial(5));
    // A list from the test issuer, numbering one and naming a serial that
    // is not the device's own.
    let list = authority
        .issuer
        .sign_list(
            1,
            &[Revoked {
                serial: vec![8; 16],
                at: now,
            }],
            now,
            now + 12 * HOUR,
        )
        .expect("the list signs");
    let signer = authority.certificate.clone();
    let signer_key =
        connetto_core::device_cert::certificate_key_id(&signer).expect("the issuer's key");
    let kept = KeptList {
        signer_key: signer_key.as_bytes().to_vec(),
        number: 1,
        list: list.clone(),
        signer: signer.clone(),
    };
    let state = Arc::new(Mutex::new(FakeState::default()));
    let (events, _events) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    #[cfg(feature = "peer")]
    let peer = peer(&authority);
    let (far, _far_events) = far_peer(&authority, positive_serial(9));
    let link = FakeLink {
        state: Arc::clone(&state),
        events,
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Lost,
        gate: None,
        grant_from: None,
    };
    #[cfg(feature = "peer")]
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    #[cfg(feature = "peer")]
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, handle) = Enroller::new(
        Arc::new(RunKeys { der }),
        Some(HOUR),
        vec![authority.root.clone()],
        Some(held),
        vec![kept],
        inbox(),
        SystemTime::now,
        peer,
        #[cfg(feature = "peer")]
        hotspot_tx,
        #[cfg(feature = "peer")]
        bluetooth_tx,
    );
    let run = tokio::spawn(run(link, enroller));

    poll_until(|| handle.peer_address().is_some()).await;
    let addr = handle.peer_address().expect("the open bound a listener");
    let _ = far.link(addr).await.expect("the link completes");
    poll_until(|| {
        state
            .lock()
            .emitted
            .iter()
            .any(|event| matches!(event, ClientEvent::PeerLinked { .. }))
    })
    .await;

    // The far keeps the very list the device already holds.
    far.keep_list(list, signer);
    tokio::time::sleep(Duration::from_secs(2)).await;
    {
        let state = state.lock();
        assert!(state.lists.is_empty(), "the kept list is not re-stored");
        assert!(
            state
                .emitted
                .iter()
                .all(|event| !matches!(event, ClientEvent::PeerUnlinked { .. })),
            "no close for a stale list"
        );
    }
    assert!(handle.peer_address().is_some(), "the listener stays");

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// Whether `state` has reported the instance `fingerprint` found (R76).
#[cfg(feature = "peer")]
fn reports_found(state: &Arc<Mutex<FakeState>>, fingerprint: connetto_peer::Fingerprint) -> bool {
    state.lock().emitted.iter().any(|event| {
        matches!(
            event,
            ClientEvent::PeerFound {
                fingerprint: found,
                ..
            } if *found == fingerprint
        )
    })
}

/// Whether `state` has reported a peer link (R76).
#[cfg(feature = "peer")]
fn reports_linked(state: &Arc<Mutex<FakeState>>) -> bool {
    state
        .lock()
        .emitted
        .iter()
        .any(|event| matches!(event, ClientEvent::PeerLinked { .. }))
}

/// Two clients on loopback discover each other through mDNS and autolink with
/// no `link_peer` call, each reporting the other found (R76 proof 4).
#[cfg(feature = "peer")]
#[tokio::test]
async fn two_clients_discover_each_other_and_autolink() {
    if !loopback_multicast() {
        eprintln!("the host will not multicast on the loopback, so the discovery proof skips");
        return;
    }
    eprintln!("R76-PROOF-RAN two_clients_discover_each_other_and_autolink");
    let (key_a, der_a) = attesting_key();
    let (key_b, der_b) = attesting_key();
    let now = whole_second();
    let authority = authority(now).await;
    let held_a = issue_for(&authority, &key_a, now, 12 * HOUR, positive_serial(5));
    let held_b = issue_for(&authority, &key_b, now, 12 * HOUR, positive_serial(6));
    let fp_a = connetto_peer::Fingerprint::of(&held_a.certificate);
    let fp_b = connetto_peer::Fingerprint::of(&held_b.certificate);
    let port = fresh_mdns_port();
    let peer_a = peer_with(&authority, true, port);
    let peer_b = peer_with(&authority, true, port);
    let issuer = Arc::new(authority.issuer);
    let state_a = Arc::new(Mutex::new(FakeState::default()));
    let (events_a, _events_a) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    let state_b = Arc::new(Mutex::new(FakeState::default()));
    let (events_b, _events_b) = broadcast::channel(64);
    let (fin_tx, fin_rx) = watch::channel(());
    let link_a = FakeLink {
        state: Arc::clone(&state_a),
        events: events_a,
        end: end_rx,
        issuer: Arc::clone(&issuer),
        certificate: authority.certificate.clone(),
        ask: Ask::Lost,
        gate: None,
        grant_from: None,
    };
    let link_b = FakeLink {
        state: Arc::clone(&state_b),
        events: events_b,
        end: fin_rx,
        issuer: Arc::clone(&issuer),
        certificate: authority.certificate,
        ask: Ask::Lost,
        gate: None,
        grant_from: None,
    };
    #[cfg(feature = "peer")]
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    #[cfg(feature = "peer")]
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller_a, _handle_a) = Enroller::new(
        Arc::new(RunKeys { der: der_a }),
        Some(HOUR),
        vec![authority.root.clone()],
        Some(held_a),
        Vec::new(),
        inbox(),
        SystemTime::now,
        peer_a,
        #[cfg(feature = "peer")]
        hotspot_tx,
        #[cfg(feature = "peer")]
        bluetooth_tx,
    );
    #[cfg(feature = "peer")]
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    #[cfg(feature = "peer")]
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller_b, _handle_b) = Enroller::new(
        Arc::new(RunKeys { der: der_b }),
        Some(HOUR),
        vec![authority.root.clone()],
        Some(held_b),
        Vec::new(),
        inbox(),
        SystemTime::now,
        peer_b,
        #[cfg(feature = "peer")]
        hotspot_tx,
        #[cfg(feature = "peer")]
        bluetooth_tx,
    );
    let run_a = tokio::spawn(run(link_a, enroller_a));
    let run_b = tokio::spawn(run(link_b, enroller_b));

    poll_until(|| reports_found(&state_a, fp_b)).await;
    poll_until(|| reports_found(&state_b, fp_a)).await;
    poll_until(|| reports_linked(&state_a)).await;
    poll_until(|| reports_linked(&state_b)).await;

    end_tx.send(()).expect("the run ends");
    fin_tx.send(()).expect("the run ends");
    run_a.await.expect("the run ends");
    run_b.await.expect("the run ends");
}

/// Two clients on loopback with autolink off report each other found and link
/// only the one that calls `link_peer` (R76 proof 4).
#[cfg(feature = "peer")]
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the two reports and the call's one link are one scenario, in the order discovery crosses them"
)]
async fn clients_without_autolink_report_and_link_only_on_the_call() {
    if !loopback_multicast() {
        eprintln!("the host will not multicast on the loopback, so the discovery proof skips");
        return;
    }
    eprintln!("R76-PROOF-RAN clients_without_autolink_report_and_link_only_on_the_call");
    let (key_a, der_a) = attesting_key();
    let (key_b, der_b) = attesting_key();
    let now = whole_second();
    let authority = authority(now).await;
    let held_a = issue_for(&authority, &key_a, now, 12 * HOUR, positive_serial(5));
    let held_b = issue_for(&authority, &key_b, now, 12 * HOUR, positive_serial(6));
    let fp_a = connetto_peer::Fingerprint::of(&held_a.certificate);
    let fp_b = connetto_peer::Fingerprint::of(&held_b.certificate);
    let port = fresh_mdns_port();
    let peer_a = peer_with(&authority, false, port);
    let peer_b = peer_with(&authority, false, port);
    let issuer = Arc::new(authority.issuer);
    let state_a = Arc::new(Mutex::new(FakeState::default()));
    let (events_a, _events_a) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    let state_b = Arc::new(Mutex::new(FakeState::default()));
    let (events_b, _events_b) = broadcast::channel(64);
    let (fin_tx, fin_rx) = watch::channel(());
    let link_a = FakeLink {
        state: Arc::clone(&state_a),
        events: events_a,
        end: end_rx,
        issuer: Arc::clone(&issuer),
        certificate: authority.certificate.clone(),
        ask: Ask::Lost,
        gate: None,
        grant_from: None,
    };
    let link_b = FakeLink {
        state: Arc::clone(&state_b),
        events: events_b,
        end: fin_rx,
        issuer: Arc::clone(&issuer),
        certificate: authority.certificate,
        ask: Ask::Lost,
        gate: None,
        grant_from: None,
    };
    #[cfg(feature = "peer")]
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    #[cfg(feature = "peer")]
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller_a, handle_a) = Enroller::new(
        Arc::new(RunKeys { der: der_a }),
        Some(HOUR),
        vec![authority.root.clone()],
        Some(held_a),
        Vec::new(),
        inbox(),
        SystemTime::now,
        peer_a,
        #[cfg(feature = "peer")]
        hotspot_tx,
        #[cfg(feature = "peer")]
        bluetooth_tx,
    );
    #[cfg(feature = "peer")]
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    #[cfg(feature = "peer")]
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller_b, _handle_b) = Enroller::new(
        Arc::new(RunKeys { der: der_b }),
        Some(HOUR),
        vec![authority.root.clone()],
        Some(held_b),
        Vec::new(),
        inbox(),
        SystemTime::now,
        peer_b,
        #[cfg(feature = "peer")]
        hotspot_tx,
        #[cfg(feature = "peer")]
        bluetooth_tx,
    );
    let run_a = tokio::spawn(run(link_a, enroller_a));
    let run_b = tokio::spawn(run(link_b, enroller_b));

    poll_until(|| reports_found(&state_a, fp_b)).await;
    poll_until(|| reports_found(&state_b, fp_a)).await;
    // Seconds past the find, and nothing dials itself.
    tokio::time::sleep(Duration::from_secs(3)).await;
    {
        let (a, b) = (state_a.lock(), state_b.lock());
        assert!(
            a.emitted
                .iter()
                .all(|event| !matches!(event, ClientEvent::PeerLinked { .. })),
            "autolink off dials nothing"
        );
        assert!(
            b.emitted
                .iter()
                .all(|event| !matches!(event, ClientEvent::PeerLinked { .. })),
            "autolink off dials nothing"
        );
    }
    let address = state_a
        .lock()
        .emitted
        .iter()
        .find_map(|event| match event {
            ClientEvent::PeerFound {
                address,
                fingerprint,
            } if *fingerprint == fp_b => Some(*address),
            _ => None,
        })
        .expect("the found report carries the other's address");
    handle_a.link_peer(address).await.expect("the call links");
    poll_until(|| reports_linked(&state_a)).await;
    poll_until(|| reports_linked(&state_b)).await;

    end_tx.send(()).expect("the run ends");
    fin_tx.send(()).expect("the run ends");
    run_a.await.expect("the run ends");
    run_b.await.expect("the run ends");
}

/// A device key that will not open, for the refusal paths the task and the
/// handle report (R76 slice 5a).
struct RefusingKeys;

impl DeviceKeys for RefusingKeys {
    fn open(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<OpenedKey<Box<dyn DeviceKey>>, ClientError>> + Send + '_>>
    {
        Box::pin(async { Err(ClientError::Transport("the key will not open".into())) })
    }

    fn delete(&self) -> Pin<Box<dyn Future<Output = Result<(), ClientError>> + Send + '_>> {
        Box::pin(async { Ok(()) })
    }
}

/// A handle beside the machines' command channels, for the handle's hotspot
/// and Bluetooth calls (R76 slice 5a). The task runs no machines here, so a
/// test answers the commands itself.
#[cfg(feature = "peer")]
async fn handle_with_machines() -> (
    EnrolHandle,
    mpsc::UnboundedReceiver<crate::hotspot::Command>,
    mpsc::UnboundedReceiver<crate::bluetooth::Command>,
) {
    let authority = authority(whole_second()).await;
    let (hotspot_tx, hotspot_rx) = mpsc::unbounded_channel();
    let (bluetooth_tx, bluetooth_rx) = mpsc::unbounded_channel();
    let (_, handle) = Enroller::new(
        Arc::new(RefusingKeys),
        None,
        vec![authority.root.clone()],
        None,
        Vec::new(),
        inbox(),
        SystemTime::now,
        peer(&authority),
        hotspot_tx,
        bluetooth_tx,
    );
    (handle, hotspot_rx, bluetooth_rx)
}

/// The hotspot's call answers from the machine's answer, and a machine that
/// drops the reply fails the call within its bound (R76).
#[cfg(feature = "peer")]
#[tokio::test]
async fn a_host_call_answers_from_the_machine_and_fails_when_the_machine_is_gone() {
    let (handle, _hotspot, mut bluetooth) = handle_with_machines().await;
    let machine = tokio::spawn(async move {
        let command = bluetooth.recv().await.expect("the machine runs");
        let crate::bluetooth::Command::Host(reply) = command else {
            panic!("the host's request reaches the Bluetooth machine");
        };
        let offer = crate::hotspot::HotspotOffer::new(
            "camp",
            "opensesame",
            crate::hotspot::HotspotSecurity::Wpa2,
            Some(5678),
        );
        let _ = reply.send(Ok(crate::bluetooth::Hosted {
            offer,
            beacon: Ok(()),
        }));
    });
    let hosted = handle.host_hotspot().await.expect("the machine answers");
    assert_eq!(
        hosted.offer.ssid, "camp",
        "the machine's offer reaches the caller"
    );
    assert!(hosted.beacon.is_ok(), "the beacon stands beside the offer");
    machine.await.expect("the machine ends");

    let (handle, _hotspot, mut bluetooth) = handle_with_machines().await;
    let machine = tokio::spawn(async move {
        let command = bluetooth.recv().await.expect("the machine runs");
        // The machine dies without answering, so the reply is dropped.
        drop(command);
    });
    let error = handle
        .host_hotspot()
        .await
        .expect_err("the machine is gone");
    assert!(
        matches!(error, crate::hotspot::HotspotError::Failed),
        "a gone machine fails the call, got {error:?}"
    );
    machine.await.expect("the machine ends");
}

/// The join's call answers from the hotspot machine's gateway, and a machine
/// that drops the reply fails the call within its bound (R76).
#[cfg(feature = "peer")]
#[tokio::test]
async fn a_join_call_answers_from_the_machine_and_fails_when_the_machine_is_gone() {
    let (handle, mut hotspot, _bluetooth) = handle_with_machines().await;
    let machine = tokio::spawn(async move {
        let command = hotspot.recv().await.expect("the machine runs");
        let crate::hotspot::Command::Join { reply, .. } = command else {
            panic!("the join's request reaches the hotspot machine");
        };
        let _ = reply.send(Ok("192.168.4.1".parse().expect("a private gateway")));
    });
    let offer = crate::hotspot::HotspotOffer::new(
        "camp",
        "opensesame",
        crate::hotspot::HotspotSecurity::Wpa2,
        Some(5678),
    );
    let gateway = handle
        .join_hotspot(&offer)
        .await
        .expect("the machine answers");
    assert_eq!(
        gateway,
        "192.168.4.1"
            .parse::<std::net::IpAddr>()
            .expect("a private gateway"),
        "the machine's gateway reaches the caller"
    );
    machine.await.expect("the machine ends");

    let (handle, mut hotspot, _bluetooth) = handle_with_machines().await;
    let machine = tokio::spawn(async move {
        let command = hotspot.recv().await.expect("the machine runs");
        drop(command);
    });
    let error = handle
        .join_hotspot(&offer)
        .await
        .expect_err("the machine is gone");
    assert!(
        matches!(error, crate::hotspot::JoinError::Failed),
        "a gone machine fails the join, got {error:?}"
    );
    machine.await.expect("the machine ends");
}

/// The enable's call answers from the machine's answer, and a machine that
/// drops the reply fails the call within its bound (R76 decision 21).
#[cfg(feature = "peer")]
#[tokio::test]
async fn an_enable_call_answers_from_the_machine_and_fails_when_the_machine_is_gone() {
    let (handle, _hotspot, mut bluetooth) = handle_with_machines().await;
    let machine = tokio::spawn(async move {
        let command = bluetooth.recv().await.expect("the machine runs");
        let crate::bluetooth::Command::Enable(reply) = command else {
            panic!("the enable's request reaches the Bluetooth machine");
        };
        let _ = reply.send(Ok(()));
    });
    handle
        .enable_bluetooth()
        .await
        .expect("the machine answers");
    machine.await.expect("the machine ends");

    let (handle, _hotspot, mut bluetooth) = handle_with_machines().await;
    let machine = tokio::spawn(async move {
        let command = bluetooth.recv().await.expect("the machine runs");
        drop(command);
    });
    let error = handle
        .enable_bluetooth()
        .await
        .expect_err("the machine is gone");
    assert!(
        matches!(error, crate::bluetooth::BluetoothError::Failed(_)),
        "a gone machine fails the enable, got {error:?}"
    );
    machine.await.expect("the machine ends");
}

/// The identity a nearby host proves in the exchange, as the fake machines
/// answer it.
#[cfg(feature = "peer")]
fn nearby_host_identity() -> connetto_core::device_cert::DeviceIdentity {
    connetto_core::device_cert::DeviceIdentity::new(
        DeploymentId::from_uuid(uuid::Uuid::from_u128(7)),
        connetto_test_harness::ids::user("host"),
        connetto_core::device_cert::KeyId::from_bytes([7; 32]),
    )
}

/// The nearby join's call answers from the machine's gateway, and a machine
/// that drops the reply fails the call within its bound (R76 decision 19).
#[cfg(feature = "peer")]
#[tokio::test]
async fn a_join_nearby_call_answers_from_the_machine_and_fails_when_the_machine_is_gone() {
    let (handle, _hotspot, mut bluetooth) = handle_with_machines().await;
    let machine = tokio::spawn(async move {
        let command = bluetooth.recv().await.expect("the machine runs");
        let crate::bluetooth::Command::JoinNearby { host, reply, .. } = command else {
            panic!("the nearby join's request reaches the Bluetooth machine");
        };
        assert_eq!(host, 9, "the request names the host");
        let _ = reply.send(Ok((
            nearby_host_identity(),
            "192.168.4.1".parse().expect("a private gateway"),
        )));
    });
    let (identity, gateway) = handle.join_nearby(&9).await.expect("the machine answers");
    assert_eq!(
        identity,
        nearby_host_identity(),
        "the host's proven identity reaches the caller"
    );
    assert_eq!(
        gateway,
        "192.168.4.1"
            .parse::<std::net::IpAddr>()
            .expect("a private gateway"),
        "the machine's gateway reaches the caller"
    );
    machine.await.expect("the machine ends");

    let (handle, _hotspot, mut bluetooth) = handle_with_machines().await;
    let machine = tokio::spawn(async move {
        let command = bluetooth.recv().await.expect("the machine runs");
        drop(command);
    });
    let error = handle
        .join_nearby(&9)
        .await
        .expect_err("the machine is gone");
    assert!(
        matches!(
            error,
            crate::bluetooth::JoinNearbyError::Join(crate::hotspot::JoinError::Failed)
        ),
        "a gone machine fails the nearby join, got {error:?}"
    );
    machine.await.expect("the machine ends");
}

/// The fetch's call answers from the machine's offer, and a machine that
/// drops the reply fails the call within its bound (R76 decision 19).
#[cfg(feature = "peer")]
#[tokio::test]
async fn a_fetch_call_answers_from_the_machine_and_fails_when_the_machine_is_gone() {
    let (handle, _hotspot, mut bluetooth) = handle_with_machines().await;
    let machine = tokio::spawn(async move {
        let command = bluetooth.recv().await.expect("the machine runs");
        let crate::bluetooth::Command::Fetch { host, reply, .. } = command else {
            panic!("the fetch's request reaches the Bluetooth machine");
        };
        assert_eq!(host, 3, "the request names the host");
        let _ = reply.send(Ok((
            nearby_host_identity(),
            crate::hotspot::HotspotOffer::new(
                "camp",
                "opensesame",
                crate::hotspot::HotspotSecurity::Wpa2,
                Some(5678),
            ),
        )));
    });
    let (identity, offer) = handle.fetch_offer(&3).await.expect("the machine answers");
    assert_eq!(
        identity,
        nearby_host_identity(),
        "the host's proven identity reaches the caller"
    );
    assert_eq!(offer.ssid, "camp", "the machine's offer reaches the caller");
    machine.await.expect("the machine ends");

    let (handle, _hotspot, mut bluetooth) = handle_with_machines().await;
    let machine = tokio::spawn(async move {
        let command = bluetooth.recv().await.expect("the machine runs");
        drop(command);
    });
    let error = handle
        .fetch_offer(&3)
        .await
        .expect_err("the machine is gone");
    assert!(
        matches!(error, crate::bluetooth::BluetoothError::Failed(_)),
        "a gone machine fails the fetch, got {error:?}"
    );
    machine.await.expect("the machine ends");
}

/// A machine's typed refusal crosses the handle's call unchanged, so the
/// app knows an exchange already runs when a fetch is refused (R76
/// decision 19).
#[cfg(feature = "peer")]
#[tokio::test]
async fn a_machine_refusal_keeps_its_typed_reason() {
    let (handle, _hotspot, mut bluetooth) = handle_with_machines().await;
    let machine = tokio::spawn(async move {
        let command = bluetooth.recv().await.expect("the machine runs");
        let crate::bluetooth::Command::Fetch { reply, .. } = command else {
            panic!("the fetch's request reaches the Bluetooth machine");
        };
        // An exchange already runs, so the machine answers `Busy`.
        let _ = reply.send(Err(crate::bluetooth::BluetoothError::Busy));
    });
    let error = handle
        .fetch_offer(&3)
        .await
        .expect_err("the exchange is running");
    assert!(
        matches!(error, crate::bluetooth::BluetoothError::Busy),
        "the refusal keeps its typed reason, got {error:?}"
    );
    machine.await.expect("the machine ends");
}

/// The runtime standings reach their machine with their values, and a stop
/// and a leave each reach the hotspot machine (R76).
#[cfg(feature = "peer")]
#[tokio::test]
async fn the_runtime_standings_and_their_cancels_reach_their_machines() {
    let (handle, mut hotspot, mut bluetooth) = handle_with_machines().await;
    let machine = tokio::spawn(async move {
        let command = bluetooth.recv().await.expect("the machine runs");
        let crate::bluetooth::Command::SetScan(on) = command else {
            panic!("the scan's standing reaches the Bluetooth machine");
        };
        assert!(on);
        let command = bluetooth.recv().await.expect("the machine runs");
        let crate::bluetooth::Command::SetAutojoin(on) = command else {
            panic!("the autojoin's standing reaches the Bluetooth machine");
        };
        assert!(!on);
        let command = bluetooth.recv().await.expect("the machine runs");
        let crate::bluetooth::Command::SetPrompt(on) = command else {
            panic!("the prompt's standing reaches the Bluetooth machine");
        };
        assert!(on);
        let command = hotspot.recv().await.expect("the machine runs");
        assert!(
            matches!(command, crate::hotspot::Command::StopHost),
            "the stop reaches the hotspot machine"
        );
        let command = hotspot.recv().await.expect("the machine runs");
        assert!(
            matches!(command, crate::hotspot::Command::Leave),
            "the leave reaches the hotspot machine"
        );
    });
    handle.set_hotspot_scan(true);
    handle.set_hotspot_autojoin(false);
    handle.set_bluetooth_prompt(true);
    handle.stop_hotspot();
    handle.leave_hotspot();
    machine.await.expect("the machine ends");
}

/// A device whose key will not open serves no peer listener, so the device
/// dials but does not serve until the key stands (R76).
#[cfg(feature = "peer")]
#[tokio::test]
async fn a_device_without_a_usable_key_serves_no_peer_listener() {
    let (key, _der) = attesting_key();
    let now = whole_second();
    let authority = authority(now).await;
    let held = issue_for(&authority, &key, now, 12 * HOUR, positive_serial(5));
    let state = Arc::new(Mutex::new(FakeState::default()));
    let (events, _events) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    let peer = peer(&authority);
    let link = FakeLink {
        state: Arc::clone(&state),
        events,
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Lost,
        gate: None,
        grant_from: None,
    };
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, handle) = Enroller::new(
        Arc::new(RefusingKeys),
        Some(HOUR),
        vec![authority.root.clone()],
        Some(held),
        Vec::new(),
        inbox(),
        SystemTime::now,
        peer,
        hotspot_tx,
        bluetooth_tx,
    );
    let run = tokio::spawn(run(link, enroller));

    // The fresh standing takes the serve path and the key opens nothing, so
    // nothing serves for a bounded look.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        handle.peer_address().is_none(),
        "the key will not open, so the listener waits"
    );
    assert!(
        handle.peer_serving_fingerprint().is_none(),
        "nothing is served to the machines"
    );
    assert!(
        !state
            .lock()
            .emitted
            .iter()
            .any(|event| matches!(event, ClientEvent::PeerListenFailed { .. })),
        "the key refusal is not a bind failure"
    );

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

/// A DNS-SD service that finds one device at `address`.
#[cfg(feature = "peer")]
struct OneDevice {
    address: std::net::SocketAddr,
}

/// A session of [`OneDevice`], open while it holds the sink.
#[cfg(feature = "peer")]
struct OneDeviceSession {
    _events: connetto_peer::DnsSdSink,
}

#[cfg(feature = "peer")]
impl connetto_peer::DnsSd for OneDevice {
    fn open(
        &self,
        mut events: connetto_peer::DnsSdSink,
    ) -> std::io::Result<Box<dyn connetto_peer::DnsSdSession>> {
        let fingerprint = connetto_peer::Fingerprint::of(b"the far device");
        events(connetto_peer::DnsSdEvent::Resolved {
            name: "far".to_owned(),
            txt: vec![("fp".to_owned(), Some(fingerprint.to_string().into_bytes()))],
            addresses: vec![self.address],
        });
        Ok(Box::new(OneDeviceSession { _events: events }))
    }
}

#[cfg(feature = "peer")]
impl connetto_peer::DnsSdSession for OneDeviceSession {
    fn register(&mut self, _: &str, _: u16, _: &[(&str, &str)]) -> std::io::Result<()> {
        panic!("a device without a listener advertises nothing");
    }

    fn unregister(&mut self, _: &str) {}
}

/// A peer listener that will not bind reports the failure to the
/// application, and the device still dials the devices it finds (R76).
#[cfg(feature = "peer")]
#[tokio::test]
async fn a_peer_listener_that_will_not_bind_reports_the_failure() {
    let (key, der) = attesting_key();
    let now = whole_second();
    let authority = authority(now).await;
    let held = issue_for(&authority, &key, now, 12 * HOUR, positive_serial(5));
    let state = Arc::new(Mutex::new(FakeState::default()));
    let (events, _events) = broadcast::channel(64);
    let (end_tx, end_rx) = watch::channel(());
    let (far, mut far_events) = far_peer(&authority, positive_serial(9));
    // A listener on an address no interface holds, so the bind refuses.
    let listen: std::net::SocketAddr = "192.0.2.1:443".parse().expect("a test-net address");
    let (tx, rx) = mpsc::unbounded_channel();
    let node = connetto_peer::Node::new(
        connetto_peer::Trust {
            roots: vec![authority.root.clone()],
            accepted: AttestationLevel::ALL.to_vec(),
        },
        Arc::new(connetto_peer::SystemClock),
        tx,
    )
    .expect("the roots hold keys");
    let (discovery_events, discovery_events_rx) = mpsc::unbounded_channel();
    let peer = Peer {
        node: node.clone(),
        discovery: connetto_peer::Discovery::new(node, true, discovery_events).with_dns_sd(
            Arc::new(OneDevice {
                address: far.local_addr().expect("the far node serves"),
            }),
        ),
        listen,
        events: rx,
        discovery_events: discovery_events_rx,
        #[cfg(all(feature = "peer", target_os = "android"))]
        java: None,
    };
    let link = FakeLink {
        state: Arc::clone(&state),
        events,
        end: end_rx,
        issuer: Arc::new(authority.issuer),
        certificate: authority.certificate,
        ask: Ask::Lost,
        gate: None,
        grant_from: None,
    };
    let (hotspot_tx, _hotspot_rx) = mpsc::unbounded_channel();
    let (bluetooth_tx, _bluetooth_rx) = mpsc::unbounded_channel();
    let (enroller, handle) = Enroller::new(
        Arc::new(RunKeys { der }),
        Some(HOUR),
        vec![authority.root.clone()],
        Some(held),
        Vec::new(),
        inbox(),
        SystemTime::now,
        peer,
        hotspot_tx,
        bluetooth_tx,
    );
    let run = tokio::spawn(run(link, enroller));

    poll_until(|| {
        state
            .lock()
            .emitted
            .iter()
            .any(|event| matches!(event, ClientEvent::PeerListenFailed { .. }))
    })
    .await;
    let failed = state
        .lock()
        .emitted
        .iter()
        .find_map(|event| match event {
            ClientEvent::PeerListenFailed { address, .. } => Some(*address),
            _ => None,
        })
        .expect("the failure names its address");
    assert_eq!(failed, listen, "the failure names the address it tried");
    assert!(
        handle.peer_address().is_none(),
        "nothing serves a refused bind"
    );
    let reached = tokio::time::timeout(Duration::from_secs(10), far_events.recv())
        .await
        .expect("the device dials what it finds");
    assert!(matches!(
        reached,
        Some(connetto_peer::PeerEvent::Linked { .. })
    ));

    end_tx.send(()).expect("the run ends");
    run.await.expect("the run ends");
}

const DRAIN_NONCE: [u8; 32] = [5; 32];

/// The old major's challenge, which a device bind on the drain wire signs.
fn drain_challenge() -> ControlMessage {
    ControlMessage::Challenge(connetto_core::messages::Challenge { nonce: DRAIN_NONCE })
}

const ISSUED_NINE: Option<connetto_core::messages::WriterGrant> =
    Some(connetto_core::messages::WriterGrant {
        number: 9,
        frontier: 0,
    });

/// How the device stands toward the key a held write was captured under.
#[derive(Debug, Clone, Copy)]
enum HeldKey {
    /// Certified in standing, and the key the run opens.
    Standing,
    /// Certified, and the certificate expired.
    Expired,
    /// Never certified on this device.
    Uncertified,
    /// The device's certificate names another key.
    Recertified,
    /// Certified in standing, but the run opens another key.
    Reopened,
    /// Certified in standing, and retired.
    Retired,
}

/// A major 2 replica holding one write the major 1 build captured under the
/// device's key, as a rebuild leaves it, with its drain owed.
struct HeldDevice {
    conn: crate::drain::tests::Conn,
    key_id: [u8; 32],
    point: [u8; 65],
    seq: u64,
}

async fn held_device_write(holds: HeldKey) -> HeldDevice {
    use crate::drain::tests::{hold_major_one, major, queue, replica};
    use connetto_core::messages::WriterRef;

    let mut conn = replica();
    let (key, der) = attesting_key();
    let point = key.public_point();
    let key_id = *connetto_core::device_cert::key_id(&key).as_bytes();
    let now = SystemTime::now();
    let (not_before, certified) = match holds {
        HeldKey::Expired => (now - 40 * 24 * HOUR, Some(&key)),
        HeldKey::Uncertified | HeldKey::Recertified => (now - HOUR, None),
        HeldKey::Standing | HeldKey::Reopened | HeldKey::Retired => (now - HOUR, Some(&key)),
    };
    let authority = authority(not_before).await;
    let other = attesting_key();
    let certified: Option<&dyn DeviceKey> = match holds {
        HeldKey::Recertified => Some(&other.0),
        _ => certified.map(|key| key as &dyn DeviceKey),
    };
    if let Some(certified) = certified {
        let held = issue_for(
            &authority,
            certified,
            not_before,
            30 * 24 * HOUR,
            positive_serial(9),
        );
        conn.store_device_certificate(&held)
            .await
            .expect("store the certificate");
    }
    let der = match holds {
        HeldKey::Reopened => other.1,
        _ => der,
    };
    conn.writer_keys = Some(Arc::new(RunKeys { der }));
    if matches!(holds, HeldKey::Retired) {
        conn.retired_keys.insert(key_id);
    }
    let seq = queue(&mut conn, WriterRef::Device(key_id), 1, major(1));
    hold_major_one(&mut conn);
    HeldDevice {
        conn,
        key_id,
        point,
        seq,
    }
}

/// R31 on R75: a write an older major captured under the device's own
/// writer drains under that device. The drain binds the key by signing the
/// old major's challenge on its own wire, and only then sends the write.
#[tokio::test]
async fn an_older_majors_device_write_drains_under_the_bound_device() {
    use crate::drain::tests::{Then, ack, apply_next, dial, major, pump, sent};
    use connetto_core::messages::{
        BindDevice, HeldWork, HeldWrite, WriterAnswer, WriterOutcome, WriterRef, WriterRequest,
    };
    use connetto_core::traits::Transport as _;
    use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};

    let HeldDevice {
        mut conn,
        key_id,
        point,
        seq,
    } = held_device_write(HeldKey::Standing).await;
    let (asked, mut old, _broken) =
        dial(&mut conn, vec![drain_challenge(), ack(None)], Then::Stay).await;
    assert_eq!(
        asked,
        WriterRequest::Device,
        "the drain asks to bind the device"
    );
    let Some(ControlMessage::BindDevice(BindDevice {
        request_id,
        key_id: bound,
        signature,
    })) = sent(&mut old).await
    else {
        panic!("the drain binds before it sends anything");
    };
    assert_eq!(bound, key_id, "the bind names the write's key");
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
        .verify(
            &connetto_core::messages::writer_bind_message(&DRAIN_NONCE),
            &signature,
        )
        .expect("the bind signs this wire's challenge");
    old.send_control(ControlMessage::WriterAnswer(WriterAnswer {
        request_id,
        outcome: WriterOutcome::Bound { frontier: 0 },
    }))
    .await
    .expect("answer the bind");
    let old_major = tokio::spawn(async move {
        let applied = apply_next(&mut old).await;
        while sent(&mut old).await.is_some() {}
        applied
    });

    let mut events = Vec::new();
    while !events.contains(&ClientEvent::Held(HeldWork::Drained { major: major(1) })) {
        events.push(pump(&mut conn).await);
    }
    assert_eq!(
        old_major.await.expect("the old major ran"),
        seq,
        "the write went up under its own sequence"
    );
    let writer = WriterRef::Device(key_id);
    assert!(
        events.contains(&ClientEvent::Held(HeldWork::Applied {
            major: major(1),
            write: HeldWrite { writer, seq },
        })),
        "the write is reported applied under the device, saw {events:?}"
    );
    assert_eq!(conn.unsynced(), [] as [crate::UnsyncedWrite; 0]);
}

/// R77 decision 9 on R31: an older major's refusal of a held device write
/// settles it into the device writer's offer as a retraction, as the live
/// wire's refusal does.
#[cfg(feature = "peer")]
#[tokio::test]
async fn a_held_device_write_refused_on_the_drain_is_retracted_in_the_offer() {
    use crate::drain::tests::{Then, ack, dial, major, pump, sent};
    use connetto_core::exchange::{Frontier, RetractCause, Retraction};
    use connetto_core::messages::{
        BindDevice, HeldWork, MutationReject, MutationRejectReason, WriterAnswer, WriterOutcome,
        WriterRef,
    };
    use connetto_core::traits::Transport as _;

    let HeldDevice {
        mut conn,
        key_id,
        seq,
        ..
    } = held_device_write(HeldKey::Standing).await;
    let head = conn.writers[&WriterRef::Device(key_id)].pending[&seq].hash;
    let (_, mut old, _broken) =
        dial(&mut conn, vec![drain_challenge(), ack(None)], Then::Stay).await;
    let Some(ControlMessage::BindDevice(BindDevice { request_id, .. })) = sent(&mut old).await
    else {
        panic!("the drain binds before it sends anything");
    };
    old.send_control(ControlMessage::WriterAnswer(WriterAnswer {
        request_id,
        outcome: WriterOutcome::Bound { frontier: 0 },
    }))
    .await
    .expect("answer the bind");
    let old_major = tokio::spawn(async move {
        let Some(ControlMessage::MutationHeader(header)) = sent(&mut old).await else {
            panic!("the held write goes up");
        };
        old.send_control(ControlMessage::MutationReject(MutationReject {
            client_seq: header.client_seq,
            reason: MutationRejectReason::Unauthorized,
        }))
        .await
        .expect("refuse the write");
        while sent(&mut old).await.is_some() {}
    });

    let mut events = Vec::new();
    while !events.contains(&ClientEvent::Held(HeldWork::Drained { major: major(1) })) {
        events.push(pump(&mut conn).await);
    }
    old_major.await.expect("the old major ran");
    let offer = conn
        .own_offer(key_id)
        .expect("read the offer")
        .expect("the key stands");
    assert_eq!(offer.settled, Some(Frontier { seq, head }));
    assert_eq!(
        offer.retractions,
        [Retraction {
            seq,
            cause: RetractCause::Rejected(MutationRejectReason::Unauthorized),
        }]
    );
}

/// R77 decision 9 on R31: an older major's answer whose settlement cannot
/// be written fails the drain step, applied and refused alike.
#[cfg(feature = "peer")]
#[tokio::test]
async fn a_drain_answer_that_cannot_be_settled_fails_the_step() {
    use crate::drain::tests::{Then, ack, dial, sent};
    use connetto_core::messages::{
        BindDevice, HeldWork, MutationApplied, MutationReject, MutationRejectReason, WriterAnswer,
        WriterOutcome,
    };
    use connetto_core::traits::Transport as _;
    use diesel::connection::SimpleConnection as _;

    for refused in [false, true] {
        let HeldDevice { mut conn, .. } = held_device_write(HeldKey::Standing).await;
        let when = if refused {
            "BEFORE INSERT ON _connetto_retraction"
        } else {
            "BEFORE UPDATE OF settled_seq ON _connetto_writers"
        };
        conn.db
            .batch_execute(&format!(
                "CREATE TEMP TRIGGER refuse {when} BEGIN SELECT RAISE(ABORT, 'refused'); END"
            ))
            .expect("install the refusal");
        let (_, mut old, _broken) =
            dial(&mut conn, vec![drain_challenge(), ack(None)], Then::Stay).await;
        let Some(ControlMessage::BindDevice(BindDevice { request_id, .. })) = sent(&mut old).await
        else {
            panic!("the drain binds before it sends anything");
        };
        old.send_control(ControlMessage::WriterAnswer(WriterAnswer {
            request_id,
            outcome: WriterOutcome::Bound { frontier: 0 },
        }))
        .await
        .expect("answer the bind");
        let old_major = tokio::spawn(async move {
            let Some(ControlMessage::MutationHeader(header)) = sent(&mut old).await else {
                panic!("the held write goes up");
            };
            let answer = if refused {
                ControlMessage::MutationReject(MutationReject {
                    client_seq: header.client_seq,
                    reason: MutationRejectReason::Unauthorized,
                })
            } else {
                ControlMessage::MutationApplied(MutationApplied {
                    client_seq: header.client_seq,
                })
            };
            old.send_control(answer).await.expect("answer the write");
            while sent(&mut old).await.is_some() {}
        });

        let mut failed = false;
        for _ in 0..32 {
            match tokio::time::timeout(Duration::from_secs(5), conn.pump_one())
                .await
                .expect("a pump step within the bound")
            {
                Err(_) => {
                    failed = true;
                    break;
                }
                Ok(ClientEvent::Held(HeldWork::Drained { .. })) => break,
                Ok(_) => {}
            }
        }
        assert!(failed, "{when} fails the drain step");
        old_major.abort();
    }
}

/// R31 on R75: a held device write whose key this device cannot bind asks
/// the old major for a number instead.
#[tokio::test]
async fn a_held_device_write_without_a_bindable_key_asks_for_a_number() {
    use crate::drain::tests::{Then, ack, dial};
    use connetto_core::messages::WriterRequest;

    for holds in [HeldKey::Uncertified, HeldKey::Recertified, HeldKey::Retired] {
        let mut held = held_device_write(holds).await;
        let (asked, _old, _broken) = dial(&mut held.conn, vec![ack(ISSUED_NINE)], Then::Stay).await;
        assert!(matches!(asked, WriterRequest::Issue { .. }), "{holds:?}");
    }
}

/// R31 on R75: a device whose certificate is outside its window holds the
/// drain's dial rather than present a bind it cannot sign.
#[tokio::test]
async fn an_expired_device_holds_its_drain_dial() {
    use crate::drain::tests::{sent, wire};

    let mut held = held_device_write(HeldKey::Expired).await;
    let (wire, mut old, _broken) = wire();
    let timer = held.conn.drain_timer().expect("a dial is owed");
    held.conn
        .attach_drain(timer, wire)
        .await
        .expect("attach the drain");
    assert!(
        sent(&mut old).await.is_none(),
        "the dial closes without a handshake"
    );
    assert!(
        held.conn
            .drain_timer()
            .is_some_and(|timer| timer.wait() > Duration::ZERO),
        "the drain looks again after a backoff"
    );
    assert_eq!(held.conn.unsynced().len(), 1);
}

/// R31 on R75: an old major that asks no challenge cannot bind the device,
/// so the drain wire closes and the drain backs off.
#[tokio::test]
async fn a_drain_ack_without_a_challenge_closes_the_drain_wire() {
    use crate::drain::tests::{Then, ack, dial, sent};

    let mut held = held_device_write(HeldKey::Standing).await;
    let (_asked, mut old, _broken) = dial(&mut held.conn, vec![ack(None)], Then::Stay).await;
    assert!(sent(&mut old).await.is_none(), "nothing binds on the wire");
    assert!(
        held.conn
            .drain_timer()
            .is_some_and(|timer| timer.wait() > Duration::ZERO)
    );
    assert_eq!(held.conn.unsynced().len(), 1);
}

/// R31 on R75: a device that now opens another key moves the old key's
/// held write to a number, which the next dial asks for at once.
#[tokio::test]
async fn a_device_that_reopens_another_key_drains_its_held_write_under_a_number() {
    use crate::drain::tests::{Then, ack, dial, sent};
    use connetto_core::messages::WriterRequest;

    let mut held = held_device_write(HeldKey::Reopened).await;
    let (asked, mut old, _broken) = dial(
        &mut held.conn,
        vec![drain_challenge(), ack(None)],
        Then::Stay,
    )
    .await;
    assert_eq!(asked, WriterRequest::Device);
    assert!(
        sent(&mut old).await.is_none(),
        "nothing binds under the old key"
    );
    assert_eq!(
        held.conn.drain_timer().map(|timer| timer.wait()),
        Some(Duration::ZERO)
    );
    let (asked, _old, _broken) = dial(&mut held.conn, vec![ack(ISSUED_NINE)], Then::Stay).await;
    assert!(matches!(asked, WriterRequest::Issue { .. }));
}

/// R31 on R75: the old major refusing the device's bind moves the held
/// write to a number, and an answer to another request changes nothing.
#[tokio::test]
async fn a_refused_drain_bind_moves_the_held_write_to_a_number() {
    use crate::drain::tests::{Then, ack, dial, major, pump, sent};
    use connetto_core::messages::{
        HeldWork, HeldWrite, MutationApplied, Provenance, WriterAnswer, WriterOutcome, WriterRef,
        WriterRequest,
    };
    use connetto_core::traits::Transport as _;

    let mut held = held_device_write(HeldKey::Standing).await;
    let (_asked, mut old, _broken) = dial(
        &mut held.conn,
        vec![drain_challenge(), ack(None)],
        Then::Stay,
    )
    .await;
    let Some(ControlMessage::BindDevice(bind)) = sent(&mut old).await else {
        panic!("the drain binds the device");
    };
    old.send_control(ControlMessage::WriterAnswer(WriterAnswer {
        request_id: "another request".to_owned(),
        outcome: WriterOutcome::Bound { frontier: 0 },
    }))
    .await
    .expect("answer another request");
    let stepped = held
        .conn
        .pump_one_or(tokio::time::sleep(Duration::from_millis(200)))
        .await
        .expect("a pump step");
    assert_eq!(stepped, None);
    assert!(
        tokio::time::timeout(Duration::from_millis(200), sent(&mut old))
            .await
            .is_err(),
        "a foreign answer binds nothing, so no write goes up"
    );

    old.send_control(ControlMessage::WriterAnswer(WriterAnswer {
        request_id: bind.request_id,
        outcome: WriterOutcome::Retired,
    }))
    .await
    .expect("refuse the bind");
    assert_eq!(
        pump(&mut held.conn).await,
        ClientEvent::Held(HeldWork::WireLost { major: major(1) })
    );
    assert_eq!(
        held.conn.drain_timer().map(|timer| timer.wait()),
        Some(Duration::ZERO)
    );

    let (asked, mut old, _broken) = dial(&mut held.conn, vec![ack(ISSUED_NINE)], Then::Stay).await;
    assert!(matches!(asked, WriterRequest::Issue { .. }));
    let Some(ControlMessage::MutationHeader(header)) = sent(&mut old).await else {
        panic!("the issued number sends the held write");
    };
    assert_eq!(
        header.provenance,
        Some(Provenance {
            writer: WriterRef::Device(held.key_id),
            seq: held.seq,
            secret: None,
        }),
        "the write names the device it was captured under"
    );
    old.send_control(ControlMessage::MutationApplied(MutationApplied {
        client_seq: header.client_seq,
    }))
    .await
    .expect("apply the write");
    let mut events = Vec::new();
    while !events.contains(&ClientEvent::Held(HeldWork::Drained { major: major(1) })) {
        events.push(pump(&mut held.conn).await);
    }
    assert!(events.contains(&ClientEvent::Held(HeldWork::Applied {
        major: major(1),
        write: HeldWrite {
            writer: WriterRef::Number(9),
            seq: header.client_seq,
        },
    })));
}

/// R31 on R75: a drain wire that fails while sending the bind closes.
#[tokio::test]
async fn a_drain_bind_the_wire_cannot_send_closes_the_drain_wire() {
    use crate::drain::tests::{Then, ack, dial};

    let mut held = held_device_write(HeldKey::Standing).await;
    dial(
        &mut held.conn,
        vec![drain_challenge(), ack(None)],
        Then::HangUp,
    )
    .await;
    assert!(
        held.conn
            .drain_timer()
            .is_some_and(|timer| timer.wait() > Duration::ZERO),
        "the drain backs off and dials again"
    );
    assert_eq!(held.conn.unsynced().len(), 1);
}

/// R31 on R75: a device revoked at the drain handshake keeps its held write
/// where the old major captured it, and the next dial, at once, asks the old
/// major for a number to drain it under.
#[tokio::test]
async fn a_device_revoked_at_the_drain_handshake_drains_its_held_write_under_a_number() {
    use crate::drain::tests::{Then, ack, dial, major};
    use connetto_core::messages::{FatalError, FatalErrorReason, WriterRef, WriterRequest};

    let mut held = held_device_write(HeldKey::Standing).await;
    dial(
        &mut held.conn,
        vec![ControlMessage::FatalError(FatalError::new(
            FatalErrorReason::DeviceRevoked,
        ))],
        Then::Stay,
    )
    .await;
    assert_eq!(
        held.conn
            .unsynced()
            .iter()
            .map(|write| (write.writer, write.major))
            .collect::<Vec<_>>(),
        [(WriterRef::Device(held.key_id), Some(major(1)))],
        "the held write stays in its writer's chain"
    );
    assert_eq!(
        held.conn.drain_timer().map(|timer| timer.wait()),
        Some(Duration::ZERO)
    );
    let (asked, _old, _broken) = dial(&mut held.conn, vec![ack(ISSUED_NINE)], Then::Stay).await;
    assert!(matches!(asked, WriterRequest::Issue { .. }));
}
