//! The push senders against provider doubles and the deployment database.

use super::push_binding::{Served, attach, barrier, served_with};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, Version};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use connetto_core::SessionId;
use connetto_core::messages::push::{EncryptionKeys, Token};
use connetto_core::messages::{ControlMessage, Presence, PushBinding};
use connetto_core::traits::Transport;
use connetto_schema::login_sessions as sessions;
use connetto_server::defaults::connetto_push_bindings as bindings;
use connetto_server::{
    ApnsAlert, ApnsCredentials, ApnsEnvironment, FcmCredentials, PushConfig, VapidCredentials,
    Wake, WnsCredentials,
};
use connetto_test_harness::Fixture;
use connetto_test_harness::server_fixture::{PG_SERIAL, mint_tokens};
use core::time::Duration;
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use serde_json::Value;
use std::sync::Arc;
use std::time::SystemTime;
use tokio::net::TcpListener;

const FCM_ACCOUNT: &str = include_str!("../fixtures/push/fcm-test-service-account.json");
const FCM_PUBLIC: &str = include_str!("../fixtures/push/fcm-test-public.pem");
/// The sealed length of a padded note, its RFC 8188 header, padded plaintext,
/// delimiter and tag.
const SEALED_LEN: usize = 86 + 2048 + 1 + 16;

/// One request a provider double received.
#[derive(Debug, Clone)]
pub(super) struct Received {
    version: Version,
    pub(super) path: String,
    headers: HeaderMap,
    pub(super) body: Vec<u8>,
}

impl Received {
    fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("a JSON body")
    }

    fn form(&self, name: &str) -> String {
        url::form_urlencoded::parse(&self.body)
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
            .expect("the form field")
    }
}

type Answerer = Arc<dyn Fn(&str) -> (StatusCode, String) + Send + Sync>;
type Log = Arc<parking_lot::Mutex<Vec<Received>>>;

/// A provider served on a local port, answering each path through `answer`.
pub(super) struct Double {
    pub(super) base: String,
    pub(super) received: Log,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Double {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Double {
    pub(super) async fn new(
        answer: impl Fn(&str) -> (StatusCode, String) + Send + Sync + 'static,
    ) -> Self {
        let received = Log::default();
        let answerer: Answerer = Arc::new(answer);
        let router = axum::Router::new()
            .fallback(record)
            .with_state((Arc::clone(&received), answerer));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let base = format!("http://{}", listener.local_addr().expect("address"));
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        Self {
            base,
            received,
            task,
        }
    }

    /// The first `count` requests, waiting ten seconds at most for them.
    pub(super) async fn arrived(&self, count: usize) -> Vec<Received> {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                {
                    let received = self.received.lock();
                    if received.len() >= count {
                        return received.clone();
                    }
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the provider double receives the requests")
    }
}

async fn record(
    State((received, answer)): State<(Log, Answerer)>,
    request: Request,
) -> (StatusCode, String) {
    let (parts, body) = request.into_parts();
    let body = axum::body::to_bytes(body, usize::MAX)
        .await
        .expect("a request body")
        .to_vec();
    let path = parts.uri.path().to_owned();
    let answered = answer(&path);
    received.lock().push(Received {
        version: parts.version,
        path,
        headers: parts.headers,
        body,
    });
    answered
}

pub(super) fn p256_pem() -> Vec<u8> {
    let document = EcdsaKeyPair::generate_pkcs8(
        &ECDSA_P256_SHA256_FIXED_SIGNING,
        &ring::rand::SystemRandom::new(),
    )
    .expect("a P-256 key");
    pem::encode(&pem::Pem::new("PRIVATE KEY", document.as_ref().to_vec())).into_bytes()
}

/// The ES256 verification key of a P-256 PKCS#8 key.
fn verifier(key_pem: &[u8]) -> DecodingKey {
    let der = pem::parse(key_pem).expect("a PEM key");
    let pair = EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_FIXED_SIGNING,
        der.contents(),
        &ring::rand::SystemRandom::new(),
    )
    .expect("a P-256 key");
    let point = pair.public_key().as_ref();
    DecodingKey::from_ec_components(
        &URL_SAFE_NO_PAD.encode(&point[1..33]),
        &URL_SAFE_NO_PAD.encode(&point[33..]),
    )
    .expect("an ES256 verification key")
}

fn claims(token: &str, key: &DecodingKey, algorithm: Algorithm, audience: Option<&str>) -> Value {
    let mut validation = Validation::new(algorithm);
    validation.required_spec_claims.clear();
    validation.validate_exp = false;
    match audience {
        Some(audience) => validation.set_audience(&[audience]),
        None => validation.validate_aud = false,
    }
    jsonwebtoken::decode::<Value>(token, key, &validation)
        .expect("a JWT signed by the deployment's key")
        .claims
}

fn device_keys() -> EncryptionKeys {
    let private = ring::agreement::EphemeralPrivateKey::generate(
        &ring::agreement::ECDH_P256,
        &ring::rand::SystemRandom::new(),
    )
    .expect("a device key");
    let public = private.compute_public_key().expect("its public half");
    EncryptionKeys {
        p256dh: public.as_ref().try_into().expect("an uncompressed point"),
        auth: [9; 16],
    }
}

fn web_push(base: &str, path: &str) -> Token {
    let keys = device_keys();
    Token::WebPush {
        endpoint: format!("{base}/{path}"),
        p256dh: keys.p256dh,
        auth: keys.auth,
        expires: None,
    }
}

/// Binds `token` to a fresh anonymous run, answering its session.
async fn bound(served: &Served, token: Token, alerts: bool) -> SessionId {
    let (mut client, acknowledgement) = attach(served, None, None).await;
    client
        .send_control(ControlMessage::BindPush(PushBinding { token, alerts }))
        .await
        .expect("bind");
    barrier(&mut client).await;
    acknowledgement.session_token.parse().expect("a session")
}

async fn binding_count(served: &Served) -> i64 {
    bindings::table
        .count()
        .get_result(&mut served.pool.get().await.expect("connection"))
        .await
        .expect("bindings")
}

#[tokio::test]
async fn a_web_push_wake_reaches_its_push_service_sealed_and_signed() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let service = Double::new(|_| (StatusCode::CREATED, String::new())).await;
    let key = p256_pem();
    let vapid = VapidCredentials::new(&key, "mailto:push@connetto.test").expect("a P-256 key");
    let public_key = vapid.public_key().to_owned();
    let served = served_with(&fixture, Some(PushConfig::default().with_web_push(vapid))).await;
    let session = bound(&served, web_push(&service.base, "subscription"), false).await;
    let waker = served.handle.push_waker().expect("push is on");
    assert_eq!(
        waker.wake(session).await.expect("the binding reads"),
        Wake::Queued
    );
    let push = service.arrived(1).await.remove(0);
    assert_eq!(push.path, "/subscription");
    assert_eq!(push.header("content-encoding"), "aes128gcm");
    assert_eq!(push.header("urgency"), "normal");
    assert_eq!(push.header("ttl"), "86400");
    assert_eq!(push.body.len(), SEALED_LEN);
    let authorization = push.header("authorization");
    let (token, key_parameter) = authorization
        .strip_prefix("vapid t=")
        .and_then(|rest| rest.split_once(", k="))
        .expect("a VAPID authorization");
    assert_eq!(key_parameter, public_key);
    let claims = claims(
        token,
        &verifier(&key),
        Algorithm::ES256,
        Some(&service.base),
    );
    assert_eq!(claims["sub"], "mailto:push@connetto.test");
}

#[tokio::test]
async fn a_gone_subscription_deletes_its_binding() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let service = Double::new(|_| (StatusCode::GONE, String::new())).await;
    let vapid =
        VapidCredentials::new(&p256_pem(), "mailto:push@connetto.test").expect("a P-256 key");
    let served = served_with(&fixture, Some(PushConfig::default().with_web_push(vapid))).await;
    let session = bound(&served, web_push(&service.base, "gone"), true).await;
    let waker = served.handle.push_waker().expect("push is on");
    assert_eq!(
        waker.wake(session).await.expect("the binding reads"),
        Wake::Queued
    );
    service.arrived(1).await;
    tokio::time::timeout(Duration::from_secs(10), async {
        while binding_count(&served).await > 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the binding is deleted");
}

#[tokio::test]
async fn foreground_lapsed_and_unbound_sessions_get_no_wake() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let service = Double::new(|_| (StatusCode::CREATED, String::new())).await;
    let vapid =
        VapidCredentials::new(&p256_pem(), "mailto:push@connetto.test").expect("a P-256 key");
    let served = served_with(&fixture, Some(PushConfig::default().with_web_push(vapid))).await;
    let waker = served.handle.push_waker().expect("push is on");
    let (mut foreground, acknowledgement) = attach(&served, None, None).await;
    foreground
        .send_control(ControlMessage::Presence(Presence { foreground: true }))
        .await
        .expect("foreground");
    foreground
        .send_control(ControlMessage::BindPush(PushBinding {
            token: web_push(&service.base, "foreground"),
            alerts: true,
        }))
        .await
        .expect("bind");
    barrier(&mut foreground).await;
    let session: SessionId = acknowledgement.session_token.parse().expect("a session");
    assert_eq!(
        waker.wake(session).await.expect("the binding reads"),
        Wake::Foreground
    );
    let (grant, _, _) = mint_tokens(&served.base, "lapsing").await;
    let (mut signed, acknowledgement) = attach(&served, Some(&grant), None).await;
    signed
        .send_control(ControlMessage::BindPush(PushBinding {
            token: web_push(&service.base, "lapsed"),
            alerts: true,
        }))
        .await
        .expect("bind");
    barrier(&mut signed).await;
    let session: SessionId = acknowledgement.session_token.parse().expect("a session");
    let mut expired = rosetta_utc::TimestampUTC::now();
    *expired.as_mut() -= Duration::from_secs(60);
    diesel::update(
        sessions::table.filter(sessions::id.eq(rosetta_uuid::Uuid::from(*session.as_uuid()))),
    )
    .set((
        sessions::created_at.eq(expired),
        sessions::idle_deadline.eq(expired),
    ))
    .execute(&mut served.pool.get().await.expect("connection"))
    .await
    .expect("lapse the idle deadline");
    assert_eq!(
        waker.wake(session).await.expect("the binding reads"),
        Wake::Ended
    );
    let unbound = SessionId::from_uuid(uuid::Uuid::new_v4());
    assert_eq!(
        waker.wake(unbound).await.expect("the binding reads"),
        Wake::Unbound
    );
    assert!(service.received.lock().is_empty());
}

#[tokio::test]
async fn an_apns_wake_goes_over_http2_under_the_provider_token() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let apple = Double::new(|_| (StatusCode::OK, String::new())).await;
    let key = p256_pem();
    let credentials = ApnsCredentials::new(
        &key,
        "KEYID",
        "TEAMID",
        "dev.connetto.test",
        ApnsEnvironment::Sandbox,
        ApnsAlert {
            title: None,
            body: "Something changed".to_owned(),
        },
    )
    .expect("a P-256 key")
    .with_endpoint(&apple.base)
    .expect("an origin");
    let served = served_with(&fixture, Some(PushConfig::default().with_apns(credentials))).await;
    let token = Token::Apns {
        device_token: vec![0xab, 0xcd],
        keys: Some(device_keys()),
    };
    let session = bound(&served, token, true).await;
    let waker = served.handle.push_waker().expect("push is on");
    assert_eq!(
        waker.wake(session).await.expect("the binding reads"),
        Wake::Queued
    );
    let push = apple.arrived(1).await.remove(0);
    assert_eq!(push.version, Version::HTTP_2);
    assert_eq!(push.path, "/3/device/abcd");
    assert_eq!(push.header("apns-topic"), "dev.connetto.test");
    assert_eq!(push.header("apns-push-type"), "alert");
    let token = push
        .header("authorization")
        .strip_prefix("bearer ")
        .expect("a provider token");
    assert_eq!(
        jsonwebtoken::decode_header(token)
            .expect("a JWT header")
            .kid
            .as_deref(),
        Some("KEYID")
    );
    assert_eq!(
        claims(token, &verifier(&key), Algorithm::ES256, None)["iss"],
        "TEAMID"
    );
    let body = push.json();
    assert_eq!(body["aps"]["alert"]["body"], "Something changed");
    assert_eq!(
        body["pushups"].as_str().expect("a sealed note").len(),
        URL_SAFE_NO_PAD.encode(vec![0; SEALED_LEN]).len()
    );
}

#[tokio::test]
async fn an_fcm_wake_exchanges_the_service_account_for_an_access_token() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let google = Double::new(|path| {
        if path == "/token" {
            (
                StatusCode::OK,
                r#"{"access_token":"fcm-access","expires_in":3600}"#.to_owned(),
            )
        } else {
            (StatusCode::OK, "{}".to_owned())
        }
    })
    .await;
    let mut account: Value = serde_json::from_str(FCM_ACCOUNT).expect("the fixture account");
    let token_uri = format!("{}/token", google.base);
    account["token_uri"] = Value::from(token_uri.clone());
    let credentials = FcmCredentials::from_service_account(&account.to_string())
        .expect("the fixture account")
        .with_endpoint(&google.base)
        .expect("an origin");
    let served = served_with(&fixture, Some(PushConfig::default().with_fcm(credentials))).await;
    let token = Token::Fcm {
        token: "registration".to_owned(),
        keys: Some(device_keys()),
    };
    let session = bound(&served, token, false).await;
    let waker = served.handle.push_waker().expect("push is on");
    assert_eq!(
        waker.wake(session).await.expect("the binding reads"),
        Wake::Queued
    );
    let received = google.arrived(2).await;
    assert_eq!(received[0].path, "/token");
    assert_eq!(
        received[0].form("grant_type"),
        "urn:ietf:params:oauth:grant-type:jwt-bearer"
    );
    let assertion = claims(
        &received[0].form("assertion"),
        &DecodingKey::from_rsa_pem(FCM_PUBLIC.as_bytes()).expect("the fixture public key"),
        Algorithm::RS256,
        Some(&token_uri),
    );
    assert_eq!(
        assertion["scope"],
        "https://www.googleapis.com/auth/firebase.messaging"
    );
    assert_eq!(assertion["iss"], account["client_email"]);
    let push = &received[1];
    assert_eq!(push.path, "/v1/projects/connetto-push-test/messages:send");
    assert_eq!(push.header("authorization"), "Bearer fcm-access");
    assert_eq!(push.json()["message"]["token"], "registration");
    assert_eq!(push.json()["message"]["android"]["priority"], "NORMAL");
}

#[tokio::test]
async fn a_wns_wake_posts_a_raw_notification_under_an_entra_token() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let microsoft = Double::new(|path| {
        if path == "/token" {
            (
                StatusCode::OK,
                r#"{"access_token":"wns-access","expires_in":3600}"#.to_owned(),
            )
        } else {
            (StatusCode::OK, String::new())
        }
    })
    .await;
    let credentials = WnsCredentials::new("tenant", "client", "secret")
        .with_token_endpoint(&format!("{}/token", microsoft.base))
        .expect("an absolute URI");
    let served = served_with(&fixture, Some(PushConfig::default().with_wns(credentials))).await;
    let token = Token::Wns {
        channel_uri: format!("{}/channel", microsoft.base),
        expires: SystemTime::now() + Duration::from_hours(240),
        keys: Some(device_keys()),
    };
    let session = bound(&served, token, true).await;
    let waker = served.handle.push_waker().expect("push is on");
    assert_eq!(
        waker.wake(session).await.expect("the binding reads"),
        Wake::Queued
    );
    let received = microsoft.arrived(2).await;
    assert_eq!(received[0].form("grant_type"), "client_credentials");
    assert_eq!(received[0].form("client_id"), "client");
    assert_eq!(
        received[0].form("scope"),
        "https://wns.windows.com/.default"
    );
    let push = &received[1];
    assert_eq!(push.path, "/channel");
    assert_eq!(push.header("authorization"), "Bearer wns-access");
    assert_eq!(push.header("x-wns-type"), "wns/raw");
}
