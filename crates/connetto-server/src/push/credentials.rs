//! The credentials each push provider authenticates the server with, and the
//! short-lived access credential each one mints from them.

use super::sender::{Http, Lane};
use core::fmt;
use core::time::Duration;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use pushups_sender::http::{self, Request, Uri, header::CONTENT_TYPE};
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use serde_json::{Value, json};
use std::time::SystemTime;
use tokio::time::Instant;

pub use pushups_sender::apns::Environment as ApnsEnvironment;

/// The OAuth scope an FCM HTTP v1 access token carries.
const FCM_SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";
/// The OAuth scope a WNS access token carries.
const WNS_SCOPE: &str = "https://wns.windows.com/.default";
/// How long before its stated expiry an exchanged access token is replaced.
const EXCHANGE_MARGIN: Duration = Duration::from_mins(1);
/// How long an APNs provider token is reused, inside Apple's 20 to 60 minute window.
const APNS_TOKEN_LIFE: Duration = Duration::from_mins(40);
/// The `exp` a VAPID JWT states, within RFC 8292's 24 hours.
const VAPID_CLAIM_LIFE: Duration = Duration::from_hours(12);
/// How long a VAPID JWT is reused, half its stated life.
const VAPID_TOKEN_LIFE: Duration = Duration::from_hours(6);

/// A provider credential that cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum CredentialError {
    /// The FCM service-account JSON lacks a field or is not JSON.
    #[error("the service account is unusable: {0}")]
    ServiceAccount(String),
    /// A private key does not parse or cannot sign.
    #[error("the private key is unusable: {0}")]
    Key(String),
    /// An endpoint is not an absolute URI.
    #[error("the endpoint {0} is not an absolute URI")]
    Endpoint(String),
}

/// An FCM HTTP v1 sender's Firebase service account.
#[derive(Clone)]
pub struct FcmCredentials {
    project_id: String,
    client_email: String,
    key_id: Option<String>,
    key: EncodingKey,
    token_uri: String,
    endpoint: Option<Uri>,
}

impl FcmCredentials {
    /// Reads the service-account key file Firebase issues.
    ///
    /// # Errors
    ///
    /// [`CredentialError::ServiceAccount`] when a field is missing, and
    /// [`CredentialError::Key`] when its private key cannot sign RS256.
    pub fn from_service_account(json: &str) -> Result<Self, CredentialError> {
        let account: Value = serde_json::from_str(json)
            .map_err(|error| CredentialError::ServiceAccount(error.to_string()))?;
        let field = |name: &str| {
            account
                .get(name)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| CredentialError::ServiceAccount(format!("no {name}")))
        };
        let key = EncodingKey::from_rsa_pem(field("private_key")?.as_bytes())
            .map_err(|error| CredentialError::Key(error.to_string()))?;
        signs(Algorithm::RS256, &key)?;
        Ok(Self {
            project_id: field("project_id")?,
            client_email: field("client_email")?,
            key_id: field("private_key_id").ok(),
            key,
            token_uri: field("token_uri")?,
            endpoint: None,
        })
    }

    /// Sends to `origin` instead of `https://fcm.googleapis.com`, for a relay or a test double.
    ///
    /// # Errors
    ///
    /// [`CredentialError::Endpoint`] when `origin` has no scheme or host.
    pub fn with_endpoint(mut self, origin: &str) -> Result<Self, CredentialError> {
        self.endpoint = Some(origin_of(origin)?);
        Ok(self)
    }

    pub(crate) fn project_id(&self) -> &str {
        &self.project_id
    }

    pub(crate) fn endpoint(&self) -> Option<&Uri> {
        self.endpoint.as_ref()
    }

    async fn mint(&self, http: &dyn Http) -> Result<Minted, MintError> {
        let now = unix_now();
        let mut header = Header::new(Algorithm::RS256);
        header.kid.clone_from(&self.key_id);
        let assertion = jsonwebtoken::encode(
            &header,
            &json!({
                "iss": self.client_email,
                "scope": FCM_SCOPE,
                "aud": self.token_uri,
                "iat": now,
                "exp": now + 3600,
            }),
            &self.key,
        )
        .map_err(|error| MintError::Refused(error.to_string()))?;
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
            .append_pair("assertion", &assertion)
            .finish();
        exchange(http, &self.token_uri, body).await
    }
}

impl fmt::Debug for FcmCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FcmCredentials")
            .field("project_id", &self.project_id)
            .field("client_email", &self.client_email)
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

/// The alert a visible APNs push shows when the device cannot decrypt it, which
/// iOS displays as it is, so it carries nothing private.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApnsAlert {
    /// The alert's title, when it has one.
    pub title: Option<String>,
    /// The alert's body.
    pub body: String,
}

/// An APNs sender's token-based authentication key and the app it pushes to.
#[derive(Clone)]
pub struct ApnsCredentials {
    key: EncodingKey,
    key_id: String,
    team_id: String,
    topic: String,
    environment: ApnsEnvironment,
    alert: ApnsAlert,
    endpoint: Option<Uri>,
}

impl ApnsCredentials {
    /// The `.p8` key `key_pem` with its `key_id`, of team `team_id`, pushing to
    /// the app whose bundle identifier is `topic` on the `environment` its
    /// builds register with, showing `alert` when a visible push cannot be
    /// decrypted.
    ///
    /// # Errors
    ///
    /// [`CredentialError::Key`] when `key_pem` is not a P-256 PKCS#8 key.
    pub fn new(
        key_pem: &[u8],
        key_id: impl Into<String>,
        team_id: impl Into<String>,
        topic: impl Into<String>,
        environment: ApnsEnvironment,
        alert: ApnsAlert,
    ) -> Result<Self, CredentialError> {
        let key = EncodingKey::from_ec_pem(key_pem)
            .map_err(|error| CredentialError::Key(error.to_string()))?;
        signs(Algorithm::ES256, &key)?;
        Ok(Self {
            key,
            key_id: key_id.into(),
            team_id: team_id.into(),
            topic: topic.into(),
            environment,
            alert,
            endpoint: None,
        })
    }

    /// Sends to `origin` instead of the environment's Apple host, for a relay
    /// or a test double. It must speak HTTP/2.
    ///
    /// # Errors
    ///
    /// [`CredentialError::Endpoint`] when `origin` has no scheme or host.
    pub fn with_endpoint(mut self, origin: &str) -> Result<Self, CredentialError> {
        self.endpoint = Some(origin_of(origin)?);
        Ok(self)
    }

    pub(crate) fn topic(&self) -> &str {
        &self.topic
    }

    pub(crate) const fn environment(&self) -> ApnsEnvironment {
        self.environment
    }

    pub(crate) const fn alert(&self) -> &ApnsAlert {
        &self.alert
    }

    pub(crate) fn endpoint(&self) -> Option<&Uri> {
        self.endpoint.as_ref()
    }

    fn mint(&self) -> Result<Minted, MintError> {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(self.key_id.clone());
        let token = jsonwebtoken::encode(
            &header,
            &json!({ "iss": self.team_id, "iat": unix_now() }),
            &self.key,
        )
        .map_err(|error| MintError::Refused(error.to_string()))?;
        Ok(Minted {
            value: format!("bearer {token}"),
            expires: Instant::now() + APNS_TOKEN_LIFE,
        })
    }
}

impl fmt::Debug for ApnsCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ApnsCredentials")
            .field("key_id", &self.key_id)
            .field("team_id", &self.team_id)
            .field("topic", &self.topic)
            .field("environment", &self.environment)
            .field("alert", &self.alert)
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

/// A Web Push sender's VAPID key pair, RFC 8292, which also serves `UnifiedPush`.
#[derive(Clone)]
pub struct VapidCredentials {
    key: EncodingKey,
    public_key: String,
    subject: String,
}

impl VapidCredentials {
    /// The P-256 PKCS#8 private key `key_pem`, whose public half the web app
    /// subscribes with, and the `subject` a push service may contact, a
    /// `mailto:` or `https:` URI.
    ///
    /// # Errors
    ///
    /// [`CredentialError::Key`] when `key_pem` is not a P-256 PKCS#8 key.
    pub fn new(key_pem: &[u8], subject: impl Into<String>) -> Result<Self, CredentialError> {
        let der = pem::parse(key_pem).map_err(|error| CredentialError::Key(error.to_string()))?;
        let pair = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            der.contents(),
            &ring::rand::SystemRandom::new(),
        )
        .map_err(|error| CredentialError::Key(error.to_string()))?;
        let public_key = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            pair.public_key(),
        );
        let key = EncodingKey::from_ec_pem(key_pem)
            .map_err(|error| CredentialError::Key(error.to_string()))?;
        Ok(Self {
            key,
            public_key,
            subject: subject.into(),
        })
    }

    /// The uncompressed public key, base64url without padding, the
    /// `applicationServerKey` a web app subscribes with.
    #[must_use]
    pub fn public_key(&self) -> &str {
        &self.public_key
    }

    fn mint(&self, origin: &str) -> Result<Minted, MintError> {
        let token = jsonwebtoken::encode(
            &Header::new(Algorithm::ES256),
            &json!({
                "aud": origin,
                "exp": unix_now() + VAPID_CLAIM_LIFE.as_secs(),
                "sub": self.subject,
            }),
            &self.key,
        )
        .map_err(|error| MintError::Refused(error.to_string()))?;
        Ok(Minted {
            value: format!("vapid t={token}, k={}", self.public_key),
            expires: Instant::now() + VAPID_TOKEN_LIFE,
        })
    }
}

impl fmt::Debug for VapidCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VapidCredentials")
            .field("public_key", &self.public_key)
            .field("subject", &self.subject)
            .finish_non_exhaustive()
    }
}

/// A WNS sender's Microsoft Entra app registration, whose client-credentials
/// token WNS accepts.
#[derive(Clone)]
pub struct WnsCredentials {
    client_id: String,
    client_secret: String,
    token_endpoint: String,
}

impl WnsCredentials {
    /// The app registration `client_id` with its `client_secret`, in Entra
    /// tenant `tenant_id`.
    pub fn new(
        tenant_id: &str,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
    ) -> Self {
        Self {
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            token_endpoint: format!(
                "https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
            ),
        }
    }

    /// Asks `url` for access tokens instead of the tenant's Entra endpoint, for
    /// a relay or a test double.
    ///
    /// # Errors
    ///
    /// [`CredentialError::Endpoint`] when `url` has no scheme or host.
    pub fn with_token_endpoint(mut self, url: &str) -> Result<Self, CredentialError> {
        origin_of(url)?;
        url.clone_into(&mut self.token_endpoint);
        Ok(self)
    }

    async fn mint(&self, http: &dyn Http) -> Result<Minted, MintError> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "client_credentials")
            .append_pair("client_id", &self.client_id)
            .append_pair("client_secret", &self.client_secret)
            .append_pair("scope", WNS_SCOPE)
            .finish();
        exchange(http, &self.token_endpoint, body).await
    }
}

impl fmt::Debug for WnsCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WnsCredentials")
            .field("client_id", &self.client_id)
            .field("token_endpoint", &self.token_endpoint)
            .finish_non_exhaustive()
    }
}

/// An access credential, the whole `Authorization` header value, and when it
/// stops being reused.
#[derive(Debug, Clone)]
pub(crate) struct Minted {
    pub(crate) value: String,
    pub(crate) expires: Instant,
}

/// A failed mint.
#[derive(Debug)]
pub(crate) enum MintError {
    /// The provider refused the server's credentials, or they cannot sign.
    Refused(String),
    /// The exchange failed on the provider's side or got no answer.
    Unavailable(String),
}

/// What mints one provider's access credential.
#[derive(Debug, Clone)]
pub(crate) enum Minter {
    Fcm(FcmCredentials),
    Apns(ApnsCredentials),
    Wns(WnsCredentials),
    /// VAPID for one push service origin.
    Vapid(VapidCredentials, String),
}

impl Minter {
    pub(crate) async fn mint(&self, http: &dyn Http) -> Result<Minted, MintError> {
        match self {
            Self::Fcm(credentials) => credentials.mint(http).await,
            Self::Apns(credentials) => credentials.mint(),
            Self::Wns(credentials) => credentials.mint(http).await,
            Self::Vapid(credentials, origin) => credentials.mint(origin),
        }
    }
}

/// Posts an OAuth token request and reads its access token.
async fn exchange(http: &dyn Http, url: &str, body: String) -> Result<Minted, MintError> {
    let request = Request::post(url)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body.into_bytes())
        .map_err(|error| MintError::Refused(error.to_string()))?;
    let response = http
        .send(Lane::Any, request)
        .await
        .map_err(|no_answer| MintError::Unavailable(no_answer.0))?;
    let status = response.status();
    let text = String::from_utf8_lossy(response.body()).into_owned();
    if status == http::StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
        return Err(MintError::Unavailable(format!("{status} {text}")));
    }
    if !status.is_success() {
        return Err(MintError::Refused(format!("{status} {text}")));
    }
    let answer: Value = serde_json::from_slice(response.body())
        .map_err(|error| MintError::Unavailable(error.to_string()))?;
    let token = answer
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or_else(|| MintError::Unavailable("no access_token".to_owned()))?;
    let life = answer
        .get("expires_in")
        .and_then(Value::as_u64)
        .map_or(Duration::ZERO, Duration::from_secs);
    Ok(Minted {
        value: format!("Bearer {token}"),
        expires: Instant::now() + life.saturating_sub(EXCHANGE_MARGIN),
    })
}

/// Fails unless `key` signs a JWT under `algorithm`.
fn signs(algorithm: Algorithm, key: &EncodingKey) -> Result<(), CredentialError> {
    jsonwebtoken::encode(&Header::new(algorithm), &json!({}), key)
        .map(drop)
        .map_err(|error| CredentialError::Key(error.to_string()))
}

/// The scheme and authority of an absolute URI.
fn origin_of(text: &str) -> Result<Uri, CredentialError> {
    let parts = text
        .parse::<Uri>()
        .map_err(|_| CredentialError::Endpoint(text.to_owned()))?
        .into_parts();
    let (Some(scheme), Some(authority)) = (parts.scheme, parts.authority) else {
        return Err(CredentialError::Endpoint(text.to_owned()));
    };
    Uri::builder()
        .scheme(scheme)
        .authority(authority)
        .path_and_query("/")
        .build()
        .map_err(|_| CredentialError::Endpoint(text.to_owned()))
}

/// Seconds since the Unix epoch, the JWT clock.
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}
