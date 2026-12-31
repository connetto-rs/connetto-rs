//! Share-link issuance under the caller's policies.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use connetto_core::SessionId;
use connetto_core::auth::{
    AuthContext, CapabilitySubject, Principal, ShareLinkKey, Subject, VerifiedSession,
};
use connetto_core::messages::Grant;
use connetto_schema::account_events;
use connetto_schema::authz_account_operation::AccountOperation;
use connetto_server::{AuthConfig, CapabilityIssuer, ShareError, TokenAuthority};
use connetto_test_harness::Fixture;
use connetto_test_harness::share_links::{self, ShareFixture};
use diesel::{ExpressionMethods as _, QueryDsl as _};
use diesel_async::RunQueryDsl as _;
use rosetta_uuid::Uuid;

/// The columns a `capability_minted` row fills or leaves empty.
#[derive(diesel::Queryable, Debug, PartialEq, Eq)]
struct MintRow {
    user: Option<Uuid>,
    table: Option<String>,
    row_namespace: Option<Uuid>,
    row: Option<Uuid>,
    subject_namespace: Option<Uuid>,
    subject: Option<Uuid>,
}

/// Every `capability_minted` row of `sessions`, in the order they were
/// written.
async fn mint_rows(fixture: &Fixture, sessions: &[SessionId]) -> Vec<MintRow> {
    account_events::table
        .filter(
            account_events::session_id.eq_any(
                sessions
                    .iter()
                    .map(|session| Uuid::from(*session.as_uuid()))
                    .collect::<Vec<_>>(),
            ),
        )
        .filter(account_events::operation.eq(AccountOperation::CapabilityMinted))
        .order(account_events::id)
        .select((
            account_events::user_id,
            account_events::table_name,
            account_events::row_namespace_id,
            account_events::row_id,
            account_events::subject_namespace_id,
            account_events::subject_id,
        ))
        .load(&mut fixture.admin().get().await.expect("a connection"))
        .await
        .expect("read the mint rows")
}

fn caller(identity: Option<&str>, links: &[ShareLinkKey]) -> Principal {
    let session_id = SessionId::from_token_hash(identity.unwrap_or("anonymous"));
    let mut principal = Principal::unidentified(session_id);
    if let Some(identity) = identity {
        principal
            .accept(Subject::Identity(VerifiedSession {
                context: Some(AuthContext::new(connetto_test_harness::ids::user(identity))),
                acting_app: None,
                session_id,
                bot_list: None,
                verified_email: None,
            }))
            .expect("one identity");
    }
    for link in links {
        principal
            .accept(Subject::Capability(CapabilitySubject::new(*link)))
            .expect("link accepted");
    }
    principal
}

async fn setup(fixture: &Fixture) -> ShareLinkKey {
    let shares = ShareFixture::new(connetto_test_harness::ids::user("alice"));
    shares.seed(fixture.admin()).await;
    let link = ShareLinkKey {
        namespace_id: shares.namespace_id,
        id: "00000000-0000-4000-8000-000000000001"
            .parse()
            .expect("link id"),
    };
    shares.link(fixture.admin(), link).await;
    link
}

fn issuer(fixture: &Fixture, config: &AuthConfig) -> CapabilityIssuer {
    CapabilityIssuer::new(
        Arc::new(TokenAuthority::generate(config).expect("authority")),
        fixture.admin().clone(),
        config,
        fixture.admin().clone(),
    )
}

#[tokio::test]
async fn only_caller_visible_links_are_minted_and_audited() {
    let fixture = Fixture::acquire().await;
    let link = setup(&fixture).await;
    let config = AuthConfig::default();
    let authority = Arc::new(TokenAuthority::generate(&config).expect("authority"));
    let issuer = CapabilityIssuer::new(
        Arc::clone(&authority),
        fixture.admin().clone(),
        &config,
        fixture.admin().clone(),
    );
    let creator = issuer
        .issue(&caller(Some("alice"), &[]), link, None)
        .await
        .expect("creator sees link");
    assert_eq!(creator.key, link);
    let checked = authority
        .check_grant(&Grant::new(creator.token))
        .expect("signed token");
    assert_eq!(
        checked.subject,
        Subject::Capability(CapabilitySubject::new(link))
    );
    let bearer = issuer
        .issue(&caller(None, &[link]), link, None)
        .await
        .expect("anonymous bearer sees link");
    assert_eq!(bearer.key, link);
    for principal in [caller(None, &[]), caller(Some("bob"), &[])] {
        let error = issuer
            .issue(&principal, link, None)
            .await
            .expect_err("link hidden");
        assert!(matches!(error, ShareError::Unauthorized { link: denied } if denied == link));
    }
    let names_the_link = |user| MintRow {
        user,
        table: Some("share_links".to_owned()),
        row_namespace: Some(link.namespace_id),
        row: Some(link.id),
        subject_namespace: None,
        subject: None,
    };
    assert_eq!(
        mint_rows(
            &fixture,
            &["alice", "anonymous", "bob"].map(SessionId::from_token_hash),
        )
        .await,
        [
            names_the_link(Some(connetto_test_harness::ids::user("alice"))),
            names_the_link(None),
        ],
        "one row per certified mint naming the link as its row, none per refusal"
    );
}

/// A mint whose `capability_minted` row cannot be written answers no token.
#[tokio::test]
async fn a_mint_whose_row_cannot_be_written_issues_no_token() {
    let fixture = Fixture::acquire().await;
    let link = setup(&fixture).await;
    fixture
        .exec(
            "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'unaudited') \
             THEN CREATE ROLE unaudited LOGIN PASSWORD 'unaudited'; END IF; END $$",
        )
        .await;
    fixture.exec("REVOKE account_auditor FROM unaudited").await;
    let unaudited =
        connetto_test_harness::pool_for(&connetto_test_harness::server_fixture::with_user_url(
            fixture.admin_url(),
            "unaudited",
            "unaudited",
        ))
        .await;
    let config = AuthConfig::default();
    let issuer = CapabilityIssuer::new(
        Arc::new(TokenAuthority::generate(&config).expect("authority")),
        fixture.admin().clone(),
        &config,
        unaudited,
    );
    let refused = issuer
        .issue(&caller(Some("alice"), &[]), link, None)
        .await
        .expect_err("an unrecorded mint answers no token");
    assert!(
        matches!(refused, ShareError::Unrecorded { link: named, .. } if named == link),
        "{refused:?}"
    );
    assert!(
        mint_rows(&fixture, &[SessionId::from_token_hash("alice")])
            .await
            .is_empty(),
        "the refused mint left no row"
    );
}

#[tokio::test]
async fn an_authenticated_noncreator_bearer_can_mint_its_live_link() {
    let fixture = Fixture::acquire().await;
    let link = setup(&fixture).await;
    let issuer = issuer(&fixture, &AuthConfig::default());
    let minted = issuer
        .issue(&caller(Some("bob"), &[link]), link, None)
        .await
        .expect("authenticated bearer sees its presented link");
    assert_eq!(minted.key, link);
}

#[tokio::test]
async fn changing_grants_does_not_change_the_certified_link_identity() {
    let fixture = Fixture::acquire().await;
    let link = setup(&fixture).await;
    let shares = ShareFixture::new(connetto_test_harness::ids::user("alice"));
    let resource = "00000000-0000-4000-8000-000000000004"
        .parse()
        .expect("resource");
    shares.resource(fixture.admin(), resource).await;
    shares
        .grant(
            fixture.admin(),
            resource,
            link,
            connetto_schema::authz_role::Role::Reader,
        )
        .await;
    let issuer = issuer(&fixture, &AuthConfig::default());
    let bearer = caller(None, &[link]);
    let first = issuer
        .issue(&bearer, link, None)
        .await
        .expect("granted link");
    share_links::revoke_grants(fixture.admin(), link).await;
    let second = issuer
        .issue(&bearer, link, None)
        .await
        .expect("live link without grants");
    assert_eq!(first.key, link);
    assert_eq!(second.key, link);
}

#[tokio::test]
async fn missing_links_and_other_namespaces_are_refused() {
    let fixture = Fixture::acquire().await;
    let link = setup(&fixture).await;
    let issuer = issuer(&fixture, &AuthConfig::default());
    let absent = ShareLinkKey {
        namespace_id: link.namespace_id,
        id: "00000000-0000-4000-8000-000000000002".parse().expect("id"),
    };
    let other_namespace = ShareLinkKey {
        namespace_id: "00000000-0000-4000-8000-000000000003"
            .parse()
            .expect("namespace"),
        id: link.id,
    };
    for missing in [absent, other_namespace] {
        let error = issuer
            .issue(&caller(None, &[missing]), missing, None)
            .await
            .expect_err("missing link");
        assert!(matches!(error, ShareError::Unauthorized { .. }));
    }
}

#[tokio::test]
async fn revoked_and_deleted_links_cannot_be_minted() {
    let fixture = Fixture::acquire().await;
    let link = setup(&fixture).await;
    let issuer = issuer(&fixture, &AuthConfig::default());
    let creator = caller(Some("alice"), &[]);
    issuer.issue(&creator, link, None).await.expect("live link");
    share_links::revoke(fixture.admin(), link).await;
    for principal in [&creator, &caller(None, &[link])] {
        let error = issuer
            .issue(principal, link, None)
            .await
            .expect_err("revoked link");
        assert!(matches!(error, ShareError::Unauthorized { .. }));
    }
    share_links::delete(fixture.admin(), link).await;
    let error = issuer
        .issue(&creator, link, None)
        .await
        .expect_err("deleted link");
    assert!(matches!(error, ShareError::Unauthorized { .. }));
}

#[tokio::test]
async fn expired_links_are_refused_even_to_the_creator() {
    let fixture = Fixture::acquire().await;
    let link = setup(&fixture).await;
    let deadline = "2000-01-01T00:00:00Z".parse().expect("past deadline");
    share_links::expires_at(fixture.admin(), link, Some(deadline)).await;
    let issuer = issuer(&fixture, &AuthConfig::default());
    for principal in [caller(Some("alice"), &[]), caller(None, &[link])] {
        let error = issuer
            .issue(&principal, link, None)
            .await
            .expect_err("expired link");
        assert!(matches!(error, ShareError::Unauthorized { .. }));
    }
}

#[tokio::test]
async fn token_lifetime_is_capped_by_the_link_deadline() {
    let fixture = Fixture::acquire().await;
    let link = setup(&fixture).await;
    let deadline: rosetta_utc::TimestampUTC = (chrono::Utc::now() + chrono::Duration::minutes(5))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        .parse()
        .expect("deadline");
    share_links::expires_at(fixture.admin(), link, Some(deadline)).await;
    let config = AuthConfig::new()
        .with_capability_ttl(Duration::from_secs(600))
        .with_capability_max_ttl(Duration::from_mins(20));
    let authority = Arc::new(TokenAuthority::generate(&config).expect("authority"));
    let issuer = CapabilityIssuer::new(
        Arc::clone(&authority),
        fixture.admin().clone(),
        &config,
        fixture.admin().clone(),
    );
    let principal = caller(Some("alice"), &[]);
    let capped = issuer
        .issue(&principal, link, None)
        .await
        .expect("capped token");
    assert_eq!(
        capped.expires_at,
        SystemTime::try_from(*deadline).expect("system deadline")
    );
    let payload: serde_json::Value =
        serde_json::from_slice(&base64url(capped.token.split('.').nth(1).expect("payload")))
            .expect("claims");
    assert_eq!(
        payload["exp"].as_u64(),
        Some(
            capped
                .expires_at
                .duration_since(SystemTime::UNIX_EPOCH)
                .expect("epoch")
                .as_secs()
        )
    );
    let before = SystemTime::now();
    let shorter = issuer
        .issue(&principal, link, Some(Duration::from_secs(60)))
        .await
        .expect("shorter token");
    assert!(shorter.expires_at >= before + Duration::from_secs(60));
    assert!(shorter.expires_at <= SystemTime::now() + Duration::from_secs(60));
    assert!(shorter.expires_at < capped.expires_at);
}

#[tokio::test]
async fn a_lifetime_over_the_ceiling_is_refused_rather_than_shortened() {
    let fixture = Fixture::acquire().await;
    let link = setup(&fixture).await;
    let config = AuthConfig::new()
        .with_capability_ttl(Duration::from_secs(60))
        .with_capability_max_ttl(Duration::from_secs(600));
    let issuer = issuer(&fixture, &config);
    let principal = caller(Some("alice"), &[]);
    let error = issuer
        .issue(&principal, link, Some(Duration::from_secs(601)))
        .await
        .expect_err("ceiling");
    assert!(matches!(error, ShareError::TtlTooLong { .. }));
    issuer
        .issue(&principal, link, Some(Duration::from_secs(600)))
        .await
        .expect("at ceiling");
}

#[test]
fn an_expired_capability_is_refused() {
    let authority = TokenAuthority::generate(&AuthConfig::default()).expect("authority");
    let link = ShareLinkKey {
        namespace_id: "00000000-0000-4000-8000-000000000001"
            .parse()
            .expect("namespace"),
        id: "00000000-0000-4000-8000-000000000002".parse().expect("id"),
    };
    let subject = CapabilitySubject::new(link);
    let expired = authority
        .mint_capability(
            link,
            SystemTime::now() - Duration::from_secs(3600),
            Duration::from_secs(60),
        )
        .expect("token");
    authority
        .check_grant(&Grant::new(expired))
        .expect_err("expired token");
    let live = authority
        .mint_capability(link, SystemTime::now(), Duration::from_secs(60))
        .expect("token");
    assert_eq!(
        authority
            .check_grant(&Grant::new(live))
            .expect("live token")
            .subject,
        Subject::Capability(subject)
    );
}

#[test]
fn no_minted_token_carries_a_permission() {
    let authority = TokenAuthority::generate(&AuthConfig::default()).expect("authority");
    let link = ShareLinkKey {
        namespace_id: "00000000-0000-4000-8000-000000000001"
            .parse()
            .expect("namespace"),
        id: "00000000-0000-4000-8000-000000000002".parse().expect("id"),
    };
    let token = authority
        .mint_capability(link, SystemTime::now(), Duration::from_secs(60))
        .expect("token");
    let payload = token.split('.').nth(1).expect("payload");
    let claims: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(&base64url(payload)).expect("claims");
    let mut names: Vec<&str> = claims.keys().map(String::as_str).collect();
    names.sort_unstable();
    assert_eq!(names, ["aud", "exp", "iat", "iss", "knd", "link"]);
    assert_eq!(claims["link"], serde_json::to_value(link).expect("link"));
    assert_eq!(claims["knd"], serde_json::Value::String("key".to_owned()));
}

fn base64url(segment: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut output = Vec::with_capacity(segment.len() * 3 / 4);
    let mut accumulator: u32 = 0;
    let mut bits = 0_u32;
    for byte in segment.bytes() {
        let value = ALPHABET
            .iter()
            .position(|candidate| *candidate == byte)
            .expect("base64url character");
        accumulator = (accumulator << 6) | u32::try_from(value).expect("six bits");
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push(u8::try_from((accumulator >> bits) & 0xFF).expect("byte"));
        }
    }
    output
}
