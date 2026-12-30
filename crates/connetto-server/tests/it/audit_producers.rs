//! Every producer records its own operation, and a denial records nothing.
//!
//! Core writes each row in the transaction that changed the session, so the
//! tests read `account_events` right after the call.

use std::sync::Arc;

use connetto_core::Subject;
use connetto_core::messages::Grant;
use connetto_schema::{account_events, authz_account_operation::AccountOperation};
use connetto_server::{
    AuthConfig, AuthHooks, AuthService, CommittedNotice, DefaultAuthHooks, RequestGuard,
    ResolvedIdentity, SessionOrigin, TokenAuthority, TokenPair,
};
use connetto_test_harness::{ConnettoDefaults, Fixture};
use diesel::{ExpressionMethods as _, QueryDsl as _};
use diesel_async::RunQueryDsl as _;

use crate::auth_hooks::Told;

pub(super) async fn service() -> (
    Arc<TokenAuthority>,
    Arc<AuthService<ConnettoDefaults>>,
    Fixture,
) {
    service_with(Arc::new(DefaultAuthHooks)).await
}

/// [`service`] over a store running `hooks`.
async fn service_with(
    hooks: Arc<dyn AuthHooks<ConnettoDefaults>>,
) -> (
    Arc<TokenAuthority>,
    Arc<AuthService<ConnettoDefaults>>,
    Fixture,
) {
    let config = AuthConfig::default();
    let authority = Arc::new(TokenAuthority::generate(&config).expect("generate keypair"));
    let fixture = Fixture::acquire().await;
    let store = fixture
        .auth_store_with(config.refresh_lifetimes(), hooks)
        .await;
    let svc = Arc::new(AuthService::new(
        Arc::clone(&authority),
        store,
        Arc::new(RequestGuard::default()),
    ));
    (authority, svc, fixture)
}

/// The session a minted access token names.
pub(super) fn session_of(
    authority: &TokenAuthority,
    access_token: &str,
) -> connetto_core::SessionId {
    let Subject::Identity(verified) = authority
        .check_grant(&Grant::new(access_token))
        .expect("verify")
        .subject
    else {
        panic!("expected identity subject");
    };
    verified.session_id
}

/// Every operation `account_events` holds for `session`, in order.
async fn session_operations(
    fixture: &Fixture,
    session: connetto_core::SessionId,
) -> Vec<AccountOperation> {
    account_events::table
        .filter(account_events::session_id.eq(rosetta_uuid::Uuid::from(*session.as_uuid())))
        .order(account_events::id)
        .select(account_events::operation)
        .load(&mut fixture.admin().get().await.expect("connection"))
        .await
        .expect("the session's events")
}

/// Every operation `account_events` holds for `user`, in order.
async fn user_operations(fixture: &Fixture, user: rosetta_uuid::Uuid) -> Vec<AccountOperation> {
    account_events::table
        .filter(account_events::user_id.eq(user))
        .order(account_events::id)
        .select(account_events::operation)
        .load(&mut fixture.admin().get().await.expect("connection"))
        .await
        .expect("the user's events")
}

fn identity(subject: &str) -> ResolvedIdentity {
    ResolvedIdentity {
        issuer: "https://issuer.example".to_owned(),
        subject: subject.to_owned(),
        email: None,
        name: None,
        amr: Vec::new(),
        acr: None,
    }
}

/// Sign `subject` in through the provider configured as `google`.
pub(super) async fn login(service: &AuthService<ConnettoDefaults>, subject: &str) -> TokenPair {
    service
        .login(
            &identity(subject),
            SessionOrigin {
                provider: "google".to_owned(),
            },
        )
        .await
        .expect("login")
}

/// A sign-in is `logged_in`, naming the provider and issuer it came through
/// on the row itself, so the row reads on its own once the session row is
/// gone.
#[tokio::test]
async fn a_login_records_its_provider_and_issuer() {
    let (authority, svc, fixture) = service().await;
    let pair = login(&svc, "erin").await;
    let session = rosetta_uuid::Uuid::from(*session_of(&authority, &pair.access_token).as_uuid());
    let events: Vec<(Option<rosetta_uuid::Uuid>, Option<String>, Option<String>)> =
        account_events::table
            .filter(account_events::session_id.eq(session))
            .filter(account_events::operation.eq(AccountOperation::LoggedIn))
            .select((
                account_events::user_id,
                account_events::provider,
                account_events::issuer,
            ))
            .load(&mut fixture.admin().get().await.expect("connection"))
            .await
            .expect("login events");
    assert_eq!(
        events,
        vec![(
            Some(pair.user_id),
            Some("google".to_owned()),
            Some("https://issuer.example".to_owned())
        )]
    );
}

/// The application's hooks hear of each committed sign-in with the session it
/// created and the claims it verified, so it can tell the person.
#[tokio::test]
async fn a_sign_in_tells_the_application() {
    let (told, mut notices) = Told::<ConnettoDefaults>::channel();
    let (authority, svc, _fixture) = service_with(told).await;
    let before = std::time::SystemTime::now();
    let pair = login(&svc, "frank").await;

    // The notice is told before the login returns.
    let notice = notices.try_recv().expect("the sign-in was told");
    let CommittedNotice::SignedIn {
        user_id,
        claims,
        session,
    } = notice
    else {
        panic!("expected a sign-in notice");
    };
    assert!(notices.try_recv().is_err(), "one sign-in, one notice");
    assert_eq!(
        session.session_id,
        session_of(&authority, &pair.access_token)
    );
    assert_eq!(user_id, pair.user_id);
    assert_eq!(session.user_id, pair.user_id);
    assert_eq!(claims.subject, "frank");
    assert_eq!(session.provider, "google");
    assert_eq!(session.issuer, "https://issuer.example");
    assert!(
        session.created_at >= before,
        "the notice carries the sign-in time"
    );
    assert_eq!(session.refreshed_at, None);
}

/// A caller ending their own login is `logged_out`, not the generic revocation.
#[tokio::test]
async fn logout_records_logged_out() {
    let (authority, svc, fixture) = service().await;
    let pair = login(&svc, "alice").await;

    assert!(svc.logout(&pair.refresh_token).await.expect("logout"));

    assert_eq!(
        session_operations(&fixture, session_of(&authority, &pair.access_token)).await,
        [AccountOperation::LoggedIn, AccountOperation::LoggedOut]
    );
}

/// The application revoking a login itself is `session_revoked`.
#[tokio::test]
async fn an_application_revoke_records_session_revoked() {
    let (authority, svc, fixture) = service().await;
    let pair = login(&svc, "bob").await;
    let session = session_of(&authority, &pair.access_token);

    svc.revoke(session).await.expect("revoke");

    assert_eq!(
        session_operations(&fixture, session).await,
        [AccountOperation::LoggedIn, AccountOperation::SessionRevoked]
    );
}

/// The theft defence is `token_replayed`, and that is the whole point of the
/// split: it must not look like an ordinary logout.
#[tokio::test]
async fn token_reuse_records_token_replayed() {
    let (authority, svc, fixture) = service().await;
    let pair = login(&svc, "mallory").await;
    svc.refresh(&pair.refresh_token).await.expect("rotate");

    assert!(
        svc.refresh(&pair.refresh_token).await.is_err(),
        "a replayed refresh token is refused"
    );

    assert_eq!(
        session_operations(&fixture, session_of(&authority, &pair.access_token)).await,
        [AccountOperation::LoggedIn, AccountOperation::TokenReplayed],
        "a stolen credential must be distinguishable from a logout"
    );
}

/// A logout naming no live session changes nothing, so it records nothing.
///
/// The endpoint deliberately answers the same either way, so without this the
/// table would leak whether a guessed token named a real session, turning an
/// audit row into the oracle the endpoint refuses to be.
#[tokio::test]
async fn a_logout_that_revoked_nothing_records_nothing() {
    let (_authority, svc, fixture) = service().await;
    let pair = login(&svc, "carol").await;
    let before = user_operations(&fixture, pair.user_id).await;

    assert!(
        !svc.logout("connetto-not-a-real-token")
            .await
            .expect("logout"),
        "the token names no live session"
    );

    assert_eq!(
        user_operations(&fixture, pair.user_id).await,
        before,
        "nothing changed after the login, so nothing more is recorded"
    );
}

/// A refused login records nothing.
///
/// Denials go to structured logging by the split in `08-authorization.md`,
/// because a caller probing generates one per attempt. This is the half of the
/// split a future change is most likely to break.
#[tokio::test]
async fn denials_never_reach_the_audit_table() {
    let (_authority, svc, fixture) = service().await;
    let pair = login(&svc, "dave").await;
    svc.logout(&pair.refresh_token).await.expect("logout");
    let before = user_operations(&fixture, pair.user_id).await;
    assert_eq!(
        before,
        [AccountOperation::LoggedIn, AccountOperation::LoggedOut]
    );

    // Every refusal available on this surface: a rotated token for a dead
    // session, a refresh of a token that never existed, and a second logout.
    assert!(svc.refresh(&pair.refresh_token).await.is_err());
    assert!(svc.refresh("connetto-nonsense").await.is_err());
    assert!(!svc.logout(&pair.refresh_token).await.expect("logout"));

    assert_eq!(
        user_operations(&fixture, pair.user_id).await,
        before,
        "a refusal is a denial and belongs in the log, not this table"
    );
}
