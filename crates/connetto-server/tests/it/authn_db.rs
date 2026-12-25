//! Needs Docker: the fixture starts its own Postgres.
//!
//! Exercises [`DbAuthStore`]: identity resolution through the default hooks,
//! session creation and liveness, how a session began and when it last
//! refreshed, rotating refresh with reuse detection, and revocation.

use std::time::Duration;

use connetto_schema::{login_sessions, users};
use connetto_server::{
    AuthConfig, AuthStoreError, DbAuthStore, DefaultAuthHooks, EndCause, IssuedSession,
    ResolvedIdentity, RetainedProviderToken, SessionOrigin,
};
use connetto_test_harness::Fixture;
use diesel::{ExpressionMethods as _, QueryDsl as _};
use diesel_async::pooled_connection::bb8::Pool;
use diesel_async::{AsyncPgConnection, RunQueryDsl};

use connetto_server::defaults::ConnettoDefaults;

/// Build the default-schema store with deterministic UUID v5 identity resolution.
fn build_store(pool: &Pool<AsyncPgConnection>) -> DbAuthStore<ConnettoDefaults> {
    DbAuthStore::new(
        pool.clone(),
        AuthConfig::default().refresh_lifetimes(),
        std::sync::Arc::new(DefaultAuthHooks),
    )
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

/// A sign-in through the provider configured as `google`.
fn origin() -> SessionOrigin {
    SessionOrigin {
        provider: "google".to_owned(),
    }
}

/// Sign `subject` in on `store`, retaining no provider token and reading no
/// ban list.
async fn sign_in(store: &DbAuthStore<ConnettoDefaults>, subject: &str) -> IssuedSession {
    store
        .sign_in(&identity(subject), origin(), None, None)
        .await
        .expect("sign in")
        .0
}

/// The default hooks provision core's `users` row of an account signing in
/// for the first time, so a deployment on them needs no hooks of its own.
#[tokio::test]
async fn default_hooks_sign_a_new_account_in() {
    let fixture = Fixture::acquire().await;
    let store = build_store(fixture.admin());
    let first = sign_in(&store, "newcomer").await;
    let again = sign_in(&store, "newcomer").await;
    let account = connetto_server::deterministic_uuid("https://issuer.example", "newcomer");
    assert_eq!(
        (first.context.user_id, again.context.user_id),
        (account, account)
    );
    let mut connection = fixture.admin().get().await.expect("connection");
    let registered: i64 = users::table
        .filter(users::id.eq(account))
        .count()
        .get_result(&mut connection)
        .await
        .expect("read users");
    assert_eq!(registered, 1, "one users row for the account");
}

/// Every way a session is revoked forgets its retained provider tokens, the
/// only copy connetto can reach (R105 decision 5).
#[tokio::test]
async fn db_store_forgets_the_provider_tokens_of_every_revoked_session() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let store = build_store(fixture.admin());
    let token = RetainedProviderToken {
        issuer: "https://issuer.example".to_owned(),
        access_token: "provider-access".to_owned(),
        refresh_token: Some("provider-refresh".to_owned()),
        expires_in: None,
    };
    let mut sessions = Vec::new();
    for subject in ["revoked", "owned", "others", "stolen", "restored"] {
        let (issued, _) = store
            .sign_in(&identity(subject), origin(), Some(&token), None)
            .await
            .expect("sign in retaining the provider token");
        sessions.push(issued);
    }
    let [revoked, owned, others, stolen, restored] = sessions.as_slice() else {
        unreachable!("five sessions");
    };

    store
        .revoke_session(revoked.session_id, EndCause::Revoked)
        .await
        .expect("revoke");
    assert!(
        store
            .end_owned(
                &owned.context.user_id,
                owned.session_id,
                EndCause::EndedByOwner
            )
            .await
            .expect("end")
    );
    assert_eq!(
        store
            .end_all_of(&others.context.user_id, None, EndCause::EndedAll)
            .await
            .expect("end all"),
        vec![others.session_id]
    );
    store
        .rotate_refresh(&stolen.refresh_token)
        .await
        .expect("rotate");
    assert!(matches!(
        store.rotate_refresh(&stolen.refresh_token).await,
        Err(AuthStoreError::Reuse { .. })
    ));
    for session in [revoked, owned, others, stolen] {
        assert!(
            store
                .retained_provider_token(session.session_id)
                .await
                .expect("read")
                .is_none(),
            "a revoked session keeps no provider token"
        );
    }
    assert!(
        store
            .retained_provider_token(restored.session_id)
            .await
            .expect("read")
            .is_some(),
        "a live session keeps its provider token"
    );
    store.revoke_every_session().await.expect("revoke every");
    assert!(
        store
            .retained_provider_token(restored.session_id)
            .await
            .expect("read")
            .is_none(),
        "revoking every session forgets every provider token"
    );
}

/// The database store keeps the list-and-end contract, a session past its
/// idle deadline no longer listed as a place anyone is signed in.
#[tokio::test]
async fn db_store_lists_and_ends_one_persons_sessions() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let store = build_store(fixture.admin());
    let mut frank = Vec::new();
    for _ in 0..4 {
        frank.push(sign_in(&store, "frank").await);
    }
    let grace = sign_in(&store, "grace").await;
    let mut conn = fixture.admin().get().await.expect("connection");
    diesel::update(
        login_sessions::table.find(rosetta_uuid::Uuid::from(*frank[3].session_id.as_uuid())),
    )
    .set((
        login_sessions::created_at.eq(diesel::dsl::sql::<rosetta_utc::diesel_impls::TimestampUTC>(
            "now() - interval '2 minutes'",
        )),
        login_sessions::idle_deadline.eq(
            diesel::dsl::sql::<rosetta_utc::diesel_impls::TimestampUTC>(
                "now() - interval '1 minute'",
            ),
        ),
    ))
    .execute(&mut conn)
    .await
    .expect("lapse a session");

    super::session_contract::ends_only_the_persons_sessions(
        &store,
        &frank[0].context.user_id,
        [
            frank[0].session_id,
            frank[1].session_id,
            frank[2].session_id,
        ],
        grace.session_id,
    )
    .await;
}

/// A session records how it began by the database's clock, and a refresh
/// stamps its last refresh time.
#[tokio::test]
async fn db_store_records_how_a_session_began_and_when_it_last_refreshed() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let store = build_store(fixture.admin());
    let issued = sign_in(&store, "iris").await;

    let began = store
        .session_record(issued.session_id)
        .await
        .expect("read")
        .expect("the session is recorded");
    assert_eq!(began.session_id, issued.session_id);
    assert_eq!(began.user_id, issued.context.user_id);
    assert_eq!(began.provider, "google");
    assert_eq!(began.issuer, "https://issuer.example");
    assert_eq!(began.created_at, issued.created_at);
    assert_eq!(began.refreshed_at, None, "never refreshed yet");

    store
        .rotate_refresh(&issued.refresh_token)
        .await
        .expect("rotate");
    let refreshed = store
        .session_record(issued.session_id)
        .await
        .expect("read")
        .expect("the session is recorded")
        .refreshed_at
        .expect("the refresh is stamped");
    assert!(
        refreshed >= began.created_at,
        "a refresh follows the sign-in"
    );
    assert!(
        store
            .session_record(connetto_server::SessionId::from_uuid(uuid::Uuid::new_v4()))
            .await
            .expect("read")
            .is_none(),
        "an unknown session has no record"
    );
}

static PG_SERIAL: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

#[tokio::test]
async fn db_store_creates_resolves_rotates_and_revokes() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let store = build_store(fixture.admin());

    // Two logins for the same (issuer, subject) resolve to one deployment-owned
    // user id through the default hooks, and each is its own live session.
    let first = sign_in(&store, "frank").await;
    let second = sign_in(&store, "frank").await;
    assert_eq!(
        first.context.user_id, second.context.user_id,
        "same identity resolves to one user id",
    );
    assert_ne!(first.session_id, second.session_id, "distinct sessions");
    assert!(
        store.session_is_live(first.session_id).await.expect("live"),
        "fresh session is live",
    );

    // Rotation returns a new refresh token; the old one is now a rotated-out
    // token whose reuse is theft and revokes the session.
    let rotated = store
        .rotate_refresh(&first.refresh_token)
        .await
        .expect("rotate");
    assert_ne!(rotated.refresh_token, first.refresh_token, "token rotates");
    assert_eq!(rotated.context.user_id, first.context.user_id);

    let reuse = store.rotate_refresh(&first.refresh_token).await;
    assert!(
        matches!(reuse, Err(AuthStoreError::Reuse { session_id }) if session_id == first.session_id),
        "reused refresh token is theft naming its own session, got {reuse:?}",
    );
    assert!(
        !store.session_is_live(first.session_id).await.expect("live"),
        "reuse revoked the session",
    );
    let after = store.rotate_refresh(&rotated.refresh_token).await;
    assert!(
        matches!(after, Err(AuthStoreError::NotFound)),
        "the rotated token is dead after reuse revoked the session, got {after:?}",
    );

    // Explicit revocation kills the still-live second session.
    assert!(
        store
            .session_is_live(second.session_id)
            .await
            .expect("live")
    );
    store
        .revoke_session(second.session_id, EndCause::Revoked)
        .await
        .expect("revoke");
    assert!(
        !store
            .session_is_live(second.session_id)
            .await
            .expect("live"),
        "revoked session is not live",
    );
}

#[tokio::test]
async fn db_store_retains_and_replaces_provider_tokens() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let store = build_store(fixture.admin());
    let issued = sign_in(&store, "grace").await;

    // No retained token yet.
    assert!(
        store
            .retained_provider_token(issued.session_id)
            .await
            .expect("read")
            .is_none(),
    );

    // Store, then read back. An hour of lifetime outlives the store's
    // thirty-second margin, so the access token can still be used.
    let first = RetainedProviderToken {
        issuer: "https://issuer.example".to_owned(),
        access_token: "provider-access-1".to_owned(),
        refresh_token: Some("provider-refresh-1".to_owned()),
        expires_in: Some(Duration::from_secs(3600)),
    };
    store
        .set_retained_provider_token(issued.session_id, &first)
        .await
        .expect("store");
    let read = store
        .retained_provider_token(issued.session_id)
        .await
        .expect("read")
        .expect("present");
    assert_eq!(read.access_token, "provider-access-1");
    assert_eq!(read.refresh_token.as_deref(), Some("provider-refresh-1"));
    assert_eq!(read.issuer, "https://issuer.example");
    assert!(read.still_valid, "an hour of lifetime outlives the margin");

    // A second store upserts, replacing the row.
    let second = RetainedProviderToken {
        issuer: "https://issuer.example".to_owned(),
        access_token: "provider-access-2".to_owned(),
        refresh_token: None,
        expires_in: None,
    };
    store
        .set_retained_provider_token(issued.session_id, &second)
        .await
        .expect("store");
    let read = store
        .retained_provider_token(issued.session_id)
        .await
        .expect("read")
        .expect("present");
    assert_eq!(read.access_token, "provider-access-2");
    assert_eq!(read.refresh_token, None);
    assert!(read.still_valid, "no stated lifetime means no expiry");

    // A lifetime shorter than the margin is already spent as the database
    // reads it.
    let third = RetainedProviderToken {
        issuer: "https://issuer.example".to_owned(),
        access_token: "provider-access-3".to_owned(),
        refresh_token: None,
        expires_in: Some(Duration::from_secs(10)),
    };
    store
        .set_retained_provider_token(issued.session_id, &third)
        .await
        .expect("store");
    let read = store
        .retained_provider_token(issued.session_id)
        .await
        .expect("read")
        .expect("present");
    assert!(
        !read.still_valid,
        "ten seconds of lifetime is inside the margin"
    );
}

/// A deadline the database clock has passed is refused by the store, the
/// process clock out of the picture.
#[tokio::test]
async fn db_store_refuses_a_session_whose_deadline_lapsed_in_the_database() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let store = build_store(fixture.admin());
    let issued = sign_in(&store, "harry").await;

    let mut conn = fixture.admin().get().await.expect("connection");
    diesel::update(
        login_sessions::table.find(rosetta_uuid::Uuid::from(*issued.session_id.as_uuid())),
    )
    .set((
        login_sessions::created_at.eq(diesel::dsl::sql::<rosetta_utc::diesel_impls::TimestampUTC>(
            "now() - interval '2 minutes'",
        )),
        login_sessions::idle_deadline.eq(
            diesel::dsl::sql::<rosetta_utc::diesel_impls::TimestampUTC>(
                "now() - interval '1 minute'",
            ),
        ),
        login_sessions::absolute_deadline.eq(diesel::dsl::sql::<
            rosetta_utc::diesel_impls::TimestampUTC,
        >("now() - interval '1 minute'")),
    ))
    .execute(&mut conn)
    .await
    .expect("backdate the deadlines");

    assert!(
        !store
            .session_is_live(issued.session_id)
            .await
            .expect("live"),
        "a lapsed absolute deadline is not live"
    );
    let refused = store.rotate_refresh(&issued.refresh_token).await;
    assert!(
        matches!(refused, Err(AuthStoreError::Expired)),
        "rotation refuses a session whose deadlines lapsed, got {refused:?}"
    );
}

/// A session whose idle deadline the database clock has passed is not live,
/// although its absolute ceiling is hours away, so the handshake refuses it as
/// a refresh does.
#[tokio::test]
async fn db_store_holds_a_session_past_its_idle_deadline_dead() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let store = build_store(fixture.admin());
    let issued = sign_in(&store, "iris").await;
    let mut conn = fixture.admin().get().await.expect("connection");
    diesel::update(
        login_sessions::table.find(rosetta_uuid::Uuid::from(*issued.session_id.as_uuid())),
    )
    .set((
        login_sessions::created_at.eq(diesel::dsl::sql::<rosetta_utc::diesel_impls::TimestampUTC>(
            "now() - interval '2 minutes'",
        )),
        login_sessions::idle_deadline.eq(
            diesel::dsl::sql::<rosetta_utc::diesel_impls::TimestampUTC>(
                "now() - interval '1 minute'",
            ),
        ),
    ))
    .execute(&mut conn)
    .await
    .expect("lapse the idle deadline");

    assert!(
        !store
            .session_is_live(issued.session_id)
            .await
            .expect("live"),
        "a lapsed idle deadline is not live"
    );
    assert!(matches!(
        store.rotate_refresh(&issued.refresh_token).await,
        Err(AuthStoreError::Expired)
    ));
}

#[tokio::test]
async fn db_store_refuses_refresh_for_an_unknown_session() {
    let fixture = Fixture::acquire().await;
    let store = build_store(fixture.admin());
    let issued = sign_in(&store, "unknown").await;
    diesel::delete(
        login_sessions::table.find(rosetta_uuid::Uuid::from(*issued.session_id.as_uuid())),
    )
    .execute(&mut fixture.admin().get().await.expect("connection"))
    .await
    .expect("delete session");
    assert!(matches!(
        store.rotate_refresh(&issued.refresh_token).await,
        Err(AuthStoreError::NotFound)
    ));
}

#[tokio::test]
async fn db_store_refuses_refresh_for_a_blocked_account() {
    use connetto_schema::platform_user_blocks;

    let fixture = Fixture::acquire().await;
    let store = build_store(fixture.admin());
    let issued = sign_in(&store, "blocked").await;
    let mut connection = fixture.admin().get().await.expect("connection");
    diesel::insert_into(platform_user_blocks::table)
        .values((
            platform_user_blocks::id.eq(issued.context.user_id),
            platform_user_blocks::reason.eq("abuse"),
        ))
        .execute(&mut connection)
        .await
        .expect("block user");
    diesel::update(
        login_sessions::table.find(rosetta_uuid::Uuid::from(*issued.session_id.as_uuid())),
    )
    .set(login_sessions::revoked_at.eq(None::<rosetta_utc::TimestampUTC>))
    .execute(&mut connection)
    .await
    .expect("restore session beneath block");
    drop(connection);
    assert!(matches!(
        store.rotate_refresh(&issued.refresh_token).await,
        Err(AuthStoreError::Banned)
    ));
}
