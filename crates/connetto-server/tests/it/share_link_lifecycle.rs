use connetto_core::auth::ShareLinkKey;
use connetto_test_harness::share_links;
use pg_walstream::{ChangeEvent, ColumnValue, Lsn, ReplicaIdentity, RowData};
use subql::{PgChangeEvent, PgCommitPosition, PgLsn, PgXid};

use super::*;
use crate::share_link_fixture::{FIRST, SECOND, link};

const FUTURE: u64 = 4_102_444_800;

fn strict_settings() -> Settings {
    Settings {
        throttle: Some(ThrottleConfig::new().with_anonymous(
            TierLimits::anonymous().with_credential_refusals(1, Duration::from_secs(600)),
        )),
        ..Settings::default()
    }
}

async fn open(manager: &Manager, grants: &[&str]) -> LoopbackTransport {
    let (server, mut client) = loopback();
    let manager = Arc::clone(manager);
    tokio::spawn(async move { manager.serve(server).await });
    client
        .send_control(ControlMessage::Handshake(
            Handshake::new(PROTOCOL_VERSION, "link-lifecycle")
                .with_grants(grants.iter().map(|grant| Grant::new(*grant))),
        ))
        .await
        .expect("send handshake");
    client
}

async fn fence(client: &mut LoopbackTransport, nonce: u64) -> Vec<ControlMessage> {
    client
        .send_control(ControlMessage::Ping(Ping { nonce }))
        .await
        .expect("send fence");
    tokio::time::timeout(
        Duration::from_secs(10),
        controls_until(
            client,
            |message| matches!(message, ControlMessage::Pong(pong) if pong.nonce == nonce),
        ),
    )
    .await
    .expect("receive correlated fence")
}

fn dropped(frames: &[ControlMessage]) -> Vec<ShareLinkKey> {
    let mut links: Vec<_> = frames
        .iter()
        .flat_map(|message| match message {
            ControlMessage::ShareKeysDropped { links } => links.as_slice(),
            _ => &[],
        })
        .copied()
        .collect();
    links.sort_unstable();
    links
}

fn assert_unmetered(frames: &[ControlMessage]) {
    assert!(
        !frames.iter().any(|message| matches!(
            message,
            ControlMessage::RateLimited(_) | ControlMessage::FatalError(_)
        )),
        "stale links do not consume the credential allowance"
    );
}

#[derive(Clone, Copy)]
enum Stale {
    Revoked,
    Expired,
    Deleted,
}

async fn stale(fixture: &Fixture, state: Stale, key: ShareLinkKey) {
    match state {
        Stale::Revoked => share_links::revoke(fixture.admin(), key).await,
        Stale::Expired => {
            share_links::expires_at(
                fixture.admin(),
                key,
                Some("2000-01-01T00:00:00Z".parse().expect("deadline")),
            )
            .await;
        }
        Stale::Deleted => share_links::delete(fixture.admin(), key).await,
    }
}

async fn stale_arrival(state: Stale, replacement: bool) {
    let fixture = Fixture::acquire().await;
    let snapshot = KeyedSnapshot::default();
    let manager = manager(&fixture, &snapshot, strict_settings()).await;
    for number in [1, 3, 4] {
        stale(&fixture, state, link(number)).await;
    }
    let third = serde_json::to_string(&link(3)).expect("link object");
    let fourth = serde_json::to_string(&link(4)).expect("link object");
    let mut client = if replacement {
        connect(&manager, &[SECOND], None).await
    } else {
        open(&manager, &[FIRST, &third, &fourth, SECOND]).await
    };
    if replacement {
        swap(
            &mut client,
            "stale-replacement",
            &[FIRST, &third, &fourth, SECOND],
        )
        .await;
    }
    let mut frames = controls_until(&mut client, |message| {
        if replacement {
            is_answer("stale-replacement")(message)
        } else {
            matches!(message, ControlMessage::ShareKeysDropped { .. })
        }
    })
    .await;
    frames.extend(fence(&mut client, 9001).await);
    assert_unmetered(&frames);
    assert_eq!(dropped(&frames), [link(1), link(3), link(4)]);
    if replacement {
        assert!(frames.iter().any(is_answer("stale-replacement")));
    } else {
        assert!(
            frames
                .iter()
                .any(|message| matches!(message, ControlMessage::HandshakeAck(_)))
        );
    }
    subscribe(&mut client, "items").await;
    controls_until(&mut client, is_end).await;
    assert_eq!(keys_of(&snapshot.last()), [SECOND]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handshake_drops_revoked_valid_tokens_unmetered() {
    stale_arrival(Stale::Revoked, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handshake_drops_expired_links_with_valid_tokens_unmetered() {
    stale_arrival(Stale::Expired, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handshake_drops_deleted_links_with_valid_tokens_unmetered() {
    stale_arrival(Stale::Deleted, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replacement_drops_revoked_valid_tokens_unmetered() {
    stale_arrival(Stale::Revoked, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replacement_drops_expired_links_with_valid_tokens_unmetered() {
    stale_arrival(Stale::Expired, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replacement_drops_deleted_links_with_valid_tokens_unmetered() {
    stale_arrival(Stale::Deleted, true).await;
}

async fn bad_tokens(replacement: bool) {
    let fixture = Fixture::acquire().await;
    let snapshot = KeyedSnapshot::default();
    let manager = manager(&fixture, &snapshot, strict_settings()).await;
    let mut client = if replacement {
        connect(&manager, &[FIRST], None).await
    } else {
        open(&manager, &["invalid-signature", "invalid-claims"]).await
    };
    if replacement {
        swap(
            &mut client,
            "bad-tokens",
            &["invalid-signature", "invalid-claims"],
        )
        .await;
    }
    let frames = tokio::time::timeout(
        Duration::from_secs(10),
        controls_until(&mut client, |message| {
            matches!(
                message,
                ControlMessage::RateLimited(_) | ControlMessage::FatalError(_)
            )
        }),
    )
    .await
    .expect("bad tokens reach credential metering");
    assert_eq!(dropped(&frames), [] as [ShareLinkKey; 0]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handshake_bad_tokens_keep_credential_metering() {
    bad_tokens(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replacement_bad_tokens_keep_credential_metering() {
    bad_tokens(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authenticated_noncreator_bearer_keeps_its_live_link() {
    let fixture = Fixture::acquire().await;
    let snapshot = KeyedSnapshot::default();
    let manager = manager(&fixture, &snapshot, Settings::default()).await;
    let identity = format!("user:{}", connetto_test_harness::ids::user("bob"));
    let mut client = open(&manager, &[&identity, FIRST]).await;
    let frames = fence(&mut client, 9002).await;
    assert!(
        dropped(&frames).is_empty(),
        "the authenticated bearer must see its presented link"
    );
    subscribe(&mut client, "items").await;
    controls_until(&mut client, is_end).await;
    assert_eq!(keys_of(&snapshot.last()), [FIRST]);
    assert_eq!(
        snapshot
            .last()
            .identity()
            .expect("authenticated caller")
            .user_id,
        connetto_test_harness::ids::user("bob")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authenticated_noncreator_replacement_keeps_its_live_link() {
    let fixture = Fixture::acquire().await;
    let snapshot = KeyedSnapshot::default();
    let manager = manager(&fixture, &snapshot, Settings::default()).await;
    let identity = format!("user:{}", connetto_test_harness::ids::user("bob"));
    let mut client = connect(&manager, &[&identity], None).await;
    subscribe(&mut client, "items").await;
    controls_until(&mut client, is_end).await;
    swap(&mut client, "authenticated-bearer", &[FIRST]).await;
    let mut frames = controls_until(&mut client, is_answer("authenticated-bearer")).await;
    frames.extend(fence(&mut client, 9011).await);
    assert!(frames.iter().any(is_answer("authenticated-bearer")));
    assert!(
        dropped(&frames).is_empty(),
        "the authenticated bearer must see its presented link"
    );
    assert_eq!(keys_of(&snapshot.last()), [FIRST]);
    assert_eq!(
        snapshot
            .last()
            .identity()
            .expect("authenticated caller")
            .user_id,
        connetto_test_harness::ids::user("bob")
    );
}

async fn link_row(fixture: &Fixture) -> RowData {
    use connetto_schema::share_links;
    use diesel::QueryDsl as _;
    use diesel_async::RunQueryDsl as _;
    let mut connection = fixture.admin().get().await.expect("fixture connection");
    let (expiration, revocation) = share_links::table
        .find((link(1).namespace_id, link(1).id))
        .select((share_links::expires_at, share_links::revoked_at))
        .first::<(
            Option<rosetta_utc::TimestampUTC>,
            Option<rosetta_utc::TimestampUTC>,
        )>(&mut connection)
        .await
        .expect("link deadline");
    let shares = connetto_test_harness::share_links::ShareFixture::new(
        connetto_test_harness::ids::user("alice"),
    );
    RowData::from_pairs(vec![
        (
            "namespace_id",
            ColumnValue::text(&link(1).namespace_id.to_string()),
        ),
        ("id", ColumnValue::text(&link(1).id.to_string())),
        ("kind", ColumnValue::text("link")),
        (
            "organization_namespace_id",
            ColumnValue::text(&shares.namespace_id.to_string()),
        ),
        (
            "organization_id",
            ColumnValue::text(&shares.organization_id.to_string()),
        ),
        (
            "expires_at",
            expiration.map_or(ColumnValue::Null, |value| {
                ColumnValue::text(&value.to_string())
            }),
        ),
        (
            "revoked_at",
            revocation.map_or(ColumnValue::Null, |value| {
                ColumnValue::text(&value.to_string())
            }),
        ),
        (
            "created_by_id",
            ColumnValue::text(&shares.owner.to_string()),
        ),
    ])
}

async fn changed(
    fixture: &Fixture,
    manager: &Manager,
    previous: RowData,
    deleted: bool,
    sequence: u32,
) {
    let columns = vec![Arc::from("namespace_id"), Arc::from("id")];
    let change = if deleted {
        ChangeEvent::delete(
            "public",
            "share_links",
            1,
            previous,
            ReplicaIdentity::Full,
            columns,
            Lsn::new(u64::from(sequence)),
        )
    } else {
        ChangeEvent::update(
            "public",
            "share_links",
            1,
            Some(previous),
            link_row(fixture).await,
            ReplicaIdentity::Full,
            columns,
            Lsn::new(u64::from(sequence)),
        )
    };
    let event = PgChangeEvent::new(
        change,
        PgCommitPosition::new(PgLsn(u64::from(sequence)), PgXid(sequence), 1),
    );
    manager
        .dispatch_event(&event)
        .await
        .expect("dispatch link change");
}

async fn live_drop(state: Stale) {
    let fixture = Fixture::acquire().await;
    let snapshot = KeyedSnapshot::default();
    let manager = manager(&fixture, &snapshot, Settings::default()).await;
    let mut client = connect(&manager, &[FIRST, SECOND], None).await;
    subscribe(&mut client, "items").await;
    controls_until(&mut client, is_end).await;
    let previous = link_row(&fixture).await;
    stale(&fixture, state, link(1)).await;
    changed(
        &fixture,
        &manager,
        previous,
        matches!(state, Stale::Deleted),
        1,
    )
    .await;
    let mut frames =
        tokio::time::timeout(Duration::from_secs(10), controls_until(&mut client, is_end))
            .await
            .expect("revocation resends reached rows");
    if dropped(&frames).is_empty() {
        frames.extend(
            controls_until(&mut client, |message| {
                matches!(message, ControlMessage::ShareKeysDropped { .. })
            })
            .await,
        );
    }
    frames.extend(fence(&mut client, 9003).await);
    assert_eq!(dropped(&frames), [link(1)]);
    assert!(frames.contains(&resync_of("items")));
    assert_eq!(keys_of(&snapshot.last()), [SECOND]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_revocation_drops_the_link_and_resends_reached_subscriptions() {
    live_drop(Stale::Revoked).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_deletion_drops_the_link_and_resends_reached_subscriptions() {
    live_drop(Stale::Deleted).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn moving_a_live_deadline_into_the_past_drops_immediately() {
    live_drop(Stale::Expired).await;
}

async fn deadline(fixture: &Fixture, seconds: u64) {
    let text = format!("2100-01-01T00:00:{seconds:02}Z");
    share_links::expires_at(
        fixture.admin(),
        link(1),
        Some(text.parse().expect("deadline")),
    )
    .await;
}

async fn timed_manager(
    fixture: &Fixture,
    snapshot: &KeyedSnapshot,
    clock: &ExpiryClock,
) -> Manager {
    manager(
        fixture,
        snapshot,
        Settings {
            session: Some(clock.session_config()),
            ..Settings::default()
        },
    )
    .await
}

async fn assert_clock_drop(client: &mut LoopbackTransport, snapshot: &KeyedSnapshot) {
    let mut frames = tokio::time::timeout(Duration::from_secs(10), controls_until(client, is_end))
        .await
        .expect("deadline resends reached rows");
    if dropped(&frames).is_empty() {
        frames.extend(
            controls_until(client, |message| {
                matches!(message, ControlMessage::ShareKeysDropped { .. })
            })
            .await,
        );
    }
    frames.extend(fence(client, 9004).await);
    assert_eq!(dropped(&frames), [link(1)]);
    assert!(frames.contains(&resync_of("items")));
    assert_eq!(keys_of(&snapshot.last()), [SECOND]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn row_deadline_expires_without_a_change_event() {
    let fixture = Fixture::acquire().await;
    let snapshot = KeyedSnapshot::default();
    let clock = ExpiryClock::at(FUTURE);
    let manager = timed_manager(&fixture, &snapshot, &clock).await;
    deadline(&fixture, 2).await;
    let token = format!("{FIRST}@{}", FUTURE + 10);
    let mut client = connect(&manager, &[&token, SECOND], None).await;
    subscribe(&mut client, "items").await;
    controls_until(&mut client, is_end).await;
    clock.advance(Duration::from_secs(2));
    assert_clock_drop(&mut client, &snapshot).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replacement_uses_the_earlier_row_deadline() {
    let fixture = Fixture::acquire().await;
    let snapshot = KeyedSnapshot::default();
    let clock = ExpiryClock::at(FUTURE);
    let manager = timed_manager(&fixture, &snapshot, &clock).await;
    deadline(&fixture, 2).await;
    let mut client = connect(&manager, &[SECOND], None).await;
    subscribe(&mut client, "items").await;
    controls_until(&mut client, is_end).await;
    let token = format!("{FIRST}@{}", FUTURE + 10);
    swap(&mut client, "live-replacement", &[&token, SECOND]).await;
    let frames = controls_until(&mut client, is_answer("live-replacement")).await;
    assert_eq!(dropped(&frames), [] as [ShareLinkKey; 0]);
    assert_eq!(keys_of(&snapshot.last()), [FIRST, SECOND]);
    clock.advance(Duration::from_secs(2));
    assert_clock_drop(&mut client, &snapshot).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revocation_reaches_sessions_without_subscriptions() {
    let fixture = Fixture::acquire().await;
    let snapshot = KeyedSnapshot::default();
    let manager = manager(&fixture, &snapshot, Settings::default()).await;
    let mut client = connect(&manager, &[FIRST, SECOND], None).await;
    let previous = link_row(&fixture).await;
    share_links::revoke(fixture.admin(), link(1)).await;
    changed(&fixture, &manager, previous, false, 1).await;
    let frames = tokio::time::timeout(
        Duration::from_secs(10),
        controls_until(&mut client, |message| {
            matches!(message, ControlMessage::ShareKeysDropped { .. })
        }),
    )
    .await
    .expect("unsubscribed bearer learns the revocation");
    assert_eq!(dropped(&frames), [link(1)]);
    subscribe(&mut client, "items").await;
    controls_until(&mut client, is_end).await;
    assert_eq!(keys_of(&snapshot.last()), [SECOND]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn moving_a_deadline_earlier_rearms_the_key_clock() {
    let fixture = Fixture::acquire().await;
    let snapshot = KeyedSnapshot::default();
    let clock = ExpiryClock::at(FUTURE);
    let manager = timed_manager(&fixture, &snapshot, &clock).await;
    deadline(&fixture, 10).await;
    let mut client = connect(&manager, &[FIRST, SECOND], None).await;
    subscribe(&mut client, "items").await;
    controls_until(&mut client, is_end).await;
    let previous = link_row(&fixture).await;
    deadline(&fixture, 2).await;
    changed(&fixture, &manager, previous, false, 1).await;
    assert_eq!(
        dropped(&fence(&mut client, 9005).await),
        [] as [ShareLinkKey; 0]
    );
    clock.advance(Duration::from_secs(2));
    assert_clock_drop(&mut client, &snapshot).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn extending_a_deadline_never_extends_the_token() {
    let fixture = Fixture::acquire().await;
    let snapshot = KeyedSnapshot::default();
    let clock = ExpiryClock::at(FUTURE);
    let manager = timed_manager(&fixture, &snapshot, &clock).await;
    deadline(&fixture, 2).await;
    let token = format!("{FIRST}@{}", FUTURE + 5);
    let mut client = connect(&manager, &[&token, SECOND], None).await;
    subscribe(&mut client, "items").await;
    controls_until(&mut client, is_end).await;
    let previous = link_row(&fixture).await;
    deadline(&fixture, 10).await;
    changed(&fixture, &manager, previous, false, 1).await;
    fence(&mut client, 9006).await;
    clock.advance(Duration::from_secs(3));
    let frames = fence(&mut client, 9007).await;
    assert_eq!(dropped(&frames), [] as [ShareLinkKey; 0]);
    assert_eq!(keys_of(&snapshot.last()), [FIRST, SECOND]);
    clock.advance(Duration::from_secs(2));
    assert_clock_drop(&mut client, &snapshot).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removing_a_row_deadline_retains_the_token_deadline() {
    let fixture = Fixture::acquire().await;
    let snapshot = KeyedSnapshot::default();
    let clock = ExpiryClock::at(FUTURE);
    let manager = timed_manager(&fixture, &snapshot, &clock).await;
    deadline(&fixture, 2).await;
    let token = format!("{FIRST}@{}", FUTURE + 5);
    let mut client = connect(&manager, &[&token, SECOND], None).await;
    subscribe(&mut client, "items").await;
    controls_until(&mut client, is_end).await;
    let previous = link_row(&fixture).await;
    share_links::expires_at(fixture.admin(), link(1), None).await;
    changed(&fixture, &manager, previous, false, 1).await;
    fence(&mut client, 9008).await;
    clock.advance(Duration::from_secs(3));
    assert_eq!(
        dropped(&fence(&mut client, 9009).await),
        [] as [ShareLinkKey; 0]
    );
    clock.advance(Duration::from_secs(2));
    assert_clock_drop(&mut client, &snapshot).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnect_rechecks_links_revoked_while_disconnected() {
    let fixture = Fixture::acquire().await;
    let snapshot = KeyedSnapshot::default();
    let manager = manager(&fixture, &snapshot, strict_settings()).await;
    let mut original = connect(&manager, &[FIRST, SECOND], None).await;
    subscribe(&mut original, "items").await;
    controls_until(&mut original, is_end).await;
    drop(original);
    share_links::revoke(fixture.admin(), link(1)).await;
    let mut resumed = open(&manager, &[FIRST, SECOND]).await;
    let mut frames = controls_until(&mut resumed, |message| {
        matches!(message, ControlMessage::ShareKeysDropped { .. })
    })
    .await;
    frames.extend(fence(&mut resumed, 9010).await);
    assert_unmetered(&frames);
    assert_eq!(dropped(&frames), [link(1)]);
    subscribe(&mut resumed, "items").await;
    controls_until(&mut resumed, is_end).await;
    assert_eq!(keys_of(&snapshot.last()), [SECOND]);
}
