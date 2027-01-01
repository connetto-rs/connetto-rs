//! Needs Docker, because the fixture starts its own Postgres.
//!
//! The bot registry on connetto-schema's core tables (R91). An admin creates
//! the app and a code for it, a registration redeems the code through core,
//! which sets or replaces the app's key and publishes the list as the next
//! version only when it changed, and an installation sees its required
//! entries plus the optional tables it accepted.

use connetto_server::bots::{
    KeyRegistration, ListEntry, PgBotRegistry, RegistryError, Verb, pg_bot_registry,
};
use connetto_server::defaults::ConnettoDefaults;
use connetto_server::schema::ConnettoSchema;
use connetto_test_harness::Fixture;
use connetto_test_harness::registry::RegistryApp;
use diesel_async::AsyncPgConnection;
use diesel_async::pooled_connection::AsyncDieselConnectionManager;
use diesel_async::pooled_connection::bb8::Pool;

/// The registry over the fixture's core tables, beside the admin pool the
/// test seeds and reads back through, and one seeded app.
async fn registry(
    fixture: &Fixture,
) -> (
    Pool<AsyncPgConnection>,
    PgBotRegistry<<ConnettoDefaults as ConnettoSchema>::Bots>,
    RegistryApp,
) {
    let manager =
        AsyncDieselConnectionManager::<AsyncPgConnection>::new(fixture.admin_url().to_owned());
    let pool = Pool::builder().build(manager).await.expect("build pool");
    let app = RegistryApp::named("orders");
    app.seed(&pool, "orders bot").await;
    let store = pg_bot_registry::<ConnettoDefaults>(pool.clone());
    (pool, store, app)
}

fn key(byte: u8) -> [u8; 32] {
    [byte; 32]
}

fn entry(table: &str, verb: Verb, optional: bool) -> ListEntry {
    ListEntry {
        table: table.to_owned(),
        verb,
        optional,
    }
}

/// `orders` read and insert with `invoices` read optional.
fn orders_and_invoices() -> Vec<ListEntry> {
    vec![
        entry("orders", Verb::Read, false),
        entry("orders", Verb::Insert, false),
        entry("invoices", Verb::Read, true),
    ]
}

fn stored(table: &str, verb: &str, optional: bool) -> (String, String, bool) {
    (table.to_owned(), verb.to_owned(), optional)
}

/// [`orders_and_invoices`] as core stores it.
fn orders_and_invoices_stored() -> Vec<(String, String, bool)> {
    vec![
        stored("invoices", "read", true),
        stored("orders", "insert", false),
        stored("orders", "read", false),
    ]
}

#[tokio::test]
async fn a_first_registration_mints_the_bot_its_list_and_spends_the_code() {
    let fixture = Fixture::acquire().await;
    let (pool, store, app) = registry(&fixture).await;
    app.code(&pool, "FIRS-TCOD-E", 1800).await;

    let registered = store
        .register(b"FIRSTCODE", key(1), &orders_and_invoices())
        .await
        .expect("a fresh code registers");

    assert_eq!(registered.app, app.app, "the code's app, nothing minted");
    assert_eq!(registered.key, KeyRegistration::Registered);
    assert_eq!(registered.published_version, Some(1));
    assert_eq!(app.public_key(&pool).await, Some(key(1).to_vec()));
    assert_eq!(app.versions(&pool).await, vec![1]);
    assert_eq!(app.list(&pool, 1).await, orders_and_invoices_stored());
    assert_eq!(app.codes(&pool).await, 0, "the redeemed code is deleted");
    assert_eq!(app.events(&pool).await, vec!["bot_registered"]);
}

#[tokio::test]
async fn an_unknown_code_is_refused_and_changes_nothing() {
    let fixture = Fixture::acquire().await;
    let (pool, store, app) = registry(&fixture).await;

    let refused = store
        .register(b"NOBODYSEEDEDTHIS", key(1), &orders_and_invoices())
        .await
        .expect_err("a code nobody seeded is refused");
    assert!(
        matches!(refused, RegistryError::Refused),
        "the refusal is the undisclosing one"
    );
    assert_eq!(app.public_key(&pool).await, None, "no key was set");
    assert!(
        app.versions(&pool).await.is_empty(),
        "no list was published"
    );
    assert!(app.events(&pool).await.is_empty(), "nothing was recorded");
}

#[tokio::test]
async fn a_used_code_is_refused_and_changes_nothing() {
    let fixture = Fixture::acquire().await;
    let (pool, store, app) = registry(&fixture).await;
    app.code(&pool, "USED", 1800).await;
    store
        .register(b"USED", key(1), &orders_and_invoices())
        .await
        .expect("the first registration");

    let refused = store
        .register(b"USED", key(2), &[entry("orders", Verb::Read, false)])
        .await
        .expect_err("the spent code is refused");
    assert!(matches!(refused, RegistryError::Refused));

    assert_eq!(
        app.public_key(&pool).await,
        Some(key(1).to_vec()),
        "no rotation"
    );
    assert_eq!(app.versions(&pool).await, vec![1], "no second version");
    assert_eq!(app.events(&pool).await, vec!["bot_registered"]);
}

/// Two concurrent registrations for one code settle exactly one, because core
/// locks the code row while it reads it, so the transaction reaching it after
/// the winner commits finds it deleted and is refused.
#[tokio::test]
async fn two_concurrent_registrations_spend_one_code_once() {
    let fixture = Fixture::acquire().await;
    let (pool, store, app) = registry(&fixture).await;
    app.code(&pool, "RACE", 1800).await;

    // Both tasks hold a pool connection across the barrier, so both reach the
    // code row while the other's transaction is open.
    let store = std::sync::Arc::new(store);
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
    let race = |byte: u8| {
        let store = store.clone();
        let pool = pool.clone();
        let barrier = barrier.clone();
        tokio::spawn(async move {
            let _held = pool.get().await.expect("a connection for the task");
            barrier.wait().await;
            store
                .register(b"RACE", key(byte), &orders_and_invoices())
                .await
        })
    };
    let (first, second) = (race(1), race(2));
    let outcomes = [
        first.await.expect("the first registration task"),
        second.await.expect("the second registration task"),
    ];

    let winner = match &outcomes {
        [Ok(winner), Err(RegistryError::Refused)] | [Err(RegistryError::Refused), Ok(winner)] => {
            winner
        }
        other => panic!("exactly one registration settles and the other is refused, got {other:?}"),
    };
    assert_eq!(winner.published_version, Some(1));
    let stored = app.public_key(&pool).await.expect("the winner's key");
    assert!(
        stored == key(1).to_vec() || stored == key(2).to_vec(),
        "one of the two keys is stored"
    );
    assert_eq!(app.versions(&pool).await, vec![1]);
    assert_eq!(app.events(&pool).await, vec!["bot_registered"]);
}

#[tokio::test]
async fn an_expired_code_is_refused_and_keeps_it_unspent() {
    let fixture = Fixture::acquire().await;
    let (pool, store, app) = registry(&fixture).await;
    app.code(&pool, "LATE", -3600).await;

    let refused = store
        .register(b"LATE", key(1), &orders_and_invoices())
        .await
        .expect_err("a code an hour past is refused");
    assert!(matches!(refused, RegistryError::Refused));

    assert_eq!(app.codes(&pool).await, 1, "refusing it does not delete it");
    assert_eq!(app.public_key(&pool).await, None);
    assert_eq!(app.events(&pool).await, [] as [String; 0]);
}

/// A code's expiry is written from the minting device's clock, so a code past
/// it by less than `DEVICE_SKEW` still registers (chapter 21).
#[tokio::test]
async fn a_code_expired_within_device_skew_still_registers() {
    let fixture = Fixture::acquire().await;
    let (pool, store, app) = registry(&fixture).await;
    app.code(&pool, "SKEW", -60).await;

    store
        .register(b"SKEW", key(1), &orders_and_invoices())
        .await
        .expect("a minute past is inside the device skew");
    assert_eq!(app.codes(&pool).await, 0, "the code is spent");
}

#[tokio::test]
async fn a_changed_list_registers_version_two_and_leaves_version_one() {
    let fixture = Fixture::acquire().await;
    let (pool, store, app) = registry(&fixture).await;
    app.code(&pool, "ONE", 1800).await;
    store
        .register(b"ONE", key(1), &orders_and_invoices())
        .await
        .expect("the first registration");
    let installation = app
        .install(
            &pool,
            connetto_test_harness::ids::user("inst-1"),
            1,
            &["invoices"],
        )
        .await;

    app.code(&pool, "TWO", 1800).await;
    let bumped = store
        .register(b"TWO", key(1), &[entry("orders", Verb::Read, false)])
        .await
        .expect("a second code registers the new list");
    assert_eq!(bumped.app, app.app, "the same app");
    assert_eq!(bumped.key, KeyRegistration::Unchanged);
    assert_eq!(
        bumped.published_version,
        Some(2),
        "the changed list is the next version"
    );

    assert_eq!(app.versions(&pool).await, vec![1, 2]);
    assert_eq!(
        app.list(&pool, 1).await,
        orders_and_invoices_stored(),
        "version one's rows stay as they were"
    );
    assert_eq!(
        app.list(&pool, 2).await,
        vec![stored("orders", "read", false)]
    );
    assert_eq!(
        store
            .effective_list(&installation)
            .await
            .expect("the installation is known"),
        vec![
            ("invoices".to_owned(), Verb::Read),
            ("orders".to_owned(), Verb::Read),
            ("orders".to_owned(), Verb::Insert),
        ],
        "the installation still accepts version one"
    );
    assert_eq!(
        app.events(&pool).await,
        vec!["bot_registered", "bot_list_registered"]
    );
}

#[tokio::test]
async fn a_new_key_with_the_same_list_rotates_without_a_new_version() {
    let fixture = Fixture::acquire().await;
    let (pool, store, app) = registry(&fixture).await;
    app.code(&pool, "ONE", 1800).await;
    store
        .register(b"ONE", key(1), &orders_and_invoices())
        .await
        .expect("the first registration");

    app.code(&pool, "TWO", 1800).await;
    let rotated = store
        .register(b"TWO", key(2), &orders_and_invoices())
        .await
        .expect("a second code rotates the key");
    assert_eq!(rotated.key, KeyRegistration::Rotated);
    assert_eq!(
        rotated.published_version, None,
        "the same list publishes nothing"
    );
    assert_eq!(app.public_key(&pool).await, Some(key(2).to_vec()));
    assert_eq!(app.versions(&pool).await, vec![1]);

    // A code that changes nothing records nothing and is spent.
    app.code(&pool, "THREE", 1800).await;
    let unchanged = store
        .register(b"THREE", key(2), &orders_and_invoices())
        .await
        .expect("a code that changes nothing still registers");
    assert_eq!(unchanged.key, KeyRegistration::Unchanged);
    assert_eq!(unchanged.published_version, None);
    assert_eq!(app.codes(&pool).await, 0);
    assert_eq!(
        app.events(&pool).await,
        vec!["bot_registered", "bot_key_rotated"]
    );
}

#[tokio::test]
async fn a_rotation_with_a_changed_list_replaces_the_key_and_publishes_the_next_version() {
    let fixture = Fixture::acquire().await;
    let (pool, store, app) = registry(&fixture).await;
    app.code(&pool, "ONE", 1800).await;
    store
        .register(b"ONE", key(1), &orders_and_invoices())
        .await
        .expect("the first registration");

    app.code(&pool, "TWO", 1800).await;
    let both = store
        .register(b"TWO", key(2), &[entry("orders", Verb::Read, false)])
        .await
        .expect("a second code rotates the key and the list");
    assert_eq!(both.key, KeyRegistration::Rotated);
    assert_eq!(both.published_version, Some(2));
    assert_eq!(app.public_key(&pool).await, Some(key(2).to_vec()));
    assert_eq!(app.versions(&pool).await, vec![1, 2]);
    assert_eq!(
        app.events(&pool).await,
        vec!["bot_registered", "bot_key_rotated", "bot_list_registered"]
    );
}

#[tokio::test]
async fn an_insert_only_list_registers_on_core() {
    let fixture = Fixture::acquire().await;
    let (pool, store, app) = registry(&fixture).await;
    app.code(&pool, "INSERT", 1800).await;

    store
        .register(b"INSERT", key(1), &[entry("orders", Verb::Insert, false)])
        .await
        .expect("core admits an insert without a read");
    assert_eq!(
        app.list(&pool, 1).await,
        vec![stored("orders", "insert", false)]
    );
}

#[tokio::test]
async fn a_code_for_a_deleted_app_is_refused() {
    let fixture = Fixture::acquire().await;
    let (pool, store, app) = registry(&fixture).await;
    app.code(&pool, "GONE", 1800).await;
    app.delete(&pool).await;

    let refused = store
        .register(b"GONE", key(1), &orders_and_invoices())
        .await
        .expect_err("the code went with its app");
    assert!(matches!(refused, RegistryError::Refused));
}

#[tokio::test]
async fn a_registration_for_a_blocked_app_is_refused() {
    let fixture = Fixture::acquire().await;
    let (pool, store, app) = registry(&fixture).await;
    app.code(&pool, "BLOCKED", 1800).await;
    app.block(&pool).await;

    let refused = store
        .register(b"BLOCKED", key(1), &orders_and_invoices())
        .await
        .expect_err("a blocked app registers nothing");
    assert!(matches!(refused, RegistryError::Refused));
    assert_eq!(app.public_key(&pool).await, None, "nothing moved");
    assert_eq!(app.codes(&pool).await, 1, "the code is kept");
    assert_eq!(app.events(&pool).await, [] as [String; 0]);
}

#[tokio::test]
async fn a_registration_for_a_blocked_organization_is_refused() {
    let fixture = Fixture::acquire().await;
    let (pool, store, app) = registry(&fixture).await;
    app.code(&pool, "BLOCKED", 1800).await;
    app.block_admin(&pool).await;

    let refused = store
        .register(b"BLOCKED", key(1), &orders_and_invoices())
        .await
        .expect_err("a code of an admin the organization blocked registers nothing");
    assert!(matches!(refused, RegistryError::Refused));
    assert_eq!(app.public_key(&pool).await, None, "nothing moved");
    assert_eq!(app.codes(&pool).await, 1, "the code is kept");
}

/// Core holds an app to one live code, so a second code cannot race the
/// first one's registration with another key.
#[tokio::test]
async fn two_registrations_on_two_codes_of_one_app_settle_one_key() {
    let fixture = Fixture::acquire().await;
    let (pool, store, app) = registry(&fixture).await;
    app.code(&pool, "FIRST", 1800).await;
    app.try_code(&pool, "SECOND")
        .await
        .expect_err("core refuses a second live code for the app");

    store
        .register(b"FIRST", key(1), &orders_and_invoices())
        .await
        .expect("the live code registers");
    let refused = store
        .register(b"SECOND", key(2), &orders_and_invoices())
        .await
        .expect_err("the refused code names nothing");
    assert!(matches!(refused, RegistryError::Refused));
    assert_eq!(app.public_key(&pool).await, Some(key(1).to_vec()));
}

#[tokio::test]
async fn an_installation_sees_its_required_entries_plus_its_accepted_optional_table() {
    let fixture = Fixture::acquire().await;
    let (pool, store, app) = registry(&fixture).await;
    app.code(&pool, "ONE", 1800).await;
    store
        .register(b"ONE", key(1), &orders_and_invoices())
        .await
        .expect("the first registration");
    let installation = app
        .install(
            &pool,
            connetto_test_harness::ids::user("inst-1"),
            1,
            &["invoices"],
        )
        .await;
    let without = app
        .install(&pool, connetto_test_harness::ids::user("inst-2"), 1, &[])
        .await;

    assert_eq!(
        store
            .effective_list(&installation)
            .await
            .expect("the installation is known"),
        vec![
            ("invoices".to_owned(), Verb::Read),
            ("orders".to_owned(), Verb::Read),
            ("orders".to_owned(), Verb::Insert),
        ],
        "the required entries plus the accepted optional table's, by table and verb"
    );
    assert_eq!(
        store
            .effective_list(&without)
            .await
            .expect("the second installation is known"),
        vec![
            ("orders".to_owned(), Verb::Read),
            ("orders".to_owned(), Verb::Insert),
        ],
        "an optional table nobody accepted stays out"
    );

    let refused = store
        .effective_list(&connetto_core::auth::NamespacedId {
            namespace_id: app.namespace,
            id: connetto_test_harness::ids::user("stranger"),
        })
        .await
        .expect_err("an installation nobody added is refused");
    assert!(
        matches!(refused, RegistryError::Refused),
        "the refusal is the undisclosing one"
    );
}
