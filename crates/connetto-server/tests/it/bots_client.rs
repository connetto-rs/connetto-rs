//! R91 and R118: the person's side of core's bot registry, end to end over
//! the wire against a server serving connetto-schema's core and registry.
//!
//! A registration code the admin's client mints and pushes lands through
//! core's code policy, and the bot dialing in with it sets the app's key and
//! list and spends the code, proven against the database. An installation
//! and its accepted optional table land whole for the organization's admin,
//! and a person who does not administer the organization is refused by the
//! replica's translated policy, leaving no row on the replica or the server.
//!
//! Needs Docker, because the fixture starts its own Postgres.

use std::time::Duration;

use connetto_client::ClientError;
use connetto_client::bots::{Install, install};
use connetto_core::auth::NamespacedId;
use connetto_core::messages::{
    BotListEntry, Challenge, ControlMessage, RegisterBot, bot_registration_message,
};
use connetto_core::traits::{IncomingFrame, Transport as _};
use connetto_schema::app_installations;
use connetto_server::WebSocketTransport;
use connetto_test_harness::Fixture;
use connetto_test_harness::invitations::{BOUND, Device, InvitationServer, RegistryServer};
use diesel::QueryDsl as _;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use tokio::net::TcpStream;

/// How long the tests' codes are valid, inside core's hour.
const VALID_FOR: Duration = Duration::from_mins(30);

/// A bot dialing the server's websocket, the opening challenge read back.
async fn bot(server: &InvitationServer) -> (WebSocketTransport<TcpStream>, Challenge) {
    let socket = TcpStream::connect(server.address()).await.expect("connect");
    let mut bot = WebSocketTransport::connect(&format!("ws://{}/sync", server.address()), socket)
        .await
        .expect("websocket");
    let ControlMessage::Challenge(challenge) = next_control(&mut bot).await else {
        panic!("the connection did not open with a challenge");
    };
    (bot, challenge)
}

/// The next control frame, bounded. The exchange's frames are all control,
/// so a bulk frame or a closed connection is a test failure.
async fn next_control(bot: &mut WebSocketTransport<TcpStream>) -> ControlMessage {
    let frame = tokio::time::timeout(BOUND, bot.recv())
        .await
        .expect("the server answers")
        .expect("recv");
    let Some(IncomingFrame::Control(control)) = frame else {
        panic!("expected a control frame, got {frame:?}");
    };
    control
}

/// A fresh Ed25519 key pair, through the PKCS#8 round trip an app would use.
fn mint_key() -> Ed25519KeyPair {
    let document = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("generate");
    Ed25519KeyPair::from_pkcs8(document.as_ref()).expect("parse the key pair")
}

/// The registration the tests present over `code`, reading `organizations`,
/// signed by `key` for the connection's nonce.
fn registration(code: &str, key: &Ed25519KeyPair, nonce: &[u8; 32]) -> RegisterBot {
    let mut public_key = [0_u8; 32];
    public_key.copy_from_slice(key.public_key().as_ref());
    RegisterBot {
        code: code.to_owned(),
        public_key,
        list: vec![BotListEntry {
            table: "organizations".to_owned(),
            verb: "read".to_owned(),
            optional: false,
        }],
        signature: key.sign(&bot_registration_message(nonce)).as_ref().to_vec(),
    }
}

/// The installation of `registry`'s app in its organization, in `owner`'s
/// namespace, accepting version one and the optional `resources`.
fn installation_of(registry: &RegistryServer, owner: rosetta_uuid::Uuid) -> Install {
    Install::new(
        NamespacedId {
            namespace_id: owner,
            id: rosetta_uuid::Uuid::new_v4(),
        },
        registry.app().app,
        registry.app().organization,
        1,
        vec!["resources".to_owned()],
    )
    .expect("one optional table, named once")
}

/// Write `add` through `device`'s replica.
async fn write_install(device: &Device, add: Install) -> Result<(), ClientError> {
    device
        .client()
        .write(move |connection| install(connection, &add))
        .await
}

/// The installations `device`'s replica holds.
async fn held_installations(device: &Device) -> Vec<rosetta_uuid::Uuid> {
    device
        .client()
        .with_conn(|conn| {
            diesel::RunQueryDsl::load(
                app_installations::table.select(app_installations::id),
                conn.conn(),
            )
        })
        .await
        .expect("the replica is open")
        .expect("the installations load")
}

/// A code the admin's client mints and pushes registers the bot through
/// core, the operator typing it in lowercase without its dashes, and the
/// app's key, its list and the spent code are proven against the database.
#[tokio::test]
async fn a_code_pushed_by_the_client_registers_the_bot() {
    let fixture = Fixture::acquire().await;
    let mut registry = RegistryServer::start(&fixture).await;
    let (code, settled) = registry.mint(VALID_FOR).await;
    assert!(settled.is_none(), "the server applies the code {settled:?}");
    assert_eq!(
        registry.app().codes(fixture.admin()).await,
        1,
        "the server holds the pushed code"
    );

    let (mut bot, challenge) = bot(registry.server()).await;
    let key = mint_key();
    let typed = code.to_lowercase().replace('-', "");
    bot.send_control(ControlMessage::RegisterBot(registration(
        &typed,
        &key,
        &challenge.nonce,
    )))
    .await
    .expect("send the registration");
    let ControlMessage::BotRegistered(answer) = next_control(&mut bot).await else {
        panic!("the registration did not settle");
    };
    assert_eq!(
        answer.app,
        registry.app().app,
        "the code registered its app"
    );
    assert_eq!(
        registry.app().public_key(fixture.admin()).await.as_deref(),
        Some(key.public_key().as_ref()),
        "the app holds the registered key"
    );
    assert_eq!(
        registry.app().list(fixture.admin(), 1).await,
        vec![("organizations".to_owned(), "read".to_owned(), false)],
        "the registration published its list as version one"
    );
    assert_eq!(
        registry.app().codes(fixture.admin()).await,
        0,
        "the settlement spent the code"
    );
    registry.stop().await;
}

/// A code the operator types with a character outside the base32 alphabet
/// reads as a different canonical form, so the settlement is refused like
/// any wrong code and the code stays unspent.
#[tokio::test]
async fn a_code_with_a_character_outside_the_alphabet_is_refused() {
    let fixture = Fixture::acquire().await;
    let mut registry = RegistryServer::start(&fixture).await;
    let (code, settled) = registry.mint(VALID_FOR).await;
    assert!(settled.is_none(), "the server applies the code {settled:?}");

    let (mut bot, challenge) = bot(registry.server()).await;
    let wrong = format!("0{}", code.replace('-', ""));
    bot.send_control(ControlMessage::RegisterBot(registration(
        &wrong,
        &mint_key(),
        &challenge.nonce,
    )))
    .await
    .expect("send the registration");
    let control = next_control(&mut bot).await;
    assert!(
        matches!(control, ControlMessage::RegistrationRefused),
        "the mistyped code is refused like a wrong code, got {control:?}"
    );
    assert_eq!(
        registry.app().codes(fixture.admin()).await,
        1,
        "the refusal left the code unspent"
    );
    assert_eq!(
        registry.app().public_key(fixture.admin()).await,
        None,
        "the refusal set no key"
    );
    registry.stop().await;
}

/// A person who does not administer the organization is refused the whole
/// installation by the replica's translated policy, and no row survives on
/// the replica or reaches the server.
#[tokio::test]
async fn an_install_for_an_unadministered_owner_is_refused_whole() {
    let fixture = Fixture::acquire().await;
    let mut registry = RegistryServer::start(&fixture).await;
    registry.publish(&fixture).await;
    let outsider = registry
        .server()
        .organizer(registry.server().sign_in("bob").await)
        .await;
    let refused = write_install(
        outsider.device(),
        installation_of(&registry, outsider.namespace()),
    )
    .await;
    assert!(
        matches!(refused, Err(ClientError::Db(_))),
        "the replica refuses an installation in an organization the person does not administer, got {refused:?}"
    );
    assert!(
        held_installations(outsider.device()).await.is_empty(),
        "the replica rolled the installation back"
    );
    assert!(
        registry
            .app()
            .installations(fixture.admin())
            .await
            .is_empty(),
        "the server holds no installation"
    );
    outsider.close().await;
    registry.stop().await;
}

/// The organization's admin lands the installation and its accepted
/// optional table on the server in one applied change, and the replica keeps
/// them.
#[tokio::test]
async fn an_install_for_the_administered_owner_lands_whole() {
    let fixture = Fixture::acquire().await;
    let mut registry = RegistryServer::start(&fixture).await;
    registry.publish(&fixture).await;
    let add = installation_of(&registry, registry.admin().namespace());
    let installation = add.installation();
    write_install(registry.admin().device(), add)
        .await
        .expect("the replica admits the installation");
    let settled = registry.admin_mut().device_mut().settled().await;
    assert!(
        settled.is_none(),
        "the server settles the installation {settled:?}"
    );
    assert_eq!(
        registry.app().installations(fixture.admin()).await,
        vec![installation.id],
        "the server holds the installation"
    );
    assert_eq!(
        registry
            .app()
            .optional_tables(fixture.admin(), installation)
            .await,
        vec!["resources".to_owned()],
        "the server holds the accepted optional table"
    );
    assert_eq!(
        held_installations(registry.admin().device()).await,
        vec![installation.id],
        "the replica keeps the installation"
    );
    registry.stop().await;
}
