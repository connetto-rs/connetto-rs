//! The complete topology: one server minting the tokens its own sync handshake
//! verifies, against a real provider and a durable session store.
//!
//! Every other auth test stops short of this. The in-process ones build an auth
//! router by hand and never open a sync connection, and the browser ones run the
//! login against a fixture stack whose session store the sync side cannot see, so
//! the handshake there accepts the token without checking it. This closes that gap:
//! the token is minted by the running `demo-server`, the session lands in
//! Postgres, and the same process verifies it when the client connects.
//!
//! The negative case is the load-bearing one. A passing positive is equally
//! consistent with a trusting stand-in that accepts anything, so the proof
//! that verification is on is that a forged token is refused.
//!
//! The browser-stack runner supplies the server binary and service environment.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use connetto_client::{
    ClientBuilder, ClientError, DataDir, Grant, HeldCredential, MemoryRefreshStore, SyncSchema,
};
use connetto_core::transport::WebSocketTransport;
use sha2::{Digest as _, Sha256};
use std::process::{Child, Command, Stdio};
use tokio::net::TcpStream;
use tokio::time::{Duration, Instant, sleep, timeout};

/// The server's login endpoints, on its `CONNETTO_BIND`.
fn auth_base() -> String {
    std::env::var("CONNETTO_TEST_AUTH_BASE").unwrap_or_else(|_| "http://127.0.0.1:7777".to_owned())
}

/// The server's sync endpoint, its `CONNETTO_BIND`.
fn ws_url() -> String {
    std::env::var("CONNETTO_TEST_WS").unwrap_or_else(|_| "ws://127.0.0.1:7777/sync".to_owned())
}

/// The provider name `dev_idp` registers.
fn provider() -> String {
    std::env::var("CONNETTO_TEST_PROVIDER").unwrap_or_else(|_| "dev-idp".to_owned())
}

fn bind_from_ws(url: &str) -> String {
    url.strip_prefix("ws://")
        .unwrap_or(url)
        .split('/')
        .next()
        .unwrap_or(url)
        .to_owned()
}

struct ServerGuard(Child);

impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
    }
}

/// Wait until `child` accepts on `bind`, which `demo-server` opens only once
/// its build is done, for as long as the harness's own wait allows.
async fn wait_for_child_port(child: &mut Child, bind: &str) {
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if TcpStream::connect(bind).await.is_ok() {
            return;
        }
        if let Some(status) = child.try_wait().expect("check demo-server status") {
            panic!("demo-server exited before opening {bind}: {status}");
        }
        assert!(Instant::now() < deadline, "demo-server did not open {bind}");
        sleep(Duration::from_millis(100)).await;
    }
}

async fn maybe_spawn_server() -> Option<ServerGuard> {
    let bin = std::env::var("CONNETTO_SERVER_BIN").ok()?;
    let bind = bind_from_ws(&ws_url());
    let mut command = Command::new(&bin);
    command
        .env("CONNETTO_BIND", &bind)
        .env("CONNETTO_AUTH", "database")
        .env("CONNETTO_WRITABLE", "orders,photos,team_notes")
        .env("CONNETTO_CORE", "on")
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    if let Ok(path) = std::env::var("CONNETTO_TEST_PG_DDL_FILE") {
        command.env("CONNETTO_PG_DDL_FILE", path);
    }
    if let Ok(path) = std::env::var("CONNETTO_TEST_PG_POLICIES_FILE") {
        command.env("CONNETTO_PG_POLICIES_FILE", path);
    }
    let mut child = command
        .spawn()
        .unwrap_or_else(|err| panic!("spawning demo-server at {bin}: {err}"));
    wait_for_child_port(&mut child, &bind).await;
    Some(ServerGuard(child))
}

/// The upstream bundle, derived the way the server derives its schema, from
/// the very files the server was started with, the schema and the policies
/// both. A client whose version is not the upstream's is refused rather than
/// waved through, which is right, since not knowing its schema is not
/// evidence of being current.
fn upstream_bundle() -> connetto_core::schema::SchemaBundle {
    fn source(var: &str, fallback: &str) -> String {
        let path = std::env::var(var).unwrap_or_else(|_| fallback.to_owned());
        std::fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("reading the upstream source at {path}: {err}"))
    }

    let ddl = source(
        "CONNETTO_TEST_PG_DDL_FILE",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../examples/deployment/schema.sql"
        ),
    );
    let policies = source(
        "CONNETTO_TEST_PG_POLICIES_FILE",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../examples/deployment/policies.sql"
        ),
    );
    let demo = connetto_test_harness::stack::DEMO_DEPLOYMENT;
    connetto_translate::translate::<String>(
        connetto_translate::Documents::new(&ddl, &policies, demo.roles, demo.reader_role)
            .with_core(connetto_schema::SQL),
    )
    .unwrap_or_else(|err| panic!("translating the upstream schema: {err}"))
}

/// A high-entropy value for the PKCE verifier and the CSRF state, both of which
/// only need to be unguessable and made of unreserved characters.
fn random_token() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

/// Percent-encode a redirect URL for use as a query value. Hand-rolled because the
/// only characters at stake are the scheme colon and the path slashes.
fn encode_query_value(value: &str) -> String {
    value
        .replace('%', "%25")
        .replace(':', "%3A")
        .replace('/', "%2F")
}

fn redirect_location(response: &reqwest::Response, step: &str) -> String {
    assert!(
        response.status().is_redirection(),
        "{step} returned {}",
        response.status()
    );
    response
        .headers()
        .get(reqwest::header::LOCATION)
        .unwrap_or_else(|| panic!("{step} did not return a Location header"))
        .to_str()
        .unwrap_or_else(|err| panic!("{step} returned a non UTF-8 Location header: {err}"))
        .to_owned()
}

/// Walk the whole login the way a browser would and return connetto's own access
/// token for the session it creates.
async fn log_in() -> String {
    let verifier = random_token();
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let state = random_token();

    let redirect = "http://127.0.0.1:1/cb";
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("build the HTTP client");
    let login = format!(
        "{}/auth/login?provider={}&redirect_uri={}&code_challenge={challenge}&state={state}",
        auth_base(),
        provider(),
        encode_query_value(redirect),
    );
    let login_response = http
        .get(&login)
        .send()
        .await
        .expect("start the login with connetto");
    let form_url = redirect_location(&login_response, "login start");
    let callback_response = http
        .post(&form_url)
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body("username=verified")
        .send()
        .await
        .expect("submit the provider login");
    let callback_url = redirect_location(&callback_response, "provider login");
    let client_response = http
        .get(&callback_url)
        .send()
        .await
        .expect("complete the provider callback");
    let client_url = redirect_location(&client_response, "server callback");
    let query = client_url
        .split_once('?')
        .expect("the redirect carries a query")
        .1;
    let mut code = None;
    let mut echoed = None;
    for pair in query.split('&') {
        match pair.split_once('=') {
            Some(("code", value)) => code = Some(value.to_owned()),
            Some(("state", value)) => echoed = Some(value.to_owned()),
            _ => {}
        }
    }
    assert_eq!(
        echoed.as_deref(),
        Some(state.as_str()),
        "the state comes back unchanged"
    );

    let tokens: serde_json::Value = http
        .post(format!("{}/auth/token", auth_base()))
        .json(&serde_json::json!({
            "code": code.expect("a delivered authorization code"),
            "code_verifier": verifier,
            "redirect_uri": redirect,
        }))
        .send()
        .await
        .expect("redeem the code")
        .json()
        .await
        .expect("the token response is JSON");
    tokens
        .get("access_token")
        .and_then(serde_json::Value::as_str)
        .expect("an access token")
        .to_owned()
}

/// Connect presenting `token` as the only grant, and report the run handle the
/// server put on the ack.
async fn handshake_with(
    bundle: &connetto_core::schema::SchemaBundle,
    token: &str,
) -> Result<String, ClientError> {
    let url = ws_url();
    let authority = url
        .strip_prefix("ws://")
        .unwrap_or(&url)
        .split('/')
        .next()
        .unwrap_or(&url)
        .to_owned();
    let data_dir = tempfile::tempdir().expect("a temp data dir");
    // No subscription, so nothing past the handshake is under test, and the
    // replica takes the upstream bundle the server answers with.
    let credential = HeldCredential::new(
        Grant::new(token.to_owned()),
        &connetto_test_harness::ids::user(token),
    )
    .expect("a held credential serializes its id");
    let key_store = super::support::key_store(&credential).await;
    let mut conn = ClientBuilder::new(
        SyncSchema::new(bundle.clone()),
        super::support::NeverDial::<WebSocketTransport<TcpStream>>::default(),
    )
    .signed_in(credential)
    .durable(
        DataDir::new(data_dir.path().to_path_buf()),
        key_store,
        MemoryRefreshStore::default(),
    )
    .open_driven()
    .await?;
    let tcp = TcpStream::connect(&authority)
        .await
        .expect("the sync endpoint must be up: see this file's header");
    let transport = WebSocketTransport::connect(&url, tcp)
        .await
        .expect("websocket upgrade");
    conn.attach(transport).await?;
    Ok(conn
        .session_handle()
        .expect("a connected run has a handle")
        .to_owned())
}

#[tokio::test]
#[ignore = "requires connetto-browser-stack or equivalent server environment"]
async fn the_server_verifies_the_tokens_it_mints_and_the_rest_identify_nobody() {
    let _server = maybe_spawn_server().await;
    // Translated once, before any step's deadline starts, since it is the
    // same for every handshake and costs seconds.
    let bundle = upstream_bundle();

    // A token this server minted, for a session it stored, is accepted, and the
    // run it opens is the one the store already knows: presenting the same
    // token twice continues the same run rather than starting a second.
    let token = timeout(Duration::from_secs(15), log_in())
        .await
        .expect("the login flow completes");
    let first = timeout(Duration::from_secs(15), handshake_with(&bundle, &token))
        .await
        .expect("the first verified handshake returns")
        .expect("a token this server minted is accepted at its own handshake");
    let again = timeout(Duration::from_secs(15), handshake_with(&bundle, &token))
        .await
        .expect("the repeated verified handshake returns")
        .expect("the same token opens the same run");
    assert_eq!(
        first, again,
        "one login is one run, however many sockets it opens"
    );

    // A forged token no longer ends anything: under R3 a refused grant leaves
    // the connection open and says nothing on the wire. What it cannot do is
    // identify anybody, and the handle is where that shows: each refused
    // handshake gets a freshly minted run of its own instead of the login's.
    // This is what proves the checking is real. The trusting default would have
    // put the forged caller on a run derived from what it claimed to be.
    let forged = timeout(
        Duration::from_secs(15),
        handshake_with(&bundle, "not-a-token"),
    )
    .await
    .expect("the first refused handshake returns")
    .expect("a refused grant does not close the connection");
    let forged_again = timeout(
        Duration::from_secs(15),
        handshake_with(&bundle, "not-a-token"),
    )
    .await
    .expect("the second refused handshake returns")
    .expect("a refused grant does not close the connection");
    assert_ne!(
        forged, first,
        "a forged token must not land on the login's run"
    );
    assert_ne!(
        forged, forged_again,
        "each unidentified visit is its own run, so nothing is shared by guessing"
    );

    // And a well-formed token for a session this server never issued lands the
    // same way, so the check is against the signature and the store rather than
    // merely against the shape.
    let tampered = timeout(
        Duration::from_secs(15),
        handshake_with(&bundle, &format!("{token}tampered")),
    )
    .await
    .expect("the tampered handshake returns")
    .expect("a refused grant does not close the connection");
    assert_ne!(
        tampered, first,
        "a tampered token must not land on the login's run"
    );
}
