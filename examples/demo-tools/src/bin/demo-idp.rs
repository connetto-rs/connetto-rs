//! A standalone OIDC provider for local loops, standing in for Google or Entra.
//!
//! `demo-server` is a confidential OAuth client, so it needs a real provider
//! to talk to. This starts the same containerised mock the tests use. The
//! provider serves discovery, tokens and keys over HTTPS, and its login form
//! lets a browser choose the subject.
//!
//! The helper writes the environment the server reads:
//!
//! ```text
//! cargo run -p connetto-demo-tools --bin demo-idp
//! set -a && . target/dev-idp.env && set +a
//! cargo run -p connetto-demo-tools --bin demo-server
//! ```
//!
//! The redirect defaults to `http://$CONNETTO_BIND/auth/callback`, so the
//! provider and server agree when they use the same `CONNETTO_BIND`.

use std::fmt::Write as _;
use std::path::PathBuf;

use anyhow::{Context as _, Result};
use connetto_test_harness::MockOauth;

/// `demo-server`'s own default for `CONNETTO_BIND`, mirrored so the
/// callback lands where the server serves it.
const DEFAULT_SERVER_BIND: &str = "127.0.0.1:8080";

/// The provider name a client names in its login request.
const PROVIDER: &str = "dev_idp";

/// Where the credentials land unless `CONNETTO_DEV_IDP_ENV` says otherwise.
const DEFAULT_ENV_FILE: &str = "target/dev-idp.env";

#[tokio::main]
async fn main() -> Result<()> {
    connetto_core::logging::init_stdout();

    let bind = std::env::var("CONNETTO_BIND").unwrap_or_else(|_| DEFAULT_SERVER_BIND.to_owned());
    let callback = format!("http://{bind}/auth/callback");
    let idp = MockOauth::start().await;

    let env_path = PathBuf::from(
        std::env::var("CONNETTO_DEV_IDP_ENV").unwrap_or_else(|_| DEFAULT_ENV_FILE.to_owned()),
    );
    if let Some(parent) = env_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    let mut env_file = String::new();
    for (name, value) in idp.env_pairs(PROVIDER, &callback) {
        writeln!(env_file, "{name}='{}'", value.replace('\'', "'\\''"))?;
    }
    std::fs::write(&env_path, &env_file)
        .with_context(|| format!("writing {}", env_path.display()))?;

    tracing::info!(
        issuer = %idp.issuer(),
        provider = PROVIDER,
        callback = %callback,
        env_file = %env_path.display(),
        "dev idp listening"
    );

    tokio::signal::ctrl_c()
        .await
        .context("waiting for shutdown")?;
    Ok(())
}
