//! The demo server and `demo-schema fetch` take artifacts of their own key
//! alone. A local server stands for the release.

use std::future::IntoFuture as _;

use axum::Router;
use axum::extract::Path as Requested;
use axum::http::StatusCode;
use axum::routing::get;
use connetto_demo_deployment::{ARTIFACT_KEY, CLIENT_BUILDS};
use connetto_demo_tools::artifacts::fetch;
use connetto_test_harness::stack::DEMO_DEPLOYMENT;

/// The address of a release holding `artifact` for the builds `published`.
async fn release(published: &'static [&'static str], artifact: Vec<u8>) -> String {
    let router = Router::new().route(
        "/{asset}",
        get(move |Requested(asset): Requested<String>| async move {
            published
                .iter()
                .any(|name| asset == format!("{name}-{ARTIFACT_KEY}.artifact"))
                .then_some(artifact)
                .ok_or(StatusCode::NOT_FOUND)
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a port");
    let address = listener.local_addr().expect("the address");
    tokio::spawn(axum::serve(listener, router).into_future());
    format!("http://{address}")
}

/// The artifact the translation step wrote for this checkout.
fn artifact() -> Vec<u8> {
    let path = DEMO_DEPLOYMENT.artifact_path().expect("the path resolves");
    std::fs::read(path).expect("the artifact `demo-schema artifacts` writes")
}

#[tokio::test]
async fn every_build_gets_its_artifact() {
    let artifact = artifact();
    let release = release(
        &["demo-support", "wasm-smoke", "one-schema"],
        artifact.clone(),
    )
    .await;
    let scratch = tempfile::tempdir().expect("a scratch directory");
    let directory = scratch.path().join("artifacts");
    let written = fetch(&release, &directory).await.expect("fetches");
    assert_eq!(
        written,
        CLIENT_BUILDS.map(|build| directory.join(format!("{}.artifact", build.name)))
    );
    for path in written {
        assert!(std::fs::read(path).expect("the file") == artifact);
    }
}

#[tokio::test]
async fn a_key_without_every_artifact_writes_nothing() {
    let release = release(&["demo-support", "one-schema"], artifact()).await;
    let scratch = tempfile::tempdir().expect("a scratch directory");
    let refused = fetch(&release, scratch.path())
        .await
        .expect_err("wasm-smoke is missing")
        .to_string();
    assert!(refused.contains("wasm-smoke"), "{refused}");
    assert!(refused.contains(ARTIFACT_KEY), "{refused}");
    assert!(refused.contains("demo-schema artifacts"), "{refused}");
    assert_eq!(std::fs::read_dir(scratch.path()).expect("lists").count(), 0);
}

/// The same artifact made from other sources.
fn artifact_of_another_key() -> Vec<u8> {
    let mut artifact = artifact();
    // The key follows the four bytes of the format version and its length.
    artifact[5] = b'x';
    artifact
}

#[test]
fn the_server_refuses_to_boot_on_another_key() {
    let scratch = tempfile::tempdir().expect("a scratch directory");
    let path = scratch.path().join("other.artifact");
    std::fs::write(&path, artifact_of_another_key()).expect("the artifact writes");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_demo-server"))
        .env("CONNETTO_ARTIFACT_FILE", &path)
        .env("CONNETTO_AUTH", "database")
        .env("DATABASE_URL", "postgres://nobody@127.0.0.1:9/none")
        .env("CONNETTO_READER_URL", "postgres://nobody@127.0.0.1:9/none")
        .output()
        .expect("the server runs");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    let expected = format!("this build reads key {ARTIFACT_KEY}");
    assert!(stderr.contains(&expected), "{stderr}");
}

#[tokio::test]
async fn an_artifact_of_another_key_is_refused() {
    let release = release(
        &["demo-support", "wasm-smoke", "one-schema"],
        artifact_of_another_key(),
    )
    .await;
    let scratch = tempfile::tempdir().expect("a scratch directory");
    let refused = fetch(&release, scratch.path())
        .await
        .expect_err("another key");
    assert!(format!("{refused:#}").contains(ARTIFACT_KEY), "{refused:#}");
    assert_eq!(std::fs::read_dir(scratch.path()).expect("lists").count(), 0);
}
