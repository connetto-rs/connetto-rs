//! Build-time schema pipeline for this demo.
//!
//! The demo includes the bundle of the artifact the translation step wrote for
//! it, the deployment's documents with its own local tier. Take the artifact
//! with `cargo run --release -p connetto-demo-tools --bin demo-schema -- fetch`
//! from the workspace root, or write it with `artifacts` in place of `fetch`
//! after a change to those sources.
//!
//! The relay suite `tests/one_schema.rs` reads a second bundle, written as
//! JSON since the generated module holds one.

use std::path::Path;

/// The artifact of the deployment `tests/one_schema.rs` runs on.
const ONE_SCHEMA_ARTIFACT: &str = "../deployment/artifacts/one-schema.artifact";

fn main() {
    connetto_translate::emit_artifact(
        Path::new("../deployment/artifacts/wasm-smoke.artifact"),
        connetto_demo_deployment::ARTIFACT_KEY,
    )
    .expect("the demo artifact, from `demo-schema fetch` or `demo-schema artifacts`");

    println!("cargo::rerun-if-changed={ONE_SCHEMA_ARTIFACT}");
    let bytes = std::fs::read(ONE_SCHEMA_ARTIFACT).expect("the one-schema artifact");
    let artifact =
        connetto_translate::Artifact::from_bytes(&bytes, connetto_demo_deployment::ARTIFACT_KEY)
            .expect("an artifact of this deployment's key");
    let bundle = serde_json::to_vec(artifact.bundle()).expect("a bundle serializes");
    let out_dir = std::env::var("OUT_DIR").expect("cargo names the output directory");
    std::fs::write(Path::new(&out_dir).join("one-schema.json"), bundle)
        .expect("write the one-schema bundle");
}
