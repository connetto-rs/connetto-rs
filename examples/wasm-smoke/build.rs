//! Build-time schema pipeline for this demo.
//!
//! The demo includes the bundle of the artifact the translation step wrote for
//! it, the deployment's documents with its own local tier. Take the artifact
//! with `cargo run --release -p connetto-demo-tools --bin demo-schema -- fetch`
//! from the workspace root, or write it with `artifacts` in place of `fetch`
//! after a change to those sources.

fn main() {
    connetto_translate::emit_artifact(
        std::path::Path::new("../deployment/artifacts/wasm-smoke.artifact"),
        connetto_demo_deployment::ARTIFACT_KEY,
    )
    .expect("the demo artifact, from `demo-schema fetch` or `demo-schema artifacts`");
}
