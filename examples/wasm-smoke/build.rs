//! Build-time schema pipeline for this demo.
//!
//! The demo includes the bundle of the artifact the translation step wrote for
//! it, the deployment's documents with its own local tier. Write the artifact
//! with `cargo run --release -p connetto-demo-tools --bin demo-schema --
//! artifacts`, from the workspace root and after every change to those
//! sources.

fn main() {
    connetto_translate::emit_artifact(std::path::Path::new(
        "../deployment/artifacts/wasm-smoke.artifact",
    ))
    .expect("the demo artifact, which `demo-schema artifacts` writes");
}
