//! Build-time schema pipeline for the shared demo support crate.
//!
//! The `client` feature includes the bundle of the artifact the translation
//! step wrote for these demos, the deployment's documents with this crate's
//! local tier and the public `products` catalogue in the device's shared store
//! (R11). A build without that feature holds no schema. Take the artifact with
//! `cargo run --release -p connetto-demo-tools --bin demo-schema -- fetch`
//! from the workspace root, or write it with `artifacts` in place of `fetch`
//! after a change to those sources.

fn main() {
    #[cfg(feature = "client")]
    {
        connetto_translate::emit_artifact(
            std::path::Path::new("../deployment/artifacts/demo-support.artifact"),
            connetto_demo_deployment::ARTIFACT_KEY,
        )
        .expect("the demo artifact, from `demo-schema fetch` or `demo-schema artifacts`");
    }
}
