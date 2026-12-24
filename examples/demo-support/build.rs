//! Build-time schema pipeline for the shared demo support crate.
//!
//! The `client` feature includes the bundle of the artifact the translation
//! step wrote for these demos, the deployment's documents with this crate's
//! local tier and the public `products` catalogue in the device's shared store
//! (R11). A build without that feature holds no schema. Write the artifact
//! with `cargo run --release -p connetto-demo-tools --bin demo-schema --
//! artifacts`, from the workspace root and after every change to those
//! sources.

fn main() {
    #[cfg(feature = "client")]
    {
        connetto_translate::emit_artifact(std::path::Path::new(
            "../deployment/artifacts/demo-support.artifact",
        ))
        .expect("the demo artifact, which `demo-schema artifacts` writes");
    }
}
