//! Computes the key of the artifact this checkout's translation step writes.

/// The files the step reads, from the repository root. The crates among them
/// live in this repository, so the lock file holds no revision for them.
const INPUTS: [&str; 20] = [
    "crates/connetto-core/src",
    "crates/connetto-server/src/audit.rs",
    "crates/connetto-server/src/defaults.rs",
    "crates/connetto-server/src/schema.rs",
    "crates/connetto-server/src/served.rs",
    "crates/connetto-translate/src",
    "examples/demo-support/frontend.sql",
    "examples/demo-support/tier_history",
    "examples/deployment/content.sql",
    "examples/deployment/one-schema/policies.sql",
    "examples/deployment/one-schema/roles.sql",
    "examples/deployment/one-schema/schema.sql",
    "examples/deployment/policies.sql",
    "examples/deployment/roles.sql",
    "examples/deployment/schema.sql",
    "examples/deployment/seed.sql",
    "examples/deployment/server-grants.sql",
    "examples/deployment/src/step.rs",
    "examples/wasm-smoke/frontend.sql",
    "examples/wasm-smoke/tier_history",
];

fn main() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    connetto_artifact_key::emit(&root, &INPUTS).expect("the key of the demo artifacts");
}
