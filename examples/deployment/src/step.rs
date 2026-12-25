//! What the translation step is told beside the documents.

/// The role [`ROLES_SQL`](crate::ROLES_SQL) creates and the server logs in and
/// acts as.
pub const READER_ROLE: &str = "connetto_reader";

/// One client build of the deployment.
#[derive(Debug, Clone, Copy)]
pub struct ClientBuild {
    /// The crate under `examples` holding the build's tier, which names its
    /// artifact.
    pub name: &'static str,
    /// The tables every account on a device shares.
    pub shared: &'static [&'static str],
}

/// The client builds over the deployment.
pub const CLIENT_BUILDS: [ClientBuild; 2] = [
    ClientBuild {
        name: "demo-support",
        shared: &["products"],
    },
    ClientBuild {
        name: "wasm-smoke",
        shared: &[],
    },
];

/// The tables whose warnings the deployment accepts, each with its reason.
pub const ACKNOWLEDGED_TABLES: [(&str, &str); 1] = [(
    "team_notes",
    "team notes belong to signed-in team members, an anonymous caller reads none",
)];
