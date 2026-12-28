//! What the translation step is told beside the documents.

/// The role [`ROLES_SQL`](crate::ROLES_SQL) creates and the server logs in and
/// acts as.
pub const READER_ROLE: &str = "connetto_reader";

/// One client build of the deployment.
#[derive(Debug, Clone, Copy)]
pub struct ClientBuild {
    /// The name of the build's artifact, and of the crate under `examples`
    /// holding the tier of a build over the demo deployment.
    pub name: &'static str,
    /// The tables every account on a device shares.
    pub shared: &'static [&'static str],
    /// The documents of a build over a deployment of its own, with no tier.
    pub fixture: Option<Fixture>,
}

/// The documents of a deployment only tests read.
#[derive(Debug, Clone, Copy)]
pub struct Fixture {
    /// The synced tables.
    pub schema: &'static str,
    /// Their row-level security.
    pub policies: &'static str,
    /// The roles and their grants, [`READER_ROLE`] among them.
    pub roles: &'static str,
}

/// The client builds the translation step writes an artifact for.
pub const CLIENT_BUILDS: [ClientBuild; 3] = [
    ClientBuild {
        name: "demo-support",
        shared: &["products"],
        fixture: None,
    },
    ClientBuild {
        name: "wasm-smoke",
        shared: &[],
        fixture: None,
    },
    // Read by the relay tests of `examples/wasm-smoke`, whose worker and tabs
    // need a role that reads only part of a shared table.
    ClientBuild {
        name: "one-schema",
        shared: &["coded"],
        fixture: Some(Fixture {
            schema: include_str!("../one-schema/schema.sql"),
            policies: include_str!("../one-schema/policies.sql"),
            roles: include_str!("../one-schema/roles.sql"),
        }),
    },
];
