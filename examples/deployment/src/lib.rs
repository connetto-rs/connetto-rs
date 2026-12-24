//! The deployment every browser demo runs against.
//!
//! One schema, one policy document and one set of roles, held here rather than
//! copied into each demo. The copies had to be byte-identical or the client's
//! schema version stopped matching the server's, and a divergence in the
//! policies was worse than that: it left a replica whose views admitted rows
//! the server refused, or refused rows it served, with nothing reporting it.
//!
//! The demos differ in their surface and in their local tier, which stays in
//! each demo beside the code that reads it. What is shared is what the server
//! and every client must agree on exactly.

/// The synced tier's tables, which the deployment applies and every client
/// replica is translated from.
pub const SCHEMA_SQL: &str = include_str!("../schema.sql");

/// The row-level security the deployment enforces on those tables.
///
/// Hashed into the schema version beside the schema, because a policy decides
/// which view a logical name resolves to on a replica and what its `INSTEAD OF`
/// triggers admit, so a changed policy changes the replica.
pub const POLICIES_SQL: &str = include_str!("../policies.sql");

/// The roles the deployment creates and their grants on the synced tables,
/// which the server and every client build read beside the schema and the
/// policies.
pub const ROLES_SQL: &str = include_str!("../roles.sql");

mod step;

pub use step::{ACKNOWLEDGED_TABLES, CLIENT_BUILDS, ClientBuild, READER_ROLE};

/// The key of the artifacts this checkout's translation step writes, which
/// the server and every client build read alone.
pub const ARTIFACT_KEY: &str = env!("CONNETTO_ARTIFACT_KEY");

/// Apply after the reader role and audit table exist, outside translation.
pub const SERVER_GRANTS_SQL: &str = include_str!("../server-grants.sql");

/// The file server's deployment contracts, applied beside the roles.
pub const CONTENT_SQL: &str = include_str!("../content.sql");

/// The seed rows the stacks apply after the schema and the policies. It is
/// data the server serves, never DDL the clients translate.
pub const SEED_SQL: &str = include_str!("../seed.sql");

/// The browser stack's sync endpoint, as `CONNETTO_TEST_WS` named it when this
/// crate was built.
pub const DEMO_WS_URL: &str = match option_env!("CONNETTO_TEST_WS") {
    Some(url) => url,
    None => "ws://127.0.0.1:7777/sync",
};

/// The browser stack's one address, as `CONNETTO_TEST_AUTH_BASE` named it when
/// this crate was built.
pub const AUTH_BASE: &str = match option_env!("CONNETTO_TEST_AUTH_BASE") {
    Some(base) => base,
    None => "http://127.0.0.1:7777",
};

/// The auth stack's route that hands back the delivered code in its URL.
#[must_use]
pub fn auth_landing() -> String {
    format!("{AUTH_BASE}/dev/landing")
}
