//! Deterministic UUID identities for fixtures.

/// Resolve a fixture name to its stable UUID.
#[must_use]
pub fn user(name: &str) -> rosetta_uuid::Uuid {
    uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, name.as_bytes()).into()
}
