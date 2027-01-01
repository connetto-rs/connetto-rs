//! The person's app side of the bot registry (R91), on connetto-schema's
//! core tables.
//!
//! Both writers run inside the client's `write`, whose commit checks core's
//! deferred triggers need. [`install`] writes the installation and its
//! accepted optional tables beside the app's own rows, so the one uploaded
//! change lands whole or is refused whole by core's policies.
//! [`store_registration_code`] stores only the SHA-256 of a
//! [`RegistrationCode`] minted before the write, which the app shows once.

use std::collections::BTreeSet;
#[cfg(any(feature = "native-transport", feature = "native-auth"))]
use std::time::Duration;

use connetto_core::auth::NamespacedId;
use connetto_schema::{app_installations, installation_optional_tables};
use diesel::query_dsl::methods::ExecuteDsl;
use diesel::{Connection, ExpressionMethods as _, sqlite::Sqlite};
#[cfg(any(feature = "native-transport", feature = "native-auth"))]
use sha2::{Digest, Sha256};

use crate::ClientError;

/// An installation of an app in an organization the person administers,
/// with the list version and optional tables its admin accepted, each
/// optional table named once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Install {
    installation: NamespacedId,
    app: NamespacedId,
    organization: NamespacedId,
    accepted_version: i64,
    optional_tables: Vec<String>,
}

impl Install {
    /// The installation `installation`, in the person's own namespace, of
    /// `app` in `organization`, accepting list `accepted_version` and the
    /// optional tables `optional_tables`.
    ///
    /// # Errors
    ///
    /// [`ClientError::InstallRefused`] when an optional table is empty or
    /// named twice.
    pub fn new(
        installation: NamespacedId,
        app: NamespacedId,
        organization: NamespacedId,
        accepted_version: i64,
        optional_tables: Vec<String>,
    ) -> Result<Self, ClientError> {
        let mut named = BTreeSet::new();
        for (index, table) in optional_tables.iter().enumerate() {
            if table.is_empty() {
                return Err(ClientError::InstallRefused(format!(
                    "the optional table at position {index} names no table"
                )));
            }
            if !named.insert(table.as_str()) {
                return Err(ClientError::InstallRefused(format!(
                    "the optional table '{table}' is named twice"
                )));
            }
        }
        Ok(Self {
            installation,
            app,
            organization,
            accepted_version,
            optional_tables,
        })
    }

    /// The installation.
    #[must_use]
    pub const fn installation(&self) -> NamespacedId {
        self.installation
    }
}

/// Write the installation and its optional tables. The caller's `write`
/// owns the surrounding transaction, so a refused change rolls every row
/// back together.
///
/// # Errors
///
/// The write's failure, a policy refusal included.
pub fn install<C: Connection<Backend = Sqlite>>(
    conn: &mut C,
    install: &Install,
) -> diesel::QueryResult<()> {
    let installation = diesel::insert_into(app_installations::table).values((
        app_installations::namespace_id.eq(install.installation.namespace_id),
        app_installations::id.eq(install.installation.id),
        app_installations::app_namespace_id.eq(install.app.namespace_id),
        app_installations::app_id.eq(install.app.id),
        app_installations::organization_namespace_id.eq(install.organization.namespace_id),
        app_installations::organization_id.eq(install.organization.id),
        app_installations::accepted_version.eq(install.accepted_version),
    ));
    ExecuteDsl::<C>::execute(installation, conn)?;
    for table_name in &install.optional_tables {
        let row = diesel::insert_into(installation_optional_tables::table).values((
            installation_optional_tables::installation_namespace_id
                .eq(install.installation.namespace_id),
            installation_optional_tables::installation_id.eq(install.installation.id),
            installation_optional_tables::organization_namespace_id
                .eq(install.organization.namespace_id),
            installation_optional_tables::organization_id.eq(install.organization.id),
            installation_optional_tables::table_name.eq(table_name),
        ));
        ExecuteDsl::<C>::execute(row, conn)?;
    }
    Ok(())
}

/// A one-time registration code, its display form to show once, the SHA-256
/// of its canonical form and its expiry. The bot presents the code, and core
/// redeems it by the hash of its canonical form, so a code the operator
/// types in lowercase or without its dashes settles.
#[cfg(any(feature = "native-transport", feature = "native-auth"))]
pub struct RegistrationCode {
    display: String,
    hash: [u8; 32],
    expires_at: rosetta_utc::TimestampUTC,
}

#[cfg(any(feature = "native-transport", feature = "native-auth"))]
impl core::fmt::Debug for RegistrationCode {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("RegistrationCode")
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

#[cfg(any(feature = "native-transport", feature = "native-auth"))]
impl RegistrationCode {
    /// A fresh code of 16 random bytes, usable for `valid_for`, which core
    /// holds to one hour.
    ///
    /// # Errors
    ///
    /// [`ClientError::Session`] when the platform RNG or the clock fails.
    pub fn mint(valid_for: Duration) -> Result<Self, ClientError> {
        let mut raw = [0u8; 16];
        getrandom::fill(&mut raw).map_err(|err| ClientError::Session(err.to_string()))?;
        let display = base32_groups(&raw);
        let hash = Sha256::digest(connetto_core::bots::canonical_code(&display).as_bytes()).into();
        let mut expires_at = rosetta_utc::TimestampUTC::now();
        *expires_at.as_mut() = expires_at
            .as_ref()
            .checked_add(valid_for)
            .map_err(|err| ClientError::Session(err.to_string()))?;
        Ok(Self {
            display,
            hash,
            expires_at,
        })
    }

    /// The display form to show once, base32 in groups of four.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.display
    }
}

/// Store `code` for `app`, its SHA-256 alone. `creator` is the signed-in
/// person, whose own namespace holds the code row, read with the app's
/// organization from the replica.
///
/// # Errors
///
/// The write's failure, including the replica holding no row for `creator`
/// or `app` and a policy refusal.
#[cfg(any(feature = "native-transport", feature = "native-auth"))]
pub fn store_registration_code<C: diesel::connection::LoadConnection<Backend = Sqlite>>(
    conn: &mut C,
    creator: rosetta_uuid::Uuid,
    app: NamespacedId,
    code: &RegistrationCode,
) -> diesel::QueryResult<()> {
    use connetto_schema::{app_registration_codes, apps, users};
    use diesel::{QueryDsl as _, RunQueryDsl as _};

    let namespace: rosetta_uuid::Uuid = users::table
        .filter(users::id.eq(creator))
        .select(users::owned_namespace_id)
        .first(conn)?;
    let (organization_namespace, organization): (rosetta_uuid::Uuid, rosetta_uuid::Uuid) =
        apps::table
            .filter(apps::namespace_id.eq(app.namespace_id))
            .filter(apps::id.eq(app.id))
            .select((apps::organization_namespace_id, apps::organization_id))
            .first(conn)?;
    let row = diesel::insert_into(app_registration_codes::table).values((
        app_registration_codes::namespace_id.eq(namespace),
        app_registration_codes::id.eq(rosetta_uuid::Uuid::from(uuid::Uuid::new_v4())),
        app_registration_codes::app_namespace_id.eq(app.namespace_id),
        app_registration_codes::app_id.eq(app.id),
        app_registration_codes::organization_namespace_id.eq(organization_namespace),
        app_registration_codes::organization_id.eq(organization),
        app_registration_codes::code_hash.eq(code.hash.to_vec()),
        app_registration_codes::created_by_id.eq(creator),
        app_registration_codes::expires_at.eq(&code.expires_at),
    ));
    ExecuteDsl::<C>::execute(row, conn).map(drop)
}

#[cfg(any(feature = "native-transport", feature = "native-auth"))]
/// The RFC 4648 base32 alphabet.
const B32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

#[cfg(any(feature = "native-transport", feature = "native-auth"))]
/// Encode bytes as RFC 4648 base32 (no padding), in 4-character groups joined
/// by `-`, the registration code's display form.
fn base32_groups(input: &[u8]) -> String {
    let mut out = String::new();
    let mut buf: u32 = 0;
    let mut bits = 0u32;
    for &byte in input {
        buf = (buf << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            // The mask keeps the index at 0..=31, lossless into usize.
            let idx = ((buf >> bits) & 31) as usize;
            out.push(char::from(B32_ALPHABET[idx]));
        }
        // Keep only the pending bits so the buffer never outgrows 12 bits.
        buf &= (1 << bits) - 1;
    }
    if bits > 0 {
        // The mask keeps the index at 0..=31, lossless into usize.
        let idx = ((buf << (5 - bits)) & 31) as usize;
        out.push(char::from(B32_ALPHABET[idx]));
    }
    out.as_bytes()
        .chunks(4)
        .map(|chunk| core::str::from_utf8(chunk).expect("ascii base32"))
        .collect::<Vec<_>>()
        .join("-")
}

#[cfg(test)]
#[cfg(any(feature = "native-transport", feature = "native-auth"))]
mod tests {
    use super::*;

    /// The display form round-trips: 16 bytes are 128 bits, 26 base32
    /// characters, in 4-character groups.
    #[test]
    fn the_code_display_form_groups_base32() {
        let raw = [7u8; 16];
        let code = base32_groups(&raw);
        let groups: Vec<&str> = code.split('-').collect();
        assert_eq!(groups.len(), 7, "26 characters form six fours and a two");
        for (i, group) in groups.iter().enumerate() {
            assert!(
                group.len() == 4 || (i == groups.len() - 1 && group.len() == 2),
                "group {i} is {group:?}"
            );
        }
        // Every character is from the alphabet.
        for c in code.chars().filter(|c| *c != '-') {
            assert!(B32_ALPHABET.contains(&(c as u8)));
        }
    }
}
