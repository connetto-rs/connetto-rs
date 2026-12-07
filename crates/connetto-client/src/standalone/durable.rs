//! What a durable standalone boot finds in an existing replica file, and how
//! a changed seed of the same bundle lands on it (R121 decision 4).

use core::fmt::Display;
use std::collections::{HashMap, HashSet};

use connetto_core::schema::SchemaVersion;
use connetto_core::traits::Transport;
use diesel::SqliteConnection;
use diesel::prelude::*;
use sqlite_diff_rs::{DiffOps as _, ParsedDiffSet, PatchDelete, PatchSet, TableSchema, Value};

use super::{land_seed, record_seed, standalone_record};
use crate::cipher::ReplicaKey;
use crate::{ClientError, ConnettoConnection, ExemptWrites, majors, sqlite_catalog};

/// What an existing replica file holds for a standalone boot.
pub(crate) enum Found {
    /// A replica with a server, whose unsynced writes a standalone boot
    /// would lose.
    WithServer,
    /// A standalone replica of another bundle, whose rows cannot be carried,
    /// or a file whose first boot stopped before its schema was installed.
    Rebuild,
    /// A standalone replica of this bundle whose first boot stopped before
    /// its seed landed.
    Unseeded,
    /// A standalone replica of this bundle, with the seed it was booted
    /// from as its snapshot carried it.
    Seeded(Vec<u8>),
}

/// Read what the replica at `url` records under `key` against the bundle
/// `version`.
///
/// # Errors
///
/// [`ClientError::ReplicaUndecryptable`] when the file does not open under
/// `key`, and [`ClientError`] on a database failure.
pub(crate) fn inspect(
    url: &str,
    key: &ReplicaKey,
    version: &SchemaVersion,
) -> Result<Found, ClientError> {
    let mut db =
        SqliteConnection::establish(url).map_err(|err| ClientError::Connect(err.to_string()))?;
    crate::cipher::unlock(&mut db, key)?;
    if !majors::has_table(&mut db, "_connetto_standalone")? {
        let tables: i64 = sqlite_catalog::table
            .filter(sqlite_catalog::kind.eq("table"))
            .count()
            .get_result(&mut db)?;
        return Ok(if tables == 0 {
            Found::Rebuild
        } else {
            Found::WithServer
        });
    }
    if majors::built_from(&mut db)?.as_deref() != Some(version.hash()) {
        return Ok(Found::Rebuild);
    }
    let seed: Option<Vec<u8>> = standalone_record::table
        .select(standalone_record::seed)
        .first(&mut db)?;
    Ok(seed.map_or(Found::Unseeded, Found::Seeded))
}

impl<T> ConnettoConnection<T>
where
    T: Transport,
    T::Error: Display,
{
    /// Follow this snapshot's seed on a replica booted from `recorded`, as a
    /// delivery lands. Every row of the seed lands with the server-wins
    /// resolver and every row `recorded` held and the seed dropped is
    /// deleted, so the visitor's other rows stay. Both land under the write
    /// exemption, so no translated trigger fires, and the seed is recorded in
    /// the same transaction. A replica booted from this very seed is left as
    /// it is.
    ///
    /// # Errors
    ///
    /// [`ClientError::Standalone`] on a replica with a server, and
    /// [`ClientError`] when either seed does not decode or the replica
    /// cannot apply it, with nothing changed.
    pub(crate) fn merge_seed(&mut self, recorded: &[u8]) -> Result<(), ClientError> {
        let snapshot = self.snapshot_seed()?;
        if *snapshot == *recorded {
            return Ok(());
        }
        let seed = Self::physical(&self.config, &snapshot)?;
        let dropped = match Self::physical(&self.config, recorded)? {
            Some(old) => dropped_rows(&old, seed.as_deref())?,
            None => None,
        };
        let _exempt = ExemptWrites::raise(&self.write_flags);
        self.db.transaction(|connection| {
            land_seed(connection, seed.as_deref())?;
            land_seed(connection, dropped.as_deref())?;
            record_seed(connection, &snapshot)
        })
    }
}

/// One primary key value as a parsed seed carries it.
type KeyValue = Value<String, Vec<u8>>;

/// A patchset deleting by its key every row the physical seed `old` holds
/// and `new` does not, absent when `new` keeps every one.
///
/// # Errors
///
/// [`ClientError::Apply`] when a seed is no patchset.
fn dropped_rows(old: &[u8], new: Option<&[u8]>) -> Result<Option<Vec<u8>>, ClientError> {
    let new = new.map(patchset).transpose()?;
    let mut kept: HashMap<&str, HashSet<Vec<KeyValue>>> = HashMap::new();
    if let Some(new) = &new {
        for op in new.iter() {
            kept.entry(op.table().name().as_str())
                .or_default()
                .insert(op.primary_key());
        }
    }
    let old = patchset(old)?;
    let mut deletes = PatchSet::<TableSchema<String>, String, Vec<u8>>::new();
    let mut any = false;
    for op in old.iter() {
        let table = op.table();
        let key = op.primary_key();
        if kept
            .get(table.name().as_str())
            .is_some_and(|keys| keys.contains(&key))
        {
            continue;
        }
        deletes = deletes.delete(PatchDelete::new(table.clone(), key));
        any = true;
    }
    Ok(any.then(|| deletes.build()))
}

/// The parsed patchset of a physical seed.
type ParsedSeed =
    sqlite_diff_rs::DiffSet<sqlite_diff_rs::PatchsetFormat, TableSchema<String>, String, Vec<u8>>;

/// Parse a physical seed, which a snapshot carries as a patchset.
///
/// # Errors
///
/// [`ClientError::Apply`] when the bytes do not parse or hold a changeset.
fn patchset(bytes: &[u8]) -> Result<ParsedSeed, ClientError> {
    match ParsedDiffSet::parse(bytes)
        .map_err(|err| ClientError::Apply(format!("parsing a seed: {err:?}")))?
    {
        ParsedDiffSet::Patchset(diff) => Ok(diff),
        ParsedDiffSet::Changeset(_) => Err(ClientError::Apply(
            "a seed is a patchset, this one is a changeset".to_owned(),
        )),
    }
}
