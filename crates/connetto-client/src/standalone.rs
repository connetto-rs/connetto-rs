//! A replica with no server, booted from a snapshot built at build time
//! (R121).
//!
//! The snapshot names the identity the replica acts as, the bundle it was
//! built for and the rows it starts with. The seed lands as a first sync's
//! snapshot does, and every write after it is final where it commits, since
//! no outbox trigger records it. A reset deletes every row and lands the seed
//! again.

use core::fmt::Display;

use connetto_core::schema::SchemaVersion;
use connetto_core::sql::quote_ident;
use connetto_core::traits::Transport;
use diesel::connection::SimpleConnection as _;
use diesel::{Connection as _, SqliteConnection};
use diesel_sqlite_session::SqliteSessionExt as _;
use serde::Serialize;

use crate::builder::REPLICA_PREFIX;
use crate::{
    ClientError, ConnettoConnection, ExemptWrites, LOCAL_SCHEMA, is_internal_table,
    replica_db_name, schema_ddl_rows, server_wins,
};

/// What a standalone replica boots from, the identity it acts as, the bundle
/// version it was built for and the rows it starts with.
pub struct Snapshot {
    caller: String,
    replica_name: String,
    bundle: SchemaVersion,
    seed: Vec<u8>,
}

impl Snapshot {
    /// A snapshot acting as `user_id` for the bundle whose version is
    /// `bundle`, seeded with `seed`, one zstd-compressed patchset of rows
    /// under their logical table names, the bytes a server's `SnapshotPatch`
    /// carries.
    ///
    /// The caller function answers the id's `Display` rendering and the
    /// replica takes [`replica_db_name`] over the id's serde encoding, as a
    /// [`HeldCredential`](crate::HeldCredential) names them.
    ///
    /// # Errors
    ///
    /// [`ClientError::Session`] when the id cannot be serialized.
    pub fn new<Id: Serialize + Display + ?Sized>(
        user_id: &Id,
        bundle: SchemaVersion,
        seed: Vec<u8>,
    ) -> Result<Self, ClientError> {
        Ok(Self {
            caller: user_id.to_string(),
            replica_name: replica_db_name(REPLICA_PREFIX, user_id)?,
            bundle,
            seed,
        })
    }

    /// The name the replica takes.
    #[must_use]
    pub fn replica_name(&self) -> &str {
        &self.replica_name
    }

    /// The caller value, the replica name, the bundle version and the seed.
    pub(crate) fn into_parts(self) -> (String, String, SchemaVersion, Vec<u8>) {
        (self.caller, self.replica_name, self.bundle, self.seed)
    }
}

/// What a standalone replica refuses.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StandaloneRefusal {
    /// The snapshot was built for another bundle than this build's.
    #[error("the snapshot was built for bundle {snapshot}, this build is bundle {build}")]
    AnotherBundle {
        /// The bundle version the snapshot names.
        snapshot: SchemaVersion,
        /// This build's bundle version.
        build: SchemaVersion,
    },
    /// A transport was handed to a replica that has no server.
    #[error("a standalone replica has no server to attach")]
    Server,
    /// A share-key change, since the identity is fixed by the snapshot.
    #[error("a standalone replica's share keys are fixed by its build")]
    ShareKeys,
    /// An archive import, whose unsynced writes would have nowhere to go.
    #[error("a standalone replica imports no archive")]
    Import,
    /// A reset, which only a standalone replica's snapshot can serve.
    #[error("the replica was not booted from a snapshot")]
    NotStandalone,
}

impl<T> ConnettoConnection<T>
where
    T: Transport,
    T::Error: Display,
{
    /// Whether the replica was booted from a snapshot with no server.
    pub(crate) fn is_standalone(&self) -> bool {
        self.config.standalone.is_some()
    }

    /// Apply the snapshot's seed as a first sync applies a server's
    /// snapshot, rewritten onto the physical tables and landing under the
    /// write exemption with the server-wins resolver, so no policy judges a
    /// seeded row and no translated trigger fires for one.
    ///
    /// # Errors
    ///
    /// [`ClientError::Standalone`] with [`StandaloneRefusal::NotStandalone`]
    /// on a replica with a server, and [`ClientError`] when the seed does not
    /// decompress or the replica cannot apply it.
    pub(crate) fn apply_seed(&mut self) -> Result<(), ClientError> {
        let seed = self.physical_seed()?;
        let _exempt = ExemptWrites::raise(&self.write_flags);
        self.db
            .transaction(|connection| land_seed(connection, seed.as_deref()))
    }

    /// Put the replica back to its snapshot, every synced and device-private
    /// row deleted and the seed applied again, in one transaction under the
    /// write exemption. Foreign keys are checked at the commit, once the seed
    /// stands again.
    ///
    /// # Errors
    ///
    /// [`ClientError::Standalone`] with [`StandaloneRefusal::NotStandalone`]
    /// on a replica with a server, and [`ClientError`] when a row cannot be
    /// deleted or the seed cannot be applied, with nothing changed.
    pub fn reset_to_snapshot(&mut self) -> Result<(), ClientError> {
        let seed = self.physical_seed()?;
        let tier = self.tier_schema.map(|_| LOCAL_SCHEMA);
        let _exempt = ExemptWrites::raise(&self.write_flags);
        self.db.transaction(|connection| {
            connection.batch_execute("PRAGMA defer_foreign_keys = ON")?;
            for schema in core::iter::once("main").chain(tier) {
                for row in schema_ddl_rows(connection, schema)? {
                    if is_internal_table(&row.name) {
                        continue;
                    }
                    connection.batch_execute(&format!(
                        "DELETE FROM {}.{}",
                        quote_ident(schema),
                        quote_ident(&row.name)
                    ))?;
                }
            }
            land_seed(connection, seed.as_deref())
        })
    }

    /// Refuse what a standalone replica cannot do.
    ///
    /// # Errors
    ///
    /// [`ClientError::Standalone`] with `refusal` on a standalone replica.
    pub(crate) fn refuse_standalone(&self, refusal: StandaloneRefusal) -> Result<(), ClientError> {
        if self.is_standalone() {
            return Err(ClientError::Standalone(refusal));
        }
        Ok(())
    }

    /// The seed the config holds, decompressed and rewritten onto the
    /// physical tables, absent when it holds no row.
    ///
    /// # Errors
    ///
    /// [`ClientError::Standalone`] with [`StandaloneRefusal::NotStandalone`]
    /// on a replica with a server, and [`ClientError`] when the seed does not
    /// decompress or does not rewrite onto the physical tables.
    fn physical_seed(&self) -> Result<Option<Vec<u8>>, ClientError> {
        let seed = self
            .config
            .standalone
            .as_ref()
            .ok_or(ClientError::Standalone(StandaloneRefusal::NotStandalone))?;
        let bytes = zstd::decode_all(&seed[..])?;
        if bytes.is_empty() {
            return Ok(None);
        }
        Self::to_physical(&self.config, bytes).map(Some)
    }
}

/// Apply a physical seed with the server-wins resolver.
fn land_seed(connection: &mut SqliteConnection, seed: Option<&[u8]>) -> Result<(), ClientError> {
    match seed {
        Some(bytes) => connection
            .apply_patchset(bytes, server_wins)
            .map_err(|err| ClientError::Apply(err.to_string())),
        None => Ok(()),
    }
}
