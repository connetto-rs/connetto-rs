//! A replica with no server, booted from a snapshot built at build time
//! (R121).
//!
//! The snapshot names the identity the replica acts as, the bundle it was
//! built for and the rows it starts with. The seed lands as a first sync's
//! snapshot does, and every write after it is final where it commits, since
//! no outbox trigger records it. A reset deletes every row and lands the seed
//! again.

use core::fmt::Display;
use std::sync::Arc;

use connetto_core::CallerKind;
use connetto_core::bots::BotList;
use connetto_core::schema::SchemaVersion;
use connetto_core::sql::quote_ident;
use connetto_core::traits::Transport;
use diesel::SqliteConnection;
use diesel::connection::SimpleConnection as _;
use diesel::prelude::*;
use diesel_sqlite_session::{ApplyFlags, ConflictAction, ConflictType, SqliteSessionExt as _};
use pg2sqlite_runtime::statement_refusals::StatementRefusals;

use crate::authorizer::{JudgedAs, Refusals};
use crate::builder::REPLICA_PREFIX;
use crate::caller_binding::AuthorBinding;
use crate::{
    ClientConfig, ClientError, ConnettoConnection, ExemptWrites, LOCAL_SCHEMA, is_internal_table,
    replica_db_name, schema_ddl_rows, server_wins,
};

mod durable;

pub(crate) use durable::{Found, inspect};

/// What a standalone replica boots from, the identity it acts as, the bundle
/// version it was built for and the rows it starts with.
pub struct Snapshot {
    caller: rosetta_uuid::Uuid,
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
    /// # Errors
    ///
    /// [`ClientError::Session`] when the id cannot be serialized.
    pub fn new(
        user_id: &rosetta_uuid::Uuid,
        bundle: SchemaVersion,
        seed: Vec<u8>,
    ) -> Result<Self, ClientError> {
        Ok(Self {
            caller: *user_id,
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
    pub(crate) fn into_parts(self) -> (rosetta_uuid::Uuid, String, SchemaVersion, Vec<u8>) {
        (self.caller, self.replica_name, self.bundle, self.seed)
    }
}

/// Who a colleague call writes as on a standalone replica, a person or an
/// app installation, named by the values the caller and bot-list functions
/// answer while the call runs. The subjects function answers `NULL`, since a
/// colleague holds no share key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Colleague {
    caller: rosetta_uuid::Uuid,
    bot_list: String,
    kind: CallerKind,
}

pub(crate) const COLLEAGUE_KINDS: [CallerKind; 2] =
    [CallerKind::Authenticated, CallerKind::BotInstallation];

impl Colleague {
    /// A person with unrestricted bot-list visibility.
    #[must_use]
    pub fn person(user_id: &rosetta_uuid::Uuid) -> Self {
        Self {
            caller: *user_id,
            bot_list: connetto_core::BOT_LIST_WILDCARD.to_owned(),
            kind: CallerKind::Authenticated,
        }
    }

    /// An app installation held to `bot_list`.
    #[must_use]
    pub fn app(caller_id: &rosetta_uuid::Uuid, bot_list: &BotList) -> Self {
        Self {
            caller: *caller_id,
            bot_list: bot_list.text(),
            kind: CallerKind::BotInstallation,
        }
    }
}

/// The replica a snapshot is built on, handed to the seed of
/// [`ClientBuilder::build_snapshot`](crate::ClientBuilder::build_snapshot).
///
/// It is the one place rows are written as the owner of the tables, the rows
/// a deployment lays down itself because no caller may write them.
pub struct SnapshotSeed<'c, T: Transport> {
    connection: &'c mut ConnettoConnection<T>,
}

impl<T> SnapshotSeed<'_, T>
where
    T: Transport,
    T::Error: Display,
{
    /// Run `write` as `colleague`, judged as
    /// [`ConnettoConnection::write_as`] judges it on a running replica.
    ///
    /// # Errors
    ///
    /// What [`ConnettoConnection::write_as`] answers.
    pub fn write_as<O, F>(&mut self, colleague: &Colleague, write: F) -> Result<O, ClientError>
    where
        F: FnOnce(&mut SqliteConnection) -> diesel::QueryResult<O>,
    {
        self.connection.write_as(colleague, write)
    }

    /// Run `write` as one transaction as the owner of the tables writes it,
    /// refused by no grant and no row-level security, while every translated
    /// trigger fires and every check judges. The caller, bot-list and
    /// subjects functions answer `NULL`, since no caller is acting.
    ///
    /// # Errors
    ///
    /// [`ClientError::Db`] for what `write` or a trigger refuses with the
    /// transaction rolled back, and [`ClientError`] when the caller functions
    /// cannot be bound.
    pub fn write_as_owner<O, F>(&mut self, write: F) -> Result<O, ClientError>
    where
        F: FnOnce(&mut SqliteConnection) -> diesel::QueryResult<O>,
    {
        let unrefused = Arc::new(Refusals::new(StatementRefusals::default()));
        self.connection
            .write_judged(&unrefused, None, None, write)?
            .map_err(ClientError::Db)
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
    /// A reset or a colleague call, which only a standalone replica serves,
    /// or a standalone boot over a replica with a server, whose unsynced
    /// writes the boot would lose.
    #[error("the replica was not booted from a snapshot")]
    NotStandalone,
    /// A seed row the replica's constraints refuse, in the table named by
    /// its logical name.
    #[error("the snapshot's seed holds a row table {table} refuses")]
    SeedRefused {
        /// The logical name of the table refusing the row.
        table: String,
    },
}

impl<T> ConnettoConnection<T>
where
    T: Transport,
    T::Error: Display,
{
    /// Whether the replica was booted from a snapshot with no server.
    #[must_use]
    pub fn is_standalone(&self) -> bool {
        self.config.standalone.is_some()
    }

    /// Whether no server exists behind this connection, a standalone
    /// replica or a relay tab whose hub stated
    /// [`SyncStatus::Standalone`](connetto_core::messages::SyncStatus::Standalone).
    pub(crate) fn has_no_server(&self) -> bool {
        self.is_standalone() || self.standalone_hub
    }

    /// The keyed physical tables of `main`, the ones a write on a standalone
    /// replica changes and a relay fans out (R121).
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the catalog cannot be read.
    pub fn standalone_tables(&mut self) -> Result<Vec<String>, ClientError> {
        crate::outbox::keyed_table_names(&mut self.db, "main")
    }

    /// Apply the snapshot's seed as a first sync applies a server's
    /// snapshot, rewritten onto the physical tables and landing under the
    /// write exemption with the server-wins resolver, so no policy judges a
    /// seeded row and no translated trigger fires for one. The replica
    /// records the seed in the same transaction.
    ///
    /// # Errors
    ///
    /// [`ClientError::Standalone`] with [`StandaloneRefusal::NotStandalone`]
    /// on a replica with a server, and [`ClientError`] when the seed does not
    /// decompress or the replica cannot apply it.
    pub(crate) fn apply_seed(&mut self) -> Result<(), ClientError> {
        let snapshot = self.snapshot_seed()?;
        let seed = Self::physical(&self.config, &snapshot)?;
        let _exempt = ExemptWrites::raise(&self.write_flags);
        self.db.transaction(|connection| {
            land_seed(connection, seed.as_deref(), &self.config.policy_tables)?;
            record_seed(connection, &snapshot)
        })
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
            land_seed(connection, seed.as_deref(), &self.config.policy_tables)
        })
    }

    /// Refuse what a replica with no server cannot do, on a standalone
    /// replica and on a relay tab of a standalone hub alike, the tab still
    /// attaching to its hub.
    ///
    /// # Errors
    ///
    /// [`ClientError::Standalone`] with `refusal` where no server exists.
    pub(crate) fn refuse_standalone(&self, refusal: StandaloneRefusal) -> Result<(), ClientError> {
        let refused = match refusal {
            StandaloneRefusal::Server => self.is_standalone(),
            _ => self.has_no_server(),
        };
        if refused {
            return Err(ClientError::Standalone(refusal));
        }
        Ok(())
    }

    /// The seed the snapshot carries, compressed under logical names.
    ///
    /// # Errors
    ///
    /// [`ClientError::Standalone`] with [`StandaloneRefusal::NotStandalone`]
    /// on a replica with a server.
    fn snapshot_seed(&self) -> Result<Arc<[u8]>, ClientError> {
        self.config
            .standalone
            .clone()
            .ok_or(ClientError::Standalone(StandaloneRefusal::NotStandalone))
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
        Self::physical(&self.config, &self.snapshot_seed()?)
    }

    /// `seed` decompressed and rewritten onto the physical tables `config`
    /// names, absent when it holds no row.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the seed does not decompress or does not rewrite
    /// onto the physical tables.
    fn physical(config: &ClientConfig, seed: &[u8]) -> Result<Option<Vec<u8>>, ClientError> {
        let bytes = zstd::decode_all(seed)?;
        if bytes.is_empty() {
            return Ok(None);
        }
        Self::to_physical(config, bytes).map(Some)
    }

    /// Run `write` as one transaction as `colleague` writes it, row-level
    /// security lifted as for a `BYPASSRLS` role while every translated
    /// trigger fires and every check judges, so a trigger stamps or refuses
    /// the colleague's rows as it would on the server. A statement is refused
    /// what the colleague's kind holds no grant for, a read included. The
    /// caller functions answer the visitor again once the call commits or
    /// fails, and nothing records the rows, which are never the visitor's
    /// pending writes.
    ///
    /// # Errors
    ///
    /// [`ClientError::Standalone`] with [`StandaloneRefusal::NotStandalone`]
    /// on a replica with a server, [`ClientError::NotGranted`] naming what the
    /// colleague's kind may not use, [`ClientError::Db`] for what `write` or a
    /// trigger refuses, either with the transaction rolled back, and
    /// [`ClientError`] when the caller functions cannot be bound.
    pub fn write_as<O, F>(&mut self, colleague: &Colleague, write: F) -> Result<O, ClientError>
    where
        F: FnOnce(&mut SqliteConnection) -> diesel::QueryResult<O>,
    {
        if !self.is_standalone() {
            return Err(ClientError::Standalone(StandaloneRefusal::NotStandalone));
        }
        let refusals = self.colleague_refusals(colleague.kind)?;
        self.write_judged(
            &refusals,
            Some(&colleague.caller),
            Some(&colleague.bot_list),
            write,
        )?
        .map_err(|err| {
            crate::privilege_refusal(&refusals, colleague.kind, &err)
                .unwrap_or(ClientError::Db(err))
        })
    }

    /// Run `write` as one transaction judged by `refusals`, row-level security
    /// lifted, the caller functions answering `caller` and `bot_list` until it
    /// ends. The inner error is what `write` or a trigger refuses, with the
    /// transaction rolled back.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the caller functions cannot be bound.
    fn write_judged<O, F>(
        &mut self,
        refusals: &Arc<Refusals>,
        caller: Option<&rosetta_uuid::Uuid>,
        bot_list: Option<&str>,
        write: F,
    ) -> Result<diesel::QueryResult<O>, ClientError>
    where
        F: FnOnce(&mut SqliteConnection) -> diesel::QueryResult<O>,
    {
        let now = crate::clock::now_secs(&mut self.db)?;
        let subjects = self.config.bound_subjects(now);
        let judged = JudgedAs::new(
            &mut self.db,
            &self.schema_open,
            refusals,
            &self.refusals,
            &self.read_capture,
        );
        let bound = AuthorBinding::new(
            &mut *judged.db,
            caller,
            bot_list,
            self.config.caller.as_ref(),
            subjects.as_ref(),
        )?;
        let _lifted = ExemptWrites::lift_row_security(&self.write_flags);
        let before_commit = self.config.before_commit.as_deref();
        Ok(bound.db.transaction(|db| {
            let written = write(db)?;
            crate::run_before_commit(db, before_commit)?;
            Ok(written)
        }))
    }

    /// The refusals judging a statement of a `kind` colleague, the replica's own
    /// for its own kind.
    fn colleague_refusals(&mut self, kind: CallerKind) -> Result<Arc<Refusals>, ClientError> {
        if kind == self.config.kind {
            return Ok(Arc::clone(&self.refusals));
        }
        if let Some(refusals) = self.colleague_refusals.get(&kind) {
            return Ok(Arc::clone(refusals));
        }
        let (role, ddl) = self.config.colleague_ddl.get(&kind).ok_or_else(|| {
            ClientError::Session(format!("no {kind:?} copy to judge a colleague by"))
        })?;
        let refusals = Arc::new(crate::authorizer::colleague_refusals(
            &mut self.db,
            role.as_deref(),
            ddl,
            &self.config.sql_functions,
        )?);
        self.colleague_refusals.insert(kind, Arc::clone(&refusals));
        Ok(refusals)
    }

    /// Run `write` as [`Self::write_as`] runs it, with the changeset of what
    /// it changed in the keyed tables of `main` under their logical names,
    /// the bytes a relay fans out to its tabs (R121).
    ///
    /// # Errors
    ///
    /// What [`Self::write_as`] answers, and [`ClientError::Session`] when the
    /// capture cannot be opened or encoded.
    pub fn write_as_recorded<O, F>(
        &mut self,
        colleague: &Colleague,
        write: F,
    ) -> Result<(O, Vec<u8>), ClientError>
    where
        F: FnOnce(&mut SqliteConnection) -> diesel::QueryResult<O>,
    {
        let tables = crate::outbox::keyed_table_names(&mut self.db, "main")?;
        let mut session = self.db.create_session().map_err(|error| {
            ClientError::Session(format!("opening the colleague capture: {error}"))
        })?;
        for table in &tables {
            session.attach_by_name(table).map_err(|error| {
                ClientError::Session(format!("capturing {table} for the colleague: {error}"))
            })?;
        }
        let written = self.write_as(colleague, write)?;
        let changeset = session.changeset().map_err(|error| {
            ClientError::Session(format!("encoding the colleague's write: {error}"))
        })?;
        drop(session);
        if changeset.is_empty() {
            return Ok((written, changeset));
        }
        Ok((written, self.to_logical(changeset)?))
    }

    /// The seed `seed` writes on this replica, every row it leaves in a
    /// keyed table of `main` captured as one patchset, renamed to the logical
    /// table names and compressed as a server's `SnapshotPatch` carries it.
    ///
    /// # Errors
    ///
    /// What `seed` answers, and [`ClientError`] when the capture cannot be
    /// opened or encoded.
    pub(crate) fn capture_seed<F>(&mut self, seed: F) -> Result<Vec<u8>, ClientError>
    where
        F: FnOnce(&mut SnapshotSeed<'_, T>) -> Result<(), ClientError>,
    {
        let tables = crate::outbox::keyed_table_names(&mut self.db, "main")?;
        let mut session = self
            .db
            .create_session()
            .map_err(|error| ClientError::Session(format!("opening the seed capture: {error}")))?;
        for table in &tables {
            session.attach_by_name(table).map_err(|error| {
                ClientError::Session(format!("capturing {table} for the seed: {error}"))
            })?;
        }
        seed(&mut SnapshotSeed { connection: self })?;
        let patchset = session
            .patchset()
            .map_err(|error| ClientError::Session(format!("encoding the seed: {error}")))?;
        drop(session);
        let logical = self.to_logical(patchset)?;
        Ok(zstd::encode_all(&logical[..], crate::ZSTD_LEVEL)?)
    }
}

/// Apply a physical seed with the server-wins resolver, refusing a row the
/// replica's constraints refuse rather than dropping it.
///
/// # Errors
///
/// [`StandaloneRefusal::SeedRefused`] naming the refusing table, and
/// [`ClientError::Apply`] when the apply fails otherwise.
fn land_seed(
    connection: &mut SqliteConnection,
    seed: Option<&[u8]>,
    tables: &crate::PolicyTables,
) -> Result<(), ClientError> {
    let Some(bytes) = seed else {
        return Ok(());
    };
    let refused = core::cell::RefCell::new(None);
    let applied = connection.apply_changeset_with(
        bytes,
        ApplyFlags::empty(),
        |_| true,
        |conflict| {
            if conflict.conflict_type() == ConflictType::Constraint {
                refused.replace(Some(conflict.table().to_owned()));
                return ConflictAction::Abort;
            }
            server_wins(conflict.conflict_type())
        },
    );
    if let Some(physical) = refused.into_inner() {
        let table = tables.logical(&physical).map_or(physical, str::to_owned);
        return Err(ClientError::Standalone(StandaloneRefusal::SeedRefused {
            table,
        }));
    }
    applied
        .map(drop)
        .map_err(|err| ClientError::Apply(err.to_string()))
}

/// The seed a standalone replica was booted from, `NULL` until it lands.
/// The row is written with the schema, so a durable boot tells a standalone
/// replica whose seed never landed from a replica with a server.
const RECORD_DDL: &str = "CREATE TABLE IF NOT EXISTS _connetto_standalone \
    (id INTEGER PRIMARY KEY CHECK (id = 1), seed BLOB)";

diesel::table! {
    /// The seed a standalone replica was booted from.
    #[sql_name = "_connetto_standalone"]
    standalone_record (id) {
        /// Always 1.
        id -> Integer,
        /// The seed as the snapshot carries it, compressed under logical
        /// table names, absent until it lands.
        seed -> Nullable<Binary>,
    }
}

/// Mark the replica as a standalone one whose seed has not landed, in the
/// transaction that installs its schema. A replica already marked keeps its
/// recorded seed.
///
/// # Errors
///
/// A database failure.
pub(crate) fn mark_standalone(connection: &mut SqliteConnection) -> Result<(), ClientError> {
    connection.batch_execute(RECORD_DDL)?;
    diesel::insert_or_ignore_into(standalone_record::table)
        .values(standalone_record::id.eq(1))
        .execute(connection)?;
    Ok(())
}

/// Record `seed` as the one the replica was booted from.
fn record_seed(connection: &mut SqliteConnection, seed: &[u8]) -> Result<(), ClientError> {
    diesel::update(standalone_record::table.find(1))
        .set(standalone_record::seed.eq(seed))
        .execute(connection)?;
    Ok(())
}
