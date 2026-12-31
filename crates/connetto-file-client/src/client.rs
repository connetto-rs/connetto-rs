//! The content client: staging, uploading, resolving and pinning.

use core::fmt::Display;
use std::collections::HashSet;
use std::io::{Read, Seek};

use connetto_client::live::ConnettoClient;
use connetto_client::reconnect::{ReconnectPolicy, Sleeper};
use connetto_client::{
    ClientEvent, ConnettoConnection, ExportScope, ImportChoices, ImportOutcome, PendingWork,
    SyncStatus,
};
use connetto_core::Major;
use connetto_core::traits::Transport;
use connetto_file_core::{
    ChunkHash, ChunkInventory, ChunkStore, EncryptingStore, FileId, Manifest, MaybeSend, MimeClass,
    Outboard, outboard_of, process_file_with_outboard,
};
use diesel::connection::SimpleConnection;
use diesel::prelude::*;
use tokio::sync::broadcast;

use crate::db;
use crate::error::{AttemptOutcome, ContentError};
use crate::http::ContentHttp;
use crate::import::{
    ContentImportPlan, apply_content_import, prepare_content_import, write_import_chunks,
};
use crate::resolve::{BoxedSource, ChunkStoreSource, Resolved};
use crate::worker::{archived_files, retire, unreadable_chunk_count, write_content_entries};
use crate::{ticket, upload};

#[cfg(feature = "peer")]
mod peer;
#[cfg(feature = "peer")]
pub use peer::PeerContent;

/// How many content events are held for a slow observer.
const EVENT_CAPACITY: usize = 64;

/// The chunking class for content fetched from the server.
///
/// Fetched content is cache: refetchable by construction, never exported. Its
/// chunk parameters therefore affect only local dedup, so one class serves
/// every fetch. Unsent content, where dedup against the server does matter, is
/// chunked with the class the application named when it staged the file.
const FETCHED_CLASS: MimeClass = MimeClass::Generic;

/// Something the content client did that the application may want to know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentEvent {
    /// An outbox entry uploaded and committed. The server has flipped
    /// `content_state`, so the metadata row's own update is on its way.
    Uploaded {
        /// The file that landed.
        file_id: FileId,
    },
    /// An upload attempt failed in a way a later attempt may not. The entry
    /// stays in the outbox.
    UploadDeferred {
        /// The file still waiting.
        file_id: FileId,
        /// What went wrong.
        detail: String,
    },
    /// An upload attempt failed in a way no later attempt changes. The entry
    /// is out of the outbox and will not be retried.
    UploadRefused {
        /// The file that will not upload.
        file_id: FileId,
        /// What went wrong.
        detail: String,
    },
    /// The boot integrity pass found an unsent file whose chunks are gone or
    /// unreadable. Its outbox entry is dropped, because unsent content cannot
    /// be refetched, and its manifest is kept as the record that this device
    /// declared the file. The application's row still names it, so this is the
    /// signal to delete that row or ask the user for the file again.
    BytesLost {
        /// The file whose bytes are gone.
        file_id: FileId,
        /// How many of its chunks could not be read.
        unreadable: usize,
    },
    /// A file the server marked lost went back in the outbox, since this device holds its bytes.
    LostRequeued {
        /// The file queued again.
        file_id: FileId,
    },
    /// A file's bytes arrived and are now local, fetched for a pin or from a
    /// linked peer.
    Fetched {
        /// The file now held locally.
        file_id: FileId,
    },
    /// The number of linked devices reporting a copy in custody of one of
    /// this device's unsent files in a replicated column changed (R79
    /// decision 12).
    Replicated {
        /// The file.
        file_id: FileId,
        /// How many linked devices other than this one hold it without
        /// marking it leaving.
        holders: usize,
        /// How many linked devices hold it marked leaving, handing their
        /// copy to another device.
        leaving: usize,
    },
    /// Copies this device holds for others are marked leaving under storage
    /// pressure and no linked device can take one over, so they stay (R79
    /// decision 16). Raised again whenever more copies are stranded.
    CustodyPressed {
        /// The bytes custody holds.
        held_bytes: u64,
    },
    /// The boot integrity pass could not run, so no unsent file was checked
    /// this time. The walk went ahead: a pass that cannot read the outbox
    /// says nothing about the bytes, so refusing to upload on its word would
    /// hold back content that is very likely fine.
    IntegrityPassFailed {
        /// What went wrong.
        detail: String,
    },
}

/// Files, on top of a running [`ConnettoClient`].
///
/// Metadata travels as ordinary synced rows and content travels here. The
/// application stages a file with [`stage`](Self::stage), which writes the
/// bytes and commits the manifest with the row that names it, and displays it
/// with [`resolve`](Self::resolve), which answers a signed URL in the common
/// case and never touches the chunk store.
pub struct ContentClient<T: Transport, B: ChunkStore + Clone, H: ContentHttp> {
    client: ConnettoClient<T>,
    store: B,
    root_key: [u8; 32],
    http: H,
    sources: Vec<BoxedSource>,
    events: broadcast::Sender<ContentEvent>,
    /// Held across every pairing of a chunk-file write with the manifest
    /// commit that references it, and across the sweep's mirror of that pair.
    ///
    /// Without it the sweep and a staging call interleave: the sweep decides a
    /// hash is unreferenced, commits, and then deletes the file a staging call
    /// wrote and committed a manifest for in between, so an outbox entry loses
    /// bytes it had. One store belongs to one process, the same assumption the
    /// store's temporary names rest on, so one mutex closes it.
    content_writes: tokio::sync::Mutex<()>,
    /// Signalled when an import commits or when a refusal is cleared, waking
    /// `drive_outbox` without a replica mutation or a reconnect.
    outbox_wake: tokio::sync::Notify,
    /// The application's `(query, file_id_column)` pairs naming files the server marked lost.
    heal_queries: Vec<(String, String)>,
    /// The `(table, column)` pairs holding file ids a linked peer may be
    /// served through, judged by the requester's read of a row naming the file.
    #[cfg(feature = "peer")]
    peer_content: Vec<peer::PeerColumn>,
    /// Where `resolve` hands a peer fetch to the running media driver, `None`
    /// while none runs.
    #[cfg(feature = "peer")]
    peer_orders: parking_lot::Mutex<Option<tokio::sync::mpsc::UnboundedSender<peer::Order>>>,
    /// The bytes copies held for others may take, `None` for a quarter of
    /// the free space measured when the media driver starts.
    #[cfg(feature = "peer")]
    custody_budget: Option<u64>,
    /// The free space custody always leaves to the device.
    #[cfg(feature = "peer")]
    custody_reserve: u64,
    /// Signalled when a file enters or leaves custody, so the media driver
    /// reports the change to its linked peers.
    #[cfg(feature = "peer")]
    custody_changed: tokio::sync::Notify,
    /// The number the media driver gives its next holder report, which only
    /// grows while the client lives, so a driver started again on a link
    /// that stayed up never reuses a number its peers acknowledge (R79
    /// decision 16).
    #[cfg(feature = "peer")]
    next_report: core::sync::atomic::AtomicU64,
}

impl<T, B, H> ContentClient<T, B, H>
where
    T: Transport + MaybeSend + 'static,
    T::Error: Display,
    B: ChunkStore + Clone + Sync + MaybeSend + 'static,
    H: ContentHttp,
{
    /// Whether this client declares any peer media columns.
    #[cfg(feature = "peer")]
    pub(crate) fn has_peer_content(&self) -> bool {
        !self.peer_content.is_empty()
    }

    /// Attaches file handling to a running client.
    ///
    /// `store` holds the ciphertext and knows nothing of keys: the encrypting
    /// decorator is applied here, per operation, so each file's chunks are
    /// compressed or not according to the class the caller names. `root_key`
    /// is the same custody the replica's key comes from, so the R23 unlock
    /// gate and crypto-shred-on-wipe cover content exactly as they cover rows.
    ///
    /// # Errors
    ///
    /// [`ContentError::Replica`] when the bookkeeping schema cannot be
    /// applied.
    pub async fn attach(
        client: ConnettoClient<T>,
        store: B,
        root_key: [u8; 32],
        http: H,
    ) -> Result<Self, ContentError> {
        client
            .with_conn(|conn| {
                conn.batch_execute(db::CONTENT_DDL)?;
                conn.batch_execute(db::HELD_CONTENT_DDL)?;
                db::add_outbox_columns(conn.conn())
            })
            .await??;
        let (events, _) = broadcast::channel(EVENT_CAPACITY);
        let local = ChunkStoreSource::new(EncryptingStore::new(store.clone(), &root_key));
        Ok(Self {
            client,
            store,
            root_key,
            http,
            sources: vec![Box::new(local)],
            events,
            content_writes: tokio::sync::Mutex::new(()),
            outbox_wake: tokio::sync::Notify::new(),
            heal_queries: Vec::new(),
            #[cfg(feature = "peer")]
            peer_content: Vec::new(),
            #[cfg(feature = "peer")]
            peer_orders: parking_lot::Mutex::new(None),
            #[cfg(feature = "peer")]
            custody_budget: None,
            #[cfg(feature = "peer")]
            custody_reserve: peer::CUSTODY_RESERVE,
            #[cfg(feature = "peer")]
            custody_changed: tokio::sync::Notify::new(),
            #[cfg(feature = "peer")]
            next_report: core::sync::atomic::AtomicU64::new(0),
        })
    }

    /// Exports unsent content, the copies held in custody for other
    /// devices' rows with their custody records, and replica data to `sink`.
    ///
    /// The sink is written through as each chunk is read from the store, so
    /// one chunk is in memory at a time. Returns the sink once the archive is
    /// complete.
    ///
    /// # Errors
    ///
    /// [`ContentError`] when the outbox, chunk store, or replica export fails.
    pub async fn export_local_data<W: std::io::Write>(
        &self,
        scope: ExportScope,
        sink: W,
    ) -> Result<W, ContentError> {
        let _writing = self.content_writes.lock().await;
        let files = self.client.with_conn(archived_files).await??;
        let declaration = crate::archive::declare_content(&files)?;
        let export = self
            .client
            .with_conn(|conn| {
                conn.export_local_data_with_attachments(scope, &declaration.attachments, sink)
            })
            .await??;
        write_content_entries(&self.store, &self.root_key, &declaration, export).await
    }

    /// Validates replica data and content identities without writing anywhere.
    ///
    /// # Errors
    ///
    /// [`ContentError`] when the archive or its content does not validate.
    pub async fn prepare_local_data_import<R: Read + Seek>(
        &self,
        source: R,
    ) -> Result<ContentImportPlan<R>, ContentError> {
        self.client
            .with_conn(|connection| prepare_content_import(connection, source))
            .await?
    }

    /// Restores content under this device key.
    ///
    /// # Errors
    ///
    /// [`ContentError`] when chunk storage or replica import fails.
    pub async fn apply_local_data_import<R: Read + Seek>(
        &self,
        plan: &mut ContentImportPlan<R>,
        choices: &ImportChoices,
    ) -> Result<ImportOutcome, ContentError> {
        let _writing = self.content_writes.lock().await;
        write_import_chunks(&self.store, &self.root_key, plan).await?;
        let outcome = self
            .client
            .with_conn(|connection| apply_content_import(connection, plan, choices))
            .await??;
        // The import is committed; a failed replay is left to the outbox driver.
        let _ = self.client.replay_pending().await;
        self.outbox_wake.notify_one();
        Ok(outcome)
    }

    /// Registers a further local source, asked after the ones already there.
    #[must_use]
    pub fn with_source(mut self, source: BoxedSource) -> Self {
        self.sources.push(source);
        self
    }

    /// Uploads again from this device every file `query` names in `file_id_column` that it holds.
    ///
    /// The query reads the application's own tables, where the server's setter
    /// writes `lost`, for example
    /// `SELECT content_id FROM photos WHERE content_state = 'lost'`. Each time
    /// [`drive_outbox`](Self::drive_outbox) wakes, a named file this device
    /// holds is put back in the outbox and uploads like any unsent file.
    ///
    /// # Errors
    ///
    /// [`ContentError::HealColumnMissing`] when the query does not return the named column.
    pub async fn heal_lost(
        mut self,
        query: &str,
        file_id_column: &str,
    ) -> Result<Self, ContentError> {
        let (probe, column) = (query.to_owned(), file_id_column.to_owned());
        if !self
            .client
            .with_conn(move |conn| crate::retain::answers_column(conn.conn(), &probe, &column))
            .await?
        {
            return Err(ContentError::HealColumnMissing {
                query: query.to_owned(),
                column: file_id_column.to_owned(),
            });
        }
        self.heal_queries
            .push((query.to_owned(), file_id_column.to_owned()));
        Ok(self)
    }

    /// Puts back in the outbox every file a [`heal_lost`](Self::heal_lost) query names and this device holds.
    ///
    /// # Errors
    ///
    /// [`ContentError::Replica`] when a query or the bookkeeping cannot be read or written.
    pub async fn queue_lost_files(&self) -> Result<Vec<FileId>, ContentError> {
        if self.heal_queries.is_empty() {
            return Ok(Vec::new());
        }
        let queries = self.heal_queries.clone();
        let queued = self
            .client
            .with_conn(move |conn| crate::retain::queue_lost(conn.conn(), &queries))
            .await??;
        for file_id in &queued {
            let _ = self
                .events
                .send(ContentEvent::LostRequeued { file_id: *file_id });
        }
        Ok(queued)
    }

    /// Observe what the content client does. Lagging receivers drop the oldest
    /// events.
    #[must_use]
    pub fn events(&self) -> broadcast::Receiver<ContentEvent> {
        self.events.subscribe()
    }

    /// The encrypting view of the chunk store for one content class.
    fn store_for(&self, mime: MimeClass) -> EncryptingStore<B> {
        EncryptingStore::new_with(
            self.store.clone(),
            &self.root_key,
            mime.params().skip_compression,
        )
    }

    /// Writes a file's bytes and commits its manifest with the row that names
    /// it, as one transaction.
    ///
    /// The bytes are chunked and stored first, so a crash before the commit
    /// orphans chunk files, which the sweep collects, and leaves no row
    /// pointing at content nothing describes. Then one transaction records the
    /// manifest and the outbox entry with capture suspended, and runs `row`
    /// with capture live, so the application's insert uploads as an ordinary
    /// mutation and the bookkeeping never does.
    ///
    /// `row` receives the file identity, which is what it stores on its own
    /// column, and returns whatever the caller wants out of the write.
    ///
    /// # Errors
    ///
    /// [`ContentError::Store`] when the bytes cannot be read or written, and
    /// [`ContentError::Replica`] when the transaction fails, including when
    /// `row` itself fails, in which case nothing at all is committed.
    pub async fn stage<R, F, O>(
        &self,
        reader: R,
        mime: MimeClass,
        row: F,
    ) -> Result<(FileId, O), ContentError>
    where
        R: Read + MaybeSend,
        F: FnOnce(&mut SqliteConnection, FileId) -> Result<O, diesel::result::Error>,
    {
        let _writing = self.content_writes.lock().await;
        let store = self.store_for(mime);
        let (manifest, outboard) = process_file_with_outboard(reader, mime, &store)
            .await
            .map_err(|err| ContentError::Store(err.to_string()))?;
        let file_id = manifest.file_id();
        let outboard = self.store_outboard(&outboard).await?;
        let out = self
            .client
            .with_conn(|conn| {
                conn.transact_with_bookkeeping(
                    |c| {
                        db::put_manifest(c, &manifest)?;
                        if let Some(hash) = &outboard {
                            db::put_outboard(c, file_id, hash)?;
                        }
                        db::enqueue(c, file_id)
                    },
                    |c| row(c, file_id),
                )
                .map(|((), out)| out)
            })
            .await??;
        // A staged file of a replicated column is reported held to linked
        // peers (R79 decision 13).
        #[cfg(feature = "peer")]
        self.custody_changed.notify_one();
        Ok((file_id, out))
    }

    /// This file's BLAKE3 outboard, `None` when the device holds no manifest
    /// for it.
    ///
    /// A file of one 16 KiB group has no parent hashes and stores nothing.
    /// Any other file's outboard is read from the chunk store, or computed
    /// from its stored chunks and kept when its object is missing or does not
    /// read back as one, as for a file an archive import restored.
    ///
    /// # Errors
    ///
    /// [`ContentError::Replica`] on a bookkeeping failure, and
    /// [`ContentError::Store`] when a chunk read fails or the stored chunks do
    /// not hash to the file id.
    pub async fn outboard(&self, file_id: FileId) -> Result<Option<Outboard>, ContentError> {
        let Some(manifest) = self
            .client
            .with_conn(|conn| db::load_manifest(conn.conn(), file_id))
            .await??
        else {
            return Ok(None);
        };
        let size = manifest.chunks().iter().map(|chunk| chunk.len).sum();
        if let Some(empty) = Outboard::new(file_id, size, Vec::new()) {
            return Ok(Some(empty));
        }
        let store = self.store_for(FETCHED_CLASS);
        let named = self
            .client
            .with_conn(|conn| db::outboard_hash(conn.conn(), file_id))
            .await??;
        if let Some(hash) = named {
            match store.read_chunk(&hash).await {
                Ok(pairs) => {
                    if let Some(outboard) = Outboard::new(file_id, size, pairs) {
                        return Ok(Some(outboard));
                    }
                }
                Err(err) if store.read_failure_is_ambiguous(&err) => {
                    return Err(ContentError::Store(err.to_string()));
                }
                Err(_) => {}
            }
        }
        let _writing = self.content_writes.lock().await;
        // A retention pass may have evicted the file while this read waited on
        // the lock, so the manifest is read again under it.
        let Some(manifest) = self
            .client
            .with_conn(|conn| db::load_manifest(conn.conn(), file_id))
            .await??
        else {
            return Ok(None);
        };
        let outboard = outboard_of(&manifest, &store)
            .await
            .map_err(|err| ContentError::Store(err.to_string()))?;
        if let Some(hash) = self.store_outboard(&outboard).await? {
            self.client
                .with_conn(|conn| {
                    let c = conn.conn();
                    match db::load_manifest(c, file_id)? {
                        Some(_) => db::put_outboard(c, file_id, &hash).map_err(ContentError::from),
                        None => Ok(()),
                    }
                })
                .await??;
        }
        Ok(Some(outboard))
    }

    /// Writes an outboard's parent hashes into the chunk store under their own
    /// hash, answering it, or `None` for a file with no parent hashes. The
    /// caller holds `content_writes`, so the sweep cannot take the object
    /// before its row commits.
    async fn store_outboard(&self, outboard: &Outboard) -> Result<Option<ChunkHash>, ContentError> {
        if outboard.pairs().is_empty() {
            return Ok(None);
        }
        let hash = ChunkHash::from_data(outboard.pairs());
        self.store_for(FETCHED_CLASS)
            .write_chunk(&hash, outboard.pairs())
            .await
            .map_err(|err| ContentError::Store(err.to_string()))?;
        Ok(Some(hash))
    }

    /// Reads every unsent file's chunks and retires the entries whose bytes
    /// are gone, returning the files that lost them.
    ///
    /// Reading rather than probing is the point: a chunk file that exists but
    /// does not authenticate is as lost as one that is absent, and this is the
    /// only set of content on the device that cannot be fetched again, so
    /// proving it readable is proportionate. Each loss emits
    /// [`ContentEvent::BytesLost`].
    ///
    /// # Errors
    ///
    /// [`ContentError::Replica`] when the outbox or a manifest cannot be read.
    pub async fn verify_unsent(&self) -> Result<Vec<FileId>, ContentError> {
        let waiting = self
            .client
            .with_conn(|conn| db::outbox(conn.conn()))
            .await??;
        let mut lost = Vec::new();
        for file_id in waiting {
            let Some(unreadable) = self.unreadable_chunks(file_id).await? else {
                continue;
            };
            self.client
                .with_conn(|conn| retire(conn.conn(), file_id))
                .await??;
            lost.push(file_id);
            let _ = self.events.send(ContentEvent::BytesLost {
                file_id,
                unreadable,
            });
        }
        Ok(lost)
    }

    /// Files whose unsent bytes were lost and whose loss is unacknowledged.
    ///
    /// # Errors
    ///
    /// [`ContentError::Replica`] when the record cannot be read.
    pub async fn retired_content(&self) -> Result<Vec<FileId>, ContentError> {
        self.client
            .with_conn(|conn| db::retired(conn.conn()))
            .await?
    }

    /// Every refused outbox entry with its permanent refusal detail.
    ///
    /// # Errors
    ///
    /// [`ContentError::Replica`] when the record cannot be read.
    pub async fn refused_content(&self) -> Result<Vec<(FileId, String)>, ContentError> {
        self.client
            .with_conn(|conn| db::refusals(conn.conn()))
            .await?
    }

    /// Clears the refusal mark on one outbox entry so the next walk attempts it.
    ///
    /// # Errors
    ///
    /// [`ContentError::Replica`] when the record cannot be written.
    pub async fn retry_refused(&self, file_id: FileId) -> Result<(), ContentError> {
        self.client
            .with_conn(move |conn| db::clear_refusal(conn.conn(), file_id))
            .await?
            .map_err(ContentError::from)?;
        self.outbox_wake.notify_one();
        Ok(())
    }

    /// Drops the losses the application has dealt with.
    ///
    /// # Errors
    ///
    /// [`ContentError::Replica`] when the record cannot be written.
    pub async fn forget_retired_content(&self, files: &[FileId]) -> Result<(), ContentError> {
        let files = files.to_vec();
        self.client
            .with_conn(move |conn| {
                conn.conn().transaction(|c| {
                    for file_id in &files {
                        db::forget_retired(c, *file_id)?;
                    }
                    Ok::<(), diesel::result::Error>(())
                })
            })
            .await?
            .map_err(Into::into)
    }

    /// How many of one unsent file's chunks cannot be read, or `None` when all
    /// of them can.
    ///
    /// An outbox entry with no manifest at all counts as lost with a count of
    /// zero: nothing here can name its chunks, so nothing can upload it.
    async fn unreadable_chunks(&self, file_id: FileId) -> Result<Option<usize>, ContentError> {
        let manifest = self
            .client
            .with_conn(|conn| db::load_manifest(conn.conn(), file_id))
            .await??;
        let Some(manifest) = manifest else {
            return Ok(Some(0));
        };
        Ok(unreadable_chunk_count(&self.store, &self.root_key, &manifest).await)
    }

    /// Uploads every file waiting in the outbox, returning how many landed.
    ///
    /// Each file takes a fresh write ticket, because a ticket names one file
    /// and one declared size.
    /// A retryable failure keeps the entry, a server refusal marks it, and a
    /// device loss retires it and reports the bytes lost.
    ///
    /// # Errors
    ///
    /// [`ContentError::Replica`] when the outbox cannot be read. A failure on
    /// one file is reported as an event and does not stop the walk.
    pub async fn flush_outbox(&self) -> Result<usize, ContentError> {
        let waiting = self
            .client
            .with_conn(|conn| db::sendable(conn.conn()))
            .await??;
        let mut sent = 0;
        for file_id in waiting {
            // A carried entry the walk listed may have been cancelled since,
            // so membership and owner are read together as the attempt
            // starts.
            let Some(entry) = self
                .client
                .with_conn(move |conn| db::sendable_entry(conn.conn(), file_id))
                .await??
            else {
                continue;
            };
            match self.upload_one(file_id, None, entry.carried_for).await {
                Ok(()) => {
                    self.client
                        .with_conn(|conn| db::upload_committed(conn.conn(), file_id))
                        .await??;
                    sent += 1;
                    let _ = self.events.send(ContentEvent::Uploaded { file_id });
                }
                Err(err) => match err.outcome() {
                    AttemptOutcome::Retry => {
                        let _ = self.events.send(ContentEvent::UploadDeferred {
                            file_id,
                            detail: err.to_string(),
                        });
                    }
                    AttemptOutcome::Refused => {
                        let detail = err.to_string();
                        self.client
                            .with_conn(move |conn| db::refuse(conn.conn(), file_id, &detail))
                            .await??;
                        let _ = self.events.send(ContentEvent::UploadRefused {
                            file_id,
                            detail: err.to_string(),
                        });
                    }
                    // The boot pass decides and counts the loss, so the event is
                    // identical whichever pass reached the fact first.
                    AttemptOutcome::Lost => match self.unreadable_chunks(file_id).await? {
                        Some(unreadable) => {
                            let authored = self
                                .client
                                .with_conn(move |conn| db::is_authored(conn.conn(), file_id))
                                .await??;
                            self.client
                                .with_conn(move |conn| retire(conn.conn(), file_id))
                                .await??;
                            if authored {
                                let _ = self.events.send(ContentEvent::BytesLost {
                                    file_id,
                                    unreadable,
                                });
                            }
                        }
                        None => {
                            let _ = self.events.send(ContentEvent::UploadDeferred {
                                file_id,
                                detail: err.to_string(),
                            });
                        }
                    },
                },
            }
        }
        Ok(sent)
    }

    /// One file: a write ticket, then the whole negotiation under it. A file
    /// held from an older major (R31) asks on that major's drain wire, and a
    /// carried one names `for_owner`, the account it credits (R79 decision
    /// 17).
    async fn upload_one(
        &self,
        file_id: FileId,
        held: Option<Major>,
        for_owner: Option<rosetta_uuid::Uuid>,
    ) -> Result<(), ContentError> {
        let (manifest, wire) = match held {
            None => (
                self.client
                    .with_conn(|conn| db::load_manifest(conn.conn(), file_id))
                    .await??,
                ticket::TicketWire::Main,
            ),
            Some(major) => (
                self.client
                    .with_conn(move |conn| db::load_held_manifest(conn.conn(), major, file_id))
                    .await??,
                ticket::TicketWire::Drain,
            ),
        };
        let manifest = manifest.ok_or(ContentError::NoManifest { file_id })?;
        let declared_len: u64 = manifest.chunks().iter().map(|chunk| chunk.len).sum();
        let url = ticket::request(
            &self.client,
            file_id,
            ticket::TicketAsk::write(declared_len, for_owner),
            wire,
        )
        .await?;
        let store = self.store_for(FETCHED_CLASS);
        upload::upload(&self.http, &url, &manifest, &store).await
    }

    /// Drains every file held from `major` over the drain wire (R31),
    /// returning how many landed.
    ///
    /// A settled file's rows are deleted before the connection is told, so
    /// the batch may close only when none is left. A permanent refusal or a
    /// loss forgets the file and reports it. A retryable failure keeps the
    /// rows and stops the walk, and the next walk retries it.
    async fn flush_held_outbox(&self, major: Major) -> Result<usize, ContentError> {
        let waiting = self
            .client
            .with_conn(move |conn| db::held_files(conn.conn(), major))
            .await??;
        let mut sent = 0;
        for file_id in waiting {
            // The walk runs while the drain wire is up for this major, and a
            // settled file may have closed it.
            if self.client.held_files_ready().await? != Some(major) {
                break;
            }
            match self.upload_one(file_id, Some(major), None).await {
                Ok(()) => {
                    self.forget_held(major, file_id).await?;
                    self.client.held_file_settled().await?;
                    sent += 1;
                    let _ = self.events.send(ContentEvent::Uploaded { file_id });
                }
                Err(err) => {
                    if err.outcome() == AttemptOutcome::Retry {
                        let _ = self.events.send(ContentEvent::UploadDeferred {
                            file_id,
                            detail: err.to_string(),
                        });
                        break;
                    }
                    self.forget_held(major, file_id).await?;
                    self.client.held_file_lost(major).await?;
                    let _ = self.events.send(ContentEvent::UploadRefused {
                        file_id,
                        detail: err.to_string(),
                    });
                }
            }
        }
        Ok(sent)
    }

    /// Deletes one settled or abandoned held file's rows, under suspended capture (R31).
    async fn forget_held(&self, major: Major, file_id: FileId) -> Result<(), ContentError> {
        self.client
            .with_conn(move |conn| {
                conn.transact_with_bookkeeping(
                    |c| db::forget_held_file(c, major, file_id),
                    |_| Ok::<(), diesel::result::Error>(()),
                )
                .map(|_| ())
            })
            .await?
            .map_err(ContentError::Replica)
    }

    /// Where this file's bytes are to be had, for display.
    ///
    /// A file whose chunks the device holds answers locally, whether unsent,
    /// pinned or cached. Unsent content answers from the chunk store or not at
    /// all, since the server has never held it. Everything else answers a
    /// signed URL. With the `peer` feature and a running
    /// [`drive_media`](Self::drive_media), a file the server refuses a ticket
    /// for, or any file while offline, is fetched from a linked peer and then
    /// answers locally. Otherwise an offline device answers
    /// [`Resolved::Unavailable`].
    ///
    /// # Errors
    ///
    /// [`ContentError::TicketRefused`] when the server will not grant a read
    /// and no media driver runs, [`ContentError::Replica`] on a bookkeeping
    /// read failure, and [`ContentError::Store`] when a peer-fetched chunk
    /// cannot be written.
    pub async fn resolve(&self, file_id: FileId) -> Result<Resolved, ContentError> {
        if let Some(answer) = self.local_answer(file_id).await? {
            return Ok(answer);
        }
        if !self.client.with_conn(|conn| conn.is_connected()).await? {
            #[cfg(feature = "peer")]
            if let Some(answer) = self.peer_stage(file_id).await? {
                return Ok(answer);
            }
            return Ok(Resolved::Unavailable);
        }
        let ticket = ticket::request(
            &self.client,
            file_id,
            ticket::TicketAsk::read(),
            ticket::TicketWire::Main,
        )
        .await;
        #[cfg(feature = "peer")]
        if let Err(ContentError::TicketRefused { .. }) = &ticket
            && let Some(answer) = self.peer_stage(file_id).await?
        {
            return Ok(answer);
        }
        ticket.map(|url| Resolved::Remote { url })
    }

    /// The answer the device can give on its own, or `None` to ask a server.
    ///
    /// A held manifest whose chunks are all present answers locally, and an
    /// unsent one answers here or nowhere, because the server has never held
    /// it. A file with no manifest falls through, which is the common case
    /// chapter 18 describes as never touching the chunk store at all.
    async fn local_answer(&self, file_id: FileId) -> Result<Option<Resolved>, ContentError> {
        let Some(manifest) = self
            .client
            .with_conn(|conn| db::load_manifest(conn.conn(), file_id))
            .await??
        else {
            return Ok(None);
        };
        if let Some(local) = self.local_bytes(&manifest).await? {
            return Ok(Some(local));
        }
        if self
            .client
            .with_conn(|conn| db::is_unsent(conn.conn(), file_id))
            .await??
        {
            return Ok(Some(Resolved::Unavailable));
        }
        Ok(None)
    }

    /// This file's bytes, from a local source or from the server.
    ///
    /// The direct read for the case chapter 18 calls a locally processed
    /// input: a caller that needs the bytes themselves rather than somewhere
    /// to point a renderer. `None` means neither this device nor the server
    /// can produce them right now.
    ///
    /// # Errors
    ///
    /// As [`resolve`](Self::resolve), plus [`ContentError::Transport`] when a
    /// download fails.
    pub async fn bytes(&self, file_id: FileId) -> Result<Option<Vec<u8>>, ContentError> {
        match self.resolve(file_id).await? {
            Resolved::Local { bytes, .. } => Ok(Some(bytes)),
            Resolved::Remote { url } => upload::download(&self.http, &url).await.map(Some),
            Resolved::Unavailable => Ok(None),
        }
    }

    /// Asks each local source in turn for the bytes this manifest describes.
    async fn local_bytes(&self, manifest: &Manifest) -> Result<Option<Resolved>, ContentError> {
        for source in &self.sources {
            if let Some(bytes) = source.bytes(manifest).await? {
                return Ok(Some(Resolved::Local {
                    source: source.name(),
                    bytes,
                }));
            }
        }
        Ok(None)
    }

    /// Keeps a query's files' bytes on this device until
    /// [`unpin_content`](Self::unpin_content).
    ///
    /// The byte-level mirror of R15's row pins, and query-shaped for the same
    /// reason: a pin over a set that changes should not need re-declaring
    /// every time it does. `file_id_column` names the result column carrying
    /// the identity, which is the one thing a row pin does not need to know.
    ///
    /// The query is validated here, so a pin that names a column its query
    /// does not return is refused now rather than failing on every later
    /// evaluation.
    ///
    /// # Errors
    ///
    /// [`ContentError::PinColumnMissing`] when the query does not return the
    /// named column, and [`ContentError::Replica`] when the record cannot be
    /// written.
    pub async fn pin_content(
        &self,
        name: &str,
        query: &str,
        file_id_column: &str,
    ) -> Result<(), ContentError> {
        let name = name.to_owned();
        let query = query.to_owned();
        let column = file_id_column.to_owned();
        self.client
            .with_conn(move |conn| {
                if !crate::retain::answers_column(conn.conn(), &query, &column) {
                    return Err(ContentError::PinColumnMissing { name, column });
                }
                conn.transact_with_bookkeeping(
                    |c| db::put_pin(c, &name, &query, &column).map_err(ContentError::Replica),
                    |_| Ok::<(), ContentError>(()),
                )
                .map(|_| ())
            })
            .await?
    }

    /// Ends the pin under `name`. Unknown names are a no-op.
    ///
    /// # Errors
    ///
    /// [`ContentError::Replica`] when the record cannot be removed.
    pub async fn unpin_content(&self, name: &str) -> Result<(), ContentError> {
        let name = name.to_owned();
        self.client
            .with_conn(move |conn| {
                conn.transact_with_bookkeeping(
                    |c| db::drop_pin(c, &name),
                    |_| Ok::<(), diesel::result::Error>(()),
                )
                .map(|_| ())
            })
            .await?
            .map_err(ContentError::Replica)
    }

    /// Every content pin, as name, query and file-id column, in name order.
    ///
    /// # Errors
    ///
    /// [`ContentError::Replica`] when the records cannot be read.
    pub async fn content_pins(&self) -> Result<Vec<(String, String, String)>, ContentError> {
        self.client
            .with_conn(|conn| db::pins(conn.conn()))
            .await?
            .map_err(ContentError::Replica)
    }

    /// The files every pin currently names.
    ///
    /// # Errors
    ///
    /// [`ContentError::Replica`] when a pin's query cannot be evaluated.
    pub async fn pinned(&self) -> Result<HashSet<FileId>, ContentError> {
        self.client
            .with_conn(|conn| crate::retain::pinned_ids(conn.conn()))
            .await?
    }

    /// Fetches every pinned file this device does not hold, returning the ones
    /// that arrived.
    ///
    /// A pinned file's bytes come down whole and are re-chunked locally: the
    /// identity is BLAKE3 over the whole file, so the download proves itself,
    /// and chunking is deterministic, so the chunk keys come out the same as
    /// anywhere else. A ranged fetch by chunk is not available, because a
    /// device that has never seen the file holds no manifest to drive one and
    /// the file server serves assembled bytes rather than chunks.
    ///
    /// # Errors
    ///
    /// [`ContentError::IdentityMismatch`] when downloaded bytes are not the
    /// file that was asked for, plus the ticket and transport failures
    /// [`resolve`](Self::resolve) reports.
    pub async fn fetch_pinned(&self) -> Result<Vec<FileId>, ContentError> {
        let mut arrived = Vec::new();
        for file_id in self.pinned().await? {
            if self.already_local(file_id).await?
                || !self.client.with_conn(|conn| conn.is_connected()).await?
            {
                continue;
            }
            self.fetch_one(file_id).await?;
            arrived.push(file_id);
            let _ = self.events.send(ContentEvent::Fetched { file_id });
        }
        Ok(arrived)
    }

    /// Whether a local source already serves this file's bytes.
    async fn already_local(&self, file_id: FileId) -> Result<bool, ContentError> {
        let Some(manifest) = self
            .client
            .with_conn(|conn| db::load_manifest(conn.conn(), file_id))
            .await??
        else {
            return Ok(false);
        };
        Ok(self.local_bytes(&manifest).await?.is_some())
    }

    /// Downloads one file whole, proves it is the file that was asked for, and
    /// re-chunks it into the store under its own manifest.
    async fn fetch_one(&self, file_id: FileId) -> Result<(), ContentError> {
        let url = ticket::request(
            &self.client,
            file_id,
            ticket::TicketAsk::read(),
            ticket::TicketWire::Main,
        )
        .await?;
        let bytes = upload::download(&self.http, &url).await?;
        let _writing = self.content_writes.lock().await;
        let store = self.store_for(FETCHED_CLASS);
        let (manifest, outboard) =
            process_file_with_outboard(bytes.as_slice(), FETCHED_CLASS, &store)
                .await
                .map_err(|err| ContentError::Store(err.to_string()))?;
        if manifest.file_id() != file_id {
            return Err(ContentError::IdentityMismatch {
                expected: file_id,
                actual: manifest.file_id(),
            });
        }
        let outboard = self.store_outboard(&outboard).await?;
        self.commit_cached(&manifest, outboard, None).await
    }

    /// Commits a fetched file's manifest and outboard rows in one
    /// transaction, with no outbox row, which makes the file cache, or a copy
    /// in custody for whom `custody` names. The caller holds
    /// `content_writes` from its chunk writes to here.
    async fn commit_cached(
        &self,
        manifest: &Manifest,
        outboard: Option<ChunkHash>,
        custody: Option<&Keeper>,
    ) -> Result<(), ContentError> {
        let file_id = manifest.file_id();
        self.client
            .with_conn(|conn| {
                conn.transact_with_bookkeeping(
                    |c| {
                        db::put_manifest(c, manifest)?;
                        if let Some(hash) = &outboard {
                            db::put_outboard(c, file_id, hash)?;
                        }
                        match custody {
                            Some(keeper) => db::enter_custody(
                                c,
                                file_id,
                                keeper.author.as_deref(),
                                keeper.owner,
                            ),
                            None => Ok(()),
                        }
                    },
                    |_| Ok::<(), diesel::result::Error>(()),
                )
            })
            .await?
            .map_err(ContentError::Replica)
            .map(|_| ())
    }
}

/// Whom a copy taken into custody is kept for.
pub(crate) struct Keeper {
    /// The key id of the provisional row's author, `None` for a settled
    /// row whose state column does not read `available` yet.
    pub(crate) author: Option<Vec<u8>>,
    /// The account a carried upload credits, `None` when not known.
    pub(crate) owner: Option<rosetta_uuid::Uuid>,
}

impl<T, B, H> ContentClient<T, B, H>
where
    T: Transport + MaybeSend + 'static,
    T::Error: Display,
    B: ChunkInventory + Clone + Sync + MaybeSend + 'static,
    H: ContentHttp,
{
    /// The outbox driver: the boot integrity pass, then a walk whenever one
    /// could get further than the last, then [`tidy_content`](Self::tidy_content)
    /// after each walk that sent a file. With the `peer` feature it also
    /// tidies once at its start, on every
    /// [`ClientEvent::ProvisionalRetracted`] and whenever the event stream
    /// dropped events, since one of them may have been a retraction. The
    /// bytes of a write the server or its author refused so leave the device
    /// at once, also while files wait to upload.
    ///
    /// Returned as a future rather than spawned, the same shape
    /// [`ConnettoClient::with_pump`] uses, so the caller decides which
    /// executor drives it. It ends when the client's pump ends, on
    /// [`ConnettoClient::close`] or when the last client clone drops.
    ///
    /// A reconnect is not the only thing that unblocks a walk, and treating it
    /// as the only one leaves offline content pending forever. The ordinary
    /// case says so: a write ticket is refused for a file the deployment
    /// cannot see yet, and what makes it visible is the entry row landing, on
    /// a connection that never dropped. A saturated upload window clears the
    /// same way. So while anything is still queued this backs off and walks
    /// again under `sleeper`, and while the outbox is empty it costs nothing,
    /// waiting on the event stream instead.
    pub async fn drive_outbox<S: Sleeper>(&self, mut sleeper: S) {
        let policy = ReconnectPolicy::default();
        let mut events = self.client.events();
        #[cfg(feature = "peer")]
        let _ = self.tidy_content().await;
        if let Err(err) = self.verify_unsent().await {
            let _ = self.events.send(ContentEvent::IntegrityPassFailed {
                detail: err.to_string(),
            });
        }
        let mut attempt: u32 = 0;
        loop {
            let _ = self.queue_lost_files().await;
            // The same release the browser worker runs after an upload, so both keep one rule.
            if self.flush_outbox().await.is_ok_and(|sent| sent > 0) {
                let _ = self.tidy_content().await;
            }
            // Files a rebuild held from an older major drain over the drain
            // wire (R31), walked while that wire is ready for the major.
            let held_left = match self.client.held_files_ready().await {
                Ok(Some(major)) => match self.flush_held_outbox(major).await {
                    Ok(_) => self.client.held_files_pending().await.unwrap_or(false),
                    Err(_) => true,
                },
                Ok(None) => self.client.held_files_pending().await.unwrap_or(false),
                Err(_) => false,
            };
            let queued = self
                .client
                .with_conn(|conn| db::sendable(conn.conn()))
                .await
                .ok()
                .and_then(Result::ok)
                .is_some_and(|waiting| !waiting.is_empty());
            if queued || held_left {
                attempt = attempt.saturating_add(1);
                let mut pause = core::pin::pin!(sleeper.sleep(policy.backoff(attempt)));
                loop {
                    tokio::select! {
                        () = &mut pause => break,
                        result = events.recv() => match result {
                            #[cfg(feature = "peer")]
                            Ok(ClientEvent::ProvisionalRetracted { .. })
                            | Err(broadcast::error::RecvError::Lagged(_)) => {
                                let _ = self.tidy_content().await;
                            }
                            Ok(ClientEvent::Closed) | Err(broadcast::error::RecvError::Closed) => {
                                return;
                            }
                            // The walk after the pause covers every other event.
                            _ => {}
                        }
                    }
                }
                continue;
            }
            attempt = 0;
            loop {
                tokio::select! {
                    () = self.outbox_wake.notified() => break,
                    result = events.recv() => match result {
                        Ok(
                            ClientEvent::Reconnected
                            | ClientEvent::SyncStatus(SyncStatus::Connected)
                            | ClientEvent::MutationApplied { .. }
                            | ClientEvent::Held(_),
                        ) => break,
                        // A `lost` flip arrives as an ordinary row change.
                        Ok(
                            ClientEvent::LivePatch { .. }
                            | ClientEvent::SnapshotEnd { .. }
                            | ClientEvent::FullResync { .. },
                        ) if !self.heal_queries.is_empty() => break,
                        #[cfg(feature = "peer")]
                        Ok(ClientEvent::ProvisionalRetracted { .. }) => {
                            let _ = self.tidy_content().await;
                        }
                        Ok(ClientEvent::Closed) | Err(broadcast::error::RecvError::Closed) => {
                            return;
                        }
                        // Any of the events above may be among the dropped ones.
                        Err(broadcast::error::RecvError::Lagged(_)) => {
                            #[cfg(feature = "peer")]
                            let _ = self.tidy_content().await;
                            break;
                        }
                        Ok(_) => {}
                    }
                }
            }
        }
    }

    /// The local work a deletion would lose (R31), the sync part from the
    /// connection and the content part from this client's outbox, retired
    /// files and held files.
    ///
    /// # Errors
    ///
    /// [`ContentError`] when the connection or the bookkeeping reads fail.
    pub async fn pending_work(&self) -> Result<PendingWork, ContentError> {
        let mut pending = self.client.pending_work().await?;
        pending.content_files = self
            .client
            .with_conn(|conn| db::outbox_count(conn.conn()))
            .await??;
        pending.retired_files = self
            .client
            .with_conn(|conn| db::retired(conn.conn()))
            .await??
            .iter()
            .map(FileId::to_string)
            .collect();
        pending.held_files = self
            .client
            .with_conn(ConnettoConnection::held_files_total)
            .await??;
        Ok(pending)
    }

    /// Reclaims the disk every byte nothing wants is holding.
    ///
    /// The byte-level mirror of R15's `tidy`, and application-callable for the
    /// same reason: only the application knows why it holds data. A manifest
    /// survives when the file is unsent, because those bytes cannot be fetched
    /// again, or when a pin names it. With the `peer` feature it also
    /// survives while a row whose peer apply still awaits a verdict names it
    /// in a column [`with_peer_content`](Self::with_peer_content) declared,
    /// unless the row's author lapsed, and while it is in custody for a
    /// [`replicate`](PeerContent::replicate)d column, the custody half of the
    /// pass releasing a copy whose row is gone, whose author lapsed or whose
    /// state reads `available`, and taking back a cache copy whose state
    /// reads `lost`. A copy whose row this device saw settle is not released
    /// for a missing row before the replica first syncs, the state of a
    /// device restored from an archive. Everything else is cache and goes.
    ///
    /// Then every chunk file the store holds that no surviving manifest names
    /// is deleted. Enumerating the store rather than the hashes an eviction
    /// released is what makes the second half possible: a staging call whose
    /// transaction failed leaves chunk files no manifest ever mentioned, and
    /// nothing derived from manifests could ever name them. Two manifests may
    /// share a chunk, so a chunk goes only when the whole surviving set is
    /// silent about it.
    ///
    /// The order is what makes a crash safe. The manifest rows go first and
    /// commit, then the files, so an interruption leaves chunk files nothing
    /// points at, which the next pass collects, rather than a manifest
    /// pointing at bytes that are gone. This pass is why that is safe.
    ///
    /// Returns how many files were evicted, which counts manifests rather than
    /// chunk files: an orphan that never had a manifest was never a file this
    /// device could name.
    ///
    /// # Errors
    ///
    /// [`ContentError::Replica`] on a bookkeeping failure and
    /// [`ContentError::Store`] when the store cannot be listed or a chunk file
    /// cannot be removed.
    pub async fn tidy_content(&self) -> Result<usize, ContentError> {
        #[cfg_attr(
            not(feature = "peer"),
            expect(unused_mut, reason = "only the peer build adds to the kept set")
        )]
        let mut kept = self.pinned().await?;
        #[cfg(feature = "peer")]
        let now = peer::custody::unix_now();
        let _writing = self.content_writes.lock().await;
        let (evicted, referenced) = self
            .client
            .with_conn(|conn| {
                // One hold of the connection, so a peer apply cannot land between the reads and the eviction.
                #[cfg(feature = "peer")]
                let mut reach = peer::custody::Reach::default();
                #[cfg(feature = "peer")]
                kept.extend(peer::provisionally_named(
                    conn,
                    &self.peer_content,
                    &mut reach,
                )?);
                #[cfg(feature = "peer")]
                let named = peer::custody::named(conn, &self.peer_content, &mut reach)?;
                #[cfg(feature = "peer")]
                let synced = conn.has_synced();
                conn.transact_with_bookkeeping(
                    |c| {
                        #[cfg(feature = "peer")]
                        peer::custody::pass(c, &self.peer_content, &named, now, synced, &mut kept)?;
                        let evicted = crate::retain::evict_uncovered(c, &kept)?;
                        Ok((evicted, db::referenced_hashes(c)?))
                    },
                    |_| Ok::<(), ContentError>(()),
                )
                .map(|(counted, ())| counted)
            })
            .await??;
        // Besides custody, an upload since the last pass may have taken a file
        // out of the unsent ones the reports list as held (R79 decision 13).
        #[cfg(feature = "peer")]
        self.custody_changed.notify_one();
        self.delete_unreferenced(&referenced).await?;
        Ok(evicted)
    }

    /// Deletes every chunk the store holds that `referenced` does not name.
    async fn delete_unreferenced(
        &self,
        referenced: &HashSet<connetto_file_core::ChunkHash>,
    ) -> Result<(), ContentError> {
        let store = self.store_for(FETCHED_CLASS);
        let held = store
            .stored_hashes()
            .await
            .map_err(|err| ContentError::Store(err.to_string()))?;
        for hash in held {
            if referenced.contains(&hash) {
                continue;
            }
            store
                .delete_chunk(&hash)
                .await
                .map_err(|err| ContentError::Store(err.to_string()))?;
        }
        Ok(())
    }
}

#[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
#[cfg(test)]
mod tests {
    use core::time::Duration;
    use std::sync::Arc;

    use connetto_client::live::ConnettoClient;
    use connetto_client::{ClientBuilder, ConnettoConnection, SyncSchema};
    use connetto_core::schema::SchemaBundle;
    use connetto_core::test_support::FakeTransport;
    use connetto_file_core::{EncryptingStore, MimeClass, process_file};

    use super::{ContentClient, ContentEvent};
    use crate::db;
    use crate::http::ReqwestHttp;
    use crate::store::FsStore;

    /// The major line the test schema source declares.
    const SOURCE: &str = "-- connetto:major 1";

    /// An anonymous connection over `ddl`, opened offline the way a build with
    /// no server yet opens it.
    fn offline(ddl: &str) -> ConnettoConnection<FakeTransport> {
        ClientBuilder::new(
            SyncSchema::new(
                SchemaBundle::new(
                    SOURCE,
                    "",
                    connetto_core::ReplicaCopy::new(
                        ddl,
                        Vec::<(String, String)>::new(),
                        Vec::<String>::new(),
                    ),
                    None::<&str>,
                )
                .expect("the source declares major 1"),
            ),
            || async { Err::<FakeTransport, _>("offline") },
        )
        .open_driven()
        .expect("the replica opens offline")
    }

    /// Clearing a refusal wakes a parked driver: the driver parks with only a
    /// refused entry, the application clears it, and the driver wakes and
    /// attempts the entry without any reconnect, import or mutation.
    ///
    /// The driver is offline, so the upload fails immediately with a retryable
    /// client error, which is visible as `ContentEvent::UploadDeferred`.
    /// Before the fix `retry_refused` never signalled the notification and the
    /// driver stayed parked until the test timed out.
    #[tokio::test]
    async fn clearing_a_refusal_wakes_the_parked_driver() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let store = FsStore::new(dir.path().join("chunks"));
        let connection = offline("CREATE TABLE photos (id INTEGER PRIMARY KEY)");
        let (client, pump) = ConnettoClient::with_pump(connection);
        tokio::spawn(pump);
        let content = Arc::new(
            ContentClient::attach(client, store.clone(), [1; 32], ReqwestHttp::default())
                .await
                .expect("content attaches"),
        );

        let encrypted = EncryptingStore::new(store, &[1u8; 32]);
        let manifest = process_file(&vec![1u8; 1024], MimeClass::Jpeg, &encrypted)
            .await
            .expect("the bytes chunk");
        let file_id = manifest.file_id();
        content
            .client
            .with_conn(|conn| {
                db::put_manifest(conn.conn(), &manifest)?;
                db::enqueue(conn.conn(), file_id)
            })
            .await
            .expect("gate not locked")
            .expect("stage the file");
        content
            .client
            .with_conn(move |conn| db::refuse(conn.conn(), file_id, "over the ceiling"))
            .await
            .expect("gate not locked")
            .expect("refuse the file");

        let mut events = content.events();
        let driver_content = content.clone();
        tokio::spawn(async move {
            driver_content
                .drive_outbox(|_: Duration| async { core::future::pending::<()>().await })
                .await;
        });

        // Give the driver one loop to run: it flushes (nothing sendable),
        // checks the queue (empty), and parks waiting for the notification.
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Clear the refusal. Without the fix this never wakes the driver.
        content
            .retry_refused(file_id)
            .await
            .expect("retry_refused runs");

        // The driver wakes, calls flush_outbox, finds the entry sendable, and
        // tries to upload. The upload fails immediately (offline) with a
        // retryable error, so UploadDeferred is emitted within the timeout.
        let event = tokio::time::timeout(Duration::from_secs(1), events.recv())
            .await
            .expect("the driver woke and emitted an event within the timeout")
            .expect("an event was received");
        assert!(
            matches!(event, ContentEvent::UploadDeferred { file_id: f, .. } if f == file_id),
            "the driver must attempt the cleared entry and emit UploadDeferred, got {event:?}"
        );
    }

    /// The room a device offers is what the budget leaves, never eating into
    /// the free space the reserve keeps for the device (R79 decision 16).
    #[cfg(feature = "peer")]
    #[tokio::test]
    async fn the_room_is_bounded_by_the_budget_and_by_the_reserve() {
        const MIB: u64 = 1024 * 1024;
        let store = connetto_file_core::MemStore::new();
        let connection = offline("CREATE TABLE photos (id INTEGER PRIMARY KEY)");
        let (client, pump) = ConnettoClient::with_pump(connection);
        tokio::spawn(pump);
        let content = ContentClient::attach(client, store.clone(), [1; 32], ReqwestHttp::default())
            .await
            .expect("content attaches");

        store.set_free_bytes(600 * MIB);
        assert_eq!(
            content.room(50 * MIB, 10 * MIB),
            40 * MIB,
            "the budget binds"
        );
        assert_eq!(
            content.room(1024 * MIB, 0),
            88 * MIB,
            "the 512 MiB reserve binds"
        );
        store.set_free_bytes(100 * MIB);
        assert_eq!(
            content.room(1024 * MIB, 0),
            0,
            "free space under the reserve"
        );
        let content = content.with_custody_reserve(0);
        assert_eq!(content.room(1024 * MIB, 0), 100 * MIB);
        assert_eq!(
            content.room(10 * MIB, 20 * MIB),
            0,
            "a budget lowered below what custody holds"
        );
    }

    /// An outboard read that loaded the manifest before a retention pass
    /// evicted the file answers `None` once the pass releases the content
    /// lock, rather than hashing the chunks the pass removed.
    #[tokio::test]
    async fn an_outboard_read_overtaken_by_the_retention_pass_finds_the_file_gone() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let store = FsStore::new(dir.path().join("chunks"));
        let connection = offline("CREATE TABLE photos (id INTEGER PRIMARY KEY)");
        let (client, pump) = ConnettoClient::with_pump(connection);
        tokio::spawn(pump);
        let content = Arc::new(
            ContentClient::attach(client, store.clone(), [1; 32], ReqwestHttp::default())
                .await
                .expect("content attaches"),
        );
        let encrypted = EncryptingStore::new(store, &[1u8; 32]);
        let manifest = process_file(
            &vec![7u8; 3 * 1024 * 1024 + 17],
            MimeClass::Jpeg,
            &encrypted,
        )
        .await
        .expect("the bytes chunk");
        let file_id = manifest.file_id();
        content
            .client
            .with_conn(|conn| db::put_manifest(conn.conn(), &manifest))
            .await
            .expect("gate not locked")
            .expect("record the manifest");

        // The pass holds the content lock while the read starts, so the read
        // loads the manifest and then waits on the lock.
        let pass = content.content_writes.lock().await;
        let reader = content.clone();
        let read = tokio::spawn(async move { reader.outboard(file_id).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        content
            .client
            .with_conn(move |conn| db::drop_manifest(conn.conn(), file_id))
            .await
            .expect("gate not locked")
            .expect("evict the manifest");
        std::fs::remove_dir_all(dir.path().join("chunks")).expect("remove the chunks");
        drop(pass);

        assert_eq!(
            read.await
                .expect("the read task")
                .expect("the read answers"),
            None,
            "the evicted file has no outboard"
        );
    }
}
