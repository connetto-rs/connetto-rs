//! Session manager, per-session state machine, the snapshot seam, and the
//! write path.
//!
//! One [`SessionManager`] fronts a shared [`Materializer`], a routing table, a
//! visibility policy, and the server's write target. Each connection is driven
//! by [`SessionManager::serve`], which runs the handshake, then a select loop
//! over inbound control frames and outbound live patches. CDC events reach
//! subscribed sessions through [`SessionManager::dispatch_event`].
//!
//! Flow control charges a credit only to bulk-plane frames
//! (`LivePatch`/`SnapshotPatch`), never to control frames, so keepalive can
//! never deadlock on an empty credit window. See
//! `docs/architecture/10-subscription-materializer.md` and `02-protocol.md`.
//!
//! The write path pairs a `MutationHeader` with the `MutationPatch` that follows
//! it, authorizes every op, detects stale-version conflicts, applies the whole
//! changeset in one transaction, and replies on every outcome: `MutationApplied`
//! on a durable apply, `MutationReject` or `MutationConflict` otherwise. The
//! write applies to the source Postgres under the caller's RLS context.

#[cfg(test)]
mod cursor_lock_tests;

#[cfg(test)]
mod settle_marker_tests;

mod courier_audit;
mod input;
mod suggestions;
mod waking;

use courier_audit::AuditState;
use input::HeldInput;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::Weak;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

use connetto_core::auth::{
    AuthContext, ContentCarry, NamespacedId, Principal, Subject, VerifiedSession,
};
use connetto_core::bots::{BotList, BotListRefusal};
use connetto_core::chain::{self, GENESIS};
use connetto_core::device_cert::{KeyId, spki_point};
use connetto_core::exchange::{
    CourierEntryOutcome, CourierOutcome, CourierRefusal, ManifestRow, Origin, SignedOffer,
};
use connetto_core::messages::{
    AggregateChange, AggregateColumns, AggregateUpdate, BindDevice, BotRegistered, BulkMessage,
    CONTENT_TICKET_REFUSED, CONTENT_TICKET_SIGNER_ERROR, Challenge, ConflictRow,
    ContentTicketGrant, ContentTicketRequest, ContentVerb, ControlMessage, DeviceRevokedAck,
    DevicesList, DevicesRequest, EnrolChallenge, EnrolRefusal, EnrolRefused, EnrolRequest,
    FatalError, FatalErrorReason, FullResyncReason, FullResyncRequired, Grant, Handshake,
    HandshakeAck, LivePatch, MembershipClosed, MembershipOpened, MutationApplied, MutationConflict,
    MutationHeader, MutationPatch, MutationReject, MutationRejectReason, NonFatalError,
    PROVISIONAL_ASK_REFUSED, PauseCause, Pong, PriorRefusal, Provenance, ProvisionalStatus,
    ProvisionalVerdicts, RateLimited, RegisterBot, ReplaceShareKeys, RetireWriter,
    RevocationUpdate, RevokeDeviceRequest, SUBSCRIPTION_REFUSED, SUBSCRIPTION_REFUSED_SCHEMA,
    ShareKeysReplaced, SignedList, SnapshotBegin, SnapshotEnd, SnapshotPatch, SqliteValue,
    Subscribe, SubscriptionNotGranted, SubscriptionShape, SubscriptionSpec, WriterAnswer,
    WriterGrant, WriterOutcome, WriterRef, WriterRequest, WriterSecret, bot_registration_message,
    subscription_refused_shape, writer_bind_message,
};
use connetto_core::messages::{
    CourierAnswer, CourierBody, CourierNotice, CourierNoticeAck, CourierNoticeRow, CourierRange,
};
use connetto_core::traits::{
    CheckedGrant, ContentTicketSigner, HandshakeAuthority, IncomingFrame, Transport,
};

use crate::device_cert::RevokeError;
use connetto_core::{
    Backoff, CallerKind, Cursor, Major, PROTOCOL_VERSION, RetryPolicy, SchemaVersion, SessionId,
};
use diesel_async::AsyncPgConnection;
use diesel_async::pooled_connection::bb8::Pool;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ECDSA_P256_SHA256_ASN1, ED25519, UnparsedPublicKey};
use sqlite_diff_rs::{
    DiffOps, Indirect, ParsedDiffSet, PatchDelete, PatchSet, PatchsetOp, TableSchema,
};
use subql::backend::{CdcEvent, Pg18, Postgres, ScalarFamily, Value as PgValue};
use subql::term::{TermCaller, TermDescription};
use subql::visibility::transition::{Entry, Transition, TransitionError, Transitions, transitions};
use subql::visibility::{EventRow, PolicyReach, RowWrite, Verdict};
use subql::{
    AdvanceCursorError, CdcSource, Checkpoint, ColumnId, DatabaseLike, DriftSignal, EventKind,
    Incompatibility, OpaqueCheckpoint, PgChangeEvent, PgCommit, PgCommitPosition, PgDieselDatabase,
    PgLsn, PgXid, RefusalView, RefusedTables, Seen, SourceItem, SubscriptionId, TableId, TableLike,
};

use crate::drift::{RefusedSet, StreamSignal};
use crate::registration::Read;
use tokio::sync::{Mutex, Notify, mpsc};
use tracing::Instrument;
use uuid::Uuid;

use crate::abuse::{Caller, Reaction};
use crate::bots::schema::{ListEntry, PgBotRegistry, RegistryError, Verb};
use crate::suggestions::SuggestionRequest;

use crate::audit::{AuthEvent, SyncEvent, SyncOp};
use crate::auth::{Watcher, WatcherContext};
use crate::catalog_shapes::CatalogShapes;
use crate::counters;
use crate::courier::{
    Admitted, Applier, CourierAuthor, CourierEntry, CourierRun, CourierViolation, Settling, Slot,
};
use crate::fence::{ReadFence, split_snapshot_cursor};
use crate::guard::RequestGuard;
use crate::kind_grants::NotGranted;
use crate::materializer::{
    ComputedCapture, ComputedChange, Dispatched, MatchedPatch, Materializer, MaterializerError,
    PlannedWrite, ReadConnector, Registration, RuntimeWritableCatalog, SeedPlan, TermMove,
    TermSeed, compress, narrowed_sql, typed_subscriber,
};
use crate::oplog::{CatchupDecision, ChangeRecord, InMemoryOplog, Oplog, catchup_decision};
use crate::reexec::{FailedRead, NoConnector, ReadBudget, ReadFailure};
use crate::reserve::{ReaderPermit, ReaderReservation};
use crate::row_view::ValuesRow;
use crate::schema::ConnettoSchema;
use crate::slot::SlotError;
use crate::throttle::{ReadLimits, Tier};
use crate::timeline::{Position, TimelineError, TimelineHistory};
use crate::write_target::{PgWriteTarget, SettleSpec, Settlement, WriteError, WriteOutcome};
use crate::writer_schema::{self, SettlePath, SettledOutcome, SettledRow, WriterRow};
use connetto_core::auth::CapabilitySubject;
use connetto_core::auth::{DEFAULT_LINK_IDS_SETTING, ShareLinkKey};

/// One page of a subscription's initial rows, produced by a [`SnapshotSource`].
pub struct SnapshotPage {
    /// Raw (uncompressed) insert-patchset bytes for this page's rows.
    pub patchset: Vec<u8>,
    /// Cursor at which this page was read. Live updates strictly greater
    /// than this apply on top on the client.
    pub cursor: Cursor,
    /// Where the next page resumes, or [`None`] when nothing follows this
    /// page.
    pub next: Option<PageKey>,
    /// Whether the read had more rows than this page's allowance.
    ///
    /// Filled with no resume point is a read that cannot be paged, and the
    /// caller must refuse it. Reporting it separately is what keeps the seam
    /// unable to answer a truncation as though it were complete.
    pub filled: bool,
    /// The largest single row this page carries, in bytes, which the caller
    /// judges against its tier's ceiling.
    pub widest_row: u64,
    /// How many rows this page carries.
    pub rows: u32,
    /// What this page's rows measure, summed over their column values.
    ///
    /// Measured rather than predicted, so the caller can size the next page
    /// from what this one actually cost. The planner's own width counts a
    /// value stored out of line as its pointer, so a prediction alone is not
    /// enough to bound a page.
    pub bytes: u64,
}

/// The primary key of the last row a page delivered, in key order.
///
/// Opaque to the session, which hands it back to the source that produced it.
/// Keyset rather than an offset because offset paging costs O(offset) per
/// page, measured under R58 decision 6.
pub struct PageKey {
    /// The key columns' values, in key order.
    pub values: Vec<PgValue<Postgres>>,
}

/// What one page of a read may carry, and where it starts.
pub struct PageSpec {
    /// Resume past this key, or start at the beginning of the read.
    pub after: Option<PageKey>,
    /// How many rows this page may carry.
    pub max_rows: u32,
    /// The wall-clock ceiling on this page's read.
    pub timeout: Duration,
}

/// What the backend predicts one read will produce.
///
/// Both numbers come from one round trip, which is what makes deriving a row
/// cap from a byte budget free (R58 decision 3).
pub struct SnapshotEstimate {
    /// Rows the planner expects the read to return.
    pub rows: f64,
    /// Average row width in bytes the planner expects.
    pub width: u32,
}

/// The caller's own membership rows for a term at registration, read by a
/// [`SnapshotSource`] that can run the seed under the caller's own binding.
pub struct TermSeedRead {
    /// The value rows the membership rows admit, each the subject granting it,
    /// one cell per subject column, and then one cell per compared pair in the
    /// term's stated order, decoded the same way the snapshot decodes, so the
    /// seed and the snapshot agree by construction.
    ///
    /// The subject rides along because a caller is a set. A value two of its
    /// subjects grant has to survive either one of them losing its
    /// membership, and only the row's own subject says which withdrawal
    /// touches it.
    pub rows: Vec<subql::StatedTermRow<Pg18>>,
    /// Whether the membership table is carried by the publication this source
    /// was configured with, or `None` when it has none to check against.
    pub published: Option<bool>,
}

/// Which of the caller's values a described term reads.
const fn caller_of(term: &TermDescription) -> TermCaller {
    match term {
        TermDescription::Membership(membership) => membership.caller,
        TermDescription::Caller(caller) => caller.caller,
    }
}

/// The columns naming each subject a described term admits, in the order the
/// caller states a subject's values.
#[derive(Debug)]
enum SubjectColumns<'term> {
    /// The one column compared with the caller's identity.
    Identity(&'term subql::term::TermSubjectColumn),
    /// The columns compared with a held share link's `namespace_id` and `id`,
    /// the order the deployment declares `app.link_ids`'s fields in.
    Link([&'term subql::term::TermSubjectColumn; 2]),
}

impl SubjectColumns<'_> {
    /// The columns by the names the database stores.
    fn names(&self) -> Vec<String> {
        match self {
            Self::Identity(column) => vec![column.column.clone()],
            Self::Link(columns) => columns.iter().map(|column| column.column.clone()).collect(),
        }
    }
}

/// The columns naming each subject `term` admits.
///
/// # Errors
///
/// [`SubscribeRefusal::WideIdentity`] for an identity compared with other
/// than one column, [`SubscribeRefusal::Mistyped`] for a link compared with
/// other than two UUID columns, and [`SubscribeRefusal::SubjectSet`] for a
/// set of single subjects, which this server never states.
fn subject_columns(term: &TermDescription) -> Result<SubjectColumns<'_>, SubscribeRefusal> {
    let columns = match term {
        TermDescription::Membership(membership) => &membership.member_subjects,
        TermDescription::Caller(caller) => &caller.columns,
    };
    match (caller_of(term), columns.as_slice()) {
        (TermCaller::Identity, [column]) => Ok(SubjectColumns::Identity(column)),
        (TermCaller::Identity, _) => Err(SubscribeRefusal::WideIdentity),
        (TermCaller::Rows, [namespace, id])
            if namespace.kind == ScalarFamily::Uuid && id.kind == ScalarFamily::Uuid =>
        {
            Ok(SubjectColumns::Link([namespace, id]))
        }
        (TermCaller::Rows, _) => Err(SubscribeRefusal::Mistyped),
        (TermCaller::Subjects, _) => Err(SubscribeRefusal::SubjectSet),
    }
}

/// The caller's identity at the kind every identity term compares, or `None`
/// when no term reads the identity.
///
/// The engine builds one subscriber per registration, so two identity terms
/// at different kinds cannot share it. They are refused rather than served at
/// whichever kind came first, which would admit nobody in silence for the
/// other.
fn term_subscriber(
    identity: Option<&AuthContext>,
    terms: &[TermDescription],
) -> Result<Option<PgValue<Postgres>>, SubscribeRefusal> {
    let mut shared = None;
    for term in terms {
        if let SubjectColumns::Identity(column) = subject_columns(term)? {
            if shared.is_some_and(|held| held != column.kind) {
                return Err(SubscribeRefusal::Mistyped);
            }
            shared = Some(column.kind);
        }
    }
    let Some(kind) = shared else {
        return Ok(None);
    };
    let identity = identity.ok_or(SubscribeRefusal::Anonymous)?;
    typed_subscriber(&identity.user_id.to_string(), kind)
        .map(Some)
        .ok_or(SubscribeRefusal::Mistyped)
}

/// One row per share link `principal` holds, `namespace_id` then `id`, the
/// links its binding puts in `app.link_ids` and the field order the
/// deployment declares there.
fn link_rows(principal: &Principal) -> Vec<Vec<PgValue<Postgres>>> {
    let uuid = |value: rosetta_uuid::Uuid| PgValue::Uuid(<[u8; 16]>::from(value).into());
    principal
        .capabilities()
        .iter()
        .map(|capability| {
            let link = capability.key();
            vec![uuid(link.namespace_id), uuid(link.id)]
        })
        .collect()
}

/// Match a UUID column pair against the caller's link objects.
pub fn subject_set_reach(function: &str, namespace_column: &str, id_column: &str) -> String {
    format!(
        "({namespace_column}, {id_column}) IN (SELECT \
         unhex(replace(replace(replace(json_extract(value, '$.namespace_id'), '-', ''), '{{', ''), '}}', '')), \
         unhex(replace(replace(replace(json_extract(value, '$.id'), '-', ''), '{{', ''), '}}', '')) \
         FROM json_each({function}()))"
    )
}

/// A mapping the mirror needed and the deployment did not bind.
#[derive(Debug, PartialEq, Eq)]
enum MirrorGap {
    /// No identity function, and a term over the table reads the identity.
    Identity,
    /// No link function, and a term over the table reads the held links.
    Links,
}

/// The filter naming the caller's own rows of `member`, under the
/// deployment's client-dialect identity and link functions.
fn mirror_predicate(
    member: &MemberTable,
    identity_function: Option<&str>,
    link_function: Option<&str>,
) -> Result<String, MirrorGap> {
    match member.subjects.as_slice() {
        [namespace, id] if member.links => {
            let function = link_function.ok_or(MirrorGap::Links)?;
            Ok(subject_set_reach(
                function,
                &connetto_core::quote_ident(namespace),
                &connetto_core::quote_ident(id),
            ))
        }
        [subject] if member.identity => {
            let function = identity_function.ok_or(MirrorGap::Identity)?;
            let subject = connetto_core::quote_ident(subject);
            Ok(format!("{subject} = {function}()"))
        }
        _ => Ok(String::new()),
    }
}

/// One membership table a subscription's term watches, and how the mirror
/// over it has to name the caller.
///
/// The caller kind rides along because the mirror is written per term: a term
/// reading the identity mirrors the caller's own rows, and one reading the
/// subject set mirrors every row any subject it holds grants.
#[derive(Clone, Debug)]
struct MemberTable {
    /// The membership table, by catalog name.
    table: String,
    /// The columns naming the subject a row admits.
    subjects: Vec<String>,
    /// Whether a term over this table compares that column to the identity.
    identity: bool,
    /// Whether a term over this table compares those columns to the held links.
    links: bool,
}

/// The membership tables a filter's terms watch, one entry per table and
/// column, carrying every caller kind the terms over it read.
///
/// Collapsed rather than one entry per term, because the mirror is keyed by
/// table and opened once. Two terms over one table under different caller
/// kinds would otherwise open the first and silently skip the second, leaving
/// that kind's membership moves undelivered.
///
/// # Errors
///
/// [`SubscribeRefusal::MembershipTableUnreachable`] when a term's table is not
/// the one its bare name reaches in `catalog`.
fn member_tables_of(
    terms: &[TermDescription],
    catalog: &PgDieselDatabase,
) -> Result<Arc<[MemberTable]>, SubscribeRefusal> {
    let mut tables: Vec<MemberTable> = Vec::new();
    for term in terms {
        let TermDescription::Membership(membership) = term else {
            continue;
        };
        let stored = &membership.member_table;
        let reached = subql::catalog_helpers::table_id_for_name::<Postgres>(
            catalog,
            sql_traits::structs::TargetName::new(&stored.name, true),
        );
        if reached.is_none()
            || reached != subql::catalog_helpers::stored_table_id::<Pg18>(catalog, stored)
        {
            return Err(SubscribeRefusal::MembershipTableUnreachable(
                match &stored.schema {
                    Some(schema) => format!("{schema}.{}", stored.name),
                    None => stored.name.to_string(),
                },
            ));
        }
        let subjects = subject_columns(term)?.names();
        let held = tables.iter().position(|held| {
            held.table == membership.member_table.name && held.subjects == subjects
        });
        let at = held.unwrap_or_else(|| {
            tables.push(MemberTable {
                table: membership.member_table.name.to_string(),
                subjects,
                identity: false,
                links: false,
            });
            tables.len() - 1
        });
        let entry = &mut tables[at];
        entry.identity |= membership.caller == TermCaller::Identity;
        entry.links |= membership.caller == TermCaller::Rows;
    }
    Ok(tables.into())
}

/// The tables whose changes a filter's terms serve by their own moves, by
/// catalog name: each membership table, and every table its member policies
/// read, whose changes the engine answers with a seed reread.
fn term_tables_of(terms: &[TermDescription]) -> std::sync::Arc<[String]> {
    let mut tables: Vec<String> = Vec::new();
    for term in terms {
        let TermDescription::Membership(membership) = term else {
            continue;
        };
        for stored in core::iter::once(&membership.member_table).chain(&membership.dependencies) {
            if !tables.iter().any(|held| *held == stored.name) {
                tables.push(stored.name.to_string());
            }
        }
    }
    tables.into()
}

/// Why a subscription was not registered, beyond the materializer's own
/// refusals. Every cause is answered on the wire with the one fixed
/// `SUBSCRIPTION_REFUSED` detail (R38), so this exists for the structured log.
#[derive(Debug, thiserror::Error)]
enum SubscribeRefusal {
    /// Translation or registration was refused.
    #[error(transparent)]
    Materializer(#[from] MaterializerError),
    /// The caller declared a shape the translated query does not have.
    #[error("declared {} but the query is {}", declared.name(), classified.name())]
    Shape {
        /// The shape the subscription declared.
        declared: SubscriptionShape,
        /// The shape the query has.
        classified: SubscriptionShape,
    },
    /// The seed read failed.
    #[error("the membership seed read failed: {0}")]
    Seed(String),
    /// A membership term filters for a caller, and this one has no identity.
    #[error("a membership term needs an identified caller")]
    Anonymous,
    /// The caller's identity or links cannot be read at the compared columns'
    /// kinds. A mistyped subject would admit nobody in silence, so it refuses.
    #[error("the caller's values cannot be read at the compared columns' kinds")]
    Mistyped,
    /// A term compares the caller's identity with other than one column, so
    /// no single value it holds names a subject.
    #[error("the filter compares the caller's identity with other than one column")]
    WideIdentity,
    /// A term compares a set of single subjects, and this server states its
    /// callers' share links as rows of `namespace_id` and `id`.
    #[error("the filter compares a set of single subjects, which this server does not state")]
    SubjectSet,
    /// The membership table is not replicated, so no membership change would
    /// ever move rows and the term would go stale silently.
    #[error(
        "membership table {0} is not carried by the publication, so a membership change would never move rows"
    )]
    Unpublished(String),
    /// A membership term reads a table its bare name does not reach. The seed,
    /// the mirror and the replica name a membership table bare, so they would
    /// read another table or none.
    #[error("membership table {0} is not the table its bare name reaches")]
    MembershipTableUnreachable(String),
    /// The snapshot source has no publication to verify against.
    #[error(
        "no publication is configured on the snapshot source, so a membership table cannot be verified as replicated"
    )]
    NoPublication,
    /// The snapshot source cannot run a seed read.
    #[error("this snapshot source cannot seed a membership term")]
    Unseedable,
    /// The table's predicted average row is already above the ceiling one
    /// delivered row may reach, so no page of it can be served (R58).
    #[error(
        "the read was refused before it ran: the table's average row is {width} bytes, the ceiling on one row is {ceiling}"
    )]
    TableTooWide {
        /// The planner's predicted average row width.
        width: u32,
        /// The tier's ceiling on one row.
        ceiling: u64,
    },
    /// One row of the read is above the ceiling. The three numbers together
    /// say whether the ceiling is set too low or the schema stores
    /// file-shaped data (R58 decision 7).
    #[error(
        "a row of {bytes} bytes is above the {ceiling} byte ceiling, on a table averaging {average} bytes a row"
    )]
    WideRow {
        /// The offending row's size.
        bytes: u64,
        /// The tier's ceiling on one row.
        ceiling: u64,
        /// The table's predicted average row width, for comparison.
        average: u32,
    },
    /// The read filled its page and cannot be paged, because the
    /// subscription's projection carries no primary key to resume from.
    #[error("the read filled its page of {cap} rows and its projection carries no primary key")]
    Unpageable {
        /// The page's row cap.
        cap: u32,
    },
    /// A page after the first failed, and the replacement read failed too.
    #[error("a paged read failed part way through and could not be restarted: {0}")]
    Interrupted(String),
    /// The estimate the page size is derived from could not be read.
    #[error("the read estimate failed: {0}")]
    Estimate(String),
}

const MEMBERSHIP_LABEL_PREFIX: &str = "connetto-membership:";

/// The server-chosen label of the membership subscription over `member_table`
/// (R27 decision 7). Deterministic, so a term registering again on the same
/// session finds the one already open instead of opening a second, and the
/// prefix is a reserved wire namespace the client can classify by.
fn membership_label(member_table: &str) -> String {
    format!("{MEMBERSHIP_LABEL_PREFIX}{member_table}")
}

/// Produces a subscription's initial rows for a given identity, one page at a
/// time.
///
/// Implemented over Postgres by
/// [`PgSnapshotSource`](crate::PgSnapshotSource): run the subscription's
/// `SELECT` against the backend at a snapshot LSN and encode the rows into an
/// insert-patchset with `sqlite-diff-rs`. No SQLite lives on the backend. The
/// `caller` lets the implementation run the read under the requesting
/// principal's Row-Level Security so the rows already exclude what it cannot
/// see.
///
/// A read arrives in pages because a legitimately large read is the product,
/// not an abuse: the first sync of a new device and a resync the server itself
/// demands are both the whole working set (R58 decision 6). The session paces
/// the pages with the delivery credits it already has.
#[expect(
    async_fn_in_trait,
    reason = "the futures are bound by MaybeSend, which is Send on native, so the auto trait warning does not apply"
)]
pub trait SnapshotSource: Send + Sync {
    /// Snapshot-source error.
    ///
    /// [`FailedRead`] because the session answers each failure class
    /// differently (R89 decision 1).
    type Error: core::fmt::Debug + core::fmt::Display + Send + Sync + 'static + FailedRead;

    /// What the backend predicts `select_sql` will produce, as `caller`.
    ///
    /// Asked before the read is spent: the predicted width sizes the page, and
    /// a predicted average row already above the ceiling on one row is refused
    /// without reading anything.
    ///
    /// # Errors
    ///
    /// Implementation-defined: a backend read or a plan that does not parse.
    async fn estimate(
        &self,
        select_sql: &str,
        binds: &[PgValue<Postgres>],
        caller: &Principal,
    ) -> Result<SnapshotEstimate, Self::Error>;

    /// Produce one page of the initial rows for `select_sql`, authorized as
    /// `caller`.
    ///
    /// `select_sql` is the Postgres translation of the subscription query,
    /// never the client dialect, with `$N` placeholders paired to `binds` in
    /// order.
    ///
    /// A page that fills its allowance reports where the next one resumes. A
    /// read that fills its allowance and cannot be resumed must fail rather
    /// than return its first rows: a truncation the caller cannot tell from a
    /// complete answer is the one outcome this seam may never produce.
    ///
    /// The page's cursor becomes the client's resume point, and the client
    /// cannot compare two cursors, so it has to name where the read sat. It
    /// lies at or past every commit made before the read began, so it never
    /// moves a resume point behind a change the connection already delivered,
    /// and before every commit the read did not see, so a catchup from it
    /// misses none. A source that cannot tell where its read sat returns an
    /// empty cursor, which leaves the client's resume point where it was.
    ///
    /// # Errors
    ///
    /// Implementation-defined: a backend read or encoding failure, a row above
    /// the ceiling, or a read that filled a page it cannot resume.
    async fn snapshot_page(
        &self,
        select_sql: &str,
        binds: &[PgValue<Postgres>],
        caller: &Principal,
        page: &PageSpec,
    ) -> Result<SnapshotPage, Self::Error>;

    /// Read the caller's own membership rows for a term at registration:
    /// `seed_sql` run as `caller` under the same binding the snapshot uses,
    /// plus whether `member_table` is carried by the configured publication.
    ///
    /// `member_subjects` names the columns the seed projects first, the
    /// subject granting each row, and `member_keys` names the columns it
    /// projects after them in order, one per compared pair. The source
    /// resolves all of them against its own catalog to pick each row's cells.
    ///
    /// The default cannot seed and returns `Ok(None)`, which refuses the
    /// registration: a term served without its seed admits nobody in silence,
    /// and a membership table outside the publication never narrows.
    ///
    /// # Errors
    ///
    /// Implementation-defined: a backend read or decode failure.
    fn term_seed(
        &self,
        seed_sql: &str,
        member_table: &str,
        member_subjects: &[String],
        member_keys: &[String],
        caller: &Principal,
    ) -> impl Future<Output = Result<Option<TermSeedRead>, Self::Error>> + Send {
        let _ = (seed_sql, member_table, member_subjects, member_keys, caller);
        core::future::ready(Ok(None))
    }

    /// The stored rows of `table` whose primary keys the images in `rows`
    /// carry, each image and each row read in full and in catalog column
    /// order, on the source's own connection with no caller bound and within
    /// `timeout`.
    ///
    /// Asked of the withdrawal source, whose pool reads every row, for the
    /// cells an update upload left out, which the write question then reads.
    /// The default reads nothing, which leaves those cells absent.
    ///
    /// # Errors
    ///
    /// Implementation-defined: a backend read or decode failure, or a read
    /// running past `timeout`.
    fn stored_rows(
        &self,
        table: &str,
        rows: &[&[PgValue<Postgres>]],
        timeout: Duration,
    ) -> impl Future<Output = Result<Vec<Vec<PgValue<Postgres>>>, Self::Error>> + Send {
        let _ = (table, rows, timeout);
        core::future::ready(Ok(Vec::new()))
    }
}

/// The products of registering one row subscription, as its delivery needs
/// them: the engine ids plus the Postgres translation of the query, which
/// the snapshot read uses instead of the client dialect.
#[derive(Clone)]
struct RowRegistration {
    /// The engine consumer bound to this subscription.
    consumer_id: u64,
    /// The engine subscription id.
    sub_id: SubscriptionId,
    /// The subscription query reverse translated to Postgres.
    pg_sql: String,
    /// The client's binds as the Postgres values `pg_sql`'s placeholders take.
    binds: std::sync::Arc<[PgValue<Postgres>]>,
    /// The membership tables the subscription's terms watch, empty for a
    /// filter naming none (R27).
    member_tables: std::sync::Arc<[MemberTable]>,
    /// The tables whose changes the terms serve by their own moves.
    term_tables: std::sync::Arc<[String]>,
    /// Whether a term of the filter reads the caller's subject set, which the
    /// registration's seed then holds, so a key change registers it again.
    reads_subjects: bool,
}

/// What registering one subscription produced, before it is known to be rows.
struct Registered {
    /// The classified registration.
    registration: Registration,
    /// The subscription query reverse translated to Postgres.
    pg_sql: String,
    /// The client's binds as the Postgres values `pg_sql`'s placeholders take.
    binds: std::sync::Arc<[PgValue<Postgres>]>,
    /// The membership tables the filter's terms watch (R27).
    member_tables: std::sync::Arc<[MemberTable]>,
    /// The tables whose changes the terms serve by their own moves.
    term_tables: std::sync::Arc<[String]>,
    /// Whether a term of the filter reads the caller's subject set.
    reads_subjects: bool,
}

impl Registered {
    /// The row registration this is, or the computed capture it is instead.
    fn into_row(self, consumer_id: u64) -> Result<RowRegistration, ComputedCapture> {
        match self.registration {
            Registration::Row(sub_id) => Ok(RowRegistration {
                consumer_id,
                sub_id,
                pg_sql: self.pg_sql,
                binds: self.binds,
                member_tables: self.member_tables,
                term_tables: self.term_tables,
                reads_subjects: self.reads_subjects,
            }),
            Registration::Computed(capture) => Err(capture),
        }
    }
}

/// Per-session server configuration.
///
/// Limits and abuse thresholds live on [`RequestGuard`] rather than here,
/// because one instance of it is shared with the auth service and this type is
/// cloned per manager.
#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// Delivery credits granted to the server at handshake.
    initial_credits: u32,
    /// Schema version advertised in the handshake ack, or `None` to declare no
    /// version (staleness detection off for every client).
    schema_version: Option<SchemaVersion>,
    /// The application schema major a handshake must declare, or `None` to
    /// check none, for a manager built without a schema.
    schema_major: Option<Major>,
    /// The major's sunset (R107), when the deployment set one. A handshake
    /// at or after it is refused, and the live connections are closed with
    /// it at the instant, checked against the deployment's wall clock
    /// (chapter 21). A sunset without a `schema_major` is ignored.
    sunset: Option<time::OffsetDateTime>,
    /// The total time one connection may wait on reconnect-log reads that failed transiently while resuming.
    resume_read_budget: Duration,
    /// Tagged encoded bytes of peer input a catch-up may hold before ending its connection.
    catchup_input_budget: usize,
    /// How long one mutation may keep retrying an apply the database failed transiently before it is answered `Indeterminate`.
    write_retry_budget: Duration,
    /// The time one connection may stay open at its first frame before the registration gate closes it (R91).
    first_frame_budget: Duration,
    /// The silence after which an idle session is closed, reset by every inbound frame.
    idle_limit: Duration,
    /// Bytes of live patches one connection may have queued and unsent before it is closed.
    send_queue_bytes: u64,
    /// Whether the deployment accepts courier ranges (R78 decision 1).
    courier: bool,
    /// The foreground lease of push presence, absent when the deployment accepts no push bindings.
    presence_lease: Option<Duration>,
    /// The alert texts the deployment makes, by the name of their waking query.
    alert_texts: Arc<crate::push::AlertTexts>,
    /// How often the manager rereads the membership terms whose member
    /// policies read the clock, the longest a term set lags time. Zero turns
    /// the rereads off.
    clock_term_period: Duration,
    /// How many undecided forks one creator may hold.
    open_fork_cap: u32,
    #[cfg(feature = "test-seams")]
    key_expiry_clock: Option<tokio::sync::watch::Receiver<SystemTime>>,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            initial_credits: 64,
            schema_version: None,
            schema_major: None,
            sunset: None,
            resume_read_budget: Duration::from_secs(30),
            catchup_input_budget: 64 * 1024,
            write_retry_budget: Duration::from_secs(5),
            first_frame_budget: Duration::from_secs(30),
            idle_limit: Duration::from_secs(60),
            send_queue_bytes: 64 * 1024 * 1024,
            courier: false,
            presence_lease: None,
            alert_texts: Arc::default(),
            clock_term_period: Duration::from_secs(60),
            open_fork_cap: 100,
            #[cfg(feature = "test-seams")]
            key_expiry_clock: None,
        }
    }
}

impl SessionConfig {
    /// Returns the defaults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the delivery credits granted at handshake.
    #[must_use]
    pub const fn with_initial_credits(mut self, initial_credits: u32) -> Self {
        self.initial_credits = initial_credits;
        self
    }

    /// Sets the schema version advertised in the handshake ack.
    #[must_use]
    pub fn with_schema_version(mut self, schema_version: Option<SchemaVersion>) -> Self {
        self.schema_version = schema_version;
        self
    }

    /// Sets the application schema major a handshake must declare (R31).
    #[must_use]
    pub const fn with_schema_major(mut self, schema_major: Option<Major>) -> Self {
        self.schema_major = schema_major;
        self
    }

    /// Sets the major's sunset (R107), the instant a handshake is refused and
    /// the live connections close with it, and a `None` manager keeps every
    /// major served.
    #[must_use]
    pub fn with_sunset(mut self, sunset: Option<time::OffsetDateTime>) -> Self {
        self.sunset = sunset;
        self
    }

    /// Accepts courier ranges when `on` (R78 decision 1), which every
    /// handshake ack tells the client. Off by default.
    #[must_use]
    pub const fn with_courier(mut self, on: bool) -> Self {
        self.courier = on;
        self
    }

    /// Sets how often the manager rereads the membership terms whose member
    /// policies read the clock, 60 s by default. Zero turns the rereads off,
    /// leaving such a set behind time until a table change moves it.
    #[must_use]
    pub const fn with_clock_term_period(mut self, every: Duration) -> Self {
        self.clock_term_period = every;
        self
    }

    /// Sets how many undecided forks one creator may hold across every root,
    /// 100 by default. Zero admits no fork.
    #[must_use]
    pub const fn with_open_fork_cap(mut self, cap: u32) -> Self {
        self.open_fork_cap = cap;
        self
    }

    /// Accepts waking queries whose alert shows one of `texts`.
    #[must_use]
    pub(crate) fn with_alert_texts(mut self, texts: Arc<crate::push::AlertTexts>) -> Self {
        self.alert_texts = texts;
        self
    }

    /// Accepts push bindings, renewing a foreground mark within `lease`.
    #[must_use]
    pub const fn with_presence_lease(mut self, lease: Option<Duration>) -> Self {
        self.presence_lease = lease;
        self
    }

    /// Sets the total time one connection may wait on reconnect-log reads that failed transiently while resuming.
    #[must_use]
    pub const fn with_resume_read_budget(mut self, budget: Duration) -> Self {
        self.resume_read_budget = budget;
        self
    }

    /// Sets the held-input byte budget during catch-up, whose overflow ends that connection.
    #[must_use]
    pub const fn with_catchup_input_budget(mut self, bytes: usize) -> Self {
        self.catchup_input_budget = bytes;
        self
    }

    /// Sets how long one mutation may keep retrying an apply the database failed transiently before it is answered `Indeterminate`.
    #[must_use]
    pub const fn with_write_retry_budget(mut self, budget: Duration) -> Self {
        self.write_retry_budget = budget;
        self
    }

    /// Sets the time one connection may stay open at its first frame before the registration gate closes it (R91).
    #[must_use]
    pub const fn with_first_frame_budget(mut self, budget: Duration) -> Self {
        self.first_frame_budget = budget;
        self
    }

    /// Sets the silence after which an idle session is closed, reset by every inbound frame.
    #[must_use]
    pub const fn with_idle_limit(mut self, limit: Duration) -> Self {
        self.idle_limit = limit;
        self
    }

    /// Sets how many bytes of live patches one connection may have queued and unsent before it is closed with `SendQueueExceeded`.
    ///
    /// A patch arriving at an empty queue is always admitted, so one change larger than the budget still reaches an honest client.
    #[must_use]
    pub const fn with_send_queue_bytes(mut self, bytes: u64) -> Self {
        self.send_queue_bytes = bytes;
        self
    }
    /// Uses the supplied time for share-key expiry scheduling and comparison.
    #[cfg(feature = "test-seams")]
    #[must_use]
    pub fn with_key_expiry_clock(
        mut self,
        clock: tokio::sync::watch::Receiver<SystemTime>,
    ) -> Self {
        self.key_expiry_clock = Some(clock);
        self
    }

    #[cfg_attr(
        not(feature = "test-seams"),
        expect(
            clippy::unused_self,
            reason = "the test-seams clock replacing the system time is read through self"
        )
    )]
    fn key_expiry_now(&self) -> SystemTime {
        #[cfg(feature = "test-seams")]
        if let Some(clock) = &self.key_expiry_clock {
            return *clock.borrow();
        }
        SystemTime::now()
    }

    /// Delivery credits granted at handshake.
    #[must_use]
    pub fn initial_credits(&self) -> u32 {
        self.initial_credits
    }

    /// The time one connection may stay open at its first frame before the registration gate closes it (R91).
    #[must_use]
    pub const fn first_frame_budget(&self) -> Duration {
        self.first_frame_budget
    }

    /// The silence after which an idle session is closed, reset by every inbound frame.
    #[must_use]
    pub const fn idle_limit(&self) -> Duration {
        self.idle_limit
    }
}
/// Backoff policy for reconnecting a dropped CDC stream.
///
/// [`SessionManager::ingest_with_reconnect`] reconnects the source after the
/// stream fails, resuming from the replication slot's confirmed position.
#[derive(Debug, Clone)]
pub struct ReconnectPolicy {
    /// Shared exponential backoff parameters.
    retry: connetto_core::RetryPolicy,
    /// A connection that stayed up at least this long is treated as healthy, so
    /// the backoff resets after it drops.
    healthy_after: Duration,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            retry: connetto_core::RetryPolicy::new().with_max_backoff(Duration::from_secs(30)),
            healthy_after: Duration::from_secs(10),
        }
    }
}

impl ReconnectPolicy {
    /// Returns the defaults: 200 ms initial backoff, 30 s ceiling, retry forever,
    /// 10 s healthy threshold.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the backoff before the first retry.
    #[must_use]
    pub fn with_initial_backoff(mut self, initial_backoff: Duration) -> Self {
        self.retry = self.retry.with_initial_backoff(initial_backoff);
        self
    }

    /// Sets the ceiling for the exponential backoff.
    #[must_use]
    pub fn with_max_backoff(mut self, max_backoff: Duration) -> Self {
        self.retry = self.retry.with_max_backoff(max_backoff);
        self
    }

    /// Sets the attempt limit. `None` retries forever.
    #[must_use]
    pub fn with_max_attempts(mut self, max_attempts: Option<u32>) -> Self {
        self.retry = self.retry.with_max_attempts(max_attempts);
        self
    }

    /// Sets the minimum uptime for a connection to be treated as healthy.
    #[must_use]
    pub const fn with_healthy_after(mut self, healthy_after: Duration) -> Self {
        self.healthy_after = healthy_after;
        self
    }

    /// Attempt limit. `None` retries forever.
    #[must_use]
    pub fn max_attempts(&self) -> Option<u32> {
        self.retry.max_attempts()
    }

    /// Start a reconnect episode under the shared schedule.
    #[must_use]
    pub fn start(&self) -> Backoff<'_> {
        self.retry.start()
    }
}

/// Whether a reconnect episode must stop: the loop counts every failed
/// connect, including the one that opened the episode, so `Some(n)` gives up
/// on failure number n.
const fn attempt_limit_reached(max_attempts: Option<u32>, failures: u32) -> bool {
    match max_attempts {
        Some(max) => failures >= max,
        None => false,
    }
}

/// Where a reconnected change feed resumes, shared between the ingest that moves it and the `connect` that reads it.
///
/// A handle rather than a value, because the checks a `connect` runs before
/// opening the stream can clear it, and a value read before them would resume
/// past a changed timeline or a skipped stretch and silently drop newer changes.
#[derive(Debug, Clone, Default)]
pub struct ResumePoint(Arc<parking_lot::Mutex<Option<PgCommitPosition>>>);

impl ResumePoint {
    /// The position the next stream starts after, for `PgStreamingConfig::start`, `None` when the slot's own position decides.
    #[must_use]
    pub fn get(&self) -> Option<PgCommitPosition> {
        *self.0.lock()
    }

    fn set(&self, position: Option<PgCommitPosition>) {
        *self.0.lock() = position;
    }
}

/// How far one source event has got through dispatch, so a retry resumes where the last attempt stopped.
struct EventProgress {
    /// The event's position, which identifies it when the ingest loop resumes.
    position: PgCommitPosition,
    /// The work the engine produced, present once the event is applied.
    applied: Option<Applied>,
}

impl EventProgress {
    const fn new(position: PgCommitPosition) -> Self {
        Self {
            position,
            applied: None,
        }
    }
}

/// The work an applied event still owes.
struct Applied {
    /// The oplog record, absent once the oplog holds it or when the event needs none.
    record: Option<ChangeRecord>,
    /// Row patches not yet sent.
    patches: Vec<MatchedPatch>,
    /// Matched consumers left without a patch because the event holds a value
    /// the replica cannot store, not yet told.
    refused: Vec<u64>,
    /// Membership moves, absent once fanned out.
    narrowings: Option<Vec<TermMove>>,
    /// Computed changes not yet delivered, in delivery order.
    computed: VecDeque<ComputedChange>,
    /// Computed subscriptions whose values cannot be encoded.
    computed_refused: Vec<SubscriptionId>,
    /// The read failure still to be answered.
    failure: Option<MaterializerError>,
    /// The reads subql ended for good, still to be told.
    stopped: Vec<crate::materializer::EndedRead>,
    /// Whether queued reads remain to be drained.
    drain_due: bool,
    /// Unknown-class read failures counted per subscription.
    unknown_attempts: HashMap<SubscriptionId, u32>,
}

impl Applied {
    fn new(dispatched: Dispatched) -> Self {
        Self {
            record: dispatched.record,
            patches: dispatched.patches,
            refused: dispatched.refused,
            narrowings: Some(dispatched.narrowings),
            computed: dispatched.computed.into(),
            computed_refused: dispatched.computed_refused,
            failure: dispatched.failure,
            stopped: dispatched.stopped,
            drain_due: false,
            unknown_attempts: HashMap::new(),
        }
    }

    /// The work of a drain no event caused, nothing owed but the drain.
    fn drain() -> Self {
        Self {
            record: None,
            patches: Vec::new(),
            refused: Vec::new(),
            narrowings: None,
            computed: VecDeque::new(),
            computed_refused: Vec::new(),
            failure: None,
            stopped: Vec::new(),
            drain_due: true,
            unknown_attempts: HashMap::new(),
        }
    }
}

/// An event from [`SessionManager::ingest_with_reconnect`], for logging or
/// metrics. The loop is otherwise silent, so a caller wanting visibility into
/// reconnect churn observes it here.
#[derive(Debug)]
pub enum ReconnectEvent<'a> {
    /// The CDC stream failed; the loop retries after `backoff`.
    Retrying {
        /// Consecutive failed-attempt count (1-based).
        attempt: u32,
        /// Delay before the next connect.
        backoff: Duration,
        /// The failure that triggered the retry.
        error: &'a str,
    },
    /// The policy's `max_attempts` was reached; the loop stops.
    GaveUp {
        /// Total attempts made.
        attempts: u32,
        /// The last failure.
        error: &'a str,
    },
    /// The authorization service was unreachable for one event, so the ingest
    /// loop retries after `backoff` without reconnecting the change stream.
    AuthRetrying {
        /// Consecutive failed-attempt count (1-based) for this event.
        attempt: u32,
        /// Delay before the next authorization attempt.
        backoff: Duration,
        /// The error from the authorization service.
        error: &'a str,
    },
    /// A re-execution read could not be served, so the ingest loop retries
    /// the same event after `backoff` without reconnecting the change stream.
    ReadRetrying {
        /// Consecutive failed-attempt count (1-based) for this event.
        attempt: u32,
        /// Delay before the next read.
        backoff: Duration,
        /// The connector's failure text.
        error: &'a str,
    },
}

/// What the write question answered for a whole mutation.
///
/// Three answers rather than a boolean, because a refusal and a failure to
/// reach an answer reach the client as different reasons. Telling a client it
/// lacks permission when the truth is that the server cannot tell makes it stop
/// retrying and possibly discard the write, which turns a transient outage into
/// permanent loss.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WriteVerdict {
    /// Every op is allowed.
    Allowed,
    /// The caller's kind or the policy refused one, for this reason.
    Denied(MutationRejectReason),
    /// The policy could not be reached, so no answer exists yet.
    Undetermined,
}

/// Failure surfaced by the session layer.
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    /// A push binding or foreground lease could not be stored.
    #[error("push store error {0}")]
    Push(#[from] crate::push::PushError),
    /// The durable engine could not be settled before the stream opened (R101).
    #[error("durable engine: {0}")]
    Durable(#[from] crate::durable::DurableHostError),
    /// The underlying transport failed.
    #[error("transport error: {0}")]
    Transport(String),
    /// The snapshot source failed.
    #[error("snapshot error: {0}")]
    Snapshot(String),
    /// The read was refused on policy rather than failing: a row or a table
    /// above the tier's ceiling, or a read that filled a page it cannot
    /// resume (R58).
    ///
    /// Separate from [`Snapshot`](Self::Snapshot) because a failed read is
    /// worth retrying and a refused one is not: retrying a refusal replaces
    /// nothing, for ever, one log line at a time.
    #[error("read refused: {0}")]
    ReadRefused(String),
    /// The oplog backing store failed.
    #[error("oplog error: {0}")]
    Oplog(String),
    /// A materializer operation failed.
    #[error(transparent)]
    Materializer(#[from] MaterializerError),
    /// The peer violated the wire protocol.
    #[error("protocol violation: {0}")]
    Protocol(String),
    /// The client was built against another application schema major (R31).
    #[error("application schema major mismatch: server {server}, client {}", client.map_or_else(|| "none".to_owned(), |major| major.to_string()))]
    MajorMismatch {
        /// The server's major.
        server: Major,
        /// The major the client declared, if any.
        client: Option<Major>,
    },
    /// The major's configured sunset has been reached (R107).
    #[error("application major {server} has passed its sunset")]
    Sunset {
        /// The server's major.
        server: Major,
        /// The major the client declared, if any.
        client: Option<Major>,
    },
    /// Compressing a bulk payload failed.
    #[error(transparent)]
    Compression(#[from] std::io::Error),
    /// The write target failed outside a mutation commit (the watermark read
    /// at handshake).
    #[error("write target error: {0}")]
    WriteTarget(String),
    /// The bot registry could not settle a registration because its pool was
    /// unreachable or a statement failed (R91). The connection drops rather
    /// than answering a refusal, because a failure is not a spent code, and
    /// answering it as a refusal would spend the bot's only code for nothing.
    #[error("bot registry error: {0}")]
    Registry(String),
    /// The ban list could not be read, so the handshake failed closed rather
    /// than admitting a caller whose ban might not have been seen.
    #[error("ban list error: {0}")]
    BanList(String),
    /// The resume credential could not be minted.
    #[error("resume credential: {0}")]
    Handle(String),
    /// An authorization question failed with a retryable pause cause.
    #[error("authorization unavailable ({cause:?}): {reason}")]
    AuthUnavailable {
        /// The pause cause reported by the policy.
        cause: PauseCause,
        /// The policy failure.
        reason: String,
    },
    /// A computed subscription's read could not be served by a database the
    /// connector itself called unreachable. The ingest loop holds the event
    /// and retries it in place, pausing delivery (R89 decision 2), never
    /// reconnecting the change stream.
    #[error("database unreachable for a computed read: {0}")]
    ReadUnavailable(String),
    /// The change stream cannot answer what a row looked like before it
    /// changed, for the table named.
    ///
    /// Either the table does not record the previous image (`REPLICA IDENTITY`
    /// is not `FULL`) or the catalog does not know it. **Neither clears by
    /// itself**, so the ingest loop must not hold the event and retry: the
    /// server refuses to serve instead, and the restart meets the startup
    /// refusal naming the table (R6 decision 4).
    #[error(
        "the change stream cannot report the previous version of a row in {0}, so \
         a row that leaves a caller's reach cannot be taken back from them. Run \
         ALTER TABLE {0} REPLICA IDENTITY FULL"
    )]
    ChangeStreamUnusable(String),
    /// The drift guard reported a signal this server cannot serve through,
    /// lost changes of a table or a signal it does not know, so it stops
    /// serving instead of reconnecting into the same report.
    #[error("the change stream reported {0}, which this server cannot serve through")]
    DriftUnserved(String),
    /// The authorization path refused an event for a reason the deployment fixes, so the server stops serving instead of retrying.
    #[error(
        "the authorization path cannot answer for a change in {table}, and asking again \
         gives the same answer: {reason}"
    )]
    AuthorizationUnanswerable {
        /// The changed row's table.
        table: String,
        /// What the authorization path reported.
        reason: String,
    },
    /// A catch-up walk shared with other resuming subscriptions failed for every subscription it served, so the detail is the walk's rather than this connection's.
    #[error("catch-up failed: {0}")]
    CatchupFailed(String),
}

/// What one replayed record owes the caller it is replayed for.
enum Replayed {
    /// The bytes the caller is sent.
    Bytes(Vec<u8>),
    /// Nothing, the caller's verdict skips the row.
    Skipped,
    /// A marker record the caller's verdict reaches, which has no bytes to
    /// send, so the replay refuses the subscription.
    Unsendable,
}

/// Whether an authorization failure can clear by itself, which decides between holding an event and ending the change stream.
pub trait FailedAuthorization {
    /// Whether asking the same question again can give another answer.
    fn clears_by_itself(&self) -> bool;
    /// The pause cause delivered while this failure clears.
    fn pause_cause(&self) -> PauseCause;
}

impl FailedAuthorization for std::io::Error {
    fn clears_by_itself(&self) -> bool {
        true
    }

    fn pause_cause(&self) -> PauseCause {
        PauseCause::AuthServiceUnreachable
    }
}

impl FailedAuthorization for core::convert::Infallible {
    fn clears_by_itself(&self) -> bool {
        match *self {}
    }

    fn pause_cause(&self) -> PauseCause {
        match *self {}
    }
}

/// What the registry settled a registration into (R91).
#[derive(Debug)]
enum RegistrationOutcome {
    /// The app the code registered, answered with the registered frame.
    Registered(NamespacedId),
    /// The registration was refused, answered with the refusal frame.
    Refused(RegistrationRefusal),
}

/// Why a registration was refused (R91), kept for the log line and nowhere else.
/// The wire carries the refusal frame without saying why.
#[derive(Debug)]
enum RegistrationRefusal {
    /// The list names a table the deployment does not sync.
    TableNotSynced {
        /// The table the entry named.
        #[expect(dead_code, reason = "the refusal is reported through its Debug")]
        table: String,
    },
    /// The list names a verb outside the four.
    UnknownVerb {
        /// The verb the entry named.
        #[expect(dead_code, reason = "the refusal is reported through its Debug")]
        verb: String,
    },
    /// The signature does not verify against the presented key for this
    /// connection's nonce.
    Signature,
    /// The list is one connetto-schema's core does not store.
    List(#[expect(dead_code, reason = "the refusal is reported through its Debug")] BotListRefusal),
    /// Core refused the code, or no registry is wired.
    Code,
}

/// Why the change feed could not be settled before opening.
#[derive(Debug, thiserror::Error)]
pub enum StreamCheckError {
    /// The database's timeline history could not be read.
    #[error(transparent)]
    Timeline(#[from] TimelineError),
    /// The replication slot's resume position could not be read.
    #[error("reading the replication slot: {0}")]
    Slot(#[from] SlotError),
    /// The reconnect log could not be read or trimmed.
    #[error("reconciling the change feed: {0}")]
    Session(#[from] SessionError),
}

/// What settling the change feed found before it opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamCheck {
    /// The system identifier of the database's cluster.
    pub system: u64,
    /// Where the slot resumes against the reconnect log.
    pub resume: SlotResume,
}

/// Where the replication slot resumes against the reconnect log's last commit (R70 decision 10, R122).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotResume {
    /// The slot has no confirmed position, or resumes within what the log recorded.
    Within,
    /// The log holds no commit, and the slot resumes at this position, which the settlement records as the log's first commit.
    Unrecorded(u64),
    /// The slot resumes at this position, past the log's last commit, so a stretch of changes was never seen.
    Past(u64),
}

fn transport_err<E: core::fmt::Display>(err: E) -> SessionError {
    SessionError::Transport(err.to_string())
}

/// Refuse the request labelled `related_to` with `detail`.
async fn refuse_request<T: Transport>(
    transport: &mut T,
    related_to: String,
    detail: &str,
) -> Result<(), SessionError> {
    transport
        .send_control(ControlMessage::NonFatalError(NonFatalError {
            related_to: Some(related_to),
            detail: detail.to_owned(),
        }))
        .await
        .map_err(transport_err)
}

fn oplog_err<E: core::fmt::Display>(err: E) -> SessionError {
    SessionError::Oplog(err.to_string())
}

/// Read the reconnect log through `read`, reading again after a transient failure while the connection's `budget` of waiting lasts.
///
/// Each read runs its own jittered episode of the default policy, 200 ms doubling to 5 s, so clients resuming together after a promotion do not read again in step, and each wait is cut to what is left of the budget and taken from it.
async fn read_log<O: Oplog, R, Fut>(
    budget: &mut Duration,
    mut read: impl FnMut() -> Fut,
) -> Result<R, SessionError>
where
    Fut: core::future::Future<Output = Result<R, O::Error>>,
{
    let policy = RetryPolicy::new();
    let mut episode = policy.start();
    loop {
        match read().await {
            Ok(value) => return Ok(value),
            Err(err) if O::is_transient(&err) => {
                if budget.is_zero() {
                    return Err(oplog_err(err));
                }
                let Some(wait) = episode.next_wait() else {
                    return Err(oplog_err(err));
                };
                let wait = wait.min(*budget);
                *budget -= wait;
                tracing::warn!(error = %err, wait_ms = retry_ms(wait), "the reconnect log did not answer a resume, reading it again");
                tokio::time::sleep(wait).await;
            }
            Err(err) => return Err(oplog_err(err)),
        }
    }
}

/// The row subscriptions taken out of a session together.
#[derive(Default)]
struct TakenRows {
    /// The route and registration of each, to release.
    registrations: Vec<(u64, SubscriptionId)>,
    /// The labels of the membership subscriptions among them, whose end the
    /// client is told.
    memberships: Vec<String>,
}

/// Take one row subscription out of the session, and with it every membership
/// subscription no other term still needs (R27 decision 7). No frame queued
/// for an ended membership outlives it. Synchronous so the callers' futures
/// stay no deeper than their own awaits.
fn take_row_subscription(state: &mut SessionState, label: &str) -> TakenRows {
    state.paging.retain(|read| read.label != label);
    let Some(row) = state.subs.remove(label) else {
        return TakenRows::default();
    };
    let mut taken = TakenRows {
        registrations: vec![(row.reg.consumer_id, row.reg.sub_id)],
        memberships: Vec::new(),
    };
    if label.starts_with(MEMBERSHIP_LABEL_PREFIX) {
        taken.memberships.push(label.to_owned());
    }
    for member in row.reg.member_tables.iter() {
        let still_needed = state.subs.values().any(|sibling| {
            sibling
                .reg
                .member_tables
                .iter()
                .any(|other| other.table == member.table)
        });
        if still_needed {
            continue;
        }
        let hidden_label = membership_label(&member.table);
        state.paging.retain(|read| read.label != hidden_label);
        if let Some(hidden) = state.subs.remove(&hidden_label) {
            taken
                .registrations
                .push((hidden.reg.consumer_id, hidden.reg.sub_id));
            taken.memberships.push(hidden_label);
        }
    }
    if !taken.memberships.is_empty() {
        state.pending.retain(|queued| {
            queued
                .sub_id()
                .is_none_or(|label| !taken.memberships.iter().any(|ended| ended == label))
        });
    }
    taken
}

/// Tell the client which of its subscriptions the membership subscription
/// `label` over `member` serves.
async fn announce_membership<T: Transport>(
    transport: &mut T,
    state: &SessionState,
    label: String,
    member: &MemberTable,
) -> Result<(), SessionError> {
    let mut terms: Vec<String> = state
        .subs
        .iter()
        .filter(|(_, row)| {
            row.reg
                .member_tables
                .iter()
                .any(|read| read.table == member.table)
        })
        .map(|(term, _)| term.clone())
        .collect();
    terms.sort_unstable();
    transport
        .send_control(ControlMessage::MembershipOpened(MembershipOpened {
            sub_id: label,
            member_table: member.table.clone(),
            terms,
        }))
        .await
        .map_err(transport_err)
}

/// Tell the client each membership subscription of `ended` is over.
async fn announce_ended_memberships<T: Transport>(
    transport: &mut T,
    ended: Vec<String>,
) -> Result<(), SessionError> {
    for sub_id in ended {
        transport
            .send_control(ControlMessage::MembershipClosed(MembershipClosed {
                sub_id,
            }))
            .await
            .map_err(transport_err)?;
    }
    Ok(())
}

/// A [`ContentTicketSigner`] for deployments without file handling.
///
/// `mint` always fails rather than panicking, since any client can send a
/// `ContentTicketRequest`.
pub struct NoSigner;

/// Nothing was wired to mint with.
#[derive(Debug)]
pub struct NoSignerConfigured;

impl core::fmt::Display for NoSignerConfigured {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("this deployment wired no content ticket signer")
    }
}

impl core::error::Error for NoSignerConfigured {}

impl ContentTicketSigner for NoSigner {
    type Error = NoSignerConfigured;

    fn mint(
        &self,
        _caller: &connetto_core::auth::ContentCaller,
        _file_id: [u8; 32],
        _verb: ContentVerb,
        _carry: Option<&connetto_core::auth::ContentCarry>,
    ) -> impl core::future::Future<Output = Result<String, Self::Error>> + Send {
        core::future::ready(Err(NoSignerConfigured))
    }
}

/// A refusal's wait as the wire's milliseconds, saturating.
fn retry_ms(wait: Duration) -> u64 {
    u64::try_from(wait.as_millis()).unwrap_or(u64::MAX)
}

/// Where a handshake's cursor lets its subscriptions resume.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Resume {
    /// No position, which a client holding no rows presents.
    Fresh,
    /// A position the database's history still holds, and the fence of the snapshot that issued it.
    At(PgCommitPosition, Option<Arc<ReadFence>>),
    /// A position past where its timeline ended, naming changes the database lost, or one this server cannot read (R73).
    BeyondHistory,
}

impl Resume {
    /// Judge `cursor` against the database's `history`.
    fn of(cursor: Option<&Cursor>, history: &TimelineHistory) -> Self {
        let Some(bytes) = cursor
            .map(Cursor::as_bytes)
            .filter(|bytes| !bytes.is_empty())
        else {
            return Self::Fresh;
        };
        match Position::from_fenced_cursor(bytes) {
            Some((position, _)) if position.at.commit_lsn() == PgLsn(0) => Self::Fresh,
            Some((position, fence)) if history.contains(position) => {
                Self::At(position.at, fence.map(Arc::new))
            }
            Some(_) | None => Self::BeyondHistory,
        }
    }
}

/// The word for a checked subject in the log, so a refusal can be counted and
/// filtered by kind without parsing a sentence.
const fn subject_kind(subject: &Subject) -> &'static str {
    match subject {
        Subject::Identity(_) => "user",
        Subject::Capability(_) => "key",
    }
}

/// Where a list of grants came from, which names the refusal's log line.
#[derive(Clone, Copy)]
enum GrantSource<'a> {
    /// A handshake, by the client's correlation label.
    Handshake(&'a str),
    /// A key swap, by its request id (R95).
    Swap(&'a str),
}

impl GrantSource<'_> {
    /// Record one refused grant, the only place a refusal is visible.
    fn log_refusal(self, position: u64, reason: &str, detail: &str) {
        match self {
            Self::Handshake(client_id) => tracing::warn!(
                client_id = %client_id,
                grant = position,
                reason,
                detail,
                "grant refused"
            ),
            Self::Swap(request_id) => tracing::warn!(
                request_id = %request_id,
                grant = position,
                reason,
                detail,
                "grant refused"
            ),
        }
    }
}

/// Returns the distinct held share links.
fn held_links(keys: &[CapabilitySubject]) -> BTreeSet<ShareLinkKey> {
    keys.iter().map(|key| *key.key()).collect()
}
/// The earlier of the signed token deadline and the link's current deadline.
fn link_deadline(token: Option<u64>, row: Option<SystemTime>) -> Option<u64> {
    let row = row.map(|deadline| {
        deadline
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    });
    match (token, row) {
        (Some(token), Some(row)) => Some(token.min(row)),
        (token, row) => token.or(row),
    }
}

struct LiveLinks {
    deadlines: BTreeMap<ShareLinkKey, u64>,
    dropped: Vec<ShareLinkKey>,
}

struct ResolvedGrants {
    /// The caller the grants name, on the handle they were checked for.
    principal: Principal,
    /// The signed expiry of each resolved share link.
    key_expiry: BTreeMap<ShareLinkKey, u64>,
    /// How many grants were refused.
    refusals: u32,
    /// The wait the refused-grant limit imposed, when it was crossed.
    wait: Option<Duration>,
}

/// Whether a change of the caller's share keys can change what one row
/// subscription delivers, given the tables whose policies read the keys.
fn key_change_reaches(reg: &RowRegistration, key_tables: &[String]) -> bool {
    reg.reads_subjects
        || crate::snapshot::table_from_select(&reg.pg_sql)
            .map_or(true, |table| key_tables.contains(&table))
}

/// Resolve when the earliest held key dies, and never while none is held.
async fn next_key_expiry(expiry: &BTreeMap<ShareLinkKey, u64>, config: &SessionConfig) {
    let Some(&earliest) = expiry.values().min() else {
        return core::future::pending().await;
    };
    #[cfg(feature = "test-seams")]
    if let Some(clock) = &config.key_expiry_clock {
        let mut clock = clock.clone();
        loop {
            if clock
                .borrow_and_update()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
                >= earliest
            {
                return;
            }
            if clock.changed().await.is_err() {
                return core::future::pending().await;
            }
        }
    }
    let now = config
        .key_expiry_now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    tokio::time::sleep(Duration::from_secs(earliest).saturating_sub(now)).await;
}

/// Map a materializer failure to the reason sent back on the wire.
pub(crate) fn reject_reason(err: &MaterializerError) -> MutationRejectReason {
    match err {
        MaterializerError::Parse(detail) => MutationRejectReason::Malformed {
            detail: detail.clone(),
        },
        MaterializerError::NotWritable(_)
        | MaterializerError::SchemaMismatch(_)
        | MaterializerError::Refused(_) => MutationRejectReason::SchemaMismatch,
        MaterializerError::Apply(inner) => MutationRejectReason::Constraint {
            detail: inner.to_string(),
        },
        other => MutationRejectReason::Other {
            detail: other.to_string(),
        },
    }
}

/// Why a catch-up member reached by the emptying `record` of `table` replaces it.
fn resync_reason(record: &ChangeRecord, table: String) -> FullResyncReason {
    if record.is_rules() {
        FullResyncReason::AuthorizationChange
    } else if record.is_refusal() {
        FullResyncReason::TableRefused { table }
    } else {
        FullResyncReason::TableTruncated { table }
    }
}

/// Whether the writer and caller name the same account.
fn same_account(
    row_user: Option<&rosetta_uuid::Uuid>,
    caller_user: Option<&rosetta_uuid::Uuid>,
) -> bool {
    match (row_user, caller_user) {
        (Some(owner), Some(caller)) => owner == caller,
        _ => false,
    }
}

/// The bytes of frames one connection has queued and not yet sent, against its budget.
///
/// The fan-out admits a live patch here before queuing it, the catch-up walk reserves a replayed patch before handing it over, and the session releases either once the patch is on the socket, so the count covers the outbound channel, the walk's deliveries and the credit queue alike.
struct SendQueue {
    budget: u64,
    queued: AtomicU64,
    overflowed: AtomicBool,
}

/// What admitting one live patch to a connection's send queue decided.
#[derive(Debug, PartialEq, Eq)]
enum Admission {
    /// The patch is queued and counted.
    Queued,
    /// The patch passed the budget first, so the connection closes.
    Overflowed,
    /// The connection already overflowed, so the patch is dropped.
    Dropped,
}

impl SendQueue {
    fn new(budget: u64) -> Self {
        Self {
            budget,
            queued: AtomicU64::new(0),
            overflowed: AtomicBool::new(false),
        }
    }

    /// Counts `len` bytes in, or refuses them past the budget. A patch reaching an empty queue is always admitted.
    fn admit(&self, len: u64) -> Admission {
        if self.overflowed.load(Ordering::Acquire) {
            return Admission::Dropped;
        }
        let before = self.queued.fetch_add(len, Ordering::AcqRel);
        if before == 0 || before.saturating_add(len) <= self.budget {
            return Admission::Queued;
        }
        self.queued.fetch_sub(len, Ordering::AcqRel);
        if self.overflowed.swap(true, Ordering::AcqRel) {
            Admission::Dropped
        } else {
            Admission::Overflowed
        }
    }

    /// Counts `len` bytes out once their patch is sent.
    fn release(&self, len: u64) {
        self.queued.fetch_sub(len, Ordering::AcqRel);
    }

    /// Counts in `len` bytes of a replayed patch while the queue stays within half its budget, leaving the other half to live frames that arrive meanwhile.
    ///
    /// A replay's `first` patch is always admitted, so every walk moves its subscription forward. A refusal marks no overflow, because the replay waits for room instead.
    fn reserve_replay(&self, len: u64, first: bool) -> bool {
        let cap = self.budget / 2;
        let mut queued = self.queued.load(Ordering::Acquire);
        loop {
            let after = queued.saturating_add(len);
            if !first && after > cap {
                return false;
            }
            match self.queued.compare_exchange_weak(
                queued,
                after,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(now) => queued = now,
            }
        }
    }

    /// Whether a replay that ran out of room may walk again: the queue is below a quarter of its budget, or `drained` says nothing more leaves it until the replay sends again.
    fn replay_may_resume(&self, drained: bool) -> bool {
        drained || self.queued.load(Ordering::Acquire) < self.budget / 4
    }
}

/// A frame queued for a session's outbound path.
enum Outbound {
    /// A live row patch (bulk plane, credit-gated) for the registration
    /// `owner`, behind the writes-settled marker it carries.
    Live {
        patch: LivePatch,
        marker: Option<connetto_core::messages::WritesSettled>,
        owner: RowOwner,
    },
    /// A membership move's patch for the registration `owner`.
    SnapshotLive {
        patch: LivePatch,
        owner: RowOwner,
    },
    WritesSettled(connetto_core::messages::WritesSettled),
    /// A change of one of the session's waking queries (R101).
    DurableChanged(connetto_core::messages::DurableChanged),
    /// An aggregate value update (control plane, never credit-gated) for the
    /// computed subscription `owner`.
    Aggregate {
        update: AggregateUpdate,
        owner: SubscriptionId,
    },
    /// A fatal close: the pump sends it as a control frame and ends the
    /// session (revocation and supersession arrive this way).
    Fatal(FatalError),
    /// End the session without sending anything. A ban tells the caller
    /// nothing, so it draws no frame and no reason.
    Drop,
    /// A non-fatal control frame delivered immediately, bypassing the bulk
    /// queue. Used for session-wide notifications such as delivery paused or
    /// resumed.
    Control(ControlMessage),
    RefreshShareLink(ShareLinkKey),
    /// Re-read one row subscription and replace what the client holds, because
    /// a grant reaching its table moved (R7), a table it reads was emptied
    /// (R48) or the caller's keys changed. Carried as an instruction rather
    /// than as frames because only this session's own task holds the
    /// transport, and the notice and its replacement must stay one ordered
    /// pair.
    Resnapshot {
        /// The client-facing label of the subscription to replace.
        sub_id: String,
        owner: RowOwner,
        /// What the client is told, which decides how much it clears: only a
        /// truncate entitles it to delete a whole table regardless of what a
        /// sibling subscription still claims.
        reason: FullResyncReason,
        /// The reader reservation the replacement's read spends, when the
        /// key change requested one.
        permit: Option<ReaderPermit>,
    },
    RulesSnapshot {
        sub_id: String,
        owner: RowOwner,
    },
    /// Rebuild the computed registration that still owns this label.
    Rebootstrap {
        sub_id: String,
        retired_id: SubscriptionId,
    },
    /// End one row subscription the server can no longer serve, in order
    /// behind the frames already queued for it (R95).
    Refuse {
        /// The client-facing label of the subscription.
        sub_id: String,
        owner: RowOwner,
        /// How the refusal is answered.
        refusal: Refusal,
    },
    /// End the computed subscription `owner`, telling the client `detail`.
    RefuseComputed {
        sub_id: String,
        owner: SubscriptionId,
        detail: &'static str,
    },
}

/// The row registration a queued instruction was issued for. A label outlives
/// its registration, so the instruction applies only while this registration
/// still holds it.
type RowOwner = (u64, SubscriptionId);

/// Whether the row subscription labelled `label` is still the registration
/// `owner` names.
fn holds_label(state: &SessionState, label: &str, owner: RowOwner) -> bool {
    state
        .subs
        .get(label)
        .is_some_and(|row| (row.reg.consumer_id, row.reg.sub_id) == owner)
}

/// Whether the computed subscription labelled `label` is still the one `owner`
/// names.
fn holds_computed(state: &SessionState, label: &str, owner: SubscriptionId) -> bool {
    state
        .computed_subs
        .get(label)
        .is_some_and(|computed| computed.id == owner)
}

/// Hand `marker` to the client behind the patches its credits hold back.
async fn send_settled<T: Transport>(
    transport: &mut T,
    state: &mut SessionState,
    marker: connetto_core::messages::WritesSettled,
) -> Result<(), SessionError> {
    send_behind_rows(transport, state, Deliverable::WritesSettled(marker)).await
}

/// Hand a waking query's change to the client behind the patches its credits hold back.
async fn send_changed<T: Transport>(
    transport: &mut T,
    state: &mut SessionState,
    changed: connetto_core::messages::DurableChanged,
) -> Result<(), SessionError> {
    send_behind_rows(transport, state, Deliverable::DurableChanged(changed)).await
}

/// Hand `deliverable` to the client behind the patches its credits hold back.
async fn send_behind_rows<T: Transport>(
    transport: &mut T,
    state: &mut SessionState,
    deliverable: Deliverable,
) -> Result<(), SessionError> {
    enqueue_and_flush(
        transport,
        &mut state.credits,
        &mut state.pending,
        &state.outbound.queue,
        deliverable,
    )
    .await
    .map_err(transport_err)
}

/// Discard `patch`, issued for a registration that no longer holds its label,
/// still sending its `marker`, because a marker is the writer's one answer for
/// its writes.
async fn drop_stale_patch<T: Transport>(
    transport: &mut T,
    state: &mut SessionState,
    patch: &LivePatch,
    marker: Option<connetto_core::messages::WritesSettled>,
) -> Result<(), SessionError> {
    state.outbound.queue.release(budgeted_bytes(patch));
    match marker {
        Some(marker) => send_settled(transport, state, marker).await,
        None => Ok(()),
    }
}

/// How a refused or ended subscription is answered.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Refusal {
    /// A fixed phrase, which names nothing (R38).
    Fixed(&'static str),
    /// The caller's kind may not read `table`, which some kind may,
    /// so the answer names both (R108).
    NotGranted {
        /// The table, by its catalog name.
        table: String,
        /// The caller's kind.
        kind: CallerKind,
    },
}

impl Refusal {
    /// The refusal a failed registration carries, `fallback` for every cause
    /// but a privilege the caller's kind lacks. A table no kind may read
    /// answers the plain [`SUBSCRIPTION_REFUSED`], which names nothing.
    fn of(error: &SubscribeRefusal, fallback: &'static str) -> Self {
        match error {
            SubscribeRefusal::Materializer(MaterializerError::NotGranted(NotGranted::Hidden {
                ..
            })) => Self::Fixed(SUBSCRIPTION_REFUSED),
            SubscribeRefusal::Materializer(MaterializerError::NotGranted(NotGranted::Named {
                table,
                kind,
            })) => Self::NotGranted {
                table: table.clone(),
                kind: *kind,
            },
            _ => Self::Fixed(fallback),
        }
    }

    /// The frame answering the subscription labelled `sub_id`.
    fn frame(self, sub_id: String) -> ControlMessage {
        match self {
            Self::Fixed(detail) => ControlMessage::NonFatalError(NonFatalError {
                related_to: Some(sub_id),
                detail: detail.to_owned(),
            }),
            Self::NotGranted { table, kind } => {
                ControlMessage::SubscriptionNotGranted(SubscriptionNotGranted {
                    sub_id,
                    table,
                    kind,
                })
            }
        }
    }
}

impl From<&'static str> for Refusal {
    fn from(detail: &'static str) -> Self {
        Self::Fixed(detail)
    }
}

/// Route from a `subql` consumer id back to the owning session's outbound
/// channel.
#[derive(Clone)]
struct Route {
    /// The durable handle folded to the `u64` subql keys this session's
    /// per-subscription cursors on, stable across reconnects.
    session_key: u64,
    sub_id: SubscriptionId,
    /// The consumer the route is keyed by, which with `sub_id` names the
    /// registration.
    consumer_id: u64,
    label: String,
    tx: OutboundTx,
    /// The subscribing session's caller, consulted per event for the read
    /// filter before a live patch is delivered. Shared rather than copied,
    /// because the fan-out clones one route per subscriber per event.
    principal: Arc<Principal>,
    /// The table this subscription reads, absent when the translated SQL names
    /// none the parser recognises. What a moved grant is matched against (R7).
    table: Option<String>,
    /// The subscription's Postgres SQL, for the move-in read a membership
    /// narrowing triggers (R27). Shared, because the fan-out clones one route
    /// per subscriber per event.
    pg_sql: std::sync::Arc<str>,
    /// The subscription's bind values, paired with `pg_sql`'s placeholders.
    binds: std::sync::Arc<[PgValue<Postgres>]>,
    /// The tables whose changes this subscription's terms serve by their own
    /// moves, empty for a filter naming none. A grant moved by a change to one
    /// of these tables is served incrementally by the term's membership move
    /// or seed reread (R27 decision 2), so the R7 resend is suppressed for
    /// exactly these tables.
    term_tables: std::sync::Arc<[String]>,
    /// The fence of the snapshot a resumed subscription was issued after, which
    /// decides whether a change below where catchup left its cursor was missed.
    fence: Option<Arc<ReadFence>>,
    /// The fence of the snapshot whose rows the client holds, set once the
    /// read's first page names one. A permission change it holds is already in
    /// those rows, so it sends no R7 resend.
    held: Option<Arc<ReadFence>>,
}

impl Route {
    /// The registration this route delivers for.
    fn owner(&self) -> RowOwner {
        (self.consumer_id, self.sub_id)
    }
}

/// The fixed bytes an outbound item counts beyond its variable payload, for its envelope and bookkeeping.
const OUTBOUND_ITEM_BYTES: u64 = 64;

/// `len` bytes as a budget count, saturating where `usize` is wider than `u64`.
fn len_bytes(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

/// The bytes a live patch counts against its connection's send budget, released when it is sent.
///
/// The label is the client's own and is copied into every patch, so it counts with the payload and the cursor.
fn budgeted_bytes(patch: &LivePatch) -> u64 {
    OUTBOUND_ITEM_BYTES
        .saturating_add(len_bytes(patch.sub_id.len()))
        .saturating_add(len_bytes(patch.cursor.len()))
        .saturating_add(len_bytes(patch.patchset_zstd.len()))
}

fn settled_bytes(_marker: &connetto_core::messages::WritesSettled) -> u64 {
    OUTBOUND_ITEM_BYTES
}

/// The bytes occupied by typed row values and their variable payloads.
fn aggregate_row_bytes(row: &[SqliteValue]) -> u64 {
    row.iter().fold(0_u64, |bytes, value| {
        bytes
            .saturating_add(len_bytes(std::mem::size_of::<SqliteValue>()))
            .saturating_add(match value {
                SqliteValue::Text(text) => len_bytes(text.len()),
                SqliteValue::Blob(blob) => len_bytes(blob.len()),
                SqliteValue::Null | SqliteValue::Integer(_) | SqliteValue::Real(_) => 0,
            })
    })
}

impl Outbound {
    /// The bytes this item counts against the connection's send budget while it waits.
    ///
    /// A close counts nothing, so it is never refused.
    fn budgeted(&self) -> u64 {
        match self {
            Self::Live { patch, marker, .. } => {
                budgeted_bytes(patch).saturating_add(marker.as_ref().map_or(0, settled_bytes))
            }
            Self::SnapshotLive { patch, .. } => budgeted_bytes(patch),
            Self::WritesSettled(marker) => settled_bytes(marker),
            Self::Aggregate { update, .. } => OUTBOUND_ITEM_BYTES
                .saturating_add(len_bytes(update.sub_id.len()))
                .saturating_add(match &update.change {
                    AggregateChange::Upsert { key, row } => {
                        len_bytes(key.len()).saturating_add(aggregate_row_bytes(row))
                    }
                    AggregateChange::Remove { key } => len_bytes(key.len()),
                    AggregateChange::Replace { rows } => rows.iter().fold(0_u64, |bytes, row| {
                        bytes
                            .saturating_add(len_bytes(std::mem::size_of::<Vec<SqliteValue>>()))
                            .saturating_add(aggregate_row_bytes(row))
                    }),
                }),
            Self::RefuseComputed { sub_id, detail, .. } => OUTBOUND_ITEM_BYTES
                .saturating_add(len_bytes(sub_id.len()))
                .saturating_add(len_bytes(detail.len())),
            Self::Fatal(_) | Self::Drop => 0,
            Self::RefreshShareLink(_) | Self::DurableChanged(_) => OUTBOUND_ITEM_BYTES,
            // Rare and of any shape, so it is measured by its encoding.
            Self::Control(msg) => OUTBOUND_ITEM_BYTES.saturating_add(
                connetto_core::codec::encode_control(msg).map_or(0, |frame| len_bytes(frame.len())),
            ),
            Self::Resnapshot { sub_id, .. }
            | Self::RulesSnapshot { sub_id, .. }
            | Self::Refuse { sub_id, .. }
            | Self::Rebootstrap { sub_id, .. } => {
                OUTBOUND_ITEM_BYTES.saturating_add(len_bytes(sub_id.len()))
            }
        }
    }

    /// The bytes released once the run loop has handled this item. A live patch is released later, when it leaves the credit queue for the socket.
    fn released_when_handled(&self) -> u64 {
        match self {
            Self::Live { .. }
            | Self::SnapshotLive { .. }
            | Self::WritesSettled(_)
            | Self::DurableChanged(_) => 0,
            other => other.budgeted(),
        }
    }
}

/// Send `reason` as a fatal frame on every channel in `live`, returning how many were told.
fn tell_all(live: &[OutboundTx], reason: &FatalErrorReason) -> usize {
    for tx in live {
        let _ = tx.send(Outbound::Fatal(FatalError::new(reason.clone())));
    }
    live.len()
}

/// The sending half of one connection's outbound channel, which admits every item against the connection's send budget.
#[derive(Clone)]
struct OutboundTx {
    tx: mpsc::UnboundedSender<Outbound>,
    queue: Arc<SendQueue>,
}

/// A connection's outbound channel, with `budget` bytes of room for queued items.
fn outbound_channel(budget: u64) -> (OutboundTx, mpsc::UnboundedReceiver<Outbound>) {
    let (tx, rx) = mpsc::unbounded_channel();
    (
        OutboundTx {
            tx,
            queue: Arc::new(SendQueue::new(budget)),
        },
        rx,
    )
}

impl OutboundTx {
    /// Queues `item` within the connection's send budget, and closes the connection the first time the budget overflows.
    ///
    /// Every item after the overflow is dropped, so the client never receives a frame past a gap and resumes from the last patch it applied. A close is always queued. Answers whether the session is still there to receive.
    #[must_use]
    fn send(&self, item: Outbound) -> bool {
        let bytes = item.budgeted();
        if bytes == 0 {
            return self.tx.send(item).is_ok();
        }
        match self.queue.admit(bytes) {
            Admission::Queued => self.tx.send(item).is_ok(),
            Admission::Overflowed => {
                tracing::warn!(
                    budget = self.queue.budget,
                    "a connection's queued outbound frames passed its send budget, closing it"
                );
                self.tx
                    .send(Outbound::Fatal(FatalError::new(
                        FatalErrorReason::SendQueueExceeded,
                    )))
                    .is_ok()
            }
            Admission::Dropped => !self.tx.is_closed(),
        }
    }
}

/// Route from an aggregate subscription (re-execution query or delta aggregate)
/// to its session's outbound channel.
#[derive(Clone)]
struct AggRoute {
    label: String,
    tx: OutboundTx,
}

/// A live connection in the session registry: the socket counter that owns
/// the entry, the outbound channel a close is delivered on, and who holds it.
struct LiveSession {
    connection_num: u64,
    tx: OutboundTx,
    user: Option<rosetta_uuid::Uuid>,
    links: BTreeSet<ShareLinkKey>,
}

/// One author's open provisional question on one connection (R77 decision 11):
/// the sequences that answered `Pending`, the row filters that wake it, and
/// the timer that re-reads it the moment its certificate lapses.
struct ProvisionalAuthor {
    /// The author's writer number, learned from its row once the stream or a
    /// read carries it.
    writer: Option<i64>,
    /// The open sequences by the ask that asked them, each ask answered by a
    /// push naming its own `request_id`.
    asks: BTreeMap<String, BTreeSet<u64>>,
    /// The author's row filters, one per registered internal consumer.
    consumers: Vec<(u64, SubscriptionId)>,
    /// The instant the author's certificate lapses (its expiry plus the
    /// tolerance), the deadline its timer sleeps to (R77 decision 11).
    deadline: Option<SystemTime>,
    /// The task sleeping to that deadline, aborted the moment the author
    /// closes so a lapsed certificate of a closed question pushes nothing
    /// (R77 decision 11).
    timer: Option<tokio::task::JoinHandle<()>>,
}

/// A connection's open provisional questions, every author's, with the
/// connection that owns them so a superseded end cannot drop the successor's.
struct ProvisionalSessionQ {
    connection_num: u64,
    /// The connection's outbound half, pushed on even after the handle is
    /// superseded, so a verdict answers the ask that asked.
    tx: OutboundTx,
    authors: BTreeMap<Vec<u8>, ProvisionalAuthor>,
    /// The connection's open sequences, every author's sum, the bound the
    /// asks hold against.
    open: usize,
}

/// What a completed handshake establishes for the run loop.
struct HandshakeOutcome {
    connection_num: u64,
    resume_expires_at: SystemTime,
    principal: Arc<Principal>,
    resume: Resume,
    /// What is left of the connection's wait on reconnect-log reads after the handshake's.
    resume_read_budget: Duration,
    /// The writer this connection writes as, resolved at the handshake for a
    /// number request and set by the `BindDevice` for a device one, absent
    /// before that bind.
    writer: Option<BoundWriter>,
    /// The challenge nonce of the round the handshake settled, the message a
    /// device key signs to bind its writer (R75).
    bind_nonce: [u8; 32],
    /// How many grants were refused, tallied for abuse once the run is
    /// registered so a crossing can close the connection it happened on.
    refused_grants: u32,
    /// The logging context, opened as soon as the run has a handle so that a
    /// refused grant is recorded inside it.
    span: tracing::Span,
    /// The sending half of the outbound channel, held by `SessionState`. Created here rather than in the run loop so the session is registered before the handshake ack leaves, since a revocation crossing that gap would otherwise find no session to close.
    outbound_tx: OutboundTx,
    /// The receiving half of the outbound channel, drained by the run loop.
    outbound_rx: mpsc::UnboundedReceiver<Outbound>,
    /// When each held share key dies, by its rendering.
    key_expiry: BTreeMap<ShareLinkKey, u64>,
    token_expiry: BTreeMap<ShareLinkKey, u64>,
    /// Where each subscription presented with its own cursor resumes, by label.
    resume_cursors: HashMap<String, Resume>,
    /// Known completed subject coverage for the resume cursor.
    cursor_subjects: Option<BTreeSet<ShareLinkKey>>,
    completed_memberships: BTreeSet<String>,
    /// The application schema major the connection declared at the handshake,
    /// the capture major of every entry the connection settles.
    schema_major: Option<Major>,
}

/// One item waiting on the outbound queue.
///
/// Whether a frame is rationed and whether it is ordered against the data are
/// two separate questions, and the queue answers both. [`Rows`](Self::Rows)
/// costs a credit, because flow control exists to bound bulk. `SnapshotEnd`
/// costs nothing but must still travel behind the rows it completes, so it
/// waits in line and leaves free.
///
/// The set is closed on purpose. A control frame that must **not** be held
/// behind data, a `Pong` above all, has no variant here and cannot be queued
/// by accident: it goes straight out through `send_control`.
enum Deliverable {
    /// A bulk frame. Costs one credit.
    Rows(BulkMessage),
    /// A live patch admitted against the connection's send budget, released once sent. Costs one credit.
    Budgeted(LivePatch),
    /// The frame closing a snapshot. Ordered, never charged.
    SnapshotComplete(SnapshotEnd),
    WritesSettled(connetto_core::messages::WritesSettled),
    /// A waking query's change, behind the rows that changed it.
    DurableChanged(connetto_core::messages::DurableChanged),
}

impl Deliverable {
    /// Whether sending this spends one of the client's delivery credits.
    const fn costs_credit(&self) -> bool {
        matches!(self, Self::Rows(_) | Self::Budgeted(_))
    }

    /// The subscription this frame belongs to.
    fn sub_id(&self) -> Option<&str> {
        match self {
            Self::Rows(BulkMessage::LivePatch(patch)) | Self::Budgeted(patch) => {
                Some(&patch.sub_id)
            }
            Self::Rows(BulkMessage::SnapshotPatch(patch)) => Some(&patch.sub_id),
            Self::Rows(BulkMessage::MutationPatch(_) | BulkMessage::CourierBody(_))
            | Self::WritesSettled(_)
            | Self::DurableChanged(_) => None,
            Self::SnapshotComplete(end) => Some(&end.sub_id),
        }
    }
}

/// One live row subscription, as the session has to remember it.
///
/// The request is kept because a resync re-reads the same set from the server
/// side: the client is told to discard what it holds and is handed a
/// replacement, so nothing asks it to describe the subscription again.
struct RowSub {
    reg: RowRegistration,
    sub: Subscribe,
    /// Bytes the first delivery carried, once it completed. The reference the
    /// growth warning is measured against (R58 decision 8).
    first_delivery: Option<u64>,
    /// Bytes delivered for this subscription over its whole life.
    delivered: u64,
    /// Whether the growth line has already been logged, so it fires once.
    warned: bool,
}

/// How far past its first delivery a standing request may grow before the
/// developer hears about it (R58 decision 8).
///
/// The live set stays the application's to bound, so this is a line in the log
/// and never a refusal.
const GROWTH_WARN_FACTOR: u64 = 100;

/// Log a refused read by name and produce the error the refusal path answers
/// with.
///
/// Every cause reaches the wire as the one fixed `SUBSCRIPTION_REFUSED`
/// detail (R38), so the cause exists for the structured log alone. A running
/// application cannot adapt to a read limit, by design: it is something a
/// developer meets in the log during development.
fn refuse_read(sub_id: &str, cause: &SubscribeRefusal) -> SessionError {
    tracing::warn!(sub_id = %sub_id, cause = %cause, "read refused");
    SessionError::ReadRefused(cause.to_string())
}

/// How many rows a page of a table averaging `width` bytes a row may carry
/// under a `budget` byte page.
///
/// An average, so a table whose row widths vary wildly still produces a page
/// well off the budget, and the planner approximates the width of a value
/// stored out of line. Never zero rows: a page cannot be smaller than one row,
/// which is why the ceiling on one row exists beside the budget.
fn page_rows(budget: u64, width: u32) -> u32 {
    let rows = budget / u64::from(width).max(1);
    u32::try_from(rows).unwrap_or(u32::MAX).max(1)
}

/// Count what one subscription has delivered, and say once when a standing
/// request has grown far past what its first delivery was allowed.
///
/// The live set stays the application's to bound (R58 decision 8): an
/// application that does not want a table on a device asks a narrower
/// question. This is so the developer hears it from connetto rather than from
/// a complaint about a slow device. `budget` floors the comparison, so a tiny
/// first delivery does not warn on its second frame.
fn note_delivered(state: &mut SessionState, label: &str, bytes: u64, budget: u64) {
    let Some(row) = state.subs.get_mut(label) else {
        return;
    };
    row.delivered = row.delivered.saturating_add(bytes);
    if row.warned {
        return;
    }
    let Some(first) = row.first_delivery else {
        return;
    };
    if row.delivered > first.max(budget).saturating_mul(GROWTH_WARN_FACTOR) {
        row.warned = true;
        tracing::warn!(
            sub_id = %label,
            delivered = row.delivered,
            first_delivery = first,
            "a standing subscription has delivered far more than its first delivery, so its live set keeps growing"
        );
    }
}

/// Decide whether a page may be delivered, refusing by name when it may not.
///
/// Two refusals, both of them policy the tier owns rather than mechanics the
/// read owns: a row above the ceiling, logged with the three numbers that say
/// whether the ceiling is set too low or the schema stores file-shaped data,
/// and a read that filled a page it cannot resume, which must never be
/// answered with its first rows.
fn admit_page(
    sub_id: &str,
    page: &SnapshotPage,
    max_rows: u32,
    average: u32,
    limits: ReadLimits,
) -> Result<(), SessionError> {
    if page.widest_row > limits.row_ceiling {
        return Err(refuse_read(
            sub_id,
            &SubscribeRefusal::WideRow {
                bytes: page.widest_row,
                ceiling: limits.row_ceiling,
                average,
            },
        ));
    }
    if page.filled && page.next.is_none() {
        return Err(refuse_read(
            sub_id,
            &SubscribeRefusal::Unpageable { cap: max_rows },
        ));
    }
    Ok(())
}

/// What starting or restarting one read needs.
///
/// A bundle rather than five parameters, because a restart passes the same
/// five back and a positional list of them invites getting one wrong.
struct ReadStart {
    /// The request, so a restart re-reads the same set.
    sub: Subscribe,
    /// The engine ids and the translated query.
    reg: RowRegistration,
    /// The caller's tier, which the read limits come from.
    tier: Tier,
    /// The reader-pool share the delivery holds (R39).
    permit: Option<ReaderPermit>,
    /// Whether this read is itself the one restart a failed page gets.
    restarted: bool,
}

/// One initial read still arriving in pages.
///
/// Held by the session rather than by the read, because the pages are paced by
/// the client's delivery credits and the only path that can read an
/// acknowledgement is the same one a read would block (R33). So a page is
/// taken when an acknowledgement arrives and the producer waits here in
/// between.
struct PagedRead {
    /// The client's own label for the subscription.
    label: String,
    /// The request, so a restart can re-read the same set.
    sub: Subscribe,
    /// The engine ids and the translated query the pages are read from.
    reg: RowRegistration,
    /// Where the next page resumes.
    after: PageKey,
    /// How many rows a page of this read may carry, derived from the tier's
    /// byte budget and the table's predicted average row width.
    max_rows: u32,
    /// The tier's read limits, carried so every page of one read is judged by
    /// the limits the read started under.
    limits: ReadLimits,
    /// The table's predicted average row width, kept for the log line a
    /// refused row produces.
    average_width: u32,
    /// The cursor the completing `SnapshotEnd` carries: the first page's, never
    /// a later one's, because resuming from the earliest position can only
    /// re-deliver changes the client already has.
    cursor: Cursor,
    /// Bytes this delivery has carried so far.
    delivered: u64,
    /// Whether this delivery is itself the one restart a failed page gets.
    restarted: bool,
    /// The caller's tier, so a restart is judged by the same limits.
    tier: Tier,
    /// The reader-pool share held for the whole delivery (R39), released when
    /// the last page lands and carried across a restart.
    permit: Option<ReaderPermit>,
}

/// Byte budget for a grouped fold's one-page seed read. Generous next to what
/// a within-budget grouped seed can produce (the engine's group limit times a
/// few numeric cells), so hitting it means the fold would demote anyway.
const GROUPED_SEED_PAGE_BYTES: usize = 4 * 1024 * 1024;

/// Mutable per-session state carried through the run loop.
/// A snapshot whose first page's fence missed transactions, owed their rows from the log.
struct MissedReplay {
    label: String,
    consumer_id: u64,
    fence: Arc<ReadFence>,
    /// The snapshot's own fenced cursor, which each replayed row carries, so resuming from it would replay them again.
    cursor: Cursor,
}

/// The writer a connection writes as, with the key its row is read again by.
struct BoundWriter {
    row: WriterRow,
    key: WriterKey,
}

/// How a bound writer's row is named when it is read again.
enum WriterKey {
    /// A device writer, by its key.
    Device(Vec<u8>),
    /// A number writer, by the secret it was issued under (R70 decision 22).
    Number(WriterSecret),
}

struct WriterSession {
    connection_num: u64,
    writer: connetto_core::messages::WriterRef,
}

struct SessionState {
    credits: u32,
    pending: VecDeque<Deliverable>,
    input: HeldInput,
    /// The session retains its sender until teardown.
    outbound_rx: mpsc::UnboundedReceiver<Outbound>,
    held_outbound: VecDeque<Outbound>,
    /// Row subscriptions by client label, each keeping the request that made it
    /// so the server can re-read the same set without asking the client again
    /// (R7).
    subs: HashMap<String, RowSub>,
    /// Reads still arriving in pages, oldest first, so several large
    /// subscriptions take turns rather than one finishing before the next
    /// starts.
    paging: VecDeque<PagedRead>,
    reader_reservation: ReaderReservation,
    /// Snapshots whose fence missed transactions the log may hold, replayed by the run loop before its next frame.
    missed: Vec<MissedReplay>,
    /// Computed subscriptions by client label, one engine id space for every
    /// tier.
    computed_subs: HashMap<String, ComputedSub>,
    outbound: OutboundTx,
    /// The caller, established at handshake and consulted per read and write.
    principal: Arc<Principal>,
    /// The `MutationHeader` awaiting its paired `MutationPatch`.
    pending_header: Option<MutationHeader>,
    /// The writer this connection writes as (R75), resolved at the handshake
    /// for a number request and set by the `BindDevice` for a device one,
    /// absent before that bind. Its row's `frontier` is the per-connection
    /// cache of the writer's durable frontier.
    writer: Option<BoundWriter>,
    /// The connetto-minted session id from the verified token.
    session_id: SessionId,
    connection_num: u64,
    resume_expires_at: SystemTime,
    foreground: bool,
    foreground_mark: uuid::Uuid,
    presence_renewal: Option<tokio::time::Instant>,
    /// The challenge nonce of the round the handshake settled, the message a
    /// device key signs to bind its writer (R75).
    bind_nonce: [u8; 32],
    /// The sequence this connection answered `Indeterminate` that stands
    /// unsettled, so the writes past it are answered the same way rather than
    /// closed, the client resends them while a new one is in flight.
    indeterminate: Option<u64>,
    /// The sequences this connection deferred, each holding the deadline its
    /// deferral named. A write past the frontier that stands behind one waits
    /// behind it rather than closing as a gap.
    deferred: BTreeMap<u64, u64>,
    /// Where a re-declared subscription absent from `resume_cursors` resumes.
    resume: Resume,
    /// Where each subscription presented with its own cursor resumes, by label.
    resume_cursors: HashMap<String, Resume>,
    /// What is left of the connection's wait on reconnect-log reads, which every catchup draws from.
    resume_read_budget: Duration,
    /// Known completed subject coverage, absent while unknown or unfinished.
    cursor_subjects: Option<BTreeSet<ShareLinkKey>>,
    completed_memberships: BTreeSet<String>,
    /// The application schema major the connection declared at the handshake,
    /// the capture major of every entry the connection settles.
    schema_major: Option<Major>,
    /// When each held share key dies, in Unix seconds by the key's rendering,
    /// which the run loop sleeps until (R95).
    key_expiry: BTreeMap<ShareLinkKey, u64>,
    token_expiry: BTreeMap<ShareLinkKey, u64>,
    /// Set when a per-connection abuse threshold crossed, so the run loop ends
    /// after the frame that crossed it. A caller with no identity has no name
    /// to ban, so closing the socket is the whole outcome.
    closing: bool,
    /// The enrolment nonce this session was last handed, spent by its next enrolment request.
    enrol_challenge: Option<crate::device_cert::PendingChallenge>,
    /// The courier range open on this connection, one at a time (R78
    /// decision 30).
    courier: Option<CourierRun>,
    /// The courier notice frames this connection was sent, by frame id, each
    /// holding the notice rows the frame carried, so its ack deletes exactly
    /// those (R78 decision 39).
    notices: HashMap<String, Vec<i64>>,
    /// The mailbox of the connection's durable worker, started by its first durable call (R101).
    durable_calls: Option<mpsc::Sender<waking::DurableCall>>,
}

/// One computed subscription, as a key change has to find it again.
struct ComputedSub {
    /// The engine subscription id.
    id: SubscriptionId,
    /// The request, so a key change can register the same query again.
    sub: Subscribe,
    /// Whether its answer depends on the caller's subject set.
    rebinds: bool,
}

/// How many log records a catch-up walk reads at once.
const CATCHUP_PAGE: usize = 1_000;

/// How many records a catch-up walk matches per hold of the materializer lock, so live dispatch waits at most one chunk behind it.
const CATCHUP_MATCH_CHUNK: usize = 64;

/// One resuming row subscription, waiting for the catch-up walk that serves it.
struct Enrollment {
    consumer_id: u64,
    /// The client's label, which every replayed patch carries.
    label: String,
    /// The position the subscription resumes after.
    from: PgCommitPosition,
    /// How much of what the fenced snapshot missed below `from` was already sent.
    missed: MissedSent,
    /// The fence of the snapshot that issued the cursor, when one did.
    fence: Option<Arc<ReadFence>>,
    /// The log's position just after the route stood, past which the live path delivers.
    ceiling: Option<PgCommitPosition>,
    principal: Arc<Principal>,
    /// The connection's send budget, which every replayed patch is counted against before it is sent to `deliveries`.
    queue: Arc<SendQueue>,
    /// Where this subscription's deliveries go, drained by its own session under credits.
    deliveries: mpsc::UnboundedSender<WaveMsg>,
}

/// How much of the records its fenced snapshot missed a subscription has been sent.
#[derive(Clone, Copy)]
enum MissedSent {
    /// None of them.
    None,
    /// Every one at or below this position.
    Through(PgCommitPosition),
    /// All of them.
    All,
}

impl MissedSent {
    /// Whether the missed record at `position` is still to be sent.
    fn owes(self, position: PgCommitPosition) -> bool {
        match self {
            Self::None => true,
            Self::Through(sent) => position > sent,
            Self::All => false,
        }
    }
}

/// What a catch-up walk sends one subscription.
enum WaveMsg {
    /// A record to deliver, already counted against the connection's send budget.
    Patch {
        position: PgCommitPosition,
        patch: LivePatch,
    },
    /// Authorization paused while a record was judged.
    Paused(PauseCause),
    /// It answered again.
    Resumed,
    /// The send budget had no room for the next record, so the subscription left the walk and enrolls again from here once its queue drains.
    Detached {
        from: PgCommitPosition,
        missed: MissedSent,
    },
    /// The walk is over for this subscription.
    End(WaveEnd),
}

/// How a catch-up walk ended for one subscription.
enum WaveEnd {
    /// Every record it missed was sent.
    Done,
    /// The subscription has to be replaced instead.
    Resync(FullResyncReason),
    /// The walk met a marker record whose verdict would have sent bytes, so the
    /// subscription is refused like a live delivery of that event.
    Refused,
    /// The walk failed for it, ending its session.
    Failed(SessionError),
}

enum CatchupWait<R> {
    Ready(R),
    Closed(Option<FatalError>),
}

/// How one walk's deliveries to a subscription stopped.
enum Drained {
    /// The walk is over for it.
    End(WaveEnd),
    /// It left the walk for want of room and enrolls again from here.
    Detached {
        from: PgCommitPosition,
        missed: MissedSent,
    },
}

/// Serializes catch-up waves independently of their member sessions.
struct CatchupWalker {
    state: parking_lot::Mutex<WalkerState>,
    changed: Notify,
}

struct WalkerState {
    walking: bool,
    waiting: Vec<Enrollment>,
}

impl CatchupWalker {
    fn new() -> Self {
        Self {
            state: parking_lot::Mutex::new(WalkerState {
                walking: false,
                waiting: Vec::new(),
            }),
            changed: Notify::new(),
        }
    }

    fn enroll(&self, enrollment: Enrollment) -> Option<Vec<Enrollment>> {
        let mut state = self.state.lock();
        state.waiting.push(enrollment);
        if state.walking {
            return None;
        }
        state.walking = true;
        Some(std::mem::take(&mut state.waiting))
    }
}

/// Releases pending members if their worker unwinds or is canceled.
struct CatchupGuard {
    walker: Arc<CatchupWalker>,
    held: bool,
}

impl CatchupGuard {
    fn next_wave(&mut self) -> Option<Vec<Enrollment>> {
        let mut state = self.walker.state.lock();
        state
            .waiting
            .retain(|member| !member.deliveries.is_closed());
        if state.waiting.is_empty() {
            state.walking = false;
            self.held = false;
            None
        } else {
            Some(std::mem::take(&mut state.waiting))
        }
    }
}

impl Drop for CatchupGuard {
    fn drop(&mut self) {
        if self.held {
            let mut state = self.walker.state.lock();
            state.waiting.clear();
            state.walking = false;
        }
    }
}

/// Wakes the worker when this session stops receiving catch-up deliveries.
struct CatchupReceiver {
    received: mpsc::UnboundedReceiver<WaveMsg>,
    walker: Arc<CatchupWalker>,
}

impl Drop for CatchupReceiver {
    fn drop(&mut self) {
        self.received.close();
        self.walker.changed.notify_one();
    }
}

/// One member of the wave being walked.
struct Member {
    enrollment: Enrollment,
    active: bool,
    /// Whether this wave has sent the member a record yet.
    sent: bool,
}

/// What a member that finds no room for a record has already been sent of the part of the walk the record belongs to.
#[derive(Clone, Copy)]
enum Before {
    /// Every missed record before this one, when there was one.
    Missed(Option<PgCommitPosition>),
    /// Every record of the gap up to this position.
    Gap(PgCommitPosition),
}

impl Member {
    fn new(enrollment: Enrollment) -> Self {
        Self {
            enrollment,
            active: true,
            sent: false,
        }
    }

    fn is_open(&self) -> bool {
        self.active && !self.enrollment.deliveries.is_closed()
    }

    /// Whether the record at `position` is one this member missed and has not seen.
    fn wants(&self, position: PgCommitPosition) -> bool {
        let enrollment = &self.enrollment;
        self.is_open()
            && position > enrollment.from
            && enrollment
                .ceiling
                .is_some_and(|ceiling| position <= ceiling)
            && enrollment
                .fence
                .as_ref()
                .is_none_or(|fence| fence.seen(position) != Seen::Held)
    }

    /// Whether the record at `position` is one this member's snapshot missed below its cursor and it has not been sent.
    fn wants_missed(&self, position: PgCommitPosition) -> bool {
        let enrollment = &self.enrollment;
        self.is_open()
            && position <= enrollment.from
            && enrollment.missed.owes(position)
            && enrollment
                .ceiling
                .is_some_and(|ceiling| position <= ceiling)
            && enrollment
                .fence
                .as_ref()
                .is_some_and(|fence| fence.seen(position) == Seen::Missed)
    }

    /// Whether this member's walk still owes it records its snapshot missed.
    fn owes_missed(&self) -> bool {
        self.is_open() && !matches!(self.enrollment.missed, MissedSent::All)
    }

    /// Send `msg`, and stop serving a member whose session is gone.
    fn send(&mut self, msg: WaveMsg) {
        if self.active && self.enrollment.deliveries.send(msg).is_err() {
            self.active = false;
        }
    }

    /// Send the record at `position`, stamped as `cursor`, with `payload` when the connection's send budget has room for it, and otherwise take the member out of the wave, telling its session where to enroll again.
    fn offer(
        &mut self,
        position: PgCommitPosition,
        cursor: Vec<u8>,
        payload: Vec<u8>,
        before: Before,
    ) {
        if !self.active {
            return;
        }
        let enrollment = &self.enrollment;
        let patch = LivePatch::new(enrollment.label.clone(), Cursor::new(cursor), payload);
        if enrollment
            .queue
            .reserve_replay(budgeted_bytes(&patch), !self.sent)
        {
            self.sent = true;
            self.send(WaveMsg::Patch { position, patch });
            return;
        }
        let (from, missed) = match before {
            Before::Missed(before) => (
                enrollment.from,
                match (enrollment.missed, before) {
                    (MissedSent::Through(sent), Some(before)) => {
                        MissedSent::Through(sent.max(before))
                    }
                    (MissedSent::None, Some(before)) => MissedSent::Through(before),
                    (missed, _) => missed,
                },
            ),
            Before::Gap(before) => (enrollment.from.max(before), MissedSent::All),
        };
        let _ = enrollment
            .deliveries
            .send(WaveMsg::Detached { from, missed });
        self.active = false;
    }

    /// End the walk for this member, so its session goes on without waiting for the rest of the wave.
    fn end(&mut self, outcome: WaveEnd) {
        if self.active {
            let _ = self.enrollment.deliveries.send(WaveMsg::End(outcome));
            self.active = false;
        }
    }
}

/// A catch-up walk that failed for every member still served, each already told why.
struct WaveFailed;

/// End the walk with `err` for every member still served.
fn fail_wave(members: &mut [Member], err: &SessionError) -> WaveFailed {
    for member in members.iter_mut() {
        // Each member's session ends with its own copy, keeping the variants a caller tells apart.
        let own = match err {
            SessionError::Oplog(detail) => SessionError::Oplog(detail.clone()),
            SessionError::ChangeStreamUnusable(table) => {
                SessionError::ChangeStreamUnusable(table.clone())
            }
            other => SessionError::CatchupFailed(other.to_string()),
        };
        member.end(WaveEnd::Failed(own));
    }
    WaveFailed
}

/// One record's patch narrowed to the columns a client copy shows, or why
/// folding it failed.
type NarrowedPatch = Result<Vec<u8>, String>;

/// The patch of one record for each member whose client copy shows only some
/// columns of the record's table, by member index.
type Narrowed = HashMap<usize, NarrowedPatch>;

/// The patch of `event` for each member of `reached` that keeps the row and
/// whose client copy shows only some columns of its table, folded once per
/// distinct set of columns (R108 decisions P2 and P7). A delete carries only
/// the key and a departing member receives the departure notice, so neither
/// needs one.
fn narrowed_for<C: ReadConnector>(
    materializer: &Materializer<RuntimeWritableCatalog, C>,
    event: &PgChangeEvent,
    members: &[Member],
    reached: &[(usize, bool)],
) -> Narrowed {
    let mut narrowed = Narrowed::new();
    if event.kind() == EventKind::Delete {
        return narrowed;
    }
    let mut built: Vec<(Arc<[ColumnId]>, NarrowedPatch)> = Vec::new();
    for &(at, departing) in reached {
        if departing {
            continue;
        }
        let Some(shown) = materializer.shown_to(event, members[at].enrollment.consumer_id) else {
            continue;
        };
        let bytes = if let Some((_, bytes)) = built.iter().find(|(columns, _)| columns == shown) {
            bytes.clone()
        } else {
            let bytes = materializer
                .narrowed_patch(event, shown)
                .map_err(|err| err.to_string());
            built.push((Arc::clone(shown), bytes.clone()));
            bytes
        };
        narrowed.insert(at, bytes);
    }
    narrowed
}

/// Fronts a shared [`Materializer`], routes CDC output to sessions, and runs the
/// write path against a visibility policy, the Postgres write target, and a
/// re-execution connector for aggregate subscriptions.
pub struct SessionManager<Snap, Auth, D, C = NoConnector, O = InMemoryOplog, S = NoSigner>
where
    Snap: SnapshotSource,
    Auth: PolicyReach<Watcher = Watcher, Version = Pg18>,
    C: ReadConnector,
    O: Oplog,
    D: ConnettoSchema,
    S: ContentTicketSigner,
{
    materializer: Arc<Mutex<Materializer<RuntimeWritableCatalog, C>>>,
    /// The served catalog, shared with the materializer.
    /// The visibility question holds a row view across an await, so it cannot
    /// borrow one through the materializer's mutex.
    catalog: Arc<PgDieselDatabase>,
    /// Every catalog table's columns, shared with the materializer, which the
    /// session's own reads project without the materializer's mutex.
    shapes: Arc<CatalogShapes>,
    routes: Mutex<HashMap<u64, Route>>,
    /// Held across one event's dispatch and fan-out, and by a session swapping
    /// its share keys, so no patch filtered under the old keys is queued behind
    /// the swap's resends (R95).
    dispatch_gate: Mutex<()>,
    /// Computed-subscription routes keyed by the engine subscription id, one
    /// id space for every tier since the subql bump to `4a500ee`.
    computed_routes: Mutex<HashMap<SubscriptionId, AggRoute>>,
    /// Live connections keyed by the durable session handle, for revocation
    /// and supersession. The per-subscription route map cannot serve either,
    /// because a session with no subscriptions has no route.
    sessions: Mutex<HashMap<SessionId, LiveSession>>,
    /// The open provisional questions per connection, answered by a push the
    /// moment a sequence settles (R77 decision 11).
    provisional_questions: Mutex<HashMap<SessionId, ProvisionalSessionQ>>,
    /// The internal row filters those questions watch, the consumer id to the
    /// connection and author key that owns it.
    provisional_consumers: Mutex<HashMap<u64, (SessionId, Vec<u8>)>>,
    courier_audit: Mutex<AuditState>,
    snapshot_source: Snap,
    auth: Auth,
    /// Checks the grants a handshake presents and signs the resume credential
    /// it hands back. A runtime trait object so a deployment configures
    /// identity without changing the manager's type. Required at construction
    /// with no default, because the deleted trusting default was itself the
    /// spoofing hole (R2).
    authority: Arc<dyn HandshakeAuthority>,
    connector: C,
    oplog: O,
    target: PgWriteTarget<D>,
    next_session: AtomicU64,
    next_consumer: AtomicU64,
    /// The one catch-up walk every resuming row subscription shares.
    catchup: Arc<CatchupWalker>,
    config: SessionConfig,
    /// Every counter connetto keeps about a caller, shared with the auth
    /// service so the four abuse signals are defined once each.
    guard: Arc<RequestGuard>,
    /// The owner pool's push bindings, present only when push is on.
    push: Option<Arc<dyn crate::push::PushStore>>,
    /// Backoff for the authorization-service unreachable path on the change
    /// pipeline. When `may_see` or `may_write` returns an error, the ingest
    /// loop retries the same event using this schedule before moving on.
    auth_retry: RetryPolicy,
    /// Backoff for the re-execution read paths: the one retry of the
    /// unknown class and the in-place retry of the transient class.
    read_retry: RetryPolicy,
    watchers: WatcherContext,
    rules: Option<Arc<dyn crate::rules::RulesFollower>>,
    rules_follow: Mutex<()>,
    rules_closing: tokio::sync::Notify,
    /// Reads the rows a membership move-out withdraws, on the privileged pool
    /// (R27 decision 6): when a membership ends, the policy that made those
    /// rows visible is exactly what ended, so a read as the caller comes back
    /// empty precisely when there is something to withdraw.
    ///
    /// Optional like the upkeep. Without one, a move-out escalates to the R7
    /// replace instead of withdrawing incrementally.
    withdrawal_source: OnceLock<Snap>,
    /// Issues device certificates (R74). Without one, every enrolment is
    /// refused as [`EnrolRefusal::IssuerUnavailable`].
    device_enrolment: OnceLock<Arc<crate::device_cert::DeviceEnrolment<D>>>,
    /// The durable engine of the Postgres change log (R101), absent for an in-memory one. Locked before the materializer, never while holding it.
    durable: OnceLock<Mutex<crate::durable::DurableHost>>,
    /// Wakes the owners of changed waking queries (R101), absent with push off.
    wakes: OnceLock<Arc<crate::push::WakeTrigger>>,
    /// The capture aligned with the feed in flight, a waking-query registration or an RLS policy follow (R101). Locked before the durable host.
    in_flight: Mutex<Option<crate::registration::InFlight>>,
    /// Held by the registration in flight until its deferred commits folded, so a second one waits for it.
    registration_turn: Arc<Mutex<()>>,
    /// Wakes the ingest loop when a registration arms or its capture ends.
    registration_wake: Arc<Notify>,
    /// Numbers registration requests, so each reply names the request it answers.
    registration_requests: AtomicU64,
    /// The deployment's content ticket signer, called after a successful
    /// visibility check to mint a signed URL the caller may use at the file
    /// server. Generic rather than boxed so a deployment wires it at compile
    /// time without a vtable allocation on the hot ticket path.
    signer: S,
    /// The timeline history last read, `None` before the first read and treated as never promoted.
    history: parking_lot::RwLock<Option<TimelineHistory>>,
    /// Where a reconnect of the change feed resumes, the last row or commit the ingest finished handling.
    resume: ResumePoint,
    ingested_commits: OnceLock<tokio::sync::broadcast::Sender<PgCommit>>,
    /// The last commit the ingest acknowledged, the cursor of a move no event caused.
    last_commit: parking_lot::Mutex<Option<PgCommitPosition>>,
    /// The ingest loop's unfinished event, kept across pause retries and stream reconnects so no stage runs twice.
    held: Mutex<Option<EventProgress>>,
    /// Run loops that have started and not yet ended, which the shutdown
    /// grace counts because the registry drains at the moment of the close.
    open_sessions: Arc<AtomicUsize>,
    /// Set once the manager has been told to go away, so a handshake that
    /// completes during the shutdown is told the shutdown rather than
    /// registering into the drained registry.
    shutting_down: AtomicBool,
    /// The bot registry that settles a `RegisterBot` on the owner pool (R91),
    /// or `None` when the deployment wired no registry, in which case every
    /// registration fails closed and is refused without saying why.
    bot_registry: Option<PgBotRegistry<D::Bots>>,
    /// The live connection bound to each writer and session handle.
    writer_sessions: Mutex<HashMap<i64, HashMap<SessionId, WriterSession>>>,
    pending_writes: crate::write_target::PendingWrites,
    /// The tables this process refused, the materializer's own set, so the
    /// ingest loop's gate reads it without the materializer lock.
    refused: RefusedSet,
}

/// Keeps the open-run-loop count right while one `serve` is in flight.
///
/// The increment happens before the handshake, so a handshake that is still
/// in flight counts, and the drop decrements on every exit of the `serve` it
/// guards, panic included.
struct OpenSessionTally {
    open: Arc<AtomicUsize>,
}

impl OpenSessionTally {
    /// Count one more open run loop.
    fn start(open: Arc<AtomicUsize>) -> Self {
        open.fetch_add(1, Ordering::Relaxed);
        Self { open }
    }
}

impl Drop for OpenSessionTally {
    fn drop(&mut self) {
        self.open.fetch_sub(1, Ordering::Relaxed);
    }
}

/// End the connection for a courier frame no conforming client sends (R78
/// decision 29), telling the client why.
///
/// # Errors
///
/// Always [`SessionError::Protocol`], which ends the connection.
async fn courier_violation<T: Transport>(
    transport: &mut T,
    violation: &CourierViolation,
) -> Result<(), SessionError> {
    let detail = violation.to_string();
    let _ = transport
        .send_control(ControlMessage::FatalError(FatalError::new(
            FatalErrorReason::ProtocolViolation {
                detail: detail.clone(),
            },
        )))
        .await;
    Err(SessionError::Protocol(detail))
}

/// Send a finished courier range's one answer.
///
/// # Errors
///
/// [`SessionError`] when the transport fails.
async fn answer_courier<T: Transport>(
    transport: &mut T,
    run: CourierRun,
) -> Result<(), SessionError> {
    let (request_id, outcome) = run.finish();
    transport
        .send_control(ControlMessage::CourierAnswer(CourierAnswer {
            request_id,
            outcome,
        }))
        .await
        .map_err(transport_err)
}

/// The sunset's seconds since the Unix epoch, which the wire carries (R107).
fn sunset_secs(sunset: time::OffsetDateTime) -> u64 {
    u64::try_from(sunset.unix_timestamp()).expect("a configured sunset is after the Unix epoch")
}

/// How often the sunset watch reads the wall clock (R107), the periodic
/// server sweep of chapter 21, so a slow tick's missed pass is delayed and
/// enforcement precision is bounded by the cadence.
const SUNSET_WATCH_CADENCE: Duration = Duration::from_secs(1);

/// The watch that closes every live connection once the major's sunset is
/// reached (R107), paced on a monotonic interval and checked against the
/// wall clock, the deadline a wall instant the operator wrote.
///
/// The weak handle ends the task within one cadence of the manager dropping,
/// so a dropped manager leaks no watch.
async fn sunset_watch<Snap, Auth, D, C, O, S>(
    manager: Weak<SessionManager<Snap, Auth, D, C, O, S>>,
    sunset: time::OffsetDateTime,
) where
    Snap: SnapshotSource,
    Auth: PolicyReach<Watcher = Watcher, Version = Pg18>,
    Auth::Error: core::fmt::Display + FailedAuthorization,
    C: ReadConnector,
    C::Error: FailedRead,
    O: Oplog,
    D: ConnettoSchema,
    S: ContentTicketSigner,
    SessionManager<Snap, Auth, D, C, O, S>: Send + Sync + 'static,
{
    let mut ticker = tokio::time::interval(SUNSET_WATCH_CADENCE);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        let Some(manager) = manager.upgrade() else {
            break;
        };
        if time::OffsetDateTime::now_utc() >= sunset {
            manager.close_at_sunset().await;
            break;
        }
    }
}

/// The single assembly every manager construction goes through, which
/// `ManagerBuilder` owns.
#[expect(
    clippy::too_many_arguments,
    reason = "every collaborator the manager owns is named here and a config struct would move the same arity behind another type"
)]
/// `Snap`, `Auth`, `C`, `O` and `S` outlive the task the sunset watch joins
/// (R107), which holds the manager's weak handle until the manager drops.
pub(crate) fn assemble_manager<Snap, Auth, C, O, D, S>(
    materializer: Materializer<RuntimeWritableCatalog, C>,
    snapshot_source: Snap,
    auth: Auth,
    authority: Arc<dyn HandshakeAuthority>,
    connector: C,
    oplog: O,
    target: PgWriteTarget<D>,
    guard: Arc<RequestGuard>,
    config: SessionConfig,
    watchers: WatcherContext,
    rules: Option<Arc<dyn crate::rules::RulesFollower>>,
    signer: S,
    withdrawal_source: Option<Snap>,
    bot_registry: Option<PgBotRegistry<D::Bots>>,
    push: Option<Arc<dyn crate::push::PushStore>>,
) -> Arc<SessionManager<Snap, Auth, D, C, O, S>>
where
    Snap: SnapshotSource + 'static,
    Auth: PolicyReach<Watcher = Watcher, Version = Pg18> + 'static,
    Auth::Error: core::fmt::Display + FailedAuthorization,
    C: ReadConnector + 'static,
    C::Error: FailedRead,
    O: Oplog + 'static,
    D: ConnettoSchema,
    S: ContentTicketSigner + 'static,
    // The sunset watch spawns on the manager's weak handle, which the
    // runtime shares across threads (R107).
    SessionManager<Snap, Auth, D, C, O, S>: Send + Sync,
{
    let sunset = config.sunset;
    let has_major = config.schema_major.is_some();
    let push = push.filter(|_| config.presence_lease.is_some());
    let manager = Arc::new(SessionManager {
        catalog: Arc::clone(materializer.catalog()),
        refused: materializer.refused().clone(),
        shapes: Arc::clone(materializer.shapes()),
        materializer: Arc::new(Mutex::new(materializer)),
        routes: Mutex::new(HashMap::new()),
        dispatch_gate: Mutex::new(()),
        computed_routes: Mutex::new(HashMap::new()),
        sessions: Mutex::new(HashMap::new()),
        provisional_questions: Mutex::new(HashMap::new()),
        provisional_consumers: Mutex::new(HashMap::new()),
        courier_audit: Mutex::new(AuditState::default()),
        snapshot_source,
        auth,
        authority,
        connector,
        oplog,
        target,
        next_session: AtomicU64::new(1),
        next_consumer: AtomicU64::new(1),
        catchup: Arc::new(CatchupWalker::new()),
        config,
        guard,
        push,
        auth_retry: RetryPolicy::new(),
        read_retry: RetryPolicy::new(),
        watchers,
        rules,
        rules_follow: Mutex::new(()),
        rules_closing: tokio::sync::Notify::new(),
        withdrawal_source: withdrawal_source.map(OnceLock::from).unwrap_or_default(),
        device_enrolment: OnceLock::new(),
        durable: OnceLock::new(),
        wakes: OnceLock::new(),
        in_flight: Mutex::new(None),
        registration_turn: Arc::new(Mutex::new(())),
        registration_wake: Arc::new(Notify::new()),
        registration_requests: AtomicU64::new(0),
        signer,
        history: parking_lot::RwLock::new(None),
        resume: ResumePoint::default(),
        ingested_commits: OnceLock::new(),
        last_commit: parking_lot::Mutex::new(None),
        held: Mutex::new(None),
        open_sessions: Arc::new(AtomicUsize::new(0)),
        shutting_down: AtomicBool::new(false),
        bot_registry,
        writer_sessions: Mutex::new(HashMap::new()),
        pending_writes: crate::write_target::PendingWrites::default(),
    });
    // The sunset watch is the only standing background task; it stands only
    // when a sunset is configured (R107). The provisional certificate
    // expiries arm their own timer per open author at ask time (R77
    // decision 11).
    if let Some(sunset) = sunset
        && has_major
    {
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                handle.spawn(sunset_watch(Arc::downgrade(&manager), sunset));
            }
            Err(_) => {
                tracing::warn!(
                    "the sunset is set, but there is no runtime to watch it, so it is not enforced"
                );
            }
        }
    }
    manager
}

/// The verdict a device bind settles. `Writer` answers the connection,
/// `Revoked` closes it with `DeviceRevoked`, the way a connected device
/// learns of its revocation.
#[derive(Debug)]
enum BindVerdict {
    Writer(WriterOutcome),
    Revoked,
}

impl<Snap, Auth, C, O, D, S> SessionManager<Snap, Auth, D, C, O, S>
where
    // Tasks spawned on the manager's handle need it `'static` (R77 decision 11).
    Snap: SnapshotSource + 'static,
    Auth: PolicyReach<Watcher = Watcher, Version = Pg18> + 'static,
    Auth::Error: core::fmt::Display + FailedAuthorization,
    C: ReadConnector + 'static,
    C::Error: FailedRead,
    O: Oplog + 'static,
    D: ConnettoSchema,
    S: ContentTicketSigner + 'static,
{
    /// Read move-out withdrawals on the privileged pool (R27 decision 6).
    ///
    /// Set once, after construction, like the store upkeep. The source's pool
    /// is what makes it privileged: the caller binding is inert where
    /// row-level security does not apply, and nothing read through it is sent
    /// as data, only denied keys as indirect deletes.
    ///
    /// # Errors
    ///
    /// The source handed over, when one is already installed.
    pub fn install_withdrawal_source(&self, source: Snap) -> Result<(), Snap> {
        self.withdrawal_source.set(source)
    }

    /// Enrol devices through `enrolment` (R74), set once after construction.
    ///
    /// # Errors
    ///
    /// The enrolment handed over, when one is already installed.
    pub fn install_device_enrolment(
        &self,
        enrolment: Arc<crate::device_cert::DeviceEnrolment<D>>,
    ) -> Result<(), Arc<crate::device_cert::DeviceEnrolment<D>>> {
        self.device_enrolment.set(enrolment)
    }

    /// Host the durable engine through `host` (R101), set once after construction.
    ///
    /// # Errors
    ///
    /// The host handed over, when one is already installed.
    pub fn install_durable(
        &self,
        host: crate::durable::DurableHost,
    ) -> Result<(), Box<crate::durable::DurableHost>> {
        self.durable
            .set(Mutex::new(host))
            .map_err(|refused| Box::new(refused.into_inner()))
    }

    /// What translates a stored waking query as this manager's subscriptions are.
    pub(crate) fn translator(&self) -> Arc<dyn crate::push::Translate> {
        Arc::clone(&self.materializer) as Arc<dyn crate::push::Translate>
    }

    /// Wake the owners of changed waking queries through `wakes` (R101), set once after construction.
    pub(crate) fn install_wakes(&self, wakes: Arc<crate::push::WakeTrigger>) {
        let _ = self.wakes.set(wakes);
    }

    /// Drop every wake still gathering and start no other.
    pub(crate) fn close_wakes(&self) {
        if let Some(wakes) = self.wakes.get() {
            wakes.close();
        }
    }

    /// Settle the durable engine against the change log's commit row for the feed of cluster `system`, after the resume settled and the access rules were followed (R101).
    ///
    /// # Errors
    ///
    /// [`SessionError::Durable`] when the engine cannot be settled, and [`SessionError::Oplog`] when the commit row cannot be read.
    pub async fn settle_durable(&self, system: u64) -> Result<(), SessionError> {
        let Some(durable) = self.durable.get() else {
            return Ok(());
        };
        let at = self
            .oplog
            .last_commit()
            .await
            .map_err(oplog_err)?
            .ok_or(crate::durable::DurableHostError::Store(
                crate::durable::DurableStoreError::NoCommit,
            ))?
            .position();
        let compiler = Box::new(self.materializer.lock().await.durable_compiler());
        let (settled, retired) = {
            let mut host = durable.lock().await;
            let settled = host.settle(system, at, move || *compiler).await?;
            (settled, host.take_retired())
        };
        tracing::info!(?settled, "settled the durable engine");
        waking::tell_retired(&self.sessions, retired).await;
        if let Some(wakes) = self.wakes.get() {
            wakes.scan();
        }
        Ok(())
    }

    /// Acknowledge the unread evidence of the waking query `instance` through `through` for its owner `caller` (R101).
    ///
    /// # Errors
    ///
    /// [`DurableCallError`](crate::durable::DurableCallError) when no durable engine is hosted, `caller` may not act on the instance, `through` lies past the engine, or the store fails.
    pub async fn acknowledge_durable(
        &self,
        caller: SessionId,
        instance: u64,
        through: PgCommitPosition,
    ) -> Result<(), crate::durable::DurableCallError> {
        let durable = self
            .durable
            .get()
            .ok_or(crate::durable::DurableCallError::Unhosted)?;
        durable
            .lock()
            .await
            .acknowledge(caller, instance, through, || async move {
                self.materializer.lock().await.durable_compiler()
            })
            .await
    }

    /// Register the waking query `spec` for `owner` as `declaration`, admitting it at the durable engine's boundary through a capture aligned with the change feed, and answer its instance id (R101).
    ///
    /// A registration waits for the one in flight, and every wait ends at the host's capture deadline, counted from this call.
    ///
    /// # Errors
    ///
    /// [`DurableCallError`](crate::durable::DurableCallError) when no durable engine is hosted, `owner` is no longer live, the engine refuses `spec`, the capture fails, the deadline passes, another engine published first, or the store fails. [`Unanswered`](crate::durable::DurableCallError::Unanswered) leaves the outcome unknown.
    pub async fn register_durable(
        &self,
        owner: SessionId,
        declaration: crate::durable::Declaration,
        spec: subql::SubscriptionRequest<subql::DefaultIds, Pg18>,
    ) -> Result<u64, crate::durable::DurableCallError> {
        use crate::durable::DurableCallError;
        let durable = self.durable.get().ok_or(DurableCallError::Unhosted)?;
        let deadline = tokio::time::Instant::now() + durable.lock().await.capture_deadline();
        let turn =
            tokio::time::timeout_at(deadline, Arc::clone(&self.registration_turn).lock_owned())
                .await
                .map_err(|_| DurableCallError::TimedOut)?;
        let (tables, generation, floor) = {
            let host = durable.lock().await;
            if !host.live(owner).await? {
                return Err(DurableCallError::Expired);
            }
            let tables = host.dependencies(&spec)?;
            (tables, host.generation(), host.wal_insert_position().await?)
        };
        let catalog = Arc::clone(&self.catalog);
        let names =
            crate::durable::capture_names(&catalog, &tables).map_err(DurableCallError::Capture)?;
        let read = tables
            .iter()
            .filter_map(|table| subql::catalog_helpers::table_name::<Pg18>(&catalog, *table))
            .collect();
        let request = self.registration_requests.fetch_add(1, Ordering::Relaxed);
        let requested = crate::registration::Phase::Requested {
            catalog,
            tables,
            names,
        };
        let registrant = crate::durable::Registrant {
            owner,
            declaration,
            tables: read,
        };
        let (registration, answer) = crate::registration::InFlight::admission(
            request, registrant, spec, requested, generation, floor, deadline, turn,
        );
        {
            let mut slot = self.in_flight.lock().await;
            // Only a follow armed since this registration took its turn holds the slot, and the dependencies were read under the RLS policies it replaces.
            if slot.is_some() {
                return Err(DurableCallError::Superseded);
            }
            *slot = Some(registration);
        }
        self.registration_wake.notify_one();
        match tokio::time::timeout_at(deadline + crate::registration::GRACE, answer).await {
            Ok(Ok(reply)) if reply.request == request => reply.outcome,
            _ => Err(DurableCallError::Unanswered),
        }
    }

    /// End the waking query `instance` for its owner `caller`, retiring it with `cause` (R101).
    ///
    /// # Errors
    ///
    /// [`DurableCallError`](crate::durable::DurableCallError) when no durable engine is hosted, `caller` may not act on the instance, or the store fails.
    pub async fn remove_durable(
        &self,
        caller: SessionId,
        instance: u64,
        cause: crate::durable::Retirement,
    ) -> Result<(), crate::durable::DurableCallError> {
        let durable = self
            .durable
            .get()
            .ok_or(crate::durable::DurableCallError::Unhosted)?;
        durable
            .lock()
            .await
            .remove(caller, instance, cause, || async move {
                self.materializer.lock().await.durable_compiler()
            })
            .await
    }

    /// Which refusal a transition failure is, holding the event only for a failure that can clear (R6 decision 4).
    fn transition_refusal(
        &self,
        event: &PgChangeEvent,
        err: TransitionError<Auth::Error>,
    ) -> SessionError {
        match err {
            TransitionError::Policy(err) if err.clears_by_itself() => {
                SessionError::AuthUnavailable {
                    cause: err.pause_cause(),
                    reason: err.to_string(),
                }
            }
            TransitionError::Policy(err) => SessionError::AuthorizationUnanswerable {
                table: self.event_table(event),
                reason: err.to_string(),
            },
            // `NotARowEvent` is unreachable, because a truncate is answered
            // before the question is put. Refusing is the direction to fail in
            // if that ever stops being true.
            TransitionError::IncompletePreviousImage
            | TransitionError::UnknownTable
            | TransitionError::NotARowEvent => {
                SessionError::ChangeStreamUnusable(self.event_table(event))
            }
        }
    }

    /// The event's table, for a message a person has to act on.
    fn event_table(&self, event: &PgChangeEvent) -> String {
        let catalog = self.catalog.as_ref();
        let id = event.table_id(catalog);
        usize::try_from(id)
            .ok()
            .and_then(|index| catalog.table_by_id(index))
            .map_or_else(
                || format!("table {id}"),
                |table| table.table_name().to_owned(),
            )
    }

    /// The changed row's primary key, as connetto observed it on the event.
    ///
    /// Empty when the event carries no readable image, which an audit row
    /// records as a change naming no row rather than as a wrong one.
    fn event_key(&self, event: &PgChangeEvent) -> Vec<subql::backend::Value<Postgres>> {
        let catalog = self.catalog.as_ref();
        let Some(row) =
            EventRow::current(event, catalog).or_else(|| EventRow::previous(event, catalog))
        else {
            return Vec::new();
        };
        event
            .pk_columns(catalog)
            .into_iter()
            .map_while(|column| subql::visibility::RowView::value_at(&row, column).ok())
            .collect()
    }

    fn next_connection_num(&self) -> u64 {
        self.next_session.fetch_add(1, Ordering::Relaxed)
    }

    fn next_consumer_id(&self) -> u64 {
        self.next_consumer.fetch_add(1, Ordering::Relaxed)
    }

    /// Who a signal is attributed to: the handle for the rate limit, the person
    /// for the abuse tally.
    pub(crate) fn caller(principal: &Principal) -> Caller<'_> {
        Caller {
            session: principal.session_id(),
            user: principal.identity().map(|identity| &identity.user_id),
        }
    }

    /// Close `session_id`'s live connection, if one exists, sending `reason`
    /// as a fatal frame first. Returns whether a live connection was found.
    ///
    /// The revocation path (`FatalErrorReason::SessionRevoked`): revoking a
    /// session closes its live connection rather than only refusing its next
    /// handshake.
    pub async fn close_session(&self, session_id: SessionId, reason: FatalErrorReason) -> bool {
        let live = { self.sessions.lock().await.remove(&session_id) };
        match live {
            Some(live) => {
                tracing::info!(session = %session_id, reason = ?reason, "closing a live connection");
                let _ = live.tx.send(Outbound::Fatal(FatalError::new(reason)));
                true
            }
            None => false,
        }
    }

    /// Close every live connection held by `user` and return the count.
    ///
    /// The registry is small and a ban is rare, so this scans rather than
    /// keeping a second index to fall out of step.
    pub async fn close_person(&self, user: &rosetta_uuid::Uuid) -> usize {
        let closing: Vec<_> = {
            let mut sessions = self.sessions.lock().await;
            let handles: Vec<SessionId> = sessions
                .iter()
                .filter(|(_, live)| live.user.as_ref() == Some(user))
                .map(|(handle, _)| *handle)
                .collect();
            handles
                .into_iter()
                .filter_map(|handle| sessions.remove(&handle))
                .collect()
        };
        for live in &closing {
            let _ = live.tx.send(Outbound::Drop);
        }
        if !closing.is_empty() {
            tracing::info!(
                closed = closing.len(),
                "closing a banned identity's connections"
            );
        }
        closing.len()
    }

    /// Close every live connection with
    /// [`FatalErrorReason::ServerShuttingDown`], returning how many were told.
    ///
    /// A client that learns the server is going away backs off instead of
    /// reconnecting immediately into a dying process. The flag is set under
    /// the registry lock that drains it, so a handshake racing the shutdown is
    /// told the shutdown at its registration instead of registering into the
    /// drained registry, and a session that closes itself on seeing the flag
    /// unregisters only after the drain counted it.
    pub async fn shutdown(&self) -> usize {
        let live: Vec<_> = {
            let mut sessions = self.sessions.lock().await;
            self.shutting_down.store(true, Ordering::Release);
            sessions.drain().map(|(_, live)| live.tx).collect()
        };
        self.rules_closing.notify_waiters();
        self.catchup.changed.notify_one();
        tell_all(&live, &FatalErrorReason::ServerShuttingDown)
    }

    /// Close every live connection with the major's sunset (R107), returning
    /// how many were told, the way the sunset watch calls it at the instant.
    ///
    /// A sunset without a major, or without a sunset, tells nobody, since the
    /// reason names the major a sunset retires and a manager with neither has
    /// nothing to enforce.
    pub async fn close_at_sunset(&self) -> usize {
        let Some(server) = self.config.schema_major else {
            return 0;
        };
        let Some(sunset) = self.config.sunset else {
            return 0;
        };
        self.rules_closing.notify_waiters();
        let closed = self
            .close_all(FatalErrorReason::Sunset {
                server,
                client: None,
                sunset_at_secs: sunset_secs(sunset),
            })
            .await;
        tracing::info!(
            closed,
            "the major's sunset reached, closing every live connection"
        );
        closed
    }

    /// How many connections the registry holds right now.
    ///
    /// The handshake ack is written by `run_handshake` and the connection is
    /// registered afterwards by `run_session`, so a client holding its ack is
    /// not necessarily counted here yet. A caller that needs both to be true
    /// waits for this to reach the number it expects.
    pub async fn live_connections(&self) -> usize {
        self.sessions.lock().await.len()
    }

    /// How many run loops have started and not yet ended.
    ///
    /// The registry drains at the moment a close is issued, so the shutdown
    /// grace counts these instead, and a handshake still in flight counts
    /// before it registers.
    pub fn open_sessions(&self) -> usize {
        self.open_sessions.load(Ordering::Relaxed)
    }

    /// Store the timeline history read before the feed opens, closing every live connection when it changed.
    ///
    /// A live connection never presents its cursor again, so closing it is what gets that cursor judged (R73).
    pub async fn reconcile_history(&self, history: TimelineHistory) {
        let to = history.current();
        let from = {
            let mut stored = self.history.write();
            if stored.as_ref() == Some(&history) {
                return;
            }
            match stored.replace(history) {
                None => return,
                Some(held) => held.current(),
            }
        };
        // A position past the switch names changes the new primary never had, and resuming after it would skip newer ones.
        self.resume.set(None);
        let closed = self
            .close_all(FatalErrorReason::DatabaseTimelineChanged)
            .await;
        tracing::warn!(
            from,
            to,
            closed,
            "the database moved to another timeline, so every live connection \
             was closed and each cursor past where its timeline ended resyncs"
        );
    }

    /// `at` as a cursor stamped with the timeline last read.
    fn stamp(&self, at: PgCommitPosition) -> Vec<u8> {
        match self.history.read().as_ref() {
            Some(history) => history.stamp(at),
            None => TimelineHistory::default().stamp(at),
        }
    }

    /// A position in `Checkpoint::to_opaque` form stamped with the timeline last read, empty staying empty.
    fn stamp_opaque(&self, opaque: &[u8]) -> Vec<u8> {
        PgCommitPosition::from_opaque(&OpaqueCheckpoint(opaque.to_vec()))
            .map_or_else(Vec::new, |at| self.stamp(at))
    }

    /// Where `cursor` lets a connection resume, against the history last read.
    fn resume_from(&self, cursor: Option<&Cursor>) -> Resume {
        match self.history.read().as_ref() {
            Some(history) => Resume::of(cursor, history),
            None => Resume::of(cursor, &TimelineHistory::default()),
        }
    }

    /// Reconcile the change feed's resume position against what the log holds,
    /// declaring a resync epoch when the feed skipped a stretch.
    ///
    /// Called before each connect with the position the stream is about to
    /// resume from, the slot's confirmed position. The slot is only ever
    /// released to the end of a commit the log recorded first
    /// ([`Oplog::record_commit`]), so in ordinary operation the resume position
    /// equals that end or trails it, and this does nothing. A resume position
    /// **past** the recorded end means changes happened that the feed
    /// never delivered: an invalidated slot the deployment recreated, a
    /// database restored from a backup, or a slot dropped under a running
    /// server. Detecting the hole rather than the cause is deliberate, since
    /// no layer here distinguishes an invalidation from an ordinary
    /// disconnection and matching on an error string would pin this to one
    /// Postgres version and to the causes somebody enumerated (R32).
    ///
    /// **The boundary reported is the resume position, not the last record
    /// ingested.** It is where the epoch starts, and it is recorded as the last
    /// commit, so the next check before any new traffic is not another gap.
    ///
    /// Three things follow, and all are needed. The log forgets everything
    /// through the boundary, so every later handshake is judged against what
    /// can still be proven. The feed's [`ResumePoint`] is cleared, so the next
    /// stream starts where the slot is rather than after a position this
    /// database may never have had. And every live connection is closed, because a
    /// connection never asks that question again: reconnecting re-declares its
    /// subscriptions through the ordinary path, which rebuilds a running total
    /// from its source rather than repairing one that accumulated across the
    /// hole.
    ///
    /// Returns the boundary when an epoch was declared.
    ///
    /// # Errors
    ///
    /// [`SessionError`] when the log could not be read or trimmed. The caller
    /// must not begin streaming on an error: an undeclared gap is the silence
    /// this exists to remove.
    pub async fn reconcile_stream(&self, resume_lsn: u64) -> Result<Option<u64>, SessionError> {
        let Some(ingested) = self.oplog.last_commit().await.map_err(oplog_err)? else {
            // Nothing recorded, so there is nothing to be past. A log in that
            // state already resyncs every client that presents a cursor.
            return Ok(None);
        };
        let ingested = ingested.end_lsn().0;
        if resume_lsn <= ingested {
            return Ok(None);
        }
        let boundary = PgCommitPosition::before_commit(PgLsn(resume_lsn));
        self.oplog
            .forget_through(boundary)
            .await
            .map_err(oplog_err)?;
        // The feed resumes at the boundary now, so the next check without new traffic is not another gap.
        self.oplog
            .record_commit(PgCommit::new(boundary, PgLsn(resume_lsn)))
            .await
            .map_err(oplog_err)?;
        self.resume.set(None);
        let closed = self.close_all(FatalErrorReason::ChangeStreamGap).await;
        tracing::error!(
            ingested,
            resume_lsn,
            missing_bytes = resume_lsn.saturating_sub(ingested),
            closed,
            "change feed resumed past what it delivered, so a stretch of changes \
             was never seen: the reconnect log is trimmed to the resume point and \
             every client will resynchronise"
        );
        Ok(Some(resume_lsn))
    }

    /// Record `resume_lsn` as the reconnect log's first commit, the boundary [`reconcile_stream`](Self::reconcile_stream) records (R122).
    ///
    /// Every backup holding a login session then holds a commit row, so a restore of it meets a slot past the log.
    ///
    /// # Errors
    ///
    /// [`SessionError`] when the log could not be written.
    async fn record_first_commit(&self, resume_lsn: u64) -> Result<(), SessionError> {
        let boundary = PgCommitPosition::before_commit(PgLsn(resume_lsn));
        self.oplog
            .record_commit(PgCommit::new(boundary, PgLsn(resume_lsn)))
            .await
            .map_err(oplog_err)
    }

    /// Trim the log on a slot past it, or record the slot as the empty log's first commit.
    ///
    /// # Errors
    ///
    /// [`SessionError`] when the log could not be read, trimmed or written.
    pub async fn settle_resume(&self, resume: SlotResume) -> Result<(), SessionError> {
        match resume {
            SlotResume::Within => Ok(()),
            SlotResume::Unrecorded(resume_lsn) => self.record_first_commit(resume_lsn).await,
            SlotResume::Past(resume_lsn) => self.reconcile_stream(resume_lsn).await.map(drop),
        }
    }

    /// Settle the cluster and timeline, then read where the slot resumes against the reconnect log, leaving the log untouched (R73, R32, R70, R122).
    ///
    /// A caller that revokes sessions on a gap settles the log with [`settle_resume`](Self::settle_resume) only once the revocation held, so a failed revocation meets the same gap again on the next try.
    ///
    /// # Errors
    ///
    /// [`StreamCheckError`] when a read fails, and the feed must then stay closed.
    pub async fn check_before_stream(
        &self,
        database_url: &str,
        pool: &Pool<AsyncPgConnection>,
        slot: &str,
    ) -> Result<StreamCheck, StreamCheckError> {
        let history = crate::timeline::read_history(database_url).await?;
        let system = history.system();
        self.reconcile_history(history).await;
        let resume = match crate::slot::resume_position(pool, slot).await? {
            // The slot resumes exactly at the end of the last commit acknowledged, and that commit was recorded first.
            Some(resume) => match self.oplog.last_commit().await.map_err(oplog_err)? {
                None => SlotResume::Unrecorded(resume),
                Some(ingested) if resume > ingested.end_lsn().0 => SlotResume::Past(resume),
                Some(_) => SlotResume::Within,
            },
            None => SlotResume::Within,
        };
        Ok(StreamCheck { system, resume })
    }

    /// Settle the cluster and timeline, then the slot's resume position, before each connect of the change feed (R73, R32, R122).
    ///
    /// # Errors
    ///
    /// [`StreamCheckError`] when a read, the trim or the first commit fails, and the feed must then stay closed.
    pub async fn reconcile_before_stream(
        &self,
        database_url: &str,
        pool: &Pool<AsyncPgConnection>,
        slot: &str,
    ) -> Result<StreamCheck, StreamCheckError> {
        let check = self.check_before_stream(database_url, pool, slot).await?;
        self.settle_resume(check.resume).await?;
        Ok(check)
    }

    /// Close every live connection with `reason`, returning how many were told.
    async fn close_all(&self, reason: FatalErrorReason) -> usize {
        let live: Vec<_> = {
            let mut sessions = self.sessions.lock().await;
            sessions.drain().map(|(_, live)| live.tx).collect()
        };
        tell_all(&live, &reason)
    }

    /// Send a control frame to every currently live session without removing
    /// any entry from the session registry.
    async fn broadcast_control(&self, msg: ControlMessage) {
        let txs: Vec<_> = {
            self.sessions
                .lock()
                .await
                .values()
                .map(|live| live.tx.clone())
                .collect()
        };
        for tx in txs {
            let _ = tx.send(Outbound::Control(msg.clone()));
        }
    }

    /// Claim `session_id` for this connection, superseding whatever held it.
    ///
    /// One live connection per durable handle, newer wins. Two connections
    /// must not share a handle, because the handle keys the per-subscription
    /// cursors and the pending buffer, and two readers would each consume the
    /// other's changes. Last-wins also makes a reconnect racing its own
    /// half-dead socket self-heal.
    ///
    /// Refused while the manager is shutting down, reporting whether the
    /// claim registered, so a handshake completing over the drain is told the
    /// shutdown instead of stranding an entry the drain already emptied.
    async fn register_connection(
        &self,
        session_id: SessionId,
        connection_num: u64,
        user: Option<rosetta_uuid::Uuid>,
        capabilities: &[CapabilitySubject],
        tx: &OutboundTx,
    ) -> bool {
        let superseded = {
            let mut sessions = self.sessions.lock().await;
            if self.shutting_down.load(Ordering::Acquire) {
                return false;
            }
            sessions.insert(
                session_id,
                LiveSession {
                    connection_num,
                    tx: tx.clone(),
                    user,
                    links: capabilities
                        .iter()
                        .map(|capability| *capability.key())
                        .collect(),
                },
            )
        };
        if let Some(old) = superseded {
            tracing::warn!(
                session = %session_id,
                superseded = old.connection_num,
                "a newer connection claimed this session handle"
            );
            let _ = old.tx.send(Outbound::Fatal(FatalError::new(
                FatalErrorReason::ConnectionSuperseded,
            )));
        }
        true
    }

    /// Drop the registry entry only if this connection still owns it: a
    /// superseded connection's cleanup must not evict its successor.
    async fn unregister_connection(&self, session_id: SessionId, connection_num: u64) {
        let mut sessions = self.sessions.lock().await;
        if sessions
            .get(&session_id)
            .is_some_and(|live| live.connection_num == connection_num)
        {
            sessions.remove(&session_id);
        }
    }

    /// The open questions an applied event's bookkeeping rows wake, the
    /// internal consumers it matched resolved to the connection and author
    /// key that owns them (R77 decision 11).
    async fn provisional_targets_of(&self, applied: &Applied) -> HashSet<(SessionId, Vec<u8>)> {
        let consumers = self.provisional_consumers.lock().await;
        let mut targets = HashSet::new();
        for patch in &applied.patches {
            if let Some((session_id, key)) = consumers.get(&patch.consumer_id) {
                targets.insert((*session_id, key.clone()));
            }
        }
        for consumer_id in &applied.refused {
            if let Some((session_id, key)) = consumers.get(consumer_id) {
                targets.insert((*session_id, key.clone()));
            }
        }
        targets
    }

    /// Re-read the open questions an event or a reconnect owes, holding the
    /// dispatch gate so no settle lands between a question's fact read and its
    /// answer (R77 decision 11).
    async fn revalidate_provisional_targets(&self, targets: &HashSet<(SessionId, Vec<u8>)>) {
        if targets.is_empty() {
            return;
        }
        let _gate = self.dispatch_gate.lock().await;
        for (session_id, key) in targets {
            self.revalidate_one_locked(*session_id, key).await;
        }
    }

    /// Re-read one author's facts, push what turned final, close those
    /// sequences, and register the settled filter the first time the writer
    /// number is learned. The caller holds the dispatch gate.
    #[expect(
        clippy::too_many_lines,
        reason = "one author's revalidation walks read, rule, push, and close in order"
    )]
    async fn revalidate_one_locked(&self, session_id: SessionId, key: &[u8]) {
        let snapshot = {
            let questions = self.provisional_questions.lock().await;
            questions
                .get(&session_id)
                .and_then(|q| q.authors.get(key))
                .map(|author| {
                    (
                        author.writer,
                        author
                            .asks
                            .iter()
                            .map(|(id, seqs)| (id.clone(), seqs.clone()))
                            .collect::<BTreeMap<_, _>>(),
                    )
                })
        };
        let Some((writer_known, asks)) = snapshot else {
            return;
        };
        if asks.values().all(BTreeSet::is_empty) {
            return;
        }
        // The facts, read the way the ask answers them, so the push and the
        // first answer rule identically.
        let writer_row = match self.target.writer_by_key(key).await {
            Ok(row) => row,
            Err(err) => {
                tracing::warn!(
                    "the writer read answered no fact for an open question: {}",
                    err.detail()
                );
                return;
            }
        };
        let record = match (self.device_enrolment.get(), key.try_into().ok()) {
            (Some(enrolment), Some(key_bytes)) => {
                match enrolment
                    .key_record(None, KeyId::from_bytes(key_bytes))
                    .await
                {
                    Ok(record) => record,
                    Err(err) => {
                        tracing::warn!(
                            "the enrolment store did not answer for an open question: {err:?}"
                        );
                        return;
                    }
                }
            }
            _ => None,
        };
        let abandoned = record
            .as_ref()
            .is_none_or(|record| record.revoked || !record.certificate_live_past_skew);
        let writer = writer_row.as_ref().map(|row| row.writer);
        let (frontier, retired) = writer_row.as_ref().map_or((0, false), |row| {
            (
                u64::try_from(row.frontier).unwrap_or(0),
                row.retired_at.is_some(),
            )
        });
        let mut records: HashMap<i64, SettledOutcome> = HashMap::new();
        if let (Some(low), Some(writer)) = (
            asks.values()
                .flat_map(BTreeSet::iter)
                .filter(|seq| **seq <= frontier)
                .copied()
                .min(),
            writer,
        ) {
            match self
                .target
                .settled_range(
                    writer,
                    i64::try_from(low).unwrap_or(0),
                    i64::try_from(frontier).unwrap_or(i64::MAX),
                )
                .await
            {
                Ok(rows) => {
                    for (seq, settled) in rows {
                        records.insert(seq, settled.outcome);
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        "the settled read answered no fact for an open question: {}",
                        err.detail()
                    );
                    return;
                }
            }
        }
        let facts = crate::provisional::AskFacts {
            frontier,
            retired,
            abandoned,
        };
        // Ruling each open sequence, what turned final goes to the ask that
        // asked it, never a sequence twice.
        let mut pushes: BTreeMap<String, Vec<(u64, connetto_core::exchange::Verdict)>> =
            BTreeMap::new();
        let mut closed = BTreeSet::new();
        for (request_id, seqs) in &asks {
            for seq in seqs {
                let verdict = crate::provisional::verdict_of(
                    &facts,
                    *seq,
                    records.get(&i64::try_from(*seq).unwrap_or(i64::MAX)),
                );
                if verdict != connetto_core::exchange::Verdict::Pending {
                    closed.insert(*seq);
                    pushes
                        .entry(request_id.clone())
                        .or_default()
                        .push((*seq, verdict));
                }
            }
        }
        if !pushes.is_empty() {
            let tx_opt = {
                let questions = self.provisional_questions.lock().await;
                questions.get(&session_id).map(|q| q.tx.clone())
            };
            let Some(tx) = tx_opt else {
                return;
            };
            for (request_id, verdicts) in pushes {
                let _ = tx.send(Outbound::Control(ControlMessage::ProvisionalVerdicts(
                    ProvisionalVerdicts {
                        request_id,
                        verdicts,
                    },
                )));
            }
        }
        // The writer number the first read learned, to register the settled
        // filter the first time it becomes known.
        let learned_writer = writer.filter(|_| writer_known.is_none());
        // Close the answered sequences, learn the writer, and retire the
        // author with its filters and timer when nothing stays open.
        let mut author_consumers = Vec::new();
        let mut author_timer = None;
        let mut author_closed = false;
        {
            let mut questions = self.provisional_questions.lock().await;
            let Some(q) = questions.get_mut(&session_id) else {
                return;
            };
            if let Some(author) = q.authors.get_mut(key) {
                if let Some(writer) = writer {
                    author.writer = Some(writer);
                }
                for seqs in author.asks.values_mut() {
                    seqs.retain(|seq| !closed.contains(seq));
                }
                author.asks.retain(|_id, seqs| !seqs.is_empty());
                if author.asks.is_empty() {
                    author_consumers = std::mem::take(&mut author.consumers);
                    author_timer = std::mem::take(&mut author.timer);
                    author_closed = true;
                }
            }
            if author_closed {
                q.authors.remove(key);
            }
            q.open = q.open.saturating_sub(closed.len());
        }
        if let Some(timer) = author_timer {
            timer.abort();
        }
        if !author_consumers.is_empty() {
            let mut materializer = self.materializer.lock().await;
            for (consumer_id, sub_id) in author_consumers {
                materializer.unregister(sub_id);
                self.provisional_consumers.lock().await.remove(&consumer_id);
            }
        }
        // A writer the first read just learned still owes its settled rows to
        // a question that stays open.
        if let Some(writer) = learned_writer
            && self
                .provisional_questions
                .lock()
                .await
                .get(&session_id)
                .is_some_and(|q| {
                    q.authors
                        .get(key)
                        .is_some_and(|author| !author.asks.is_empty())
                })
        {
            self.register_settled_filter(session_id, key, writer).await;
        }
    }

    /// Register the settlement filter while the caller holds the dispatch gate.
    async fn register_settled_filter(&self, session_id: SessionId, key: &[u8], writer: i64) {
        let consumer_id = self.next_consumer_id();
        let sql = "SELECT seq FROM connetto_settlements WHERE writer_id = $1";
        let binds = [PgValue::Int(writer)];
        let mut materializer = self.materializer.lock().await;
        match materializer.register_translated(
            consumer_id,
            None,
            sql,
            &binds,
            None,
            self.guard.reexec_budget(),
            None,
        ) {
            Ok(crate::materializer::Registration::Row(sub_id)) => {
                self.provisional_consumers
                    .lock()
                    .await
                    .insert(consumer_id, (session_id, key.to_vec()));
                let mut questions = self.provisional_questions.lock().await;
                if let Some(q) = questions.get_mut(&session_id)
                    && let Some(author) = q.authors.get_mut(key)
                {
                    author.consumers.push((consumer_id, sub_id));
                }
            }
            other => match other {
                Err(err) => {
                    tracing::warn!(
                        "the settled filter would not register, so the question waits for the next row: {err}"
                    );
                }
                Ok(_) => {
                    tracing::warn!(
                        "the settled filter would not register, so the question waits for the next row"
                    );
                }
            },
        }
    }

    /// Open one author's question from a `Pending` answer, recording the ask
    /// and whether the author's filters still need registering. `Err` refuses
    /// the ask whole, its open sequences passing the session's bound or its
    /// connection superseded (R77 decision 11). The caller holds the dispatch
    /// gate and, on `Ok(true)`, registers the author's filters.
    async fn open_provisional_author(
        &self,
        session_id: SessionId,
        connection_num: u64,
        tx: &OutboundTx,
        ask: &ProvisionalStatus,
        writer: Option<i64>,
        pending: Vec<u64>,
    ) -> Result<bool, ()> {
        let mut questions = self.provisional_questions.lock().await;
        let q = questions
            .entry(session_id)
            .or_insert_with(|| ProvisionalSessionQ {
                connection_num,
                tx: tx.clone(),
                authors: BTreeMap::new(),
                open: 0,
            });
        // A superseded connection's question belongs to its successor, so a
        // stale ask opens nothing.
        if q.connection_num != connection_num {
            return Err(());
        }
        let author = q
            .authors
            .entry(ask.author.to_vec())
            .or_insert_with(|| ProvisionalAuthor {
                writer,
                asks: BTreeMap::new(),
                consumers: Vec::new(),
                deadline: None,
                timer: None,
            });
        // Only a sequence not already open for this author counts against the
        // bound, so a repeated ask of the same sequence stays within it.
        let already_open: BTreeSet<u64> = author
            .asks
            .values()
            .flat_map(BTreeSet::iter)
            .copied()
            .collect();
        let new_open = pending
            .iter()
            .copied()
            .filter(|seq| !already_open.contains(seq))
            .count();
        if q.open + new_open > crate::provisional::MAX_OPEN_PROVISIONAL_SEQUENCES {
            return Err(());
        }
        q.open += new_open;
        author
            .asks
            .entry(ask.request_id.clone())
            .or_default()
            .extend(pending);
        Ok(author.consumers.is_empty())
    }

    /// Register the row filters a fresh author's question watches and arm its
    /// expiry timer, called while the caller holds the dispatch gate so no
    /// settle lands between the question's fact read and its filters starting
    /// to watch. The writers filter projects the `frontier` and `retired_at`
    /// columns, the ones a settle or a retirement actually change, and binds
    /// the writer number, or the device key while the number is unknown. The
    /// settled filter registers at ask time once the writer number is known,
    /// and later by a revalidation when the number is only learned then, so a
    /// settle is caught by the change stream rather than by a reconnect (R77
    /// decision 11).
    async fn register_author_filters(
        self: &Arc<Self>,
        session_id: SessionId,
        key: &[u8],
        writer: Option<i64>,
        expiry: Option<SystemTime>,
    ) {
        let (writers_sql, writers_bind) = match writer {
            Some(writer) => (
                "SELECT frontier, retired_at FROM connetto_writers WHERE id = $1",
                PgValue::Int(writer),
            ),
            None => (
                "SELECT frontier, retired_at FROM connetto_writers WHERE device_key = $1",
                PgValue::Bytes(key.to_vec()),
            ),
        };
        let mut consumers = Vec::new();
        let writers_consumer = self.next_consumer_id();
        if let Some(sub_id) = self
            .register_one_filter(writers_consumer, writers_sql, &[writers_bind])
            .await
        {
            consumers.push((writers_consumer, sub_id));
        }
        let enrolment_consumer = self.next_consumer_id();
        if let Some(sub_id) = self
            .register_one_filter(
                enrolment_consumer,
                "SELECT revoked_at FROM device_enrolments WHERE id = $1",
                &[PgValue::Bytes(key.to_vec())],
            )
            .await
        {
            consumers.push((enrolment_consumer, sub_id));
        }
        // A settled row is the signal the question waits on, so it registers
        // at ask time once the writer number is known rather than only when a
        // later revalidation learns it (R77 decision 11).
        if let Some(writer) = writer {
            self.register_settled_filter(session_id, key, writer).await;
        }
        for (consumer_id, _sub_id) in &consumers {
            self.provisional_consumers
                .lock()
                .await
                .insert(*consumer_id, (session_id, key.to_vec()));
        }
        {
            let mut questions = self.provisional_questions.lock().await;
            if let Some(q) = questions.get_mut(&session_id)
                && let Some(author) = q.authors.get_mut(key)
            {
                author.consumers = consumers;
            }
        }
        // The certificate's expiry plus the tolerance, converted to a
        // monotonic sleep at arm time so the timer needs no periodic sweep
        // (R77 decision 11).
        let Some(expiry) = expiry else {
            return;
        };
        let Some(deadline) = expiry.checked_add(connetto_core::clock::DEVICE_SKEW) else {
            return;
        };
        // `duration_since` errors once the deadline has passed, which is the
        // instant the timer should fire, so it reads as zero.
        let duration = deadline
            .duration_since(SystemTime::now())
            .unwrap_or_default();
        let weak = Arc::downgrade(self);
        let owned_key = key.to_vec();
        // One task per author, sleeping to the certificate lapse, then
        // re-reading it (R77 decision 11). Aborted the moment the author
        // closes, and a re-read of a since-closed author is a no-op.
        let mut timer = Some(tokio::spawn(async move {
            tokio::time::sleep(duration).await;
            let Some(manager) = weak.upgrade() else {
                return;
            };
            let targets = HashSet::from([(session_id, owned_key)]);
            manager.revalidate_provisional_targets(&targets).await;
        }));
        {
            let mut questions = self.provisional_questions.lock().await;
            if let Some(q) = questions.get_mut(&session_id)
                && let Some(author) = q.authors.get_mut(key)
            {
                author.deadline = Some(deadline);
                author.timer = timer.take();
            }
        }
        // The caller holds the dispatch gate across the ask, so the author
        // cannot have closed; abort the task if it somehow did.
        if let Some(timer) = timer {
            timer.abort();
        }
    }

    /// Register one internal row filter, returning its engine subscription id.
    async fn register_one_filter(
        &self,
        consumer_id: u64,
        sql: &str,
        binds: &[PgValue<Postgres>],
    ) -> Option<SubscriptionId> {
        let mut materializer = self.materializer.lock().await;
        match materializer.register_translated(
            consumer_id,
            None,
            sql,
            binds,
            None,
            self.guard.reexec_budget(),
            None,
        ) {
            Ok(crate::materializer::Registration::Row(sub_id)) => Some(sub_id),
            other => {
                match other {
                    Err(err) => {
                        tracing::warn!("a provisional row filter would not register: {err}");
                    }
                    Ok(_) => {
                        tracing::warn!("a provisional row filter would not register");
                    }
                }
                None
            }
        }
    }

    /// Drop a connection's open questions and their row filters, only if this
    /// connection still owns them, so a superseded end cannot evict its
    /// successor's (R77 decision 11).
    async fn drop_provisional_questions(&self, session_id: SessionId, connection_num: u64) {
        let removed = {
            let mut questions = self.provisional_questions.lock().await;
            match questions.get(&session_id) {
                Some(q) if q.connection_num == connection_num => questions.remove(&session_id),
                _ => None,
            }
        };
        let Some(q) = removed else {
            return;
        };
        let mut sub_ids = Vec::new();
        for author in q.authors.values() {
            for (_consumer_id, sub_id) in &author.consumers {
                sub_ids.push(*sub_id);
            }
            if let Some(timer) = &author.timer {
                timer.abort();
            }
        }
        {
            let mut materializer = self.materializer.lock().await;
            for sub_id in sub_ids {
                materializer.unregister(sub_id);
            }
        }
        let mut consumers = self.provisional_consumers.lock().await;
        consumers.retain(|_id, (sid, _)| *sid != session_id);
    }

    /// Reread every membership term whose member policies read the clock,
    /// under the dispatch gate, and serve what the rereads moved.
    ///
    /// # Errors
    ///
    /// The [`SessionError`] a read failure of the drain becomes, the reads it
    /// left queued drained by the next event or period.
    async fn reread_clock_terms(&self) -> Result<(), SessionError> {
        let _gate = self.dispatch_gate.lock().await;
        let queued = counters::timed_lock(&self.materializer)
            .await
            .requeue_clock_terms();
        if queued == 0 {
            return Ok(());
        }
        self.dispose_read_failure(None, &mut Applied::drain()).await
    }

    /// Reread the clock terms once per `clock_term_period`, never returning,
    /// and pending forever when the period is zero.
    async fn reread_clock_terms_forever(&self) -> core::convert::Infallible {
        let period = self.config.clock_term_period;
        if period.is_zero() {
            core::future::pending::<()>().await;
        }
        let mut ticker = tokio::time::interval(period);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // The first tick completes at once, and the registrations just read their seeds.
        ticker.tick().await;
        loop {
            ticker.tick().await;
            if let Err(error) = self.reread_clock_terms().await {
                tracing::warn!(
                    error = %error,
                    "rereading the clock terms failed, and the next event or period drains what stayed queued"
                );
            }
        }
    }

    /// Re-read every open question once after a change-stream (re)connect,
    /// pushing what settled while the stream was away (R77 decision 11).
    pub(crate) async fn revalidate_all_provisional(&self) {
        let targets: HashSet<(SessionId, Vec<u8>)> = self
            .provisional_questions
            .lock()
            .await
            .iter()
            .flat_map(|(session_id, q)| q.authors.keys().map(move |key| (*session_id, key.clone())))
            .collect();
        self.revalidate_provisional_targets(&targets).await;
    }

    async fn add_route(&self, consumer_id: u64, route: Route) {
        self.routes.lock().await.insert(consumer_id, route);
    }

    /// Record `fence` as the snapshot `consumer_id`'s rows came from.
    async fn hold_snapshot_fence(&self, consumer_id: u64, fence: &Arc<ReadFence>) {
        if let Some(route) = self.routes.lock().await.get_mut(&consumer_id) {
            route.held = Some(Arc::clone(fence));
        }
    }

    async fn remove_route(&self, consumer_id: u64) {
        self.routes.lock().await.remove(&consumer_id);
    }

    async fn add_computed_route(&self, subscription_id: SubscriptionId, route: AggRoute) {
        self.computed_routes
            .lock()
            .await
            .insert(subscription_id, route);
    }

    async fn remove_computed_route(&self, subscription_id: SubscriptionId) {
        self.computed_routes.lock().await.remove(&subscription_id);
    }

    /// Dispatch one CDC event: fan row patches to sessions and deliver every
    /// computed-result change the engine produced. Since the subql `4a500ee`
    /// bump the engine services its own re-execution reads inline through the
    /// materializer's connector, so this holds the materializer lock across
    /// those reads, each bounded by its registration's budget
    /// (`docs/upstream-subql-nonblocking-read-tier-drive.md` is the recorded
    /// exit from that).
    ///
    /// The engine applies the event once per call. Calling again with the same
    /// event after an error applies it again, which the ingest loop never does.
    ///
    /// # Errors
    ///
    /// [`SessionError`] when dispatch, a triggered read, a cursor advance, or
    /// the oplog append fails.
    pub async fn dispatch_event(&self, event: &PgChangeEvent) -> Result<(), SessionError> {
        self.dispatch_with_grants(event, &mut EventProgress::new(event.position()))
            .await
    }

    /// Resume the event at its first unfinished delivery stage.
    async fn dispatch_with_grants(
        &self,
        event: &PgChangeEvent,
        progress: &mut EventProgress,
    ) -> Result<(), SessionError> {
        let _gate = self.dispatch_gate.lock().await;
        let applied = match &mut progress.applied {
            Some(applied) => applied,
            slot => {
                if event.kind() != EventKind::Truncate {
                    self.refuse_unjudgeable(event).await?;
                }
                let dispatched = counters::timed_lock(&self.materializer)
                    .await
                    .dispatch(event)
                    .await?;
                slot.insert(Applied::new(dispatched))
            }
        };

        // Record the event in the oplog before fan-out. The append is per event,
        // not per consumer, since reconnect catchup re-filters per client, and
        // the record carries the patch dispatch built so catchup never folds
        // the event again. The record is held until its append succeeds, so a
        // retry appends the same one, and an append is idempotent by position.
        if let Some(record) = &applied.record {
            self.oplog.append(record).await.map_err(oplog_err)?;
            applied.record = None;
        }
        // A bookkeeping row an open question watches wakes it (R77 decision
        // 11), collected before the fan-out drains the patches.
        let provisional_targets = self.provisional_targets_of(applied).await;
        for patch in &applied.patches {
            self.wake_courier_audit_locked(patch.consumer_id).await?;
        }
        for consumer_id in &applied.refused {
            self.wake_courier_audit_locked(*consumer_id).await?;
        }
        if self.event_table(event) == writer_schema::SETTLED_TABLE {
            applied.patches.clear();
            applied.refused.clear();
            applied.narrowings = None;
        }
        // Every patch still owed, paired with the route it goes to now.
        // Collected before the visibility question because that question names
        // every watcher at once.
        if !applied.patches.is_empty() {
            let mut deliveries = Vec::with_capacity(applied.patches.len());
            for patch in applied.patches.drain(..) {
                let route = { self.routes.lock().await.get(&patch.consumer_id).cloned() };
                let Some(route) = route else { continue };
                counters::add(&counters::FANOUT_ROUTE_CLONES, 1);
                deliveries.push((patch, route));
            }
            if let Err((err, unsent)) = self.fan_out_rows(event, deliveries).await {
                applied.patches = unsent.into_iter().map(|(patch, _)| patch).collect();
                return Err(err);
            }
        }
        // An event the replica cannot store owes no patch. The row verdict
        // decides which callers it reaches, and each of those ends in order
        // behind the frames its route already queued. A caller the verdict
        // skips keeps its subscription and is told nothing, so a hidden row
        // reveals nothing. The list is cleared only once the verdict answers,
        // so a retry asks it again.
        if !applied.refused.is_empty() {
            let routes: Vec<_> = {
                let table = self.routes.lock().await;
                applied
                    .refused
                    .iter()
                    .filter_map(|consumer_id| table.get(consumer_id).cloned())
                    .collect()
            };
            let watchers: Vec<_> = routes
                .iter()
                .map(|route| self.watchers.watcher(Arc::clone(&route.principal)))
                .collect();
            let mut verdicts = Transitions::new();
            if !watchers.is_empty()
                && let Err(error) = transitions(
                    &self.auth,
                    event,
                    self.catalog.as_ref(),
                    &watchers,
                    &mut verdicts,
                )
                .await
            {
                return Err(self.transition_refusal(event, error));
            }
            for (route, verdict) in routes.iter().zip(verdicts.get().iter().copied()) {
                if verdict == Transition::Nothing {
                    continue;
                }
                tracing::warn!(
                    sub_id = %route.label,
                    "a value the replica cannot store refused the subscription"
                );
                let _ = route.tx.send(Outbound::Refuse {
                    sub_id: route.label.clone(),
                    owner: route.owner(),
                    refusal: Refusal::Fixed(SUBSCRIPTION_REFUSED),
                });
            }
            applied.refused.clear();
        }
        if let Some(narrowings) = applied.narrowings.take() {
            self.fan_out_moves(Some(event), narrowings).await;
        }
        self.deliver_owed(applied).await;
        // The gate is held here, so the questions an event woke revalidate
        // in place rather than re-taking it.
        for (session_id, key) in provisional_targets {
            self.revalidate_one_locked(session_id, &key).await;
        }
        self.dispose_read_failure(Some(event), applied).await?;
        self.announce_link_change(event).await;
        if self.event_table(event) != "share_links" {
            self.announce_grant_moves(event).await;
        }
        Ok(())
    }

    /// Ask the policy about an event with no watcher, so an event it cannot
    /// judge is refused before dispatch applies it.
    async fn refuse_unjudgeable(&self, event: &PgChangeEvent) -> Result<(), SessionError> {
        let mut validation = Transitions::<Entry>::default();
        transitions(
            &self.auth,
            event,
            self.catalog.as_ref(),
            &[],
            &mut validation,
        )
        .await
        .map_err(|error| self.transition_refusal(event, error))
    }

    /// Dispose of the read failure an applied event carries, and drain the
    /// reads a retry or refusal left queued.
    ///
    /// A retry drains the queued reads and never applies the event again.
    /// Each pass ends at most one subscription or spends one retry, so the loop terminates.
    ///
    /// # Errors
    ///
    /// [`SessionError::ReadUnavailable`] when a transient read failure
    /// pauses delivery in place, and [`SessionError::Materializer`] when the
    /// failure is one this path does not dispose of.
    async fn dispose_read_failure(
        &self,
        cause: Option<&PgChangeEvent>,
        applied: &mut Applied,
    ) -> Result<(), SessionError> {
        loop {
            // subql already unregistered each of these, so ending the route
            // is all that remains.
            for ended in core::mem::take(&mut applied.stopped) {
                self.refuse_computed(ended.subscription, ended.class, 1, &ended.detail)
                    .await;
            }
            if let Some(failure) = applied.failure.take() {
                applied.drain_due = true;
                match failure {
                    MaterializerError::Read {
                        subscription,
                        class: class @ (ReadFailure::Timeout | ReadFailure::Deterministic),
                        detail,
                    } => {
                        self.refuse_computed(subscription, class, 1, &detail).await;
                    }
                    // A codeless failure may be a blip, so it gets one retry after a fresh first-attempt wait.
                    MaterializerError::Read {
                        subscription,
                        class: ReadFailure::Other,
                        detail,
                    } => {
                        let seen = applied.unknown_attempts.entry(subscription).or_insert(0);
                        *seen = seen.saturating_add(1);
                        if *seen > Self::UNKNOWN_READ_RETRIES {
                            self.refuse_computed(subscription, ReadFailure::Other, *seen, &detail)
                                .await;
                        } else {
                            let wait = self
                                .read_retry
                                .start()
                                .next_wait()
                                .unwrap_or_else(|| self.read_retry.max_backoff());
                            tokio::time::sleep(wait).await;
                        }
                    }
                    MaterializerError::Read {
                        class: ReadFailure::Transient,
                        detail,
                        ..
                    } => return Err(SessionError::ReadUnavailable(detail)),
                    err => return Err(err.into()),
                }
            }
            if !applied.drain_due {
                return Ok(());
            }
            let drained = counters::timed_lock(&self.materializer)
                .await
                .resolve_reads()
                .await;
            applied.drain_due = false;
            applied.computed.extend(drained.computed);
            applied.computed_refused.extend(drained.computed_refused);
            applied.failure = drained.failure;
            applied.stopped.extend(drained.stopped);
            self.fan_out_moves(cause, drained.narrowings).await;
            self.deliver_owed(applied).await;
        }
    }

    /// Refuse the computed subscriptions whose values cannot be encoded, then deliver every owed value.
    async fn deliver_owed(&self, applied: &mut Applied) {
        for subscription_id in applied.computed_refused.drain(..) {
            self.refuse_computed(
                subscription_id,
                ReadFailure::Deterministic,
                1,
                &"computed values cannot be encoded",
            )
            .await;
        }
        while let Some(change) = applied.computed.pop_front() {
            self.deliver_computed(change).await;
        }
    }

    /// What each of `watchers` is sent of `event`, and when `kept_matters`,
    /// whether each held the row before and still sees it. That second answer
    /// costs a policy question about the previous version, so it is empty
    /// otherwise.
    ///
    /// # Errors
    ///
    /// What [`Self::transition_refusal`] makes of a policy that could not answer.
    async fn judge(
        &self,
        event: &PgChangeEvent,
        watchers: &[Watcher],
        kept_matters: bool,
    ) -> Result<(Vec<Transition>, Vec<bool>), SessionError> {
        if watchers.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        let catalog = self.catalog.as_ref();
        let refused = |err| self.transition_refusal(event, err);
        if !kept_matters {
            let mut verdicts = Transitions::new();
            transitions(&self.auth, event, catalog, watchers, &mut verdicts)
                .await
                .map_err(refused)?;
            return Ok((verdicts.get().to_vec(), Vec::new()));
        }
        let mut entries = Transitions::<Entry>::default();
        transitions(&self.auth, event, catalog, watchers, &mut entries)
            .await
            .map_err(refused)?;
        Ok(entries
            .get()
            .iter()
            .map(|entry| match entry {
                Entry::Nothing => (Transition::Nothing, false),
                Entry::Enter => (Transition::Deliver, false),
                Entry::Keep => (Transition::Deliver, true),
                Entry::Withdraw => (Transition::Withdraw, false),
            })
            .unzip())
    }

    /// Decide what one event does to every matched caller's copy of the row, and
    /// send it (R6, the two-check form).
    ///
    /// `Deliver` sends the patch this event produced, `Withdraw` sends a plain
    /// delete that takes the row back, and `Nothing` sends nothing at all, which
    /// is what stops a deleted row's key reaching a caller who could never see
    /// it.
    ///
    /// # Errors
    ///
    /// [`SessionError::AuthUnavailable`] when the policy could not answer, so the
    /// ingest loop holds the event, [`SessionError::ChangeStreamUnusable`] when
    /// the stream cannot report the previous version at all, and
    /// [`SessionError::Materializer`] when a cursor advance fails, each with the
    /// deliveries not yet sent.
    async fn fan_out_rows(
        &self,
        event: &PgChangeEvent,
        deliveries: Vec<(MatchedPatch, Route)>,
    ) -> Result<(), (SessionError, Vec<(MatchedPatch, Route)>)> {
        let watchers: Vec<_> = deliveries
            .iter()
            .map(|(_, route)| self.watchers.watcher(Arc::clone(&route.principal)))
            .collect();
        // A truncate names no row, so neither version exists and no question can
        // be put, and it folds to a patchset with no operations, so delivering it
        // applies nothing and leaves the emptied table populated for ever. The
        // subscription is replaced instead (R48): the client deletes the table
        // and takes a fresh snapshot, which is the cheapest replacement there is
        // because the table is now empty and the snapshot returns no rows.
        //
        // The cursor is deliberately not advanced here. The replacement carries
        // its own, and a client that reconnects before the replacement lands
        // meets the same truncate again in catchup and resyncs there, which is
        // idempotent. Advancing first would lose the event with nothing having
        // acted on it.
        if event.kind() == EventKind::Truncate {
            let table = self.event_table(event);
            for (_, route) in deliveries {
                let _ = route.tx.send(Outbound::Resnapshot {
                    owner: route.owner(),
                    sub_id: route.label,
                    reason: FullResyncReason::TableTruncated {
                        table: table.clone(),
                    },
                    permit: None,
                });
            }
            return Ok(());
        }
        // An update changing only columns a caller's copy hides is news only to
        // a caller gaining the row (R108 decision P4).
        let tells_kept = deliveries.iter().any(|(patch, _)| patch.unseen);
        let (answers, kept) = match self.judge(event, &watchers, tells_kept).await {
            Ok(judged) => judged,
            Err(err) => return Err((err, deliveries)),
        };

        // What a caller who may no longer see the row receives. **A delete's own
        // patch already is exactly that**, one unmarked delete keyed by the image
        // the caller holds, so only an update needs a second fold: its own patch
        // carries the new row values the caller has just lost the right to read.
        // Built once per event when it is needed at all, exactly as the departure
        // notice is, because the bytes carry a table and a key and nothing
        // caller-specific.
        let withdrawal =
            if event.kind() == EventKind::Delete || !answers.contains(&Transition::Withdraw) {
                None
            } else {
                let built = counters::timed_lock(&self.materializer)
                    .await
                    .withdrawal_patch(event);
                match built {
                    Ok(Some(bytes)) => Some(bytes),
                    Ok(None) => {
                        let err = MaterializerError::Emit(
                            "a row has to be taken back from a caller and the event folded to no \
                         operation to take it back with"
                                .to_owned(),
                        );
                        return Err((err.into(), deliveries));
                    }
                    Err(err) => return Err((err.into(), deliveries)),
                }
            };

        let mut pending = deliveries
            .into_iter()
            .zip(answers.iter().copied())
            .enumerate();
        while let Some((at, ((patch, route), verdict))) = pending.next() {
            // R44's departure notice is no longer exempt from the visibility
            // question, and retiring that exemption is R6's decision 6. The
            // exemption existed because a denied subscriber would otherwise be
            // told nothing and keep the row for ever, which the withdrawal above
            // now answers properly. What it cost was the notice carrying a key to
            // a caller who could never see the row.
            if verdict == Transition::Nothing {
                continue;
            }
            // A caller that held the row and still sees it learns nothing from
            // a change to columns its copy hides, so nothing tells it one happened.
            if patch.unseen && kept.get(at) == Some(&true) {
                continue;
            }
            let cursor = self.stamp_opaque(&patch.cursor);
            let advanced = {
                counters::timed_lock(&self.materializer)
                    .await
                    .advance_cursor(route.session_key, route.sub_id, &cursor)
            };
            match advanced {
                Ok(()) => {}
                Err(MaterializerError::Cursor(AdvanceCursorError::NonMonotonic { .. })) => {
                    counters::add(&counters::CURSOR_REWINDS, 1);
                    let missed = route
                        .fence
                        .as_ref()
                        .is_some_and(|fence| fence.seen(event.position()) == Seen::Missed);
                    // After a restart the slot re-delivers rows the durable log already served this route through catchup.
                    if !missed {
                        tracing::debug!(sub_id = %route.label, position = ?event.position(), "the route is already past this re-delivered row");
                        continue;
                    }
                    tracing::debug!(sub_id = %route.label, position = ?event.position(), "delivering a transaction the route's snapshot missed below its cursor");
                }
                Err(err) => {
                    let mut unsent = vec![(patch, route)];
                    unsent.extend(pending.map(|(_, (delivery, _))| delivery));
                    return Err((err.into(), unsent));
                }
            }
            let payload = match verdict {
                Transition::Withdraw => withdrawal.clone().unwrap_or(patch.payload_zstd),
                _ => patch.payload_zstd,
            };
            let owner = route.owner();
            let live = LivePatch::new(route.label, Cursor::new(cursor), payload);
            // A dropped session receiver just means the client is gone.
            self.queue_live(event.position().xid(), &route.tx, live, owner)
                .await;
        }
        Ok(())
    }

    /// How many times a membership move read retries in place before the
    /// subscription is replaced through the R7 machinery instead.
    const MOVE_ATTEMPTS: u32 = 3;

    /// How many scalar reads a first answer takes before refusing the
    /// subscription, each read again because a change it missed removed its answer.
    const SCALAR_READ_ATTEMPTS: u32 = 3;

    /// How many short-backoff retries the unknown read class gets before its
    /// subscription ends (R89 decision 1).
    const UNKNOWN_READ_RETRIES: u32 = 1;

    /// Serve the rows one membership move affects (R27 step 4): a value that
    /// entered a subscription's set is answered with the subscription's own
    /// SELECT narrowed to that value, and a value that left with an indirect
    /// delete per key the policy no longer grants.
    ///
    /// A failure never fails the event and never skips silently: the engine's
    /// membership set has already moved, so a redispatched event would re-fire
    /// no narrowing, and instead the subscription is replaced whole through
    /// the same ordered notice-and-replacement instruction a moved grant uses
    /// (R7). A clock move before any acknowledged commit has no cursor and
    /// replaces its subscription the same way. The healthy path stays
    /// incremental, which is what the phase's proof asserts.
    ///
    /// A move carries its causing event's position as its cursor, or the last
    /// acknowledged commit when a clock reread caused it.
    async fn fan_out_moves(&self, cause: Option<&PgChangeEvent>, moves: Vec<TermMove>) {
        if moves.is_empty() {
            return;
        }
        let cursor = cause
            .map(PgChangeEvent::position)
            .or_else(|| *self.last_commit.lock())
            .map(|position| self.stamp(position));
        for term_move in moves {
            let route = {
                self.routes
                    .lock()
                    .await
                    .values()
                    .find(|route| route.sub_id == term_move.sub_id)
                    .cloned()
            };
            let Some(route) = route else { continue };
            let served = match &cursor {
                Some(cursor) if term_move.entered => self.move_in(&route, &term_move, cursor).await,
                Some(cursor) => self.move_out(cause, &route, &term_move, cursor).await,
                None => false,
            };
            if !served {
                let _ = route.tx.send(Outbound::Resnapshot {
                    sub_id: route.label.clone(),
                    owner: route.owner(),
                    reason: FullResyncReason::AuthorizationChange,
                    permit: None,
                });
            }
        }
    }

    /// Deliver the rows a value entering the set admits: the subscription's
    /// own SELECT narrowed to the value, read as the caller under row-level
    /// security, which is the snapshot-time visibility question, so a row the
    /// policy forbids never arrives however much the term admits it. Returns
    /// whether the move was served.
    async fn move_in(&self, route: &Route, term_move: &TermMove, cursor: &[u8]) -> bool {
        let Some(sql) = narrowed_sql(&route.pg_sql, &term_move.pairs) else {
            return false;
        };
        let Some(snapshot) = self
            .move_page(&self.snapshot_source, &sql, &route.binds, route)
            .await
        else {
            return false;
        };
        let has_rows = matches!(
            ParsedDiffSet::parse(&snapshot.patchset),
            Ok(ParsedDiffSet::Patchset(set)) if set.iter().next().is_some()
        );
        if !has_rows {
            // The policy admitted nothing under this value. Delivering an
            // empty patch would say something moved when nothing did.
            return true;
        }
        let Ok(payload) = self
            .shapes
            .wire_bytes(snapshot.patchset)
            .and_then(|patchset| Ok(compress(&patchset)?))
        else {
            return false;
        };
        self.send_move(route, cursor, payload).await
    }

    /// Read one page of a move's narrowed query as `route`'s caller, retrying a
    /// failing read the way the ingest loop retries an unreachable
    /// authorization service.
    ///
    /// [`None`] when the move cannot be served this way, which the callers turn
    /// into a replacement of the whole subscription. A move wider than one page
    /// is one of those cases: it is neither truncated nor assembled whole, and
    /// the replacement is read in pages (R58).
    async fn move_page(
        &self,
        source: &Snap,
        sql: &str,
        binds: &[PgValue<Postgres>],
        route: &Route,
    ) -> Option<SnapshotPage> {
        let limits = self.guard.read_limits(Tier::of(&route.principal));
        // The same page budget the subscription's own read uses, so a move
        // cannot deliver more at once than a snapshot may.
        let estimate = source.estimate(sql, binds, &route.principal).await.ok()?;
        let mut attempt: u32 = 0;
        loop {
            let spec = PageSpec {
                after: None,
                max_rows: page_rows(limits.page_bytes, estimate.width),
                timeout: limits.timeout,
            };
            match source
                .snapshot_page(sql, binds, &route.principal, &spec)
                .await
            {
                Ok(page) if page.filled => {
                    tracing::warn!(
                        sub_id = %route.label,
                        "a move read filled its page, replacing the subscription"
                    );
                    return None;
                }
                Ok(page) => return Some(page),
                Err(err) => {
                    attempt = attempt.saturating_add(1);
                    if attempt >= Self::MOVE_ATTEMPTS {
                        tracing::warn!(
                            sub_id = %route.label,
                            error = %err,
                            "a move read kept failing, replacing the subscription"
                        );
                        return None;
                    }
                    tokio::time::sleep(self.auth_retry.backoff(attempt)).await;
                }
            }
        }
    }

    /// Withdraw what a value leaving the set no longer shows: the rows under
    /// the moved value, read on the privileged pool per decision 6, because
    /// the policy that made them visible is exactly what ended and a read as
    /// the caller finds nothing precisely when there is something to
    /// withdraw. Each row still goes through the change-path executor, and
    /// only what is denied is sent, keys only, as indirect deletes: a row the
    /// policy still admits through something other than the term stays put,
    /// and the replica's own membership copy answers the local query. Returns
    /// whether the move was served. A move no event caused moved the policy
    /// by time, so its rows are always read.
    async fn move_out(
        &self,
        cause: Option<&PgChangeEvent>,
        route: &Route,
        term_move: &TermMove,
        cursor: &[u8],
    ) -> bool {
        let policy_moved = cause
            .is_none_or(|event| self.policy_concerns(event, term_move.table_id, &route.principal));
        if !policy_moved {
            return true;
        }
        let Some(source) = self.withdrawal_source.get() else {
            return false;
        };
        let table_id = term_move.table_id;
        // Project the catalog's columns so a column the live table gained
        // under the running server stays out of the move-out read.
        let base = format!(
            "SELECT {} FROM {}",
            self.shapes.select_list(table_id),
            connetto_core::quote_ident(&term_move.table)
        );
        let Some(sql) = narrowed_sql(&base, &term_move.pairs) else {
            return false;
        };
        let Some(snapshot) = self.move_page(source, &sql, &[], route).await else {
            return false;
        };
        let Ok(ParsedDiffSet::Patchset(set)) = ParsedDiffSet::parse(&snapshot.patchset) else {
            return false;
        };
        let mut deletes = PatchSet::<TableSchema<String>, String, Vec<u8>>::new();
        let mut any = false;
        for op in set.iter() {
            let PatchsetOp::Insert { values, .. } = &op else {
                continue;
            };
            let row = crate::pk::row_from_wire(self.catalog.as_ref(), table_id, values);
            let view = ValuesRow::new(self.catalog.as_ref(), table_id, &row);
            let watchers = [self.watchers.watcher(Arc::clone(&route.principal))];
            let mut verdicts = Vec::new();
            let mut asked: u32 = 0;
            let allowed = loop {
                Verdict::reset(&mut verdicts, watchers.len());
                match self.auth.may_see(&view, &watchers, &mut verdicts).await {
                    Ok(()) => break matches!(verdicts.as_slice(), [Verdict::Allow, ..]),
                    Err(err) => {
                        asked = asked.saturating_add(1);
                        if asked >= Self::MOVE_ATTEMPTS {
                            tracing::warn!(
                                sub_id = %route.label,
                                error = %err,
                                "a move-out visibility question kept failing, replacing the subscription"
                            );
                            return false;
                        }
                        tokio::time::sleep(self.auth_retry.backoff(asked)).await;
                    }
                }
            };
            if allowed {
                continue;
            }
            deletes = deletes
                .delete(PatchDelete::new(op.table().clone(), op.primary_key()).indirect(true));
            any = true;
        }
        if !any {
            return true;
        }
        let Ok(payload) = self
            .shapes
            .wire_patch(&deletes)
            .and_then(|patchset| Ok(compress(&patchset)?))
        else {
            return false;
        };
        self.send_move(route, cursor, payload).await
    }

    /// Advance the subscription's cursor to the causing event and queue one
    /// live patch for it. Returns whether it was queued, and a refused advance
    /// is logged, since the caller replaces the subscription in its place.
    async fn send_move(&self, route: &Route, cursor: &[u8], payload: Vec<u8>) -> bool {
        let advanced = {
            counters::timed_lock(&self.materializer)
                .await
                .advance_cursor(route.session_key, route.sub_id, cursor)
        };
        if let Err(err) = advanced {
            counters::add(&counters::CURSOR_REWINDS, 1);
            let rewound = match &err {
                MaterializerError::Cursor(AdvanceCursorError::NonMonotonic {
                    previous,
                    attempted,
                }) => Some((
                    Position::from_cursor_bytes(&previous.0),
                    Position::from_cursor_bytes(&attempted.0),
                )),
                _ => None,
            };
            tracing::error!(
                sub_id = %route.label,
                error = %err,
                ?rewound,
                "a membership move's cursor advance was refused, replacing the subscription instead"
            );
            return false;
        }
        let live = LivePatch::new(route.label.clone(), Cursor::new(cursor.to_vec()), payload);
        // A dropped session receiver just means the client is gone.
        let _ = route.tx.send(Outbound::SnapshotLive {
            patch: live,
            owner: route.owner(),
        });
        true
    }

    async fn queue_live(
        &self,
        transaction: PgXid,
        outbound: &OutboundTx,
        patch: LivePatch,
        owner: RowOwner,
    ) {
        if !self.pending_writes.lock().contains_key(&transaction.0) {
            let _ = outbound.send(Outbound::Live {
                patch,
                marker: None,
                owner,
            });
            return;
        }
        let writers = self.writer_sessions.lock().await;
        let sessions = self.sessions.lock().await;
        let mut pending = self.pending_writes.lock();
        if let Some(write) = pending.get_mut(&transaction.0) {
            for (writer, sequence) in &write.writers {
                let Some(bound) = writers.get(writer) else {
                    continue;
                };
                for (session_id, binding) in bound {
                    let Some(session) = sessions
                        .get(session_id)
                        .filter(|session| session.connection_num == binding.connection_num)
                    else {
                        continue;
                    };
                    if session.tx.tx.same_channel(&outbound.tx)
                        && write.delivered.insert(session.connection_num)
                    {
                        let _ = outbound.send(Outbound::Live {
                            patch,
                            marker: Some(connetto_core::messages::WritesSettled {
                                writer: binding.writer,
                                through_seq: *sequence,
                                kind: connetto_core::messages::SettlementKind::Ahead,
                            }),
                            owner,
                        });
                        return;
                    }
                }
            }
        }
        let _ = outbound.send(Outbound::Live {
            patch,
            marker: None,
            owner,
        });
    }

    async fn settle_commit(&self, transaction: PgXid) {
        if !self.pending_writes.lock().contains_key(&transaction.0) {
            return;
        }
        let writers = self.writer_sessions.lock().await;
        let sessions = self.sessions.lock().await;
        let Some(write) = self.pending_writes.lock().remove(&transaction.0) else {
            return;
        };
        for (writer, sequence) in &write.writers {
            let Some(bound) = writers.get(writer) else {
                continue;
            };
            for (session_id, binding) in bound {
                let Some(session) = sessions
                    .get(session_id)
                    .filter(|session| session.connection_num == binding.connection_num)
                else {
                    continue;
                };
                let _ = session.tx.send(Outbound::WritesSettled(
                    connetto_core::messages::WritesSettled {
                        writer: binding.writer,
                        through_seq: *sequence,
                        kind: connetto_core::messages::SettlementKind::End,
                    },
                ));
            }
        }
    }

    fn policy_concerns(
        &self,
        event: &PgChangeEvent,
        reached: TableId,
        principal: &Arc<Principal>,
    ) -> bool {
        let changed = event.table_id(self.catalog.as_ref());
        if changed == reached || !self.auth.reaching(changed).contains(&reached) {
            return false;
        }
        let previous = EventRow::previous(event, self.catalog.as_ref());
        let resulting = EventRow::current(event, self.catalog.as_ref());
        let watchers = [self.watchers.watcher(Arc::clone(principal))];
        let mut concerned = [false];
        self.auth
            .concerned(
                previous.as_ref(),
                resulting.as_ref(),
                reached,
                &watchers,
                &mut concerned,
            )
            .is_err()
            || concerned[0]
    }

    /// Ask every live holder to reread a changed link as its caller.
    async fn announce_link_change(&self, event: &PgChangeEvent) {
        if !matches!(event.kind(), EventKind::Update | EventKind::Delete)
            || self.event_table(event) != "share_links"
        {
            return;
        }
        let values = self.event_key(event);
        let [PgValue::Uuid(namespace_id), PgValue::Uuid(identifier)] = values.as_slice() else {
            return;
        };
        let link = ShareLinkKey {
            namespace_id: (*namespace_id.as_bytes()).into(),
            id: (*identifier.as_bytes()).into(),
        };
        for session in self.sessions.lock().await.values() {
            if session.links.contains(&link) {
                let _ = session.tx.send(Outbound::RefreshShareLink(link));
            }
        }
    }

    /// Resend subscriptions reached by a changed permission table.
    async fn announce_grant_moves(&self, event: &PgChangeEvent) {
        let reaching = self.auth.reaching(event.table_id(self.catalog.as_ref()));
        if reaching.is_empty() || event.kind() == EventKind::Truncate {
            return;
        }
        let moved_table = self.event_table(event);
        let told: Vec<(SessionId, Option<rosetta_uuid::Uuid>, String)> = {
            let routes = self.routes.lock().await;
            routes
                .values()
                .filter_map(|route| {
                    if route
                        .held
                        .as_ref()
                        .is_some_and(|fence| fence.seen(event.position()) == Seen::Held)
                    {
                        return None;
                    }
                    let table = route.table.as_deref()?;
                    let table_id =
                        (0..)
                            .zip(self.catalog.tables())
                            .find_map(|(table_id, candidate)| {
                                (candidate.table_name() == table).then_some(table_id)
                            })?;
                    let concerned = reaching.contains(&table_id)
                        && self.policy_concerns(event, table_id, &route.principal);
                    if !concerned {
                        return None;
                    }
                    // A subscription whose own term watches the moved grant's
                    // table is served incrementally by the membership move or
                    // seed reread this same event produces (R27 decision 2).
                    // The resend would double-deliver what the move already
                    // sends, and the phase's proof asserts its absence.
                    if route.term_tables.contains(&moved_table) {
                        return None;
                    }
                    let sent = route.tx.send(Outbound::Resnapshot {
                        sub_id: route.label.clone(),
                        owner: route.owner(),
                        reason: FullResyncReason::AuthorizationChange,
                        permit: None,
                    });
                    sent.then(|| {
                        (
                            route.principal.session_id(),
                            route.principal.identity().map(|identity| identity.user_id),
                            route.label.clone(),
                        )
                    })
                })
                .collect()
        };
        let grant_row = self.event_table(event);
        for (session, user_id, label) in told {
            tracing::info!(
                sub_id = %label,
                grant_table = %grant_row,
                "a permission change reached this subscription, replacing its rows"
            );
            self.guard.record(AuthEvent::permission_change(
                session,
                user_id,
                grant_row.as_str(),
            ));
        }
    }

    /// Subscribe to recorded and acknowledged commits through a 64-entry stream whose lag is explicit and whose replays may repeat.
    pub fn ingested_commits(&self) -> tokio::sync::broadcast::Receiver<PgCommit> {
        self.ingested_commits
            .get_or_init(|| tokio::sync::broadcast::channel(64).0)
            .subscribe()
    }

    /// Drive a CDC source to completion, dispatching every row and, at each
    /// commit, recording it and acking it so the upstream can recycle its log.
    ///
    /// When `dispatch_event` returns [`SessionError::AuthUnavailable`] or
    /// [`SessionError::ReadUnavailable`] the loop holds the event, broadcasts
    /// [`ControlMessage::DeliveryPaused`] to every live session with the
    /// matching cause (once per outage, not per retry), and retries after the
    /// shared backoff. On recovery it broadcasts
    /// [`ControlMessage::DeliveryResumed`] and moves on. The source checkpoint
    /// is not acknowledged until dispatch succeeds, so the replication slot never
    /// advances past an unanswered event. Neither pause touches the stream.
    ///
    /// # Errors
    ///
    /// [`SessionError`] when a non-auth dispatch fails or the source errors.
    pub async fn ingest<Src>(
        &self,
        source: &mut Src,
        on_event: &mut impl FnMut(ReconnectEvent<'_>),
    ) -> Result<(), SessionError>
    where
        Src: crate::durable::AlignedFeed,
        Src::Relation: StreamSignal,
        Src::Error: core::fmt::Display,
    {
        if let Some(durable) = self.durable.get() {
            durable.lock().await.resume_after(self.resume.get());
        }
        loop {
            let item = match self.advance_in_flight(source, on_event).await? {
                Read::Live(deadline) => {
                    // Woken when an admission or a follow arms or its capture ends, and at its deadline.
                    let wake = self.registration_wake.notified();
                    tokio::select! {
                        item = source.next_item() => item,
                        () = wake => continue,
                        () = crate::registration::until(deadline) => continue,
                    }
                }
                Read::Before { boundary, deadline } => tokio::select! {
                    item = source.next_item_before(boundary) => match item {
                        // Every commit below the consistent point is delivered, so the engine stands at the capture's boundary.
                        Ok(None) => {
                            self.serve_captured::<Src>(on_event).await?;
                            continue;
                        }
                        item => item,
                    },
                    () = tokio::time::sleep_until(deadline) => continue,
                },
            };
            match item {
                Ok(Some(SourceItem::Commit(commit))) => {
                    if self.defer_commit::<Src>(commit).await {
                        continue;
                    }
                    self.finish_commit(commit, source, on_event).await?;
                    self.resume.set(Some(commit.position()));
                    *self.last_commit.lock() = Some(commit.position());
                    self.announce(commit);
                }
                Ok(Some(SourceItem::Event(event)))
                    if self.refused.holds(&self.event_table(&event)) =>
                {
                    // A table this process refused stays refused when a later
                    // guard accepts it again, until a restart.
                    self.handled(event.position(), None).await;
                }
                Ok(Some(SourceItem::Event(event))) => {
                    self.dispatch_holding(&event, on_event).await?;
                    // A row is acknowledged with its commit, since acknowledging it alone moves nothing.
                    self.handled(event.position(), Some(event)).await;
                }
                Ok(Some(SourceItem::Relation(item))) => self.handle_drift(item).await?,
                Ok(None) => return Ok(()),
                Err(err) => return Err(SessionError::Transport(err.to_string())),
            }
        }
    }

    /// Dispatch `event`, holding the stream through an unreachable auth service or a transient computed read until it goes through.
    async fn dispatch_holding(
        &self,
        event: &PgChangeEvent,
        on_event: &mut impl FnMut(ReconnectEvent<'_>),
    ) -> Result<(), SessionError> {
        // One hold loop for both pause causes (R89 decision 2):
        // an unreachable auth service and a transient computed
        // read share the arm, each with its own cause and shared
        // schedule, and the change stream is never touched.
        let mut auth_backoff = self.auth_retry.start();
        let mut read_backoff = self.read_retry.start();
        let mut paused: Option<PauseCause> = None;
        loop {
            let attempt = async {
                // Kept across pauses and reconnects so no stage of the event runs twice.
                let mut held = self.held.lock().await;
                if held
                    .as_ref()
                    .is_some_and(|progress| progress.position != event.position())
                {
                    *held = None;
                }
                let progress = held.get_or_insert_with(|| EventProgress::new(event.position()));
                self.dispatch_with_grants(event, progress).await?;
                *held = None;
                Ok(())
            };
            match attempt.await {
                Ok(()) => {
                    if paused.take().is_some() {
                        self.broadcast_control(ControlMessage::DeliveryResumed)
                            .await;
                    }
                    break;
                }
                Err(SessionError::AuthUnavailable { cause, reason: err }) => {
                    // The internal schedules carry no attempt cap. A capped one
                    // would keep the pause held at the ceiling.
                    let backoff = auth_backoff
                        .next_wait()
                        .unwrap_or_else(|| self.auth_retry.max_backoff());
                    if paused != Some(cause) {
                        self.broadcast_control(ControlMessage::DeliveryPaused { cause })
                            .await;
                        paused = Some(cause);
                    }
                    on_event(ReconnectEvent::AuthRetrying {
                        attempt: auth_backoff.attempt(),
                        backoff,
                        error: &err,
                    });
                    tokio::time::sleep(backoff).await;
                }
                Err(SessionError::ReadUnavailable(err)) => {
                    let backoff = read_backoff
                        .next_wait()
                        .unwrap_or_else(|| self.read_retry.max_backoff());
                    if paused != Some(PauseCause::DatabaseUnreachable) {
                        self.broadcast_control(ControlMessage::DeliveryPaused {
                            cause: PauseCause::DatabaseUnreachable,
                        })
                        .await;
                        paused = Some(PauseCause::DatabaseUnreachable);
                    }
                    on_event(ReconnectEvent::ReadRetrying {
                        attempt: read_backoff.attempt(),
                        backoff,
                        error: &err,
                    });
                    tokio::time::sleep(backoff).await;
                }
                Err(other) => return Err(other),
            }
        }
        Ok(())
    }

    /// Resume after the row event at `position`, holding `dispatched` for the durable engine's next commit.
    async fn handled(&self, position: PgCommitPosition, dispatched: Option<PgChangeEvent>) {
        if let Some(durable) = self.durable.get() {
            let mut host = durable.lock().await;
            match dispatched {
                Some(event) => host.hold(event),
                None => host.pass(position),
            }
        }
        self.resume.set(Some(position));
    }

    /// Close `commit`, recording it before acknowledging it so the slot never resumes past a commit the log does not hold, and settle its writers.
    async fn finish_commit<Src>(
        &self,
        commit: PgCommit,
        source: &mut Src,
        on_event: &mut impl FnMut(ReconnectEvent<'_>),
    ) -> Result<(), SessionError>
    where
        Src: CdcSource<Event = PgChangeEvent, Commit = PgCommit>,
        Src::Error: core::fmt::Display,
    {
        self.close_transaction(commit, on_event).await?;
        self.settle_commit(commit.position().xid()).await;
        source
            .ack(commit.position())
            .await
            .map_err(|err| SessionError::Transport(err.to_string()))
    }

    /// Tell the subscribers of [`ingested_commits`](Self::ingested_commits) that `commit` is recorded and acknowledged.
    fn announce(&self, commit: PgCommit) {
        if let Some(commits) = self.ingested_commits.get() {
            let _ = commits.send(commit);
        }
    }

    /// Defer `commit` with its transaction's events when the capture in flight holds it, answering whether it did.
    async fn defer_commit<Src: crate::durable::AlignedFeed>(&self, commit: PgCommit) -> bool {
        let Some(durable) = self.durable.get() else {
            return false;
        };
        let mut slot = self.in_flight.lock().await;
        let Some(registration) = slot.as_mut().filter(|registration| registration.defers()) else {
            return false;
        };
        let item = SourceItem::<PgChangeEvent, PgCommit, Src::Relation>::Commit(commit);
        if !Src::at_or_past(&item, registration.floor) {
            return false;
        }
        let events = durable.lock().await.defer();
        registration
            .deferred
            .push_back(crate::registration::Deferred { commit, events });
        // The capture in flight keeps the commit across a reconnect, so the feed resumes after it.
        self.resume.set(Some(commit.position()));
        true
    }

    /// Fold the deferred commit `deferred`, keeping its events in it when the fold fails so a retry finds them.
    async fn finish_deferred<Src>(
        &self,
        durable: &Mutex<crate::durable::DurableHost>,
        deferred: &mut crate::registration::Deferred,
        source: &mut Src,
        on_event: &mut impl FnMut(ReconnectEvent<'_>),
    ) -> Result<(), SessionError>
    where
        Src: CdcSource<Event = PgChangeEvent, Commit = PgCommit>,
        Src::Error: core::fmt::Display,
    {
        durable
            .lock()
            .await
            .resume_deferred(core::mem::take(&mut deferred.events));
        let finished = self.finish_commit(deferred.commit, source, on_event).await;
        if finished.is_err() {
            deferred.events = durable.lock().await.defer();
        }
        finished?;
        self.announce(deferred.commit);
        Ok(())
    }

    /// Move the capture in flight on between transactions, starting its capture, folding the deferred commits, and admitting or following, and answer what the loop reads next.
    async fn advance_in_flight<Src>(
        &self,
        source: &mut Src,
        on_event: &mut impl FnMut(ReconnectEvent<'_>),
    ) -> Result<crate::registration::Read, SessionError>
    where
        Src: crate::durable::AlignedFeed,
        Src::Error: core::fmt::Display,
    {
        use crate::registration::{Phase, Purpose, Read};
        let Some(durable) = self.durable.get() else {
            return Ok(Read::Live(None));
        };
        let mut slot = self.in_flight.lock().await;
        loop {
            let Some(in_flight) = slot.as_mut() else {
                return Ok(Read::Live(None));
            };
            if durable.lock().await.inside_transaction() {
                return Ok(Read::Live(None));
            }
            if in_flight.lapsed() {
                in_flight.answer(Err(crate::durable::DurableCallError::TimedOut));
            }
            let deadline = in_flight.deadline;
            match core::mem::replace(&mut in_flight.phase, Phase::Answered) {
                Phase::Armed => {
                    Box::pin(self.arm_follow_capture(durable, in_flight, source, on_event)).await?;
                }
                Phase::Requested {
                    catalog,
                    tables,
                    names,
                } => {
                    in_flight.phase = self.start_capture(source, catalog, tables, &names);
                    return Ok(Read::Live(Some(deadline)));
                }
                Phase::Capturing { task, done }
                    if !done.load(Ordering::Acquire) && !task.is_finished() =>
                {
                    if matches!(in_flight.purpose, Purpose::Follow(_))
                        && tokio::time::Instant::now() >= deadline
                    {
                        task.abort();
                        Box::pin(self.follow_capture_failed(
                            durable,
                            in_flight,
                            &"the capture did not reach its consistent point before its deadline",
                            true,
                            on_event,
                        ))
                        .await?;
                        continue;
                    }
                    in_flight.phase = Phase::Capturing { task, done };
                    return Ok(Read::Live(Some(deadline)));
                }
                Phase::Capturing { task, .. } => match task.await {
                    Ok(captured) => {
                        Box::pin(self.capture_ended(durable, in_flight, captured, on_event))
                            .await?;
                    }
                    Err(error) => std::panic::resume_unwind(error.into_panic()),
                },
                Phase::Captured(captured) => {
                    let boundary = captured.boundary;
                    if matches!(in_flight.purpose, Purpose::Follow(_)) {
                        match Box::pin(
                            self.follow_when_reached::<Src>(durable, in_flight, captured, on_event),
                        )
                        .await?
                        {
                            Some(read) => return Ok(read),
                            None => continue,
                        }
                    }
                    while let Some(deferred) = in_flight.deferred.front_mut() {
                        let item = SourceItem::<PgChangeEvent, PgCommit, Src::Relation>::Commit(
                            deferred.commit,
                        );
                        if Src::at_or_past(&item, boundary) {
                            break;
                        }
                        let finished =
                            Box::pin(self.finish_deferred(durable, deferred, source, on_event))
                                .await;
                        if let Err(error) = finished {
                            in_flight.phase = Phase::Captured(captured);
                            return Err(error);
                        }
                        in_flight.deferred.pop_front();
                    }
                    if in_flight.deferred.is_empty() {
                        in_flight.phase = Phase::Captured(captured);
                        return Ok(Read::Before { boundary, deadline });
                    }
                    // A deferred commit at or past the consistent point proves every commit below it delivered.
                    Box::pin(self.admit(durable, in_flight, captured)).await;
                }
                Phase::Answered => {
                    Box::pin(self.fold_deferred(durable, in_flight, source, on_event)).await?;
                    *slot = None;
                    return Ok(Read::Live(None));
                }
            }
        }
    }

    /// Fold every commit the settled capture in flight deferred, resuming the delivery a follow's failed captures paused.
    async fn fold_deferred<Src>(
        &self,
        durable: &Mutex<crate::durable::DurableHost>,
        in_flight: &mut crate::registration::InFlight,
        source: &mut Src,
        on_event: &mut impl FnMut(ReconnectEvent<'_>),
    ) -> Result<(), SessionError>
    where
        Src: CdcSource<Event = PgChangeEvent, Commit = PgCommit>,
        Src::Error: core::fmt::Display,
    {
        while let Some(deferred) = in_flight.deferred.front_mut() {
            Box::pin(self.finish_deferred(durable, deferred, source, on_event)).await?;
            in_flight.deferred.pop_front();
        }
        if let crate::registration::Purpose::Follow(follow) = &in_flight.purpose
            && follow.paused
        {
            self.broadcast_control(ControlMessage::DeliveryResumed)
                .await;
        }
        Ok(())
    }

    /// Take the outcome of the capture in flight, failing an admission's caller or retrying a follow's capture when it failed.
    async fn capture_ended(
        &self,
        durable: &Mutex<crate::durable::DurableHost>,
        in_flight: &mut crate::registration::InFlight,
        captured: Result<crate::durable::Captured, crate::durable::CaptureError>,
        on_event: &mut impl FnMut(ReconnectEvent<'_>),
    ) -> Result<(), SessionError> {
        use crate::registration::{Phase, Purpose};
        match (captured, &mut in_flight.purpose) {
            (Ok(captured), Purpose::Admission(_)) => in_flight.phase = Phase::Captured(captured),
            (Ok(captured), Purpose::Follow(follow)) => {
                follow.failures = 0;
                if core::mem::take(&mut follow.paused) {
                    self.broadcast_control(ControlMessage::DeliveryResumed)
                        .await;
                }
                in_flight.phase = Phase::Captured(captured);
            }
            (Err(error), Purpose::Admission(_)) => {
                in_flight.answer(Err(crate::durable::DurableCallError::Capture(error)));
            }
            (Err(error), Purpose::Follow(_)) => {
                let transient = error.is_transient();
                Box::pin(
                    self.follow_capture_failed(durable, in_flight, &error, transient, on_event),
                )
                .await?;
            }
        }
        Ok(())
    }

    /// Follow from `captured` once a deferred commit at or past its consistent point proves every commit below it delivered, or answer the read toward it.
    async fn follow_when_reached<Src: crate::durable::AlignedFeed>(
        &self,
        durable: &Mutex<crate::durable::DurableHost>,
        in_flight: &mut crate::registration::InFlight,
        captured: crate::durable::Captured,
        on_event: &mut impl FnMut(ReconnectEvent<'_>),
    ) -> Result<Option<crate::registration::Read>, SessionError> {
        let boundary = captured.boundary;
        let reached = in_flight.deferred.back().is_some_and(|deferred| {
            Src::at_or_past(
                &SourceItem::<PgChangeEvent, PgCommit, Src::Relation>::Commit(deferred.commit),
                boundary,
            )
        });
        if reached {
            Box::pin(self.follow_captured::<Src>(durable, in_flight, captured, on_event)).await?;
            return Ok(None);
        }
        in_flight.phase = crate::registration::Phase::Captured(captured);
        // A follow reads on toward its consistent point however long the feed takes.
        let deadline = tokio::time::Instant::now() + durable.lock().await.capture_deadline();
        Ok(Some(crate::registration::Read::Before {
            boundary,
            deadline,
        }))
    }

    /// Start capturing `tables`, stored as `names`, on a task of its own that wakes the loop once done.
    fn start_capture<Src: crate::durable::AlignedFeed>(
        &self,
        source: &mut Src,
        catalog: Arc<subql::PgDieselDatabase>,
        tables: Vec<subql::TableId>,
        names: &[(String, String)],
    ) -> crate::registration::Phase {
        let names: Vec<(&str, &str)> = names
            .iter()
            .map(|(schema, table)| (schema.as_str(), table.as_str()))
            .collect();
        let capture = source.capture_aligned(&names);
        let wake = Arc::clone(&self.registration_wake);
        let done = Arc::new(AtomicBool::new(false));
        let task = tokio::spawn({
            let done = Arc::clone(&done);
            async move {
                let captured = crate::durable::read_capture(capture, &catalog, &tables).await;
                // The loop woken here may find the task not yet finished, so it reads this flag instead.
                done.store(true, Ordering::Release);
                wake.notify_one();
                captured
            }
        });
        crate::registration::Phase::Capturing { task, done }
    }

    /// Serve the captured admission or follow in flight, once the feed delivered every commit below its consistent point.
    async fn serve_captured<Src: crate::durable::AlignedFeed>(
        &self,
        on_event: &mut impl FnMut(ReconnectEvent<'_>),
    ) -> Result<(), SessionError> {
        use crate::registration::{Phase, Purpose};
        let Some(durable) = self.durable.get() else {
            return Ok(());
        };
        let mut slot = self.in_flight.lock().await;
        let Some(in_flight) = slot.as_mut() else {
            return Ok(());
        };
        match core::mem::replace(&mut in_flight.phase, Phase::Answered) {
            Phase::Captured(captured) if matches!(in_flight.purpose, Purpose::Follow(_)) => {
                Box::pin(self.follow_captured::<Src>(durable, in_flight, captured, on_event))
                    .await?;
            }
            Phase::Captured(captured) => Box::pin(self.admit(durable, in_flight, captured)).await,
            phase => in_flight.phase = phase,
        }
        Ok(())
    }

    /// Admit the registration in flight from `captured` at the engine's boundary and answer its caller, refusing it when drift refused a table it reads.
    async fn admit(
        &self,
        durable: &Mutex<crate::durable::DurableHost>,
        in_flight: &mut crate::registration::InFlight,
        captured: crate::durable::Captured,
    ) {
        let lapsed = in_flight.lapsed();
        let crate::registration::Purpose::Admission(admission) = &in_flight.purpose else {
            return;
        };
        let outcome = if lapsed {
            Err(crate::durable::DurableCallError::TimedOut)
        } else {
            // Checked under the host's lock, which a refusal's retirement takes after recording the table.
            let mut host = durable.lock().await;
            match admission
                .registrant
                .tables
                .iter()
                .find(|table| self.refused.refuses(table))
            {
                Some(table) => Err(crate::durable::DurableCallError::RefusedTable(
                    table.clone(),
                )),
                None => {
                    host.admit(
                        &admission.registrant,
                        admission.spec.clone(),
                        captured.tables,
                        admission.generation,
                        || async move { self.materializer.lock().await.durable_compiler() },
                    )
                    .await
                }
            }
        };
        in_flight.answer(outcome);
    }

    /// Fold the commits the follow in flight deferred before its notice, under the RLS policies the engine judges by, then ask the engine which tables the edited ones read, following at once when none.
    ///
    /// The phase stays armed when this fails, so the follow starts over.
    async fn arm_follow_capture<Src>(
        &self,
        durable: &Mutex<crate::durable::DurableHost>,
        in_flight: &mut crate::registration::InFlight,
        source: &mut Src,
        on_event: &mut impl FnMut(ReconnectEvent<'_>),
    ) -> Result<(), SessionError>
    where
        Src: crate::durable::AlignedFeed,
        Src::Error: core::fmt::Display,
    {
        use crate::registration::{Phase, Purpose};
        let Purpose::Follow(follow) = &mut in_flight.purpose else {
            return Ok(());
        };
        while follow.prior > 0
            && let Some(deferred) = in_flight.deferred.front_mut()
        {
            if let Err(error) =
                Box::pin(self.finish_deferred(durable, deferred, source, on_event)).await
            {
                in_flight.phase = Phase::Armed;
                return Err(error);
            }
            in_flight.deferred.pop_front();
            follow.prior -= 1;
        }
        let (tables, deadline) = {
            let mut host = durable.lock().await;
            // A replaced or restored engine was built by a compiler judging by the edited RLS policies.
            if host.generation() != follow.generation {
                return Ok(());
            }
            match host.follow_dependencies(Arc::clone(&follow.database)) {
                Ok(tables) => (
                    tables,
                    tokio::time::Instant::now() + host.capture_deadline(),
                ),
                Err(error) => {
                    in_flight.phase = Phase::Armed;
                    return Err(error.into());
                }
            }
        };
        if tables.is_empty() {
            return self
                .follow_from(durable, in_flight, Vec::new(), on_event)
                .await;
        }
        let catalog = Arc::clone(&self.catalog);
        match crate::durable::capture_names(&catalog, &tables) {
            Ok(names) => {
                in_flight.deadline = deadline;
                in_flight.phase = Phase::Requested {
                    catalog,
                    tables,
                    names,
                };
                Ok(())
            }
            Err(error) => self.follow_refused(durable, in_flight, &error).await,
        }
    }

    /// Follow from `captured`, rewound to the engine's boundary through the commits deferred below its consistent point.
    async fn follow_captured<Src: crate::durable::AlignedFeed>(
        &self,
        durable: &Mutex<crate::durable::DurableHost>,
        in_flight: &mut crate::registration::InFlight,
        captured: crate::durable::Captured,
        on_event: &mut impl FnMut(ReconnectEvent<'_>),
    ) -> Result<(), SessionError> {
        let mut at = None;
        let mut events = Vec::new();
        for deferred in &in_flight.deferred {
            let item =
                SourceItem::<PgChangeEvent, PgCommit, Src::Relation>::Commit(deferred.commit);
            if Src::at_or_past(&item, captured.boundary) {
                break;
            }
            at = Some(deferred.commit.position());
            events.extend(deferred.events.iter().cloned());
        }
        let rewound = {
            let host = durable.lock().await;
            let Some(at) = at.or_else(|| host.engine().map(|engine| *engine.checkpoint_position()))
            else {
                in_flight.phase = crate::registration::Phase::Armed;
                return Err(crate::durable::DurableHostError::Unsettled.into());
            };
            host.rewind(captured.tables, &at, &events)
        };
        match rewound {
            Ok(tables) => self.follow_from(durable, in_flight, tables, on_event).await,
            Err(error) => self.follow_refused(durable, in_flight, &error).await,
        }
    }

    /// Follow the edited RLS policies from `tables`, the rows at the engine's boundary of the tables they read, retrying a transient store failure with delivery paused, and tell the owners of the waking queries the follow retired.
    ///
    /// A follow whose tables changed meanwhile, or that failed, is armed again.
    async fn follow_from(
        &self,
        durable: &Mutex<crate::durable::DurableHost>,
        in_flight: &mut crate::registration::InFlight,
        tables: Vec<subql::ReplayTable<Pg18>>,
        on_event: &mut impl FnMut(ReconnectEvent<'_>),
    ) -> Result<(), SessionError> {
        use crate::durable::Followed;
        use crate::registration::{Phase, Purpose};
        let Purpose::Follow(follow) = &in_flight.purpose else {
            return Ok(());
        };
        let tables = &tables;
        let followed = self
            .retrying_durable(durable, on_event, |mut host| {
                Box::pin(async move {
                    let judge = self.materializer.lock().await.durable_compiler();
                    let followed = Box::pin(host.follow(
                        Arc::clone(&follow.database),
                        tables.clone(),
                        follow.generation,
                        judge,
                        || async move { self.materializer.lock().await.durable_compiler() },
                    ))
                    .await;
                    (host, followed)
                })
            })
            .await;
        match followed {
            // The kept waking queries now read the tables the edited RLS policies name, some of which drift may have refused.
            Ok(Followed::Persisted) if !self.refused.tables().is_empty() => {
                Box::pin(self.retire_refused_readers()).await
            }
            Ok(Followed::Persisted | Followed::Superseded) => Ok(()),
            Ok(Followed::Uncaptured(_)) => {
                in_flight.phase = Phase::Armed;
                Ok(())
            }
            Err(error) => {
                in_flight.phase = Phase::Armed;
                Err(error.into())
            }
        }
    }

    /// Run `attempt` on the durable host until the store stops failing transiently, delivery paused and retried on the read backoff meanwhile, then tell the owners of the waking queries it retired.
    async fn retrying_durable<'host, T>(
        &self,
        durable: &'host Mutex<crate::durable::DurableHost>,
        on_event: &mut impl FnMut(ReconnectEvent<'_>),
        mut attempt: impl FnMut(
            tokio::sync::MutexGuard<'host, crate::durable::DurableHost>,
        ) -> crate::authn::provider::BoxFuture<
            'host,
            (
                tokio::sync::MutexGuard<'host, crate::durable::DurableHost>,
                Result<T, crate::durable::DurableHostError>,
            ),
        >,
    ) -> Result<T, crate::durable::DurableHostError> {
        let mut backoff = self.read_retry.start();
        let mut paused = false;
        // Held across the retries, so no acknowledgement or removal lands between a failed write and its settling.
        let mut host = durable.lock().await;
        let settled = loop {
            let (held, attempted) = attempt(host).await;
            host = held;
            match attempted {
                Err(crate::durable::DurableHostError::Store(error)) if error.is_transient() => {
                    let wait = backoff
                        .next_wait()
                        .unwrap_or_else(|| self.read_retry.max_backoff());
                    if !paused {
                        self.broadcast_control(ControlMessage::DeliveryPaused {
                            cause: PauseCause::DatabaseUnreachable,
                        })
                        .await;
                        paused = true;
                    }
                    on_event(ReconnectEvent::ReadRetrying {
                        attempt: backoff.attempt(),
                        backoff: wait,
                        error: &error.to_string(),
                    });
                    tokio::time::sleep(wait).await;
                }
                settled => break settled,
            }
        };
        let retired = host.take_retired();
        drop(host);
        waking::tell_retired(&self.sessions, retired).await;
        if paused {
            self.broadcast_control(ControlMessage::DeliveryResumed)
                .await;
        }
        settled
    }

    /// Retry the follow's capture after `error` with the read backoff, delivery paused and the feed unread meanwhile, or replace the engine when capturing again cannot help.
    async fn follow_capture_failed(
        &self,
        durable: &Mutex<crate::durable::DurableHost>,
        in_flight: &mut crate::registration::InFlight,
        error: &(dyn core::fmt::Display + Sync),
        transient: bool,
        on_event: &mut impl FnMut(ReconnectEvent<'_>),
    ) -> Result<(), SessionError> {
        use crate::registration::{Phase, Purpose};
        if !transient {
            return self.follow_refused(durable, in_flight, error).await;
        }
        let Purpose::Follow(follow) = &mut in_flight.purpose else {
            return Ok(());
        };
        follow.failures = follow.failures.saturating_add(1);
        let wait = self.read_retry.backoff(follow.failures);
        if !follow.paused {
            self.broadcast_control(ControlMessage::DeliveryPaused {
                cause: PauseCause::DatabaseUnreachable,
            })
            .await;
            follow.paused = true;
        }
        on_event(ReconnectEvent::ReadRetrying {
            attempt: follow.failures,
            backoff: wait,
            error: &error.to_string(),
        });
        tokio::time::sleep(wait).await;
        in_flight.phase = Phase::Armed;
        Ok(())
    }

    /// Retire every waking query as `policies_changed` into a fresh engine judging by the edited RLS policies, since the follow cannot be built from a capture, and tell their owners.
    async fn follow_refused(
        &self,
        durable: &Mutex<crate::durable::DurableHost>,
        in_flight: &mut crate::registration::InFlight,
        error: &(dyn core::fmt::Display + Sync),
    ) -> Result<(), SessionError> {
        tracing::error!(
            %error,
            "the waking queries cannot follow the edited RLS policies, so every one retires"
        );
        let compiler = self.materializer.lock().await.durable_compiler();
        let mut host = durable.lock().await;
        let replaced = host
            .replace_retiring(compiler, crate::durable::Retirement::PoliciesChanged)
            .await;
        let retired = host.take_retired();
        drop(host);
        waking::tell_retired(&self.sessions, retired).await;
        if let Err(error) = replaced {
            in_flight.phase = crate::registration::Phase::Armed;
            return Err(error.into());
        }
        Ok(())
    }

    /// Follow `database` from this edit's notice, deferring every later commit until the durable engine follows it.
    async fn arm_follow(&self, database: Arc<PgDieselDatabase>, changed: &[String]) {
        let Some(durable) = self.durable.get() else {
            return;
        };
        let mut slot = self.in_flight.lock().await;
        let generation = {
            let mut host = durable.lock().await;
            host.edited(changed.iter().cloned());
            host.generation()
        };
        if let Some(in_flight) = slot.as_mut() {
            in_flight.rearm(database, generation);
        } else {
            // A registration holding the turn finds the slot taken and answers superseded.
            let turn = Arc::clone(&self.registration_turn).try_lock_owned().ok();
            *slot = Some(crate::registration::InFlight::follow(
                database, generation, turn,
            ));
        }
        drop(slot);
        self.registration_wake.notify_one();
    }

    /// Record `commit` as the log's last, through the durable engine's receipt when one is hosted, pausing delivery while the receipt cannot be written.
    async fn close_transaction(
        &self,
        commit: PgCommit,
        on_event: &mut impl FnMut(ReconnectEvent<'_>),
    ) -> Result<(), SessionError> {
        let Some(durable) = self.durable.get() else {
            return self.oplog.record_commit(commit).await.map_err(oplog_err);
        };
        let generation = durable.lock().await.generation();
        // Boxed, so the ingest future stays small when no durable engine is hosted.
        let folded = Box::pin(self.retrying_durable(durable, on_event, |mut host| {
            Box::pin(async move {
                let folded = host
                    .fold(commit, || async move {
                        self.materializer.lock().await.durable_compiler()
                    })
                    .await;
                (host, folded)
            })
        }))
        .await;
        if let crate::durable::Folded::Replaced(error) = folded? {
            tracing::error!(
                %error,
                "the durable engine could not fold a commit, so every waking query was retired"
            );
        }
        let (changed, store) = {
            let mut host = durable.lock().await;
            // A restored receipt of another engine names no changed instance, so the store tells who is owed.
            if host.generation() != generation
                && let Some(wakes) = self.wakes.get()
            {
                wakes.scan();
            }
            let changed = host.take_changed();
            if changed.is_empty() {
                return Ok(());
            }
            (changed, host.store().clone())
        };
        let owners = waking::tell_changed(&store, &self.sessions, changed).await;
        if let Some(wakes) = self.wakes.get() {
            match owners {
                Some(owners) => {
                    for (_, owner) in owners {
                        wakes.changed(owner);
                    }
                }
                None => wakes.scan(),
            }
        }
        Ok(())
    }

    /// Ingest CDC events, reconnecting the source with backoff when the stream
    /// fails.
    ///
    /// `connect` produces a fresh source each time and is handed where to
    /// resume, a [`ResumePoint`] whose [`get`](ResumePoint::get) goes to the
    /// source's `start`. It names the last row or commit this manager handled,
    /// or nothing before the first, when the slot's confirmed position decides.
    /// Resuming exactly after it keeps an engine cursor from ever seeing a
    /// position twice, and loses nothing because the slot was only released
    /// past commits already handled. Read it after any
    /// [`check_before_stream`](Self::check_before_stream), which clears it when
    /// the timeline changed or the feed skipped a stretch. `on_event` observes each retry and the final give-up, for logging
    /// or metrics. Returns `Ok(())` when a source signals a clean shutdown, or
    /// an error only once `policy` exhausts its attempts (a policy with no
    /// `max_attempts` retries forever). While it runs, the membership terms
    /// whose member policies read the clock are reread once per
    /// [`SessionConfig::with_clock_term_period`], under the same gate as each
    /// event.
    ///
    /// # Errors
    ///
    /// [`SessionError`] when the reconnect policy gives up, or when a dispatch
    /// fails.
    pub async fn ingest_with_reconnect<Src, Connect, F, E>(
        &self,
        connect: Connect,
        policy: &ReconnectPolicy,
        on_event: impl FnMut(ReconnectEvent<'_>),
    ) -> Result<(), SessionError>
    where
        Src: crate::durable::AlignedFeed,
        Src::Relation: StreamSignal,
        Src::Error: core::fmt::Display,
        Connect: FnMut(ResumePoint) -> F,
        F: core::future::Future<Output = Result<Src, E>>,
        E: core::fmt::Display,
    {
        // Boxed once per call, so the select beside the clock rereads stays
        // small for every caller that holds it.
        let ingest = Box::pin(self.reconnecting_ingest(connect, policy, on_event));
        tokio::select! {
            outcome = ingest => outcome,
            never = self.reread_clock_terms_forever() => match never {},
        }
    }

    /// [`ingest_with_reconnect`](Self::ingest_with_reconnect) without the clock rereads.
    async fn reconnecting_ingest<Src, Connect, F, E>(
        &self,
        mut connect: Connect,
        policy: &ReconnectPolicy,
        mut on_event: impl FnMut(ReconnectEvent<'_>),
    ) -> Result<(), SessionError>
    where
        Src: crate::durable::AlignedFeed,
        Src::Relation: StreamSignal,
        Src::Error: core::fmt::Display,
        Connect: FnMut(ResumePoint) -> F,
        F: core::future::Future<Output = Result<Src, E>>,
        E: core::fmt::Display,
    {
        let mut episode = policy.start();
        loop {
            let error = match connect(self.resume.clone()).await {
                Ok(mut source) => {
                    // A (re)connect may have skipped a stretch, so the open
                    // provisional questions re-read once and push what settled
                    // meanwhile (R77 decision 11).
                    self.revalidate_all_provisional().await;
                    let started = Instant::now();
                    match self.ingest(&mut source, &mut on_event).await {
                        Ok(()) => return Ok(()),
                        // The same event meets the same refusal after a reconnect (R6 decision 4).
                        Err(
                            err @ (SessionError::ChangeStreamUnusable(_)
                            | SessionError::DriftUnserved(_)
                            | SessionError::AuthorizationUnanswerable { .. }),
                        ) => return Err(err),
                        Err(err) => {
                            if started.elapsed() >= policy.healthy_after {
                                episode.reset();
                            }
                            err.to_string()
                        }
                    }
                }
                Err(err) => err.to_string(),
            };
            // The failed connect is itself an attempt, so Some(n) stops on
            // the nth failure. The driver's own cap counts the waits it
            // hands out, one fewer than this loop's failures, so the limit
            // is checked against the failures here.
            let failures = episode.attempt() + 1;
            let Some(backoff) = episode
                .next_wait()
                .filter(|_| !attempt_limit_reached(policy.max_attempts(), failures))
            else {
                on_event(ReconnectEvent::GaveUp {
                    attempts: failures,
                    error: &error,
                });
                return Err(SessionError::Transport(format!(
                    "cdc ingest gave up after {failures} attempts: {error}"
                )));
            };
            on_event(ReconnectEvent::Retrying {
                attempt: episode.attempt(),
                backoff,
                error: &error,
            });
            tokio::time::sleep(backoff).await;
        }
    }

    /// The name the catalog stores for `table`, for a message a person reads.
    fn table_name(&self, table: TableId) -> String {
        subql::catalog_helpers::table_name::<Pg18>(self.catalog.as_ref(), table)
            .unwrap_or_else(|| format!("table {table}"))
    }

    /// Refuse `table` for `reasons`, with every table whose policy reads it
    /// when its identity weakened, and end every subscription reading one
    /// with [`SUBSCRIPTION_REFUSED_SCHEMA`] (R107 decisions 6, 10 and 11).
    ///
    /// Each refusal is persisted before any subscription ends, so the process
    /// that next serves the table resyncs every cursor older than its return.
    /// Every call persists every table this process refused and ends every
    /// subscription still reading one, so a call that failed part way
    /// completes on the next. A subscription already ended draws no second
    /// frame. Every waking query reading a refused table retires as
    /// [`Retirement::TableRefused`](crate::durable::Retirement::TableRefused),
    /// on every call, so a retirement an earlier call failed to store completes.
    ///
    /// # Errors
    ///
    /// [`SessionError::Oplog`] when a refusal could not be persisted, and
    /// [`SessionError::Durable`] when a waking query could not be retired.
    pub async fn refuse_table(
        &self,
        table: TableId,
        reasons: Vec<Incompatibility>,
    ) -> Result<(), SessionError> {
        let (newly_refused, refused, subscriptions) = {
            let materializer = self.materializer.lock().await;
            let newly_refused = materializer.refuse_table(table, reasons.clone());
            let refused = self.refused.tables();
            let subscriptions = materializer.subscriptions_reading(&refused);
            (newly_refused, refused, subscriptions)
        };
        Box::pin(self.retire_refused_readers()).await?;
        for name in &refused {
            self.oplog.record_refusal(name).await.map_err(oplog_err)?;
        }
        if !newly_refused.is_empty() {
            tracing::error!(
                tables = ?newly_refused,
                reasons = ?reasons,
                "the live schema no longer matches the catalog, so these tables are refused \
                 until the server restarts on a matching schema"
            );
        }
        let rows: Vec<(String, RowOwner, OutboundTx)> = self
            .routes
            .lock()
            .await
            .values()
            .filter(|route| subscriptions.contains(&route.sub_id))
            .map(|route| (route.label.clone(), route.owner(), route.tx.clone()))
            .collect();
        for (label, owner, tx) in rows {
            let _ = tx.send(Outbound::Refuse {
                sub_id: label,
                owner,
                refusal: Refusal::Fixed(SUBSCRIPTION_REFUSED_SCHEMA),
            });
        }
        for subscription in subscriptions {
            if self.fail_courier_audit_locked(subscription).await {
                continue;
            }
            let route = { self.computed_routes.lock().await.remove(&subscription) };
            let Some(route) = route else { continue };
            self.materializer.lock().await.unregister(subscription);
            let _ = route.tx.send(Outbound::RefuseComputed {
                sub_id: route.label,
                owner: subscription,
                detail: SUBSCRIPTION_REFUSED_SCHEMA,
            });
        }
        Ok(())
    }

    /// Retire every waking query reading a table this process refused, telling each attached owner.
    ///
    /// # Errors
    ///
    /// [`SessionError::Durable`] when the store or the engine fails, after telling the owners of the queries already retired.
    async fn retire_refused_readers(&self) -> Result<(), SessionError> {
        let Some(durable) = self.durable.get() else {
            return Ok(());
        };
        let tables = self.refused.tables();
        let mut host = durable.lock().await;
        let retired = host
            .retire_reading(
                &tables,
                crate::durable::Retirement::TableRefused,
                || async move { self.materializer.lock().await.durable_compiler() },
            )
            .await;
        let told = host.take_retired();
        drop(host);
        waking::tell_retired(&self.sessions, told).await;
        Ok(retired?)
    }

    /// Act on one drift signal the stream carried.
    ///
    /// # Errors
    ///
    /// [`SessionError::DriftUnserved`] for a signal connetto cannot serve,
    /// which stops the stream, and whatever [`Self::refuse_table`] answers.
    async fn handle_drift(&self, item: impl StreamSignal) -> Result<(), SessionError> {
        match item.drift() {
            None => Ok(()),
            Some(DriftSignal::Refused { table, reasons }) => {
                self.refuse_table(table, reasons).await
            }
            Some(DriftSignal::RulesChanged { database, .. }) => {
                // The signal carries the database alone, so its rules are answered here.
                let read = crate::rules::LiveRead::reading(&self.catalog, database);
                self.follow_rules(read).await
            }
            Some(DriftSignal::ChangesLost { table }) => Err(SessionError::DriftUnserved(format!(
                "lost changes of {}",
                self.table_name(table)
            ))),
            Some(other) => Err(SessionError::DriftUnserved(format!("{other:?}"))),
        }
    }

    /// Follow a live read before a connect exposes its stream.
    ///
    /// # Errors
    ///
    /// Returns a generation the catalog refuses to install or a failed durable write.
    pub async fn follow_live_rules(&self, live: &subql::LiveRules) -> Result<(), SessionError> {
        let read = crate::rules::LiveRead::reading(&self.catalog, Arc::clone(live.database()));
        self.follow_rules(read).await
    }

    /// Settle the boot's read of the live rules, whose generation the build
    /// installed, before the stream starts.
    ///
    /// # Errors
    ///
    /// [`SessionError::Oplog`] when a refusal or a rules record cannot be written.
    pub(crate) async fn settle_boot_rules(
        &self,
        boot: crate::rules::BootRules,
    ) -> Result<(), SessionError> {
        match boot {
            crate::rules::BootRules::Unplannable { changed, database } => {
                let refused = {
                    let mut materializer = self.materializer.lock().await;
                    materializer.follow_grants(&database);
                    materializer.rules_reach(&changed)
                };
                self.refuse_rules_tables(&refused).await
            }
            crate::rules::BootRules::Followed {
                database,
                fingerprints,
                documents,
            } => {
                // The rules changed while no server ran, which only the stored fingerprints
                // show, and a table without one compares against the documents (decision 22).
                let stored = self.oplog.rules_fingerprints().await.map_err(oplog_err)?;
                let changed =
                    crate::rules::changed_fingerprints(&stored, &documents, &fingerprints);
                if let Some(durable) = self.durable.get() {
                    durable.lock().await.edited(changed.iter().cloned());
                }
                self.record_rules(&changed, &fingerprints).await?;
                self.materializer.lock().await.follow_access_rules(database);
                Ok(())
            }
        }
    }

    /// Append a rules record for each served table of `changed` and its policy
    /// readers, store `fingerprints`, and answer the tables recorded.
    async fn record_rules(
        &self,
        changed: &[String],
        fingerprints: &std::collections::BTreeMap<String, String>,
    ) -> Result<Vec<String>, SessionError> {
        let reached: Vec<String> = self
            .materializer
            .lock()
            .await
            .rules_reach(changed)
            .into_iter()
            .filter(|table| !self.refused.holds(table))
            .collect();
        self.oplog
            .record_rules(&reached, fingerprints)
            .await
            .map_err(oplog_err)?;
        Ok(reached)
    }

    fn rules_are_closing(&self) -> bool {
        self.shutting_down.load(Ordering::Acquire)
            || (self.config.schema_major.is_some()
                && self
                    .config
                    .sunset
                    .is_some_and(|sunset| time::OffsetDateTime::now_utc() >= sunset))
    }

    async fn follow_rules(&self, read: crate::rules::LiveRead) -> Result<(), SessionError> {
        let Some(follower) = &self.rules else {
            return Ok(());
        };
        let closing = self.rules_closing.notified();
        tokio::pin!(closing);
        closing.as_mut().enable();
        if self.rules_are_closing() {
            return Ok(());
        }
        tokio::select! {
            () = &mut closing => Ok(()),
            result = self.follow_rules_inner(follower.as_ref(), read) => result,
        }
    }

    async fn follow_rules_inner(
        &self,
        follower: &dyn crate::rules::RulesFollower,
        read: crate::rules::LiveRead,
    ) -> Result<(), SessionError> {
        let _following = self.rules_follow.lock().await;
        if self.rules_are_closing() {
            return Ok(());
        }
        let crate::rules::LiveRead { database, tables } = read;
        let changed: Vec<String> = follower
            .changed(&tables)
            .into_iter()
            .filter(|table| !self.refused.holds(table))
            .collect();
        if changed.is_empty() {
            return Ok(());
        }
        let (live, replacement) = match follower.translate(Arc::clone(&database), &changed) {
            Ok(planned) => planned,
            Err(error) => {
                tracing::error!(error = %error, "live authorization rules cannot be planned");
                let refused = self.materializer.lock().await.rules_reach(&changed);
                self.refuse_rules_tables(&refused).await?;
                return Ok(());
            }
        };
        let unserved =
            |error: crate::rules::SetupError| SessionError::DriftUnserved(error.to_string());
        let fingerprints = live.fingerprints(&tables).map_err(unserved)?;
        let reached = self.record_rules(&changed, &fingerprints).await?;
        let _gate = self.dispatch_gate.lock().await;
        if self.rules_are_closing() {
            return Ok(());
        }
        let subscriptions = {
            let mut materializer = self.materializer.lock().await;
            materializer.follow_access_rules(Arc::clone(&database));
            replacement.install();
            let mut subscriptions = materializer.subscriptions_reading(&reached);
            subscriptions.extend(materializer.older_rules_snapshots());
            subscriptions.sort_unstable();
            subscriptions.dedup();
            subscriptions
        };
        for route in self.routes.lock().await.values() {
            if subscriptions.contains(&route.sub_id)
                && route
                    .table
                    .as_ref()
                    .is_none_or(|table| !self.refused.holds(table))
            {
                let _ = route.tx.send(Outbound::RulesSnapshot {
                    sub_id: route.label.clone(),
                    owner: route.owner(),
                });
            }
        }
        for subscription in subscriptions {
            let route = self.computed_routes.lock().await.remove(&subscription);
            if let Some(route) = route {
                self.materializer.lock().await.unregister(subscription);
                let _ = route.tx.send(Outbound::Rebootstrap {
                    sub_id: route.label,
                    retired_id: subscription,
                });
            }
        }
        self.arm_follow(database, &changed).await;
        follower.accept(live, tables);
        Ok(())
    }

    async fn refuse_rules_tables(&self, tables: &[String]) -> Result<(), SessionError> {
        for name in tables {
            if let Some(table) = subql::catalog_helpers::table_id_for_name::<Postgres>(
                &self.catalog,
                sql_traits::structs::TargetName::new(name, true),
            ) {
                self.refuse_table(table, Vec::new()).await?;
            }
        }
        Ok(())
    }

    /// Take a new guard's refusals for the stretch before the ingest loop
    /// handles them, and serve again every table an earlier process refused
    /// that neither this process nor the guard refuses.
    ///
    /// # Errors
    ///
    /// [`SessionError::Oplog`] when the refusals could not be read or settled.
    pub async fn watch_guard(&self, guard: RefusedTables) -> Result<(), SessionError> {
        let readmitted: Vec<String> = self
            .oplog
            .refusals()
            .await
            .map_err(oplog_err)?
            .into_iter()
            .filter(|table| !self.refused.holds(table) && guard.refusal(table).is_none())
            .collect();
        self.refused.watch(guard);
        if readmitted.is_empty() {
            return Ok(());
        }
        self.oplog.readmit(&readmitted).await.map_err(oplog_err)?;
        tracing::info!(
            tables = ?readmitted,
            "tables an earlier process refused match the catalog again, and every client \
             resuming from before their return resyncs them"
        );
        Ok(())
    }

    /// Send one computed-result change to the session owning its
    /// subscription, if routed.
    async fn deliver_computed(&self, change: ComputedChange) {
        let route = {
            self.computed_routes
                .lock()
                .await
                .get(&change.subscription_id)
                .cloned()
        };
        let Some(route) = route else { return };
        let update = AggregateUpdate {
            sub_id: route.label,
            change: change.change,
        };
        let _ = route.tx.send(Outbound::Aggregate {
            update,
            owner: change.subscription_id,
        });
    }

    /// End one computed subscription because its read was refused, telling the
    /// client only what every refusal tells it.
    ///
    /// The wire carries R38's one fixed phrase and the log carries the cause, so
    /// a caller cannot tell an unusably heavy query from any other refusal while
    /// the developer reads the reason. Called from paths that hold no transport
    /// of their own, so the frame travels the route's channel the same way a
    /// computed value does.
    ///
    /// The session's own `computed_subs` entry is left in place: a later
    /// unsubscribe naming it removes nothing and reports nothing, which is what
    /// an already ended subscription should do.
    async fn refuse_computed<E: core::fmt::Display>(
        &self,
        subscription_id: SubscriptionId,
        class: ReadFailure,
        attempts: u32,
        cause: &E,
    ) {
        let route = { self.computed_routes.lock().await.remove(&subscription_id) };
        self.materializer.lock().await.unregister(subscription_id);
        let Some(route) = route else { return };
        tracing::warn!(
            sub_id = %route.label,
            class = %class,
            attempts,
            cause = %cause,
            "a computed subscription's read was refused, ending the subscription"
        );
        let _ = route.tx.send(Outbound::RefuseComputed {
            sub_id: route.label,
            owner: subscription_id,
            detail: SUBSCRIPTION_REFUSED,
        });
    }

    /// The connection's opening exchange (R91). The server sends the
    /// challenge and the peer answers with its handshake or a bot's
    /// registration, the loop repeating on a fresh nonce until one of the two
    /// settles.
    ///
    /// A settled handshake is handed to the handshake with its nonce spent. A
    /// settled registration is answered with the bot id and a refused one
    /// with the refusal frame, and the loop carries on either way. The first
    /// frame read is bounded by the first-frame budget, so a silent peer
    /// holds no connection for the budget's length.
    ///
    /// Returns the peer's handshake, or `None` when the peer closed, the
    /// manager is shutting down, or the connection's refusals crossed its
    /// abuse limit.
    ///
    /// # Errors
    ///
    /// [`SessionError::Protocol`] when the peer sends neither a handshake nor
    /// a registration, or stays silent until the deadline, and
    /// [`SessionError::Registry`] when the registry cannot settle a
    /// registration.
    async fn registration_gate<T: Transport>(
        &self,
        transport: &mut T,
    ) -> Result<Option<(Handshake, [u8; 32])>, SessionError> {
        // The tally of a connection that never proves an identity keys on the
        // connection alone, so the gate mints the id the tally names.
        let session = SessionId::from_uuid(Uuid::new_v4());
        let mut nonce = Self::mint_nonce();
        let result: Result<Option<(Handshake, [u8; 32])>, SessionError> = loop {
            if self.shutting_down.load(Ordering::Acquire) {
                let _ = transport
                    .send_control(ControlMessage::FatalError(FatalError::new(
                        FatalErrorReason::ServerShuttingDown,
                    )))
                    .await;
                break Ok(None);
            }
            if let Err(err) = transport
                .send_control(ControlMessage::Challenge(Challenge { nonce }))
                .await
                .map_err(transport_err)
            {
                break Err(err);
            }
            let frame = match tokio::time::timeout(
                self.config.first_frame_budget(),
                transport.recv(),
            )
            .await
            {
                Ok(frame) => frame.map_err(transport_err),
                Err(_) => Err(SessionError::Protocol(
                    "no first frame before the deadline".into(),
                )),
            };
            match frame {
                Err(err) => break Err(err),
                Ok(None) => break Ok(None),
                Ok(Some(IncomingFrame::Control(ControlMessage::Handshake(handshake)))) => {
                    break Ok(Some((handshake, nonce)));
                }
                Ok(Some(IncomingFrame::Control(ControlMessage::RegisterBot(registration)))) => {
                    match self.settle_registration(&registration, &nonce).await {
                        Ok(RegistrationOutcome::Registered(app)) => {
                            if let Err(err) = transport
                                .send_control(ControlMessage::BotRegistered(BotRegistered { app }))
                                .await
                                .map_err(transport_err)
                            {
                                break Err(err);
                            }
                        }
                        Ok(RegistrationOutcome::Refused(refusal)) => {
                            tracing::warn!(?refusal, "a registration was refused");
                            if let Err(err) = transport
                                .send_control(ControlMessage::RegistrationRefused)
                                .await
                                .map_err(transport_err)
                            {
                                break Err(err);
                            }
                            // The refusal is metered at the tier that has not
                            // proved an identity, the way a handshake's
                            // refused grants are.
                            if self.guard.refused_grants(
                                Caller {
                                    session,
                                    user: None,
                                },
                                1,
                            ) == Reaction::Close
                            {
                                break Ok(None);
                            }
                        }
                        Err(err) => break Err(err),
                    }
                }
                Ok(Some(_)) => {
                    break Err(SessionError::Protocol(
                        "expected a handshake or a registration first".into(),
                    ));
                }
            }
            // A settlement that landed on the shutdown flag is told
            // the shutdown instead of opening another round.
            if self.shutting_down.load(Ordering::Acquire) {
                let _ = transport
                    .send_control(ControlMessage::FatalError(FatalError::new(
                        FatalErrorReason::ServerShuttingDown,
                    )))
                    .await;
                break Ok(None);
            }
            nonce = Self::mint_nonce();
        };
        // The tally id is minted here and is not the session id run_session retires.
        self.guard.forget_connection(session);
        result
    }

    /// Settle a registration on the owner pool before identity (R91).
    ///
    /// The checks run in the order list, then signature, then code, and only
    /// a registration that clears the first two reaches the registry's
    /// transaction, so a bad list or a bad signature never touches the
    /// database and the code is looked up only when it will be spent. A
    /// registry failure is a [`SessionError::Registry`], not a refusal, so a
    /// database outage does not spend the bot's only code.
    ///
    /// # Errors
    ///
    /// [`SessionError::Registry`] when the registry's pool or a statement
    /// fails.
    async fn settle_registration(
        &self,
        registration: &RegisterBot,
        nonce: &[u8; 32],
    ) -> Result<RegistrationOutcome, SessionError> {
        let Some(registry) = &self.bot_registry else {
            return Ok(RegistrationOutcome::Refused(RegistrationRefusal::Code));
        };
        let mut list = Vec::with_capacity(registration.list.len());
        for entry in &registration.list {
            let synced = self
                .catalog
                .tables()
                .any(|table| table.stored_table_name() == entry.table);
            if !synced {
                return Ok(RegistrationOutcome::Refused(
                    RegistrationRefusal::TableNotSynced {
                        table: entry.table.clone(),
                    },
                ));
            }
            let Some(verb) = Verb::parse(&entry.verb) else {
                return Ok(RegistrationOutcome::Refused(
                    RegistrationRefusal::UnknownVerb {
                        verb: entry.verb.clone(),
                    },
                ));
            };
            list.push(ListEntry {
                table: entry.table.clone(),
                verb,
                optional: entry.optional,
            });
        }
        if let Err(refusal) =
            BotList::new(list.iter().map(|entry| (entry.table.clone(), entry.verb)))
        {
            return Ok(RegistrationOutcome::Refused(RegistrationRefusal::List(
                refusal,
            )));
        }
        let message = bot_registration_message(nonce);
        let key = UnparsedPublicKey::new(&ED25519, &registration.public_key);
        if key.verify(&message, &registration.signature).is_err() {
            return Ok(RegistrationOutcome::Refused(RegistrationRefusal::Signature));
        }
        let secret = connetto_core::bots::canonical_code(&registration.code);
        match registry
            .register(secret.as_bytes(), registration.public_key, &list)
            .await
        {
            Ok(registered) => Ok(RegistrationOutcome::Registered(registered.app)),
            Err(RegistryError::Refused) => {
                Ok(RegistrationOutcome::Refused(RegistrationRefusal::Code))
            }
            Err(error) => Err(SessionError::Registry(error.to_string())),
        }
    }

    /// The 32-byte nonce of one registration round (R91), filled from the
    /// system random source the way the enrolment nonce is.
    fn mint_nonce() -> [u8; 32] {
        let mut nonce = [0_u8; 32];
        SystemRandom::new()
            .fill(&mut nonce)
            .expect("the system random source fills a 32-byte nonce");
        nonce
    }

    /// Validate the handshake the gate received, resolve the writer the
    /// connection writes as, decode the resume cursor, and reply with the ack
    /// carrying the server's current cursor and the writer's grant.
    ///
    /// Returns the session identity, or `None` when the manager is shutting
    /// down.
    #[expect(
        clippy::too_many_lines,
        reason = "registration must sit between the grant checks and the ack, so splitting it would let a revocation cross the gap again"
    )]
    async fn run_handshake<T: Transport>(
        &self,
        transport: &mut T,
        handshake: Handshake,
        nonce: [u8; 32],
    ) -> Result<Option<HandshakeOutcome>, SessionError> {
        if handshake.protocol_version != PROTOCOL_VERSION {
            // Outside any connection context on purpose: no session exists yet,
            // so the handle is absent rather than a stand-in.
            tracing::warn!(
                client_id = %handshake.client_id,
                expected = PROTOCOL_VERSION,
                got = handshake.protocol_version,
                "handshake refused, protocol version mismatch"
            );
            let _ = transport
                .send_control(ControlMessage::FatalError(FatalError::new(
                    FatalErrorReason::ProtocolVersionMismatch {
                        expected: PROTOCOL_VERSION,
                        got: handshake.protocol_version,
                    },
                )))
                .await;
            return Err(SessionError::Protocol(format!(
                "protocol version mismatch: server {PROTOCOL_VERSION}, client {}",
                handshake.protocol_version
            )));
        }
        if let Some(server) = self.config.schema_major {
            if handshake.schema_major != Some(server) {
                // Before any grant check, since a client at another major reached the wrong server.
                tracing::warn!(
                    client_id = %handshake.client_id,
                    server = %server,
                    client = ?handshake.schema_major,
                    "handshake refused, application schema major mismatch"
                );
                let _ = transport
                    .send_control(ControlMessage::FatalError(FatalError::new(
                        FatalErrorReason::MajorMismatch {
                            server,
                            client: handshake.schema_major,
                        },
                    )))
                    .await;
                return Err(SessionError::MajorMismatch {
                    server,
                    client: handshake.schema_major,
                });
            }
            // The right-major client reaches the sunset only, refused the way
            // a decommissioned major is refused, since the update is the
            // remedy (R107).
            else if let Some(sunset) = self.config.sunset
                && sunset <= time::OffsetDateTime::now_utc()
            {
                tracing::warn!(
                    client_id = %handshake.client_id,
                    server = %server,
                    "handshake refused, the major's sunset has been reached"
                );
                let _ = transport
                    .send_control(ControlMessage::FatalError(FatalError::new(
                        FatalErrorReason::Sunset {
                            server,
                            client: handshake.schema_major,
                            sunset_at_secs: sunset_secs(sunset),
                        },
                    )))
                    .await;
                return Err(SessionError::Sunset {
                    server,
                    client: handshake.schema_major,
                });
            }
        }

        let connection_num = self.next_connection_num();
        // The handle comes before the grants on purpose: a run has one whether
        // or not anybody is signed in, and having it first is what lets the
        // logging context cover the grant checks below. Identity is resolved
        // only from checked grants, never from the client-supplied `client_id`,
        // which stays a pure correlation label.
        let handle = self.resume_handle(handshake.resume_token.as_deref(), &handshake.client_id);
        // A span attaches its values only when its own level passes the filter,
        // so the context has to be at least as severe as the least verbose
        // event that must carry it. That event is a refused grant, at warn, and
        // it is the one line where losing the handle would matter most: an
        // operator who quiets this process to warn would otherwise keep exactly
        // the security-relevant line and lose the run it belongs to.
        let span = tracing::warn_span!(
            "connection",
            session = %handle,
            user = tracing::field::Empty,
            connection = connection_num,
        );
        let ResolvedGrants {
            mut principal,
            key_expiry: mut token_expiry,
            refusals: refused_grants,
            wait: grant_wait,
        } = self
            .resolve_grants(
                handle,
                &handshake.grants,
                GrantSource::Handshake(&handshake.client_id),
            )
            .instrument(span.clone())
            .await;
        if let Some(identity) = principal.identity() {
            span.record("user", tracing::field::display(&identity.user_id));
        }
        let session_id = principal.session_id();
        let tier = Tier::of(&principal);
        if self
            .refuse_over_limit(transport, session_id, tier, grant_wait, &span)
            .await
        {
            // The refusals still count. A rate limit caps how fast a signal can
            // accumulate and must never erase what it already saw, or the caller
            // spraying keys fast enough to trip it would be the one caller this
            // phase cannot see. The reaction is ignored because this connection
            // is ending either way, and a ban that lands closes the caller's
            // other connections through the hook.
            //
            // This and the announcement in `run_session` are the two ends of one
            // count and are mutually exclusive. The ban refusal below needs
            // neither: that caller is already banned, so tallying more would only
            // re-ask the application about a decision it has taken.
            let _ = span.in_scope(|| {
                self.guard
                    .refused_grants(Self::caller(&principal), refused_grants)
            });
            // None: no session to run, so `serve` completes cleanly.
            return Ok(None);
        }

        if self.refuse_if_banned(&principal, &span).await? {
            return Ok(None);
        }

        let mut resume_read_budget = self.config.resume_read_budget;
        let current_position =
            read_log::<O, _, _>(&mut resume_read_budget, || self.oplog.current_position()).await?;
        let user_id = principal.identity().map(|identity| identity.user_id);
        // A number writer issued to a caller with no identity belongs to its run (R75).
        let bind_session = user_id.is_none().then(|| *session_id.as_uuid());
        // The writer reads are the handshake's reader-pool checkouts, so an unidentified caller takes a share permit for them (R39).
        let Some(reader_permit) = self
            .handshake_reader_permit(transport, tier, &principal, refused_grants, &span)
            .await
        else {
            return Ok(None);
        };
        let mut writer_row: Option<WriterRow> = None;
        let mut writer_secret: Option<WriterSecret> = None;
        let mut writer_grant = None;
        match handshake.writer {
            WriterRequest::Issue { secret } => {
                // A caller that drew no secret is issued under one only this
                // connection holds, so its own row still re-reads and no
                // later handshake names the number (R70 decision 22).
                let secret = secret.unwrap_or_else(|| {
                    let mut bytes = [0_u8; WriterSecret::LEN];
                    bytes[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
                    bytes[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
                    WriterSecret::from_bytes(bytes)
                });
                writer_secret = Some(secret);
                let (writer, frontier) = self
                    .target
                    .issue_writer(user_id, bind_session, &secret)
                    .await
                    .map_err(|err| SessionError::WriteTarget(err.detail()))?;
                writer_grant = Some(WriterGrant {
                    number: u64::try_from(writer).unwrap_or(0),
                    frontier: u64::try_from(frontier).unwrap_or(0),
                });
                writer_row = Some(WriterRow {
                    writer,
                    user_id,
                    device_key: None,
                    frontier,
                    head: None,
                    retired_at: None,
                });
            }
            WriterRequest::Number { number, secret } => {
                writer_secret = Some(secret);
                let writer = i64::try_from(number).unwrap_or(i64::MAX);
                match self
                    .target
                    .writer_by_number(writer, user_id.as_ref(), bind_session.as_ref(), &secret)
                    .await
                    .map_err(|err| SessionError::WriteTarget(err.detail()))?
                {
                    Some(row) if row.retired_at.is_some() => {
                        // A retired writer still retires its settled records at the handshake.
                        if let Some(settled_through) = handshake.settled_through {
                            self.target
                                .prune_settled(row.writer, settled_through)
                                .await
                                .map_err(|err| SessionError::WriteTarget(err.detail()))?;
                        }
                        let _ = transport
                            .send_control(ControlMessage::FatalError(FatalError::new(
                                FatalErrorReason::WriterRetired,
                            )))
                            .await;
                        return Ok(None);
                    }
                    Some(row) => {
                        writer_grant = Some(WriterGrant {
                            number,
                            frontier: u64::try_from(row.frontier).unwrap_or(0),
                        });
                        writer_row = Some(row);
                    }
                    None => {
                        let _ = transport
                            .send_control(ControlMessage::FatalError(FatalError::new(
                                FatalErrorReason::WriterUnknown,
                            )))
                            .await;
                        return Ok(None);
                    }
                }
            }
            WriterRequest::Device => {}
        }
        // An identified session records every writer it binds, so its writes
        // are told from another login's on the same writer (R105 decision 6).
        // An anonymous number already carries its run.
        if principal.identity().is_some()
            && let Some(row) = &writer_row
        {
            self.target
                .record_bind(session_id.as_uuid(), row.writer, row.frontier)
                .await
                .map_err(|err| SessionError::WriteTarget(err.detail()))?;
        }
        if let (Some(settled_through), Some(row)) = (handshake.settled_through, &writer_row) {
            self.target
                .prune_settled(row.writer, settled_through)
                .await
                .map_err(|err| SessionError::WriteTarget(err.detail()))?;
        }
        let resume_token = self
            .authority
            .mint_handle(session_id)
            .map_err(|err| SessionError::Handle(err.to_string()))?;
        // Register BEFORE sending the ack. The ack is the client's signal that
        // this session handle is addressable: close_session and revocation hooks
        // fire as soon as the ack arrives. Without the entry already in the map
        // those calls see None and the fatal frame is never delivered.
        let (outbound_tx, outbound_rx) = outbound_channel(self.config.send_queue_bytes);
        let link_gate = self.dispatch_gate.lock().await;
        let LiveLinks {
            deadlines: key_expiry,
            dropped,
        } = self.live_links(&principal, &token_expiry).await?;
        if !dropped.is_empty() {
            principal = principal.with_capabilities(
                principal
                    .capabilities()
                    .iter()
                    .filter(|held| !dropped.contains(held.key()))
                    .cloned(),
            );
            for link in &dropped {
                token_expiry.remove(link);
            }
            let _ = outbound_tx.send(Outbound::Control(ControlMessage::ShareKeysDropped {
                links: dropped,
            }));
        }
        drop(reader_permit);
        if !self
            .register_connection(
                session_id,
                connection_num,
                principal.identity().map(|identity| identity.user_id),
                principal.capabilities(),
                &outbound_tx,
            )
            .await
        {
            // The shutdown began while this handshake ran, so the session is
            // told to go away rather than registered into the drained registry.
            let _ = transport
                .send_control(ControlMessage::FatalError(FatalError::new(
                    FatalErrorReason::ServerShuttingDown,
                )))
                .await;
            return Ok(None);
        }
        drop(link_gate);
        // Judged only once registered, so a history read that lands meanwhile
        // either shows here or closes this connection (R73).
        let mut resume = self.resume_from(handshake.last_cursor.as_ref());
        let mut resume_cursors: HashMap<String, Resume> = handshake
            .resume_cursors
            .into_iter()
            .map(|own| (own.sub_id, self.resume_from(Some(&own.cursor))))
            .collect();
        // The client releases every holding when one position is past the
        // history, so no subscription may then catch up over its missing rows.
        if resume_cursors
            .values()
            .any(|own| *own == Resume::BeyondHistory)
        {
            resume = Resume::BeyondHistory;
        }
        if resume == Resume::BeyondHistory {
            resume_cursors.clear();
        }
        let current_cursor =
            Cursor::new(current_position.map_or_else(Vec::new, |at| self.stamp(at)));

        if let Err(err) = transport
            .send_control(ControlMessage::HandshakeAck(HandshakeAck {
                connection_id: format!("connection-{connection_num}"),
                session_token: session_id.to_string(),
                resume_token: resume_token.blob,
                current_cursor,
                schema_version: self.config.schema_version.clone(),
                // The major's configured sunset, so the client's application
                // can prompt an update before the server enforces it (R107).
                sunset_at_secs: self.config.sunset.map(sunset_secs),
                courier: self.config.courier,
                push: self.config.presence_lease.is_some(),
                durable: self.durable.get().is_some(),
                initial_credits: self.config.initial_credits,
                writer: writer_grant,
            }))
            .await
        {
            // Registering before the ack means an ack that never leaves would
            // otherwise strand the entry, since no run loop follows to drop it.
            self.unregister_connection(session_id, connection_num).await;
            return Err(transport_err(err));
        }
        if let Some(row) = &writer_row {
            self.register_writer_session(
                row.writer,
                session_id,
                connection_num,
                connetto_core::messages::WriterRef::Number(u64::try_from(row.writer).unwrap_or(0)),
            )
            .await;
        }
        Ok(Some(HandshakeOutcome {
            connection_num,
            resume_expires_at: resume_token.expires_at,
            principal: Arc::new(principal),
            resume,
            resume_cursors,
            resume_read_budget,
            writer: writer_row
                .zip(writer_secret)
                .map(|(row, secret)| BoundWriter {
                    row,
                    key: WriterKey::Number(secret),
                }),
            bind_nonce: nonce,
            refused_grants,
            span,
            outbound_tx,
            outbound_rx,
            key_expiry,
            token_expiry,
            cursor_subjects: handshake
                .cursor_subjects
                .map(|subjects| subjects.into_iter().collect()),
            schema_major: handshake.schema_major,
            completed_memberships: handshake.completed_memberships.into_iter().collect(),
        }))
    }

    /// Take the handshake's reader-share permit (R39), refusing the connection with R19's fatal shape while the unreserved share stays full.
    async fn handshake_reader_permit<T: Transport>(
        &self,
        transport: &mut T,
        tier: Tier,
        principal: &Principal,
        refused_grants: u32,
        span: &tracing::Span,
    ) -> Option<ReaderPermit> {
        match self.guard.reader_permit(tier).await {
            Ok(permit) => Some(permit),
            Err(wait) => {
                let retry_after_ms = retry_ms(wait);
                span.in_scope(|| {
                    tracing::warn!(
                        retry_after_ms,
                        "connection refused, the unreserved reader share is full"
                    );
                });
                let _ = transport
                    .send_control(ControlMessage::FatalError(FatalError::new(
                        FatalErrorReason::RateLimited { retry_after_ms },
                    )))
                    .await;
                let _ = span.in_scope(|| {
                    self.guard
                        .refused_grants(Self::caller(principal), refused_grants)
                });
                None
            }
        }
    }

    /// Refuse a caller that is over a rate limit, reporting whether it was.
    ///
    /// The credential count short-circuits the connection one, so a caller
    /// already being turned away for it does not also spend a connection, and
    /// the check runs before any store work.
    async fn refuse_over_limit<T: Transport>(
        &self,
        transport: &mut T,
        session_id: SessionId,
        tier: Tier,
        grant_wait: Option<Duration>,
        span: &tracing::Span,
    ) -> bool {
        let refused = grant_wait
            .map(|wait| ("credential refusal limit", wait))
            .or_else(|| {
                self.guard
                    .connection(session_id, tier)
                    .map(|wait| ("connection limit", wait))
            });
        let Some((limit, wait)) = refused else {
            return false;
        };
        let retry_after_ms = retry_ms(wait);
        // Inside the connection context, so the line names the handle it
        // refused. Unlike a version mismatch, a run exists here.
        span.in_scope(|| {
            tracing::warn!(
                retry_after_ms,
                limit,
                "connection refused, rate limit reached"
            );
        });
        let _ = transport
            .send_control(ControlMessage::FatalError(FatalError::new(
                FatalErrorReason::RateLimited { retry_after_ms },
            )))
            .await;
        true
    }

    /// Take the mutation's reader-share permit (R39) and then charge its
    /// compressed bytes to the caller's window, in that order so a write the
    /// share defers has spent nothing and is not charged twice on resend. Either
    /// refusal defers the mutation in R19's shape and reports [`None`].
    ///
    /// The refusal is correlated by the `client_seq` rendered as a string,
    /// exactly as `NonFatalError` correlates, and records the deferral so every
    /// later sequence on this connection waits behind it. The mutation is
    /// neither applied nor acknowledged, so it stays pending on the client and
    /// replays in order. The byte window is keyed by identity, and by the
    /// session handle for a caller with none, so unidentified runs never share
    /// one bucket.
    async fn mutation_permit<T: Transport>(
        &self,
        transport: &mut T,
        patch: &MutationPatch,
        state: &mut SessionState,
    ) -> Result<Option<ReaderPermit>, SessionError> {
        let client_seq = patch.client_seq;
        let permit = match self.guard.reader_permit(Tier::of(&state.principal)).await {
            Ok(permit) => permit,
            Err(wait) => {
                tracing::warn!(
                    client_seq,
                    retry_after_ms = retry_ms(wait),
                    "mutation deferred, the unreserved reader share is full"
                );
                self.defer_mutation(transport, client_seq, wait).await?;
                state.deferred.insert(client_seq, retry_ms(wait));
                return Ok(None);
            }
        };
        let key = crate::capability::meter_key(&state.principal, state.session_id);
        let patch_len = u64::try_from(patch.patchset_zstd.len()).unwrap_or(u64::MAX);
        match self.guard.bytes().allow_mutation_bytes(&key, patch_len) {
            Ok(()) => Ok(Some(permit)),
            Err(wait) => {
                tracing::warn!(
                    client_seq,
                    patch_len,
                    retry_after_ms = retry_ms(wait),
                    "mutation deferred, the caller's byte window is spent"
                );
                self.defer_mutation(transport, client_seq, wait).await?;
                state.deferred.insert(client_seq, retry_ms(wait));
                Ok(None)
            }
        }
    }

    /// Answer `RateLimited` for `client_seq`, leaving it pending on the client to replay.
    async fn defer_mutation<T: Transport>(
        &self,
        transport: &mut T,
        client_seq: u64,
        wait: Duration,
    ) -> Result<(), SessionError> {
        transport
            .send_control(ControlMessage::RateLimited(RateLimited {
                related_to: Some(client_seq.to_string()),
                retry_after_ms: retry_ms(wait),
            }))
            .await
            .map_err(transport_err)
    }

    /// The mutation gate before the watermark. The header and patch must agree
    /// on the sequence, refused with a reject the client rolls back, since the
    /// pair can never be resent as it is. The per-write measurement an
    /// operator sizes the meter from is logged. `false` means the mutation was
    /// answered here.
    async fn admit_mutation<T: Transport>(
        &self,
        transport: &mut T,
        header: &MutationHeader,
        patch: &MutationPatch,
    ) -> Result<bool, SessionError> {
        let client_seq = patch.client_seq;
        let patch_len = patch.patchset_zstd.len();
        tracing::debug!(
            client_seq,
            op_count = header.op_count,
            patch_bytes = patch_len,
            "mutation received"
        );
        let refusal = (header.client_seq != client_seq)
            .then(|| "mutation header and patch client_seq disagree".to_owned());
        if let Some(detail) = refusal {
            self.reject(
                transport,
                client_seq,
                MutationRejectReason::Other { detail },
            )
            .await?;
            return Ok(false);
        }
        Ok(true)
    }

    /// Take the reader-share permit (R39) of a request answered by its id, or
    /// defer the request in R19's nonfatal shape and report [`None`].
    ///
    /// The request runs on the reader pool, so the gate that protects
    /// subscription and mutation reads protects it.
    async fn request_reader_permit<T: Transport>(
        &self,
        transport: &mut T,
        request_id: &str,
        state: &SessionState,
    ) -> Result<Option<ReaderPermit>, SessionError> {
        match self.guard.reader_permit(Tier::of(&state.principal)).await {
            Ok(permit) => Ok(Some(permit)),
            Err(wait) => {
                let retry_after_ms = retry_ms(wait);
                tracing::warn!(
                    request_id,
                    retry_after_ms,
                    "request deferred, the unreserved reader share is full"
                );
                transport
                    .send_control(ControlMessage::RateLimited(RateLimited {
                        related_to: Some(request_id.to_owned()),
                        retry_after_ms,
                    }))
                    .await
                    .map_err(transport_err)?;
                Ok(None)
            }
        }
    }

    /// Whether the caller is banned, checked one frame after the grant that
    /// named them because nothing identifies a caller earlier and a browser
    /// cannot read the status of a refused upgrade anyway.
    ///
    /// A banned caller is told nothing: no frame and no reason, with the ban
    /// going to the structured log. A ban list that cannot be read refuses the
    /// connection, so a ban never lapses because a table was briefly unreadable
    /// and an attacker who can cause an outage cannot suspend their own ban.
    async fn refuse_if_banned(
        &self,
        principal: &Principal,
        span: &tracing::Span,
    ) -> Result<bool, SessionError> {
        let Some(identity) = principal.identity() else {
            return Ok(false);
        };
        let ban = span
            .in_scope(|| self.guard.banned(&identity.user_id))
            .await
            .map_err(|err| SessionError::BanList(err.detail().to_owned()))?;
        let Some(ban) = ban else {
            return Ok(false);
        };
        span.in_scope(|| {
            tracing::warn!(
                reason = %ban.reason,
                permanent = ban.expires_at.is_none(),
                "handshake refused, identity banned"
            );
        });
        Ok(true)
    }

    /// The handle this run continues on: the one inside a resume credential
    /// this server signed, or a fresh one when there is none or it does not
    /// check out. An identified run replaces it with its login grant's handle.
    ///
    /// Refusing an unsigned credential is what stops a caller choosing the key
    /// to its own server-side state, or resuming as a visitor whose handle it
    /// obtained.
    fn resume_handle(&self, presented: Option<&str>, client_id: &str) -> SessionId {
        let Some(blob) = presented else {
            return SessionId::from_uuid(uuid::Uuid::new_v4());
        };
        self.authority.read_handle(blob).unwrap_or_else(|err| {
            tracing::warn!(
                client_id = %client_id,
                error = %err,
                "resume credential refused, starting a fresh run"
            );
            SessionId::from_uuid(uuid::Uuid::new_v4())
        })
    }

    /// Check every grant on its own and fold what resolved into the caller,
    /// returning when each resolved key dies, how many grants were refused, and
    /// the wait the rate limit imposed.
    ///
    /// A refusal is recorded here and nowhere else. It does not end the
    /// connection and the reply says nothing about it, so this log line is the
    /// entire visibility story: without it a checker that refuses everything
    /// and one that accepts everything look identical from the client.
    ///
    /// The count travels rather than being tallied here, because a login grant
    /// may follow a bad key in the list, so who to attribute the refusals to is
    /// not known until the loop finishes.
    ///
    /// Tripping the refusal limit stops the loop. One handshake carries as many
    /// grants as fit in a frame, so continuing would buy the caller every
    /// remaining signature check after the limit already said no, and the
    /// connection is closed on the returned wait regardless.
    ///
    /// A key swap keeps the identity the handshake resolved, so a grant naming
    /// a person there is refused like one that fails to check.
    async fn resolve_grants(
        &self,
        handle: SessionId,
        grants: &[Grant],
        source: GrantSource<'_>,
    ) -> ResolvedGrants {
        let mut resolved = ResolvedGrants {
            principal: Principal::unidentified(handle),
            key_expiry: BTreeMap::new(),
            refusals: 0,
            wait: None,
        };
        let mut unbounded = BTreeSet::new();
        for (position, grant) in grants.iter().enumerate() {
            let position = u64::try_from(position).unwrap_or(u64::MAX);
            let refused = match self.authority.check_grant(grant).await {
                Ok(CheckedGrant {
                    subject: Subject::Identity(_),
                    ..
                }) if matches!(source, GrantSource::Swap(_)) => {
                    source.log_refusal(position, "identity", "a key swap keeps its identity");
                    true
                }
                Ok(CheckedGrant {
                    subject,
                    expires_at,
                }) => {
                    let kind = subject_kind(&subject);
                    let key = match &subject {
                        Subject::Capability(capability) => Some(*capability.key()),
                        Subject::Identity(_) => None,
                    };
                    let ambiguous = resolved.principal.accept(subject).is_err();
                    if ambiguous {
                        source.log_refusal(position, "ambiguous", kind);
                    } else if let Some(key) = key {
                        match expires_at {
                            Some(expires_at) if !unbounded.contains(&key) => {
                                let at = resolved.key_expiry.entry(key).or_insert(expires_at);
                                *at = (*at).max(expires_at);
                            }
                            None => {
                                resolved.key_expiry.remove(&key);
                                unbounded.insert(key);
                            }
                            Some(_) => {}
                        }
                    }
                    ambiguous
                }
                Err(refusal) => {
                    source.log_refusal(position, refusal.reason(), &refusal.to_string());
                    true
                }
            };
            if !refused {
                continue;
            }
            resolved.refusals = resolved.refusals.saturating_add(1);
            // A refused grant never establishes an identity, so the refusal is
            // metered at the tier that has not proved one.
            if let Some(wait) = self.guard.credential_refusal(handle, Tier::Anonymous) {
                resolved.wait = Some(wait);
                break;
            }
        }
        resolved
    }

    /// Serve one connection to completion: the registration gate, the
    /// handshake, the run loop, and cleanup on disconnect.
    ///
    /// # Errors
    ///
    /// [`SessionError`] on a transport failure, a protocol violation, a
    /// snapshot failure, or a materializer error.
    pub async fn serve<T: Transport>(self: Arc<Self>, mut transport: T) -> Result<(), SessionError>
    where
        Snap: 'static,
        Auth: 'static,
        C: 'static,
        O: 'static,
        S: Send + Sync + 'static,
    {
        let _tally = OpenSessionTally::start(self.open_sessions.clone());
        let Some((handshake, nonce)) = self.registration_gate(&mut transport).await? else {
            return Ok(());
        };
        let Some(outcome) = self.run_handshake(&mut transport, handshake, nonce).await? else {
            return Ok(());
        };
        let span = outcome.span.clone();
        self.run_session(transport, outcome).instrument(span).await
    }

    /// Initializes a registered connection from its completed handshake.
    fn session_state(&self, outcome: HandshakeOutcome) -> SessionState {
        let refused = self
            .guard
            .refused_grants(Self::caller(&outcome.principal), outcome.refused_grants);
        tracing::info!(resume = ?outcome.resume, "connection established");
        SessionState {
            credits: self.config.initial_credits,
            pending: VecDeque::new(),
            input: HeldInput::default(),
            outbound_rx: outcome.outbound_rx,
            held_outbound: VecDeque::new(),
            subs: HashMap::new(),
            paging: VecDeque::new(),
            reader_reservation: ReaderReservation::default(),
            missed: Vec::new(),
            computed_subs: HashMap::new(),
            outbound: outcome.outbound_tx,
            session_id: outcome.principal.session_id(),
            principal: outcome.principal,
            pending_header: None,
            writer: outcome.writer,
            connection_num: outcome.connection_num,
            resume_expires_at: outcome.resume_expires_at,
            foreground: false,
            foreground_mark: uuid::Uuid::new_v4(),
            presence_renewal: None,
            bind_nonce: outcome.bind_nonce,
            indeterminate: None,
            deferred: BTreeMap::new(),
            resume: outcome.resume,
            resume_cursors: outcome.resume_cursors,
            resume_read_budget: outcome.resume_read_budget,
            cursor_subjects: outcome.cursor_subjects,
            completed_memberships: outcome.completed_memberships,
            schema_major: outcome.schema_major,
            key_expiry: outcome.key_expiry,
            token_expiry: outcome.token_expiry,
            closing: refused == Reaction::Close,
            enrol_challenge: None,
            courier: None,
            notices: HashMap::new(),
            durable_calls: None,
        }
    }

    /// The run loop and its teardown, inside the connection's logging context.
    async fn run_session<T: Transport>(
        self: Arc<Self>,
        mut transport: T,
        outcome: HandshakeOutcome,
    ) -> Result<(), SessionError>
    where
        Snap: 'static,
        Auth: 'static,
        C: 'static,
        O: 'static,
        S: Send + Sync + 'static,
    {
        let mut state = self.session_state(outcome);
        self.send_revocation_lists(&mut transport, &state).await;
        self.send_courier_notices(&mut transport, &mut state).await;

        // Every exit breaks with its result rather than returning, so the teardown below always runs.
        let mut last_inbound = tokio::time::Instant::now();
        let (ended, reason) = loop {
            if state.closing {
                break (Ok(()), "requested");
            }
            // Between two frames, so the rows a snapshot missed precede every live patch still queued, which all commit later.
            if !state.missed.is_empty()
                && let Err(err) = self.replay_missed(&mut transport, &mut state).await
            {
                break (Err(err), "missed_replay_failed");
            }
            // One task, two arms. The transport arm awaits a whole subscribe,
            // including its first page of rows, so the outbound arm cannot
            // interleave a live patch into that. A read still arriving in
            // pages is the one exception, deliberately: its later pages are
            // taken when the client acknowledges, so a live patch may land
            // between two pages. That is safe in one direction only and the
            // direction is the right one, because a page is read after every
            // frame already sent (R58 decision 9).
            // Moving either arm onto its own task breaks that silently.
            tokio::select! {
                incoming = state.input.recv(&mut transport) => {
                    match self.handle_incoming(&mut transport, incoming, &mut state).await {
                        Ok(true) => last_inbound = tokio::time::Instant::now(),
                        Ok(false) => break (Ok(()), "peer_closed"),
                        Err(err) => break (Err(err), "incoming_failed"),
                    }
                }
                Some(outbound) = async {
                    match state.held_outbound.pop_front() {
                        Some(outbound) => Some(outbound),
                        None => state.outbound_rx.recv().await,
                    }
                } => {
                    let handled = outbound.released_when_handled();
                    let outcome = self.handle_outbound(&mut transport, outbound, &mut state).await;
                    state.outbound.queue.release(handled);
                    match outcome {
                        Ok(true) => {}
                        Ok(false) => break (Ok(()), "outbound_requested"),
                        Err(err) => break (Err(err), "outbound_failed"),
                    }
                }
                () = async {
                    if let Some(deadline) = state.presence_renewal {
                        tokio::time::sleep_until(deadline).await;
                    } else {
                        core::future::pending::<()>().await;
                    }
                } => {
                    if let (Some(store), Some(lease)) = (&self.push, self.config.presence_lease) {
                        if let Err(error) = store.renew(state.session_id, state.foreground_mark, lease).await {
                            break (Err(error.into()), "presence_failed");
                        }
                        state.presence_renewal = Some(tokio::time::Instant::now() + lease / 2);
                    }
                }
                () = next_key_expiry(&state.key_expiry, &self.config) => {
                    if let Err(error) = self.expire_keys(&mut state).await {
                        break (Err(error), "link_expiry_failed");
                    }
                },
                // Only an inbound frame moves `last_inbound`, so this is the client's silence.
                () = tokio::time::sleep_until(last_inbound + self.config.idle_limit()) => break (Ok(()), "idle"),
            }
        };

        let cleanup = self.end_session(state).await;
        tracing::info!(reason, ?ended, silent_for = ?last_inbound.elapsed(), "connection closed");
        ended.and(cleanup)
    }

    async fn end_session(&self, state: SessionState) -> Result<(), SessionError> {
        let cleared = match &self.push {
            Some(store) => store
                .clear(state.session_id, state.foreground_mark)
                .await
                .map_err(SessionError::from),
            None => Ok(()),
        };
        if let Some(wakes) = self.wakes.get() {
            wakes.foreground_ended(state.session_id);
        }
        self.unregister_connection(state.session_id, state.connection_num)
            .await;
        self.drop_provisional_questions(state.session_id, state.connection_num)
            .await;
        self.drop_courier_audit(state.session_id, state.connection_num)
            .await;
        self.unregister_writer_session(&state).await;
        self.guard.forget_connection(state.session_id);
        self.unsubscribe_all(state).await;
        cleared
    }

    /// Handle one transport read, answering whether the session goes on.
    async fn handle_incoming<T: Transport>(
        self: &Arc<Self>,
        transport: &mut T,
        incoming: Result<Option<IncomingFrame>, T::Error>,
        state: &mut SessionState,
    ) -> Result<bool, SessionError>
    where
        Snap: 'static,
        Auth: 'static,
        C: 'static,
        O: 'static,
        S: Send + Sync + 'static,
    {
        match incoming.map_err(transport_err)? {
            None => return Ok(false),
            Some(IncomingFrame::Control(msg)) => self.handle_control(transport, msg, state).await?,
            Some(IncomingFrame::Bulk(BulkMessage::MutationPatch(patch))) => {
                self.handle_mutation(transport, patch, state).await?;
            }
            Some(IncomingFrame::Bulk(BulkMessage::CourierBody(body))) => {
                self.handle_courier_body(transport, body, state).await?;
            }
            Some(IncomingFrame::Bulk(_)) => {
                return Err(SessionError::Protocol(
                    "unexpected bulk frame from client".into(),
                ));
            }
        }
        Ok(true)
    }

    async fn register_writer_session(
        &self,
        writer: i64,
        session_id: SessionId,
        connection_num: u64,
        identity: connetto_core::messages::WriterRef,
    ) {
        let mut writers = self.writer_sessions.lock().await;
        let sessions = self.sessions.lock().await;
        if sessions
            .get(&session_id)
            .is_some_and(|session| session.connection_num == connection_num)
        {
            writers.entry(writer).or_default().insert(
                session_id,
                WriterSession {
                    connection_num,
                    writer: identity,
                },
            );
        }
    }

    async fn unregister_writer_session(&self, state: &SessionState) {
        if let Some(BoundWriter { row, .. }) = &state.writer {
            let mut live = self.writer_sessions.lock().await;
            if let Some(set) = live.get_mut(&row.writer)
                && set
                    .get(&state.session_id)
                    .is_some_and(|binding| binding.connection_num == state.connection_num)
            {
                set.remove(&state.session_id);
            }
        }
    }

    /// Deliver one item the dispatch side produced for this session, answering
    /// whether the session goes on.
    ///
    /// It runs on the same task as the transport arm, not one of its own, so
    /// the select cannot interleave a live patch into a subscribe and the
    /// resnapshot notice travels with its replacement as one ordered pair (R7).
    async fn handle_outbound<T: Transport>(
        &self,
        transport: &mut T,
        outbound: Outbound,
        state: &mut SessionState,
    ) -> Result<bool, SessionError> {
        match outbound {
            Outbound::WritesSettled(marker) => send_settled(transport, state, marker).await?,
            Outbound::DurableChanged(changed) => send_changed(transport, state, changed).await?,
            Outbound::RefreshShareLink(link) => self.refresh_held_link(state, link).await?,
            Outbound::Live {
                patch,
                marker,
                owner,
            } if holds_label(state, &patch.sub_id, owner) => {
                self.deliver_live(transport, state, patch, marker).await?;
            }
            Outbound::Live { patch, marker, .. } => {
                drop_stale_patch(transport, state, &patch, marker).await?;
            }
            Outbound::SnapshotLive { patch, owner } if holds_label(state, &patch.sub_id, owner) => {
                self.queue_batch_frontier(state).await?;
                self.deliver_live(transport, state, patch, None).await?;
            }
            Outbound::SnapshotLive { patch, .. } => {
                drop_stale_patch(transport, state, &patch, None).await?;
            }
            Outbound::Aggregate { update, owner }
                if holds_computed(state, &update.sub_id, owner) =>
            {
                transport
                    .send_control(ControlMessage::AggregateUpdate(update))
                    .await
                    .map_err(transport_err)?;
            }
            Outbound::RefuseComputed {
                sub_id,
                owner,
                detail,
            } if holds_computed(state, &sub_id, owner) => {
                let _ = transport
                    .send_control(ControlMessage::NonFatalError(NonFatalError {
                        related_to: Some(sub_id),
                        detail: detail.to_owned(),
                    }))
                    .await;
            }
            Outbound::Fatal(fatal) => {
                let _ = transport
                    .send_control(ControlMessage::FatalError(fatal))
                    .await;
                return Ok(false);
            }
            Outbound::Drop => return Ok(false),
            // Non-fatal control frame: send immediately, ignore a closed
            // transport (the session may have moved on).
            Outbound::Control(msg) => {
                let _ = transport.send_control(msg).await;
            }
            Outbound::Resnapshot {
                sub_id,
                owner,
                reason,
                permit,
            } if holds_label(state, &sub_id, owner) => {
                self.resnapshot_row(transport, state, &sub_id, &reason, permit)
                    .await?;
            }
            Outbound::RulesSnapshot { sub_id, owner } if holds_label(state, &sub_id, owner) => {
                match self.register_again(state, &sub_id, true).await {
                    Ok(()) => {
                        self.resnapshot_row(
                            transport,
                            state,
                            &sub_id,
                            &FullResyncReason::AuthorizationChange,
                            None,
                        )
                        .await?;
                    }
                    Err(refusal) => {
                        self.refuse_subscription(transport, state, &sub_id, refusal)
                            .await?;
                    }
                }
            }
            Outbound::Refuse {
                sub_id,
                owner,
                refusal,
            } if holds_label(state, &sub_id, owner) => {
                self.refuse_subscription(transport, state, &sub_id, refusal)
                    .await?;
            }
            // The registration it was issued for no longer holds the label,
            // which an unsubscribe, a refusal or a replacement may since have
            // given to another subscription.
            Outbound::Resnapshot { .. }
            | Outbound::RulesSnapshot { .. }
            | Outbound::Refuse { .. }
            | Outbound::Aggregate { .. }
            | Outbound::RefuseComputed { .. } => {}
            Outbound::Rebootstrap { sub_id, retired_id } => {
                self.rebootstrap_computed(transport, state, sub_id, retired_id)
                    .await?;
            }
        }
        Ok(true)
    }

    /// Refreshes a link while the session still holds it.
    async fn refresh_held_link(
        &self,
        state: &mut SessionState,
        link: ShareLinkKey,
    ) -> Result<(), SessionError> {
        if state
            .principal
            .capabilities()
            .iter()
            .any(|held| *held.key() == link)
        {
            self.refresh_links(state).await?;
        }
        Ok(())
    }

    async fn deliver_live<T: Transport>(
        &self,
        transport: &mut T,
        state: &mut SessionState,
        patch: LivePatch,
        marker: Option<connetto_core::messages::WritesSettled>,
    ) -> Result<(), SessionError> {
        if let Some(marker) = marker {
            state.pending.push_back(Deliverable::WritesSettled(marker));
        }
        let budget = self
            .guard
            .read_limits(Tier::of(&state.principal))
            .page_bytes;
        note_delivered(
            state,
            &patch.sub_id,
            len_bytes(patch.patchset_zstd.len()),
            budget,
        );
        enqueue_and_flush(
            transport,
            &mut state.credits,
            &mut state.pending,
            &state.outbound.queue,
            Deliverable::Budgeted(patch),
        )
        .await
        .map_err(transport_err)
    }

    /// Drop every route and registration this connection held.
    async fn unsubscribe_all(&self, state: SessionState) {
        for row in state.subs.into_values() {
            let (consumer_id, sub_id) = (row.reg.consumer_id, row.reg.sub_id);
            self.remove_route(consumer_id).await;
            self.materializer.lock().await.unregister(sub_id);
        }
        for subscription_id in state
            .computed_subs
            .into_values()
            .map(|computed| computed.id)
        {
            self.remove_computed_route(subscription_id).await;
            self.materializer.lock().await.unregister(subscription_id);
        }
    }

    async fn live_links(
        &self,
        principal: &Principal,
        token_expiry: &BTreeMap<ShareLinkKey, u64>,
    ) -> Result<LiveLinks, SessionError> {
        let mut deadlines = BTreeMap::new();
        let mut dropped = Vec::new();
        let now = self
            .config
            .key_expiry_now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        for held in principal.capabilities() {
            let link = *held.key();
            let Some(row) = self
                .target
                .live_share_link(principal, link)
                .await
                .map_err(|error| SessionError::Snapshot(error.to_string()))?
            else {
                dropped.push(link);
                continue;
            };
            if let Some(deadline) = link_deadline(token_expiry.get(&link).copied(), row.expires_at)
            {
                if deadline <= now {
                    dropped.push(link);
                } else {
                    deadlines.insert(link, deadline);
                }
            }
        }
        Ok(LiveLinks { deadlines, dropped })
    }

    async fn drop_links_locked(&self, state: &mut SessionState, dropped: &[ShareLinkKey]) {
        if !state
            .principal
            .capabilities()
            .iter()
            .any(|held| dropped.contains(held.key()))
        {
            return;
        }
        let next = state.principal.with_capabilities(
            state
                .principal
                .capabilities()
                .iter()
                .filter(|held| !dropped.contains(held.key()))
                .cloned(),
        );
        for link in dropped {
            state.key_expiry.remove(link);
            state.token_expiry.remove(link);
        }
        let reached = self.reached_by_keys(state);
        self.swap_keys_locked(state, next, reached, None).await;
    }

    async fn refresh_links(&self, state: &mut SessionState) -> Result<(), SessionError> {
        let _gate = self.dispatch_gate.lock().await;
        let LiveLinks { deadlines, dropped } = self
            .live_links(&state.principal, &state.token_expiry)
            .await?;
        self.drop_links_locked(state, &dropped).await;
        state.key_expiry = deadlines;
        if !dropped.is_empty() {
            let _ = state
                .outbound
                .send(Outbound::Control(ControlMessage::ShareKeysDropped {
                    links: dropped,
                }));
        }
        Ok(())
    }

    fn key_tables(&self, principal: &Arc<Principal>) -> Vec<String> {
        let watcher = self.watchers.watcher(Arc::clone(principal));
        self.auth
            .depending(DEFAULT_LINK_IDS_SETTING, &watcher)
            .iter()
            .filter_map(|table| usize::try_from(*table).ok())
            .filter_map(|table| self.catalog.table_by_id(table))
            .map(|table| table.table_name().to_owned())
            .collect()
    }

    /// Replace the share keys this session holds with the set a client sent (R95).
    ///
    /// The grants are checked and metered as a handshake's are, and crossing
    /// the refused-grant limit closes the session as it closes a handshake. A
    /// change costs one subscription allowance per subscription it reaches, and
    /// its answer is queued behind their resends.
    async fn replace_share_keys(
        &self,
        request: ReplaceShareKeys,
        state: &mut SessionState,
    ) -> Result<(), SessionError> {
        let ReplaceShareKeys { request_id, keys } = request;
        let resolved = self
            .resolve_grants(state.session_id, &keys, GrantSource::Swap(&request_id))
            .await;
        let reaction = self
            .guard
            .refused_grants(Self::caller(&state.principal), resolved.refusals);
        state.closing |= reaction == Reaction::Close;
        if let Some(wait) = resolved.wait {
            let _ = state.outbound.send(Outbound::Fatal(FatalError::new(
                FatalErrorReason::RateLimited {
                    retry_after_ms: retry_ms(wait),
                },
            )));
            return Ok(());
        }
        let _gate = self.dispatch_gate.lock().await;
        let presented = state
            .principal
            .with_capabilities(resolved.principal.into_capabilities());
        let LiveLinks { deadlines, dropped } =
            self.live_links(&presented, &resolved.key_expiry).await?;
        self.drop_links_locked(state, &dropped).await;
        let next = presented.with_capabilities(
            presented
                .capabilities()
                .iter()
                .filter(|held| !dropped.contains(held.key()))
                .cloned(),
        );
        if !dropped.is_empty() {
            let _ = state
                .outbound
                .send(Outbound::Control(ControlMessage::ShareKeysDropped {
                    links: dropped,
                }));
        }
        if held_links(next.capabilities()) != held_links(state.principal.capabilities()) {
            let reached = self.reached_by_keys(state);
            let tier = Tier::of(&state.principal);
            let permit = if reached.0.is_empty() {
                None
            } else {
                let held = state
                    .reader_reservation
                    .upgrade()
                    .or_else(|| state.paging.iter().find_map(|read| read.permit.clone()));
                let permit = if let Some(held) = held {
                    held
                } else {
                    match self.guard.reader_permit(tier).await {
                        Ok(permit) => permit,
                        Err(wait) => {
                            let _ = state.outbound.send(Outbound::Control(
                                ControlMessage::RateLimited(RateLimited {
                                    related_to: Some(request_id),
                                    retry_after_ms: retry_ms(wait),
                                }),
                            ));
                            return Ok(());
                        }
                    }
                };
                state.reader_reservation = permit.remember();
                Some(permit)
            };
            let refused = reached
                .0
                .iter()
                .chain(&reached.1)
                .find_map(|_| self.guard.subscription(state.session_id, tier));
            if let Some(wait) = refused {
                let retry_after_ms = retry_ms(wait);
                tracing::warn!(%request_id, retry_after_ms, "key swap refused, rate limit reached");
                let _ = state
                    .outbound
                    .send(Outbound::Control(ControlMessage::RateLimited(
                        RateLimited {
                            related_to: Some(request_id),
                            retry_after_ms,
                        },
                    )));
                return Ok(());
            }
            self.swap_keys_locked(state, next, reached, permit).await;
        }
        state.token_expiry = resolved.key_expiry;
        state
            .token_expiry
            .retain(|key, _| deadlines.contains_key(key));
        state.key_expiry = deadlines;
        let _ = state
            .outbound
            .send(Outbound::Control(ControlMessage::ShareKeysReplaced(
                ShareKeysReplaced { request_id },
            )));
        Ok(())
    }
    /// Refresh deadlines before dropping links whose expiration has passed.
    async fn expire_keys(&self, state: &mut SessionState) -> Result<(), SessionError> {
        self.refresh_links(state).await
    }

    /// The labels of the row and the computed subscriptions a change of the
    /// caller's share keys reaches.
    fn reached_by_keys(&self, state: &SessionState) -> (Vec<String>, Vec<String>) {
        let key_tables = self.key_tables(&state.principal);
        let rows = state
            .subs
            .iter()
            .filter(|(_, row)| key_change_reaches(&row.reg, &key_tables))
            .map(|(label, _)| label.clone())
            .collect();
        let computed = state
            .computed_subs
            .iter()
            .filter(|(_, computed)| computed.rebinds)
            .map(|(label, _)| label.clone())
            .collect();
        (rows, computed)
    }

    /// Make `next` the session's caller, queueing the resend of every
    /// subscription in `reached` behind everything already queued (R95).
    ///
    /// The dispatch gate is held throughout, so every patch filtered under the
    /// old keys is queued before the first resend and none after it.
    #[cfg(test)]
    async fn swap_keys(
        &self,
        state: &mut SessionState,
        next: Principal,
        (rows, computed): (Vec<String>, Vec<String>),
        reader_permit: Option<ReaderPermit>,
    ) {
        let _gate = self.dispatch_gate.lock().await;
        self.swap_keys_locked(state, next, (rows, computed), reader_permit)
            .await;
    }

    async fn swap_keys_locked(
        &self,
        state: &mut SessionState,
        next: Principal,
        (rows, computed): (Vec<String>, Vec<String>),
        reader_permit: Option<ReaderPermit>,
    ) {
        state.principal = Arc::new(next);
        if let Some(session) = self.sessions.lock().await.get_mut(&state.session_id)
            && session.connection_num == state.connection_num
        {
            session.links = state
                .principal
                .capabilities()
                .iter()
                .map(|held| *held.key())
                .collect();
        }
        state.cursor_subjects = None;
        {
            let mut routes = self.routes.lock().await;
            for row in state.subs.values() {
                if let Some(route) = routes.get_mut(&row.reg.consumer_id) {
                    route.principal = Arc::clone(&state.principal);
                }
            }
        }
        for label in rows {
            let registered = self.register_again(state, &label, false).await;
            // `rows` names held labels, and registering again never removes one.
            let row = &state.subs[&label];
            let owner = (row.reg.consumer_id, row.reg.sub_id);
            let instruction = match registered {
                Ok(()) => Outbound::Resnapshot {
                    sub_id: label,
                    owner,
                    reason: FullResyncReason::AuthorizationChange,
                    permit: reader_permit.clone(),
                },
                Err(refusal) => Outbound::Refuse {
                    sub_id: label,
                    owner,
                    refusal,
                },
            };
            let _ = state.outbound.send(instruction);
        }
        for label in computed {
            if let Some(id) = state.computed_subs.get(&label).map(|sub| sub.id) {
                self.remove_computed_route(id).await;
                self.materializer.lock().await.unregister(id);
                let _ = state.outbound.send(Outbound::Rebootstrap {
                    sub_id: label,
                    retired_id: id,
                });
            }
        }
    }

    /// Register one row subscription again under the session's current caller
    /// when its seed holds the subject set, or under the rules the server
    /// follows now when `rules_changed`, answering how it is refused when it
    /// can no longer be served.
    async fn register_again(
        &self,
        state: &mut SessionState,
        label: &str,
        rules_changed: bool,
    ) -> Result<(), Refusal> {
        // A table refused under new rules says nothing about what the caller named.
        let fallback = if rules_changed {
            SUBSCRIPTION_REFUSED_SCHEMA
        } else {
            SUBSCRIPTION_REFUSED
        };
        let Some(row) = state.subs.get(label) else {
            return Err(Refusal::Fixed(fallback));
        };
        if !rules_changed && !row.reg.reads_subjects {
            return Ok(());
        }
        let (old_consumer, old_sub) = (row.reg.consumer_id, row.reg.sub_id);
        let consumer_id = self.next_consumer_id();
        let registered = self
            .register_subscription(consumer_id, &row.sub, state)
            .await;
        self.remove_route(old_consumer).await;
        self.materializer.lock().await.unregister(old_sub);
        match registered.map(|registered| registered.into_row(consumer_id)) {
            Ok(Ok(mut reg)) => {
                if let Some(row) = state.subs.get_mut(label) {
                    if !rules_changed {
                        reg.member_tables = core::mem::take(&mut row.reg.member_tables);
                        reg.reads_subjects = true;
                    }
                    row.reg = reg;
                }
                Ok(())
            }
            Ok(Err(capture)) => {
                self.materializer
                    .lock()
                    .await
                    .unregister(capture.subscription_id);
                Err(Refusal::Fixed(fallback))
            }
            Err(err) => {
                tracing::warn!(sub_id = %label, error = %err, "a subscription could not be registered again");
                Err(Refusal::of(&err, fallback))
            }
        }
    }

    /// Register a computed subscription again under the session's current
    /// caller and replace the answer the client holds (R95).
    async fn rebootstrap_computed<T: Transport>(
        &self,
        transport: &mut T,
        state: &mut SessionState,
        sub_id: String,
        retired_id: SubscriptionId,
    ) -> Result<(), SessionError> {
        let std::collections::hash_map::Entry::Occupied(owner) = state.computed_subs.entry(sub_id)
        else {
            return Ok(());
        };
        if owner.get().id != retired_id {
            return Ok(());
        }
        let sub = owner.remove().sub;
        let consumer_id = self.next_consumer_id();
        let (refused, refusal) = match self.register_subscription(consumer_id, &sub, state).await {
            Ok(registered) => {
                let reads_subjects = registered.reads_subjects;
                match registered.into_row(consumer_id) {
                    Err(capture) => {
                        return self
                            .subscribe_computed(
                                transport,
                                sub,
                                state,
                                capture,
                                reads_subjects,
                                Some(FullResyncReason::AuthorizationChange),
                            )
                            .await;
                    }
                    Ok(reg) => {
                        self.materializer.lock().await.unregister(reg.sub_id);
                        (
                            "it registered as rows".to_owned(),
                            Refusal::Fixed(SUBSCRIPTION_REFUSED),
                        )
                    }
                }
            }
            Err(err) => (err.to_string(), Refusal::of(&err, SUBSCRIPTION_REFUSED)),
        };
        tracing::warn!(sub_id = %sub.sub_id, error = %refused, "an aggregate could not be registered again");
        transport
            .send_control(refusal.frame(sub.sub_id))
            .await
            .map_err(transport_err)
    }

    /// Answer one content ticket request: confirm the login is still live,
    /// check visibility, call the signer, charge the write budget after a
    /// successful mint, and send the grant.
    ///
    /// A connection can stay open after its session ended, past the idle
    /// window or before this server hears of a revocation, so a login's
    /// session is asked about first and an ended one refused with the
    /// invisible file's detail, rather than handed a ticket the file server
    /// refuses (R109). A caller holding no login has no session to ask about.
    ///
    /// Visibility runs next on the reader pool, behind the same reader-share
    /// permit that subscription and mutation reads hold (R39), so an anonymous
    /// caller cannot starve identified callers. Invisibility and a budget
    /// refusal carry the same byte-identical detail so a caller cannot learn
    /// that a file it cannot see exists. A signer fault, or a session store
    /// that cannot answer, carries a distinct detail because it discloses
    /// nothing about data and a retry is meaningful. The budget is charged
    /// after a successful mint, so a signer failure never consumes the
    /// caller's upload window.
    ///
    /// A request naming `for_owner` carries the file for that account (R79
    /// decision 17). It is minted only for a write by a caller holding a
    /// login, and only when the deployment's `connetto_file_owner`, read
    /// with the caller's own rights, answers that account. Every other answer
    /// is refused with the invisible file's detail.
    async fn handle_content_ticket<T: Transport>(
        &self,
        transport: &mut T,
        req: ContentTicketRequest,
        state: &SessionState,
    ) -> Result<(), SessionError> {
        let request_id = req.request_id;
        let caller = crate::capability::rendered_caller(&state.principal);
        let budget_key = crate::capability::meter_key(&state.principal, state.session_id);

        if let Some(session) = caller.session() {
            match self.authority.session_is_live(session).await {
                Ok(true) => {}
                Ok(false) => {
                    return refuse_request(transport, request_id, CONTENT_TICKET_REFUSED).await;
                }
                Err(err) => {
                    tracing::warn!(request_id, %err, "content ticket session check failed");
                    return refuse_request(transport, request_id, CONTENT_TICKET_SIGNER_ERROR)
                        .await;
                }
            }
        }

        // Reader permit: visibility checks out a reader-pool connection, so
        // the same gate that protects subscriptions and mutations applies here.
        let Some(_reader_permit) = self
            .request_reader_permit(transport, &request_id, state)
            .await?
        else {
            return Ok(());
        };

        // Visibility check: reader pool only, so RLS fires inside the
        // SECURITY INVOKER function body.
        let visible = self
            .target
            .file_visible_to_caller(req.file_id, &state.principal)
            .await;
        let visible = match visible {
            Ok(v) => v,
            Err(err) => {
                tracing::warn!(request_id, ?err, "content ticket visibility check failed");
                return refuse_request(transport, request_id, CONTENT_TICKET_SIGNER_ERROR).await;
            }
        };
        if !visible {
            return refuse_request(transport, request_id, CONTENT_TICKET_REFUSED).await;
        }
        let carry = match self
            .ticket_carry(req.for_owner, req.file_id, req.verb, &request_id, state)
            .await
        {
            Ok(carry) => carry,
            Err(detail) => return refuse_request(transport, request_id, detail).await,
        };

        // Mint before charging so a signer failure costs the caller nothing.
        let url = match self
            .signer
            .mint(&caller, req.file_id, req.verb, carry.as_ref())
            .await
        {
            Ok(url) => url,
            Err(err) => {
                tracing::warn!(request_id, %err, "content ticket signing failed");
                return refuse_request(transport, request_id, CONTENT_TICKET_SIGNER_ERROR).await;
            }
        };

        // Charge after a successful mint: reads cost no upload bandwidth, and
        // a write that was never authorized costs nothing.
        if let ContentVerb::Write { declared_len } = req.verb
            && !self
                .guard
                .bytes()
                .allow_content_bytes(&budget_key, declared_len)
        {
            return refuse_request(transport, request_id, CONTENT_TICKET_REFUSED).await;
        }

        transport
            .send_control(ControlMessage::ContentTicketGrant(ContentTicketGrant {
                request_id,
                url,
            }))
            .await
            .map_err(transport_err)
    }

    /// What a content ticket carries for the account `for_owner` names,
    /// `None` when it names none, or the refusal detail to answer.
    ///
    /// Only a write by a caller holding a login may carry, the carry audited
    /// under the login's session the ticket names, and only when the
    /// deployment's `connetto_file_owner`, read with the caller's own rights,
    /// answers that account (R79 decision 17).
    async fn ticket_carry(
        &self,
        for_owner: Option<rosetta_uuid::Uuid>,
        file_id: [u8; 32],
        verb: ContentVerb,
        request_id: &str,
        state: &SessionState,
    ) -> Result<Option<ContentCarry>, &'static str> {
        let Some(for_owner) = for_owner else {
            return Ok(None);
        };
        if !matches!(verb, ContentVerb::Write { .. })
            || crate::capability::login_session(&state.principal).is_none()
        {
            return Err(CONTENT_TICKET_REFUSED);
        }
        let answered = self
            .target
            .file_owner_for_caller(file_id, &state.principal)
            .await
            .map_err(|err| {
                tracing::warn!(request_id, ?err, "content ticket owner check failed");
                CONTENT_TICKET_SIGNER_ERROR
            })?;
        if answered != Some(for_owner) {
            return Err(CONTENT_TICKET_REFUSED);
        }
        Ok(Some(ContentCarry { owner: for_owner }))
    }

    /// Answer a device list request with the caller's devices.
    async fn handle_devices_request<T: Transport>(
        &self,
        transport: &mut T,
        req: DevicesRequest,
        state: &SessionState,
    ) -> Result<(), SessionError> {
        let request_id = req.request_id;
        let answer = match self.enrolling(state) {
            Ok((enrolment, user)) => enrolment.devices(&user).await.map_err(|err| {
                tracing::warn!(error = %err, "the enrolment table refused a device list");
                EnrolRefusal::IssuerUnavailable
            }),
            Err(refusal) => Err(refusal),
        };
        let answer = match answer {
            Ok(devices) => ControlMessage::DevicesList(DevicesList {
                request_id,
                devices,
            }),
            Err(reason) => ControlMessage::EnrolRefused(EnrolRefused { request_id, reason }),
        };
        transport.send_control(answer).await.map_err(transport_err)
    }

    /// Await revocation and acknowledge it before closing the caller's own connection.
    async fn handle_revoke_request<T: Transport>(
        &self,
        transport: &mut T,
        req: RevokeDeviceRequest,
        state: &SessionState,
    ) -> Result<(), SessionError> {
        let request_id = req.request_id;
        let key = KeyId::from_bytes(req.key_id);
        let revoked = match self.enrolling(state) {
            Ok((enrolment, user)) => enrolment
                .revoke(Some(&user), key)
                .await
                .map(|revoked| (enrolment, revoked))
                .map_err(|err| match err {
                    RevokeError::NotFound => EnrolRefusal::InvalidRequest,
                    RevokeError::NotInstalled => EnrolRefusal::IssuerUnavailable,
                    RevokeError::Refused(reason) => EnrolRefusal::Refused { reason },
                    RevokeError::Unavailable(source) => {
                        tracing::warn!(error = %source, "a device could not be revoked");
                        EnrolRefusal::IssuerUnavailable
                    }
                }),
            Err(refusal) => Err(refusal),
        };
        match revoked {
            Ok((enrolment, revoked)) => {
                self.after_revocation(&enrolment, revoked).await;
                transport
                    .send_control(ControlMessage::DeviceRevokedAck(DeviceRevokedAck {
                        request_id,
                    }))
                    .await
                    .map_err(transport_err)?;
                Ok(())
            }
            Err(reason) => transport
                .send_control(ControlMessage::EnrolRefused(EnrolRefused {
                    request_id,
                    reason,
                }))
                .await
                .map_err(transport_err),
        }
    }

    /// Hand an identified session the current revocation lists after its
    /// handshake. A list that cannot be built is logged, and the session
    /// runs without it until the next change.
    async fn send_revocation_lists<T: Transport>(&self, transport: &mut T, state: &SessionState) {
        let Ok((enrolment, _)) = self.enrolling(state) else {
            return;
        };
        match enrolment.lists().await {
            Ok(lists) => {
                if let Err(err) = transport
                    .send_control(ControlMessage::RevocationUpdate(RevocationUpdate { lists }))
                    .await
                {
                    tracing::debug!(error = %err, "the revocation lists were not sent");
                }
            }
            Err(err) => tracing::warn!(error = %err, "the revocation lists could not be built"),
        }
    }

    /// The account's standing courier notices, sent after the identified
    /// handshake as `CourierNotice` frames of at most
    /// [`connetto_core::exchange::MAX_MANIFEST_ROWS`] rows, each with a
    /// fresh id the client's ack quotes back (R78 decisions 12 and 39).
    ///
    /// Anonymous sessions hear nothing, a frame the transport drops leaves
    /// its rows standing for the next handshake, and a row that will not
    /// render is warned and left standing.
    async fn send_courier_notices<T: Transport>(
        &self,
        transport: &mut T,
        state: &mut SessionState,
    ) {
        let Some(identity) = state.principal.own_identity() else {
            return;
        };
        let rows = match self.target.courier_notices(&identity.user_id).await {
            Ok(rows) => rows,
            Err(err) => {
                tracing::warn!(
                    error = err.detail(),
                    "the courier notices could not be read, they stand for the next handshake"
                );
                return;
            }
        };
        let facts = crate::provisional::AskFacts {
            frontier: 0,
            retired: false,
            abandoned: false,
        };
        for frame in rows.chunks(connetto_core::exchange::MAX_MANIFEST_ROWS) {
            let mut notices = Vec::with_capacity(frame.len());
            let mut ids = Vec::with_capacity(frame.len());
            for (id, courier, key, seq, outcome) in frame {
                let Ok(key) = <[u8; 32]>::try_from(key.as_slice()) else {
                    tracing::warn!(id, "a courier notice holds no device key, it stands");
                    continue;
                };
                let Ok(seq) = u64::try_from(*seq) else {
                    tracing::warn!(id, "a courier notice holds no sequence, it stands");
                    continue;
                };
                notices.push(CourierNoticeRow {
                    courier: format!("{courier}"),
                    writer: WriterRef::Device(key),
                    seq,
                    verdict: crate::provisional::verdict_of(&facts, seq, Some(outcome)),
                });
                ids.push(*id);
            }
            if notices.is_empty() {
                continue;
            }
            let notice = CourierNotice {
                notice_id: Uuid::new_v4().to_string(),
                notices,
            };
            let notice_id = notice.notice_id.clone();
            if transport
                .send_control(ControlMessage::CourierNotice(notice))
                .await
                .is_err()
            {
                tracing::warn!(
                    notice_id = %notice_id,
                    "a courier notice frame could not be sent, its rows stand"
                );
                break;
            }
            state.notices.insert(notice_id, ids);
        }
    }

    /// Close the revoked device's connection, push the new lists to every
    /// identified connection, then close and record the auth-store session
    /// the revocation ended.
    async fn after_revocation(
        &self,
        enrolment: &crate::device_cert::DeviceEnrolment<D>,
        revoked: crate::device_cert::KeyRevoked,
    ) {
        self.announce_revocation(revoked.session, revoked.lists)
            .await;
        if let Some(user) = &revoked.ended {
            enrolment.session_ended(user, revoked.session);
        }
    }

    /// Close the revoked device's connection with `DeviceRevoked` and push
    /// the new lists to every identified connection.
    pub(crate) async fn announce_revocation(&self, session: SessionId, lists: Vec<SignedList>) {
        self.close_session(session, FatalErrorReason::DeviceRevoked)
            .await;
        let update = ControlMessage::RevocationUpdate(RevocationUpdate { lists });
        for live in self.sessions.lock().await.values() {
            if live.user.is_some() {
                let _ = live.tx.send(Outbound::Control(update.clone()));
            }
        }
    }

    /// Revoke the device key `key` whoever it belongs to, as the deployment's
    /// operator, publishing the list and closing its connection and revoking
    /// its session, repeating the close and revocation when the key is
    /// already revoked. Answers whether the revocation is new.
    ///
    /// # Errors
    ///
    /// [`RevokeError::NotFound`] for a key never enrolled,
    /// [`RevokeError::NotInstalled`] when no enrolment is installed,
    /// [`RevokeError::Refused`] when the application's hook refuses, and
    /// [`RevokeError::Unavailable`] when the table or the issuer fails.
    pub async fn revoke_device(&self, key: KeyId) -> Result<bool, RevokeError> {
        let enrolment = self
            .device_enrolment
            .get()
            .ok_or(RevokeError::NotInstalled)?;
        let revoked = enrolment.revoke(None, key).await?;
        let fresh = revoked.fresh;
        self.after_revocation(enrolment, revoked).await;
        Ok(fresh)
    }

    /// The installed device enrolment, none when device identity is off.
    pub(crate) fn device_enrolment(&self) -> Option<&Arc<crate::device_cert::DeviceEnrolment<D>>> {
        self.device_enrolment.get()
    }

    /// The installed enrolment and the account enrolling, or why this session cannot enrol.
    fn enrolling(
        &self,
        state: &SessionState,
    ) -> Result<
        (
            Arc<crate::device_cert::DeviceEnrolment<D>>,
            rosetta_uuid::Uuid,
        ),
        EnrolRefusal,
    > {
        let user = state
            .principal
            .own_identity()
            .ok_or(EnrolRefusal::Unidentified)?
            .user_id;
        let enrolment = self
            .device_enrolment
            .get()
            .ok_or(EnrolRefusal::IssuerUnavailable)?;
        Ok((Arc::clone(enrolment), user))
    }

    /// The answer to an enrolment nonce request: the nonce or the refusal.
    fn enrol_challenge(&self, request_id: String, state: &mut SessionState) -> ControlMessage {
        let answer = self
            .enrolling(state)
            .and_then(|(enrolment, _)| enrolment.challenge(&mut state.enrol_challenge));
        match answer {
            Ok((nonce, window)) => ControlMessage::EnrolChallenge(EnrolChallenge {
                request_id,
                nonce,
                expires_in_ms: u64::try_from(window.as_millis()).unwrap_or(u64::MAX),
            }),
            Err(reason) => ControlMessage::EnrolRefused(EnrolRefused { request_id, reason }),
        }
    }

    /// An enrolment request: the grant or the refusal, the certificate
    /// carrying the session's own bound list (R77 decision 12).
    async fn handle_enrol_request<T: Transport>(
        &self,
        transport: &mut T,
        req: EnrolRequest,
        state: &mut SessionState,
    ) -> Result<(), SessionError> {
        let request_id = req.request_id.clone();
        let answer = match self.enrolling(state) {
            Ok((enrolment, user)) => {
                // The list the session's own connection binds (R77 decision 12).
                enrolment
                    .enrol(
                        &user,
                        state.session_id,
                        &mut state.enrol_challenge,
                        req,
                        &crate::capability::bot_list_for(&state.principal),
                    )
                    .await
            }
            Err(refusal) => {
                state.enrol_challenge = None;
                Err(refusal)
            }
        };
        let answer = answer.map_or_else(
            |reason| ControlMessage::EnrolRefused(EnrolRefused { request_id, reason }),
            ControlMessage::EnrolGrant,
        );
        transport.send_control(answer).await.map_err(transport_err)
    }

    /// Remove row and computed subscriptions owned by the client label.
    async fn handle_unsubscribe<T: Transport>(
        &self,
        transport: &mut T,
        sub_id: &str,
        state: &mut SessionState,
    ) -> Result<(), SessionError> {
        let ended = self.end_row_subscription(state, sub_id).await;
        if let Some(ComputedSub {
            id: subscription_id,
            ..
        }) = state.computed_subs.remove(sub_id)
        {
            self.remove_computed_route(subscription_id).await;
            self.materializer.lock().await.unregister(subscription_id);
        }
        announce_ended_memberships(transport, ended).await
    }

    /// Release one row subscription and the memberships only it needed,
    /// returning the labels of the memberships that ended.
    async fn end_row_subscription(&self, state: &mut SessionState, label: &str) -> Vec<String> {
        let taken = take_row_subscription(state, label);
        for (consumer_id, sub_id) in taken.registrations {
            self.remove_route(consumer_id).await;
            self.materializer.lock().await.unregister(sub_id);
        }
        taken.memberships
    }

    /// Stores the run's push binding with its current presence.
    async fn bind_push(
        &self,
        binding: connetto_core::messages::PushBinding,
        state: &SessionState,
    ) -> Result<(), SessionError> {
        if let (Some(store), Some(lease)) = (&self.push, self.config.presence_lease) {
            let binding = crate::push::Binding::new(
                state.session_id,
                state.principal.identity().map(|identity| identity.user_id),
                state.resume_expires_at,
                binding,
                state.foreground.then_some((state.foreground_mark, lease)),
            )?;
            store.bind(binding).await?;
        }
        Ok(())
    }

    /// Changes the connection's foreground lease and renewal schedule.
    async fn set_presence(
        &self,
        foreground: bool,
        state: &mut SessionState,
    ) -> Result<(), SessionError> {
        if let (Some(store), Some(lease)) = (&self.push, self.config.presence_lease) {
            state.foreground = foreground;
            if foreground {
                store
                    .foreground(state.session_id, state.foreground_mark, lease)
                    .await?;
                state.presence_renewal = Some(tokio::time::Instant::now() + lease / 2);
            } else {
                state.presence_renewal = None;
                store.clear(state.session_id, state.foreground_mark).await?;
                if let Some(wakes) = self.wakes.get() {
                    wakes.foreground_ended(state.session_id);
                }
            }
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one arm per control message a session answers, each handing off to its handler"
    )]
    async fn handle_control<T: Transport>(
        self: &Arc<Self>,
        transport: &mut T,
        msg: ControlMessage,
        state: &mut SessionState,
    ) -> Result<(), SessionError>
    where
        Snap: 'static,
        Auth: 'static,
        C: 'static,
        O: 'static,
        S: Send + Sync + 'static,
    {
        match msg {
            ControlMessage::BindPush(binding) => self.bind_push(binding, state).await,
            ControlMessage::Presence(presence) => {
                self.set_presence(presence.foreground, state).await
            }
            ControlMessage::Subscribe(sub) => self.handle_subscribe(transport, sub, state).await,
            ControlMessage::Unsubscribe(unsub) => {
                self.handle_unsubscribe(transport, &unsub.sub_id, state)
                    .await
            }
            ControlMessage::Ping(ping) => transport
                .send_control(ControlMessage::Pong(Pong { nonce: ping.nonce }))
                .await
                .map_err(transport_err),
            ControlMessage::AckCredits(ack) => {
                state.credits = state.credits.saturating_add(ack.credits);
                flush(
                    transport,
                    &mut state.credits,
                    &mut state.pending,
                    &state.outbound.queue,
                )
                .await
                .map_err(transport_err)?;
                // The acknowledgement is what paces a read still arriving in
                // pages: one page per acknowledgement, so the server holds one
                // page at a time and a client that stops reading stops the
                // producer (R58 decision 9).
                self.pump_page(transport, state).await
            }
            ControlMessage::Handshake(_) => {
                let _ = transport
                    .send_control(ControlMessage::FatalError(FatalError::new(
                        FatalErrorReason::ProtocolViolation {
                            detail: "duplicate handshake".into(),
                        },
                    )))
                    .await;
                Err(SessionError::Protocol("duplicate handshake".into()))
            }
            // A registration belongs to the gate that runs before identity
            // (R91). After the handshake it is a protocol violation.
            ControlMessage::RegisterBot(_) => {
                let _ = transport
                    .send_control(ControlMessage::FatalError(FatalError::new(
                        FatalErrorReason::ProtocolViolation {
                            detail: "registration after identity".into(),
                        },
                    )))
                    .await;
                Err(SessionError::Protocol("registration after identity".into()))
            }
            // Announce a mutation upload. The paired patch follows on the bulk
            // channel and completes the write path.
            ControlMessage::MutationHeader(header) => {
                state.pending_header = Some(header);
                Ok(())
            }
            ControlMessage::ContentTicketRequest(req) => {
                self.handle_content_ticket(transport, req, state).await
            }
            ControlMessage::EnrolChallengeRequest(req) => transport
                .send_control(self.enrol_challenge(req.request_id, state))
                .await
                .map_err(transport_err),
            ControlMessage::EnrolRequest(req) => {
                self.handle_enrol_request(transport, req, state).await
            }
            ControlMessage::DevicesRequest(req) => {
                self.handle_devices_request(transport, req, state).await
            }
            ControlMessage::RevokeDeviceRequest(req) => {
                self.handle_revoke_request(transport, req, state).await
            }
            ControlMessage::ForkRoot(request) => {
                self.handle_suggestion(transport, SuggestionRequest::Fork(request), state)
                    .await
            }
            ControlMessage::RefreshFork(request) => {
                self.handle_suggestion(transport, SuggestionRequest::Refresh(request), state)
                    .await
            }
            ControlMessage::SubmitFork(request) => {
                self.handle_suggestion(transport, SuggestionRequest::Submit(request), state)
                    .await
            }
            ControlMessage::AcceptProposal(request) => {
                self.handle_suggestion(transport, SuggestionRequest::Accept(request), state)
                    .await
            }
            ControlMessage::DismissProposal(request) => {
                self.handle_suggestion(transport, SuggestionRequest::Dismiss(request), state)
                    .await
            }
            ControlMessage::WithdrawFork(request) => {
                self.handle_suggestion(transport, SuggestionRequest::Withdraw(request), state)
                    .await
            }
            ControlMessage::PublishRoot(request) => {
                self.handle_suggestion(transport, SuggestionRequest::Publish(request), state)
                    .await
            }
            ControlMessage::ReplaceShareKeys(req) => self.replace_share_keys(req, state).await,
            ControlMessage::BindDevice(bind) => {
                tracing::debug!(request_id = %bind.request_id, "device bind requested");
                self.handle_bind_device(transport, bind, state).await
            }
            ControlMessage::RetireWriter(retire) => {
                self.handle_retire_writer(transport, retire, state).await
            }
            ControlMessage::ProvisionalStatus(ask) => {
                self.handle_provisional_status(transport, ask, state).await
            }
            ControlMessage::CourierRange(range) => {
                self.handle_courier_range(transport, range, state).await
            }
            ControlMessage::CourierNoticeAck(ack) => {
                self.handle_courier_notice_ack(ack, state).await
            }
            ControlMessage::CourierAuditRequest(request) => {
                self.handle_courier_audit(request, state).await;
                Ok(())
            }
            ControlMessage::CourierAuditCancel(cancel) => {
                self.cancel_courier_audit(&cancel.request_id, state).await;
                Ok(())
            }
            ControlMessage::DurableDeclare(declare) => {
                self.handle_durable(waking::DurableCall::Declare(declare), state);
                Ok(())
            }
            ControlMessage::DurableRelease(end) => {
                self.handle_durable(
                    waking::DurableCall::End(end, crate::durable::Retirement::Released),
                    state,
                );
                Ok(())
            }
            ControlMessage::DurableKeep(end) => {
                self.handle_durable(
                    waking::DurableCall::End(end, crate::durable::Retirement::Kept),
                    state,
                );
                Ok(())
            }
            ControlMessage::DurableList(list) => {
                self.handle_durable(waking::DurableCall::List(list), state);
                Ok(())
            }
            ControlMessage::DurableAcknowledge(acknowledge) => {
                self.handle_durable(waking::DurableCall::Acknowledge(acknowledge), state);
                Ok(())
            }
            // Server-origin frames received from a client are ignored.
            _ => Ok(()),
        }
    }

    /// Delete the notice rows a frame of this connection carried, so the
    /// author's next connection hears the rest, forgetting the frame either
    /// way so a repeated ack of it deletes nothing (R78 decision 39).
    ///
    /// # Errors
    ///
    /// Absent. A delete that fails is warned, the rows stand for the next
    /// handshake, and the connection keeps running.
    async fn handle_courier_notice_ack(
        &self,
        ack: CourierNoticeAck,
        state: &mut SessionState,
    ) -> Result<(), SessionError> {
        let Some(ids) = state.notices.remove(&ack.notice_id) else {
            return Ok(());
        };
        if let Err(err) = self.target.delete_courier_notices(ids).await {
            tracing::warn!(
                notice_id = %ack.notice_id,
                error = err.detail(),
                "a courier notice ack could not delete its rows, they stand"
            );
        }
        Ok(())
    }

    /// Verify a device key's signature over this connection's bind nonce and
    /// switch the connection to write as its writer, answering the outcome,
    /// or close the connection with `DeviceRevoked` when the key's enrolment
    /// is revoked.
    async fn handle_bind_device<T: Transport>(
        &self,
        transport: &mut T,
        bind: BindDevice,
        state: &mut SessionState,
    ) -> Result<(), SessionError> {
        let outcome = match state.principal.own_identity() {
            Some(identity) => match self.bind_device(identity.user_id, &bind, state).await? {
                BindVerdict::Writer(outcome) => outcome,
                // The device must learn of its revocation.
                BindVerdict::Revoked => {
                    tracing::debug!(request_id = %bind.request_id, "device bind refused as revoked, closing the connection");
                    let _ = transport
                        .send_control(ControlMessage::FatalError(FatalError::new(
                            FatalErrorReason::DeviceRevoked,
                        )))
                        .await;
                    return Err(SessionError::Protocol("a bind of a revoked key".into()));
                }
            },
            // An anonymous session enrols no device key.
            None => WriterOutcome::NotEnrolled,
        };
        tracing::debug!(request_id = %bind.request_id, ?outcome, "device bind answered");
        transport
            .send_control(ControlMessage::WriterAnswer(WriterAnswer {
                request_id: bind.request_id,
                outcome,
            }))
            .await
            .map_err(transport_err)
    }

    /// The bind's verification and its verdict. `BindVerdict::Revoked`
    /// stands when the key is the caller's own revoked enrolment.
    async fn bind_device(
        &self,
        user_id: rosetta_uuid::Uuid,
        bind: &BindDevice,
        state: &mut SessionState,
    ) -> Result<BindVerdict, SessionError> {
        let enrolment = self
            .device_enrolment
            .get()
            .ok_or_else(|| SessionError::Protocol("no device enrolment installed".into()))?;
        let Some(record) = enrolment
            .key_record(Some(&user_id), KeyId::from_bytes(bind.key_id))
            .await
            .map_err(|_| SessionError::Protocol("the enrolment store did not answer".into()))?
        else {
            return Ok(BindVerdict::Writer(WriterOutcome::NotEnrolled));
        };
        if record.revoked {
            return Ok(BindVerdict::Revoked);
        }
        // The nonce is the connection's, so a signature from another
        // connection's bind cannot stand here.
        let message = writer_bind_message(&state.bind_nonce);
        let Some(point) = spki_point(&record.public_key) else {
            return Ok(BindVerdict::Writer(WriterOutcome::NotEnrolled));
        };
        if UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &point)
            .verify(&message, &bind.signature)
            .is_err()
        {
            return Ok(BindVerdict::Writer(WriterOutcome::NotEnrolled));
        }
        let key: Vec<u8> = bind.key_id.to_vec();
        let row = match self
            .target
            .writer_by_key(&key)
            .await
            .map_err(|err| SessionError::WriteTarget(err.detail()))?
        {
            Some(row) if row.retired_at.is_some() => {
                return Ok(BindVerdict::Writer(WriterOutcome::Retired));
            }
            Some(row) => row,
            None => {
                self.target
                    .insert_device_writer(Some(user_id), &key)
                    .await
                    .map_err(|err| SessionError::WriteTarget(err.detail()))?;
                self.target
                    .writer_by_key(&key)
                    .await
                    .map_err(|err| SessionError::WriteTarget(err.detail()))?
                    .ok_or_else(|| {
                        SessionError::Protocol("the device writer row did not stand".into())
                    })?
            }
        };
        if row.retired_at.is_some() {
            return Ok(BindVerdict::Writer(WriterOutcome::Retired));
        }
        self.target
            .record_bind(state.session_id.as_uuid(), row.writer, row.frontier)
            .await
            .map_err(|err| SessionError::WriteTarget(err.detail()))?;
        // A bind after a number switches the connection to the device writer.
        self.unregister_writer_session(state).await;
        state.writer = Some(BoundWriter {
            row: row.clone(),
            key: WriterKey::Device(key),
        });
        state.indeterminate = None;
        self.register_writer_session(
            row.writer,
            state.session_id,
            state.connection_num,
            connetto_core::messages::WriterRef::Device(bind.key_id),
        )
        .await;
        Ok(BindVerdict::Writer(WriterOutcome::Bound {
            frontier: u64::try_from(row.frontier).unwrap_or(0),
        }))
    }

    /// Retire the writer the request names, closing the sessions that write
    /// as it, and answer the outcome.
    async fn handle_retire_writer<T: Transport>(
        &self,
        transport: &mut T,
        retire: RetireWriter,
        state: &mut SessionState,
    ) -> Result<(), SessionError> {
        let outcome = match state.principal.own_identity() {
            Some(identity) => {
                self.retire_writer(
                    Some(identity.user_id),
                    state.session_id,
                    &retire.writer,
                    retire.secret.as_ref(),
                )
                .await?
            }
            // A run holding no person of its own retires only the number
            // writer its own handle holds, looked up by that handle.
            None => {
                self.retire_writer(
                    None,
                    state.session_id,
                    &retire.writer,
                    retire.secret.as_ref(),
                )
                .await?
            }
        };
        transport
            .send_control(ControlMessage::WriterAnswer(WriterAnswer {
                request_id: retire.request_id,
                outcome,
            }))
            .await
            .map_err(transport_err)
    }

    /// Answer the ask about one author's provisional rows, each sequence
    /// ruled from the writer's settled records (R77 decision 11).
    #[expect(
        clippy::too_many_lines,
        reason = "one ask walks the verifications and the ruling in order and a split would hide the sequence"
    )]
    async fn handle_provisional_status<T: Transport>(
        self: &Arc<Self>,
        transport: &mut T,
        ask: ProvisionalStatus,
        state: &mut SessionState,
    ) -> Result<(), SessionError> {
        let refused = || {
            ControlMessage::NonFatalError(NonFatalError {
                related_to: Some(ask.request_id.clone()),
                detail: PROVISIONAL_ASK_REFUSED.to_owned(),
            })
        };
        // The offer is the cursor's stored MessagePack.
        let Ok(signed) = rmp_serde::from_slice::<SignedOffer>(&ask.offer) else {
            return transport
                .send_control(refused())
                .await
                .map_err(transport_err);
        };
        // One ask carries at most the manifest frame's bound, and no sequence
        // past the higher of the offer's signed heads (R78 decision 52).
        if ask.seqs.len() > connetto_core::exchange::MAX_MANIFEST_ROWS
            || ask.seqs.iter().any(|seq| {
                signed
                    .offer
                    .frontier()
                    .is_none_or(|frontier| *seq > frontier.seq)
            })
        {
            return transport
                .send_control(refused())
                .await
                .map_err(transport_err);
        }
        // The gate holds no settle between the facts that answer the ask and
        // the filters a Pending answer starts watching (R77 decision 11).
        let _gate = self.dispatch_gate.lock().await;
        let record = match self.device_enrolment.get() {
            Some(enrolment) => enrolment
                .key_record(None, KeyId::from_bytes(ask.author))
                .await
                .map_err(|_| SessionError::Protocol("the enrolment store did not answer".into()))?,
            None => None,
        };
        // A key the store has no record of counts as revoked, its sequences
        // above the frontier abandoned (R77 decision 11).
        let abandoned = record
            .as_ref()
            .is_none_or(|record| record.revoked || !record.certificate_live_past_skew);
        if let Some(record) = &record
            && !chain::verify_offer(&record.public_key, &ask.author, &signed)
        {
            return transport
                .send_control(refused())
                .await
                .map_err(transport_err);
        }
        // The ask reads the writer's row, never creating one.
        let key: Vec<u8> = ask.author.to_vec();
        let writer_row = self
            .target
            .writer_by_key(&key)
            .await
            .map_err(|err| SessionError::WriteTarget(err.detail()))?;
        let writer = writer_row.as_ref().map(|row| row.writer);
        let (frontier, retired) = writer_row.as_ref().map_or((0, false), |row| {
            (
                u64::try_from(row.frontier).unwrap_or(0),
                row.retired_at.is_some(),
            )
        });
        // A record never stands above the frontier, so the one read covers
        // the asked sequences at or below it alone.
        let low = ask
            .seqs
            .iter()
            .filter(|seq| **seq <= frontier)
            .copied()
            .min();
        let records = match (low, writer) {
            (Some(low), Some(writer)) => self.settled_records(writer, low, frontier).await?,
            _ => HashMap::new(),
        };
        let facts = crate::provisional::AskFacts {
            frontier,
            retired,
            abandoned,
        };
        let verdicts: Vec<(u64, connetto_core::exchange::Verdict)> = ask
            .seqs
            .iter()
            .map(|seq| {
                (
                    *seq,
                    crate::provisional::verdict_of(&facts, *seq, records.get(seq)),
                )
            })
            .collect();
        // A Pending answer opens the question the connection stays pending for,
        // refused whole when its open sequences would pass the session's bound.
        let pending: Vec<u64> = verdicts
            .iter()
            .filter(|(_, verdict)| *verdict == connetto_core::exchange::Verdict::Pending)
            .map(|(seq, _)| *seq)
            .collect();
        if !pending.is_empty() {
            let Some(connection_num) = self
                .sessions
                .lock()
                .await
                .get(&state.session_id)
                .map(|live| live.connection_num)
            else {
                return Ok(());
            };
            let expiry = record.as_ref().and_then(|record| record.certificate_expiry);
            match self
                .open_provisional_author(
                    state.session_id,
                    connection_num,
                    &state.outbound,
                    &ask,
                    writer,
                    pending,
                )
                .await
            {
                Ok(true) => {
                    self.register_author_filters(
                        state.session_id,
                        ask.author.as_ref(),
                        writer,
                        expiry,
                    )
                    .await;
                }
                Ok(false) => {}
                Err(()) => {
                    return transport
                        .send_control(refused())
                        .await
                        .map_err(transport_err);
                }
            }
        }
        transport
            .send_control(ControlMessage::ProvisionalVerdicts(ProvisionalVerdicts {
                request_id: ask.request_id,
                verdicts,
            }))
            .await
            .map_err(transport_err)
    }

    /// Mark the named writer retired and close the sessions bound to it. A
    /// number writer is named only with the `secret` it was issued under.
    async fn retire_writer(
        &self,
        user_id: Option<rosetta_uuid::Uuid>,
        session: SessionId,
        writer: &WriterRef,
        secret: Option<&WriterSecret>,
    ) -> Result<WriterOutcome, SessionError> {
        let bind_session = user_id.is_none().then(|| *session.as_uuid());
        let row = match writer {
            WriterRef::Number(number) => {
                // A number names its writer only with the secret it was
                // issued under (R70 decision 22).
                let Some(secret) = secret else {
                    return Ok(WriterOutcome::Unknown);
                };
                let writer = i64::try_from(*number).unwrap_or(i64::MAX);
                match self
                    .target
                    .writer_by_number(writer, user_id.as_ref(), bind_session.as_ref(), secret)
                    .await
                    .map_err(|err| SessionError::WriteTarget(err.detail()))?
                {
                    Some(row) => row,
                    None => return Ok(WriterOutcome::Unknown),
                }
            }
            WriterRef::Device(key_id) => {
                let Some(user_id) = user_id else {
                    // An anonymous caller holds no device writer to retire.
                    return Ok(WriterOutcome::Unknown);
                };
                let key: Vec<u8> = key_id.to_vec();
                match self
                    .target
                    .writer_by_key(&key)
                    .await
                    .map_err(|err| SessionError::WriteTarget(err.detail()))?
                {
                    // Only this account's writer retires, never confirming
                    // another account's key exists.
                    Some(row) if same_account(row.user_id.as_ref(), Some(&user_id)) => row,
                    Some(_) => return Ok(WriterOutcome::Unknown),
                    // A device key enrolled to this account that never bound
                    // retires with its row created (R75).
                    None => match self.retire_unbound_device_key(user_id, key_id).await? {
                        Some(row) => row,
                        None => return Ok(WriterOutcome::Unknown),
                    },
                }
            }
        };
        let retired = self
            .target
            .mark_writer_retired(row.writer, row.device_key.as_deref())
            .await
            .map_err(|err| SessionError::WriteTarget(err.detail()))?;
        if !retired {
            return Ok(WriterOutcome::Retired);
        }
        // The writer's live sessions learn of the retirement as a fatal.
        let sessions = self
            .writer_sessions
            .lock()
            .await
            .remove(&row.writer)
            .unwrap_or_default();
        let mut live = self.sessions.lock().await;
        for (session_id, connection_num) in sessions {
            if live
                .get(&session_id)
                .is_some_and(|session| session.connection_num == connection_num.connection_num)
                && let Some(session) = live.remove(&session_id)
            {
                let _ = session.tx.send(Outbound::Fatal(FatalError::new(
                    FatalErrorReason::WriterRetired,
                )));
            }
        }
        Ok(WriterOutcome::Retired)
    }

    /// A device key enrolled to this account that never bound, retired with
    /// its row created. `None` when the key is no live enrolment of the
    /// account, so the retirement is refused as unknown.
    ///
    /// # Errors
    ///
    /// [`SessionError::WriteTarget`] when the writer tables fail,
    /// [`SessionError::Protocol`] when the enrolment store does not answer.
    async fn retire_unbound_device_key(
        &self,
        user_id: rosetta_uuid::Uuid,
        key: &[u8; 32],
    ) -> Result<Option<WriterRow>, SessionError> {
        let Some(enrolment) = self.device_enrolment.get() else {
            return Ok(None);
        };
        let Some(record) = enrolment
            .key_record(Some(&user_id), KeyId::from_bytes(*key))
            .await
            .map_err(|_| SessionError::Protocol("the enrolment store did not answer".into()))?
        else {
            return Ok(None);
        };
        if record.revoked {
            return Ok(None);
        }
        let bytes: Vec<u8> = key.to_vec();
        self.target
            .insert_retired_device_writer(Some(user_id), &bytes)
            .await
            .map_err(|err| SessionError::WriteTarget(err.detail()))?;
        self.target
            .writer_by_key(&bytes)
            .await
            .map_err(|err| SessionError::WriteTarget(err.detail()))
    }

    /// Open the courier range a connection sent (R78 decisions 1, 28 to 32),
    /// refused `Disabled` when the deployment accepts none and `Uncertified`
    /// on a connection that bound no device writer, answering at once when it
    /// counts no bodies.
    ///
    /// # Errors
    ///
    /// [`SessionError::Protocol`] when a range is already open, which ends
    /// the connection, and as [`Self::courier_deliver`].
    async fn handle_courier_range<T: Transport>(
        &self,
        transport: &mut T,
        range: CourierRange,
        state: &mut SessionState,
    ) -> Result<(), SessionError> {
        if state.courier.is_some() {
            return courier_violation(transport, &CourierViolation::RangeOpen).await;
        }
        let CourierRange {
            request_id,
            author,
            offer,
            rows,
            bodies,
        } = range;
        let certified = matches!(
            state.writer,
            Some(BoundWriter {
                key: WriterKey::Device(_),
                ..
            })
        );
        let run = if !self.config.courier {
            CourierRun::refused(request_id, rows, bodies, CourierRefusal::Disabled)
        } else if !certified {
            CourierRun::refused(request_id, rows, bodies, CourierRefusal::Uncertified)
        } else {
            // An anonymous session binds no device writer.
            let identity = state
                .principal
                .identity()
                .expect("a bound device writer implies an identity");
            self.courier_open(
                request_id,
                crate::courier::CourierIdentity {
                    user_id: identity.user_id,
                    session: state.session_id,
                },
                KeyId::from_bytes(author),
                state.schema_major,
                &offer,
                rows,
                bodies,
            )
            .await?
        };
        if run.done() {
            return answer_courier(transport, run).await;
        }
        state.courier = Some(run);
        Ok(())
    }

    /// Take one body of the open courier range, settling it when the range
    /// is settling and answering the range after its last counted body.
    ///
    /// # Errors
    ///
    /// [`SessionError::Protocol`] for a body the stream table counts a
    /// protocol violation, which ends the connection, and as
    /// [`Self::courier_deliver`].
    async fn handle_courier_body<T: Transport>(
        &self,
        transport: &mut T,
        body: CourierBody,
        state: &mut SessionState,
    ) -> Result<(), SessionError> {
        let Some(run) = state.courier.as_mut() else {
            return courier_violation(transport, &CourierViolation::NoRange).await;
        };
        match run.admit(&body.request_id, body.seq) {
            Err(violation) => return courier_violation(transport, &violation).await,
            Ok(Admitted::Dropped) => {
                // An unread body still drew on the courier's bytes.
                let _ = self.guard.bytes().allow_courier_bytes(
                    &crate::capability::meter_key(&state.principal, state.session_id),
                    u64::try_from(body.changeset_zstd.len()).unwrap_or(u64::MAX),
                );
            }
            Ok(Admitted::Row(mut slot)) => {
                let Ok(changeset) = crate::materializer::decompress(&body.changeset_zstd) else {
                    return courier_violation(transport, &CourierViolation::Envelope(body.seq))
                        .await;
                };
                if let Err(violation) = slot.check_digest(&changeset) {
                    return courier_violation(transport, &violation).await;
                }
                let len = u64::try_from(body.changeset_zstd.len()).unwrap_or(u64::MAX);
                let draw = self.guard.bytes().allow_courier_bytes(
                    &crate::capability::meter_key(&state.principal, state.session_id),
                    len,
                );
                match draw {
                    Err(wait) => {
                        let oversized = self
                            .guard
                            .bytes()
                            .courier_limit()
                            .is_some_and(|limit| len > limit);
                        slot.stop_at_next(if oversized {
                            CourierEntryOutcome::NotCouriered
                        } else {
                            CourierEntryOutcome::Retry {
                                retry_after_ms: retry_ms(wait),
                            }
                        });
                    }
                    Ok(()) => {
                        self.courier_settle_row(slot, &changeset, &body.changeset_zstd)
                            .await?;
                    }
                }
            }
        }
        if run.done()
            && let Some(run) = state.courier.take()
        {
            return answer_courier(transport, run).await;
        }
        Ok(())
    }

    /// Settle a range a courier carried for its author in process (R75, R78
    /// decisions 2 to 4, 6, 8, 9, 13 to 15 and 28 to 32), with `major` the
    /// schema major the delivering connection declared, the capture major of
    /// every body the range settles. `courier` is the account and session the
    /// range settles under, the `write_couriered` audit rows' session and the
    /// notice rows' courier, and the driver meters nothing, since it holds
    /// one range the process already admitted.
    ///
    /// `offer` is the author's stored [`SignedOffer`] in MessagePack, `rows`
    /// the manifest rows the courier holds up to the offer's frontier, in
    /// sequence order, and `bodies` the bodies it holds of them, in the same
    /// order. Each body is driven through the range as a connection's
    /// `CourierBody` frame is, so the outcome is the one `CourierAnswer` a
    /// connection would carry. The range is refused unsettled when it is
    /// malformed, the author's enrolment is absent, revoked or past its
    /// expiry plus `DEVICE_SKEW`, the author's account is banned, its writer
    /// is retired, the offer's signature fails, the rows above the writer's
    /// frontier do not start right after it, or they do not chain from the
    /// writer's head to the offer's frontier head. Rows at or below the
    /// frontier are answered with the verdict their records give and touch
    /// nothing. The rows above it settle in order under the author's
    /// account, the bot list its certificate carries and no subjects, so an
    /// entry another path settled is answered from the record and never
    /// applied twice. The range stops at a row with no body, of another
    /// major or with a number original, and at a row that settles nothing. A
    /// carried entry settles its provenance original the way the direct
    /// upload does.
    ///
    /// # Errors
    ///
    /// [`SessionError::Protocol`] when a body names no row, comes out of
    /// order or disagrees with its row's digest, the bodies a connection is
    /// closed for, when no enrolment is installed, the store does not answer,
    /// the writer row does not stand, or a provenance sequence is past its
    /// original's frontier.
    /// [`SessionError::BanList`] when the ban list cannot be read.
    /// [`SessionError::WriteTarget`] when the writer tables or the apply
    /// database fail.
    pub async fn courier_deliver(
        &self,
        courier: crate::courier::CourierIdentity,
        author: KeyId,
        major: Option<Major>,
        offer: &[u8],
        rows: &[ManifestRow],
        bodies: &[CourierEntry],
    ) -> Result<CourierOutcome, SessionError> {
        let count = u32::try_from(bodies.len()).unwrap_or(u32::MAX);
        let mut run = self
            .courier_open(
                String::new(),
                courier,
                author,
                major,
                offer,
                rows.to_vec(),
                count,
            )
            .await?;
        // In process nothing is on a wire to drain past a refusal.
        if let Some(refusal) = run.refusal() {
            return Ok(CourierOutcome::Refused(refusal));
        }
        for body in bodies {
            let violation = |err: CourierViolation| SessionError::Protocol(err.to_string());
            if let Admitted::Row(slot) = run.admit("", body.seq).map_err(violation)? {
                slot.check_digest(&body.changeset).map_err(violation)?;
                let payload = compress(&body.changeset).map_err(|err| {
                    SessionError::Protocol(format!("the changeset will not compress, {err}"))
                })?;
                self.courier_settle_row(slot, &body.changeset, &payload)
                    .await?;
            }
        }
        Ok(run.finish().1)
    }

    /// Open a courier range on R78's checks, its rows at or below the
    /// writer's frontier answered with the verdict their records give.
    ///
    /// # Errors
    ///
    /// As [`Self::courier_deliver`].
    #[expect(
        clippy::too_many_arguments,
        reason = "the wire frame and the in-process caller both hold the range's fields flat"
    )]
    async fn courier_open(
        &self,
        request_id: String,
        courier: crate::courier::CourierIdentity,
        author: KeyId,
        major: Option<Major>,
        offer: &[u8],
        rows: Vec<ManifestRow>,
        bodies: u32,
    ) -> Result<CourierRun, SessionError> {
        let author = match self.courier_checks(author, offer, &rows, bodies).await? {
            Ok(author) => author,
            Err(refusal) => return Ok(CourierRun::refused(request_id, rows, bodies, refusal)),
        };
        let next = rows.partition_point(|row| row.seq <= author.frontier);
        let mut answers = Vec::with_capacity(rows.len());
        if let (Some(first), Some(writer)) = (rows.first().filter(|_| next > 0), author.writer) {
            let records = self
                .settled_records(writer, first.seq, author.frontier)
                .await?;
            let facts = author.facts();
            answers.extend(rows[..next].iter().map(|row| {
                (
                    row.seq,
                    CourierEntryOutcome::Ruled(crate::provisional::verdict_of(
                        &facts,
                        row.seq,
                        records.get(&row.seq),
                    )),
                )
            }));
        }
        let previous = author.head;
        Ok(CourierRun::settling(
            request_id,
            rows,
            bodies,
            answers,
            Settling::new(author, courier, major, next, previous),
        ))
    }

    /// R78's checks of one courier range in their order, the first that
    /// fails naming the refusal, else the author's standing.
    ///
    /// # Errors
    ///
    /// As [`Self::courier_deliver`].
    async fn courier_checks(
        &self,
        author: KeyId,
        offer: &[u8],
        rows: &[ManifestRow],
        bodies: u32,
    ) -> Result<Result<CourierAuthor, CourierRefusal>, SessionError> {
        let Some(signed) = crate::courier::well_formed(offer, rows, bodies) else {
            return Ok(Err(CourierRefusal::Malformed));
        };
        let enrolment = self
            .device_enrolment
            .get()
            .ok_or_else(|| SessionError::Protocol("no device enrolment installed".into()))?;
        let Some(record) = enrolment
            .key_record(None, author)
            .await
            .map_err(|_| SessionError::Protocol("the enrolment store did not answer".into()))?
            .filter(|record| !record.revoked && record.certificate_live_past_skew)
        else {
            return Ok(Err(CourierRefusal::NotEnrolled));
        };
        if self
            .guard
            .banned(&record.user)
            .await
            .map_err(|err| SessionError::BanList(err.detail().to_owned()))?
            .is_some()
        {
            return Ok(Err(CourierRefusal::AuthorBanned));
        }
        let key: Vec<u8> = author.as_bytes().to_vec();
        let writer_row = self
            .target
            .writer_by_key(&key)
            .await
            .map_err(|err| SessionError::WriteTarget(err.detail()))?;
        if writer_row
            .as_ref()
            .is_some_and(|row| row.retired_at.is_some())
        {
            return Ok(Err(CourierRefusal::WriterRetired));
        }
        if !chain::verify_offer(&record.public_key, author.as_bytes(), &signed) {
            return Ok(Err(CourierRefusal::Unverified));
        }
        let frontier = writer_row
            .as_ref()
            .map_or(0, |row| u64::try_from(row.frontier).unwrap_or(0));
        let head = writer_row
            .as_ref()
            .and_then(|row| row.head.as_deref())
            .map_or(GENESIS, |head| {
                <[u8; 32]>::try_from(head).unwrap_or(GENESIS)
            });
        let unsettled = &rows[rows.partition_point(|row| row.seq <= frontier)..];
        if let Some(first) = unsettled.first() {
            let expected = frontier.saturating_add(1);
            if first.seq != expected {
                return Ok(Err(CourierRefusal::SequenceGap {
                    expected,
                    got: first.seq,
                }));
            }
            // The rows above the frontier run to the offer's frontier and
            // continue the writer's own head to its hash.
            let frontier = signed.offer.frontier();
            let reached = frontier.is_some_and(|frontier| {
                unsettled
                    .last()
                    .is_some_and(|last| last.seq == frontier.seq)
                    && chain::chain_walk(
                        &head,
                        unsettled
                            .iter()
                            .map(|row| (row.seq, Some(row.major), row.origin, row.digest)),
                    ) == frontier.head
            });
            if !reached {
                return Ok(Err(CourierRefusal::Unverified));
            }
        }
        Ok(Ok(CourierAuthor {
            user: record.user,
            bot_list: record.bot_list,
            key,
            writer: writer_row.map(|row| row.writer),
            frontier,
            head,
        }))
    }

    /// Settle the body `slot` admitted, already checked against its row's
    /// digest, as the stream table says: a row at or below the frontier is
    /// consumed, the next row above it settles, and a later row stops the
    /// range at the one skipped.
    ///
    /// # Errors
    ///
    /// As [`Self::courier_deliver`].
    ///
    /// # Panics
    ///
    /// When one identity cannot settle one run, a guarantee `accept` upholds.
    async fn courier_settle_row(
        &self,
        mut slot: Slot<'_>,
        changeset: &[u8],
        payload: &[u8],
    ) -> Result<(), SessionError> {
        let next = slot.settling.next;
        if slot.index < next {
            return Ok(());
        }
        let row = &slot.rows[next];
        let number_original = row
            .origin
            .is_some_and(|origin| matches!(origin.writer, WriterRef::Number(_)));
        if slot.index > next || slot.settling.major != Some(row.major) || number_original {
            slot.answer(next, CourierEntryOutcome::NotCouriered, true);
            return Ok(());
        }
        let courier = crate::write_target::CourierSettle {
            user_id: slot.settling.courier.user_id,
            session: slot.settling.courier.session,
            author: slot.settling.author.user,
            device_key: slot.settling.author.key.clone(),
        };
        let settling = &mut *slot.settling;
        let applier = match settling.applier.take() {
            Some(applier) => applier,
            None => self.courier_applier(&settling.author).await?,
        };
        let previous = settling.previous;
        let hash = chain::chain_walk(
            &previous,
            [(row.seq, Some(row.major), row.origin, row.digest)],
        );
        let outcome = self
            .courier_entry(
                &applier.principal,
                applier.session,
                settling.major,
                applier.writer,
                row,
                changeset,
                payload,
                hash,
                previous,
                courier,
            )
            .await?;
        let seq = row.seq;
        let facts = settling.author.facts();
        settling.applier = Some(applier);
        settling.previous = hash;
        settling.next = next + 1;
        match outcome {
            // Settles nothing, so the range is offered again from here.
            SettledOutcome::Rejected(MutationRejectReason::Indeterminate) => {
                slot.answer(next, CourierEntryOutcome::Retry { retry_after_ms: 0 }, true);
            }
            outcome => {
                // Another entry stands at the sequence, so the rest of the
                // range no longer continues the server's chain.
                let forked = matches!(
                    outcome,
                    SettledOutcome::Rejected(MutationRejectReason::Forked)
                );
                let verdict = crate::provisional::verdict_of(&facts, seq, Some(&outcome));
                slot.answer(next, CourierEntryOutcome::Ruled(verdict), forked);
            }
        }
        Ok(())
    }

    /// The writer a range's entries settle on and the author's identity
    /// they apply under, made when the first body applies.
    ///
    /// # Errors
    ///
    /// As [`Self::courier_writer`].
    ///
    /// # Panics
    ///
    /// When one identity cannot settle one run, a guarantee `accept` upholds.
    async fn courier_applier(&self, author: &CourierAuthor) -> Result<Applier, SessionError> {
        let writer = match author.writer {
            Some(writer) => writer,
            // A live enrolment that never bound takes its row at frontier 0.
            None => self.courier_writer(author).await?,
        };
        let verified_email = self
            .target
            .newest_session_email(&author.user)
            .await
            .map_err(|err| SessionError::WriteTarget(err.detail()))?;
        let session = SessionId::from_uuid(Uuid::new_v4());
        let mut principal = Principal::unidentified(session);
        principal
            .accept(Subject::Identity(VerifiedSession {
                context: Some(AuthContext::new(author.user)),
                acting_app: None,
                session_id: session,
                bot_list: crate::courier::author_bot_list(author.bot_list.as_deref()),
                verified_email,
            }))
            .expect("one identity settles one run");
        Ok(Applier {
            writer,
            principal: Arc::new(principal),
            session: *session.as_uuid(),
        })
    }

    /// The writer row a courier range creates for an author whose live
    /// enrolment never bound, at frontier 0.
    ///
    /// # Errors
    ///
    /// [`SessionError::WriteTarget`] when the writer tables fail,
    /// [`SessionError::Protocol`] when the row does not stand.
    async fn courier_writer(&self, author: &CourierAuthor) -> Result<i64, SessionError> {
        self.target
            .insert_device_writer(Some(author.user), &author.key)
            .await
            .map_err(|err| SessionError::WriteTarget(err.detail()))?;
        self.target
            .writer_by_key(&author.key)
            .await
            .map_err(|err| SessionError::WriteTarget(err.detail()))?
            .map(|row| row.writer)
            .ok_or_else(|| SessionError::Protocol("the device writer row did not stand".into()))
    }

    /// The settled records of `writer` from `low` through `frontier`, by
    /// sequence, the one read a provisional ask and a courier range's
    /// settled prefix take (R77 decision 11).
    ///
    /// # Errors
    ///
    /// [`SessionError::WriteTarget`] when the writer tables fail.
    async fn settled_records(
        &self,
        writer: i64,
        low: u64,
        frontier: u64,
    ) -> Result<HashMap<u64, SettledOutcome>, SessionError> {
        let mut records = HashMap::new();
        for (seq, settled) in self
            .target
            .settled_range(
                writer,
                i64::try_from(low).unwrap_or(i64::MAX),
                i64::try_from(frontier).unwrap_or(i64::MAX),
            )
            .await
            .map_err(|err| SessionError::WriteTarget(err.detail()))?
        {
            records.insert(u64::try_from(seq).unwrap_or(0), settled.outcome);
        }
        Ok(records)
    }

    /// Settle one courier row at the frontier as [`SettlePath::Courier`],
    /// `changeset` its body and `payload` the same body compressed.
    ///
    /// # Errors
    ///
    /// [`SessionError::WriteTarget`] when the apply database or the writer
    /// tables fail.
    /// [`SessionError::Protocol`] when the provenance sequence is past the
    /// original's frontier.
    #[expect(
        clippy::too_many_arguments,
        reason = "the author, its declared major and the entry's row, body, hash and predecessor are the range's per-entry identity, and the range hands each over as it settles"
    )]
    async fn courier_entry(
        &self,
        author: &Arc<Principal>,
        session_id: uuid::Uuid,
        major: Option<Major>,
        writer: i64,
        row: &ManifestRow,
        changeset: &[u8],
        payload: &[u8],
        entry_hash: [u8; 32],
        previous_hash: [u8; 32],
        courier: crate::write_target::CourierSettle,
    ) -> Result<SettledOutcome, SessionError> {
        let mut settle = SettleSpec {
            writer,
            seq: row.seq,
            entry_hash,
            previous_hash,
            path: SettlePath::Courier,
            original: None,
            courier: Some(courier),
        };
        if let Some(outcome) = self
            .courier_original(
                author,
                session_id,
                major,
                row.origin,
                changeset,
                &mut settle,
            )
            .await?
        {
            return Ok(outcome);
        }
        let mut plan = match self
            .materializer
            .lock()
            .await
            .plan_write(payload, author.kind())
        {
            Ok(plan) => plan,
            Err(err) => {
                return self
                    .courier_settle_refusal(author, &settle, reject_reason(&err))
                    .await;
            }
        };
        self.complete_update_images(&mut plan, author).await;
        match self.write_authorized(&plan, author).await {
            WriteVerdict::Allowed => {}
            WriteVerdict::Denied(reason) => {
                let _ = self.guard.rejected_write(Self::caller(author));
                return self.courier_settle_refusal(author, &settle, reason).await;
            }
            // Settles nothing, so the range re-offers from this entry.
            WriteVerdict::Undetermined => {
                return Ok(SettledOutcome::Rejected(
                    MutationRejectReason::Indeterminate,
                ));
            }
        }
        let outcome = self
            .commit_with_retry(author, &plan, payload, &settle)
            .await;
        match outcome {
            Ok(WriteOutcome::Applied) => {
                self.record_couriered(&settle, true);
                Ok(SettledOutcome::Applied)
            }
            Ok(WriteOutcome::Conflict {
                table,
                version_column,
                pk_columns,
                pk_values,
                ..
            }) => {
                self.record_couriered(&settle, true);
                Ok(SettledOutcome::Conflict {
                    table,
                    version_column,
                    pk_columns,
                    pk_values,
                })
            }
            Ok(WriteOutcome::Settled(settlement)) => {
                self.record_couriered(&settle, settlement.fresh);
                Ok(self.recorded_outcome(author, &settle, settlement))
            }
            Err(WriteError::Unauthorized) => {
                self.courier_settle_refusal(author, &settle, MutationRejectReason::Unauthorized)
                    .await
            }
            Err(WriteError::NotGranted { table }) => {
                let reason = MutationRejectReason::NotGranted {
                    table,
                    kind: author.kind(),
                };
                self.courier_settle_refusal(author, &settle, reason).await
            }
            Err(WriteError::Materializer(err)) => {
                self.courier_settle_refusal(author, &settle, reject_reason(&err))
                    .await
            }
            Err(WriteError::Backend(detail)) => {
                self.courier_settle_refusal(author, &settle, MutationRejectReason::Other { detail })
                    .await
            }
            // Settles nothing, so the range re-offers from this entry.
            Err(WriteError::Frontier | WriteError::Transient(_)) => Ok(SettledOutcome::Rejected(
                MutationRejectReason::Indeterminate,
            )),
        }
    }

    /// Settle a courier copy of a recorded original or bind its next sequence.
    ///
    /// # Errors
    ///
    /// Returns an error if the writer tables fail or provenance skips the original frontier.
    async fn courier_original(
        &self,
        author: &Arc<Principal>,
        session_id: uuid::Uuid,
        major: Option<Major>,
        origin: Option<Origin>,
        changeset: &[u8],
        settle: &mut SettleSpec,
    ) -> Result<Option<SettledOutcome>, SessionError> {
        // A courier never holds a number's secret, so only a device original
        // reaches here and it names its writer alone.
        let Some(provenance) = origin.map(|origin| Provenance {
            writer: origin.writer,
            seq: origin.seq,
            secret: None,
        }) else {
            return Ok(None);
        };
        match self
            .provenance_original(&provenance, major, changeset, author, session_id)
            .await?
        {
            Some((writer, frontier, _, _)) if provenance.seq <= frontier => {
                let stored = self
                    .target
                    .settled_row(writer, provenance.seq)
                    .await
                    .map_err(|err| SessionError::WriteTarget(err.detail()))?;
                let outcome = match stored {
                    // A pruned record stands applied.
                    None => SettledOutcome::Applied,
                    Some(row) => self.recorded_outcome(
                        author,
                        settle,
                        Settlement {
                            row,
                            forked: false,
                            fresh: false,
                        },
                    ),
                };
                let settlement = self
                    .target
                    .settle_refusal(settle, &outcome)
                    .await
                    .map_err(|err| SessionError::WriteTarget(err.detail()))?;
                self.record_couriered(settle, settlement.fresh);
                Ok(Some(self.recorded_outcome(author, settle, settlement)))
            }
            Some((writer, frontier, hash, previous)) if provenance.seq == frontier + 1 => {
                settle.original = Some((writer, provenance.seq, hash, previous));
                Ok(None)
            }
            Some((_, frontier, _, _)) => Err(SessionError::Protocol(format!(
                "a provenance sequence {} past the original frontier {frontier}",
                provenance.seq
            ))),
            None => Ok(None),
        }
    }

    /// Settle a courier refusal under the entry, so a re-delivery answers
    /// from the record.
    ///
    /// # Errors
    ///
    /// [`SessionError::WriteTarget`] when the writer tables fail.
    async fn courier_settle_refusal(
        &self,
        author: &Principal,
        settle: &SettleSpec,
        reason: MutationRejectReason,
    ) -> Result<SettledOutcome, SessionError> {
        let settlement = self
            .target
            .settle_refusal(settle, &SettledOutcome::Rejected(reason))
            .await
            .map_err(|err| SessionError::WriteTarget(err.detail()))?;
        self.record_couriered(settle, settlement.fresh);
        Ok(self.recorded_outcome(author, settle, settlement))
    }

    /// One sweep pass (R75 decision 5).
    ///
    /// Prunes the settled rows of every device writer whose enrolment is
    /// revoked or has gone absent, and reports how many writers it pruned.
    /// An expired certificate does not prune: the key renews on the same key
    /// and its settled rows keep the replay and fork evidence its still-bound
    /// sessions and its renewal consult. The writer row itself stands, its
    /// frontier and head intact, so a re-enrolled key resumes the chain where
    /// it left it.
    ///
    /// Fails closed on a store error, a writer whose enrolment record could
    /// not be read keeps its rows, and returns zero when no enrolment is
    /// installed.
    ///
    /// # Errors
    ///
    /// [`SessionError::WriteTarget`] when the writer tables fail.
    /// [`SessionError::Protocol`] when the enrolment store does not answer.
    pub async fn sweep_writer_rows(&self) -> Result<usize, SessionError> {
        let Some(enrolment) = self.device_enrolment.get() else {
            return Ok(0);
        };
        let writers = self
            .target
            .device_writers()
            .await
            .map_err(|err| SessionError::WriteTarget(err.detail()))?;
        let mut pruned = 0;
        for (writer, key) in writers {
            // The key is the device writer's id, absent only for a row the
            // table should not hold.
            let Some(key) = key else {
                continue;
            };
            let Ok(bytes) = <[u8; 32]>::try_from(key.as_slice()) else {
                continue;
            };
            let record = enrolment
                .key_record(None, KeyId::from_bytes(bytes))
                .await
                .map_err(|_| SessionError::Protocol("the enrolment store did not answer".into()))?;
            let dead = record.is_none_or(|record| record.revoked);
            if dead {
                self.target
                    .prune_writer(writer)
                    .await
                    .map_err(|err| SessionError::WriteTarget(err.detail()))?;
                pruned += 1;
            }
        }
        Ok(pruned)
    }

    /// Fill the cells every update in `plan` left out of both images from its
    /// stored row, read on the withdrawal source's privileged pool, one read
    /// per table, so the write question reads the row as it is and as it will
    /// be.
    ///
    /// The cells only feed the question and never reach `caller`, and the
    /// apply under the caller's binding enforces the policy again on the row
    /// as it is then. Without a withdrawal source, or where the read fails or
    /// finds no row, those cells stay absent and the question answers as it
    /// would without them.
    async fn complete_update_images(
        &self,
        plan: &mut crate::materializer::WritePlan,
        caller: &Principal,
    ) {
        let Some(source) = self.withdrawal_source.get() else {
            return;
        };
        let timeout = self.guard.read_limits(Tier::of(caller)).timeout;
        let mut tables: Vec<TableId> = Vec::new();
        for op in &plan.ops {
            if matches!(&op.write, PlannedWrite::Update { untouched, .. } if !untouched.is_empty())
                && !tables.contains(&op.table_id)
            {
                tables.push(op.table_id);
            }
        }
        for table_id in tables {
            let catalog = self.catalog.as_ref();
            let (Some(table), Ok(key)) = (
                subql::catalog_helpers::table_name::<Pg18>(catalog, table_id),
                subql::catalog_helpers::primary_key_columns(catalog, table_id),
            ) else {
                continue;
            };
            let images: Vec<&[PgValue<Postgres>]> = plan
                .ops
                .iter()
                .filter(|op| op.table_id == table_id)
                .filter_map(|op| match &op.write {
                    PlannedWrite::Update { old, untouched, .. } if !untouched.is_empty() => {
                        Some(old.as_slice())
                    }
                    _ => None,
                })
                .collect();
            let mut stored = match source.stored_rows(&table, &images, timeout).await {
                Ok(stored) => stored,
                Err(error) => {
                    tracing::warn!(
                        %table,
                        %error,
                        "the stored rows an update left cells out of could not be read"
                    );
                    continue;
                }
            };
            for op in plan.ops.iter_mut().filter(|op| op.table_id == table_id) {
                let PlannedWrite::Update {
                    old,
                    new,
                    untouched,
                    ..
                } = &mut op.write
                else {
                    continue;
                };
                let Some(row) = stored.iter_mut().find(|row| {
                    key.iter().all(|&column| {
                        let ordinal = usize::from(column);
                        row.get(ordinal) == old.get(ordinal)
                    })
                }) else {
                    continue;
                };
                for &column in untouched.iter() {
                    let ordinal = usize::from(column);
                    if let (Some(cell), Some(old_cell), Some(new_cell)) = (
                        row.get_mut(ordinal),
                        old.get_mut(ordinal),
                        new.get_mut(ordinal),
                    ) {
                        *new_cell = core::mem::replace(cell, PgValue::Missing);
                        old_cell.clone_from(new_cell);
                    }
                }
            }
        }
    }

    /// Hold every op in `plan` against the caller kind's privileges, then ask
    /// the write question about its first op.
    ///
    /// The question reads committed rows, so it cannot see a row an earlier
    /// op of the same write inserts. Postgres row-level security judges every
    /// later op inside the apply transaction, where the earlier ops are
    /// visible.
    ///
    /// The question carries the row versions its verb is judged on, so a
    /// replacement is asked about both rather than about one image standing in
    /// for two. Judging a replacement on the resulting row alone asks whether
    /// the **new** owner is the caller, which grants a caller who holds nothing
    /// and writes itself in.
    pub(crate) async fn write_authorized(
        &self,
        plan: &crate::materializer::WritePlan,
        caller: &Arc<Principal>,
    ) -> WriteVerdict {
        // The privileges come first, so a refusal PostgreSQL would answer
        // names the table and the kind rather than reading as a policy denial.
        let not_granted = self
            .materializer
            .lock()
            .await
            .write_not_granted(plan, caller.kind());
        match not_granted {
            Some(NotGranted::Named { table, kind }) => {
                return WriteVerdict::Denied(MutationRejectReason::NotGranted { table, kind });
            }
            Some(NotGranted::Hidden { .. }) => {
                return WriteVerdict::Denied(MutationRejectReason::Unauthorized);
            }
            None => {}
        }
        let watcher = self.watchers.watcher(Arc::clone(caller));
        for op in plan.ops.iter().take(1) {
            let answer = match &op.write {
                PlannedWrite::Insert { new, assigned } => {
                    let new = ValuesRow::new(self.catalog.as_ref(), op.table_id, new);
                    self.auth
                        .may_write(
                            RowWrite::Insert {
                                new: &new,
                                assigned,
                            },
                            &watcher,
                        )
                        .await
                }
                PlannedWrite::Update {
                    old,
                    new,
                    assigned,
                    read,
                    ..
                } => {
                    let old = ValuesRow::new(self.catalog.as_ref(), op.table_id, old);
                    let new = ValuesRow::new(self.catalog.as_ref(), op.table_id, new);
                    self.auth
                        .may_write(
                            RowWrite::Update {
                                old: &old,
                                new: &new,
                                assigned,
                                read,
                            },
                            &watcher,
                        )
                        .await
                }
                PlannedWrite::Delete { old, read } => {
                    let old = ValuesRow::new(self.catalog.as_ref(), op.table_id, old);
                    self.auth
                        .may_write(RowWrite::Delete { old: &old, read }, &watcher)
                        .await
                }
            };
            match answer {
                Ok(verdict) if verdict.allowed() => {}
                Ok(_) => return WriteVerdict::Denied(MutationRejectReason::Unauthorized),
                Err(_) => return WriteVerdict::Undetermined,
            }
        }
        WriteVerdict::Allowed
    }

    /// Pair a `MutationPatch` with its header and settle it on the writer's
    /// applied frontier (R75). A new write at the frontier plus one applies
    /// and settles its sequence, a redelivery at or below it answers from
    /// the settled record, and a sequence past the frontier that nothing
    /// unsettled on this connection explains closes the link.
    #[expect(
        clippy::too_many_lines,
        reason = "one branch per frontier state, the redelivery, the gap, and the oversized refusal"
    )]
    async fn handle_mutation<T: Transport>(
        &self,
        transport: &mut T,
        patch: MutationPatch,
        state: &mut SessionState,
    ) -> Result<(), SessionError> {
        let client_seq = patch.client_seq;
        let Some(header) = state.pending_header.take() else {
            return Err(SessionError::Protocol(
                "mutation patch arrived without a preceding header".into(),
            ));
        };
        if !self.admit_mutation(transport, &header, &patch).await? {
            return Ok(());
        }
        // A write before a device writer binds arrives first, and no sequence
        // can stand under a writer that does not exist yet.
        if state.writer.is_none() {
            let _ = transport
                .send_control(ControlMessage::FatalError(FatalError::new(
                    FatalErrorReason::ProtocolViolation {
                        detail: "a write before the device writer bound".into(),
                    },
                )))
                .await;
            return Err(SessionError::Protocol(
                "a write before the device writer bound".into(),
            ));
        }
        // A brief outage retries through, as a commit does, before the write answers indeterminate.
        match self.refresh_writer_row_with_retry(state, client_seq).await {
            Err(WriteError::Transient(_) | WriteError::Frontier) => {
                state.indeterminate = Some(client_seq);
                return self.reject_indeterminate(transport, client_seq).await;
            }
            Err(err) => return Err(SessionError::WriteTarget(err.detail())),
            Ok(()) => {}
        }
        let Some(BoundWriter {
            row: writer_row, ..
        }) = &state.writer
        else {
            return Err(SessionError::Protocol(
                "the writer row did not stand".into(),
            ));
        };
        let writer = writer_row.writer;
        let frontier = u64::try_from(writer_row.frontier).unwrap_or(0);
        let bytes = match crate::materializer::decompress(&patch.patchset_zstd) {
            Ok(bytes) => bytes,
            Err(err) => {
                // The envelope cannot be read, so the entry cannot be hashed
                // and nothing may settle under its sequence. The link ends
                // and the client resends the entry it still holds.
                let _ = transport
                    .send_control(ControlMessage::FatalError(FatalError::new(
                        FatalErrorReason::ProtocolViolation {
                            detail: format!("mutation envelope: {err}"),
                        },
                    )))
                    .await;
                return Err(SessionError::Protocol(
                    "a mutation envelope does not decompress".into(),
                ));
            }
        };
        if client_seq <= frontier {
            return self
                .redelivered(
                    transport,
                    writer,
                    client_seq,
                    &bytes,
                    header.provenance,
                    state,
                )
                .await;
        }
        if client_seq > frontier + 1 {
            // A write past the frontier the writer's own unsettled write explains
            // answers it, the client sends new writes while a deferred one stands.
            if state
                .indeterminate
                .is_some_and(|unsettled| client_seq > unsettled)
            {
                return self.reject_indeterminate(transport, client_seq).await;
            }
            // A write past the frontier this connection's own deferred write
            // explains waits behind it, sharing the deadline the deferral named.
            let deadline = state
                .deferred
                .range(frontier + 1..client_seq)
                .map(|(_, retry_after_ms)| *retry_after_ms)
                .min();
            if let Some(retry_after_ms) = deadline {
                state.deferred.insert(client_seq, retry_after_ms);
                return self
                    .defer_mutation(transport, client_seq, Duration::from_millis(retry_after_ms))
                    .await;
            }
            let _ = transport
                .send_control(ControlMessage::FatalError(FatalError::new(
                    FatalErrorReason::SequenceGap {
                        expected: frontier + 1,
                        got: client_seq,
                    },
                )))
                .await;
            // The fatal is the final answer, so the deliberate close ends the
            // session cleanly rather than as a protocol error.
            state.closing = true;
            return Ok(());
        }
        // A patch the window could never hold is refused and settles its
        // sequence, so the write stands refused and the frontier takes it.
        if let Some(limit) =
            self.guard.bytes().mutation_limit().filter(|limit| {
                u64::try_from(patch.patchset_zstd.len()).unwrap_or(u64::MAX) > *limit
            })
        {
            let previous = writer_row.head.as_deref().map_or(GENESIS, |head| {
                <[u8; 32]>::try_from(head).unwrap_or(GENESIS)
            });
            let settle = SettleSpec {
                writer,
                seq: client_seq,
                entry_hash: chain::entry_hash(
                    &previous,
                    client_seq,
                    state.schema_major,
                    header.provenance.map(Origin::from),
                    &bytes,
                ),
                previous_hash: previous,
                path: SettlePath::Direct,
                original: None,
                courier: None,
            };
            return self
                .settle_and_refuse(
                    transport,
                    &settle,
                    MutationRejectReason::Other {
                        detail: format!(
                            "mutation of {} bytes exceeds the {limit} byte window",
                            patch.patchset_zstd.len()
                        ),
                    },
                    state,
                )
                .await;
        }
        let answered = self
            .new_write(transport, &header, &patch, client_seq, &bytes, state)
            .await;
        // The write already answered, so a failed re-read is logged and the next write reads again.
        match self.refresh_writer_row(state).await {
            Err(err @ (WriteError::Transient(_) | WriteError::Frontier)) => {
                tracing::warn!(
                    seq = client_seq,
                    error = %err.detail(),
                    "the writer row could not be re-read after a write"
                );
            }
            Err(err) => return Err(SessionError::WriteTarget(err.detail())),
            Ok(()) => {}
        }
        answered
    }

    /// Re-read the connection's writer row while the database fails transiently and the write retry budget lasts.
    async fn refresh_writer_row_with_retry(
        &self,
        state: &mut SessionState,
        seq: u64,
    ) -> Result<(), WriteError> {
        let policy =
            RetryPolicy::new().with_max_total_backoff(Some(self.config.write_retry_budget));
        let mut episode = policy.start();
        loop {
            let outcome = self.refresh_writer_row(state).await;
            let Err(WriteError::Transient(detail)) = &outcome else {
                return outcome;
            };
            let Some(wait) = episode.next_wait() else {
                tracing::warn!(seq, error = %detail, "a write could not read its writer row at the database");
                return outcome;
            };
            tracing::warn!(seq, error = %detail, wait_ms = retry_ms(wait), "a write could not read its writer row, reading it again");
            tokio::time::sleep(wait).await;
        }
    }

    /// Re-read the connection's writer row, so the next write takes its sequence and chain hash from where the frontier stands.
    async fn refresh_writer_row(&self, state: &mut SessionState) -> Result<(), WriteError> {
        let Some(bound) = state.writer.as_mut() else {
            return Ok(());
        };
        let fresh = match &bound.key {
            WriterKey::Device(key) => self.target.writer_by_key(key).await,
            WriterKey::Number(secret) => {
                let bind_session = bound
                    .row
                    .user_id
                    .is_none()
                    .then(|| *state.session_id.as_uuid());
                self.target
                    .writer_by_number(
                        bound.row.writer,
                        bound.row.user_id.as_ref(),
                        bind_session.as_ref(),
                        secret,
                    )
                    .await
            }
        }?;
        if let Some(fresh) = fresh {
            bound.row = fresh;
        }
        Ok(())
    }

    async fn queue_batch_frontier(&self, state: &mut SessionState) -> Result<(), SessionError> {
        self.refresh_writer_row(state)
            .await
            .map_err(|error| SessionError::WriteTarget(error.detail()))?;
        let Some(bound) = &state.writer else {
            return Ok(());
        };
        if bound.row.frontier == 0 {
            return Ok(());
        }
        let writer = match &bound.key {
            WriterKey::Number(_) => connetto_core::messages::WriterRef::Number(
                u64::try_from(bound.row.writer).unwrap_or(0),
            ),
            WriterKey::Device(key) => {
                connetto_core::messages::WriterRef::Device(key.as_slice().try_into().map_err(
                    |_| SessionError::Protocol("the bound device key is malformed".into()),
                )?)
            }
        };
        let marker = connetto_core::messages::WritesSettled {
            writer,
            through_seq: u64::try_from(bound.row.frontier).unwrap_or(0),
            kind: connetto_core::messages::SettlementKind::Ahead,
        };
        state
            .outbound
            .queue
            .queued
            .fetch_add(settled_bytes(&marker), Ordering::AcqRel);
        state.pending.push_back(Deliverable::WritesSettled(marker));
        Ok(())
    }

    /// Answer a redelivery at or below the writer's frontier from the settled
    /// record: the stored outcome when the entry stands as it was settled,
    /// a fork when it does not.
    async fn redelivered<T: Transport>(
        &self,
        transport: &mut T,
        writer: i64,
        seq: u64,
        bytes: &[u8],
        provenance: Option<Provenance>,
        state: &mut SessionState,
    ) -> Result<(), SessionError> {
        // A pruned record stands settled, so the client retires its copy.
        let Some(row) = self
            .target
            .settled_row(writer, seq)
            .await
            .map_err(|err| SessionError::WriteTarget(err.detail()))?
        else {
            return self.ack(transport, seq).await;
        };
        let previous = <[u8; 32]>::try_from(row.previous_hash.as_slice()).map_err(|_| {
            SessionError::WriteTarget("a retained entry's predecessor hash is malformed".to_owned())
        })?;
        let hash = chain::entry_hash(
            &previous,
            seq,
            state.schema_major,
            provenance.map(Origin::from),
            bytes,
        );
        let stored = <[u8; 32]>::try_from(row.entry_hash.as_slice()).map_err(|_| {
            SessionError::WriteTarget("a settled entry hash is not 32 bytes".to_owned())
        })?;
        if hash != stored {
            self.guard.record_sync(
                SyncEvent::new(
                    state.session_id,
                    state.principal.identity().map(|identity| identity.user_id),
                    SyncOp::WriteForked,
                )
                .about_write(
                    writer,
                    i64::try_from(seq).unwrap_or(i64::MAX),
                    row.path,
                    SettlePath::Direct,
                ),
            );
            return self
                .reject(transport, seq, MutationRejectReason::Forked)
                .await;
        }
        if row.path != SettlePath::Direct {
            // A cross-path delivery stands on both paths' audit.
            self.guard.record_sync(
                SyncEvent::new(
                    state.session_id,
                    state.principal.identity().map(|identity| identity.user_id),
                    SyncOp::WriteRedelivered,
                )
                .about_write(
                    writer,
                    i64::try_from(seq).unwrap_or(i64::MAX),
                    row.path,
                    SettlePath::Direct,
                ),
            );
        }
        self.answer_settled(transport, seq, &row, state).await
    }

    /// Send the frame a settled record stored, a conflict reading its row fresh.
    async fn answer_settled<T: Transport>(
        &self,
        transport: &mut T,
        seq: u64,
        row: &SettledRow,
        state: &mut SessionState,
    ) -> Result<(), SessionError> {
        self.answer_outcome(transport, seq, &row.outcome, state)
            .await
    }

    /// Send the frame for a stored outcome, an `Unauthorized` refusal counting
    /// its abuse signal the way a fresh denial does.
    async fn answer_outcome<T: Transport>(
        &self,
        transport: &mut T,
        seq: u64,
        outcome: &SettledOutcome,
        state: &mut SessionState,
    ) -> Result<(), SessionError> {
        match outcome {
            SettledOutcome::Applied => self.ack(transport, seq).await,
            SettledOutcome::Rejected(reason) => {
                if matches!(
                    reason,
                    MutationRejectReason::Unauthorized | MutationRejectReason::NotGranted { .. }
                ) {
                    return self
                        .reject_refused(transport, seq, reason.clone(), state)
                        .await;
                }
                self.reject(transport, seq, reason.clone()).await
            }
            SettledOutcome::Conflict {
                table,
                version_column,
                pk_columns,
                pk_values,
            } => {
                // A conflict an author re-declared after a restore names no key to read.
                let server_row = if pk_columns.is_empty() {
                    None
                } else {
                    let select_list = self
                        .shapes
                        .select_list_named(
                            self.catalog.as_ref(),
                            table,
                            Some(state.principal.kind()),
                        )
                        .map_err(|err| SessionError::WriteTarget(err.to_string()))?;
                    self.target
                        .settled_conflict_row(
                            &state.principal,
                            select_list,
                            table,
                            version_column,
                            pk_columns,
                            pk_values,
                        )
                        .await
                        .map_err(|err| SessionError::WriteTarget(err.detail()))?
                        .map(|row| ConflictRow {
                            updated_at: row.version,
                            row_json: row.row_json,
                        })
                };
                transport
                    .send_control(ControlMessage::MutationConflict(MutationConflict {
                        client_seq: seq,
                        table: table.clone(),
                        server_row,
                    }))
                    .await
                    .map_err(transport_err)
            }
        }
    }

    /// Apply a new write at the frontier, settling its sequence with the apply
    /// and, when the provenance original stands unsettled, settling it alongside.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per state of the writer frontier and the provenance original"
    )]
    async fn new_write<T: Transport>(
        &self,
        transport: &mut T,
        header: &MutationHeader,
        patch: &MutationPatch,
        seq: u64,
        bytes: &[u8],
        state: &mut SessionState,
    ) -> Result<(), SessionError> {
        let writer_row = &state
            .writer
            .as_ref()
            .expect("a new write stands on the bound writer")
            .row;
        let writer = writer_row.writer;
        let previous = writer_row.head.as_deref().map_or(GENESIS, |head| {
            <[u8; 32]>::try_from(head).unwrap_or(GENESIS)
        });
        let entry_hash = chain::entry_hash(
            &previous,
            seq,
            state.schema_major,
            header.provenance.map(Origin::from),
            bytes,
        );
        let mut settle = SettleSpec {
            writer,
            seq,
            entry_hash,
            previous_hash: previous,
            path: SettlePath::Direct,
            original: None,
            courier: None,
        };
        // A provenance entry the original already settled settles this copy
        // with the stored outcome, so the logical write applies once.
        if let Some(provenance) = header.provenance {
            match self
                .provenance_original(
                    &provenance,
                    state.schema_major,
                    bytes,
                    &state.principal,
                    *state.session_id.as_uuid(),
                )
                .await?
            {
                Some((orig_writer, orig_frontier, _orig_hash, _orig_previous))
                    if provenance.seq <= orig_frontier =>
                {
                    let stored = self
                        .target
                        .settled_row(orig_writer, provenance.seq)
                        .await
                        .map_err(|err| SessionError::WriteTarget(err.detail()))?;
                    let outcome = match stored {
                        // A pruned record stands applied.
                        None => SettledOutcome::Applied,
                        Some(row) => {
                            if row.path != SettlePath::Direct {
                                self.guard.record_sync(
                                    SyncEvent::new(
                                        state.session_id,
                                        state.principal.identity().map(|identity| identity.user_id),
                                        SyncOp::WriteRedelivered,
                                    )
                                    .about_write(
                                        writer,
                                        i64::try_from(seq).unwrap_or(i64::MAX),
                                        row.path,
                                        SettlePath::Direct,
                                    ),
                                );
                            }
                            row.outcome
                        }
                    };
                    let settlement = self
                        .target
                        .settle_refusal(&settle, &outcome)
                        .await
                        .map_err(|err| SessionError::WriteTarget(err.detail()))?;
                    let outcome = self.recorded_outcome(&state.principal, &settle, settlement);
                    return self.answer_outcome(transport, seq, &outcome, state).await;
                }
                Some((orig_writer, orig_frontier, orig_hash, orig_previous))
                    if provenance.seq == orig_frontier + 1 =>
                {
                    settle.original = Some((orig_writer, provenance.seq, orig_hash, orig_previous));
                }
                Some((_, orig_frontier, _, _)) => {
                    let _ = transport
                        .send_control(ControlMessage::FatalError(FatalError::new(
                            FatalErrorReason::SequenceGap {
                                expected: orig_frontier + 1,
                                got: provenance.seq,
                            },
                        )))
                        .await;
                    return Err(SessionError::Protocol(format!(
                        "a provenance sequence {} past the original frontier {orig_frontier}",
                        provenance.seq
                    )));
                }
                // The original is not a writer of this account, so the entry applies plainly.
                None => {}
            }
        }
        if let Some(refused) = &header.refused {
            return self
                .settle_prior_refusal(transport, &settle, refused, state)
                .await;
        }
        let mut plan = match self
            .materializer
            .lock()
            .await
            .plan_write(&patch.patchset_zstd, state.principal.kind())
        {
            Ok(plan) => plan,
            Err(err) => {
                return self
                    .settle_and_refuse(transport, &settle, reject_reason(&err), state)
                    .await;
            }
        };
        self.complete_update_images(&mut plan, &state.principal)
            .await;
        match self.write_authorized(&plan, &state.principal).await {
            WriteVerdict::Allowed => {}
            // A genuine denial settles, so a redelivery re-answers it.
            WriteVerdict::Denied(reason) => {
                return self
                    .settle_and_refuse(transport, &settle, reason, state)
                    .await;
            }
            // The service could not be reached, so nothing settles and the
            // client must retry rather than discard.
            WriteVerdict::Undetermined => {
                state.indeterminate = Some(seq);
                return self.reject_indeterminate(transport, seq).await;
            }
        }
        // The apply is the mutation's one reader-pool checkout, so a share
        // permit spans it (R39).
        let outcome = {
            let Some(_reader_permit) = self.mutation_permit(transport, patch, state).await? else {
                return Ok(());
            };
            self.commit_with_retry(&state.principal, &plan, &patch.patchset_zstd, &settle)
                .await
        };
        self.answer_write(transport, outcome, seq, &settle, state)
            .await
    }

    /// The owned original's writer, frontier, entry hash and predecessor.
    async fn provenance_original(
        &self,
        provenance: &Provenance,
        major: Option<Major>,
        bytes: &[u8],
        caller: &Arc<Principal>,
        session_id: uuid::Uuid,
    ) -> Result<Option<(i64, u64, [u8; 32], [u8; 32])>, SessionError> {
        let user_id = caller.identity().map(|identity| identity.user_id);
        let bind_session = user_id.is_none().then_some(session_id);
        let row = match provenance.writer {
            WriterRef::Number(number) => {
                // A number names its writer only with the secret it was
                // issued under (R70 decision 22).
                let Some(secret) = provenance.secret else {
                    return Ok(None);
                };
                let writer = i64::try_from(number).unwrap_or(i64::MAX);
                match self
                    .target
                    .writer_by_number(writer, user_id.as_ref(), bind_session.as_ref(), &secret)
                    .await
                    .map_err(|err| SessionError::WriteTarget(err.detail()))?
                {
                    Some(row) => row,
                    None => return Ok(None),
                }
            }
            WriterRef::Device(key_id) => {
                let key: Vec<u8> = key_id.to_vec();
                match self
                    .target
                    .writer_by_key(&key)
                    .await
                    .map_err(|err| SessionError::WriteTarget(err.detail()))?
                {
                    // Only this account's writers settle through their
                    // provenance; a key held elsewhere applies plain and is
                    // never confirmed.
                    Some(row) if same_account(row.user_id.as_ref(), user_id.as_ref()) => row,
                    Some(_) => return Ok(None),
                    // A device key enrolled to this account that never bound
                    // takes its row at frontier 0 (R75).
                    None => {
                        let Some(user_id) = user_id else {
                            return Ok(None);
                        };
                        let Some(enrolment) = self.device_enrolment.get() else {
                            return Ok(None);
                        };
                        let Some(record) = enrolment
                            .key_record(Some(&user_id), KeyId::from_bytes(key_id))
                            .await
                            .map_err(|_| {
                                SessionError::Protocol("the enrolment store did not answer".into())
                            })?
                        else {
                            return Ok(None);
                        };
                        if record.revoked {
                            return Ok(None);
                        }
                        self.target
                            .insert_device_writer(Some(user_id), &key)
                            .await
                            .map_err(|err| SessionError::WriteTarget(err.detail()))?;
                        match self
                            .target
                            .writer_by_key(&key)
                            .await
                            .map_err(|err| SessionError::WriteTarget(err.detail()))?
                        {
                            Some(row) => row,
                            None => return Ok(None),
                        }
                    }
                }
            }
        };
        let frontier = u64::try_from(row.frontier).unwrap_or(0);
        let previous = row.head.as_deref().map_or(GENESIS, |head| {
            <[u8; 32]>::try_from(head).unwrap_or(GENESIS)
        });
        // The original settled as a plain write, so its hash never carries
        // a provenance of its own.
        let entry_hash = chain::entry_hash(&previous, provenance.seq, major, None, bytes);
        Ok(Some((row.writer, frontier, entry_hash, previous)))
    }

    /// The one `write_couriered` row of a couriered entry this range settled,
    /// absent when the range carries no courier or the sequence stood settled
    /// already.
    fn record_couriered(&self, settle: &SettleSpec, fresh: bool) {
        let Some(courier) = settle.courier.as_ref().filter(|_| fresh) else {
            return;
        };
        self.guard.record_sync(
            SyncEvent::new(
                courier.session,
                Some(courier.author),
                SyncOp::WriteCouriered,
            )
            .about_write(
                settle.writer,
                i64::try_from(settle.seq).unwrap_or(i64::MAX),
                SettlePath::Courier,
                SettlePath::Courier,
            )
            .about_courier(courier.user_id),
        );
    }

    fn recorded_outcome(
        &self,
        caller: &Principal,
        settle: &SettleSpec,
        settlement: Settlement,
    ) -> SettledOutcome {
        let row = settlement.row;
        let operation = if settlement.forked {
            Some(SyncOp::WriteForked)
        } else {
            (row.path != settle.path).then_some(SyncOp::WriteRedelivered)
        };
        if let Some(operation) = operation {
            self.guard.record_sync(
                SyncEvent::new(
                    caller.session_id(),
                    caller.identity().map(|identity| identity.user_id),
                    operation,
                )
                .about_write(
                    settle.writer,
                    i64::try_from(settle.seq).unwrap_or(i64::MAX),
                    row.path,
                    settle.path,
                ),
            );
        }
        if settlement.forked {
            return SettledOutcome::Rejected(MutationRejectReason::Forked);
        }
        row.outcome
    }

    /// Answer the write target's outcome: confirm, conflict, re-answer from
    /// the record, or refuse with the record settled.
    async fn answer_write<T: Transport>(
        &self,
        transport: &mut T,
        outcome: Result<WriteOutcome, WriteError>,
        seq: u64,
        settle: &SettleSpec,
        state: &mut SessionState,
    ) -> Result<(), SessionError> {
        match outcome {
            Ok(WriteOutcome::Applied) => {
                state.indeterminate = None;
                self.ack(transport, seq).await
            }
            Ok(WriteOutcome::Conflict {
                table, server_row, ..
            }) => {
                state.indeterminate = None;
                transport
                    .send_control(ControlMessage::MutationConflict(MutationConflict {
                        client_seq: seq,
                        table,
                        server_row,
                    }))
                    .await
                    .map_err(transport_err)
            }
            Ok(WriteOutcome::Settled(settlement)) => {
                state.indeterminate = None;
                let outcome = self.recorded_outcome(&state.principal, settle, settlement);
                self.answer_outcome(transport, seq, &outcome, state).await
            }
            Err(WriteError::Unauthorized) => {
                self.settle_and_refuse(transport, settle, MutationRejectReason::Unauthorized, state)
                    .await
            }
            Err(WriteError::NotGranted { table }) => {
                let reason = MutationRejectReason::NotGranted {
                    table,
                    kind: state.principal.kind(),
                };
                self.settle_and_refuse(transport, settle, reason, state)
                    .await
            }
            Err(WriteError::Materializer(err)) => {
                self.settle_and_refuse(transport, settle, reject_reason(&err), state)
                    .await
            }
            Err(WriteError::Backend(detail)) => {
                self.settle_and_refuse(
                    transport,
                    settle,
                    MutationRejectReason::Other { detail },
                    state,
                )
                .await
            }
            Err(WriteError::Frontier) => {
                // The frontier kept moving under the write, so it cannot settle
                // until a concurrent copy resolves; the client must retry.
                state.indeterminate = Some(seq);
                self.reject_indeterminate(transport, seq).await
            }
            Err(WriteError::Transient(detail)) => {
                tracing::warn!(seq, error = %detail, "a write could not reach the database within the retry budget");
                state.indeterminate = Some(seq);
                self.reject_indeterminate(transport, seq).await
            }
        }
    }

    /// Settle a final refusal under the entry, so a redelivery re-answers it,
    /// and send the reject the client rolls back on.
    async fn settle_and_refuse<T: Transport>(
        &self,
        transport: &mut T,
        settle: &SettleSpec,
        reason: MutationRejectReason,
        state: &mut SessionState,
    ) -> Result<(), SessionError> {
        self.settle_refused(transport, settle, &SettledOutcome::Rejected(reason), state)
            .await
    }

    /// Settle the refusal an author re-declares for an entry it re-sends
    /// after a restore, applying nothing (R78 decision 17). A conflict keeps
    /// the table its answer named and no key, since the author never saw one.
    async fn settle_prior_refusal<T: Transport>(
        &self,
        transport: &mut T,
        settle: &SettleSpec,
        refused: &PriorRefusal,
        state: &mut SessionState,
    ) -> Result<(), SessionError> {
        let outcome = match refused {
            PriorRefusal::Rejected(reason) => SettledOutcome::Rejected(reason.clone()),
            PriorRefusal::Conflict { table } => SettledOutcome::Conflict {
                table: table.clone(),
                version_column: String::new(),
                pk_columns: Vec::new(),
                pk_values: Vec::new(),
            },
        };
        self.settle_refused(transport, settle, &outcome, state)
            .await
    }

    /// Settle `outcome`, a refusal, under the entry and answer what stands.
    async fn settle_refused<T: Transport>(
        &self,
        transport: &mut T,
        settle: &SettleSpec,
        outcome: &SettledOutcome,
        state: &mut SessionState,
    ) -> Result<(), SessionError> {
        let settlement = self
            .target
            .settle_refusal(settle, outcome)
            .await
            .map_err(|err| SessionError::WriteTarget(err.detail()))?;
        let outcome = self.recorded_outcome(&state.principal, settle, settlement);
        state.indeterminate = None;
        match outcome {
            SettledOutcome::Rejected(reason) => self.reject(transport, settle.seq, reason).await,
            outcome => {
                self.answer_outcome(transport, settle.seq, &outcome, state)
                    .await
            }
        }
    }

    /// Commit one mutation under `caller`, applying it again while the
    /// database fails transiently or the frontier re-races it and the write
    /// retry budget lasts.
    pub(crate) async fn commit_with_retry(
        &self,
        caller: &Principal,
        plan: &crate::materializer::WritePlan,
        payload_zstd: &[u8],
        settle: &SettleSpec,
    ) -> Result<WriteOutcome, WriteError> {
        let policy =
            RetryPolicy::new().with_max_total_backoff(Some(self.config.write_retry_budget));
        let mut episode = policy.start();
        loop {
            let outcome = self
                .target
                .commit(caller, plan, payload_zstd, settle, &self.pending_writes)
                .await;
            let retryable = match &outcome {
                Err(WriteError::Transient(detail)) => Some(detail.clone()),
                Err(WriteError::Frontier) => None,
                _ => return outcome,
            };
            let Some(wait) = episode.next_wait() else {
                return outcome;
            };
            match retryable {
                Some(detail) => {
                    tracing::warn!(seq = settle.seq, error = %detail, wait_ms = retry_ms(wait), "a write could not reach the database, applying it again");
                }
                None => {
                    tracing::warn!(
                        seq = settle.seq,
                        wait_ms = retry_ms(wait),
                        "the frontier moved under a write, racing it again"
                    );
                }
            }
            tokio::time::sleep(wait).await;
        }
    }

    /// Refuse one write the policy or the caller's kind rejected, and report
    /// it as an abuse signal.
    ///
    /// Naming a row and being told no is the phase's definition of a signal.
    /// This is the one signal no rate limit sits above, so its threshold does
    /// all its own work.
    async fn reject_refused<T: Transport>(
        &self,
        transport: &mut T,
        client_seq: u64,
        reason: MutationRejectReason,
        state: &mut SessionState,
    ) -> Result<(), SessionError> {
        let reaction = self.guard.rejected_write(Self::caller(&state.principal));
        if reaction == Reaction::Close {
            state.closing = true;
        }
        self.reject(transport, client_seq, reason).await
    }

    /// Refuse one write the database or the authorization service could not
    /// answer. The client MUST retry rather than discard its pending record:
    /// the server could not determine whether the write is permitted or apply
    /// it, so discarding it would turn a transient outage into permanent loss.
    async fn reject_indeterminate<T: Transport>(
        &self,
        transport: &mut T,
        client_seq: u64,
    ) -> Result<(), SessionError> {
        self.reject(transport, client_seq, MutationRejectReason::Indeterminate)
            .await
    }

    async fn reject<T: Transport>(
        &self,
        transport: &mut T,
        client_seq: u64,
        reason: MutationRejectReason,
    ) -> Result<(), SessionError> {
        transport
            .send_control(ControlMessage::MutationReject(MutationReject {
                client_seq,
                reason,
            }))
            .await
            .map_err(transport_err)
    }

    /// Confirm a durably applied sequence, so the client retires the pending
    /// record it would otherwise replay on the next resume.
    async fn ack<T: Transport>(
        &self,
        transport: &mut T,
        client_seq: u64,
    ) -> Result<(), SessionError> {
        transport
            .send_control(ControlMessage::MutationApplied(MutationApplied {
                client_seq,
            }))
            .await
            .map_err(transport_err)
    }

    /// Seed every term with the caller's identity, its held links and the
    /// membership values each membership term reads as the caller.
    async fn seed_for_terms(
        &self,
        terms: &[TermDescription],
        principal: &Principal,
    ) -> Result<TermSeed, SubscribeRefusal> {
        let seed = match terms {
            [] => Self::caller_seed(principal),
            all => {
                let subscriber = term_subscriber(principal.identity(), all)?;
                let mut term_values = Vec::new();
                for term in all {
                    // A caller comparison seeds itself from the value it
                    // admits: there is no membership table to read.
                    let TermDescription::Membership(membership) = term else {
                        continue;
                    };
                    let member_keys: Vec<String> = membership
                        .pairs
                        .iter()
                        .map(|pair| pair.member_key.clone())
                        .collect();
                    let read = self
                        .snapshot_source
                        .term_seed(
                            &membership.seed_sql,
                            &membership.member_table.name,
                            &subject_columns(term)?.names(),
                            &member_keys,
                            principal,
                        )
                        .await
                        .map_err(|err| SubscribeRefusal::Seed(err.to_string()))?
                        .ok_or(SubscribeRefusal::Unseedable)?;
                    match read.published {
                        Some(true) => {}
                        Some(false) => {
                            return Err(SubscribeRefusal::Unpublished(
                                membership.member_table.name.to_string(),
                            ));
                        }
                        None => return Err(SubscribeRefusal::NoPublication),
                    }
                    // Registration refuses a null cell inside a stated row,
                    // and a null subject with it, so a row carrying either is
                    // dropped whole rather than half-stated.
                    let rows: Vec<subql::StatedTermRow<Pg18>> = read
                        .rows
                        .into_iter()
                        .filter(|(subject, values)| {
                            !subject
                                .iter()
                                .chain(values)
                                .any(|value| matches!(value, PgValue::Missing | PgValue::Null))
                        })
                        .collect();
                    let columns: Vec<String> = membership
                        .pairs
                        .iter()
                        .map(|pair| pair.column.clone())
                        .collect();
                    term_values.push((columns, rows));
                }
                TermSeed {
                    subscriber,
                    subject_rows: link_rows(principal),
                    term_values,
                }
            }
        };
        Ok(seed)
    }

    /// The caller seed for a filter naming no membership term, also what a
    /// filter's terms are described under.
    fn caller_seed(principal: &Principal) -> TermSeed {
        TermSeed {
            subscriber: principal
                .identity()
                .map(|identity| PgValue::Uuid(<[u8; 16]>::from(identity.user_id).into())),
            subject_rows: link_rows(principal),
            term_values: Vec::new(),
        }
    }

    /// Hold the materializer lock from seed read through registration so dispatch cannot overtake the seed.
    async fn register_subscription(
        &self,
        consumer_id: u64,
        sub: &Subscribe,
        state: &SessionState,
    ) -> Result<Registered, SubscribeRefusal> {
        let mut materializer = self.materializer.lock().await;
        let watcher = self.watchers.watcher(Arc::clone(&state.principal));
        let caller = crate::materializer::RequestCaller {
            kind: state.principal.kind(),
            request: &watcher.request,
        };
        let translated = materializer.translate_subscription(&sub.spec.query, Some(caller.kind))?;
        if translated.shape != sub.spec.shape {
            return Err(SubscribeRefusal::Shape {
                declared: sub.spec.shape,
                classified: translated.shape,
            });
        }
        let binds: std::sync::Arc<[PgValue<Postgres>]> = translated.binds(&sub.spec.binds).into();
        let pg_sql = translated.sql;
        let read_sql = translated.read_sql;
        // The rule's caller-reading term only describes when the caller is stated.
        let stated = Self::caller_seed(&state.principal);
        // Describing asks the plain compiler, which refuses shapes the
        // re-execution wrapper goes on to accept (a `MAX` aggregate, say), so
        // a refusal here is not one: registration below is the authority and
        // re-raises anything genuinely refused, term problems included, since
        // subql describes and registers through one compile path.
        let terms = materializer
            .describe_terms(
                consumer_id,
                caller,
                &pg_sql,
                &binds,
                stated.subscriber,
                stated.subject_rows,
            )
            .unwrap_or_default();
        let member_tables = member_tables_of(&terms, materializer.catalog())?;
        let term_tables = term_tables_of(&terms);
        let seed = Some(self.seed_for_terms(&terms, &state.principal).await?);
        let reads_subjects = terms.iter().any(|term| caller_of(term) == TermCaller::Rows);
        // Engine-driven reads run on the dispatch path, so they spend the
        // shared re-execution bound: a slow read delays everyone's stream.
        let viewer = self.viewer_read_setup(state);
        let registration = materializer.register_translated(
            consumer_id,
            Some(caller),
            &pg_sql,
            &binds,
            seed,
            self.guard.reexec_budget(),
            viewer,
        )?;
        Ok(Registered {
            registration,
            pg_sql: read_sql,
            binds,
            member_tables,
            term_tables,
            reads_subjects,
        })
    }

    /// The read setup a per-consumer registration would run under: the shared
    /// re-execution budget plus this caller's own binding, or `None` for a
    /// caller that binds nothing at all. An aggregate over a
    /// row-level-security table cannot share one fold, and offering this is
    /// what lets registration retry it with per-consumer reads that answer as
    /// this viewer (R85); with nobody to read as, the refusal stands.
    ///
    /// A share key is somebody to read as, so only a caller holding neither an
    /// identity nor a subject is refused.
    fn viewer_read_setup(&self, state: &SessionState) -> Option<crate::reexec::ConnettoReadSetup> {
        let binding = crate::capability::CallerBinding::of(&state.principal, self.target.binding());
        // Both settings are bound either way, an unheld half taking the value
        // its declaration reads as absent, so what decides the offer is what
        // the caller holds rather than how many statements the binding renders.
        binding.binds_a_caller().then(|| {
            crate::reexec::ConnettoReadSetup::of(ReadBudget::new(
                self.guard.reexec_budget().timeout,
            ))
            .with_statements(binding.setup_statements())
        })
    }

    async fn handle_subscribe<T: Transport>(
        self: &Arc<Self>,
        transport: &mut T,
        sub: Subscribe,
        state: &mut SessionState,
    ) -> Result<(), SessionError>
    where
        Snap: 'static,
        Auth: 'static,
        C: 'static,
        O: 'static,
        S: Send + Sync + 'static,
    {
        let tier = Tier::of(&state.principal);
        // The reader-share permit (R39) comes first and the allowance second,
        // so a subscribe the share defers has spent nothing and its retry is
        // not refused by count, while a probe that fails to resolve still pays
        // (R36 counts probing, and a free failure would hand it an unlimited
        // budget). The permit is held across registration, which is a
        // materializer-lock translate and touches no database, and a computed
        // subscription drops it, since its reads spend the shared re-execution bound.
        let reader_permit = match self.guard.reader_permit(tier).await {
            Ok(permit) => permit,
            Err(wait) => {
                let retry_after_ms = retry_ms(wait);
                tracing::warn!(
                    sub_id = %sub.sub_id,
                    retry_after_ms,
                    "subscription deferred, the unreserved reader share is full"
                );
                transport
                    .send_control(ControlMessage::RateLimited(RateLimited {
                        related_to: Some(sub.sub_id),
                        retry_after_ms,
                    }))
                    .await
                    .map_err(transport_err)?;
                return Ok(());
            }
        };
        if let Some(wait) = self.guard.subscription(state.session_id, tier) {
            let retry_after_ms = retry_ms(wait);
            tracing::warn!(
                sub_id = %sub.sub_id,
                retry_after_ms,
                "subscription refused, rate limit reached"
            );
            transport
                .send_control(ControlMessage::RateLimited(RateLimited {
                    related_to: Some(sub.sub_id),
                    retry_after_ms,
                }))
                .await
                .map_err(transport_err)?;
            return Ok(());
        }
        let consumer_id = self.next_consumer_id();
        let registered = match self.register_subscription(consumer_id, &sub, state).await {
            Ok(registered) => registered,
            Err(SubscribeRefusal::Materializer(MaterializerError::RefusedRead(table))) => {
                // A table refused for its schema says nothing about what the caller named.
                tracing::warn!(sub_id = %sub.sub_id, table = %table, "subscription reads a refused table");
                return refuse_request(transport, sub.sub_id, SUBSCRIPTION_REFUSED_SCHEMA).await;
            }
            Err(SubscribeRefusal::Shape {
                declared,
                classified,
            }) => {
                // The caller named only what translated, so this is no probe.
                tracing::warn!(sub_id = %sub.sub_id, declared = declared.name(), classified = classified.name(), "subscription declared another shape");
                let detail = subscription_refused_shape(declared, classified);
                return refuse_request(transport, sub.sub_id, &detail).await;
            }
            Err(
                err @ SubscribeRefusal::Materializer(MaterializerError::NotGranted(
                    NotGranted::Named { .. },
                )),
            ) => {
                // The kind lacks a privilege on a table the replica
                // schema already shows, which is no probe.
                tracing::warn!(sub_id = %sub.sub_id, error = %err, "subscription reads what its caller's kind may not");
                transport
                    .send_control(Refusal::of(&err, SUBSCRIPTION_REFUSED).frame(sub.sub_id))
                    .await
                    .map_err(transport_err)?;
                return Ok(());
            }
            Err(err) => {
                tracing::warn!(sub_id = %sub.sub_id, error = %err, "subscription registration refused");
                // Naming something that does not resolve is one of the four
                // abuse signals. The snapshot failure below is not: there the
                // table exists and the read failed, which says nothing about
                // what the caller named.
                let reaction = self
                    .guard
                    .unresolvable_subscription(Self::caller(&state.principal));
                if reaction == Reaction::Close {
                    state.closing = true;
                }
                transport
                    .send_control(ControlMessage::NonFatalError(NonFatalError {
                        related_to: Some(sub.sub_id),
                        detail: SUBSCRIPTION_REFUSED.to_owned(),
                    }))
                    .await
                    .map_err(transport_err)?;
                return Ok(());
            }
        };
        let reads_subjects = registered.reads_subjects;
        match registered.into_row(consumer_id) {
            Ok(reg) => {
                self.serve_term_row(transport, sub, state, tier, reg, reader_permit)
                    .await
            }
            Err(capture) => {
                // Aggregates bootstrap through the re-execution connector and hold no share permit (R39).
                drop(reader_permit);
                self.subscribe_computed(transport, sub, state, capture, reads_subjects, None)
                    .await
            }
        }
    }

    /// Serve one registered row subscription under the R39 reader permit the
    /// caller already holds, which spans the whole row delivery (the snapshot
    /// read or the catchup replay's visibility questions, which check out
    /// reader connections one at a time, so an unidentified caller counts once
    /// for the operation however many checkouts it makes): the R27 allowance
    /// pre-charge for the membership subscription a term needs, the snapshot
    /// or catchup, and the membership open behind it.
    async fn serve_term_row<T: Transport>(
        self: &Arc<Self>,
        transport: &mut T,
        sub: Subscribe,
        state: &mut SessionState,
        tier: Tier,
        reg: RowRegistration,
        reader_permit: ReaderPermit,
    ) -> Result<(), SessionError>
    where
        Snap: 'static,
        Auth: 'static,
        C: 'static,
        O: 'static,
        S: Send + Sync + 'static,
    {
        let sub_label = sub.sub_id.clone();
        let (consumer_id, sub_id) = (reg.consumer_id, reg.sub_id);
        // R27 decisions 4 and 7: the membership subscription this term needs
        // is counted against the same allowance before anything is served, so
        // a caller at its ceiling is refused as a unit rather than served
        // half.
        for member in reg.member_tables.iter() {
            if state.subs.contains_key(&membership_label(&member.table)) {
                continue;
            }
            if let Some(wait) = self.guard.subscription(state.session_id, tier) {
                let retry_after_ms = retry_ms(wait);
                self.materializer.lock().await.unregister(sub_id);
                transport
                    .send_control(ControlMessage::RateLimited(RateLimited {
                        related_to: Some(sub_label),
                        retry_after_ms,
                    }))
                    .await
                    .map_err(transport_err)?;
                return Ok(());
            }
        }
        let members = std::sync::Arc::clone(&reg.member_tables);
        let membership_permit = reader_permit.clone();
        match self
            .subscribe_row(transport, sub, state, reg, tier, Some(reader_permit))
            .await
        {
            // A snapshot failure is scoped to this one subscription: the
            // registration is rolled back and the session (with every sibling
            // subscription) stays alive. Transport and oplog failures stay
            // fatal.
            Err(SessionError::Snapshot(detail) | SessionError::ReadRefused(detail)) => {
                tracing::warn!(sub_id = %sub_label, error = %detail, "snapshot failed");
                state.subs.remove(&sub_label);
                self.remove_route(consumer_id).await;
                self.materializer.lock().await.unregister(sub_id);
                transport
                    .send_control(ControlMessage::NonFatalError(NonFatalError {
                        related_to: Some(sub_label),
                        detail: SUBSCRIPTION_REFUSED.to_owned(),
                    }))
                    .await
                    .map_err(transport_err)?;
                Ok(())
            }
            Ok(()) => {
                // R27 decision 7: the server opens the membership
                // subscription the term needs, after the term's own frames so
                // the announce precedes the hidden subscription's snapshot.
                for (position, member) in members.iter().enumerate() {
                    // A catch-up may have refused the term it was serving.
                    if state.closing || !state.subs.contains_key(&sub_label) {
                        break;
                    }
                    // A table read under two subject columns is one membership.
                    if members[..position]
                        .iter()
                        .any(|earlier| earlier.table == member.table)
                    {
                        continue;
                    }
                    match self
                        .open_membership_subscription(
                            transport,
                            state,
                            tier,
                            member,
                            membership_permit.clone(),
                        )
                        .await
                    {
                        Ok(()) => {}
                        // Without its membership rows the term's local answer is wrong, so the two are refused as a unit.
                        Err(SessionError::Snapshot(detail) | SessionError::ReadRefused(detail)) => {
                            tracing::warn!(sub_id = %sub_label, error = %detail, "membership read failed, refusing the term");
                            return self
                                .refuse_subscription(
                                    transport,
                                    state,
                                    &sub_label,
                                    SUBSCRIPTION_REFUSED,
                                )
                                .await;
                        }
                        Err(other) => return Err(other),
                    }
                }
                Ok(())
            }
            other => other,
        }
    }

    /// Snapshot incomplete reads and catch up completed reads when their cursor and authorization permit.
    async fn subscribe_row<T: Transport>(
        self: &Arc<Self>,
        transport: &mut T,
        sub: Subscribe,
        state: &mut SessionState,
        reg: RowRegistration,
        tier: Tier,
        permit: Option<ReaderPermit>,
    ) -> Result<(), SessionError>
    where
        Snap: 'static,
        Auth: 'static,
        C: 'static,
        O: 'static,
        S: Send + Sync + 'static,
    {
        let resume = state
            .resume_cursors
            .get(&sub.sub_id)
            .unwrap_or(&state.resume);
        let resync = match resume.clone() {
            Resume::Fresh => None,
            Resume::BeyondHistory => Some(FullResyncReason::CursorBeyondHistory),
            // A catch-up never shows or hides a row that did not change, so keys
            // that changed since the cursor need the whole set again (R95).
            Resume::At(..)
                if key_change_reaches(&reg, &self.key_tables(&state.principal))
                    && state.cursor_subjects.as_ref().is_none_or(|subjects| {
                        *subjects != held_links(state.principal.capabilities())
                    }) =>
            {
                Some(FullResyncReason::AuthorizationChange)
            }
            Resume::At(at, fence) => {
                let min = read_log::<O, _, _>(&mut state.resume_read_budget, || {
                    self.oplog.min_position()
                })
                .await?;
                let current = read_log::<O, _, _>(&mut state.resume_read_budget, || {
                    self.oplog.current_position()
                })
                .await?;
                match catchup_decision(at, min, current) {
                    CatchupDecision::Catchup if sub.snapshot_complete => {
                        return self
                            .catch_up_row(transport, sub, state, &reg, at, fence)
                            .await;
                    }
                    CatchupDecision::Catchup => None,
                    CatchupDecision::FullResync => Some(FullResyncReason::CursorOutsideRetention),
                }
            }
        };
        self.snapshot_row(
            transport,
            state,
            ReadStart {
                sub,
                reg,
                tier,
                permit,
                restarted: false,
            },
            resync,
        )
        .await
    }

    /// Open the membership subscription a term needs, on the client's behalf
    /// (R27 decisions 3, 4, 7 and 12): the caller's own membership rows and
    /// nothing wider, announced ahead of its snapshot, hidden from the
    /// changed-tables signal by the client, and torn down with the last term
    /// subscription that needs it. One already open under the deterministic
    /// label is announced again, naming the term that joined it.
    ///
    /// The handshake's claim to hold the membership's rows is spent by the
    /// first opening, since the client releases them when the membership ends,
    /// so one opened again on the same connection is read whole.
    ///
    /// It reads under `permit`, the term's own reader-share slot, because the
    /// two reads are one operation and a second slot could be refused while the
    /// term's still paging read holds the first.
    async fn open_membership_subscription<T: Transport>(
        self: &Arc<Self>,
        transport: &mut T,
        state: &mut SessionState,
        tier: Tier,
        member: &MemberTable,
        permit: ReaderPermit,
    ) -> Result<(), SessionError>
    where
        Snap: 'static,
        Auth: 'static,
        C: 'static,
        O: 'static,
        S: Send + Sync + 'static,
    {
        let label = membership_label(&member.table);
        if state.subs.contains_key(&label) {
            return announce_membership(transport, state, label, member).await;
        }
        // A term reading the identity has nothing to mirror for a caller with
        // none, and `register_subscription` refuses it for the same reason.
        if member.identity && state.principal.identity().is_none() {
            return Err(SessionError::Snapshot(
                "a membership subscription over an identity term needs an identified caller"
                    .to_owned(),
            ));
        }
        // The caller's own rows only (decision 12): a membership table
        // typically carries no policy of its own, so an unfiltered read would
        // snapshot every tenant's membership rows to every client. The caller
        // rides as the deployment's own caller function (R63 decision 2), so
        // subql compiles one self-seeding term whose predicate text is shared
        // by every subscriber, instead of one inlined-literal predicate per
        // identity. A term subscription only exists because the application's
        // query named this function, so the mapping is present whenever this
        // runs, and its absence is a server-side defect.
        let (identity_function, link_function) = {
            let materializer = self.materializer.lock().await;
            (
                materializer.caller_function().map(str::to_owned),
                materializer.subject_set_function().map(str::to_owned),
            )
        };
        let table = connetto_core::quote_ident(&member.table);
        // Project the catalog's columns so a column the live table gained
        // under the running server stays out of the mirror read.
        let columns = self
            .shapes
            .select_list_named(self.catalog.as_ref(), &member.table, None)
            .map_err(|err| SessionError::Snapshot(err.to_string()))?;
        let predicate = mirror_predicate(
            member,
            identity_function.as_deref(),
            link_function.as_deref(),
        )
        .map_err(|gap| {
            SessionError::Snapshot(match gap {
                MirrorGap::Identity => {
                    "a membership subscription needs the deployment's caller mapping".to_owned()
                }
                MirrorGap::Links => {
                    "a membership subscription needs the deployment's link mapping".to_owned()
                }
            })
        })?;
        let query = format!("SELECT {columns} FROM {table} WHERE {predicate}");
        let hidden = Subscribe {
            snapshot_complete: state.completed_memberships.remove(&member.table),
            sub_id: label.clone(),
            spec: SubscriptionSpec::new(query),
        };
        let consumer_id = self.next_consumer_id();
        let registered = match self
            .register_subscription(consumer_id, &hidden, state)
            .await
        {
            Ok(registered) => registered,
            // The server's own rendering over its own catalog, so a refusal is a server-side defect.
            Err(err) => return Err(SessionError::Snapshot(err.to_string())),
        };
        let Ok(mut reg) = registered.into_row(consumer_id) else {
            return Err(SessionError::Snapshot(
                "a membership subscription registered as something other than rows".to_owned(),
            ));
        };
        reg.member_tables = std::sync::Arc::from(Vec::new());
        reg.term_tables = std::sync::Arc::from(Vec::new());
        reg.reads_subjects |= member.links;
        announce_membership(transport, state, label, member).await?;
        self.subscribe_row(transport, hidden, state, reg, tier, Some(permit))
            .await
    }

    /// Install the live route and record the subscription, so `dispatch_event`
    /// starts delivering to this consumer.
    ///
    /// Both row paths call this before reading anything. Until the route
    /// exists every patch produced for the consumer is discarded, and the
    /// snapshot read plus its bulk transfer is long enough to lose commits.
    ///
    /// The route also records the table the subscription reads, taken from the
    /// translated SQL rather than from the client's text, because that is what
    /// a moved grant is matched against (R7).
    ///
    /// Another registration holding the label is released.
    async fn attach_row_route(
        &self,
        sub: &Subscribe,
        state: &mut SessionState,
        reg: &RowRegistration,
        fence: Option<Arc<ReadFence>>,
    ) {
        self.add_route(
            reg.consumer_id,
            Route {
                session_key: state.session_id.as_u64_key(),
                sub_id: reg.sub_id,
                consumer_id: reg.consumer_id,
                label: sub.sub_id.clone(),
                tx: state.outbound.clone(),
                principal: Arc::clone(&state.principal),
                table: crate::snapshot::table_from_select(&reg.pg_sql).ok(),
                pg_sql: reg.pg_sql.as_str().into(),
                binds: std::sync::Arc::clone(&reg.binds),
                term_tables: reg.term_tables.clone(),
                held: fence.clone(),
                fence,
            },
        )
        .await;
        // A resnapshot re-records the same subscription, so the delivery
        // counters carry over rather than resetting: what a standing request
        // has cost over its life does not restart because it was replaced.
        let carried = state
            .subs
            .get(&sub.sub_id)
            .map(|row| (row.first_delivery, row.delivered, row.warned));
        let (first_delivery, delivered, warned) = carried.unwrap_or((None, 0, false));
        let replaced = state.subs.insert(
            sub.sub_id.clone(),
            RowSub {
                reg: reg.clone(),
                sub: sub.clone(),
                first_delivery,
                delivered,
                warned,
            },
        );
        if let Some(RowSub { reg: old, .. }) = replaced
            && old.consumer_id != reg.consumer_id
        {
            self.remove_route(old.consumer_id).await;
            self.materializer.lock().await.unregister(old.sub_id);
        }
    }

    /// Replace what one subscription holds, because a grant reaching its table
    /// moved (R7) or a table it reads was emptied (R48).
    ///
    /// The read comes first and the notice second, which `snapshot_row`
    /// guarantees, so a failed read leaves the client holding what it had and
    /// nothing is discarded on a promise. That is also why a failure is retried
    /// rather than reported: the rows are still there, wrongly, until the
    /// replacement lands. The backoff is the one the ingest loop uses when the
    /// authorization service is unreachable, because a read failing here is the
    /// same class of outage.
    async fn resnapshot_row<T: Transport>(
        &self,
        transport: &mut T,
        state: &mut SessionState,
        sub_label: &str,
        reason: &FullResyncReason,
        permit: Option<ReaderPermit>,
    ) -> Result<(), SessionError> {
        // The notice goes straight out while row frames wait for credit, so a
        // queued frame of the old answer would land after the clear.
        state
            .pending
            .retain(|queued| queued.sub_id() != Some(sub_label));
        state.paging.retain(|read| read.label != sub_label);
        let mut attempt: u32 = 0;
        loop {
            // Read afresh each time: an unsubscribe may have landed between
            // attempts, and then there is nothing left to replace.
            let Some(row) = state.subs.get(sub_label) else {
                return Ok(());
            };
            let (sub, reg) = (row.sub.clone(), row.reg.clone());
            match self
                .snapshot_row(
                    transport,
                    state,
                    ReadStart {
                        sub,
                        reg,
                        tier: Tier::of(&state.principal),
                        permit: permit.clone(),
                        restarted: false,
                    },
                    Some(reason.clone()),
                )
                .await
            {
                Ok(()) => return Ok(()),
                Err(SessionError::Snapshot(detail)) => {
                    attempt = attempt.saturating_add(1);
                    let backoff = self.auth_retry.backoff(attempt);
                    tracing::warn!(
                        sub_id = %sub_label,
                        attempt,
                        error = %detail,
                        "replacing a subscription failed, retrying"
                    );
                    tokio::time::sleep(backoff).await;
                }
                // A refusal is not an outage, so retrying it would replace
                // nothing for ever. The subscription ends instead, and the
                // rows it held are covered by nothing, which R29's retention
                // pass evicts on the client.
                Err(SessionError::ReadRefused(detail)) => {
                    tracing::warn!(
                        sub_id = %sub_label,
                        error = %detail,
                        "replacing a subscription was refused, ending it"
                    );
                    return self
                        .refuse_subscription(transport, state, sub_label, SUBSCRIPTION_REFUSED)
                        .await;
                }
                Err(other) => return Err(other),
            }
        }
    }

    /// Snapshot a row subscription: route first, then the estimate, then the
    /// first page, then the resync notice, begin, rows, and either the end or
    /// a continuation that later pages arrive on.
    ///
    /// The rows and the end share one queue, so the end cannot overtake the
    /// rows it completes however far behind the client has fallen. Only the
    /// rows spend a credit.
    ///
    /// Live delivery runs throughout, so a change committed while the read is
    /// in flight reaches the client as a patch of its own. Such a patch may
    /// repeat a row a page already carried, which is harmless: patches arrive
    /// in commit order, so the last one applied for a row is that row's
    /// current value. A paged read takes that one step further, since a later
    /// page is read after every frame already sent and so can never carry a
    /// value older than one the client has applied (R58 decision 9).
    /// Filtering the overlap by LSN was considered and rejected, see
    /// `04-subscriptions.md`.
    ///
    /// No frame goes out until the first page succeeds. A `SnapshotBegin` or a
    /// `FullResyncRequired` ahead of a failing read would mark the refusal as
    /// one that passed registration, and a refusal must not vary by cause.
    /// The resync notice is also what makes the client discard the rows it
    /// holds, so it must not go out before the replacement data exists.
    async fn snapshot_row<T: Transport>(
        &self,
        transport: &mut T,
        state: &mut SessionState,
        start: ReadStart,
        resync: Option<FullResyncReason>,
    ) -> Result<(), SessionError> {
        let ReadStart {
            sub,
            reg,
            tier,
            permit,
            restarted,
        } = start;
        self.materializer
            .lock()
            .await
            .begin_rules_snapshot(reg.sub_id);
        self.attach_row_route(&sub, state, &reg, None).await;
        // Any read still arriving in pages for this label is abandoned: this
        // call is its replacement.
        state.paging.retain(|read| read.label != sub.sub_id);
        state.missed.retain(|replay| replay.label != sub.sub_id);
        let limits = self.guard.read_limits(tier);
        let estimate = self
            .snapshot_source
            .estimate(&reg.pg_sql, &reg.binds, &state.principal)
            .await
            .map_err(|err| {
                refuse_read(&sub.sub_id, &SubscribeRefusal::Estimate(err.to_string()))
            })?;
        // The cheap refusal the estimate pays for: a table whose typical row
        // is already above the ceiling has no servable page, and nothing has
        // been read to find out (R58 decision 10).
        if u64::from(estimate.width) > limits.row_ceiling {
            return Err(refuse_read(
                &sub.sub_id,
                &SubscribeRefusal::TableTooWide {
                    width: estimate.width,
                    ceiling: limits.row_ceiling,
                },
            ));
        }
        let max_rows = page_rows(limits.page_bytes, estimate.width);
        let page = self
            .snapshot_source
            .snapshot_page(
                &reg.pg_sql,
                &reg.binds,
                &state.principal,
                &PageSpec {
                    after: None,
                    max_rows,
                    timeout: limits.timeout,
                },
            )
            .await
            .map_err(|err| {
                if err.read_failure() == ReadFailure::Timeout {
                    SessionError::ReadRefused(err.to_string())
                } else {
                    SessionError::Snapshot(err.to_string())
                }
            })?;
        admit_page(&sub.sub_id, &page, max_rows, estimate.width, limits)?;
        let (cursor, replay) = self.first_page_end(&page.cursor, &sub.sub_id, reg.consumer_id);
        if let Some(replay) = &replay {
            self.hold_snapshot_fence(reg.consumer_id, &replay.fence)
                .await;
        }
        if let Some(reason) = resync {
            transport
                .send_control(ControlMessage::FullResyncRequired(FullResyncRequired {
                    sub_id: sub.sub_id.clone(),
                    reason,
                }))
                .await
                .map_err(transport_err)?;
        }
        transport
            .send_control(ControlMessage::SnapshotBegin(SnapshotBegin {
                sub_id: sub.sub_id.clone(),
            }))
            .await
            .map_err(transport_err)?;
        let delivered = self
            .send_page(transport, state, &sub.sub_id, page.patchset)
            .await?;
        state.missed.extend(replay);
        // More to come. The producer waits in `state.paging` and the next
        // page is taken when the client acknowledges this one, because the
        // only path that can read that acknowledgement is the one a
        // waiting read would block (R33).
        if let Some(after) = page.next {
            state.paging.push_back(PagedRead {
                label: sub.sub_id.clone(),
                sub,
                reg,
                after,
                max_rows,
                limits,
                average_width: estimate.width,
                cursor,
                delivered,
                tier,
                restarted,
                permit,
            });
            Ok(())
        } else {
            self.complete_snapshot(transport, state, sub.sub_id, cursor, delivered)
                .await
        }
    }

    /// Send each fenced snapshot the rows of the transactions its fence missed that the log already holds, in commit order, as live patches under the snapshot's own cursor.
    ///
    /// Those were dispatched before the route existed, so the live path never sent them, and the snapshot does not hold them either (the state table in `plans/design-commit-positions.md`). A client that drops before they arrive resumes from that cursor and is sent them again. A missed truncate refuses the subscription, and so does a missed event the replica cannot store, when its transition would have sent bytes, because a read taken now would miss it again.
    async fn replay_missed<T: Transport>(
        &self,
        transport: &mut T,
        state: &mut SessionState,
    ) -> Result<(), SessionError> {
        for replay in std::mem::take(&mut state.missed) {
            let unseen = replay.fence.unseen();
            let records = read_log::<O, _, _>(&mut state.resume_read_budget, || {
                self.oplog.entries_of(&unseen)
            })
            .await?;
            let min =
                read_log::<O, _, _>(&mut state.resume_read_budget, || self.oplog.min_position())
                    .await?;
            if self.fence_dropped(state, &replay.fence, min).await? {
                self.resnapshot_row(
                    transport,
                    state,
                    &replay.label,
                    &FullResyncReason::CursorOutsideRetention,
                    None,
                )
                .await?;
                continue;
            }
            let watchers = [self.watchers.watcher(Arc::clone(&state.principal))];
            let mut verdicts = Transitions::new();
            let mut payloads = Vec::new();
            let mut truncated = false;
            let mut unencodable = false;
            let mut refused_table = None;
            for record in records {
                if replay.fence.seen(record.position()) != Seen::Missed {
                    continue;
                }
                let matched = {
                    self.materializer
                        .lock()
                        .await
                        .replay_match(record.event(), replay.consumer_id)?
                };
                let Some(departing) = matched else {
                    continue;
                };
                if record.is_refusal() || record.is_rules() {
                    refused_table = Some(resync_reason(&record, record.table().to_owned()));
                    break;
                }
                if record.event().kind() == EventKind::Truncate {
                    truncated = true;
                    break;
                }
                match self
                    .replay_payload(transport, &record, departing, &watchers, &mut verdicts)
                    .await?
                {
                    Replayed::Bytes(payload) => payloads.push(payload),
                    Replayed::Skipped => {}
                    // The rest of the replay is dropped like after a truncate.
                    Replayed::Unsendable => {
                        unencodable = true;
                        break;
                    }
                }
            }
            if let Some(reason) = refused_table {
                self.resnapshot_row(transport, state, &replay.label, &reason, None)
                    .await?;
                continue;
            }
            if truncated || unencodable {
                tracing::warn!(
                    sub_id = %replay.label,
                    "a missed record the client cannot be sent is refused instead"
                );
                self.refuse_subscription(transport, state, &replay.label, SUBSCRIPTION_REFUSED)
                    .await?;
                continue;
            }
            for payload in payloads {
                let live = LivePatch::new(replay.label.clone(), replay.cursor.clone(), payload);
                enqueue_and_flush(
                    transport,
                    &mut state.credits,
                    &mut state.pending,
                    &state.outbound.queue,
                    Deliverable::Rows(BulkMessage::LivePatch(live)),
                )
                .await
                .map_err(transport_err)?;
            }
        }
        Ok(())
    }

    /// Whether rows of a transaction `fence` could not see may have left a log whose oldest entry is `min`, asked after the reads that would have returned them.
    async fn fence_dropped(
        &self,
        state: &mut SessionState,
        fence: &ReadFence,
        min: Option<PgCommitPosition>,
    ) -> Result<bool, SessionError> {
        // An empty log holds none of their rows, so every one it recorded is gone.
        let min = min.unwrap_or(PgCommitPosition::new(
            PgLsn(i64::MAX.unsigned_abs()),
            PgXid(u32::MAX),
            u64::MAX,
        ));
        let unseen = fence.unseen_ids();
        let commits = read_log::<O, _, _>(&mut state.resume_read_budget, || {
            self.oplog.commits_of(&unseen, min.commit_lsn())
        })
        .await?;
        Ok(commits.may_have_dropped(&unseen, min))
    }

    /// The cursor a read's `SnapshotEnd` carries, from its first page's, and the replay its fence owes.
    fn first_page_end(
        &self,
        page_cursor: &Cursor,
        label: &str,
        consumer_id: u64,
    ) -> (Cursor, Option<MissedReplay>) {
        let Some((read, fence)) = split_snapshot_cursor(page_cursor.as_bytes()) else {
            return (Cursor::new(Vec::new()), None);
        };
        let cursor = Cursor::new(self.stamp_fenced(read, fence.as_ref()));
        let replay = fence.map(|fence| MissedReplay {
            label: label.to_owned(),
            consumer_id,
            fence: Arc::new(fence),
            cursor: cursor.clone(),
        });
        (cursor, replay)
    }

    /// A snapshot's cursor for the wire: `read` stamped with the timeline last read, then `fence`.
    fn stamp_fenced(&self, read: PgCommitPosition, fence: Option<&ReadFence>) -> Vec<u8> {
        let mut bytes = self.stamp(read);
        if let Some(fence) = fence {
            fence.encode_into(&mut bytes);
        }
        bytes
    }

    /// Deliver one page's rows, returning what the frame carried.
    ///
    /// Compression happens here rather than in the source, so the source
    /// answers in rows and the wire's own encoding stays on this side.
    async fn send_page<T: Transport>(
        &self,
        transport: &mut T,
        state: &mut SessionState,
        label: &str,
        patchset: Vec<u8>,
    ) -> Result<u64, SessionError> {
        let payload = compress(&self.shapes.wire_bytes(patchset)?)?;
        let bytes = payload.len() as u64;
        self.queue_batch_frontier(state).await?;
        enqueue_and_flush(
            transport,
            &mut state.credits,
            &mut state.pending,
            &state.outbound.queue,
            Deliverable::Rows(BulkMessage::SnapshotPatch(SnapshotPatch::new(
                label.to_owned(),
                payload,
            ))),
        )
        .await
        .map_err(transport_err)?;
        Ok(bytes)
    }

    /// Close a delivery: queue its `SnapshotEnd` and record what it carried as
    /// the reference the growth warning is measured against.
    ///
    /// The end is queued rather than sent, so it cannot overtake the rows it
    /// completes when the credit window is shut. It costs no credit: it waits
    /// its turn, it is not rationed. Sending it here instead would tell the
    /// client to record a resume position for rows still in `pending` (R33).
    async fn complete_snapshot<T: Transport>(
        &self,
        transport: &mut T,
        state: &mut SessionState,
        label: String,
        cursor: Cursor,
        delivered: u64,
    ) -> Result<(), SessionError> {
        if let Some(row) = state.subs.get_mut(&label) {
            row.delivered = row.delivered.saturating_add(delivered);
            if row.first_delivery.is_none() {
                row.first_delivery = Some(delivered);
            }
            if self
                .materializer
                .lock()
                .await
                .finish_rules_snapshot(row.reg.sub_id)
            {
                let _ = state.outbound.send(Outbound::RulesSnapshot {
                    sub_id: label.clone(),
                    owner: (row.reg.consumer_id, row.reg.sub_id),
                });
            }
        }
        enqueue_and_flush(
            transport,
            &mut state.credits,
            &mut state.pending,
            &state.outbound.queue,
            Deliverable::SnapshotComplete(SnapshotEnd {
                sub_id: label,
                cursor,
            }),
        )
        .await
        .map_err(transport_err)
    }

    /// Take the next page of the read that has waited longest, if the client
    /// has room for it.
    ///
    /// One page per call, called when an acknowledgement arrives, so the
    /// credit window paces the backend reads as well as the wire and the
    /// server holds one page at a time (R58 decision 9). Nothing is read while
    /// a frame is still queued, so a client that has fallen behind stops the
    /// producer rather than filling the queue behind it.
    async fn pump_page<T: Transport>(
        &self,
        transport: &mut T,
        state: &mut SessionState,
    ) -> Result<(), SessionError> {
        if state.credits == 0 || !state.pending.is_empty() {
            return Ok(());
        }
        let Some(read) = state.paging.pop_front() else {
            return Ok(());
        };
        // An unsubscribe may have landed since the last page, and then there
        // is nothing left to deliver to.
        if !state.subs.contains_key(&read.label) {
            return Ok(());
        }
        let PagedRead {
            label,
            sub,
            reg,
            after,
            max_rows,
            limits,
            average_width,
            cursor,
            delivered,
            restarted,
            tier,
            permit,
        } = read;
        let outcome = self
            .snapshot_source
            .snapshot_page(
                &reg.pg_sql,
                &reg.binds,
                &state.principal,
                &PageSpec {
                    after: Some(after),
                    max_rows,
                    timeout: limits.timeout,
                },
            )
            .await;
        let page = match outcome {
            Ok(page) => page,
            Err(err) => {
                return self
                    .restart_or_refuse(
                        transport,
                        state,
                        ReadStart {
                            sub,
                            reg,
                            tier,
                            permit,
                            restarted,
                        },
                        &err.to_string(),
                    )
                    .await;
            }
        };
        // A page above the ceiling is not a transient failure and a restart
        // would meet the same row, so this one ends the subscription.
        if admit_page(&label, &page, max_rows, average_width, limits).is_err() {
            return self
                .refuse_subscription(transport, state, &label, SUBSCRIPTION_REFUSED)
                .await;
        }
        // Size the next page from what this one measured rather than from the
        // prediction, which cannot see the true size of a value stored out of
        // line (R58).
        let measured = match page.rows {
            0 => average_width,
            rows => u32::try_from(page.bytes / u64::from(rows)).unwrap_or(u32::MAX),
        };
        let max_rows = page_rows(limits.page_bytes, measured);
        let carried = delivered.saturating_add(
            self.send_page(transport, state, &label, page.patchset)
                .await?,
        );
        match page.next {
            Some(after) => {
                state.paging.push_back(PagedRead {
                    label,
                    sub,
                    reg,
                    after,
                    max_rows,
                    limits,
                    average_width: measured,
                    cursor,
                    delivered: carried,
                    restarted,
                    tier,
                    permit,
                });
                Ok(())
            }
            None => {
                self.complete_snapshot(transport, state, label, cursor, carried)
                    .await
            }
        }
    }

    /// A page after the first failed. Read the whole subscription again once,
    /// and refuse it if that fails too (R58 decision 11).
    ///
    /// The replacement's own first page is read before the notice goes out, so
    /// nothing is discarded on a promise. A refusal leaves the pages already
    /// applied on the client covered by no subscription, which R29's retention
    /// pass evicts, so no partial set survives.
    async fn restart_or_refuse<T: Transport>(
        &self,
        transport: &mut T,
        state: &mut SessionState,
        start: ReadStart,
        detail: &str,
    ) -> Result<(), SessionError> {
        let label = start.sub.sub_id.clone();
        if start.restarted {
            let _ = refuse_read(&label, &SubscribeRefusal::Interrupted(detail.to_owned()));
            return self
                .refuse_subscription(transport, state, &label, SUBSCRIPTION_REFUSED)
                .await;
        }
        tracing::warn!(
            sub_id = %label,
            error = %detail,
            "a page failed part way through a read, replacing the subscription"
        );
        let start = ReadStart {
            restarted: true,
            ..start
        };
        match self
            .snapshot_row(
                transport,
                state,
                start,
                Some(FullResyncReason::SnapshotInterrupted),
            )
            .await
        {
            Ok(()) => Ok(()),
            Err(SessionError::Snapshot(detail) | SessionError::ReadRefused(detail)) => {
                let _ = refuse_read(&label, &SubscribeRefusal::Interrupted(detail));
                self.refuse_subscription(transport, state, &label, SUBSCRIPTION_REFUSED)
                    .await
            }
            Err(other) => Err(other),
        }
    }

    /// Give up on one subscription: tear the registration down and answer with
    /// `refusal`, one of the fixed phrases (R38) or the privilege its caller's
    /// kind lacks (R108).
    async fn refuse_subscription<T: Transport>(
        &self,
        transport: &mut T,
        state: &mut SessionState,
        label: &str,
        refusal: impl Into<Refusal>,
    ) -> Result<(), SessionError> {
        let ended = self.end_row_subscription(state, label).await;
        transport
            .send_control(refusal.into().frame(label.to_owned()))
            .await
            .map_err(transport_err)?;
        announce_ended_memberships(transport, ended).await
    }

    /// Drain this subscription's shared catch-up deliveries under its own credits.
    async fn catch_up_row<T: Transport>(
        self: &Arc<Self>,
        transport: &mut T,
        sub: Subscribe,
        state: &mut SessionState,
        reg: &RowRegistration,
        from: PgCommitPosition,
        fence: Option<Arc<ReadFence>>,
    ) -> Result<(), SessionError>
    where
        Snap: 'static,
        Auth: 'static,
        C: 'static,
        O: 'static,
        S: Send + Sync + 'static,
    {
        self.attach_row_route(&sub, state, reg, fence.clone()).await;
        // An event dispatches and appends its record under the gate, so one dispatched
        // before this registration is in the log this read sees, and a later one finds the route.
        let ceiling = read_log::<O, _, _>(&mut state.resume_read_budget, || async {
            let _gate = self.dispatch_gate.lock().await;
            self.oplog.current_position().await
        })
        .await?;
        let (mut after, mut missed) = (from, MissedSent::None);
        let end = loop {
            let (deliveries, received) = mpsc::unbounded_channel();
            let mut received = CatchupReceiver {
                received,
                walker: Arc::clone(&self.catchup),
            };
            if let Some(wave) = self.catchup.enroll(Enrollment {
                consumer_id: reg.consumer_id,
                label: sub.sub_id.clone(),
                from: after,
                missed,
                fence: fence.clone(),
                ceiling,
                principal: Arc::clone(&state.principal),
                queue: Arc::clone(&state.outbound.queue),
                deliveries,
            }) {
                let guard = CatchupGuard {
                    walker: Arc::clone(&self.catchup),
                    held: true,
                };
                drop(tokio::spawn(Arc::clone(self).run_catchup(wave, guard)));
            }
            let drained = self
                .drain_catchup(transport, state, reg, &sub.sub_id, &mut received)
                .await?;
            drop(received);
            match drained {
                CatchupWait::Ready(Drained::Detached { from, missed: sent }) => {
                    (after, missed) = (from, sent);
                    let room = self
                        .wait_catchup(transport, state, std::future::pending(), |state| {
                            let drained = state.pending.is_empty();
                            state
                                .outbound
                                .queue
                                .replay_may_resume(drained)
                                .then_some(())
                        })
                        .await?;
                    if let CatchupWait::Closed(fatal) = room {
                        break CatchupWait::Closed(fatal);
                    }
                }
                CatchupWait::Ready(Drained::End(end)) => break CatchupWait::Ready(end),
                CatchupWait::Closed(fatal) => break CatchupWait::Closed(fatal),
            }
        };
        match end {
            CatchupWait::Closed(fatal) => {
                state.closing = true;
                if let Some(fatal) = fatal {
                    let _ = transport
                        .send_control(ControlMessage::FatalError(fatal))
                        .await;
                }
                Ok(())
            }
            CatchupWait::Ready(WaveEnd::Done) => enqueue_and_flush(
                transport,
                &mut state.credits,
                &mut state.pending,
                &state.outbound.queue,
                Deliverable::SnapshotComplete(SnapshotEnd {
                    sub_id: sub.sub_id,
                    cursor: Cursor::new(self.stamp(ceiling.unwrap_or(from))),
                }),
            )
            .await
            .map_err(transport_err),
            CatchupWait::Ready(WaveEnd::Resync(reason)) => {
                self.resnapshot_row(transport, state, &sub.sub_id, &reason, None)
                    .await
            }
            CatchupWait::Ready(WaveEnd::Refused) => {
                self.refuse_subscription(transport, state, &sub.sub_id, SUBSCRIPTION_REFUSED)
                    .await
            }
            CatchupWait::Ready(WaveEnd::Failed(error)) => Err(error),
        }
    }

    /// Deliver one walk's catch-up frames while observing connection termination.
    async fn drain_catchup<T: Transport>(
        &self,
        transport: &mut T,
        state: &mut SessionState,
        reg: &RowRegistration,
        label: &str,
        received: &mut CatchupReceiver,
    ) -> Result<CatchupWait<Drained>, SessionError> {
        let session_key = state.session_id.as_u64_key();
        loop {
            let msg = match self
                .wait_catchup(transport, state, received.received.recv(), |_| None)
                .await?
            {
                CatchupWait::Ready(Some(msg)) => msg,
                CatchupWait::Ready(None) => {
                    return Err(SessionError::CatchupFailed(
                        "the catch-up walk stopped before it finished".to_owned(),
                    ));
                }
                CatchupWait::Closed(fatal) => return Ok(CatchupWait::Closed(fatal)),
            };
            match msg {
                WaveMsg::Patch { position, patch } => {
                    let advanced = {
                        let mut materializer = match self
                            .wait_catchup(transport, state, self.materializer.lock(), |_| None)
                            .await?
                        {
                            CatchupWait::Ready(materializer) => materializer,
                            CatchupWait::Closed(fatal) => return Ok(CatchupWait::Closed(fatal)),
                        };
                        materializer.advance_cursor(
                            session_key,
                            reg.sub_id,
                            patch.cursor.as_bytes(),
                        )
                    };
                    match advanced {
                        Ok(()) => {}
                        // Queued live delivery can already have advanced this cursor.
                        Err(MaterializerError::Cursor(AdvanceCursorError::NonMonotonic {
                            ..
                        })) => {
                            tracing::debug!(sub_id = %label, ?position, "a live change already moved the cursor past this replayed entry");
                        }
                        Err(error) => return Err(error.into()),
                    }
                    self.queue_batch_frontier(state).await?;
                    // The walk counted the patch against the send budget, and sending it releases the count.
                    enqueue_and_flush(
                        transport,
                        &mut state.credits,
                        &mut state.pending,
                        &state.outbound.queue,
                        Deliverable::Budgeted(patch),
                    )
                    .await
                    .map_err(transport_err)?;
                }
                WaveMsg::Paused(cause) => {
                    transport
                        .send_control(ControlMessage::DeliveryPaused { cause })
                        .await
                        .map_err(transport_err)?;
                }
                WaveMsg::Resumed => {
                    transport
                        .send_control(ControlMessage::DeliveryResumed)
                        .await
                        .map_err(transport_err)?;
                }
                WaveMsg::Detached { from, missed } => {
                    return Ok(CatchupWait::Ready(Drained::Detached { from, missed }));
                }
                WaveMsg::End(end) => return Ok(CatchupWait::Ready(Drained::End(end))),
            }
        }
    }

    /// Hold ordinary frames until `work` finishes or `until` answers for the session, applying credits as they arrive.
    ///
    /// A credit is applied at once, so the catch-up being waited for can leave under it. The paging its acknowledgement drives waits with the held frames.
    async fn wait_catchup<T: Transport, R>(
        &self,
        transport: &mut T,
        state: &mut SessionState,
        work: impl Future<Output = R>,
        until: impl Fn(&SessionState) -> Option<R>,
    ) -> Result<CatchupWait<R>, SessionError> {
        tokio::pin!(work);
        loop {
            if let Some(result) = until(state) {
                return Ok(CatchupWait::Ready(result));
            }
            tokio::select! {
                result = &mut work => {
                    if self.shutting_down.load(Ordering::Acquire) {
                        return Ok(CatchupWait::Closed(Some(FatalError::new(
                            FatalErrorReason::ServerShuttingDown,
                        ))));
                    }
                    return Ok(CatchupWait::Ready(result));
                },
                incoming = transport.recv() => match incoming.map_err(transport_err)? {
                    Some(IncomingFrame::Control(ControlMessage::AckCredits(ack))) => {
                        state.credits = state.credits.saturating_add(ack.credits);
                        flush(transport, &mut state.credits, &mut state.pending, &state.outbound.queue)
                            .await
                            .map_err(transport_err)?;
                        state.input.hold_paging(self.config.catchup_input_budget)?;
                    }
                    Some(frame) => state.input.push(frame, self.config.catchup_input_budget)?,
                    None => return Ok(CatchupWait::Closed(None)),
                },
                Some(outbound) = state.outbound_rx.recv() => match outbound {
                    Outbound::Fatal(fatal) => return Ok(CatchupWait::Closed(Some(fatal))),
                    Outbound::Drop => return Ok(CatchupWait::Closed(None)),
                    outbound => state.held_outbound.push_back(outbound),
                },
            }
        }
    }

    /// Own every wave until no live enrollment remains.
    async fn run_catchup(self: Arc<Self>, mut wave: Vec<Enrollment>, mut guard: CatchupGuard) {
        loop {
            let mut members: Vec<Member> = wave
                .into_iter()
                .filter(|enrollment| !enrollment.deliveries.is_closed())
                .map(Member::new)
                .collect();
            if self.walk_log(&mut members).await.is_ok() {
                for member in &mut members {
                    member.end(WaveEnd::Done);
                }
            }
            drop(members);
            let Some(next) = guard.next_wave() else {
                return;
            };
            wave = next;
        }
    }

    /// Cancel worker work when its recipients depart or shutdown begins.
    async fn catchup_work<R>(
        &self,
        canceled: impl Fn() -> bool,
        work: impl Future<Output = R>,
    ) -> Option<R> {
        let changed = async {
            loop {
                let notified = self.catchup.changed.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.shutting_down.load(Ordering::Acquire) || canceled() {
                    return;
                }
                notified.await;
            }
        };
        tokio::select! {
            biased;
            () = changed => None,
            result = work => Some(result),
        }
    }

    /// Serve every member of one wave from one read of the log: the records
    /// each fenced member's snapshot missed, then the gap from the lowest
    /// cursor to the highest watermark a page at a time.
    ///
    async fn walk_log(&self, members: &mut [Member]) -> Result<(), WaveFailed> {
        let mut budget = self.config.resume_read_budget;
        let index: HashMap<u64, usize> = members
            .iter()
            .enumerate()
            .map(|(at, member)| (member.enrollment.consumer_id, at))
            .collect();
        let consumers: HashSet<u64> = index.keys().copied().collect();

        let mut missed = self.catchup_missed(members, &mut budget).await?;

        let upto = members
            .iter()
            .filter_map(|member| member.enrollment.ceiling)
            .max();
        let mut after = members.iter().map(|member| member.enrollment.from).min();
        let mut first = true;
        loop {
            let page = match (after, upto) {
                (Some(after), Some(upto)) if after < upto => {
                    let Some(result) = self
                        .catchup_work(
                            || members.iter().all(|member| !member.is_open()),
                            read_log::<O, _, _>(&mut budget, || {
                                self.oplog.entries_page(after, upto, CATCHUP_PAGE)
                            }),
                        )
                        .await
                    else {
                        return Ok(());
                    };
                    match result {
                        Ok(page) => page,
                        Err(err) => return Err(fail_wave(members, &err)),
                    }
                }
                _ => Vec::new(),
            };
            let Some(result) = self
                .catchup_work(
                    || members.iter().all(|member| !member.is_open()),
                    read_log::<O, _, _>(&mut budget, || self.oplog.min_position()),
                )
                .await
            else {
                return Ok(());
            };
            let min = match result {
                Ok(min) => min,
                Err(err) => return Err(fail_wave(members, &err)),
            };
            // Retention only moves forward, so a log whose oldest record is past where this page began may have dropped records the page needed before it was read.
            for member in members.iter_mut().filter(|member| member.is_open()) {
                let enrollment = &member.enrollment;
                let lost = if first {
                    matches!(
                        catchup_decision(enrollment.from, min, enrollment.ceiling),
                        CatchupDecision::FullResync
                    )
                } else {
                    let read_from =
                        after.map_or(enrollment.from, |after| after.max(enrollment.from));
                    enrollment
                        .ceiling
                        .is_some_and(|ceiling| read_from < ceiling)
                        && min.is_none_or(|min| read_from < min)
                };
                if lost {
                    member.end(WaveEnd::Resync(FullResyncReason::CursorOutsideRetention));
                }
            }
            if first {
                first = false;
                if let Some(min) = min {
                    self.end_fence_dropped(members, &mut budget, min).await?;
                }
                let missed: Vec<ChangeRecord> = std::mem::take(&mut missed).into_values().collect();
                self.walk_records(members, &index, &consumers, &missed, Before::Missed(None))
                    .await?;
            }
            let (Some(start), Some(last)) = (after, page.last().map(ChangeRecord::position)) else {
                return Ok(());
            };
            let full = page.len() == CATCHUP_PAGE;
            self.walk_records(members, &index, &consumers, &page, Before::Gap(start))
                .await?;
            if !full || members.iter().all(|member| !member.is_open()) {
                return Ok(());
            }
            after = Some(last);
        }
    }

    /// End each open fenced member a transaction its fence missed may have left the log for, asked after the missed read and the window that would have returned it.
    async fn end_fence_dropped(
        &self,
        members: &mut [Member],
        budget: &mut Duration,
        min: PgCommitPosition,
    ) -> Result<(), WaveFailed> {
        for at in 0..members.len() {
            let Some(fence) = members[at]
                .owes_missed()
                .then(|| members[at].enrollment.fence.clone())
                .flatten()
            else {
                continue;
            };
            let unseen = fence.unseen_ids();
            let Some(result) = self
                .catchup_work(
                    || !members[at].is_open(),
                    read_log::<O, _, _>(budget, || {
                        self.oplog.commits_of(&unseen, min.commit_lsn())
                    }),
                )
                .await
            else {
                continue;
            };
            match result {
                Ok(commits) if commits.may_have_dropped(&unseen, min) => {
                    members[at].end(WaveEnd::Resync(FullResyncReason::CursorOutsideRetention));
                }
                Ok(_) => {}
                Err(err) => return Err(fail_wave(members, &err)),
            }
        }
        Ok(())
    }

    /// Read and deduplicate the transactions each live member's snapshot missed.
    async fn catchup_missed(
        &self,
        members: &mut [Member],
        budget: &mut Duration,
    ) -> Result<BTreeMap<PgCommitPosition, ChangeRecord>, WaveFailed> {
        let mut missed = BTreeMap::new();
        let fences: Vec<(usize, Arc<ReadFence>)> = members
            .iter()
            .enumerate()
            .filter(|(_, member)| member.owes_missed())
            .filter_map(|(at, member)| member.enrollment.fence.clone().map(|fence| (at, fence)))
            .collect();
        for (at, fence) in fences {
            let unseen = fence.unseen();
            let Some(result) = self
                .catchup_work(
                    || !members[at].is_open(),
                    read_log::<O, _, _>(budget, || self.oplog.entries_of(&unseen)),
                )
                .await
            else {
                continue;
            };
            match result {
                Ok(records) => {
                    for record in records
                        .into_iter()
                        .filter(|record| members[at].wants_missed(record.position()))
                    {
                        missed.entry(record.position()).or_insert(record);
                    }
                }
                Err(err) => return Err(fail_wave(members, &err)),
            }
        }
        Ok(missed)
    }

    /// Match `records` against the wave a chunk at a time under the materializer lock, then deliver each to the members it reaches.
    ///
    /// `before` says what precedes the first of `records`, and with it whether they are the records a fenced snapshot missed below each member's cursor rather than the gap after it.
    async fn walk_records(
        &self,
        members: &mut [Member],
        index: &HashMap<u64, usize>,
        consumers: &HashSet<u64>,
        records: &[ChangeRecord],
        mut before: Before,
    ) -> Result<(), WaveFailed> {
        let missed = matches!(before, Before::Missed(_));
        for chunk in records.chunks(CATCHUP_MATCH_CHUNK) {
            let mut reached: Vec<Vec<(usize, bool)>> = Vec::with_capacity(chunk.len());
            let mut narrowed: Vec<Narrowed> = Vec::with_capacity(chunk.len());
            {
                let Some(mut materializer) = self
                    .catchup_work(
                        || members.iter().all(|member| !member.is_open()),
                        self.materializer.lock(),
                    )
                    .await
                else {
                    return Ok(());
                };
                for record in chunk {
                    let position = record.position();
                    let matched = match materializer.replay_matches(record.event(), consumers) {
                        Ok(matched) => matched,
                        Err(err) => {
                            drop(materializer);
                            return Err(fail_wave(members, &SessionError::from(err)));
                        }
                    };
                    let record_reached: Vec<(usize, bool)> = matched
                        .into_iter()
                        .filter_map(|(consumer, departing)| {
                            let at = *index.get(&consumer)?;
                            let member = &members[at];
                            let wanted = if missed {
                                member.wants_missed(position)
                            } else {
                                member.wants(position)
                            };
                            wanted.then_some((at, departing))
                        })
                        .collect();
                    narrowed.push(narrowed_for(
                        &materializer,
                        record.event(),
                        members,
                        &record_reached,
                    ));
                    reached.push(record_reached);
                }
            }
            for ((record, reached), narrowed) in chunk.iter().zip(reached).zip(narrowed) {
                self.deliver_record(members, record, reached, &narrowed, before)
                    .await;
                before = match before {
                    Before::Missed(_) => Before::Missed(Some(record.position())),
                    Before::Gap(_) => Before::Gap(record.position()),
                };
            }
        }
        Ok(())
    }

    /// Ask the visibility question once for every member `record` reaches and send each its payload (R6, the two-check form).
    ///
    /// A delivered record goes out as the patch logged with it, or as
    /// `narrowed` holds it for a member whose client copy shows only some
    /// columns, as R44's marked departure notice when the row left a member's
    /// window, or as the withdrawal that takes it back, each built at most
    /// once per record. A marker record asks the same question, and only the
    /// members whose transition would have sent bytes are refused. A member
    /// whose send budget has no room for the record leaves the wave after
    /// `before`.
    async fn deliver_record(
        &self,
        members: &mut [Member],
        record: &ChangeRecord,
        mut reached: Vec<(usize, bool)>,
        narrowed: &Narrowed,
        before: Before,
    ) {
        reached.retain(|(at, _)| members[*at].is_open());
        if reached.is_empty() || self.shutting_down.load(Ordering::Acquire) {
            return;
        }
        let event = record.event();
        // A truncate replays as a patchset with no operations, so applying it would leave the emptied table populated (R48), and everything after it arrives again in the replacement.
        if event.kind() == EventKind::Truncate {
            let reason = resync_reason(record, self.event_table(event));
            for (at, _) in reached {
                members[at].end(WaveEnd::Resync(reason.clone()));
            }
            return;
        }
        let mut watchers: Vec<_> = reached
            .iter()
            .map(|(at, _)| {
                self.watchers
                    .watcher(Arc::clone(&members[*at].enrollment.principal))
            })
            .collect();
        let Some(verdicts) = self
            .walk_verdicts(members, event, &mut reached, &mut watchers)
            .await
        else {
            return;
        };

        let mut notice: Option<Result<Option<Vec<u8>>, String>> = None;
        let mut withdrawal: Option<Result<Vec<u8>, String>> = None;
        for ((at, departing), verdict) in reached.into_iter().zip(verdicts.get().iter().copied()) {
            if !members[at].is_open() || self.shutting_down.load(Ordering::Acquire) {
                continue;
            }
            if verdict == Transition::Nothing {
                continue;
            }
            let Some(payload) = record.payload() else {
                // A record without a payload is the marker the oplog keeps for
                // an event the replica cannot store, and this caller's
                // transition would have sent bytes, so the subscription is
                // refused like a live delivery of the event.
                members[at].end(WaveEnd::Refused);
                continue;
            };
            let payload = match verdict {
                // The Nothing verdict is answered above. The arm keeps the match total.
                Transition::Nothing => continue,
                Transition::Deliver if departing => {
                    if notice.is_none() {
                        let Some(materializer) = self
                            .catchup_work(|| !members[at].is_open(), self.materializer.lock())
                            .await
                        else {
                            continue;
                        };
                        let built = materializer.departure_notice(event);
                        notice = Some(built.map_err(|err| err.to_string()));
                    }
                    match &notice {
                        Some(Ok(Some(bytes))) => Ok(bytes.clone()),
                        Some(Ok(None)) | None => Ok(payload.to_vec()),
                        Some(Err(detail)) => Err(detail.clone()),
                    }
                }
                Transition::Deliver => match narrowed.get(&at) {
                    Some(built) => built.clone(),
                    None => Ok(payload.to_vec()),
                },
                // A delete's own patch already is the withdrawal, so only an update pays a second fold.
                Transition::Withdraw if event.kind() == EventKind::Delete => Ok(payload.to_vec()),
                Transition::Withdraw => {
                    if withdrawal.is_none() {
                        let Some(materializer) = self
                            .catchup_work(|| !members[at].is_open(), self.materializer.lock())
                            .await
                        else {
                            continue;
                        };
                        let built = materializer.withdrawal_patch(event);
                        withdrawal = Some(match built {
                            Ok(Some(bytes)) => Ok(bytes),
                            Ok(None) => Err("a replayed row has to be taken back from a caller and the event folded to no operation to take it back with".to_owned()),
                            Err(err) => Err(err.to_string()),
                        });
                    }
                    match &withdrawal {
                        Some(Ok(bytes)) => Ok(bytes.clone()),
                        Some(Err(detail)) => Err(detail.clone()),
                        None => Err("the withdrawal was not built".to_owned()),
                    }
                }
            };
            match payload {
                Ok(payload) => {
                    let position = record.position();
                    members[at].offer(position, self.stamp(position), payload, before);
                }
                Err(detail) => {
                    members[at].end(WaveEnd::Failed(SessionError::CatchupFailed(detail)));
                }
            }
        }
    }

    /// Retry visibility only for recipients whose sessions still receive this record.
    async fn walk_verdicts(
        &self,
        members: &mut [Member],
        event: &PgChangeEvent,
        reached: &mut Vec<(usize, bool)>,
        watchers: &mut Vec<Watcher>,
    ) -> Option<Transitions> {
        let mut verdicts = Transitions::new();
        let mut attempt: u32 = 0;
        let mut paused = false;
        loop {
            let mut retained = 0;
            for at in 0..reached.len() {
                if members[reached[at].0].is_open() {
                    if retained != at {
                        reached[retained] = reached[at];
                        watchers.swap(retained, at);
                    }
                    retained += 1;
                }
            }
            reached.truncate(retained);
            watchers.truncate(retained);
            if reached.is_empty() || self.shutting_down.load(Ordering::Acquire) {
                return None;
            }
            let Some(result) = self
                .catchup_work(
                    || reached.iter().any(|(at, _)| !members[*at].is_open()),
                    transitions(
                        &self.auth,
                        event,
                        self.catalog.as_ref(),
                        watchers,
                        &mut verdicts,
                    ),
                )
                .await
            else {
                continue;
            };
            match result {
                Ok(()) => {
                    if paused {
                        for &(at, _) in reached.iter() {
                            members[at].send(WaveMsg::Resumed);
                        }
                    }
                    return Some(verdicts);
                }
                Err(
                    TransitionError::IncompletePreviousImage
                    | TransitionError::UnknownTable
                    | TransitionError::NotARowEvent,
                ) => {
                    let table = self.event_table(event);
                    for &(at, _) in reached.iter() {
                        members[at].end(WaveEnd::Failed(SessionError::ChangeStreamUnusable(
                            table.clone(),
                        )));
                    }
                    return None;
                }
                Err(TransitionError::Policy(err)) if !err.clears_by_itself() => {
                    let table = self.event_table(event);
                    let reason = err.to_string();
                    for &(at, _) in reached.iter() {
                        members[at].end(WaveEnd::Failed(SessionError::AuthorizationUnanswerable {
                            table: table.clone(),
                            reason: reason.clone(),
                        }));
                    }
                    return None;
                }
                Err(TransitionError::Policy(err)) => {
                    attempt = attempt.saturating_add(1);
                    if !paused {
                        for &(at, _) in reached.iter() {
                            members[at].send(WaveMsg::Paused(err.pause_cause()));
                        }
                        paused = true;
                    }
                    let backoff = self.auth_retry.backoff(attempt);
                    tracing::warn!(
                        attempt,
                        backoff_ms = backoff.as_millis(),
                        error = %err,
                        "auth service unreachable during a catchup walk, retrying"
                    );
                    let _ = self
                        .catchup_work(
                            || reached.iter().any(|(at, _)| !members[*at].is_open()),
                            tokio::time::sleep(backoff),
                        )
                        .await;
                }
            }
        }
    }

    /// What one replayed record delivers to this caller, or [`None`] when it
    /// delivers nothing (R6, the two-check form on the catchup path).
    ///
    /// Asked before anything is built, so a record this caller may not see
    /// costs the visibility question and nothing else. A delivered record goes
    /// out as the patch logged with it, or as R44's marked departure notice
    /// when `departing` says the row left this subscription's window.
    ///
    /// # Errors
    ///
    /// [`SessionError::ChangeStreamUnusable`] when the stream cannot report the
    /// previous version at all, and [`SessionError::Materializer`] when the
    /// departure notice or the withdrawal cannot be folded.
    async fn replay_payload<T: Transport>(
        &self,
        transport: &mut T,
        record: &ChangeRecord,
        departing: bool,
        watchers: &[Watcher],
        verdicts: &mut Transitions,
    ) -> Result<Replayed, SessionError> {
        let event = record.event();
        // A truncate never reaches here: `catch_up_row` turns one into a
        // replacement before asking anything about it (R48).
        debug_assert_ne!(event.kind(), EventKind::Truncate);
        // Retry the authorization question on error instead of silently skipping
        // the record: a skip followed by delivering later records would advance
        // the cursor past this one, making it permanently unreplayable from the
        // oplog.
        let mut auth_attempt: u32 = 0;
        let mut paused = false;
        loop {
            match transitions(&self.auth, event, self.catalog.as_ref(), watchers, verdicts).await {
                Ok(()) => {
                    if paused {
                        let _ = transport
                            .send_control(ControlMessage::DeliveryResumed)
                            .await;
                    }
                    break;
                }
                // Not transient, so retrying it would replay one record for ever.
                // The live path refuses on the same condition and for the same
                // reason.
                Err(
                    err @ (TransitionError::IncompletePreviousImage
                    | TransitionError::UnknownTable
                    | TransitionError::NotARowEvent),
                ) => return Err(self.transition_refusal(event, err)),
                Err(TransitionError::Policy(err)) => {
                    auth_attempt = auth_attempt.saturating_add(1);
                    if !paused {
                        let _ = transport
                            .send_control(ControlMessage::DeliveryPaused {
                                cause: err.pause_cause(),
                            })
                            .await;
                        paused = true;
                    }
                    let backoff = self.auth_retry.backoff(auth_attempt);
                    tracing::warn!(
                        attempt = auth_attempt,
                        backoff_ms = backoff.as_millis(),
                        error = %err,
                        "auth service unreachable during catchup replay, retrying"
                    );
                    tokio::time::sleep(backoff).await;
                }
            }
        }
        let verdict = verdicts.get().first().copied().unwrap_or_default();
        if verdict == Transition::Nothing {
            return Ok(Replayed::Skipped);
        }
        // A record without a payload is the marker the oplog keeps for an
        // event the replica cannot store.
        let Some(payload) = record.payload() else {
            return Ok(Replayed::Unsendable);
        };
        // R44's departure notice takes the same three-way answer as the live
        // path: still visible and out of the window keeps the marked notice, out
        // of reach becomes the plain delete, and never in reach becomes silence
        // (R6 decision 6).
        match verdict {
            Transition::Nothing => Ok(Replayed::Skipped),
            Transition::Deliver if departing => {
                let notice = { self.materializer.lock().await.departure_notice(event)? };
                Ok(Replayed::Bytes(notice.unwrap_or_else(|| payload.to_vec())))
            }
            Transition::Deliver => Ok(Replayed::Bytes(payload.to_vec())),
            // A replayed delete's own patch already is the withdrawal, as on the
            // live path, so only an update pays a second fold.
            Transition::Withdraw if event.kind() == EventKind::Delete => {
                Ok(Replayed::Bytes(payload.to_vec()))
            }
            Transition::Withdraw => {
                let withdrawal = { self.materializer.lock().await.withdrawal_patch(event)? };
                let withdrawal = withdrawal.ok_or_else(|| {
                    MaterializerError::Emit(
                        "a replayed row has to be taken back from a caller and the event folded \
                         to no operation to take it back with"
                            .to_owned(),
                    )
                })?;
                Ok(Replayed::Bytes(withdrawal))
            }
        }
    }

    /// Produce a computed subscription's first answer, deliver it, and route
    /// future changes.
    ///
    /// A fold's seed runs in the subscribing caller's own path through the
    /// session's connector, so it spends that caller's tier budget: a slow
    /// seed delays the caller who asked for it and nobody else (R81 decision
    /// 2). A read tier bootstraps through the engine's own connector under
    /// the shared re-execution bound, because that path holds the
    /// materializer lock.
    ///
    /// `resync` goes out once the answer exists and ahead of its column
    /// declaration and rows, so a client replacing an answer drops the old
    /// one only for a new one.
    async fn subscribe_computed<T: Transport>(
        &self,
        transport: &mut T,
        sub: Subscribe,
        state: &mut SessionState,
        capture: ComputedCapture,
        reads_subjects: bool,
        resync: Option<FullResyncReason>,
    ) -> Result<(), SessionError> {
        let subscription_id = capture.subscription_id;
        let changes = match self.first_answer(&capture, state).await {
            Ok(changes) => changes,
            Err(err) => {
                return self
                    .refuse_computed_subscribe(transport, sub.sub_id, subscription_id, &err)
                    .await;
            }
        };
        let columns = self
            .materializer
            .lock()
            .await
            .computed_columns(subscription_id);
        let Some(columns) = columns else {
            return self
                .refuse_computed_subscribe(
                    transport,
                    sub.sub_id,
                    subscription_id,
                    &"computed columns are unavailable",
                )
                .await;
        };

        self.add_computed_route(
            subscription_id,
            AggRoute {
                label: sub.sub_id.clone(),
                tx: state.outbound.clone(),
            },
        )
        .await;
        if let Some(reason) = resync {
            transport
                .send_control(ControlMessage::FullResyncRequired(FullResyncRequired {
                    sub_id: sub.sub_id.clone(),
                    reason,
                }))
                .await
                .map_err(transport_err)?;
        }
        transport
            .send_control(ControlMessage::AggregateColumns(AggregateColumns {
                sub_id: sub.sub_id.clone(),
                columns,
            }))
            .await
            .map_err(transport_err)?;
        for change in changes {
            transport
                .send_control(ControlMessage::AggregateUpdate(AggregateUpdate {
                    sub_id: sub.sub_id.clone(),
                    change: change.change,
                }))
                .await
                .map_err(transport_err)?;
        }
        if self
            .materializer
            .lock()
            .await
            .finish_rules_snapshot(subscription_id)
        {
            self.remove_computed_route(subscription_id).await;
            self.materializer.lock().await.unregister(subscription_id);
            let _ = state.outbound.send(Outbound::Rebootstrap {
                sub_id: sub.sub_id.clone(),
                retired_id: subscription_id,
            });
        }
        let rebinds = capture.per_viewer || reads_subjects;
        state.computed_subs.insert(
            sub.sub_id.clone(),
            ComputedSub {
                id: subscription_id,
                sub,
                rebinds,
            },
        );
        Ok(())
    }

    /// Produce a computed subscription's first answer: a fold's seed or a
    /// scalar extreme's read through the session's connector under the
    /// caller's own tier (R81 decision 2), or the engine-driven bootstrap
    /// for the read tiers (with the demotion follow-up read when a fold's
    /// seed outgrew the budget).
    async fn first_answer(
        &self,
        capture: &ComputedCapture,
        state: &SessionState,
    ) -> Result<Vec<ComputedChange>, String> {
        let subscription_id = capture.subscription_id;
        let caller_setup = || {
            crate::reexec::ConnettoReadSetup::of(ReadBudget::new(
                self.guard.read_limits(Tier::of(&state.principal)).timeout,
            ))
        };
        let bootstrap = match &capture.seed {
            SeedPlan::Snapshot => {
                return self
                    .bootstrap_computed(subscription_id, capture.consumer_id)
                    .await;
            }
            SeedPlan::Scalar { query, kind } => {
                for _ in 0..Self::SCALAR_READ_ATTEMPTS {
                    let (value, fence) = self
                        .connector
                        .execute_scalar(&query.as_read_query(), *kind, &caller_setup())
                        .await
                        .map_err(|err| err.to_string())?;
                    let installed = {
                        self.materializer
                            .lock()
                            .await
                            .install_scalar(subscription_id, value, fence)
                            .map_err(|err| err.to_string())?
                    };
                    if let Some(change) = installed {
                        return Ok(vec![change]);
                    }
                }
                return Err("changes the scalar reads missed kept removing their answer".to_owned());
            }
            SeedPlan::Fold { bootstrap } => bootstrap,
        };
        let setup = caller_setup();
        // The engine buffers changes dispatched while this read is in flight
        // and judges them against the read's fence, so registering before
        // reading neither loses a change nor counts one twice.
        let (rows, fence) = if bootstrap.group_columns == 0 {
            // One row of component columns under one snapshot.
            self.connector
                .execute_scalar_row(&bootstrap.query.as_read_query(), &bootstrap.kinds, &setup)
                .await
                .map(|(row, fence)| (vec![row], fence))
                .map_err(|err| err.to_string())?
        } else {
            // One row per group. One generous page: a grouped seed is bounded
            // by the engine's group budget, and a result past one page would
            // demote past it regardless, so the refusal arrives at
            // registration rather than as a torn seed.
            let page = self
                .connector
                .read_page(
                    &bootstrap.query.as_read_query(),
                    GROUPED_SEED_PAGE_BYTES,
                    &setup,
                )
                .await
                .map_err(|err| err.to_string())?;
            if page.value.more {
                return Err("the grouped seed exceeded one page".to_owned());
            }
            (page.value.rows, page.fence)
        };
        let seeded = {
            self.materializer
                .lock()
                .await
                .install_fold_seed(subscription_id, rows, fence)
                .map_err(|err| err.to_string())?
        };
        if seeded.needs_snapshot {
            // The seed itself demoted the subscription (its groups already
            // exceed the budget), so the first answer is the whole re-read
            // the transition asked for.
            return self
                .bootstrap_computed(subscription_id, capture.consumer_id)
                .await;
        }
        Ok(seeded.changes)
    }

    /// The engine-driven bootstrap, its error rendered for the refusal path.
    async fn bootstrap_computed(
        &self,
        subscription_id: SubscriptionId,
        consumer_id: u64,
    ) -> Result<Vec<ComputedChange>, String> {
        self.materializer
            .lock()
            .await
            .bootstrap_computed(subscription_id, consumer_id)
            .await
            .map_err(|err| err.to_string())
    }

    /// Roll back a computed registration whose first answer could not be
    /// produced, telling the caller only what every refusal tells it.
    async fn refuse_computed_subscribe<T: Transport, E: core::fmt::Display>(
        &self,
        transport: &mut T,
        sub_label: String,
        subscription_id: SubscriptionId,
        cause: &E,
    ) -> Result<(), SessionError> {
        tracing::warn!(sub_id = %sub_label, error = %cause, "computed bootstrap failed");
        self.materializer.lock().await.unregister(subscription_id);
        transport
            .send_control(ControlMessage::NonFatalError(NonFatalError {
                related_to: Some(sub_label),
                detail: SUBSCRIPTION_REFUSED.to_owned(),
            }))
            .await
            .map_err(transport_err)?;
        Ok(())
    }
}

/// Queue `msg` then drain what the credit window allows, preserving FIFO order.
async fn enqueue_and_flush<T: Transport>(
    transport: &mut T,
    credits: &mut u32,
    pending: &mut VecDeque<Deliverable>,
    queue: &SendQueue,
    msg: Deliverable,
) -> Result<(), T::Error> {
    pending.push_back(msg);
    flush(transport, credits, pending, queue).await
}

/// Drain the outbound queue in order, stopping at the first bulk frame the
/// credit window cannot pay for.
///
/// A free item behind a bulk frame the window cannot afford stays queued, and
/// that is the point: it is queued precisely because it describes data the
/// client has not received.
async fn flush<T: Transport>(
    transport: &mut T,
    credits: &mut u32,
    pending: &mut VecDeque<Deliverable>,
    queue: &SendQueue,
) -> Result<(), T::Error> {
    loop {
        if *credits == 0 && pending.front().is_some_and(Deliverable::costs_credit) {
            return Ok(());
        }
        let Some(next) = pending.pop_front() else {
            return Ok(());
        };
        match next {
            Deliverable::WritesSettled(marker) => {
                let bytes = settled_bytes(&marker);
                transport
                    .send_control(ControlMessage::WritesSettled(marker))
                    .await?;
                queue.release(bytes);
            }
            Deliverable::DurableChanged(changed) => {
                transport
                    .send_control(ControlMessage::DurableChanged(changed))
                    .await?;
                queue.release(OUTBOUND_ITEM_BYTES);
            }
            Deliverable::Rows(msg) => {
                transport.send_bulk(msg).await?;
                *credits -= 1;
            }
            Deliverable::Budgeted(patch) => {
                let bytes = budgeted_bytes(&patch);
                transport.send_bulk(BulkMessage::LivePatch(patch)).await?;
                queue.release(bytes);
                *credits -= 1;
            }
            Deliverable::SnapshotComplete(end) => {
                transport
                    .send_control(ControlMessage::SnapshotEnd(end))
                    .await?;
            }
        }
    }
}

#[cfg(test)]
mod drift_tests;
#[cfg(test)]
mod rebootstrap_tests;

#[cfg(test)]
mod tests {
    use connetto_core::auth::AuthContext;
    use subql::backend::{Pg18, ScalarFamily, Value as PgValue};

    use super::{
        Admission, MemberTable, MirrorGap, Resume, SendQueue, SubscribeRefusal,
        attempt_limit_reached, mirror_predicate, page_rows, term_subscriber,
    };
    use crate::timeline::{Position, TimelineHistory};
    use connetto_core::Cursor;
    use subql::{PgCommitPosition, PgLsn, PgXid};

    pub(super) struct SessionPolicy {
        caller: Option<&'static str>,
        tables: std::sync::Arc<[subql::TableId]>,
    }

    impl SessionPolicy {
        pub(super) fn new(
            catalog: &impl sql_traits::prelude::DatabaseLike,
            caller: Option<&'static str>,
        ) -> Self {
            Self {
                caller,
                tables: catalog.tables().zip(0..).map(|(_, table)| table).collect(),
            }
        }

        fn verdict(&self, watcher: &crate::Watcher) -> subql::visibility::Verdict {
            if self.caller.is_some_and(|caller| {
                watcher.principal.identity().is_some_and(|identity| {
                    identity.user_id == connetto_test_harness::ids::user(caller)
                })
            }) {
                subql::visibility::Verdict::Allow
            } else {
                subql::visibility::Verdict::Deny
            }
        }
    }

    impl subql::visibility::VisibilityPolicy for SessionPolicy {
        type Watcher = crate::Watcher;
        type Error = std::convert::Infallible;
        type Version = Pg18;

        fn may_see<R>(
            &self,
            _row: &R,
            watchers: &[Self::Watcher],
            verdicts: &mut [subql::visibility::Verdict],
        ) -> impl Future<Output = Result<(), Self::Error>> + Send
        where
            R: subql::visibility::RowView<Version = Self::Version> + Sync + ?Sized,
        {
            for (watcher, verdict) in watchers.iter().zip(verdicts) {
                *verdict = self.verdict(watcher);
            }
            std::future::ready(Ok(()))
        }

        fn may_write<R>(
            &self,
            _write: subql::visibility::RowWrite<'_, R>,
            watcher: &Self::Watcher,
        ) -> impl Future<Output = Result<subql::visibility::Verdict, Self::Error>> + Send
        where
            R: subql::visibility::RowView<Version = Self::Version> + Sync + ?Sized,
        {
            std::future::ready(Ok(self.verdict(watcher)))
        }
    }

    impl subql::visibility::PolicyReach for SessionPolicy {
        fn reaching(&self, _table: subql::TableId) -> std::sync::Arc<[subql::TableId]> {
            std::sync::Arc::clone(&self.tables)
        }

        fn read_by(&self, _table: subql::TableId) -> std::sync::Arc<[subql::TableId]> {
            std::sync::Arc::clone(&self.tables)
        }

        fn concerned<R>(
            &self,
            _previous: Option<&R>,
            _resulting: Option<&R>,
            _reached: subql::TableId,
            _watchers: &[Self::Watcher],
            concerned: &mut [bool],
        ) -> Result<(), Self::Error>
        where
            R: subql::visibility::RowView<Version = Self::Version> + ?Sized,
        {
            concerned.fill(true);
            Ok(())
        }

        fn policy_columns(
            &self,
            _table: subql::TableId,
            _request: &subql::rlsish::Request,
        ) -> Option<std::sync::Arc<[subql::ColumnId]>> {
            None
        }

        fn depending(
            &self,
            _setting: &str,
            _watcher: &Self::Watcher,
        ) -> std::sync::Arc<[subql::TableId]> {
            std::sync::Arc::clone(&self.tables)
        }
    }

    #[test]
    fn a_row_deadline_cannot_extend_the_original_token() {
        use std::time::{Duration, SystemTime};
        let deadline = |seconds| Some(SystemTime::UNIX_EPOCH + Duration::from_secs(seconds));
        assert_eq!(super::link_deadline(Some(100), deadline(60)), Some(60));
        assert_eq!(super::link_deadline(Some(100), deadline(140)), Some(100));
        assert_eq!(super::link_deadline(Some(100), None), Some(100));
        assert_eq!(super::link_deadline(None, deadline(60)), Some(60));
        assert_eq!(super::link_deadline(None, None), None);
    }

    #[test]
    fn rules_records_resync_authorization() {
        let record =
            crate::oplog::ChangeRecord::rules("docs", PgCommitPosition::new(PgLsn(1), PgXid(1), 1));
        assert_eq!(
            super::resync_reason(&record, "docs".to_owned()),
            connetto_core::messages::FullResyncReason::AuthorizationChange
        );
    }

    /// A write to a table the drift guard refused is rejected as a schema
    /// mismatch, which names nothing about the table (R107 decision 11, R38).
    #[test]
    fn a_write_to_a_refused_table_is_a_schema_mismatch() {
        let refused = crate::materializer::MaterializerError::Refused(
            subql::patchset::ApplyError::RefusedTable {
                table: "docs".to_owned(),
                reasons: vec![subql::Incompatibility::Unpublished],
            },
        );
        assert_eq!(
            super::reject_reason(&refused),
            connetto_core::messages::MutationRejectReason::SchemaMismatch
        );
    }

    /// The terms `filter` describes over the `docs` of `ddl`, and the
    /// membership tables they watch.
    fn member_tables(
        ddl: &str,
        filter: &str,
    ) -> (
        Vec<super::TermDescription>,
        Result<std::sync::Arc<[super::MemberTable]>, SubscribeRefusal>,
    ) {
        const READER: &str = "app_reader";
        let deployment = connetto_translate::deployment(
            READER,
            connetto_core::KindRoles::defaults(),
            connetto_core::auth::UnsetSettings::ALWAYS_BOUND,
        )
        .expect("the deployment holds");
        let materializer =
            crate::materializer::Materializer::builder(connetto_test_harness::catalog(ddl))
                .with_deployment(deployment)
                .with_caller(
                    crate::materializer::CallerMappings::of(
                        READER,
                        connetto_core::KindRoles::defaults(),
                        connetto_core::auth::UnsetSettings::ALWAYS_BOUND,
                    )
                    .expect("the test deployment's description holds"),
                )
                .build()
                .expect("the catalog parses");
        let pg_sql = materializer
            .translate_subscription(&format!("SELECT * FROM docs WHERE {filter}"), None)
            .expect("the caller function reverse translates")
            .sql;
        let terms = materializer
            .describe_terms(
                1,
                crate::materializer::RequestCaller {
                    kind: connetto_core::CallerKind::Authenticated,
                    request: &subql::rlsish::Request {
                        role: connetto_core::KindRoles::defaults()
                            .role(connetto_core::CallerKind::Authenticated)
                            .into(),
                        settings: std::collections::BTreeMap::default(),
                    },
                },
                &pg_sql,
                &[],
                None,
                Vec::new(),
            )
            .expect("the membership term describes");
        let member_tables = super::member_tables_of(&terms, materializer.catalog());
        (terms, member_tables)
    }

    /// An identity compared with two columns names no single value to watch.
    #[test]
    fn an_identity_subject_of_two_columns_is_refused() {
        let subject = |column: &str| subql::term::TermSubjectColumn {
            column: column.to_owned(),
            kind: ScalarFamily::Uuid,
            custom: None,
        };
        let term = super::TermDescription::Membership(subql::term::MembershipTermDescription {
            pairs: Vec::new(),
            member_table: subql::catalog_helpers::StoredTableName {
                schema: Some("public".into()),
                name: "project_members".into(),
            },
            dependencies: Vec::new(),
            reads_clock: false,
            member_subjects: vec![subject("namespace_id"), subject("user_id")],
            caller: super::TermCaller::Identity,
            seed_sql: String::new(),
        });
        let catalog = connetto_test_harness::catalog(
            "CREATE TABLE project_members (project_id BIGINT NOT NULL, namespace_id UUID NOT NULL, user_id UUID NOT NULL, PRIMARY KEY (project_id, namespace_id, user_id));",
        );
        assert!(matches!(
            super::member_tables_of(&[term], &catalog),
            Err(SubscribeRefusal::WideIdentity)
        ));
    }

    /// Membership tables must resolve by their bare name.
    #[test]
    fn a_membership_table_its_bare_name_misses_is_refused() {
        const DOCS: &str = "CREATE ROLE authenticated;
            CREATE TABLE docs (id BIGINT PRIMARY KEY, project_id BIGINT NOT NULL);
            GRANT USAGE ON SCHEMA public TO authenticated;
            GRANT SELECT ON docs TO authenticated;";
        const ORG: &str = "CREATE SCHEMA org;
            CREATE TABLE org.project_members (project_id BIGINT NOT NULL, user_id UUID NOT NULL, PRIMARY KEY (project_id, user_id));
            GRANT USAGE ON SCHEMA org TO authenticated;
            GRANT SELECT ON org.project_members TO authenticated;";
        const PUBLIC: &str = "CREATE TABLE project_members (project_id BIGINT NOT NULL, user_id UUID NOT NULL, PRIMARY KEY (project_id, user_id));
            GRANT SELECT ON project_members TO authenticated;";
        const ORG_FIRST: &str = "SET search_path TO org, public;";
        let term = |column: &str, member_table: &str| {
            format!(
                "{column} IN (SELECT project_id FROM {member_table} WHERE user_id = current_app_user())"
            )
        };
        for (ddl, member_table, refused) in [
            (
                format!("{DOCS}\n{ORG}"),
                "org.project_members",
                "org.project_members",
            ),
            (
                format!("{DOCS}\n{PUBLIC}\n{ORG}"),
                "org.project_members",
                "org.project_members",
            ),
            (
                format!("{DOCS}\n{PUBLIC}\n{ORG_FIRST}\n{ORG}"),
                "public.project_members",
                "public.project_members",
            ),
        ] {
            match member_tables(&ddl, &term("project_id", member_table)).1 {
                Err(SubscribeRefusal::MembershipTableUnreachable(table)) => {
                    assert_eq!(table, refused);
                }
                other => panic!("expected {member_table} refused over {ddl}, got {other:?}"),
            }
        }
        // Two terms over the one reached table share its single entry.
        let (described, reached) = member_tables(
            &format!("{DOCS}\n{PUBLIC}\n{ORG}"),
            &format!(
                "{} AND {}",
                term("project_id", "project_members"),
                term("id", "project_members")
            ),
        );
        assert_eq!(described.len(), 2, "both terms describe");
        let reached = reached.expect("the table the bare name reaches is watched");
        let [watched] = &reached[..] else {
            panic!("one membership table, got {reached:?}");
        };
        assert_eq!(watched.table, "project_members");
    }

    /// Bytes released by a sent patch make room again, and an overflow stays final even once the queue drains.
    #[test]
    fn the_send_queue_frees_sent_bytes_and_keeps_an_overflow() {
        let queue = SendQueue::new(10);
        assert_eq!(queue.admit(8), Admission::Queued);
        queue.release(8);
        assert_eq!(queue.admit(8), Admission::Queued);
        assert_eq!(queue.admit(2), Admission::Queued);
        assert_eq!(queue.admit(1), Admission::Overflowed);
        queue.release(10);
        assert_eq!(queue.admit(1), Admission::Dropped);
    }

    #[tokio::test]
    async fn a_settlement_survives_subscription_filtering_and_reports_a_disconnected_peer() {
        let marker = connetto_core::messages::WritesSettled {
            writer: connetto_core::messages::WriterRef::Number(7),
            through_seq: 3,
            kind: connetto_core::messages::SettlementKind::End,
        };
        let mut pending =
            std::collections::VecDeque::from([super::Deliverable::WritesSettled(marker)]);
        pending.retain(|delivery| delivery.sub_id() != Some("notes"));
        assert_eq!(pending.len(), 1);
        let (mut transport, peer) = crate::loopback();
        drop(peer);
        let queue = SendQueue::new(1024);
        let mut credits = 0;
        assert!(
            super::flush(&mut transport, &mut credits, &mut pending, &queue)
                .await
                .is_err()
        );
    }

    /// A replay fills at most half the send budget, its first patch always goes, a refusal leaves live frames their room, and the replay walks again below a quarter or once nothing more can drain.
    #[test]
    fn a_replay_keeps_half_the_send_budget_for_live_frames() {
        let queue = SendQueue::new(100);
        assert!(queue.reserve_replay(50, false));
        assert!(!queue.reserve_replay(1, false));
        assert_eq!(queue.admit(50), Admission::Queued);
        assert!(queue.reserve_replay(60, true));
        assert!(!queue.replay_may_resume(false));
        assert!(queue.replay_may_resume(true));
        queue.release(160);
        assert_eq!(queue.admit(25), Admission::Queued);
        assert!(!queue.replay_may_resume(false));
        queue.release(1);
        assert!(queue.replay_may_resume(false));
    }

    fn judged(cursor: &[u8], history: &TimelineHistory) -> Resume {
        Resume::of(Some(&Cursor::new(cursor.to_vec())), history)
    }

    /// The cluster the histories here belong to.
    const CLUSTER: u64 = 42;

    /// A row at commit `lsn`.
    fn row(lsn: u64) -> PgCommitPosition {
        PgCommitPosition::new(PgLsn(lsn), PgXid(1), 1)
    }

    fn at(timeline: u32, lsn: u64) -> Vec<u8> {
        Position {
            system: CLUSTER,
            timeline,
            at: row(lsn),
        }
        .to_cursor_bytes()
    }

    /// Timeline 3, whose history ended timeline 1 at 0x100 and timeline 2 at 0x200.
    fn twice_promoted() -> TimelineHistory {
        TimelineHistory::parse(CLUSTER, 3, "1\t0/100\tr\n2\t0/200\tr\n").expect("parse")
    }

    #[test]
    fn a_cursor_resumes_only_while_the_history_holds_its_position() {
        let history = twice_promoted();
        assert_eq!(
            judged(&at(3, 0x900), &history),
            Resume::At(row(0x900), None)
        );
        assert_eq!(
            judged(&at(2, 0x1FF), &history),
            Resume::At(row(0x1FF), None)
        );
        assert_eq!(
            judged(&at(2, 0x200), &history),
            Resume::BeyondHistory,
            "a commit starting at the switchpoint is on the new timeline's side"
        );
        assert_eq!(judged(&at(1, 0x101), &history), Resume::BeyondHistory);
        assert_eq!(
            judged(&at(4, 0x10), &history),
            Resume::BeyondHistory,
            "a timeline this history never had, an old primary brought back"
        );
    }

    /// A dump restored into another cluster starts again at timeline 1, so only the identifier tells its cursors apart.
    #[test]
    fn a_cursor_from_another_cluster_resyncs() {
        let restored = TimelineHistory::first(CLUSTER + 1);
        assert_eq!(judged(&at(1, 0x10), &restored), Resume::BeyondHistory);
        assert_eq!(
            judged(&at(1, 0x10), &TimelineHistory::first(CLUSTER)),
            Resume::At(row(0x10), None)
        );
    }

    #[test]
    fn no_position_is_a_fresh_start_whatever_the_history() {
        let history = twice_promoted();
        assert_eq!(Resume::of(None, &history), Resume::Fresh);
        assert_eq!(judged(&[], &history), Resume::Fresh);
        assert_eq!(judged(&at(1, 0), &history), Resume::Fresh);
    }

    /// A client holding rows presents a cursor, so one the server cannot read
    /// must resync with the notice that clears them, not a plain snapshot.
    #[test]
    fn a_cursor_the_server_cannot_read_resyncs_with_a_clear() {
        let history = twice_promoted();
        assert_eq!(
            judged(&0x150_u64.to_be_bytes(), &history),
            Resume::BeyondHistory,
            "the layout without a timeline"
        );
        let timeline_only = [&3_u32.to_be_bytes()[..], &0x150_u64.to_be_bytes()].concat();
        assert_eq!(
            judged(&timeline_only, &history),
            Resume::BeyondHistory,
            "the layout without a cluster"
        );
        assert_eq!(judged(&[1, 2, 3], &history), Resume::BeyondHistory);
    }

    /// A membership table whose `subjects` columns a term compares with the
    /// identity, or with the held links.
    fn watched(subjects: &[&str], identity: bool, links: bool) -> MemberTable {
        MemberTable {
            table: "grants".to_owned(),
            subjects: subjects.iter().map(|column| (*column).to_owned()).collect(),
            identity,
            links,
        }
    }

    #[test]
    fn a_link_mirror_compares_both_subject_columns_with_the_held_links() {
        let links = watched(&["grantee_namespace_id", "grantee_id"], false, true);
        assert_eq!(
            mirror_predicate(&links, Some("caller"), None),
            Err(MirrorGap::Links)
        );
        assert_eq!(
            mirror_predicate(&links, None, Some("links")).expect("link mirror"),
            super::subject_set_reach("links", "\"grantee_namespace_id\"", "\"grantee_id\"")
        );
    }

    #[test]
    fn an_identity_mirror_requires_its_mapping() {
        let member = watched(&["member"], true, false);
        assert_eq!(
            mirror_predicate(&member, None, Some("links")),
            Err(MirrorGap::Identity)
        );
        assert_eq!(
            mirror_predicate(&member, Some("caller"), None).expect("identity mirror"),
            "\"member\" = caller()"
        );
    }

    /// The identity half of a caller, as a handshake resolves it.
    fn identity(user: &str) -> AuthContext {
        AuthContext::new(connetto_test_harness::ids::user(user))
    }

    #[test]
    fn an_identity_term_keeps_its_scalar_seed() {
        let terms = [caller_term(
            subql::term::TermCaller::Identity,
            &["owner"],
            ScalarFamily::String,
        )];
        let subscriber = term_subscriber(Some(&identity("alice")), &terms).expect("identity seed");
        assert_eq!(
            subscriber,
            Some(PgValue::String(
                connetto_test_harness::ids::user("alice").to_string()
            ))
        );
    }

    #[test]
    fn a_subject_set_term_is_refused_even_with_an_identity() {
        for kind in [ScalarFamily::String, ScalarFamily::Uuid] {
            let terms = [caller_term(
                subql::term::TermCaller::Subjects,
                &["link_id"],
                kind,
            )];
            assert!(matches!(
                term_subscriber(Some(&identity("alice")), &terms),
                Err(SubscribeRefusal::SubjectSet)
            ));
        }
    }

    #[test]
    fn a_link_term_alone_states_no_subscriber_even_without_an_identity() {
        let terms = [caller_term(
            subql::term::TermCaller::Rows,
            &["namespace_id", "id"],
            ScalarFamily::Uuid,
        )];
        assert_eq!(term_subscriber(None, &terms).expect("link seed"), None);
    }

    /// A term comparing `columns` of `kind` with `caller`.
    fn caller_term(
        caller: super::TermCaller,
        columns: &[&str],
        kind: ScalarFamily,
    ) -> super::TermDescription {
        super::TermDescription::Caller(subql::term::CallerTermDescription {
            columns: columns
                .iter()
                .map(|column| subql::term::TermSubjectColumn {
                    column: (*column).to_owned(),
                    kind,
                    custom: None,
                })
                .collect(),
            caller,
        })
    }

    /// One registration seeds one subscriber, so identity terms comparing it
    /// at two kinds would admit nobody under one of them.
    #[test]
    fn identity_terms_at_two_kinds_are_refused() {
        use super::TermCaller;

        let terms = [
            caller_term(TermCaller::Identity, &["author"], ScalarFamily::Uuid),
            caller_term(
                TermCaller::Rows,
                &["namespace_id", "id"],
                ScalarFamily::Uuid,
            ),
            caller_term(TermCaller::Identity, &["owner"], ScalarFamily::String),
        ];
        assert!(matches!(
            term_subscriber(Some(&identity("alice")), &terms),
            Err(SubscribeRefusal::Mistyped)
        ));
    }

    /// A link term is served by two UUID columns, the held links' fields, and
    /// refused under any other shape rather than admitting nobody.
    #[test]
    fn a_link_term_is_served_by_two_uuid_columns_only() {
        use super::{SubjectColumns, TermCaller, subject_columns};

        let served = caller_term(
            TermCaller::Rows,
            &["namespace_id", "id"],
            ScalarFamily::Uuid,
        );
        assert!(matches!(
            subject_columns(&served),
            Ok(SubjectColumns::Link([namespace, id]))
                if namespace.column == "namespace_id" && id.column == "id"
        ));
        for (columns, kind) in [
            (&["id"][..], ScalarFamily::Uuid),
            (&["a", "b", "c"], ScalarFamily::Uuid),
            (&["namespace_id", "id"], ScalarFamily::String),
        ] {
            let term = caller_term(TermCaller::Rows, columns, kind);
            assert!(
                matches!(subject_columns(&term), Err(SubscribeRefusal::Mistyped)),
                "{term:?}"
            );
        }
        for columns in [&[][..], &["namespace_id", "id"]] {
            let term = caller_term(TermCaller::Identity, columns, ScalarFamily::Uuid);
            assert!(
                matches!(subject_columns(&term), Err(SubscribeRefusal::WideIdentity)),
                "{term:?}"
            );
        }
    }

    /// A page's rows come from a byte budget divided by the width Postgres
    /// predicts, so a table of wide rows pages smaller under the same budget.
    #[test]
    fn a_page_is_sized_from_the_budget_and_the_width() {
        assert_eq!(page_rows(8192, 64), 128);
        assert!(
            page_rows(8192, 4096) < page_rows(8192, 64),
            "wide rows page smaller under one budget"
        );
    }

    /// A page cannot be smaller than one row, which is why a ceiling on one row
    /// exists beside the budget, and an unpredicted width caps on rows alone.
    #[test]
    fn a_page_always_carries_at_least_one_row() {
        assert_eq!(page_rows(8192, 100_000), 1);
        assert_eq!(page_rows(8192, 0), 8192);
    }

    #[test]
    fn aggregate_budget_counts_typed_values_and_payloads() {
        use super::{AggregateChange, AggregateUpdate, OUTBOUND_ITEM_BYTES, Outbound, SqliteValue};

        let row = vec![
            SqliteValue::Null,
            SqliteValue::Integer(7),
            SqliteValue::Real(1.5),
            SqliteValue::Text("text".to_owned()),
            SqliteValue::Blob(vec![1, 2, 3]),
        ];
        let row_bytes =
            u64::try_from(5 * std::mem::size_of::<SqliteValue>() + 7).expect("row size fits");
        let base = OUTBOUND_ITEM_BYTES + 4;
        let update = |change| Outbound::Aggregate {
            update: AggregateUpdate {
                sub_id: "stat".to_owned(),
                change,
            },
            owner: 1,
        };
        assert_eq!(
            update(AggregateChange::Upsert {
                key: vec![1, 2],
                row: row.clone(),
            })
            .budgeted(),
            base + 2 + row_bytes,
        );
        assert_eq!(
            update(AggregateChange::Replace { rows: vec![row] }).budgeted(),
            base + row_bytes
                + u64::try_from(std::mem::size_of::<Vec<SqliteValue>>()).expect("vector size fits"),
        );
        assert_eq!(
            update(AggregateChange::Remove { key: vec![1, 2] }).budgeted(),
            base + 2,
        );
        assert_eq!(
            update(AggregateChange::Replace { rows: Vec::new() }).budgeted(),
            base,
        );
    }

    /// The failed connect that opened the episode is itself one of the
    /// attempts, so a capped policy stops on the nth failure and an uncapped
    /// one never does.
    #[test]
    fn a_capped_policy_stops_on_the_nth_failure() {
        assert!(!attempt_limit_reached(None, u32::MAX));
        assert!(attempt_limit_reached(Some(1), 1));
        assert!(!attempt_limit_reached(Some(3), 2));
        assert!(attempt_limit_reached(Some(3), 3));
    }

    /// A refused registration's tally key dies with its connection, on every
    /// exit the gate takes.
    #[tokio::test]
    async fn a_refused_registration_retires_its_gate_tally_key() {
        use super::{Materializer, RequestGuard, RuntimeWritableCatalog};
        use crate::abuse::Signal;
        use crate::defaults::ConnettoDefaults;
        use crate::{ManagerBuilder, PgReadConnector, PgSnapshotSource, pg_write_target};
        use connetto_core::loopback;
        use connetto_core::messages::{ControlMessage, RegisterBot};
        use connetto_core::test_support::TestGrantChecker;
        use connetto_core::traits::{IncomingFrame, Transport};
        use diesel_async::AsyncPgConnection;
        use diesel_async::pooled_connection::AsyncDieselConnectionManager;
        use diesel_async::pooled_connection::bb8::Pool;

        use std::sync::Arc;
        const DDL: &str = "CREATE TABLE orders (id INT PRIMARY KEY, label TEXT);";
        let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(
            "postgres://nobody@127.0.0.1:9/none".to_owned(),
        );
        let pool = Pool::builder()
            .max_size(1)
            .build(manager)
            .await
            .expect("the pool builds even though it connects nowhere");
        let guard = Arc::new(RequestGuard::default());
        let materializer = Materializer::builder(connetto_test_harness::catalog(DDL))
            .with_write_catalog(RuntimeWritableCatalog::default())
            .with_read_connector(PgReadConnector::with_session_setup(pool.clone()))
            .build()
            .expect("build the materializer");
        let policy = SessionPolicy::new(materializer.catalog().as_ref(), None);
        let manager = ManagerBuilder::new(
            materializer,
            PgSnapshotSource::new(pool.clone(), connetto_test_harness::catalog(DDL))
                .expect("the snapshot source"),
            policy,
            Arc::new(TestGrantChecker),
            PgReadConnector::with_session_setup(pool.clone()),
            pg_write_target::<ConnettoDefaults>(pool, connetto_test_harness::catalog(DDL)),
        )
        .with_guard(guard.clone())
        .build();

        let (server_end, mut client) = loopback();
        let serving = Arc::clone(&manager);
        let serving_task = tokio::spawn(async move {
            let _ = serving.serve(server_end).await;
        });
        assert!(
            matches!(
                client.recv().await.expect("recv the opening frame"),
                Some(IncomingFrame::Control(ControlMessage::Challenge(_)))
            ),
            "the connection opens with a challenge"
        );
        client
            .send_control(ControlMessage::RegisterBot(RegisterBot {
                code: "no-such-code".to_owned(),
                public_key: [0; 32],
                list: vec![],
                signature: vec![],
            }))
            .await
            .expect("send the registration");
        let control = match client.recv().await.expect("recv the answer") {
            Some(IncomingFrame::Control(control)) => control,
            frame => panic!("expected the refusal frame, the connection ended: {frame:?}"),
        };
        assert!(
            matches!(control, ControlMessage::RegistrationRefused),
            "an unknown code is refused"
        );
        assert_eq!(
            guard.tracked_connections(Signal::RefusedGrant),
            1,
            "the gate's key is tracked while the connection is open"
        );
        client.close().await.expect("the peer hangs up");
        serving_task.await.expect("serve ends with the peer");
        assert_eq!(
            guard.tracked_connections(Signal::RefusedGrant),
            0,
            "the gate's key dies with the connection"
        );
    }
}
