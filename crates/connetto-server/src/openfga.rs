//! The change path's authorization executor: the changed row where the schema
//! decides it, an `OpenFGA` server for the rest.
//!
//! `subql` ships the composition. [`RowPolicy`] answers from the row's own
//! column values wherever `rls2fga` reports that one row settles the relation,
//! and hands everything else to an inner policy, which [`OpenFgaPolicy`]
//! terminates by asking a server. This module supplies the three things that
//! composition needs from connetto and nothing else: what the model calls a
//! caller, a transport that counts its own round trips, and the wiring that
//! turns policy text into a running index.
//!
//! # Why the watcher is adapted rather than replaced
//!
//! `subql`'s [`Subject`] and connetto's [`Principal`] are both foreign to this
//! crate, so the impl needs a local type. [`FgaAuth`] therefore keeps
//! `Arc<Principal<Id, Key>>` as its watcher, exactly as every other policy
//! here does, and wraps each one in [`ModelSubject`] on the way in. The cost is
//! one vector of reference-count bumps per event. The alternative, changing the
//! watcher type itself, reaches nineteen sites across seven policy
//! implementations to satisfy a coherence rule rather than a requirement.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use crate::catalog_shapes::{ShownColumns, shown_columns};
use crate::schema::ConnettoSchema;
use connetto_core::auth::{KindRoles, Principal};
use diesel::QueryableByName;
use diesel::pg::Pg;
use diesel::query_builder::{BoxedSqlQuery, SqlQuery};
use diesel::sql_query;
use diesel::sql_types::{BigInt, Binary, Bool, Double, Jsonb, Text};
use diesel_async::AsyncPgConnection;
use diesel_async::pooled_connection::bb8::Pool;
use openfga_client::client::{
    AuthorizationModel as ProtoModel, OpenFgaServiceClient, ReadAuthorizationModelsRequest,
};
use openfga_client::tonic::body::Body;
use openfga_client::tonic::client::GrpcService;
use openfga_client::tonic::codegen::{Body as ResponseBody, Bytes, StdError, http};
use rls2fga::generator::tuple_generator::{TupleCondition, TupleRow};
use rls2fga::translator::Translator;
use rls2fga::types::identity::encode_part;
use rls2fga::types::{
    NoteSeverity, Record, RecordContextValue, RelationShapes, ReplayScope, TranslationNote,
};
use subql::backend::{Postgres, Value};
use subql::visibility::openfga::{OpenFgaError, OpenFgaPolicy, Reconciled, WithdrawnFact};
use subql::visibility::policy::{RequestValues, RowPolicy, Subject};
use subql::visibility::shapes::Shapes;
use subql::visibility::store::{
    Enumeration, KeyedRequery, Materialisation, Replay, Replayer, Requeries, StoreDiff,
    StoreDiffError, UncoveredReason,
};
use subql::visibility::{RowView, RowWrite, Verdict, VisibilityPolicy};
use subql::{ColumnId, ParserDB, TableId};

use crate::counters::{AUTHORIZATION_CALLS, add};
use crate::reach::GrantReach;
use connetto_core::auth::CapabilityKey;

/// A transport that counts the calls that ask whether a row is visible.
///
/// **The counter belongs here and nowhere else.** [`RowPolicy`] is entered once
/// per changed event whatever it decides, so a counter on it would read one
/// from the day it landed and prove nothing, which is the trap `subql`'s own
/// module doc names. [`OpenFgaPolicy::may_see`] is entered once per event too,
/// while sending one call per batch of questions, so a counter there
/// undercounts by the batch factor. Only the transport sees round trips, and
/// round trips are what [`AUTHORIZATION_CALLS`] is documented to count.
///
/// **Questions only, which is what the counter means.** The same transport also
/// carries the writes that keep the store current, and those are upkeep rather
/// than questions: counting them would make a row's own change read as the cost
/// of answering about it, and the zero the local path earns would stop being
/// zero for a reason that has nothing to do with answering.
#[derive(Clone, Copy, Debug)]
pub struct Counted<T>(T);

impl<T> Counted<T> {
    /// Count what `inner` carries.
    pub const fn new(inner: T) -> Self {
        Self(inner)
    }
}

impl<T: GrpcService<Body>> GrpcService<Body> for Counted<T> {
    type ResponseBody = T::ResponseBody;
    type Error = T::Error;
    type Future = T::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, request: http::Request<Body>) -> Self::Future {
        if asks_a_question(request.uri().path()) {
            add(&AUTHORIZATION_CALLS, 1);
        }
        self.0.call(request)
    }
}

/// Whether a gRPC method asks whether something is visible.
///
/// Matched on the path rather than on the caller, because the caller is
/// upstream's and a method added there must not be counted by accident.
fn asks_a_question(path: &str) -> bool {
    path.ends_with("/Check") || path.ends_with("/BatchCheck")
}

/// What the authorization model calls a caller, resolved once from the
/// translation that built the model.
///
/// Both halves are read out of the translation rather than spelled here. A
/// parameter name spelled twice is spelled wrong eventually, and getting it
/// wrong is silent: a question missing a required parameter is refused by the
/// server rather than answered, so the watcher would be denied with nothing
/// naming the cause.
#[derive(Clone, Debug)]
pub struct SubjectNaming {
    /// The model's type for a person, so an identity is named `user:alice`.
    user_type: String,
    /// What a caller with no identity is named, `user:*`, which only a grant to
    /// everybody admits.
    everybody: String,
    /// The condition parameter the deployment's share-key setting became.
    ///
    /// [`None`] when the model carries no grant a caller's own values complete,
    /// in which case there is nothing for a watcher to answer.
    subjects_parameter: Option<String>,
    /// The condition parameter connetto's bot-list setting became, read the
    /// same way the subjects parameter is.
    ///
    /// Present whenever the cap is translated in, which is always, so the
    /// watcher answers it for every question it takes.
    bot_list_parameter: Option<String>,
    /// For each relation the translation reported as gated on the caller's own
    /// keys, the context key its records carry the granted key under.
    ///
    /// Keyed by relation rather than read out of whichever context key happens
    /// to be present, because a condition unrelated to the keys may carry a
    /// parameter spelled like a grantee column. Reading that as a grantee would
    /// announce a move to one bearer and leave the row on every other device.
    gated_keys: BTreeMap<String, String>,
    /// The PostgreSQL role each kind of caller acts as, which every check
    /// states as the caller's acting role.
    kind_roles: KindRoles,
    /// The columns each kind's client copy shows of a table it shows only in
    /// part, which a watcher of that kind reads of the table, kept from the
    /// deployment's documents across every translation (R108 decision P10).
    shown: Arc<ShownColumns>,
}

impl SubjectNaming {
    /// rls2fga names a person `user`, and this is the one place that assumes
    /// it.
    const USER_TYPE: &'static str = "user";

    /// The key rls2fga renders a wildcard subject with, so `user:*` reads back
    /// as everybody rather than as a person of that name.
    const WILDCARD_KEY: &'static str = "*";

    /// Read the naming a deployment's own key setting produced.
    ///
    /// The parameter is matched by the setting it mirrors, `Key::SETTING`,
    /// which is the contract the deployment already declared to the translator.
    /// The per-relation context keys come from the translation's own report of
    /// which relations a caller's request value completes, so neither half is
    /// spelled here.
    fn resolve<Key: CapabilityKey>(
        shapes: &Shapes<ParserDB>,
        relations: &[RelationShapes],
        kind_roles: &KindRoles,
        shown: Arc<ShownColumns>,
    ) -> Self {
        let subjects_parameter = shapes
            .required_parameters()
            .iter()
            .find(|required| required.setting_key.as_deref() == Some(Key::SETTING))
            .map(|required| required.parameter.clone());
        let bot_list_parameter = shapes
            .required_parameters()
            .iter()
            .find(|required| {
                required.setting_key.as_deref() == Some(connetto_core::BOT_LIST_SETTING)
            })
            .map(|required| required.parameter.clone());
        let mut gated_keys = BTreeMap::new();
        if let Some(parameter) = subjects_parameter.as_deref() {
            for entry in relations {
                if let Some(gate) = entry
                    .caller_gates
                    .iter()
                    .find(|gate| gate.request_parameter == parameter)
                {
                    gated_keys.insert(entry.relation.as_str().to_owned(), gate.context_key.clone());
                }
            }
        }
        Self {
            user_type: Self::USER_TYPE.to_owned(),
            everybody: format!("{}:{}", Self::USER_TYPE, Self::WILDCARD_KEY),
            subjects_parameter,
            bot_list_parameter,
            gated_keys,
            kind_roles: kind_roles.clone(),
            shown,
        }
    }

    /// Whether a declared set attribute is one the caller's own values state,
    /// the share key or the bot list, so a model with either asks the caller.
    #[must_use]
    pub const fn asks_the_caller(&self) -> bool {
        self.subjects_parameter.is_some() || self.bot_list_parameter.is_some()
    }

    /// The request parameter the cap's bot-list setting became, `None` when the model never reads it.
    #[must_use]
    pub fn bot_list_parameter(&self) -> Option<&str> {
        self.bot_list_parameter.as_deref()
    }

    /// The relations the model gates on the caller's own keys.
    pub fn gated_relations(&self) -> impl Iterator<Item = &str> + '_ {
        self.gated_keys.keys().map(String::as_str)
    }

    /// Read one fact back as who it concerned.
    ///
    /// The inverse of [`ModelSubject::subjects`] and
    /// [`ModelSubject::request_value`], which are the two renderings every
    /// question uses, so this compares against exactly what a live caller is
    /// named by.
    ///
    /// A held-key grant never arrives as its own subject. `rls2fga` renders it
    /// as the wildcard under a condition, and the key the row grants to sits in
    /// the record's condition context, so reading the context is the only way
    /// to name the one bearer the fact concerns.
    #[must_use]
    pub fn holder(&self, record: &Record) -> GrantHolder {
        self.named(
            &record.subject,
            record.relation.as_str(),
            record.context.as_ref(),
        )
    }

    /// Read one withdrawn fact back as who it concerned.
    ///
    /// A withdrawn fact carries the condition context the deleted tuple was
    /// stored with, so a grant taken away names its bearer exactly as a grant
    /// given does. It spells its relation as the server does rather than as a
    /// [`RelationName`](rls2fga::types::RelationName), which is the same text.
    #[must_use]
    pub fn withdrawn_holder(&self, fact: &WithdrawnFact) -> GrantHolder {
        self.named(&fact.subject, &fact.relation, fact.context.as_ref())
    }

    /// Read a subject back as who it names, with nothing to narrow it.
    #[must_use]
    pub fn subject_holder(&self, subject: &str) -> GrantHolder {
        match subject.split_once(':') {
            Some((kind, key)) if kind == self.user_type && key != Self::WILDCARD_KEY => {
                GrantHolder::Person(key.to_owned())
            }
            _ => GrantHolder::Everybody,
        }
    }

    /// Who one fact concerned, from the three things that say so.
    ///
    /// A tuple naming a person says who it concerned outright, whatever else
    /// its condition narrows. Otherwise the key is read under the context key
    /// the translation reported for that relation, so the fact and the question
    /// cannot disagree about which value is the grantee.
    fn named(
        &self,
        subject: &str,
        relation: &str,
        context: Option<&RecordContextValue>,
    ) -> GrantHolder {
        match self.subject_holder(subject) {
            GrantHolder::Person(person) => GrantHolder::Person(person),
            wider => self
                .gated_keys
                .get(relation)
                .and_then(|key| context?.values.get(key).cloned())
                .map_or(wider, GrantHolder::Subject),
        }
    }
}

/// One watcher as the model names it.
///
/// Built per watcher per event from a shared principal and a shared naming, so
/// it costs two reference-count bumps and no allocation.
///
/// `Clone` and `Debug` are written out rather than derived: both handles are
/// shared, so neither needs anything of `Id` or `Key`, and a derive would
/// demand it anyway.
pub struct ModelSubject<Id, Key> {
    principal: Arc<Principal<Id, Key>>,
    naming: Arc<SubjectNaming>,
}

impl<Id, Key> core::fmt::Debug for ModelSubject<Id, Key> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ModelSubject")
            .field("naming", &self.naming)
            .finish_non_exhaustive()
    }
}

impl<Id, Key> Clone for ModelSubject<Id, Key> {
    fn clone(&self) -> Self {
        Self {
            principal: Arc::clone(&self.principal),
            naming: Arc::clone(&self.naming),
        }
    }
}

impl<Id, Key> Subject for ModelSubject<Id, Key>
where
    Id: Display,
    Key: CapabilityKey,
{
    fn subjects(&self) -> impl Iterator<Item = Cow<'_, str>> {
        // Share keys reach the model as request values rather than as names,
        // because rls2fga renders a held key as a condition over the wildcard.
        core::iter::once(self.principal.identity().map_or(
            Cow::Borrowed(self.naming.everybody.as_str()),
            |identity| {
                let mut name = format!("{}:{}", self.naming.user_type, identity.user_id);
                // rls2fga escapes an id outside its plain characters when it
                // names a row's owner, so the caller is named the same way.
                let start = self.naming.user_type.len() + 1;
                if let Cow::Owned(escaped) = encode_part(&name[start..]) {
                    name.truncate(start);
                    name.push_str(&escaped);
                }
                Cow::Owned(name)
            },
        ))
    }

    /// rls2fga gates every relation on the acting role, PUBLIC policies
    /// included, so a check that left it out would be denied. The role is the
    /// caller's kind, which belongs to the connection rather than to the
    /// person, so it rides every check instead of being stored as a fact.
    fn acting_role(&self) -> Option<&str> {
        Some(self.naming.kind_roles.role(self.principal.kind()))
    }

    /// A row subscription reads exactly the columns its kind's client copy
    /// shows, since the server widens it to them, so the check asks the
    /// column grants of those alone.
    fn columns_read(&self, table: TableId) -> Option<&[ColumnId]> {
        self.naming
            .shown
            .get(&(self.principal.kind(), table))
            .map(|columns| &**columns)
    }

    fn request_value(&self, parameter: &str, out: &mut RequestValues) -> bool {
        if self.naming.subjects_parameter.as_deref() == Some(parameter) {
            // Holding none is an answer. A caller holding no key is granted by no key.
            for held in self.principal.capabilities() {
                out.push(&held.key().to_string());
            }
            return true;
        }
        if self.naming.bot_list_parameter.as_deref() == Some(parameter) {
            let list = crate::capability::bot_list_for(&self.principal);
            for entry in crate::capability::bot_list_entries(&list) {
                out.push(entry);
            }
            true
        } else {
            false
        }
    }
}

/// The composed executor: the row where the schema decides, the server for the
/// rest.
///
/// `T` is the transport, which production wraps in [`Counted`].
pub struct FgaAuth<Id, Key, T> {
    generation: Arc<arc_swap::ArcSwap<FgaGeneration<Id, Key, T>>>,
}

impl<Id, Key, T> Clone for FgaAuth<Id, Key, T> {
    fn clone(&self) -> Self {
        Self {
            generation: Arc::clone(&self.generation),
        }
    }
}

type FgaRowPolicy<Id, Key, T> =
    RowPolicy<ParserDB, OpenFgaPolicy<ParserDB, T, ModelSubject<Id, Key>, Postgres>>;

struct FgaGeneration<Id, Key, T> {
    inner: Arc<FgaRowPolicy<Id, Key, T>>,
    naming: Arc<SubjectNaming>,
    outputs: Option<Arc<rls2fga::translator::Outputs>>,
    upkeep: Option<Arc<FgaUpkeepData<Id, Key, T>>>,
}

impl<Id, Key, T> FgaAuth<Id, Key, T> {
    /// Compose the two halves over one shared index.
    ///
    /// The index is shared rather than built twice, so the wrapper and the
    /// policy behind it read one catalog and one set of descriptions. Two built
    /// apart could disagree, and every question would then name rows that do
    /// not exist.
    #[must_use]
    pub fn new(
        shapes: Arc<Shapes<ParserDB>>,
        delegate: OpenFgaPolicy<ParserDB, T, ModelSubject<Id, Key>, Postgres>,
        naming: Arc<SubjectNaming>,
    ) -> Self {
        Self {
            generation: Arc::new(arc_swap::ArcSwap::from_pointee(FgaGeneration {
                inner: Arc::new(RowPolicy::new(shapes, delegate)),
                naming,
                outputs: None,
                upkeep: None,
            })),
        }
    }

    /// Attach the translation outputs used by store replays.
    #[must_use]
    pub fn with_outputs(self, outputs: &Arc<rls2fga::translator::Outputs>) -> Self {
        self.generation.rcu(|current| FgaGeneration {
            inner: Arc::clone(&current.inner),
            naming: Arc::clone(&current.naming),
            outputs: Some(Arc::clone(outputs)),
            upkeep: current.upkeep.clone(),
        });
        self
    }

    /// Replace the complete generation observed by authorization and upkeep.
    pub fn replace_from(&self, replacement: &Self) {
        self.generation.store(replacement.generation.load_full());
    }

    /// The upkeep for this executor, over the index it answers from.
    ///
    /// Built here rather than assembled by a caller so the two cannot end up
    /// reading different indexes. A store maintained against one description
    /// and questioned against another names rows that do not exist. `reach` is
    /// walked over the model the same translation produced, for the same reason.
    #[must_use]
    pub fn upkeep(
        &self,
        reach: Arc<GrantReach>,
        translator: Translator,
        facts: FactSource,
    ) -> Arc<dyn StoreUpkeep>
    where
        Id: Display + Send + Sync + 'static,
        Key: CapabilityKey,
        T: GrpcService<Body> + Clone + Send + Sync + 'static,
        T::Error: Into<StdError>,
        T::ResponseBody: ResponseBody<Data = Bytes> + Send + 'static,
        <T::ResponseBody as ResponseBody>::Error: Into<StdError> + Send,
        T::Future: Send,
        Self: Sized,
    {
        let current = self.generation.load_full();
        let key_tables = current
            .naming
            .gated_relations()
            .flat_map(|relation| reach.tables_for_relation(relation))
            .cloned()
            .collect::<BTreeSet<String>>()
            .into_iter()
            .collect::<Vec<_>>()
            .into();
        let upkeep = Arc::new(FgaUpkeepData {
            shapes: Arc::clone(current.inner.shapes()),
            delegate: current.inner.inner().clone(),
            reach,
            naming: Arc::clone(&current.naming),
            translator,
            facts,
            key_tables,
        });
        self.generation.store(Arc::new(FgaGeneration {
            inner: Arc::clone(&current.inner),
            naming: Arc::clone(&current.naming),
            outputs: current.outputs.clone(),
            upkeep: Some(upkeep),
        }));
        Arc::new(FgaUpkeep {
            generation: Arc::clone(&self.generation),
        })
    }
}

impl<Id, Key, T> FgaGeneration<Id, Key, T> {
    /// Name one watcher as the model names it.
    fn named(&self, principal: &Arc<Principal<Id, Key>>) -> ModelSubject<Id, Key> {
        ModelSubject {
            principal: Arc::clone(principal),
            naming: Arc::clone(&self.naming),
        }
    }
}

impl<Id, Key, T> VisibilityPolicy for FgaAuth<Id, Key, T>
where
    Id: Display + Send + Sync,
    Key: CapabilityKey,
    T: GrpcService<Body> + Clone + Send + Sync + 'static,
    T::Error: Into<openfga_client::tonic::codegen::StdError>,
    T::ResponseBody: openfga_client::tonic::codegen::Body<Data = openfga_client::tonic::codegen::Bytes>
        + Send
        + 'static,
    <T::ResponseBody as openfga_client::tonic::codegen::Body>::Error:
        Into<openfga_client::tonic::codegen::StdError> + Send,
    T::Future: Send,
{
    type Watcher = Arc<Principal<Id, Key>>;
    type Error = OpenFgaError;
    type Backend = Postgres;

    fn may_see<R>(
        &self,
        row: &R,
        watchers: &[Self::Watcher],
        verdicts: &mut [Verdict],
    ) -> impl Future<Output = Result<(), OpenFgaError>> + Send
    where
        R: RowView<Backend = Postgres> + Sync + ?Sized,
    {
        let generation = self.generation.load_full();
        let named: Vec<_> = watchers
            .iter()
            .map(|caller| generation.named(caller))
            .collect();
        async move { generation.inner.may_see(row, &named, verdicts).await }
    }

    fn may_write<R>(
        &self,
        write: RowWrite<'_, R>,
        watcher: &Self::Watcher,
    ) -> impl Future<Output = Result<Verdict, OpenFgaError>> + Send
    where
        R: RowView<Backend = Postgres> + Sync + ?Sized,
    {
        let generation = self.generation.load_full();
        let named = generation.named(watcher);
        async move { generation.inner.may_write(write, &named).await }
    }
}

impl<Id, Key, T> core::fmt::Debug for FgaAuth<Id, Key, T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FgaAuth")
            .field("naming", &self.generation.load().naming)
            .finish_non_exhaustive()
    }
}
// ---------------------------------------------------------------------------
// Startup
// ---------------------------------------------------------------------------

/// Why the server refused to start against its authorization model.
#[derive(Debug, thiserror::Error)]
pub enum SetupError {
    /// The schema and policy documents did not parse as one catalog.
    #[error("catalog parse failed: {0}")]
    Catalog(String),
    /// A policy has no translation and the deployment supplied no mapping.
    ///
    /// Absolute rather than degrading per table, because dropping a clause
    /// **narrows**: a dropped permissive clause grants nothing and a dropped
    /// restrictive one becomes no access, so an untranslated policy makes rows
    /// vanish rather than leak. The snapshot runs on real row-level security
    /// and shows the row, then the change path withdraws it. Refusing to start
    /// is what stops a deployment discovering that by watching data disappear.
    #[error(
        "these policy expressions have no translation and no supplied mapping, so the \
         change path would withdraw rows the snapshot shows: {0}"
    )]
    Untranslated(String),
    /// The model could not be written to the authorization server.
    #[error("writing the authorization model: {0}")]
    Model(String),
    /// A tuple query, or the load it fed, failed.
    #[error("loading the authorization store: {0}")]
    Store(String),
    /// The database could not supply the translation's facts.
    #[error("reading authorization facts: {0}")]
    Database(String),
    /// The authorization service could not answer.
    #[error("reaching authorization service: {0}")]
    AuthorizationUnavailable(String),
    /// The authorization endpoint did not parse or could not be connected to.
    #[error("reaching the authorization endpoint: {0}")]
    Endpoint(String),
    /// The authorization store rejected or could not complete an operation.
    #[error(transparent)]
    Authorization(OpenFgaError),
    /// The index refused the questions the model would need.
    #[error(transparent)]
    Index(#[from] OpenFgaError),
    /// The translation could not be planned at all.
    ///
    /// Distinct from an untranslated expression: the policies were read, and
    /// the model they describe cannot be built, because a table's canonical
    /// type name is one a session attribute already claims. Refused at
    /// startup for the same reason as the rest, since a model that answers
    /// two things under one type name withdraws rows the snapshot showed.
    #[error("the authorization model cannot be planned: {0}")]
    Unplannable(String),
    /// The generated rules could not be inverted into what each fact reaches.
    ///
    /// Refused for the same reason as an untranslated policy: a rule shape the
    /// walk cannot follow makes a withdrawal reach nobody, which leaves rows on
    /// a device and announces nothing (R7).
    #[error(transparent)]
    Reach(#[from] crate::reach::ReachError),
    /// A policy shape whose withdrawals cannot reach the store.
    ///
    /// Refused for the same reason as the two above, by a third cause. A shape
    /// whose records span more than the changed row reports nothing removed and
    /// hands over a query to re-run instead, and re-running it only ever writes
    /// what is still true. So deleting the row that carried a permission leaves
    /// that permission in the store, the change path answers from the store, and
    /// live delivery continues to somebody whose access has already gone (R49).
    ///
    /// **Revisit this when the upstream repair lands.** The refusal is as wide as
    /// the gap is today, not as wide as the gap has to be: four of the six shapes
    /// it covers read one table and look repairable by classifying them as
    /// settled, and once they are, refusing them costs a deployment a shape that
    /// became safe. `upstream/subql-joined-shape-never-removes.md` carries the
    /// finding and its reproduction.
    #[error(
        "these policy shapes keep their permissions current by re-running a query, which \
         never removes one, so a withdrawal would leave the store granting access the \
         database has taken away. Change the schema, or wait for the upstream repair that \
         will narrow this refusal: {0}"
    )]
    Unwithdrawable(String),
}

/// The pool the authorization store's facts are read from, whose role sees
/// every row of the tables the policies read.
///
/// The facts state what the database holds for everyone, so they are read as
/// the deployment and never through the reader role that row-level security
/// binds, which a deployment's own policies or the bot cap leave seeing too
/// little. The store would then lose every fact that role cannot see.
#[derive(Clone)]
pub struct FactSource(Pool<AsyncPgConnection>);

impl FactSource {
    /// Facts read on the tables' owner, which row-level security does not bind
    /// unless a table forces it.
    #[must_use]
    pub fn owner(pool: Pool<AsyncPgConnection>) -> Self {
        Self(pool)
    }
}

mod live;
pub use live::LiveTranslation;

/// One translation, read once, so nothing downstream reads a second.
///
/// Every piece the executor needs comes from here: the recipes, the row
/// naming, the required parameters, the relations that answer each statement,
/// the model itself, and the SQL that fills the store. Two translations of one
/// schema could disagree, and every question would then name rows that do not
/// exist.
pub struct Translated {
    /// The index every reader shares, built once at startup so the boot guard
    /// and the change path cannot hold two opinions about the same policies.
    shapes: Arc<Shapes<ParserDB>>,
    /// What the model calls a caller, resolved from this same translation so
    /// the questions and the moved facts are read through one naming.
    subjects: Arc<SubjectNaming>,
    translator: Translator,
    model: rls2fga::generator::json_model::AuthorizationModel,
    tuples: Vec<rls2fga::generator::tuple_generator::TupleQuery>,
    policy_tables: Vec<String>,
    reach: Arc<GrantReach>,
    outputs: Arc<rls2fga::translator::Outputs>,
    resolve_subjects:
        fn(&Shapes<ParserDB>, &[RelationShapes], &KindRoles, Arc<ShownColumns>) -> SubjectNaming,
    kind_roles: KindRoles,
    /// The tables each policy reads, which a weakened replica identity
    /// refuses together with the table it weakened on (R107 decision 10).
    policy_reads: Vec<rls2fga::types::PolicyReads>,
}

impl Translated {
    /// Translate a deployment's documents, refusing anything this cannot keep
    /// current or the translator cannot express.
    ///
    /// The schema, the policies, the cap they generate and the roles are
    /// parsed as one catalog, translated under the same
    /// [`connetto_translate::deployment`] the client build reads, so the model
    /// and the replica are told one thing about each session setting.
    ///
    /// `devices` carries the deployment's device identity, so the model's
    /// catalog holds the enrolment table exactly when the engine's does, and
    /// the two number their tables alike, as `require_one_numbering` checks.
    ///
    /// # Errors
    ///
    /// [`SetupError::Catalog`] when the documents do not parse,
    /// [`SetupError::Unplannable`] when the roles document never creates the
    /// reader role, and [`SetupError::Untranslated`] naming every expression
    /// left unhandled.
    pub fn of<Key: CapabilityKey, D: ConnettoSchema>(
        documents: connetto_translate::Documents<'_>,
        devices: bool,
    ) -> Result<Self, SetupError> {
        // The model holds a bot to its list exactly as Postgres does, over the
        // same text the engine classifies.
        let sql = crate::schema::catalog::<D>(documents, devices)
            .map_err(|err| SetupError::Catalog(err.to_string()))?;
        let catalog = ParserDB::parse::<sqlparser::dialect::PostgreSqlDialect>(&sql)
            .map_err(|err| SetupError::Catalog(err.to_string()))?;
        let deployment = connetto_translate::deployment::<Key>(
            documents.reader_role(),
            documents.kind_roles(),
            documents.unset_settings(),
        )
        .map_err(|err| SetupError::Catalog(err.to_string()))?;
        let translator = rls2fga::translator::TranslatorBuilder::new(deployment)
            .with_min_confidence(rls2fga::types::ConfidenceLevel::B)
            .build();

        let translation = translator
            .translate(&catalog)
            .map_err(|err| SetupError::Unplannable(err.to_string()))?;
        warn_outside_policies(&catalog, documents.kind_roles());
        let relations = translation.relations().to_vec();
        let naming = translation.row_naming().to_vec();
        let resulting = translation.resulting_rows().to_vec();
        let notes = translation.notes().to_vec();
        let answers = translation.action_relations();
        let policy_reads = translation.policy_reads().to_vec();
        // **`outputs()` alone is not step 6's refusal, and believing it was is
        // the defect this guard exists for.** It blocks only the `Unhandled`
        // severity. A policy the classifier read but graded below the caller's
        // confidence threshold comes back as a `BelowThreshold` note, the
        // clause is dropped, and `outputs()` hands over a model that denies
        // what the database grants. Proven against `mystery_function(owner)`,
        // which yields `ClauseBelowThreshold` at confidence D with an empty
        // `unhandled()` and `outputs()` returning `Ok`.
        //
        // The predicate is rls2fga's own, because it is the crate that knows
        // which of its severities mean the model and the database disagree,
        // and it is written there as a refusal rather than a list so a
        // severity added later counts as a disagreement until someone decides
        // otherwise.
        let diverging: Vec<String> = notes
            .iter()
            .filter(|note| note.severity().diverges_from_database())
            .map(|note| format!("{note:?}"))
            .collect();
        if !diverging.is_empty() {
            return Err(SetupError::Untranslated(diverging.join("; ")));
        }
        warn_operator_notes(&notes);
        let outputs = translator
            .translate(&catalog)
            .map_err(|err| SetupError::Unplannable(err.to_string()))?
            .outputs()
            .map_err(|unhandled| SetupError::Untranslated(unhandled.to_string()))?;
        let model = outputs.json_model();
        let tuples = outputs.tuple_queries().to_vec();
        let policy_tables = policy_tables(&outputs);
        // Borrowed into enumerations below. `outputs` lives until `Shapes::new` returns.
        let enumerations: Vec<Enumeration<'_>> = outputs
            .tuple_queries()
            .iter()
            .filter_map(Enumeration::of)
            .collect();
        // Walked here rather than where it is first read, so a model this
        // cannot follow refuses the boot beside every other startup refusal.
        let reach = GrantReach::of(&model, &naming, answers)?;
        let shown = Arc::new(shown_columns(&catalog, documents.kind_roles()));
        // Built once and kept, so the guard below judges the very index the
        // change path will use rather than a copy of it.
        let shapes = Arc::new(
            Shapes::new::<Postgres>(catalog, &relations, &enumerations)
                .with_row_naming(&naming)
                .with_resulting_rows(&resulting)
                .with_action_relations(answers)
                .with_required_parameters(&notes),
        );
        // Ask subql which shapes it cannot keep current, rather than guessing
        // from a derivation (R86). The guess was wrong in both directions: it
        // missed a shape settled from one row whose column a row image cannot
        // answer, and it refused a two-table shape whose replay reconciles
        // perfectly well.
        let uncovered = uncovered_shapes(&shapes);
        if !uncovered.is_empty() {
            return Err(SetupError::Unwithdrawable(uncovered.join("; ")));
        }

        let subjects = Arc::new(SubjectNaming::resolve::<Key>(
            &shapes,
            &relations,
            documents.kind_roles(),
            shown,
        ));

        Ok(Self {
            shapes,
            subjects,
            translator,
            model,
            tuples,
            policy_tables,
            reach: Arc::new(reach),
            outputs: Arc::new(outputs),
            resolve_subjects: SubjectNaming::resolve::<Key>,
            kind_roles: documents.kind_roles().clone(),
            policy_reads,
        })
    }

    /// The tables each policy reads, by the translation's own account.
    #[must_use]
    pub fn policy_reads(&self) -> &[rls2fga::types::PolicyReads] {
        &self.policy_reads
    }

    /// The tables the policies read, for the publication check.
    ///
    /// A policy reading a table the change stream does not carry never hears
    /// that a grant was given or taken away, so the store goes stale and then
    /// answers confidently and wrongly.
    #[must_use]
    pub fn policy_tables(&self) -> &[String] {
        &self.policy_tables
    }

    /// The model to write to the authorization server.
    #[must_use]
    pub const fn model(&self) -> &rls2fga::generator::json_model::AuthorizationModel {
        &self.model
    }

    /// The queries whose rows fill the store, each with the shape its rows take.
    #[must_use]
    pub fn tuple_queries(&self) -> &[rls2fga::generator::tuple_generator::TupleQuery] {
        &self.tuples
    }

    /// A cloned handle to what the model calls a caller.
    ///
    /// Read from here rather than resolved again, because naming the caller
    /// takes both halves of this translation and one built from the index
    /// alone cannot tell which relations a caller's own keys complete.
    #[must_use]
    pub fn naming(&self) -> Arc<SubjectNaming> {
        Arc::clone(&self.subjects)
    }

    /// The index every reader of this translation shares.
    #[must_use]
    pub fn shapes(self) -> Arc<Shapes<ParserDB>> {
        self.shapes
    }

    /// A cloned handle to the index every reader of this translation shares.
    ///
    /// Use this to build a policy for [`Self::load_into`] before consuming the
    /// translation with `into_parts`: the Arc clone is cheap, and `load_into`
    /// still needs `&self` to access the translator.
    #[must_use]
    pub fn shapes_arc(&self) -> Arc<Shapes<ParserDB>> {
        Arc::clone(&self.shapes)
    }

    /// The translator the materializer's engine classifies membership with,
    /// the one `into_parts` later hands to the upkeep.
    #[must_use]
    pub const fn translator(&self) -> &Translator {
        &self.translator
    }

    /// Put this translation's rule description on the service, adopting the
    /// one already there when it is the same description.
    ///
    /// An unchanged description means the model was previously written to this
    /// store. The caller reconciles the whole-shape facts on every adopted boot.
    /// Comparison is structural, over the same conversion the write call itself
    /// uses, so a description that differs in any field the server stores is a
    /// new one.
    ///
    /// # Errors
    ///
    /// [`SetupError::Model`] when the service could not be read or refused the
    /// write.
    pub async fn install_model<T>(
        &self,
        client: &mut OpenFgaServiceClient<T>,
        store_id: &str,
    ) -> Result<ModelState, SetupError>
    where
        T: GrpcService<Body>,
        T::Error: Into<StdError>,
        T::ResponseBody: ResponseBody<Data = Bytes> + Send + 'static,
        <T::ResponseBody as ResponseBody>::Error: Into<StdError> + Send,
    {
        let wanted = self.described()?;
        let latest = client
            .read_authorization_models(ReadAuthorizationModelsRequest {
                store_id: store_id.to_owned(),
                page_size: Some(1),
                continuation_token: String::new(),
            })
            .await
            .map_err(live::model_status)?
            .into_inner();
        if let Some(held) = latest.authorization_models.into_iter().next()
            && held.type_definitions == wanted.type_definitions
            && held.conditions == wanted.conditions
            && held.schema_version == wanted.schema_version
        {
            return Ok(ModelState::Adopted(held));
        }
        let id = rls2fga::client::write_authorization_model(client, store_id, &self.model)
            .await
            .map_err(|error| match error {
                rls2fga::client::WriteModelError::Refused(status) => live::model_status(status),
                other => SetupError::Model(other.to_string()),
            })?;
        Ok(ModelState::Written(ProtoModel { id, ..wanted }))
    }

    /// The rule description in the service's own form, before the service
    /// has given it an id.
    fn described(&self) -> Result<ProtoModel, SetupError> {
        serde_json::to_value(&self.model)
            .and_then(serde_json::from_value::<ProtoModel>)
            .map_err(|err| SetupError::Model(err.to_string()))
    }

    /// Run every keyed-fact query from the translation and collect the results.
    ///
    /// Whole-shape queries are skipped here because those must be replayed and
    /// reconciled as a unit; [`Self::load_into`] runs that pass after this one,
    /// which is why neither pass is exposed alone.
    ///
    /// # Errors
    ///
    /// [`SetupError::Store`] when a query failed or a row it returned does not
    /// spell a fact the model holds, and [`SetupError::Unplannable`] when the
    /// translation cannot be planned.
    async fn keyed_records(
        &self,
        pool: &Pool<AsyncPgConnection>,
    ) -> Result<Vec<Record>, SetupError> {
        // Scoped rather than imported at module level: diesel's blanket `load`
        // and `first` shadow the slice methods the model lookup above uses.
        use diesel_async::RunQueryDsl as _;

        let outputs = &self.outputs;
        let mut conn = pool
            .get()
            .await
            .map_err(|error| SetupError::Database(error.to_string()))?;
        // Whole-shape queries are loaded through OpenFgaPolicy::materialise at boot.
        // Running them here too would duplicate the work with no correctness gain.
        let whole_shape_sqls: std::collections::HashSet<&str> = self
            .shapes
            .materialisations()
            .iter()
            .flat_map(subql::visibility::store::Materialisation::members)
            .map(Replay::sql)
            .collect();
        let mut records = Vec::new();
        for query in &self.tuples {
            if whole_shape_sqls.contains(query.sql.as_str()) {
                continue;
            }
            let rows = if query.condition.is_some() {
                let wide: Vec<WideRow> = sql_query(&query.sql)
                    .load(&mut *conn)
                    .await
                    .map_err(live::query_error)?;
                TupleRows::Conditional(wide)
            } else {
                let plain: Vec<PlainRow> = sql_query(&query.sql)
                    .load(&mut *conn)
                    .await
                    .map_err(live::query_error)?;
                TupleRows::Plain(plain)
            };
            rows.read_into(outputs, &mut records)?;
        }
        Ok(records)
    }

    /// Load every authorization fact the translation describes into the store
    /// through `policy`.
    ///
    /// **Two passes, one call.** A keyed fact comes back from its own row query
    /// and is written directly. A whole-shape region has no key and must be
    /// replayed and reconciled as a unit. A caller that ran only the first pass
    /// would leave the second silently unloaded, which is the footgun this
    /// entry point exists to close.
    ///
    /// Returns the number of keyed facts written. The whole-shape pass runs
    /// after and writes through the same policy.
    ///
    /// # Errors
    ///
    /// [`SetupError::Store`] when a query failed, a row does not spell a valid
    /// fact, or the store refused a write, and [`SetupError::Unplannable`] when
    /// the translation cannot be re-derived, which startup already refused.
    pub async fn load_into<T>(
        &self,
        facts: &FactSource,
        policy: &OpenFgaPolicy<ParserDB, T, ModelSubject<String, String>, Postgres>,
    ) -> Result<usize, SetupError>
    where
        T: GrpcService<Body> + Clone + Send + Sync + 'static,
        T::Error: Into<StdError>,
        T::ResponseBody: ResponseBody<Data = Bytes> + Send + 'static,
        <T::ResponseBody as ResponseBody>::Error: Into<StdError> + Send,
        T::Future: Send,
    {
        let pool = &facts.0;
        let records = self.keyed_records(pool).await?;
        policy
            .write_records(&records)
            .await
            .map_err(SetupError::Authorization)?;
        materialise_groups(&self.shapes, &self.outputs, pool, policy).await?;
        Ok(records.len())
    }

    /// Make the whole store state exactly what Postgres implies, every keyed
    /// fact and every whole-shape region, writing only the difference (R70
    /// decision 6).
    ///
    /// An adopted boot runs this, so a store restored to another point than
    /// the database, a load an earlier boot did not finish, and facts a crash
    /// left behind all come back equal to Postgres. A store already equal costs
    /// one read of the store and of the facts and writes nothing. Answers how
    /// many facts were added and how many removed.
    ///
    /// # Errors
    ///
    /// [`SetupError::Unplannable`] when the translation cannot be re-derived,
    /// and [`SetupError::Store`] when a query fails, a row does not spell a
    /// valid fact, one fact is stated under two conditions, or the store
    /// refuses a read or a write. Nothing is written before every difference
    /// is known, and a retry is safe.
    pub async fn reconcile_store<T>(
        &self,
        facts: &FactSource,
        policy: &OpenFgaPolicy<ParserDB, T, ModelSubject<String, String>, Postgres>,
    ) -> Result<(usize, usize), SetupError>
    where
        T: GrpcService<Body> + Clone + Send + Sync + 'static,
        T::Error: Into<StdError>,
        T::ResponseBody: ResponseBody<Data = Bytes> + Send + 'static,
        <T::ResponseBody as ResponseBody>::Error: Into<StdError> + Send,
        T::Future: Send,
    {
        let pool = &facts.0;
        let records = self.keyed_records(pool).await?;
        let replayer = ConnettoReplayer {
            pool,
            outputs: &self.outputs,
        };
        let moved = policy
            .reconcile_store(&records, &replayer)
            .await
            .map_err(live::reconcile_error)?;
        Ok(moved.iter().fold((0, 0), |(added, removed), region| {
            (added + region.added.len(), removed + region.removed.len())
        }))
    }

    /// The index every reader shares, the translator the materializer's engine
    /// classifies with, and what each kind of fact reaches.
    ///
    /// Handed over together because the three must describe one schema: the
    /// index keeps the catalog and lends it, the translator reads that same
    /// catalog, and the reach index was walked over the model built from it, so
    /// nothing downstream can hold a second opinion about the deployment's
    /// policies.
    #[must_use]
    pub fn into_parts(self) -> (Arc<Shapes<ParserDB>>, Translator, Arc<GrantReach>) {
        let translator = self.translator;
        let reach = self.reach;
        (self.shapes, translator, reach)
    }

    /// The outputs retained from this translation.
    #[must_use]
    pub fn outputs_arc(&self) -> Arc<rls2fga::translator::Outputs> {
        Arc::clone(&self.outputs)
    }

    /// The grant reach retained from this translation.
    #[must_use]
    pub fn reach_arc(&self) -> Arc<GrantReach> {
        Arc::clone(&self.reach)
    }
}
/// Run the whole-shape materialise pass for the boot sequence.
///
/// Keyed facts are gathered first inside [`Translated::load_into`]. This
/// covers the regions whose producers require a full-group replay.
///
/// # Errors
///
/// [`SetupError::Unplannable`] when the translation cannot be re-derived, and
/// [`SetupError::Store`] when a member query fails or the store refuses a write.
async fn materialise_groups<T>(
    shapes: &Shapes<ParserDB>,
    outputs: &rls2fga::translator::Outputs,
    pool: &Pool<AsyncPgConnection>,
    policy: &OpenFgaPolicy<ParserDB, T, ModelSubject<String, String>, Postgres>,
) -> Result<(), SetupError>
where
    T: GrpcService<Body> + Clone + Send + Sync + 'static,
    T::Error: Into<StdError>,
    T::ResponseBody: ResponseBody<Data = Bytes> + Send + 'static,
    <T::ResponseBody as ResponseBody>::Error: Into<StdError> + Send,
    T::Future: Send,
{
    let replayer = ConnettoReplayer { pool, outputs };
    policy
        .materialise(shapes.materialisations(), &replayer)
        .await
        .map_err(live::reconcile_error)
        .map(drop)
}

/// One query's rows, in whichever shape it projects.
enum TupleRows {
    /// Three columns, no condition.
    Plain(Vec<PlainRow>),
    /// Five columns, the last two naming a condition and its context.
    Conditional(Vec<WideRow>),
}

impl TupleRows {
    /// Read every row back as the fact it spells, appending to `records`.
    ///
    /// The reader belongs to the crate that emitted the query, so what a column
    /// means is stated once rather than guessed here.
    fn read_into(
        &self,
        outputs: &rls2fga::translator::Outputs,
        records: &mut Vec<Record>,
    ) -> Result<(), SetupError> {
        let read = |row: TupleRow<'_>| {
            outputs
                .record_from_tuple_row(row)
                .map_err(|err| SetupError::Store(err.to_string()))
        };
        match self {
            Self::Plain(rows) => {
                for row in rows {
                    records.push(read(TupleRow {
                        object: &row.object,
                        relation: &row.relation,
                        subject: &row.subject,
                        condition: None,
                    })?);
                }
            }
            Self::Conditional(rows) => {
                // Rendered up front so each borrow outlives the row view.
                let contexts: Vec<String> =
                    rows.iter().map(|row| row.context.to_string()).collect();
                for (index, row) in rows.iter().enumerate() {
                    records.push(read(TupleRow {
                        object: &row.object,
                        relation: &row.relation,
                        subject: &row.subject,
                        condition: Some(TupleCondition {
                            name: &row.condition,
                            context: &contexts[index],
                        }),
                    })?);
                }
            }
        }
        Ok(())
    }
}

/// Whether the service already described these rules.
///
/// The distinction is the whole of decision 4: an unchanged description means
/// the facts behind it are already loaded, so a restart costs one lookup
/// whatever the data volume, and a new one means the store has nothing for it
/// yet.
#[derive(Debug, Clone, PartialEq)]
pub enum ModelState {
    /// The service already held this exact description, as this model.
    Adopted(ProtoModel),
    /// The description was written now, so the facts have to follow.
    Written(ProtoModel),
}

impl ModelState {
    /// The installed model, its id the one every question is asked against.
    #[must_use]
    pub const fn model(&self) -> &ProtoModel {
        match self {
            Self::Adopted(model) | Self::Written(model) => model,
        }
    }

    /// The id every question is asked against.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.model().id
    }
}

/// One row of a tuple query, owned, as the generated SQL projects it.
///
/// Five columns or three, and which it is comes off
/// `TupleQuery::condition` rather than out of the SQL, so a loader knows the
/// shape without parsing anything.
#[derive(Debug, QueryableByName)]
struct WideRow {
    #[diesel(sql_type = Text)]
    object: String,
    #[diesel(sql_type = Text)]
    relation: String,
    #[diesel(sql_type = Text)]
    subject: String,
    #[diesel(sql_type = Text)]
    condition: String,
    /// **`jsonb`, not text, and reading it as text is silently wrong.** Postgres
    /// hands a `jsonb` column over in its binary form, whose first byte is a
    /// format version, so a text binding yields a leading `\u{1}` and the
    /// record reader refuses the row for a reason that names the value rather
    /// than the binding.
    #[diesel(sql_type = Jsonb)]
    context: serde_json::Value,
}

/// The same, for a query that names no condition.
#[derive(Debug, QueryableByName)]
struct PlainRow {
    #[diesel(sql_type = Text)]
    object: String,
    #[diesel(sql_type = Text)]
    relation: String,
    #[diesel(sql_type = Text)]
    subject: String,
}

/// Log at `warn` every note that leaves the boot running and still asks
/// something of the operator or says whom the rules do not reach.
///
/// The note asking every check to carry a parameter is left out, since
/// connetto supplies that parameter itself and the operator has nothing to
/// act on.
fn warn_operator_notes(notes: &[TranslationNote]) {
    for note in notes.iter().filter(|note| {
        matches!(
            note.severity(),
            NoteSeverity::ActionRequired | NoteSeverity::Exempt
        ) && !matches!(
            note,
            TranslationNote::CallerSuppliesConditionParameter { .. }
        )
    }) {
        tracing::warn!(
            subject = %note.subject(),
            severity = %note.severity(),
            "{note}"
        );
    }
}

/// Warn of every policy no kind role is subject to, naming the policy and its
/// table.
///
/// Every caller acts as its kind's role, so such a policy, one for an
/// administration tool that logs in outside connetto for instance, serves
/// none of connetto's callers, and both the model and the replica leave it
/// out. Whether a role is subject to it is sql-traits' answer, the one both
/// translations settle the `TO` clause with.
fn warn_outside_policies(catalog: &ParserDB, kind_roles: &KindRoles) {
    use sql_traits::prelude::{DatabaseLike as _, PolicyLike as _};

    let roles: Vec<_> = kind_roles
        .iter()
        .filter_map(|(_, role)| catalog.role(role))
        .collect();
    for policy in catalog.policies().filter(|policy| {
        !roles
            .iter()
            .any(|role| policy.applies_to_role(role, catalog))
    }) {
        tracing::warn!(
            subject = %policy.name(),
            table = %policy.table_name,
            "policy {} on table {} applies to no role connetto acts as, so it serves none of \
             connetto's callers and the model and the replica leave it out",
            policy.name(),
            policy.table_name,
        );
    }
}

/// Every table a policy expression reads, deduplicated and sorted.
///
/// Read off the descriptions the translation carries rather than off
/// `rls2fga`'s refusal path, so a policy that failed to translate cannot leave
/// a hole in the safety net exactly where one is most wanted. Nothing reaches
/// here until [`Translated::of`] has refused an untranslated policy.
fn policy_tables(outputs: &rls2fga::translator::Outputs) -> Vec<String> {
    let mut tables: Vec<String> = outputs
        .tuple_queries()
        .iter()
        .filter_map(|query| query.description.as_ref())
        .flat_map(|description| {
            description
                .tables
                .iter()
                .map(|table| table.name().to_string())
        })
        .collect();
    tables.sort_unstable();
    tables.dedup();
    tables
}

/// Every shape subql says it cannot keep current, named for the refusal.
///
/// **The question is asked rather than guessed (R86).** connetto used to refuse
/// every shape whose facts travel as a query to re-run, on the reasoning that
/// the re-run only ever wrote. That was wrong in both directions once upstream
/// added the reconcile: it missed a shape settled from one row whose column no
/// row image can answer, and it refused a two-table shape whose replay
/// reconciles exactly. `Shapes` already answers the real question, so this
/// reads its answer instead of inventing a classification from a derivation.
fn uncovered_shapes(shapes: &Shapes<ParserDB>) -> Vec<String> {
    let mut named: Vec<String> = shapes
        .uncovered()
        .iter()
        .map(|gap| {
            let reason = match gap.reason {
                UncoveredReason::UnreadableColumn => {
                    "the grant reads a column no row image can answer, a list or a kind with no \
                     row-side spelling, and carries no query to fall back on"
                }
                UncoveredReason::NoBoundQuery => {
                    "a change to this table has no query to replay, so nothing states its facts"
                }
                UncoveredReason::MissingEnumeration => {
                    "the region has no producer that enumerates all its facts, so the group \
                     cannot be reconciled"
                }
                UncoveredReason::UnknownDerivation => {
                    "the shape follows from a derivation this version does not understand"
                }
            };
            format!(
                "{}#{} over {} ({reason})",
                gap.type_name, gap.relation, gap.table
            )
        })
        .collect();
    named.sort_unstable();
    named.dedup();
    named
}

// ---------------------------------------------------------------------------
// Keeping the store current
// ---------------------------------------------------------------------------

/// Why one changed row did not reach the authorization store.
///
/// Every variant means the store now describes a world that has moved, so a
/// caller treats one as it treats an unreachable service: hold the event
/// rather than deliver against facts that are no longer true.
#[derive(Debug, thiserror::Error)]
pub enum UpkeepError {
    /// What the row moved could not be worked out.
    #[error("what the changed row moved could not be worked out: {0}")]
    Diff(String),
    /// The store could not be reached to take the write.
    #[error("writing the difference to the authorization store: {0}")]
    Write(String),
    /// A query the changed row asks to be replayed could not be run or read.
    #[error("replaying a query the changed row requires: {0}")]
    Replay(String),
    /// The previous row image carries only its key, so the change stream refuses to serve.
    #[error("the previous row image carries only its key, so what it granted is not knowable")]
    IncompletePreviousImage,
    /// The model, the catalog or the row refuses the change the same way however often it is asked.
    #[error("the authorization store refuses the change for good: {0}")]
    Unanswerable(String),
}

impl crate::session::FailedAuthorization for UpkeepError {
    fn clears_by_itself(&self) -> bool {
        match self {
            Self::Write(_) | Self::Replay(_) => true,
            Self::Diff(_) | Self::IncompletePreviousImage | Self::Unanswerable(_) => false,
        }
    }
}

impl crate::session::FailedAuthorization for OpenFgaError {
    fn clears_by_itself(&self) -> bool {
        match self {
            Self::Rejected { .. }
            | Self::RowCannotBeNamed
            | Self::StatementNotAnswered { .. }
            | Self::SliceCannotBeNamed { .. }
            | Self::MissingRequiredParameters => false,
            // Transport, Incomplete and any variant this build does not know keep their retry.
            _ => true,
        }
    }
}

/// The upkeep error a store failure is, by whether it can clear.
fn store_failure(err: &OpenFgaError) -> UpkeepError {
    if crate::session::FailedAuthorization::clears_by_itself(err) {
        UpkeepError::Write(err.to_string())
    } else {
        UpkeepError::Unanswerable(err.to_string())
    }
}

/// A replay that could not run, which the session holds and asks again.
fn replay_failure(error: SetupError) -> UpkeepError {
    UpkeepError::Replay(match error {
        SetupError::Database(detail) | SetupError::Store(detail) => detail,
        other => other.to_string(),
    })
}

/// One authorization fact that moved, and who it concerned.
///
/// What the watcher hands the session layer: the tables whose read answer
/// depends on the fact, and who to tell. The fact itself does not travel,
/// because nothing downstream can do anything with it (R7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantMove {
    /// Tables whose read answer depends on the fact that moved.
    ///
    /// **Never the table the change arrived on.** R6's two-check form already
    /// takes that one row away from the callers who lost it, precisely, so
    /// resyncing there would replace a whole subscription over a change one
    /// delete covers (R7 decision 6).
    pub tables: Vec<String>,
    /// Who the fact concerned.
    pub holder: GrantHolder,
}

/// Bind every column of one key as `$1` through `$n`, refusing a type no
/// placeholder carries.
///
/// One key rather than several, so a composite key binds in
/// `BoundQuery::key_columns` order and a single-column key is the same code
/// path with one value.
///
/// Refusing rather than skipping: a query left unreplayed leaves the store
/// holding facts the change already invalidated, which is the failure the
/// whole path exists to remove.
fn bind_key<'a>(
    mut query: BoxedSqlQuery<'a, Pg, SqlQuery>,
    key: &[Value<Postgres>],
) -> Result<BoxedSqlQuery<'a, Pg, SqlQuery>, UpkeepError> {
    for value in key {
        query = match value {
            Value::Bool(value) => query.bind::<Bool, _>(*value),
            Value::Int(value) => query.bind::<BigInt, _>(*value),
            Value::Float(value) => query.bind::<Double, _>(*value),
            Value::String(value) => query.bind::<Text, _>(value.clone()),
            Value::Bytes(value) => query.bind::<Binary, _>(value.clone()),
            Value::Uuid(value) => query.bind::<diesel::sql_types::Uuid, _>(*value),
            other => {
                return Err(UpkeepError::Unanswerable(format!(
                    "a replayed query keys on a {:?}, which no placeholder here carries",
                    other.scalar_kind()
                )));
            }
        };
    }
    Ok(query)
}

/// Who a moved fact concerned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantHolder {
    /// One identity, spelled as the model names it, escaped by rls2fga's
    /// [`encode_part`] and with the model's type prefix taken off.
    Person(String),
    /// Everybody subscribed to the reached tables.
    ///
    /// What is left once the narrower readings are taken. A wildcard subject
    /// whose context names no key, and a subject naming another object whose
    /// own grants no fact in the same batch named. Wider than necessary never
    /// leaves a row on a device, and narrower silently does, so this is the
    /// reading every unresolved fact falls back to.
    Everybody,
    /// One subject that is not a person, spelled as the policy spells it and as
    /// a caller's own held key renders, which is a share key or an app
    /// installation.
    Subject(String),
}

/// Bring the authorization store level with one changed row, before that row
/// reaches anybody, and report what moved.
///
/// **The ordering is the point and it is upstream's, not a preference.** Until
/// the difference is written the store still holds the facts from before the
/// change, so a question about any row those facts reach is answered from a
/// world that has moved. Answering late costs a row delivered late. Answering
/// early hands a row to somebody whose access has already gone, and no later
/// correction takes it back.
///
/// Object-safe on purpose: the session layer is generic over its policy and
/// most policies keep no store, so this is a collaborator it may or may not
/// hold rather than a bound every test double has to satisfy.
pub trait StoreUpkeep: Send + Sync {
    /// Apply what `event` moved, and do not return until it is applied.
    ///
    /// The returned moves are what the session layer resyncs on. An empty
    /// vector means nothing about who can reach what changed outside the table
    /// the event arrived on.
    fn keep_current<'a>(
        &'a self,
        event: &'a subql::PgChangeEvent,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<GrantMove>, UpkeepError>> + Send + 'a>>;

    /// The tables whose read answer depends on a relation gated on the
    /// caller's own keys, the set a change of the caller's keys reaches.
    fn key_tables(&self) -> Arc<[String]>;
}

/// The upkeep behind [`FgaAuth`], over the same index it answers from.
struct FgaUpkeep<Id, Key, T> {
    generation: Arc<arc_swap::ArcSwap<FgaGeneration<Id, Key, T>>>,
}

struct FgaUpkeepData<Id, Key, T> {
    shapes: Arc<Shapes<ParserDB>>,
    /// Replays callers constructed without retained translation outputs.
    translator: Translator,
    /// Runs a replayed query as the deployment and never as a caller, since it
    /// asks what the database now states for everyone.
    facts: FactSource,
    delegate: OpenFgaPolicy<ParserDB, T, ModelSubject<Id, Key>, Postgres>,
    /// What each kind of fact reaches, walked once at startup.
    reach: Arc<GrantReach>,
    /// How the model spells a person, so a subject can be read back as the
    /// identity a live session carries.
    naming: Arc<SubjectNaming>,
    /// The tables whose read answer depends on a relation gated on the
    /// caller's own keys, walked once at startup and read per key change.
    key_tables: Arc<[String]>,
}

impl<Id, Key, T> StoreUpkeep for FgaUpkeep<Id, Key, T>
where
    Id: Display + Send + Sync,
    Key: CapabilityKey,
    T: GrpcService<Body> + Clone + Send + Sync + 'static,
    T::Error: Into<StdError>,
    T::ResponseBody: ResponseBody<Data = Bytes> + Send + 'static,
    <T::ResponseBody as ResponseBody>::Error: Into<StdError> + Send,
    T::Future: Send,
{
    fn keep_current<'a>(
        &'a self,
        event: &'a subql::PgChangeEvent,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<GrantMove>, UpkeepError>> + Send + 'a>> {
        let generation = self.generation.load_full();
        Box::pin(async move {
            let Some(upkeep) = generation.upkeep.as_ref() else {
                return Err(UpkeepError::Unanswerable(
                    "authorization generation has no upkeep".to_owned(),
                ));
            };
            let (diff, requeries) = match upkeep.shapes.diff(event) {
                Ok(moved) => moved,
                // A truncate names no row, so nothing single-row moved and
                // there is nothing here to apply. Everything else means the
                // difference is not knowable, which is not the same as empty.
                Err(StoreDiffError::NotARowEvent) => return Ok(Vec::new()),
                // The table stopped recording its previous image, so the difference
                // is not knowable and will never be knowable. It is terminal, and
                // the event cannot be held for a retry.
                Err(StoreDiffError::IncompletePreviousImage) => {
                    return Err(UpkeepError::IncompletePreviousImage);
                }
                Err(err) => return Err(UpkeepError::Diff(err.to_string())),
            };
            upkeep
                .delegate
                .apply(&diff)
                .await
                .map_err(|err| store_failure(&err))?;
            // The obligation the queries carry is discharged here, before
            // the event is delivered and before any replacement is read.
            // Until they have run the store still states what the change took
            // away, and in the allow direction that is a row handed to
            // somebody whose access has already gone.
            let replayed = upkeep
                .reconcile(requeries, generation.outputs.as_deref())
                .await?;
            // Read after the store is level, never before: a replacement
            // snapshot produced against the old facts would hand back exactly
            // the rows the change took away.
            let mut moves = upkeep.moved(event, &diff, &replayed.granted);
            moves.extend(replayed.moves);
            Ok(moves)
        })
    }

    fn key_tables(&self) -> Arc<[String]> {
        let generation = self.generation.load();
        generation
            .upkeep
            .as_ref()
            .map_or_else(|| Arc::from([]), |upkeep| Arc::clone(&upkeep.key_tables))
    }
}

/// What one event's replay pass moved, and the keys its facts named.
///
/// The keys travel beside the moves because a replayed fact and a row-settled
/// one can describe the same grant. A join table row produces a link fact the
/// changed row settles, whose subject is the share object and which names no
/// caller, while the gate fact that does name the key is decided by the replay.
/// Carrying the pair lets the link be read as the grant it belongs to instead
/// of as a move for everybody.
#[derive(Debug, Default)]
struct Replayed {
    /// What to announce, already narrowed to the holders the reports named.
    moves: Vec<GrantMove>,
    /// For each object a replayed fact granted through, the key it granted to.
    granted: BTreeMap<String, String>,
}

impl Replayed {
    /// Record the key each report's facts name, in both directions.
    ///
    /// A withdrawn fact carries the condition context the deleted tuple was
    /// stored with, so a grant taken away names its bearer as precisely as a
    /// grant given. Both halves are recorded because the link fact that needs
    /// the name travels in the difference while the gate fact that carries it
    /// travels here.
    fn note_keys(&mut self, naming: &SubjectNaming, reports: &[Reconciled]) {
        for report in reports {
            note_named_keys(naming, report.added.iter(), &mut self.granted);
            note_withdrawn_keys(naming, report.removed.iter(), &mut self.granted);
        }
    }
}

/// The key each fact in one batch grants to, keyed by the object the fact hangs
/// on.
///
/// Accumulated across a whole batch rather than per fact, because the fact that
/// names the key and the fact that needs it are two different facts about one
/// grant and arrive together.
fn note_named_keys<'a>(
    naming: &SubjectNaming,
    records: impl Iterator<Item = &'a Record>,
    out: &mut BTreeMap<String, String>,
) {
    for record in records {
        if let GrantHolder::Subject(key) = naming.holder(record) {
            out.insert(record.object.clone(), key);
        }
    }
}

/// The key each withdrawn fact in one batch named, keyed by the object it hung
/// on.
///
/// The deleted facts of one grant travel together, so a deleted link is read
/// through the deleted gate beside it.
fn note_withdrawn_keys<'a>(
    naming: &SubjectNaming,
    facts: impl Iterator<Item = &'a WithdrawnFact>,
    out: &mut BTreeMap<String, String>,
) {
    for fact in facts {
        if let GrantHolder::Subject(key) = naming.withdrawn_holder(fact) {
            out.insert(fact.object.clone(), key);
        }
    }
}

/// Who one withdrawn fact concerned, read against the keys its own batch named.
fn withdrawn_in_batch(
    naming: &SubjectNaming,
    fact: &WithdrawnFact,
    named: &BTreeMap<String, String>,
) -> GrantHolder {
    match naming.withdrawn_holder(fact) {
        GrantHolder::Everybody => named
            .get(fact.subject.as_str())
            .map_or(GrantHolder::Everybody, |key| {
                GrantHolder::Subject(key.clone())
            }),
        named_holder => named_holder,
    }
}

/// Who one fact concerned, read against the keys its own batch named.
///
/// A fact whose subject names a model object rather than a caller concerns
/// whoever that object's own grants name. When a gate fact in the same batch
/// named it, that is the key. When none did, the object's grants are not in
/// hand and the fact keeps its wide reading, which never leaves a row on a
/// device.
fn holder_in_batch(
    naming: &SubjectNaming,
    record: &Record,
    named: &BTreeMap<String, String>,
) -> GrantHolder {
    match naming.holder(record) {
        GrantHolder::Everybody => named
            .get(record.subject.as_str())
            .map_or(GrantHolder::Everybody, |key| {
                GrantHolder::Subject(key.clone())
            }),
        named_holder => named_holder,
    }
}

/// The moves a replay's reports ask for, over the tables it reaches.
///
/// Both halves of every report feed one map before any holder is read, because
/// one grant travels as two facts and either of them can be the one carrying
/// the key. A fact naming no key at all keeps its wide reading, which reaches
/// every subscriber and never leaves a row on a device.
fn moves_for(naming: &SubjectNaming, tables: &[String], reports: &[Reconciled]) -> Vec<GrantMove> {
    if tables.is_empty() {
        return Vec::new();
    }
    let mut named: BTreeMap<String, String> = BTreeMap::new();
    for report in reports {
        note_named_keys(naming, report.added.iter(), &mut named);
        note_withdrawn_keys(naming, report.removed.iter(), &mut named);
    }
    let mut holders: Vec<GrantHolder> = Vec::new();
    for report in reports {
        let reported = report
            .added
            .iter()
            .map(|record| holder_in_batch(naming, record, &named))
            .chain(
                report
                    .removed
                    .iter()
                    .map(|fact| withdrawn_in_batch(naming, fact, &named)),
            );
        for holder in reported {
            if !holders.contains(&holder) {
                holders.push(holder);
            }
        }
    }
    // Everybody reaches those sessions anyway, so a narrower holder beside it
    // would announce the same replacement twice.
    if holders.contains(&GrantHolder::Everybody) {
        holders.retain(|holder| *holder == GrantHolder::Everybody);
    }
    holders
        .into_iter()
        .map(|holder| GrantMove {
            tables: tables.to_vec(),
            holder,
        })
        .collect()
}

/// Runs one whole-shape member's SQL against the deployment's Postgres and
/// converts the result rows to [`Record`]s via the translation outputs.
struct ConnettoReplayer<'a> {
    pool: &'a Pool<AsyncPgConnection>,
    outputs: &'a rls2fga::translator::Outputs,
}

impl Replayer for ConnettoReplayer<'_> {
    type Error = SetupError;

    fn replay(
        &self,
        member: &Replay,
    ) -> impl Future<Output = Result<Vec<Record>, Self::Error>> + Send {
        use diesel_async::RunQueryDsl as _;
        let pool = self.pool;
        let outputs = self.outputs;
        let sql = member.sql().to_owned();
        let has_condition = member.condition().is_some();
        async move {
            let mut connection = pool
                .get()
                .await
                .map_err(|error| SetupError::Database(error.to_string()))?;
            let rows = if has_condition {
                TupleRows::Conditional(
                    sql_query(&sql)
                        .load::<WideRow>(&mut *connection)
                        .await
                        .map_err(live::query_error)?,
                )
            } else {
                TupleRows::Plain(
                    sql_query(&sql)
                        .load::<PlainRow>(&mut *connection)
                        .await
                        .map_err(live::query_error)?,
                )
            };
            let mut records = Vec::new();
            rows.read_into(outputs, &mut records)?;
            Ok(records)
        }
    }
}

impl<Id, Key, T> FgaUpkeepData<Id, Key, T> {
    /// Replay every query this difference asks for and reconcile the store
    /// against what came back, reporting what that may have moved.
    ///
    /// **The reconcile is the half `R49` found missing.** The replay used to
    /// hand its rows to `write_records`, which adds facts and removes none, so
    /// a share deleted from a join table stayed granted. `reconcile_records`
    /// reads back the slice the query declares it determines and deletes what
    /// the replay no longer states, which is what makes a two-table share
    /// withdrawable and therefore bootable at all (`R86`).
    ///
    /// **What it reports is what is announced.** Both halves name their bearer.
    /// An added fact is a record carrying the condition context that names the
    /// key it grants to, and a withdrawn fact carries the context the deleted
    /// tuple was stored with, so a grant given and a grant taken away each
    /// reach one session. `R86` D2 measures what a replayed change costs.
    ///
    /// # Errors
    ///
    /// [`UpkeepError::Replay`] when the query cannot be run or its rows cannot
    /// be read, and [`UpkeepError::Write`] when the reconcile is refused.
    async fn reconcile(
        &self,
        requeries: Requeries<'_, Postgres>,
        live_outputs: Option<&rls2fga::translator::Outputs>,
    ) -> Result<Replayed, UpkeepError>
    where
        Id: Display + Send + Sync,
        Key: CapabilityKey,
        T: GrpcService<Body> + Clone + Send + Sync + 'static,
        T::Error: Into<StdError>,
        T::ResponseBody: ResponseBody<Data = Bytes> + Send + 'static,
        <T::ResponseBody as ResponseBody>::Error: Into<StdError> + Send,
        T::Future: Send,
    {
        use diesel_async::RunQueryDsl as _;

        if requeries.is_empty() {
            return Ok(Replayed::default());
        }
        let translated;
        let outputs = if let Some(outputs) = live_outputs {
            outputs
        } else {
            translated = self
                .translator
                .translate(self.shapes.catalog())
                .map_err(|error| UpkeepError::Replay(error.to_string()))?
                .outputs_accepting_gaps();
            &translated
        };
        let pool = &self.facts.0;
        let mut conn = pool
            .get()
            .await
            .map_err(|err| UpkeepError::Replay(err.to_string()))?;
        let replayer = ConnettoReplayer { pool, outputs };
        let mut outcome = Replayed::default();
        for requery in requeries.as_slice() {
            match requery {
                subql::visibility::store::Requery::Keyed(k) => {
                    let query = bind_key(sql_query(k.query.sql()).into_boxed(), &k.key)?;
                    let rows = if k.query.condition().is_some() {
                        TupleRows::Conditional(
                            query
                                .load(&mut *conn)
                                .await
                                .map_err(|err| UpkeepError::Replay(err.to_string()))?,
                        )
                    } else {
                        TupleRows::Plain(
                            query
                                .load(&mut *conn)
                                .await
                                .map_err(|err| UpkeepError::Replay(err.to_string()))?,
                        )
                    };
                    let mut records = Vec::new();
                    rows.read_into(outputs, &mut records)
                        .map_err(replay_failure)?;
                    let report = self
                        .delegate
                        .reconcile_records(k, &records)
                        .await
                        .map_err(|err| store_failure(&err))?;
                    tracing::debug!(
                        added = report.added.len(),
                        removed = report.removed.len(),
                        "reconcile report"
                    );
                    outcome.note_keys(&self.naming, std::slice::from_ref(&report));
                    if !report.added.is_empty() || !report.removed.is_empty() {
                        outcome.moves.extend(self.reached_by_keyed(k, &report));
                    }
                }
                subql::visibility::store::Requery::Whole(m) => {
                    let reports = self
                        .delegate
                        .materialise(std::iter::once(*m), &replayer)
                        .await
                        // A query that cannot run is a replay failure, which an operator acts on differently.
                        .map_err(|err| match err {
                            subql::visibility::openfga::ReconcileError::Replay(inner) => {
                                replay_failure(inner)
                            }
                            subql::visibility::openfga::ReconcileError::Store(inner) => {
                                store_failure(&inner)
                            }
                            other => UpkeepError::Unanswerable(other.to_string()),
                        })?;
                    outcome.note_keys(&self.naming, &reports);
                    if reports
                        .iter()
                        .any(|r| !r.added.is_empty() || !r.removed.is_empty())
                    {
                        outcome.moves.extend(self.reached_by_whole(m, &reports));
                    }
                }
            }
        }
        Ok(outcome)
    }

    /// The tables a keyed replay's scope can have moved, announced to the
    /// holders the reconcile named.
    fn reached_by_keyed(
        &self,
        k: &KeyedRequery<'_, Postgres>,
        report: &Reconciled,
    ) -> Vec<GrantMove> {
        let mut tables: Vec<String> = match k.query.scope() {
            ReplayScope::Object {
                object_type,
                relations,
            } => relations
                .iter()
                .flat_map(|r| {
                    self.reach
                        .tables_for_type(object_type.as_str(), r.as_str())
                        .to_vec()
                })
                .collect(),
            ReplayScope::Subject {
                object_type,
                relation,
                ..
            } => self
                .reach
                .tables_for_type(object_type.as_str(), relation.as_str())
                .to_vec(),
        };
        tables.sort_unstable();
        tables.dedup();
        self.announce_to(&tables, std::slice::from_ref(report))
    }

    /// The tables a whole-shape reconcile can have moved, announced to the
    /// holders the reconcile named.
    fn reached_by_whole(&self, m: &Materialisation, reports: &[Reconciled]) -> Vec<GrantMove> {
        let mut tables: Vec<String> = m
            .region()
            .parts()
            .iter()
            .flat_map(|part| {
                self.reach
                    .tables_for_type(part.object_type(), part.relation().as_str())
                    .to_vec()
            })
            .collect();
        tables.sort_unstable();
        tables.dedup();
        self.announce_to(&tables, reports)
    }

    /// One move per distinct holder the reports name, over the tables a replay
    /// reaches.
    fn announce_to(&self, tables: &[String], reports: &[Reconciled]) -> Vec<GrantMove> {
        moves_for(&self.naming, tables, reports)
    }

    /// What this difference changed about who can reach what, outside the table
    /// the change arrived on.
    ///
    /// A grant given counts as much as a grant taken away: rows the caller may
    /// now see exist already and no row event will announce them, so only a
    /// replacement carries them.
    ///
    /// One grant can travel as two facts. A share row written as a join table
    /// row produces the gate fact, whose condition context names the key, and
    /// a link fact joining the shared row to that same share object. The link
    /// names no caller on its own, so it is read through the object a gate fact
    /// named, and the pair announces one move rather than a narrow one beside a
    /// wide one that undoes it. `replayed` carries the gate facts a re-run
    /// named, because a shape with a residual settles the link from the row and
    /// leaves the gate to the replay.
    fn moved(
        &self,
        event: &subql::PgChangeEvent,
        diff: &StoreDiff,
        replayed: &BTreeMap<String, String>,
    ) -> Vec<GrantMove> {
        use subql::backend::CdcEvent as _;

        let catalog = self.shapes.catalog();
        let arrived_on =
            subql::catalog_helpers::table_name::<Postgres, _>(catalog, event.table_id(catalog))
                .unwrap_or_default();
        let records = || diff.added.iter().chain(diff.removed.iter());
        let mut granted: BTreeMap<String, String> = replayed.clone();
        note_named_keys(&self.naming, records(), &mut granted);
        let mut moves: Vec<GrantMove> = Vec::new();
        for record in records() {
            let tables: Vec<String> = self
                .reach
                .tables_for(&record.object, record.relation.as_str())
                .iter()
                .filter(|table| **table != arrived_on)
                .cloned()
                .collect();
            if tables.is_empty() {
                continue;
            }
            let holder = holder_in_batch(&self.naming, record, &granted);
            let candidate = GrantMove { tables, holder };
            // Two records of one kind about one person say one thing, and a
            // shape emitting a record per element of a list column emits many.
            if !moves.contains(&candidate) {
                moves.push(candidate);
            }
        }
        moves
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::sync::Arc;

    use rls2fga::types::{
        ActionStatement, ColumnKind, Record, RelationName, RowCell, RowList, RowValues,
        records_from_row,
    };
    use subql::backend::{Postgres, Value};
    use subql::catalog_helpers;
    use subql::visibility::RowView;

    use super::{
        BTreeMap, Body, FactSource, FgaAuth, GrantHolder, GrantMove, GrantReach, GrpcService,
        ModelSubject, OpenFgaError, OpenFgaPolicy, OpenFgaServiceClient, ParserDB, Principal,
        ProtoModel, Reconciled, SubjectNaming, Translated, Translator, UpkeepError,
        VisibilityPolicy, WithdrawnFact,
    };

    /// The shape every connetto table carries: one permissive policy whose
    /// `USING` is the caller's identity or the keys the caller holds.
    ///
    /// Taken from the fixtures that already exist rather than invented, so this
    /// asserts about what deployments actually write:
    /// `connetto-server/tests/rls_write_filter.rs` and
    /// `connetto-test-harness/tests/capability_live.rs` both write it.
    const OWN_SHAPE: &str = "CREATE POLICY notes_p ON notes FOR ALL USING (\
        owner = current_setting('app.user_id', true) \
        OR owner = ANY(string_to_array(current_setting('app.subjects', true), ',')))";

    /// A policy that has to read another table, which one row never settles.
    const CROSS_TABLE: &str = "CREATE POLICY docs_p ON docs FOR SELECT USING (\
        EXISTS (SELECT 1 FROM memberships \
                WHERE memberships.team = docs.team \
                  AND memberships.member = current_setting('app.user_id', true)))";

    /// A request-only read gate on the bot list, the cap connetto puts on a
    /// synced table to bound what a bot reads.
    const BOT_LIST_CAP: &str = "CREATE POLICY notes_bot ON notes FOR SELECT USING (\
        'notes:read' = ANY(string_to_array(current_setting('app.bot_list', true), ',')) \
        OR '*' = ANY(string_to_array(current_setting('app.bot_list', true), ',')))";

    const SCHEMA: &str = "
        CREATE TABLE notes(id INTEGER PRIMARY KEY, owner TEXT);
        ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
        CREATE TABLE memberships(team INTEGER, member TEXT, PRIMARY KEY(team, member));
        CREATE TABLE docs(id INTEGER PRIMARY KEY, team INTEGER);
        ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
    ";

    fn translated(policies: &str) -> Translated {
        Translated::of::<String, crate::defaults::ConnettoDefaults>(
            connetto_translate::Documents::new(
                SCHEMA,
                policies,
                connetto_test_harness::FIXTURE_ROLES,
                connetto_test_harness::FIXTURE_READER,
            ),
            true,
        )
        .expect("every policy here is one rls2fga classifies")
    }

    /// **This is the phase's central claim, and it is the half that can be
    /// wrong in the expensive direction.** Decision 1 accepted a criterion of
    /// exactly zero round trips for connetto's own policy shape, and that rests
    /// entirely on the schema settling the relation. If this reads false, the
    /// counter test cannot assert zero and the criterion has to be restated
    /// again.
    ///
    /// Mutation-tested: dropping the `with_session_attributes` declaration in
    /// [`Translated::of`] makes it fail, which is the defect it guards, because
    /// a translator told nothing about `current_setting` refuses the held-key
    /// arm and the relation stops being decidable.
    #[test]
    fn connettos_own_policy_shape_is_answered_without_a_round_trip() {
        let shapes = translated(OWN_SHAPE).shapes();
        let notes = catalog_helpers::table_id::<Postgres, _>(shapes.catalog(), "notes")
            .expect("notes is in the catalog");
        assert!(
            shapes.answers_locally(notes, ActionStatement::Select),
            "the identity arm and the held-key arm are both read from the row, \
             so no watcher costs a round trip"
        );
    }

    /// The other half of the same criterion: a policy the row cannot settle is
    /// honestly delegated rather than answered cheaply and wrongly. Answering
    /// this one locally would be a wrong allow, which is the error class the
    /// whole phase exists to remove.
    #[test]
    fn a_policy_reading_another_table_is_not_answered_locally() {
        let shapes = translated(CROSS_TABLE).shapes();
        let docs = catalog_helpers::table_id::<Postgres, _>(shapes.catalog(), "docs")
            .expect("docs is in the catalog");
        assert!(
            !shapes.answers_locally(docs, ActionStatement::Select),
            "whether the caller is a member of the row's team is not in the row"
        );
    }

    /// The parameter a watcher answers to is read from the translation, never
    /// spelled twice. Getting it wrong is silent: a question missing a required
    /// parameter is refused by the server rather than answered, so the watcher
    /// is denied with nothing naming the cause.
    #[test]
    fn the_share_key_parameter_is_read_from_the_translation() {
        let naming = translated(OWN_SHAPE).naming();
        assert!(
            naming.asks_the_caller(),
            "the held-key arm is a grant the caller's own values complete, so the \
             translation must report a parameter for it"
        );
    }

    /// The bot-list cap is a declared set attribute the caller's own values
    /// state, so the translation reports a parameter for it and the watcher
    /// answers it, the same as the held-key arm.
    #[test]
    fn the_bot_list_parameter_is_read_from_the_translation() {
        let naming = translated(BOT_LIST_CAP).naming();
        assert!(
            naming.asks_the_caller(),
            "the bot-list cap is a declared set attribute the caller's own \
             values state, so the translation must report a parameter for it"
        );
    }

    /// One row image, read the way the session names its tables.
    struct SessionOrderRow {
        table: subql::TableId,
        owner: &'static str,
    }

    impl RowView for SessionOrderRow {
        type Backend = Postgres;

        fn table_id(&self) -> subql::TableId {
            self.table
        }

        fn value_at(&self, col: subql::ColumnId) -> Result<Value<Postgres>, subql::ValueError> {
            match col {
                0 => Ok(Value::Int(1)),
                1 => Ok(Value::String(self.owner.to_owned())),
                _ => Ok(Value::Missing),
            }
        }

        fn list_at(
            &self,
            _column: subql::ColumnId,
        ) -> Result<subql::backend::ArrayCell<Postgres>, subql::ValueError> {
            Ok(subql::backend::ArrayCell::Missing)
        }
    }

    /// A transport that never answers, so a question that reaches it gets no
    /// answer inside the deadline and the test around it fails.
    #[derive(Clone, Copy)]
    struct Never;

    impl GrpcService<Body> for Never {
        type ResponseBody = openfga_client::tonic::body::Body;
        type Error = std::io::Error;
        type Future = std::pin::Pin<
            Box<
                dyn Future<
                        Output = Result<
                            openfga_client::tonic::codegen::http::Response<Self::ResponseBody>,
                            Self::Error,
                        >,
                    > + Send,
            >,
        >;

        fn poll_ready(
            &mut self,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn call(
            &mut self,
            _request: openfga_client::tonic::codegen::http::Request<Body>,
        ) -> Self::Future {
            Box::pin(std::future::pending())
        }
    }

    /// The caller one identity grant would produce.
    fn caller_alice() -> Principal {
        alice_listing(None)
    }

    /// Alice's identity, carrying `bot_list` as a bot's session does.
    fn alice_listing(bot_list: Option<connetto_core::bots::BotList>) -> Principal {
        identified("alice", bot_list)
    }

    /// The caller signed in as `user`, carrying `bot_list` as a bot's session does.
    fn identified(user: &str, bot_list: Option<connetto_core::bots::BotList>) -> Principal {
        use connetto_core::SessionId;
        use connetto_core::auth::{AuthContext, Subject, VerifiedSession};

        let handle = SessionId::from_token_hash(user);
        let mut principal = Principal::unidentified(handle);
        principal
            .accept(Subject::Identity(VerifiedSession {
                context: AuthContext::new(user),
                session_id: handle,
                bot_list,
            }))
            .expect("one identity");
        principal
    }

    /// A caller sees its own row whatever characters its id holds, and a
    /// caller with no login is not taken for the one whose id is `*`.
    #[tokio::test]
    async fn an_id_outside_the_plain_characters_still_owns_its_row() {
        use connetto_core::SessionId;
        use subql::visibility::Verdict;

        let translated = translated(OWN_SHAPE);
        let model = installed(&translated);
        let naming = translated.naming();
        let (shapes, _translator, _reach) = translated.into_parts();
        let delegate = OpenFgaPolicy::new(
            Arc::clone(&shapes),
            OpenFgaServiceClient::new(Never),
            "store",
            &model,
        )
        .expect("the policy index is usable");
        let auth: FgaAuth<String, String, Never> = FgaAuth::new(shapes, delegate, naming);
        let notes = catalog_helpers::table_id::<Postgres, _>(
            auth.generation.load().inner.shapes().catalog(),
            "notes",
        )
        .expect("notes is in the catalog");
        let nobody = Arc::new(Principal::unidentified(SessionId::from_token_hash(
            "nobody",
        )));
        for owner in ["a+b@example.com", "o'neil", "*"] {
            let row = SessionOrderRow {
                table: notes,
                owner,
            };
            let watchers = [Arc::new(identified(owner, None)), Arc::clone(&nobody)];
            let mut verdicts = [Verdict::Deny, Verdict::Deny];
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                auth.may_see(&row, &watchers, &mut verdicts),
            )
            .await
            .expect("the row is answered locally")
            .expect("the question succeeds");
            assert_eq!(
                verdicts,
                [Verdict::Allow, Verdict::Deny],
                "{owner} reads its own row, and a caller with no login does not"
            );
        }
    }

    /// The cap admits a bot by any one entry of its list, as `string_to_array` splits it.
    #[tokio::test]
    async fn the_cap_reads_each_entry_of_a_bots_list() {
        use connetto_core::bots::{BotList, Verb};
        use subql::visibility::Verdict;

        let translated = translated(&format!(
            "{OWN_SHAPE}; CREATE POLICY notes_cap_read ON notes AS RESTRICTIVE FOR SELECT USING (\
             'notes:read' = ANY(string_to_array(current_setting('app.bot_list', true), ',')) \
             OR '*' = ANY(string_to_array(current_setting('app.bot_list', true), ',')))"
        ));
        let model = installed(&translated);
        let naming = translated.naming();
        let (shapes, _translator, _reach) = translated.into_parts();
        let delegate = OpenFgaPolicy::new(
            Arc::clone(&shapes),
            OpenFgaServiceClient::new(Never),
            "store",
            &model,
        )
        .expect("the policy index is usable");
        let auth: FgaAuth<String, String, Never> = FgaAuth::new(shapes, delegate, naming);
        let notes = catalog_helpers::table_id::<Postgres, _>(
            auth.generation.load().inner.shapes().catalog(),
            "notes",
        )
        .expect("notes is in the catalog");
        let row = SessionOrderRow {
            table: notes,
            owner: "alice",
        };
        for (entries, expected) in [
            (vec![Verb::Read, Verb::Insert], Verdict::Allow),
            (vec![Verb::Insert], Verdict::Deny),
        ] {
            let list = BotList::new(entries.iter().map(|verb| ("notes".to_owned(), *verb)));
            let watchers = [Arc::new(alice_listing(Some(list)))];
            let mut verdicts = [Verdict::Deny];
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                auth.may_see(&row, &watchers, &mut verdicts),
            )
            .await
            .expect("the gate is answered locally")
            .expect("the question succeeds");
            assert_eq!(verdicts, [expected], "a bot listing {entries:?} on notes");
        }
    }

    /// The executor over a transport that never answers.
    fn delegate_never() -> subql::visibility::openfga::OpenFgaPolicy<
        ParserDB,
        Never,
        ModelSubject<String, String>,
        Postgres,
    > {
        let translated = translated(OWN_SHAPE);
        let model = installed(&translated);
        let (shapes, _translator, _reach) = translated.into_parts();
        OpenFgaPolicy::new(shapes, OpenFgaServiceClient::new(Never), "store", &model)
            .expect("the index is usable")
    }

    /// The translation's description as the service would hold it, under a
    /// made-up id.
    fn installed(translated: &Translated) -> ProtoModel {
        ProtoModel {
            id: "model".to_owned(),
            ..translated.described().expect("the description converts")
        }
    }

    #[tokio::test]
    async fn authorization_question_keeps_its_generation_across_replacement() {
        use subql::visibility::Verdict;

        let executor = |policy| {
            let translated = translated(policy);
            let model = installed(&translated);
            let naming = translated.naming();
            let (shapes, translator, _reach) = translated.into_parts();
            let outputs = Arc::new(
                translator
                    .translate(shapes.catalog())
                    .expect("the policy translates")
                    .outputs_accepting_gaps(),
            );
            let delegate = OpenFgaPolicy::new(
                Arc::clone(&shapes),
                OpenFgaServiceClient::new(Never),
                "store",
                &model,
            )
            .expect("the policy index is usable");
            FgaAuth::new(shapes, delegate, naming).with_outputs(&outputs)
        };
        let auth: FgaAuth<String, String, Never> = executor(OWN_SHAPE);
        let generation = auth.generation.load_full();
        let notes =
            catalog_helpers::table_id::<Postgres, _>(generation.inner.shapes().catalog(), "notes")
                .expect("notes is in the catalog");
        let row = SessionOrderRow {
            table: notes,
            owner: "alice",
        };
        let watchers = [Arc::new(caller_alice())];
        let mut verdicts = [Verdict::Deny];
        let question = auth.may_see(&row, &watchers, &mut verdicts);
        let replacement = executor("CREATE POLICY notes_p ON notes FOR ALL USING (false)");
        let replacement_generation = replacement.generation.load_full();
        let replacement_outputs = Arc::clone(
            replacement_generation
                .outputs
                .as_ref()
                .expect("live outputs are attached"),
        );
        auth.replace_from(&replacement);
        tokio::time::timeout(std::time::Duration::from_secs(1), question)
            .await
            .expect("the old question is local")
            .expect("the question succeeds");
        assert_eq!(verdicts, [Verdict::Allow]);
        verdicts = [Verdict::Deny];
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            auth.may_see(&row, &watchers, &mut verdicts),
        )
        .await
        .expect("the new question is local")
        .expect("the question succeeds");
        assert_eq!(verdicts, [Verdict::Deny]);
        assert!(Arc::ptr_eq(
            auth.generation
                .load()
                .outputs
                .as_ref()
                .expect("outputs survive replacement"),
            &replacement_outputs,
        ));
    }

    /// A row named by the engine's table order, the registry tables included, must be
    /// judged, not refused as unnameable. The transport never answers, so a question
    /// that reaches it fails the deadline.
    #[tokio::test]
    async fn a_row_named_in_the_engine_order_is_judged_not_refused() {
        use subql::visibility::Verdict;

        let translated = translated(OWN_SHAPE);
        let naming = translated.naming();
        let (shapes, _translator, _reach) = translated.into_parts();
        let auth: FgaAuth<String, String, Never> = FgaAuth::new(shapes, delegate_never(), naming);
        // The naming the row is judged against was built through `of`, which
        // appends the bookkeeping tables, so the engine catalog must carry
        // them too or its table numbering will not line up with the naming.
        let engine = crate::schema::engine_ddl::<crate::defaults::ConnettoDefaults>(SCHEMA, true);
        let session = subql::ParserDB::parse::<sqlparser::dialect::PostgreSqlDialect>(&engine)
            .expect("the engine catalog parses");
        let notes = catalog_helpers::table_id::<Postgres, _>(&session, "notes")
            .expect("notes is in the session catalog");
        let row = SessionOrderRow {
            table: notes,
            owner: "alice",
        };
        let watcher = Arc::new(caller_alice());
        let mut verdicts = vec![Verdict::Deny];
        let answered = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            auth.may_see(&row, &[watcher], &mut verdicts),
        )
        .await
        .expect("the row is judged without a round trip");
        answered.expect("a named row is judged, not refused");
        assert_eq!(
            verdicts[0],
            Verdict::Allow,
            "a row the owner wrote is visible to the owner"
        );
    }

    /// One row of the share table, read the way the change path reads a row
    /// image.
    struct ShareRow {
        paper_id: &'static str,
        viewer: &'static str,
    }

    impl RowValues for ShareRow {
        fn cell(&self, column: &str, kind: ColumnKind) -> RowCell<'_> {
            match (column, kind) {
                ("paper_id", ColumnKind::Integer) => RowCell::Integer(Cow::Borrowed(self.paper_id)),
                ("viewer", ColumnKind::Text) => RowCell::Text(Cow::Borrowed(self.viewer)),
                _ => RowCell::Absent,
            }
        }

        fn list(&self, _column: &str, _kind: ColumnKind) -> RowList<'_> {
            RowList::Absent
        }

        fn json_text(&self, _column: &str, _path: &[String]) -> RowCell<'_> {
            RowCell::Absent
        }
    }

    /// The naming and the share grant one share row implies, produced through
    /// the translation rather than written out here.
    ///
    /// A share row renders several tuples at once: the per-row link to the
    /// table's request gate, the public flag, the paper's link to the share
    /// object, and the grant itself. Only the grant carries the grantee, and
    /// only under the relation the translation reported as gated on the
    /// caller's keys, so selecting it by that report rather than by position
    /// or name is what keeps this asserting about the tuples a deployment
    /// really writes.
    fn share_records(viewer: &'static str) -> (Arc<SubjectNaming>, Vec<Record>) {
        let translated = Translated::of::<String, crate::defaults::ConnettoDefaults>(
            connetto_translate::Documents::new(
                SHARE_SCHEMA,
                SHARE_POLICY,
                connetto_test_harness::FIXTURE_ROLES,
                connetto_test_harness::FIXTURE_READER,
            ),
            true,
        )
        .expect("the share shape settles from one row");
        let naming = translated.naming();
        let row = ShareRow {
            paper_id: "1",
            viewer,
        };
        let mut records = Vec::new();
        for query in &translated.tuples {
            let Some(description) = query.description.as_ref() else {
                continue;
            };
            let Some(table) = description.row_table() else {
                continue;
            };
            if table.name() != "paper_shares" {
                continue;
            }
            for record in
                records_from_row(description, &row).expect("a share row renders its own records")
            {
                if naming.gated_keys.contains_key(record.relation.as_str()) {
                    records.push(record);
                }
            }
        }
        (naming, records)
    }

    /// **The narrowing's first half.** A share row names the one subject it
    /// grants to, and the rendered tuple carries that subject in its condition
    /// context rather than in its subject column.
    ///
    /// Reading it is what lets a withdrawal reach the bearer alone. Announcing
    /// such a move to everybody costs one whole snapshot per unconcerned
    /// subscriber, which is the dominant cost of a feature whose grants change
    /// often.
    #[test]
    fn a_conditional_share_record_names_the_key_it_grants_to() {
        let (naming, records) = share_records("key:shared-with-me");
        let record = records
            .first()
            .expect("one share row grants over one paper");
        assert_eq!(
            naming.holder(record),
            GrantHolder::Subject("key:shared-with-me".to_owned()),
            "the key the row grants to is on the record, so the move it \
             produces names that key and nobody else"
        );
    }

    /// A record whose relation gates on nothing the caller supplies keeps its
    /// wide reading, whatever its context carries.
    ///
    /// This is the arm that must not be narrowed by a name that merely looks
    /// right. A residual condition can carry a parameter spelled like another
    /// policy's grantee column, and reading that as a grantee would leave the
    /// row on a device whose access has gone.
    #[test]
    fn a_context_on_an_ungated_relation_narrows_nothing() {
        let (naming, records) = share_records("key:shared-with-me");
        let mut elsewhere = records
            .into_iter()
            .next()
            .expect("one share row grants over one paper");
        elsewhere.relation = RelationName::canonicalized("some_other_relation");
        assert_eq!(
            naming.holder(&elsewhere),
            GrantHolder::Everybody,
            "only the relation the translation reported as gated on the \
             caller's keys carries a grantee in its context"
        );
    }

    /// **One grant travels as two facts, and the pair announces one move.** The
    /// gate fact carries the key. The link fact joining the shared row to the
    /// share object names that object and no caller, so it is read through the
    /// gate fact beside it.
    ///
    /// Without this the narrow move is announced beside a wide one, and the
    /// wide one reaches every subscriber anyway, so the narrowing buys nothing.
    #[test]
    fn a_link_fact_is_read_through_the_gate_fact_beside_it() {
        let (naming, records) = share_records("key:shared-with-me");
        let gate = records
            .first()
            .expect("one share row grants over one paper")
            .clone();
        let link = Record {
            object: "papers:1".to_owned(),
            relation: RelationName::canonicalized("paper_shares_share"),
            subject: gate.object.clone(),
            context: None,
        };
        let mut named = BTreeMap::new();
        super::note_named_keys(&naming, [&gate, &link].into_iter(), &mut named);
        assert_eq!(
            super::holder_in_batch(&naming, &link, &named),
            GrantHolder::Subject("key:shared-with-me".to_owned()),
            "the link hangs off the object the gate fact named, so it concerns \
             that object's bearer"
        );
    }

    /// **The conservative half, which is the one that must never narrow by
    /// accident.** A link fact whose object no gate fact in the batch named
    /// keeps its wide reading.
    ///
    /// Its object's own grants are not in hand, so guessing a bearer here would
    /// leave the row on every other device whose access moved.
    #[test]
    fn a_link_fact_no_gate_fact_named_stays_wide() {
        let (naming, records) = share_records("key:shared-with-me");
        let gate = records
            .first()
            .expect("one share row grants over one paper")
            .clone();
        let orphan = Record {
            object: "papers:1".to_owned(),
            relation: RelationName::canonicalized("paper_shares_share"),
            subject: "paper_shares_share:7|~unnamed".to_owned(),
            context: None,
        };
        let mut named = BTreeMap::new();
        super::note_named_keys(&naming, [&gate, &orphan].into_iter(), &mut named);
        assert_eq!(
            super::holder_in_batch(&naming, &orphan, &named),
            GrantHolder::Everybody,
            "no fact in this batch says who that object grants to, so the move \
             stays as wide as connetto's knowledge of it"
        );
    }

    /// **A withdrawal names its bearer even when both of its facts were
    /// deleted.** A reconcile can remove the gate fact and the link fact
    /// together, and the link names only the share object, so it has to be read
    /// through the gate fact beside it exactly as an added pair is.
    ///
    /// Getting this wrong is invisible in the narrow direction. The wide link
    /// swallows the narrow gate when the two are collapsed, and every
    /// subscriber replaces its rows over one bearer's withdrawal.
    #[test]
    fn a_withdrawn_link_is_read_through_the_withdrawn_gate_beside_it() {
        let (naming, records) = share_records("key:shared-with-me");
        let gate_record = records
            .first()
            .expect("one share row grants over one paper");
        let gate = WithdrawnFact {
            subject: gate_record.subject.clone(),
            relation: gate_record.relation.as_str().to_owned(),
            object: gate_record.object.clone(),
            context: gate_record.context.clone(),
        };
        let link = WithdrawnFact {
            subject: gate.object.clone(),
            relation: "paper_shares_share".to_owned(),
            object: "papers:1".to_owned(),
            context: None,
        };
        let mut named = BTreeMap::new();
        super::note_withdrawn_keys(&naming, [&gate, &link].into_iter(), &mut named);
        assert_eq!(
            super::withdrawn_in_batch(&naming, &link, &named),
            GrantHolder::Subject("key:shared-with-me".to_owned()),
            "the deleted link hangs off the object the deleted gate named, so \
             the pair concerns that bearer and nobody else"
        );
    }

    /// **The announcement itself, not the helpers under it.** A reconcile that
    /// deletes both facts of one grant announces one move, naming the bearer.
    ///
    /// The helper tests above pass even when the announcement reads only its
    /// added half, because nothing calls them on that path. This is the
    /// assertion that fails if the two halves stop feeding one map, which is
    /// the shape the wide announcement came back as.
    #[test]
    fn a_reconcile_deleting_both_facts_announces_one_narrow_move() {
        let (naming, records) = share_records("key:shared-with-me");
        let gate_record = records
            .first()
            .expect("one share row grants over one paper");
        let gate = WithdrawnFact {
            subject: gate_record.subject.clone(),
            relation: gate_record.relation.as_str().to_owned(),
            object: gate_record.object.clone(),
            context: gate_record.context.clone(),
        };
        let link = WithdrawnFact {
            subject: gate.object.clone(),
            relation: "paper_shares_share".to_owned(),
            object: "papers:1".to_owned(),
            context: None,
        };
        let report = Reconciled {
            added: Vec::new(),
            removed: vec![gate, link],
        };
        let tables = vec!["papers".to_owned()];
        assert_eq!(
            super::moves_for(&naming, &tables, std::slice::from_ref(&report)),
            vec![GrantMove {
                tables,
                holder: GrantHolder::Subject("key:shared-with-me".to_owned()),
            }],
            "one grant deleted as two facts is one move for its bearer, and \
             an Everybody beside it would reach every subscriber anyway"
        );
    }

    /// A wildcard with nothing narrowing it grants everybody, and that is the
    /// one case left for [`GrantHolder::Everybody`].
    #[test]
    fn an_unconditional_wildcard_still_concerns_everybody() {
        let naming = translated(OWN_SHAPE).naming();
        assert_eq!(
            naming.holder(&Record {
                object: "items:1".to_owned(),
                relation: RelationName::canonicalized("viewer"),
                subject: "user:*".to_owned(),
                context: None,
            }),
            GrantHolder::Everybody,
            "nothing narrows a wildcard carrying no context, so every \
             subscriber of the reached tables is concerned"
        );
    }

    /// An identity subject is still read as the person it names.
    #[test]
    fn an_identity_subject_is_read_as_that_person() {
        let naming = translated(OWN_SHAPE).naming();
        assert_eq!(
            naming.holder(&Record {
                object: "items:1".to_owned(),
                relation: RelationName::canonicalized("viewer"),
                subject: "user:alice".to_owned(),
                context: None,
            }),
            GrantHolder::Person("alice".to_owned()),
            "a person's own grant concerns that person"
        );
    }

    /// A table the deployment put no policy on at all.
    ///
    /// Postgres shows every row of it to everybody, so the model has to agree.
    /// Disagreeing here is the vanish direction: the snapshot shows the row and
    /// the change path withholds it, which is the failure the startup refusal
    /// exists to prevent and which no error would announce.
    ///
    /// **This is the shape the browser demo's own table has**, and it took both
    /// upstreams to answer. `rls2fga` reports such a table positively, and
    /// `subql` gained the builder that can be told, since the answer is keyed
    /// by the type the model gives a table and a table no policy reaches gets
    /// none.
    #[test]
    fn a_table_with_no_policy_at_all_grants_everybody_without_a_round_trip() {
        let shapes = Translated::of::<String, crate::defaults::ConnettoDefaults>(
            connetto_translate::Documents::new(
                "CREATE TABLE orders (id INT PRIMARY KEY, quantity BIGINT NOT NULL);",
                "",
                connetto_test_harness::FIXTURE_ROLES,
                connetto_test_harness::FIXTURE_READER,
            ),
            true,
        )
        .expect("a schema with no policy has nothing to refuse")
        .shapes();
        let orders = catalog_helpers::table_id::<Postgres, _>(shapes.catalog(), "orders")
            .expect("orders is in the catalog");
        assert!(
            shapes.answers_locally(orders, ActionStatement::Select),
            "row-level security is off, so the database restricts nothing and \
             there is nothing to ask anybody"
        );
    }

    /// Step 6's refusal, which is absolute rather than degrading per table.
    /// The function exists, so PostgreSQL accepts the policy, but its
    /// PL/pgSQL body is opaque to rls2fga.
    #[test]
    fn a_policy_with_no_translation_refuses_startup() {
        let refused = Translated::of::<String, crate::defaults::ConnettoDefaults>(
            connetto_translate::Documents::new(
                SCHEMA,
                "CREATE FUNCTION mystery_function(who TEXT) RETURNS BOOLEAN LANGUAGE plpgsql \
                 AS $$ BEGIN RETURN who IS NOT NULL; END $$; \
                 CREATE POLICY notes_p ON notes FOR ALL USING (mystery_function(owner))",
                connetto_test_harness::FIXTURE_ROLES,
                connetto_test_harness::FIXTURE_READER,
            ),
            true,
        );
        assert!(
            matches!(refused, Err(super::SetupError::Untranslated(_))),
            "an expression rls2fga cannot read must stop the server rather than \
             quietly narrow what the change path delivers"
        );
    }

    /// A roles document that never creates the reader role the deployment
    /// names refuses startup, naming the role, since the model would
    /// otherwise describe requests no declared role runs.
    #[test]
    fn a_reader_role_the_roles_document_never_creates_refuses_startup() {
        let refused = Translated::of::<String, crate::defaults::ConnettoDefaults>(
            connetto_translate::Documents::new(
                "CREATE TABLE notes (id INT PRIMARY KEY, owner TEXT);",
                "",
                "CREATE ROLE someone_else LOGIN;",
                "app_reader",
            ),
            true,
        )
        .err()
        .expect("an undeclared reader role refuses");
        assert!(
            refused.to_string().contains("app_reader"),
            "the refusal names the role: {refused}"
        );
    }

    /// A share key bound to the identity's own setting refuses startup, in the
    /// model's translation and in the reverse translation of client queries.
    #[test]
    fn a_share_key_on_the_identity_setting_refuses_startup() {
        #[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
        struct OnIdentity(String);
        impl core::fmt::Display for OnIdentity {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(&self.0)
            }
        }
        impl connetto_core::auth::CapabilityKey for OnIdentity {
            const SETTING: &'static str = connetto_core::auth::DEFAULT_USER_SETTING;
        }

        let refused = Translated::of::<OnIdentity, crate::defaults::ConnettoDefaults>(
            connetto_translate::Documents::new(
                "CREATE TABLE notes (id INT PRIMARY KEY, owner TEXT);",
                "",
                connetto_test_harness::FIXTURE_ROLES,
                connetto_test_harness::FIXTURE_READER,
            ),
            true,
        );
        assert!(matches!(refused, Err(super::SetupError::Catalog(_))));
        assert!(
            crate::CallerMappings::of::<OnIdentity>(
                "app_reader",
                connetto_core::KindRoles::defaults(),
                connetto_core::auth::UnsetSettings::ALWAYS_BOUND,
            )
            .is_err()
        );
    }

    /// A share written as a row of a join table, whose facts travel as a query
    /// to re-run.
    ///
    /// Row-level security stays off `paper_shares` on purpose: the guarded form
    /// is refused by the translator for a different reason, and the unguarded
    /// one is what reaches this refusal.
    const SHARE_SCHEMA: &str = "
        CREATE TABLE papers(id INTEGER PRIMARY KEY, owner TEXT);
        ALTER TABLE papers ENABLE ROW LEVEL SECURITY;
        CREATE TABLE paper_shares(paper_id INTEGER, viewer TEXT, PRIMARY KEY(paper_id, viewer));
    ";

    const SHARE_POLICY: &str = "CREATE POLICY papers_p ON papers FOR SELECT USING (\
        owner = current_setting('app.user_id', true) \
        OR EXISTS (SELECT 1 FROM paper_shares s WHERE s.paper_id = papers.id \
          AND s.viewer = ANY(string_to_array(current_setting('app.subjects', true), ','))))";

    /// R49's refusal narrowed, which is what its own message promised.
    ///
    /// Deleting the share row used to leave the grant in the store, so the
    /// change path kept delivering to a caller whose access had gone, and
    /// startup refused the shape rather than serve it. Upstream repaired it on
    /// 2026-08-19 (`rls2fga` PR #6 as `2003eff` reclassifies the shape as
    /// `FromRow`, `subql` PR #36 as `eebf774` reconciles a replay against the
    /// slice it determines), and `R63`'s pin move brought both, so the shape
    /// boots now.
    ///
    /// The guard itself stays and still refuses a residual rls2fga cannot
    /// settle from one row. What this pins is the narrowing: connetto no
    /// longer refuses a share written as a join-table row.
    ///
    /// **The withdrawal is proven upstream and not yet here.** connetto's own
    /// Docker-gated proof, that deleting the share row removes the grant from
    /// the store and the row from the client, belongs to `R49`'s follow-up
    /// phase along with the replay coverage its D4 deleted.
    #[test]
    fn a_share_written_as_a_join_table_row_boots_since_the_upstream_repair() {
        let translated = Translated::of::<String, crate::defaults::ConnettoDefaults>(
            connetto_translate::Documents::new(
                SHARE_SCHEMA,
                SHARE_POLICY,
                connetto_test_harness::FIXTURE_ROLES,
                connetto_test_harness::FIXTURE_READER,
            ),
            true,
        );
        assert!(
            translated.is_ok(),
            "the shape settles from one row since the repair, so nothing refuses it: {:?}",
            translated.err()
        );
    }

    /// A grant read out of a list column is decided from the row's own list, so
    /// the boot serves it, a row whose list names the caller shows to them, and
    /// the same row once its list drops the caller is withdrawn from them.
    #[tokio::test]
    async fn a_grant_read_from_a_list_column_follows_the_rows_list() {
        use subql::visibility::Verdict;

        const SCHEMA: &str = "
            CREATE TABLE papers(id INTEGER PRIMARY KEY, owner TEXT, viewers TEXT[]);
            ALTER TABLE papers ENABLE ROW LEVEL SECURITY;
        ";
        const POLICY: &str = "CREATE POLICY papers_p ON papers FOR SELECT USING (\
            current_setting('app.user_id', true) = ANY(viewers))";

        let translated = Translated::of::<String, crate::defaults::ConnettoDefaults>(
            connetto_translate::Documents::new(
                SCHEMA,
                POLICY,
                connetto_test_harness::FIXTURE_ROLES,
                connetto_test_harness::FIXTURE_READER,
            ),
            true,
        )
        .expect("a grant decided from the row's list boots");
        let model = installed(&translated);
        let naming = translated.naming();
        let outputs = translated.outputs_arc();
        let (shapes, _translator, _reach) = translated.into_parts();
        let delegate = OpenFgaPolicy::new(
            Arc::clone(&shapes),
            OpenFgaServiceClient::new(Never),
            "store",
            &model,
        )
        .expect("the policy index is usable");
        let auth: FgaAuth<String, String, Never> =
            FgaAuth::new(Arc::clone(&shapes), delegate, naming).with_outputs(&outputs);
        let papers = catalog_helpers::table_id::<Postgres, _>(shapes.catalog(), "papers")
            .expect("papers is in the catalog");
        let watchers = [Arc::new(caller_alice())];
        for (viewers, expected) in [
            (r#"["bob","alice"]"#, Verdict::Allow),
            (r#"["bob",null]"#, Verdict::Deny),
        ] {
            let row = [
                Value::Int(1),
                Value::String("bob".to_owned()),
                Value::String(viewers.to_owned()),
            ];
            let mut verdicts = [Verdict::Deny];
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                auth.may_see(
                    &crate::row_view::ValuesRow::new(shapes.catalog(), papers, &row),
                    &watchers,
                    &mut verdicts,
                ),
            )
            .await
            .expect("the row's list answers without the store")
            .expect("the question succeeds");
            assert_eq!(verdicts, [expected], "viewers {viewers}");
        }
    }

    /// A share carrying a residual predicate boots, because its replay has a
    /// slice to reconcile.
    #[test]
    fn a_share_with_a_residual_predicate_boots_since_the_reconcile() {
        const SCHEMA: &str = "
            CREATE TABLE papers(id INTEGER PRIMARY KEY, owner TEXT);
            ALTER TABLE papers ENABLE ROW LEVEL SECURITY;
            CREATE TABLE paper_shares(paper_id INTEGER, viewer TEXT, weight INT, \
                PRIMARY KEY(paper_id, viewer));
        ";
        const POLICY: &str = "CREATE POLICY papers_p ON papers FOR SELECT USING (\
            EXISTS (SELECT 1 FROM paper_shares s WHERE s.paper_id = papers.id \
              AND s.viewer = current_setting('app.user_id', true) \
              AND s.weight > (SELECT avg(weight) FROM paper_shares)))";

        let translated = Translated::of::<String, crate::defaults::ConnettoDefaults>(
            connetto_translate::Documents::new(
                SCHEMA,
                POLICY,
                connetto_test_harness::FIXTURE_ROLES,
                connetto_test_harness::FIXTURE_READER,
            ),
            true,
        );
        assert!(
            translated.is_ok(),
            "the replay declares the slice it determines, so the reconcile keeps it \
             current and the boot has nothing to refuse: {:?}",
            translated.err()
        );
    }

    /// A residual-predicate share policy (with an AVG subquery) creates a whole-shape
    /// materialisation region. The region carries the SQL that fills the grants on boot
    /// and that `reconcile_store` re-runs on an adopted boot to recover from a
    /// previous boot that failed before the materialise pass completed.
    #[test]
    fn a_share_with_a_residual_predicate_has_materialised_regions() {
        const SCHEMA: &str = "
            CREATE TABLE item (id INT PRIMARY KEY, owner TEXT NOT NULL);
            CREATE TABLE item_share (item_id INT NOT NULL, viewer TEXT NOT NULL, \
                weight INT NOT NULL, PRIMARY KEY (item_id, viewer));
            ALTER TABLE item ENABLE ROW LEVEL SECURITY;
        ";
        const POLICY: &str = "CREATE POLICY item_p ON item FOR SELECT USING (\
            EXISTS (SELECT 1 FROM item_share s WHERE s.item_id = item.id \
              AND s.viewer = current_setting('app.user_id', true) \
              AND s.weight > (SELECT avg(weight) FROM item_share)))";
        let translated = Translated::of::<String, crate::defaults::ConnettoDefaults>(
            connetto_translate::Documents::new(
                SCHEMA,
                POLICY,
                connetto_test_harness::FIXTURE_ROLES,
                connetto_test_harness::FIXTURE_READER,
            ),
            true,
        )
        .expect("translates");
        let mats = translated.shapes.materialisations();
        assert!(
            !mats.is_empty(),
            "a residual-predicate share must materialise its whole-shape region \
             so that reconcile_store fills it when the previous boot failed"
        );
        let item_id = catalog_helpers::table_id::<Postgres, _>(translated.shapes.catalog(), "item")
            .expect("item is in the catalog");
        let type_name = translated
            .shapes
            .naming(item_id)
            .expect("item is in the catalog and must have a naming entry")
            .type_name
            .as_str();
        for m in mats {
            for mem in m.members() {
                assert!(
                    mem.sql().contains(&format!("'{type_name}:'")),
                    "materialise SQL object prefix must match the type name auth checks use \
                     (`{type_name}:`); otherwise reconcile writes facts the check never finds: {}",
                    mem.sql()
                );
            }
        }
    }

    /// A table whose name is the one the identity type already answers to.
    ///
    /// The model would then hold two things under one type name, and a walk
    /// that follows the wrong one withdraws rows the snapshot showed, so this
    /// joins the other startup refusals rather than degrading per table.
    #[test]
    fn a_table_claiming_the_identity_type_name_refuses_startup() {
        const SCHEMA: &str = "
            CREATE TABLE \"user\"(id INTEGER PRIMARY KEY, owner TEXT);
            ALTER TABLE \"user\" ENABLE ROW LEVEL SECURITY;
        ";
        const POLICY: &str = "CREATE POLICY p ON \"user\" FOR SELECT USING (\
            owner = current_setting('app.user_id', true))";

        let Err(super::SetupError::Unplannable(detail)) =
            Translated::of::<String, crate::defaults::ConnettoDefaults>(
                connetto_translate::Documents::new(
                    SCHEMA,
                    POLICY,
                    connetto_test_harness::FIXTURE_ROLES,
                    connetto_test_harness::FIXTURE_READER,
                ),
                true,
            )
        else {
            panic!("two things under one type name must stop the boot");
        };
        assert!(
            detail.contains("user"),
            "the refusal names the table an operator has to rename: {detail}"
        );
    }

    /// **What a change of the caller's keys reaches.** One table here admits
    /// a relation the caller's own keys complete, and the other reads the
    /// identity alone, so the upkeep's key tables name the first and no
    /// other.
    ///
    /// The two tables spell different columns, so the two leaf relations
    /// keep different names, and the set names the gated one alone.
    #[tokio::test]
    async fn key_tables_names_the_tables_gated_on_the_callers_keys() {
        const SCHEMA: &str = "
            CREATE TABLE papers(id INTEGER PRIMARY KEY, owner TEXT);
            ALTER TABLE papers ENABLE ROW LEVEL SECURITY;
            CREATE TABLE journal(id INTEGER PRIMARY KEY, author TEXT);
            ALTER TABLE journal ENABLE ROW LEVEL SECURITY;
        ";
        const POLICIES: &str = "CREATE POLICY papers_p ON papers FOR SELECT USING (\
            owner = ANY(string_to_array(current_setting('app.subjects', true), ','))); \
            CREATE POLICY journal_p ON journal FOR SELECT USING (\
            author = current_setting('app.user_id', true))";
        let translated = |policies| {
            Translated::of::<String, crate::defaults::ConnettoDefaults>(
                connetto_translate::Documents::new(
                    SCHEMA,
                    policies,
                    connetto_test_harness::FIXTURE_ROLES,
                    connetto_test_harness::FIXTURE_READER,
                ),
                true,
            )
            .expect("every policy here is one rls2fga classifies")
        };

        let (auth, reach, translator) = unanswered(translated(POLICIES));
        let upkeep = auth.upkeep(reach, translator, unreachable_facts().await);
        assert_eq!(
            upkeep.key_tables().as_ref(),
            ["papers".to_owned()],
            "the papers arm is the one the caller's own keys complete, so a \
             change of the set reaches papers and no other table"
        );
        let previous = auth.generation.load_full();
        let previous_tables = upkeep.key_tables();
        let (replacement, reach, translator) = unanswered(translated(
            "CREATE POLICY journal_p ON journal FOR SELECT USING (author = ANY(string_to_array(current_setting('app.subjects', true), ',')))",
        ));
        let facts = previous
            .upkeep
            .as_ref()
            .expect("upkeep is installed")
            .facts
            .clone();
        let replacement_upkeep = replacement.upkeep(reach, translator, facts);
        let next = replacement.generation.load_full();
        auth.replace_from(&replacement);
        assert!(Arc::ptr_eq(&auth.generation.load_full(), &next));
        assert!(!Arc::ptr_eq(&previous, &next));
        assert_eq!(upkeep.key_tables().as_ref(), ["journal".to_owned()]);
        assert_eq!(replacement_upkeep.key_tables(), upkeep.key_tables());
        assert_eq!(previous_tables.as_ref(), ["papers".to_owned()]);
        assert_eq!(
            previous
                .upkeep
                .as_ref()
                .expect("previous upkeep remains")
                .key_tables
                .as_ref(),
            ["papers".to_owned()]
        );
    }

    /// An upkeep whose executor was replaced by one built without upkeep refuses
    /// every event for good and gates no table on the caller's keys.
    #[tokio::test]
    async fn an_upkeep_left_without_one_refuses_every_event() {
        let (auth, reach, translator) = unanswered(translated(OWN_SHAPE));
        let upkeep = auth.upkeep(reach, translator, unreachable_facts().await);
        let (bare, _, _) = unanswered(translated(OWN_SHAPE));
        auth.replace_from(&bare);
        assert!(upkeep.key_tables().is_empty());
        let mut data = pg_walstream::RowData::with_capacity(2);
        data.push(Arc::from("id"), pg_walstream::ColumnValue::text("1"));
        data.push(Arc::from("owner"), pg_walstream::ColumnValue::text("ada"));
        let change = pg_walstream::ChangeEvent::insert(
            "public",
            "notes",
            0,
            data,
            pg_walstream::Lsn::new(1),
        );
        let event = subql::PgChangeEvent::new(
            change,
            subql::PgCommitPosition::new(subql::PgLsn(1), subql::PgXid(1), 1),
        );
        assert!(matches!(
            upkeep.keep_current(&event).await,
            Err(UpkeepError::Unanswerable(_))
        ));
    }

    /// An executor over `translated` whose store never answers, beside the
    /// reach and translator its upkeep takes.
    fn unanswered(
        translated: Translated,
    ) -> (FgaAuth<String, String, Never>, Arc<GrantReach>, Translator) {
        let naming = translated.naming();
        let model = installed(&translated);
        let (shapes, translator, reach) = translated.into_parts();
        let delegate = OpenFgaPolicy::new(
            Arc::clone(&shapes),
            OpenFgaServiceClient::new(Never),
            "store",
            &model,
        )
        .expect("the index is usable");
        (FgaAuth::new(shapes, delegate, naming), reach, translator)
    }

    /// Facts read through a pool whose database nobody listens on.
    async fn unreachable_facts() -> FactSource {
        use diesel_async::AsyncPgConnection;
        use diesel_async::pooled_connection::AsyncDieselConnectionManager;
        use diesel_async::pooled_connection::bb8::Pool;

        let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(
            "postgres://nobody@127.0.0.1:9/none".to_owned(),
        );
        FactSource::owner(
            Pool::builder()
                .max_size(1)
                .build(manager)
                .await
                .expect("the pool builds even though it connects nowhere"),
        )
    }

    /// An unreachable store holds the event for a retry, a model refusal ends the stream.
    #[test]
    fn store_failure_classifies_a_store_failure_by_whether_it_clears() {
        let write = super::store_failure(&OpenFgaError::Transport {
            attempts: 3,
            message: "the connection was refused".to_owned(),
        });
        assert!(
            matches!(write, UpkeepError::Write(_)),
            "a connection that refuses is a write failure the session holds and retries: {write:?}"
        );

        let refused = super::store_failure(&OpenFgaError::RowCannotBeNamed);
        assert!(
            matches!(refused, UpkeepError::Unanswerable(_)),
            "a refusal the model fixes is unanswerable, so it ends the stream rather than retries: {refused:?}"
        );
    }

    /// A key cell no placeholder carries is refused for good, naming the cell kind.
    #[test]
    fn a_key_cell_no_placeholder_carries_is_unanswerable() {
        let Err(err) = super::bind_key(
            diesel::sql_query("SELECT 1").into_boxed(),
            &[Value::Jsonb(serde_json::json!({}))],
        ) else {
            panic!("a jsonb key cannot ride the replay");
        };
        match err {
            UpkeepError::Unanswerable(reason) => assert!(
                reason.contains("Jsonb"),
                "the refusal names the cell kind an operator has to rename: {reason}"
            ),
            other => panic!("the refusal is unanswerable, not {other:?}"),
        }
    }
}
