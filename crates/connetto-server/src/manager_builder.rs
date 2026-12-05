//! The assembly path for a [`SessionManager`]. The required collaborators go
//! on `new`, the seams tests replace go on setters, and `build` returns the
//! manager.
//!
//! This module stays out of the public surface without the `test-seams`
//! feature. A production build has no public way to reach the builder, and
//! the crate-internal callers reach it through the lib's re-export.

use std::sync::Arc;

use connetto_core::auth::Principal;
use connetto_core::traits::{ContentTicketSigner, HandshakeAuthority};
use subql::ParserDB;
use subql::backend::Postgres;
use subql::visibility::VisibilityPolicy;

use crate::bots::schema::PgBotRegistry;
use crate::guard::RequestGuard;
use crate::materializer::{Materializer, ReadConnector, RuntimeWritableCatalog};
use crate::openfga::StoreUpkeep;
use crate::oplog::{InMemoryOplog, Oplog};
use crate::parity::SecondOpinion;
use crate::reexec::FailedRead;
use crate::schema::ConnettoSchema;
use crate::session::{FailedAuthorization, NoSigner, SessionConfig, SnapshotSource};
use crate::write_target::PgWriteTarget;

/// Assembles one [`SessionManager`](crate::session::SessionManager).
///
/// `new` takes the six collaborators a manager cannot run without, the
/// materializer, the snapshot source, the visibility policy, the handshake
/// authority, the manager's own re-execution connector, and the write
/// target. Everything a deployment tunes goes on a setter, and `build`
/// hands the value to the one internal assembly every construction shares.
///
/// The connector the manager reads re-executions through is its own value of
/// the materializer's connector type. The engine keeps the copy its read
/// mode took at materializer construction, so the two sides are the
/// deployment's to wire, a shared handle or two reads of one pool.
pub struct ManagerBuilder<Snap, Auth, D, C, O, S>
where
    Snap: SnapshotSource<D::Id>,
    Auth: VisibilityPolicy<Watcher = Arc<Principal<D::Id>>, Backend = Postgres>,
    D: ConnettoSchema,
    C: ReadConnector,
    C::Error: FailedRead,
    O: Oplog,
    S: ContentTicketSigner,
{
    materializer: Materializer<ParserDB, RuntimeWritableCatalog, C>,
    snapshot_source: Snap,
    auth: Auth,
    authority: Arc<dyn HandshakeAuthority<D::Id>>,
    connector: C,
    target: PgWriteTarget<D>,
    guard: Option<Arc<RequestGuard<D::Id>>>,
    session: Option<SessionConfig>,
    oplog: O,
    upkeep: Option<Arc<dyn StoreUpkeep>>,
    rules: Option<Arc<dyn crate::rules::RulesFollower>>,
    signer: S,
    withdrawal_source: Option<Snap>,
    second_opinion: Option<Arc<dyn SecondOpinion<D::Id, String>>>,
    bot_registry: Option<PgBotRegistry<D::Bots>>,
    push_store: Option<Arc<dyn crate::push::PushStore<D::Id>>>,
}

impl<Snap, Auth, D, C> ManagerBuilder<Snap, Auth, D, C, InMemoryOplog, NoSigner>
where
    Snap: SnapshotSource<D::Id>,
    Auth: VisibilityPolicy<Watcher = Arc<Principal<D::Id>>, Backend = Postgres>,
    D: ConnettoSchema,
    C: ReadConnector,
    C::Error: FailedRead,
{
    /// Assemble over the required collaborators, with a default in-memory
    /// oplog, the default counters, and the default per-session settings.
    #[must_use]
    pub fn new(
        materializer: Materializer<ParserDB, RuntimeWritableCatalog, C>,
        snapshot_source: Snap,
        auth: Auth,
        authority: Arc<dyn HandshakeAuthority<D::Id>>,
        connector: C,
        target: PgWriteTarget<D>,
    ) -> Self {
        Self {
            materializer,
            snapshot_source,
            auth,
            authority,
            connector,
            target,
            guard: None,
            session: None,
            oplog: InMemoryOplog::default(),
            upkeep: None,
            rules: None,
            signer: NoSigner,
            withdrawal_source: None,
            second_opinion: None,
            bot_registry: None,
            push_store: None,
        }
    }
}

impl<Snap, Auth, D, C, O, S> ManagerBuilder<Snap, Auth, D, C, O, S>
where
    Snap: SnapshotSource<D::Id>,
    Auth: VisibilityPolicy<Watcher = Arc<Principal<D::Id>>, Backend = Postgres>,
    D: ConnettoSchema,
    C: ReadConnector,
    C::Error: FailedRead,
    O: Oplog,
    S: ContentTicketSigner,
{
    /// The counters the server meters and tallies against.
    #[must_use]
    pub fn with_guard(mut self, guard: Arc<RequestGuard<D::Id>>) -> Self {
        self.guard = Some(guard);
        self
    }

    /// The per-session server configuration.
    #[must_use]
    pub fn with_session(mut self, session: SessionConfig) -> Self {
        self.session = Some(session);
        self
    }

    /// The bot registry that settles a `RegisterBot` on the owner pool (R91).
    ///
    /// Without one the manager fails closed, and every registration is refused
    /// without saying why.
    #[must_use]
    pub fn with_bot_registry(mut self, registry: PgBotRegistry<D::Bots>) -> Self {
        self.bot_registry = Some(registry);
        self
    }

    /// The push store that keeps bindings and foreground leases on the owner pool.
    ///
    /// The manager uses it only when its session configuration turns push on.
    #[must_use]
    pub fn with_push_store(mut self, store: Arc<dyn crate::push::PushStore<D::Id>>) -> Self {
        self.push_store = Some(store);
        self
    }

    /// The oplog the reconnect catchup reads from.
    #[must_use]
    pub fn with_oplog<NewO: Oplog>(self, oplog: NewO) -> ManagerBuilder<Snap, Auth, D, C, NewO, S> {
        let Self {
            materializer,
            snapshot_source,
            auth,
            authority,
            connector,
            target,
            guard,
            session,
            upkeep,
            rules,
            signer,
            withdrawal_source,
            second_opinion,
            bot_registry,
            push_store,
            ..
        } = self;
        ManagerBuilder {
            materializer,
            snapshot_source,
            auth,
            authority,
            connector,
            target,
            guard,
            session,
            oplog,
            upkeep,
            rules,
            signer,
            withdrawal_source,
            second_opinion,
            bot_registry,
            push_store,
        }
    }

    /// Brings the authorization store level with each changed row before that
    /// row reaches anybody.
    #[must_use]
    pub fn with_upkeep(mut self, upkeep: Arc<dyn StoreUpkeep>) -> Self {
        self.upkeep = Some(upkeep);
        self
    }

    /// Follow the deployment's live authorization rules.
    #[must_use]
    pub fn with_rules(mut self, rules: Arc<dyn crate::rules::RulesFollower>) -> Self {
        self.rules = Some(rules);
        self
    }

    /// The deployment's content ticket signer, called after a successful
    /// visibility check to mint a signed URL the caller may use at the file
    /// server.
    #[must_use]
    pub fn with_signer<NewS: ContentTicketSigner>(
        self,
        signer: NewS,
    ) -> ManagerBuilder<Snap, Auth, D, C, O, NewS> {
        let Self {
            materializer,
            snapshot_source,
            auth,
            authority,
            connector,
            target,
            guard,
            session,
            oplog,
            upkeep,
            rules,
            withdrawal_source,
            second_opinion,
            bot_registry,
            push_store,
            ..
        } = self;
        ManagerBuilder {
            materializer,
            snapshot_source,
            auth,
            authority,
            connector,
            target,
            guard,
            session,
            oplog,
            upkeep,
            rules,
            signer,
            withdrawal_source,
            second_opinion,
            bot_registry,
            push_store,
        }
    }

    /// Reads move-out withdrawals on the privileged pool, as the source the
    /// deployment reads them through.
    #[must_use]
    pub fn with_withdrawal_source(mut self, source: Snap) -> Self {
        self.withdrawal_source = Some(source);
        self
    }

    /// Asks a second executor about every current row alongside the one that
    /// delivers, so a divergence between them is counted and named.
    #[must_use]
    pub fn with_second_opinion(mut self, second: Arc<dyn SecondOpinion<D::Id, String>>) -> Self {
        self.second_opinion = Some(second);
        self
    }

    /// Build the manager.
    ///
    /// The extra bounds are the sunset watch's (R107), which spawns on the
    /// manager's weak handle and so needs the manager shareable across
    /// threads, and the session close path's, which the watch reaches.
    #[must_use]
    pub fn build(self) -> Arc<crate::session::ConnettoManager<Snap, Auth, D, C, O, S>>
    where
        Snap: 'static,
        Auth: 'static,
        Auth::Error: core::fmt::Display + FailedAuthorization,
        C: 'static,
        D::Id: core::fmt::Display + Clone + Send + Sync + 'static,
        O: 'static,
        S: 'static,
        crate::session::ConnettoManager<Snap, Auth, D, C, O, S>: Send + Sync,
    {
        let guard = self
            .guard
            .unwrap_or_else(|| Arc::new(RequestGuard::default()));
        let session = self.session.unwrap_or_default();
        crate::session::assemble_manager(
            self.materializer,
            self.snapshot_source,
            self.auth,
            self.authority,
            self.connector,
            self.oplog,
            self.target,
            guard,
            session,
            self.upkeep,
            self.rules,
            self.signer,
            self.withdrawal_source,
            self.second_opinion,
            self.bot_registry,
            self.push_store,
        )
    }
}
