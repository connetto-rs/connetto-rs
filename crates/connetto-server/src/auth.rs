//! Swappable PostgreSQL authorization and caller context.

use std::fmt::Display;
use std::sync::Arc;

use connetto_core::auth::{CapabilityKey, KindRoles, Principal, UnsetSettings};
use connetto_core::messages::PauseCause;
use diesel_async::AsyncPgConnection;
use diesel_async::pooled_connection::bb8::Pool;
use sql_traits::prelude::DatabaseLike;
use subql::backend::Postgres;
use subql::rlsish::Request;
use subql::visibility::{
    PolicyReach, PostgresPolicy, PostgresPolicyError, Reader, RowView, RowWrite, Verdict,
    VisibilityPolicy,
};
use subql::{ColumnId, ParserDB, TableId};

use crate::capability::{BindingSettings, CallerBinding};
use crate::catalog_shapes::{ShownColumns, shown_columns};
use crate::rules::{LiveDatabase, Rules, SetupError};

/// The caller and columns a policy judges.
pub struct Watcher<Id, Key = String> {
    /// The authenticated identity and held capabilities.
    pub principal: Arc<Principal<Id, Key>>,
    /// The role and settings used for policy evaluation.
    pub request: Request,
    shown: Arc<ShownColumns>,
}

impl<Id, Key> Clone for Watcher<Id, Key> {
    fn clone(&self) -> Self {
        Self {
            principal: Arc::clone(&self.principal),
            request: self.request.clone(),
            shown: Arc::clone(&self.shown),
        }
    }
}

impl<Id, Key> Reader for Watcher<Id, Key> {
    fn request(&self) -> &Request {
        &self.request
    }

    fn columns_read(&self, table: TableId) -> Option<&[ColumnId]> {
        self.shown
            .get(&(self.principal.kind(), table))
            .map(AsRef::as_ref)
    }
}

/// Shared caller bindings and column grants.
#[derive(Clone, Default)]
pub struct WatcherContext {
    binding: BindingSettings,
    shown: Arc<ShownColumns>,
}

impl WatcherContext {
    /// Bind callers to their kind roles and shown columns.
    #[must_use]
    pub fn new(database: &impl DatabaseLike, kind_roles: KindRoles, unset: UnsetSettings) -> Self {
        Self {
            shown: Arc::new(shown_columns(database, &kind_roles)),
            binding: BindingSettings::default()
                .with_kind_roles(kind_roles)
                .with_unset(unset),
        }
    }

    /// State one caller for a policy question.
    #[must_use]
    pub fn watcher<Id: Display, Key: CapabilityKey>(
        &self,
        principal: Arc<Principal<Id, Key>>,
    ) -> Watcher<Id, Key> {
        let request = CallerBinding::of(&principal, &self.binding).request();
        Watcher {
            principal,
            request,
            shown: Arc::clone(&self.shown),
        }
    }
}

enum Generation<Id, Key> {
    Documents(PostgresPolicy<ParserDB, Watcher<Id, Key>>),
    Live(PostgresPolicy<LiveDatabase, Watcher<Id, Key>>),
}

/// Verdicts and reach published as one generation.
pub struct Authorization<Id, Key = String> {
    generation: Arc<arc_swap::ArcSwap<Generation<Id, Key>>>,
}

impl<Id, Key> Clone for Authorization<Id, Key> {
    fn clone(&self) -> Self {
        Self {
            generation: Arc::clone(&self.generation),
        }
    }
}

impl<Id, Key> Authorization<Id, Key> {
    /// Build a policy over the reader pool.
    ///
    /// # Errors
    /// Returns the policy's catalog or rule refusal.
    pub fn new(rules: &Rules, pool: Pool<AsyncPgConnection>) -> Result<Self, SetupError> {
        let generation = match rules.live_database() {
            Some(database) => Generation::Live(PostgresPolicy::following(
                rules.catalog_arc().as_ref(),
                database,
                rules.deployment().clone(),
                pool,
            )?),
            None => Generation::Documents(PostgresPolicy::new(
                rules.catalog_arc(),
                rules.deployment().clone(),
                pool,
            )?),
        };
        Ok(Self {
            generation: Arc::new(arc_swap::ArcSwap::from_pointee(generation)),
        })
    }

    pub(crate) fn replace_from(&self, replacement: &Self) {
        self.generation.store(replacement.generation.load_full());
    }
}

macro_rules! forward {
    ($generation:expr, $policy:ident => $expression:expr) => {
        match &*$generation {
            Generation::Documents($policy) => $expression,
            Generation::Live($policy) => $expression,
        }
    };
}

impl<Id: Send + Sync + 'static, Key: Send + Sync + 'static> VisibilityPolicy
    for Authorization<Id, Key>
{
    type Watcher = Watcher<Id, Key>;
    type Error = PostgresPolicyError;
    type Backend = Postgres;

    async fn may_see<R>(
        &self,
        row: &R,
        watchers: &[Self::Watcher],
        verdicts: &mut [Verdict],
    ) -> Result<(), Self::Error>
    where
        R: RowView<Backend = Postgres> + Sync + ?Sized,
    {
        let generation = self.generation.load_full();
        forward!(generation, policy => policy.may_see(row, watchers, verdicts).await)
    }

    async fn may_see_columns<R>(
        &self,
        row: &R,
        watchers: &[Self::Watcher],
        verdicts: &mut [Verdict],
    ) -> Result<(), Self::Error>
    where
        R: RowView<Backend = Postgres> + Sync + ?Sized,
    {
        let generation = self.generation.load_full();
        forward!(generation, policy => policy.may_see_columns(row, watchers, verdicts).await)
    }

    async fn may_write<R>(
        &self,
        write: RowWrite<'_, R>,
        watcher: &Self::Watcher,
    ) -> Result<Verdict, Self::Error>
    where
        R: RowView<Backend = Postgres> + Sync + ?Sized,
    {
        let generation = self.generation.load_full();
        forward!(generation, policy => policy.may_write(write, watcher).await)
    }
}

impl<Id: Send + Sync + 'static, Key: Send + Sync + 'static> PolicyReach for Authorization<Id, Key> {
    fn reaching(&self, table: TableId) -> Arc<[TableId]> {
        forward!(self.generation.load_full(), policy => policy.reaching(table))
    }

    fn read_by(&self, table: TableId) -> Arc<[TableId]> {
        forward!(self.generation.load_full(), policy => policy.read_by(table))
    }

    fn concerned<R>(
        &self,
        previous: Option<&R>,
        resulting: Option<&R>,
        reached: TableId,
        watchers: &[Self::Watcher],
        concerned: &mut [bool],
    ) -> Result<(), Self::Error>
    where
        R: RowView<Backend = Postgres> + ?Sized,
    {
        forward!(self.generation.load_full(), policy => policy.concerned(previous, resulting, reached, watchers, concerned))
    }

    fn policy_columns(&self, table: TableId, request: &Request) -> Option<Arc<[ColumnId]>> {
        forward!(self.generation.load_full(), policy => policy.policy_columns(table, request))
    }

    fn depending(&self, setting: &str, watcher: &Self::Watcher) -> Arc<[TableId]> {
        forward!(self.generation.load_full(), policy => policy.depending(setting, watcher))
    }
}

impl crate::session::FailedAuthorization for PostgresPolicyError {
    fn clears_by_itself(&self) -> bool {
        matches!(self, Self::Database(_))
    }

    fn pause_cause(&self) -> PauseCause {
        PauseCause::DatabaseUnreachable
    }
}
