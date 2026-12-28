//! Swappable PostgreSQL authorization and caller context.

use std::sync::Arc;

use connetto_core::auth::{CapabilityKey, KindRoles, Principal, UnsetSettings};
use connetto_core::messages::PauseCause;
use diesel_async::AsyncPgConnection;
use diesel_async::pooled_connection::bb8::Pool;
use subql::backend::Pg18;
use subql::rlsish::Request;
use subql::visibility::{
    PolicyReach, PostgresPolicy, PostgresPolicyError, Reader, RowView, RowWrite, Verdict,
    VisibilityPolicy,
};
use subql::{ColumnId, PgDieselDatabase, TableId};

use crate::capability::{BindingSettings, CallerBinding};
use crate::catalog_shapes::{ShownColumns, shown_columns};
use crate::rules::{Rules, SetupError};

/// The caller and columns a policy judges.
pub struct Watcher<Key = String> {
    /// The authenticated identity and held capabilities.
    pub principal: Arc<Principal<Key>>,
    /// The role and settings used for policy evaluation.
    pub request: Request,
    shown: Arc<ShownColumns>,
}

impl<Key> Reader for Watcher<Key> {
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
    /// Bind callers to their kind roles and shown columns, `database` being
    /// both the served catalog and the one the replica schema comes from.
    #[must_use]
    pub fn new(database: &PgDieselDatabase, kind_roles: KindRoles, unset: UnsetSettings) -> Self {
        Self::declared(database, database, kind_roles, unset)
    }

    /// Bind callers to their kind roles and to the columns the replica schema
    /// translated from `declared` shows, under the ids of `served`.
    #[must_use]
    pub fn declared(
        served: &PgDieselDatabase,
        declared: &PgDieselDatabase,
        kind_roles: KindRoles,
        unset: UnsetSettings,
    ) -> Self {
        Self {
            shown: Arc::new(shown_columns(served, declared, &kind_roles)),
            binding: BindingSettings::default()
                .with_kind_roles(kind_roles)
                .with_unset(unset),
        }
    }

    /// State one caller for a policy question.
    #[must_use]
    pub fn watcher<Key: CapabilityKey>(&self, principal: Arc<Principal<Key>>) -> Watcher<Key> {
        let request = CallerBinding::of(&principal, &self.binding).request();
        Watcher {
            principal,
            request,
            shown: Arc::clone(&self.shown),
        }
    }
}

/// Verdicts and reach published as one generation.
pub struct Authorization<Key = String> {
    generation: Arc<arc_swap::ArcSwap<PostgresPolicy<Watcher<Key>>>>,
}

impl<Key> Clone for Authorization<Key> {
    fn clone(&self) -> Self {
        Self {
            generation: Arc::clone(&self.generation),
        }
    }
}

impl<Key> Authorization<Key> {
    /// Build a policy over the reader pool.
    ///
    /// # Errors
    /// Returns the policy's catalog or rule refusal.
    pub fn new(rules: &Rules, pool: Pool<AsyncPgConnection>) -> Result<Self, SetupError> {
        let generation = PostgresPolicy::following(
            rules.catalog_arc().as_ref(),
            rules.database(),
            rules.deployment().clone(),
            pool,
        )?;
        Ok(Self {
            generation: Arc::new(arc_swap::ArcSwap::from_pointee(generation)),
        })
    }

    pub(crate) fn replace_from(&self, replacement: &Self) {
        self.generation.store(replacement.generation.load_full());
    }
}

impl<Key: Send + Sync + 'static> VisibilityPolicy for Authorization<Key> {
    type Watcher = Watcher<Key>;
    type Error = PostgresPolicyError;
    type Version = Pg18;

    async fn may_see<R>(
        &self,
        row: &R,
        watchers: &[Self::Watcher],
        verdicts: &mut [Verdict],
    ) -> Result<(), Self::Error>
    where
        R: RowView<Version = Pg18> + Sync + ?Sized,
    {
        let generation = self.generation.load_full();
        generation.may_see(row, watchers, verdicts).await
    }

    async fn may_write<R>(
        &self,
        write: RowWrite<'_, R>,
        watcher: &Self::Watcher,
    ) -> Result<Verdict, Self::Error>
    where
        R: RowView<Version = Pg18> + Sync + ?Sized,
    {
        let generation = self.generation.load_full();
        generation.may_write(write, watcher).await
    }
}

impl<Key: Send + Sync + 'static> PolicyReach for Authorization<Key> {
    fn reaching(&self, table: TableId) -> Arc<[TableId]> {
        self.generation.load_full().reaching(table)
    }

    fn read_by(&self, table: TableId) -> Arc<[TableId]> {
        self.generation.load_full().read_by(table)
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
        R: RowView<Version = Pg18> + ?Sized,
    {
        self.generation
            .load_full()
            .concerned(previous, resulting, reached, watchers, concerned)
    }

    fn policy_columns(&self, table: TableId, request: &Request) -> Option<Arc<[ColumnId]>> {
        self.generation.load_full().policy_columns(table, request)
    }

    fn depending(&self, setting: &str, watcher: &Self::Watcher) -> Arc<[TableId]> {
        self.generation.load_full().depending(setting, watcher)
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
