//! A visibility policy for the tests whose tables name the owner in the row.

use subql::backend::{Postgres, Value};
use subql::visibility::{RowView, RowWrite, Verdict, VisibilityPolicy};

/// Reads require the row's owner.
pub struct OwnerPolicy(pub std::sync::Arc<[subql::TableId]>);

impl subql::visibility::PolicyReach for OwnerPolicy {
    fn reaching(&self, _: subql::TableId) -> std::sync::Arc<[subql::TableId]> {
        std::sync::Arc::from([])
    }

    fn read_by(&self, _: subql::TableId) -> std::sync::Arc<[subql::TableId]> {
        std::sync::Arc::from([])
    }

    fn concerned<Row>(
        &self,
        _: Option<&Row>,
        _: Option<&Row>,
        _: subql::TableId,
        _: &[Self::Watcher],
        _: &mut [bool],
    ) -> Result<(), Self::Error>
    where
        Row: RowView<Backend = Postgres> + ?Sized,
    {
        Ok(())
    }

    fn policy_columns(
        &self,
        table: subql::TableId,
        _: &subql::rlsish::Request,
    ) -> Option<std::sync::Arc<[subql::ColumnId]>> {
        Some(if self.0.contains(&table) {
            std::sync::Arc::from([1])
        } else {
            std::sync::Arc::from([])
        })
    }

    fn depending(&self, _: &str, _: &Self::Watcher) -> std::sync::Arc<[subql::TableId]> {
        std::sync::Arc::from([])
    }
}

impl VisibilityPolicy for OwnerPolicy {
    type Watcher = connetto_server::Watcher<String>;
    type Error = std::convert::Infallible;
    type Backend = Postgres;

    fn may_see<R>(
        &self,
        row: &R,
        watchers: &[Self::Watcher],
        verdicts: &mut [Verdict],
    ) -> impl Future<Output = Result<(), Self::Error>> + Send
    where
        R: RowView<Backend = Postgres> + Sync + ?Sized,
    {
        let owner = match row.value_at(1) {
            Ok(Value::String(owner)) => owner,
            _ => String::new(),
        };
        async move {
            for (watcher, verdict) in watchers.iter().zip(verdicts.iter_mut()) {
                let admitted = watcher
                    .principal
                    .identity()
                    .is_some_and(|identity| owner.parse().ok() == Some(identity.user_id));
                if admitted {
                    *verdict = Verdict::Allow;
                }
            }
            Ok(())
        }
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn may_write<R>(
        &self,
        _write: RowWrite<'_, R>,
        _watcher: &Self::Watcher,
    ) -> Result<Verdict, Self::Error>
    where
        R: RowView<Backend = Postgres> + Sync + ?Sized,
    {
        Ok(Verdict::Allow)
    }
}
