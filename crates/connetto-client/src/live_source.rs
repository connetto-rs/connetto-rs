//! Where a live query is followed from, and the one loop every framework hook
//! runs over it (R116).

use core::future::Future;

use connetto_core::traits::{MaybeSend, Transport};

use connetto_core::messages::{Lifetime, Retirement};

use crate::{ClientError, ConnettoClient, LiveHandle, LiveSpec};

/// The snapshot a feed following `Spec` yields.
pub type LiveSnapshot<Spec> = <<Spec as LiveSpec>::Handle as LiveHandle>::Snapshot;

/// A handle a component follows a [`LiveSpec`] through, wherever the client runs.
pub trait LiveSource: Clone + 'static {
    /// The feed following `Spec`, whose drop ends the subscription.
    type Feed<Spec: LiveSpec>: LiveHandle<Snapshot = LiveSnapshot<Spec>>;

    /// Subscribe to `spec` for `lifetime`.
    ///
    /// # Errors
    ///
    /// The [`ClientError`] the subscription was refused or failed with.
    fn subscribe<Spec: LiveSpec>(
        &self,
        spec: Spec,
        lifetime: Lifetime,
    ) -> impl Future<Output = Result<Self::Feed<Spec>, ClientError>> + MaybeSend + '_;

    /// End the stored declaration of `spec`.
    ///
    /// # Errors
    ///
    /// The [`ClientError`] the release was refused or failed with.
    fn release<'source, Spec: LiveSpec>(
        &'source self,
        spec: &'source Spec,
    ) -> impl Future<Output = Result<(), ClientError>> + MaybeSend + 'source;

    /// Every stored declaration not yet released, as the spec's name and its
    /// serialized value.
    ///
    /// # Errors
    ///
    /// The [`ClientError`] the listing failed with.
    fn declarations(
        &self,
    ) -> impl Future<Output = Result<Vec<(String, String)>, ClientError>> + MaybeSend + '_;
}

impl<T> LiveSource for ConnettoClient<T>
where
    T: Transport + MaybeSend + 'static,
    T::Error: core::fmt::Display,
{
    type Feed<Spec: LiveSpec> = Spec::Handle;

    fn subscribe<Spec: LiveSpec>(
        &self,
        spec: Spec,
        lifetime: Lifetime,
    ) -> impl Future<Output = Result<Spec::Handle, ClientError>> + MaybeSend + '_ {
        self.live(spec, lifetime)
    }

    fn release<'source, Spec: LiveSpec>(
        &'source self,
        spec: &'source Spec,
    ) -> impl Future<Output = Result<(), ClientError>> + MaybeSend + 'source {
        Self::release(self, spec)
    }

    fn declarations(
        &self,
    ) -> impl Future<Output = Result<Vec<(String, String)>, ClientError>> + MaybeSend + '_ {
        Self::declarations(self)
    }
}

/// Follow `spec` from `source` for `lifetime`, passing each snapshot and the
/// retirement its declaration holds to `write` and the error that ends the
/// feed to `fail`, until the feed fails or this future drops.
pub async fn follow<Source, Spec>(
    source: Source,
    spec: Spec,
    lifetime: Lifetime,
    mut write: impl FnMut(LiveSnapshot<Spec>, Option<Retirement>),
    fail: impl FnOnce(ClientError),
) where
    Source: LiveSource,
    Spec: LiveSpec,
{
    let mut feed = match source.subscribe(spec, lifetime).await {
        Ok(feed) => feed,
        Err(failure) => return fail(failure),
    };
    loop {
        write(feed.snapshot(), feed.retirement());
        if let Err(failure) = feed.changed().await {
            return fail(failure);
        }
    }
}
