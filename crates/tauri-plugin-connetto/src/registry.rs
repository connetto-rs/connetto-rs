//! The live specs a webview may follow, filled by the application at setup.

use core::future::Future;
use core::marker::PhantomData;
use core::pin::Pin;
use std::collections::HashMap;
use std::sync::{Arc, PoisonError, RwLock};

use connetto_client::live_wire::{KeyedRow, decode, encode};
use connetto_client::{
    ClientError, KeyedSpec, Lifetime, LiveHandle, LiveSource, LiveSpec, Retirement,
};

use crate::Refusal;

/// A boxed future the plugin's tasks hold.
pub(crate) type Boxed<'a, Output> = Pin<Box<dyn Future<Output = Output> + Send + 'a>>;

/// A subscription on its way to its first answer.
pub(crate) type Starting = Boxed<'static, Result<Box<dyn Answering>, ClientError>>;

type Subscribe = Box<dyn Fn(&str, &[u8], Lifetime) -> Result<Starting, Refusal> + Send + Sync>;
type Release = Box<
    dyn Fn(&str, &[u8]) -> Result<Boxed<'static, Result<(), ClientError>>, Refusal> + Send + Sync,
>;
type Declarations =
    Box<dyn Fn() -> Boxed<'static, Result<Vec<(String, String)>, ClientError>> + Send + Sync>;

/// The registered operations on the source slot.
pub(crate) struct Start {
    pub(crate) subscribe: Subscribe,
    pub(crate) release: Release,
    pub(crate) declarations: Declarations,
}

/// A subscription's answer as it crosses to the webview.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    /// The encoded snapshot of a spec without a key.
    Whole(Vec<u8>),
    /// The rows of a keyed spec, each beside its key.
    Keyed(Vec<KeyedRow>),
}

/// A followed subscription, whatever its spec.
pub(crate) trait Answering: Send {
    /// The current answer.
    fn answer(&self) -> Result<Answer, ClientError>;

    /// The declaration's retirement cause.
    fn retirement(&self) -> Option<Retirement>;

    /// Wait until the answer changes.
    fn changed(&mut self) -> Boxed<'_, Result<(), ClientError>>;

    /// The id of the watch the feed follows.
    fn sub_id(&self) -> &str;
}

/// A feed answered whole.
struct Whole<Feed>(Feed);

impl<Feed> Answering for Whole<Feed>
where
    Feed: LiveHandle<Snapshot: serde::Serialize> + Send,
{
    fn answer(&self) -> Result<Answer, ClientError> {
        encode(&self.0.snapshot()).map(Answer::Whole)
    }

    fn changed(&mut self) -> Boxed<'_, Result<(), ClientError>> {
        Box::pin(self.0.changed())
    }

    fn sub_id(&self) -> &str {
        self.0.sub_id()
    }

    fn retirement(&self) -> Option<Retirement> {
        self.0.retirement()
    }
}

/// A feed of a keyed spec, answered row by row.
struct Keyed<Spec, Feed> {
    feed: Feed,
    spec: PhantomData<fn() -> Spec>,
}

impl<Spec, Feed> Answering for Keyed<Spec, Feed>
where
    Spec: KeyedSpec,
    Spec::Row: Clone + Send + Sync + serde::Serialize + serde::de::DeserializeOwned,
    Feed: LiveHandle<Snapshot = Vec<Spec::Row>> + Send,
{
    fn answer(&self) -> Result<Answer, ClientError> {
        self.feed
            .snapshot()
            .iter()
            .map(|row| Ok(KeyedRow::new(encode(&Spec::key(row))?, encode(row)?)))
            .collect::<Result<_, ClientError>>()
            .map(Answer::Keyed)
    }

    fn changed(&mut self) -> Boxed<'_, Result<(), ClientError>> {
        Box::pin(self.feed.changed())
    }

    fn sub_id(&self) -> &str {
        self.feed.sub_id()
    }

    fn retirement(&self) -> Option<Retirement> {
        self.feed.retirement()
    }
}

/// What starts one spec on a source from the spec's encoding.
type Starter<Source> =
    Box<dyn Fn(Source, &[u8], Lifetime) -> Result<Starting, Refusal> + Send + Sync>;
type Releaser<Source> = Box<
    dyn Fn(Source, &[u8]) -> Result<Boxed<'static, Result<(), ClientError>>, Refusal> + Send + Sync,
>;

/// The live specs a webview may follow, each by its
/// [`NAME`](LiveSpec::NAME).
///
/// A webview names a spec, and the plugin builds the spec's query natively, so
/// a script in the webview reaches only the queries registered here.
pub struct Registry<Source> {
    starters: HashMap<&'static str, Starter<Source>>,
    releasers: HashMap<&'static str, Releaser<Source>>,
}

impl<Source> Default for Registry<Source> {
    fn default() -> Self {
        Self {
            starters: HashMap::new(),
            releasers: HashMap::new(),
        }
    }
}

impl<Source> Registry<Source>
where
    Source: LiveSource + Send + Sync,
{
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Let a webview follow `Spec`, each change crossing as its whole snapshot.
    ///
    /// # Panics
    ///
    /// When another spec is registered under the same name.
    #[must_use]
    pub fn register<Spec>(self) -> Self
    where
        Spec: LiveSpec,
        Source::Feed<Spec>: Send + 'static,
    {
        self.insert::<Spec>(Box::new(|source, descriptor, lifetime| {
            let spec: Spec = decode(descriptor)?;
            Ok(Box::pin(async move {
                let feed = source.subscribe(spec, lifetime).await?;
                Ok(Box::new(Whole(feed)) as Box<dyn Answering>)
            }))
        }))
    }

    /// Let a webview follow `Spec`, each change crossing as the rows added,
    /// changed and removed since the webview's last acknowledged answer.
    ///
    /// # Panics
    ///
    /// When another spec is registered under the same name.
    #[must_use]
    pub fn register_keyed<Spec>(self) -> Self
    where
        Spec: KeyedSpec,
        Spec::Row: Clone + Send + Sync + serde::Serialize + serde::de::DeserializeOwned,
        Source::Feed<Spec>: LiveHandle<Snapshot = Vec<Spec::Row>> + Send + 'static,
    {
        self.insert::<Spec>(Box::new(|source, descriptor, lifetime| {
            let spec: Spec = decode(descriptor)?;
            Ok(Box::pin(async move {
                let feed = source.subscribe(spec, lifetime).await?;
                Ok(Box::new(Keyed::<Spec, _> {
                    feed,
                    spec: PhantomData,
                }) as Box<dyn Answering>)
            }))
        }))
    }

    fn insert<Spec: LiveSpec>(mut self, starter: Starter<Source>) -> Self {
        self.releasers.insert(
            Spec::NAME,
            Box::new(|source, descriptor| {
                let spec: Spec = decode(descriptor)?;
                Ok(Box::pin(async move { source.release(&spec).await }))
            }),
        );
        let earlier = self.starters.insert(Spec::NAME, starter);
        assert!(
            earlier.is_none(),
            "two live specs are registered as {}",
            Spec::NAME
        );
        self
    }

    /// The starter of every registered spec on whatever source `slot` holds.
    pub(crate) fn start_from(self, slot: SourceSlot<Source>) -> Start {
        let release_slot = slot.clone();
        let declaration_slot = slot.clone();
        Start {
            subscribe: Box::new(move |name, descriptor, lifetime| {
                let starter = self
                    .starters
                    .get(name)
                    .ok_or_else(|| Refusal::Unregistered(name.to_owned()))?;
                match slot.get() {
                    Some(source) => starter(source, descriptor, lifetime),
                    None => Ok(Box::pin(core::future::ready(Err(
                        ClientError::NotConnected,
                    )))),
                }
            }),
            release: Box::new(move |name, descriptor| {
                let releaser = self
                    .releasers
                    .get(name)
                    .ok_or_else(|| Refusal::Unregistered(name.to_owned()))?;
                match release_slot.get() {
                    Some(source) => releaser(source, descriptor),
                    None => Ok(Box::pin(core::future::ready(Err(
                        ClientError::NotConnected,
                    )))),
                }
            }),
            declarations: Box::new(move || {
                let source = declaration_slot.get();
                Box::pin(async move {
                    source
                        .ok_or(ClientError::NotConnected)?
                        .declarations()
                        .await
                })
            }),
        }
    }
}

/// The source the plugin follows specs from, which the application sets once
/// its client runs and replaces when the session changes.
pub struct SourceSlot<Source> {
    source: Arc<RwLock<Option<Source>>>,
}

impl<Source> Clone for SourceSlot<Source> {
    fn clone(&self) -> Self {
        Self {
            source: Arc::clone(&self.source),
        }
    }
}

impl<Source> Default for SourceSlot<Source> {
    fn default() -> Self {
        Self {
            source: Arc::new(RwLock::new(None)),
        }
    }
}

impl<Source: Clone> SourceSlot<Source> {
    /// Follow later subscriptions from `source`, or refuse them with
    /// [`ClientError::NotConnected`] while it is `None`. Running
    /// subscriptions keep their source and end with it.
    pub fn set(&self, source: Option<Source>) {
        *self.source.write().unwrap_or_else(PoisonError::into_inner) = source;
    }

    fn get(&self) -> Option<Source> {
        self.source
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}
