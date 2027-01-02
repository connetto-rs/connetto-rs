//! Turns the unread changes of waking queries into wakes, one window per owner session.

use super::note::WakeContent;
use super::text::{AlertTextError, TextMaker};
use super::{PushError, PushWaker, Wake};
use crate::durable::{DurableStoreError, OwedWake, PgDurableStore};
use connetto_core::{RetryPolicy, SessionId, messages::DurableAlert};
use core::time::Duration;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::task::AbortHandle;

/// Why a session's window is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Waiting {
    /// It gathers the changes of one wake.
    Gathering,
    /// The session was in the foreground at the last deadline.
    Foreground,
    /// The last deadline failed for the given time in a row.
    Retrying(u32),
}

struct Window {
    generation: u64,
    waiting: Waiting,
    deadline: AbortHandle,
}

#[derive(Default)]
struct Windows {
    open: HashMap<SessionId, Window>,
    generation: u64,
    closed: bool,
}

/// Why a deadline sent or marked nothing.
#[derive(Debug, thiserror::Error)]
enum DeadlineError {
    #[error(transparent)]
    Store(#[from] DurableStoreError),
    #[error(transparent)]
    Push(#[from] PushError),
    #[error(transparent)]
    Text(#[from] AlertTextError),
}

/// Sends one wake per session for the changes of its waking queries.
///
/// Each deadline reads what the session is owed from the store, so a change
/// acknowledged or retired before it is not part of the wake.
pub(crate) struct WakeTrigger {
    store: PgDurableStore,
    waker: PushWaker,
    texts: TextMaker,
    window: Duration,
    /// How long a foreground mark lasts without renewal.
    lease: Duration,
    retry: RetryPolicy,
    windows: parking_lot::Mutex<Windows>,
}

impl WakeTrigger {
    pub(crate) fn new(
        store: PgDurableStore,
        waker: PushWaker,
        texts: TextMaker,
        window: Duration,
        lease: Duration,
    ) -> Arc<Self> {
        Arc::new(Self {
            store,
            waker,
            texts,
            window,
            lease,
            retry: RetryPolicy::new(),
            windows: parking_lot::Mutex::default(),
        })
    }

    /// Opens a window for `session` unless one is open.
    pub(crate) fn changed(self: &Arc<Self>, session: SessionId) {
        self.open(session, Waiting::Gathering);
    }

    /// Ends the wait of a window the session's foreground held.
    pub(crate) fn foreground_ended(self: &Arc<Self>, session: SessionId) {
        {
            let mut windows = self.windows.lock();
            match windows.open.get(&session) {
                Some(window) if window.waiting == Waiting::Foreground => {
                    window.deadline.abort();
                    windows.open.remove(&session);
                }
                _ => return,
            }
        }
        self.open(session, Waiting::Gathering);
    }

    /// Opens a window for every session the store owes a wake, retrying the read until it answers.
    pub(crate) fn scan(self: &Arc<Self>) {
        let trigger = Arc::clone(self);
        tokio::spawn(async move {
            let mut failures = 0_u32;
            while !trigger.windows.lock().closed {
                match trigger.store.owed_owners().await {
                    Ok(owners) => {
                        for owner in owners {
                            trigger.changed(owner);
                        }
                        return;
                    }
                    Err(error) => {
                        failures = failures.saturating_add(1);
                        tracing::warn!(%error, "the sessions owed a wake could not be read");
                        tokio::time::sleep(trigger.retry.backoff(failures)).await;
                    }
                }
            }
        });
    }

    /// Drops every window and opens no other.
    pub(crate) fn close(&self) {
        let mut windows = self.windows.lock();
        windows.closed = true;
        for (_, window) in windows.open.drain() {
            window.deadline.abort();
        }
    }

    fn open(self: &Arc<Self>, session: SessionId, waiting: Waiting) {
        let mut windows = self.windows.lock();
        if windows.closed || windows.open.contains_key(&session) {
            return;
        }
        let (delay, failures) = match waiting {
            Waiting::Gathering => (self.window, 0),
            Waiting::Foreground => (self.lease, 0),
            Waiting::Retrying(failures) => (self.retry.backoff(failures), failures),
        };
        windows.generation += 1;
        let generation = windows.generation;
        let trigger = Arc::clone(self);
        let task = tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            if trigger.take(session, generation) {
                trigger.deadline(session, failures).await;
            }
        });
        windows.open.insert(
            session,
            Window {
                generation,
                waiting,
                deadline: task.abort_handle(),
            },
        );
    }

    /// Removes the window of `generation`, so a change during its wake opens another, `false` when it is gone.
    fn take(&self, session: SessionId, generation: u64) -> bool {
        let mut windows = self.windows.lock();
        let current = windows
            .open
            .get(&session)
            .is_some_and(|window| window.generation == generation);
        if current {
            windows.open.remove(&session);
        }
        current
    }

    async fn deadline(self: &Arc<Self>, session: SessionId, failures: u32) {
        match self.send(session).await {
            Ok(None | Some(Wake::Queued | Wake::Unbound | Wake::Ended | Wake::Unconfigured)) => {}
            Ok(Some(Wake::Foreground)) => self.open(session, Waiting::Foreground),
            Err(error) => {
                tracing::warn!(%error, "a wake for changed waking queries failed, retrying");
                self.open(session, Waiting::Retrying(failures.saturating_add(1)));
            }
        }
    }

    /// Wakes `session` for what it is owed and marks it reflected, except while it is in the foreground.
    async fn send(&self, session: SessionId) -> Result<Option<Wake>, DeadlineError> {
        let owed = self.store.owed(session).await?;
        if owed.is_empty() {
            return Ok(None);
        }
        let reflected: Vec<_> = owed.iter().map(|owed| (owed.instance, owed.at)).collect();
        let reads = owed
            .iter()
            .any(|owed| owed.alert == DurableAlert::Server && self.texts.makes(&owed.name));
        let withheld = if reads {
            self.waker.withheld(session).await?
        } else {
            None
        };
        let wake = if let Some(wake) = withheld {
            wake
        } else {
            let content = self.content(session, owed, reads).await?;
            self.waker.wake_with(session, content).await?
        };
        if wake != Wake::Foreground {
            self.store.mark_notified(reflected).await?;
        }
        Ok(Some(wake))
    }

    /// What a wake for `owed` tells, reading the rows of `session`'s queries when `reads`.
    async fn content(
        &self,
        session: SessionId,
        owed: Vec<OwedWake>,
        reads: bool,
    ) -> Result<WakeContent, AlertTextError> {
        let caller = if reads {
            self.texts.caller(session).await?
        } else {
            None
        };
        let mut content = WakeContent::default();
        for owed in owed {
            let text = match (owed.alert, &caller) {
                (DurableAlert::Fixed(text), _) => Some(text),
                (DurableAlert::Server, Some(caller)) => {
                    self.texts
                        .text(caller, &owed.name, &owed.query, owed.binds)
                        .await?
                }
                (DurableAlert::App | DurableAlert::Server, _) => None,
            };
            content.add(owed.name, text);
        }
        Ok(content)
    }
}
