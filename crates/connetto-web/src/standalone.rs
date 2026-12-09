//! The worker entry point's handle onto a standalone hub's replica (R121).

use core::cell::RefCell;
use core::time::Duration;
use std::rc::Rc;

use connetto_client::{ClientError, Colleague};
use diesel::SqliteConnection;
use tokio::sync::broadcast;

use crate::relay::RelayHub;
use crate::workers::BootedSession;

/// Longest a colleague call waits for its hub turn to answer.
const COLLEAGUE_WAIT: Duration = Duration::from_secs(30);

/// Who committed a write on a standalone replica.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeAuthor {
    /// The visitor, writing from a tab.
    Visitor,
    /// A colleague, writing through [`StandaloneWorker::write_as`].
    Colleague,
    /// A tab's reset, putting the replica back to its snapshot.
    Reset,
}

/// One committed write on a standalone replica that changed a synced row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandaloneChange {
    /// The logical tables the commit touched, sorted.
    pub tables: Vec<String>,
    /// Who committed it.
    pub author: ChangeAuthor,
}

/// Why a colleague call did not land.
#[derive(Debug, thiserror::Error)]
pub enum ColleagueRefused {
    /// The worker's hub has ended.
    #[error("the standalone hub has ended")]
    Gone,
    /// The hub did not answer within the bound.
    #[error("the standalone hub did not answer within {0:?}")]
    Unanswered(Duration),
    /// The replica refused the write and rolled it back.
    #[error("the colleague's write was refused: {0}")]
    Failed(ClientError),
}

/// Why the change stream yielded no item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ChangeStreamError {
    /// The reader fell behind and this many items were dropped.
    #[error("{0} standalone changes were missed")]
    Missed(u64),
    /// The worker's hub has ended.
    #[error("the standalone hub has ended")]
    Ended,
}

/// The committed writes of a standalone replica, in commit order.
pub struct StandaloneChanges {
    receiver: broadcast::Receiver<StandaloneChange>,
}

impl StandaloneChanges {
    /// The next committed write.
    ///
    /// # Errors
    ///
    /// [`ChangeStreamError::Missed`] when the reader fell behind, the stream
    /// going on from the oldest item kept, and [`ChangeStreamError::Ended`]
    /// once the hub has ended.
    pub async fn next(&mut self) -> Result<StandaloneChange, ChangeStreamError> {
        self.receiver.recv().await.map_err(|error| match error {
            broadcast::error::RecvError::Lagged(missed) => ChangeStreamError::Missed(missed),
            broadcast::error::RecvError::Closed => ChangeStreamError::Ended,
        })
    }
}

/// The worker entry point's handle onto its standalone hub.
#[derive(Clone)]
pub struct StandaloneWorker {
    hub: RelayHub,
}

impl StandaloneWorker {
    pub(crate) fn new(hub: RelayHub) -> Self {
        Self { hub }
    }

    /// Run `write` as one transaction as `colleague` writes it, in one hub
    /// turn between tab requests, every tab reading a touched table sent
    /// the rows it changed.
    ///
    /// # Errors
    ///
    /// [`ColleagueRefused`] when the hub has ended, does not answer within
    /// thirty seconds, or the replica refuses the write.
    pub async fn write_as<O, F>(
        &self,
        colleague: Colleague,
        write: F,
    ) -> Result<O, ColleagueRefused>
    where
        O: 'static,
        F: FnOnce(&mut SqliteConnection) -> diesel::QueryResult<O> + 'static,
    {
        let written = Rc::new(RefCell::new(None));
        let slot = Rc::clone(&written);
        let boxed = Box::new(move |connection: &mut SqliteConnection| {
            let value = write(connection)?;
            slot.borrow_mut().replace(value);
            Ok(())
        });
        self.hub.colleague(colleague, boxed, COLLEAGUE_WAIT).await?;
        written.borrow_mut().take().ok_or(ColleagueRefused::Gone)
    }

    /// Follow every committed write from now on.
    #[must_use]
    pub fn changes(&self) -> StandaloneChanges {
        StandaloneChanges {
            receiver: self.hub.standalone_changes(),
        }
    }
}

/// What a standalone boot resolved, with the handle onto its hub.
pub struct StandaloneSession<Id> {
    /// What the boot resolved about the session it opened.
    pub booted: BootedSession<Id>,
    /// The handle a colleague script writes and follows changes through.
    pub worker: StandaloneWorker,
}
