//! The requests on the forks, proposals and revisions of a root.

use connetto_core::messages::{
    ControlMessage, SuggestionAnswer, SuggestionOutcome, SuggestionRefusal,
};
use connetto_core::traits::{ContentTicketSigner, Transport};
use subql::backend::Pg18;
use subql::visibility::PolicyReach;

use super::{
    FailedAuthorization, SessionError, SessionManager, SessionState, SnapshotSource, transport_err,
};
use crate::abuse::Reaction;
use crate::materializer::ReadConnector;
use crate::oplog::Oplog;
use crate::reexec::FailedRead;
use crate::schema::ConnettoSchema;
use crate::suggestions::SuggestionRequest;

impl<Snap, Auth, C, O, D, S> SessionManager<Snap, Auth, D, C, O, S>
where
    Snap: SnapshotSource + 'static,
    Auth: PolicyReach<Watcher = crate::auth::Watcher, Version = Pg18> + 'static,
    Auth::Error: core::fmt::Display + FailedAuthorization,
    C: ReadConnector + 'static,
    C::Error: FailedRead,
    O: Oplog + 'static,
    D: ConnettoSchema,
    S: ContentTicketSigner + 'static,
{
    /// Settle `request` in the database and answer it on `transport`.
    ///
    /// A root the caller may not change or cannot read counts as a rejected
    /// write of theirs.
    pub(super) async fn handle_suggestion<T: Transport>(
        &self,
        transport: &mut T,
        request: SuggestionRequest,
        state: &mut SessionState,
    ) -> Result<(), SessionError> {
        let request_id = request.request_id().to_owned();
        let Some(_reader_permit) = self
            .request_reader_permit(transport, &request_id, state)
            .await?
        else {
            return Ok(());
        };
        let retry = connetto_core::RetryPolicy::new()
            .with_max_total_backoff(Some(self.config.write_retry_budget));
        let outcome = self
            .target
            .settle_suggestion(&state.principal, request, self.config.open_fork_cap, &retry)
            .await;
        if matches!(
            outcome,
            SuggestionOutcome::Refused(SuggestionRefusal::NotFound | SuggestionRefusal::NotAllowed)
        ) && self.guard.rejected_write(Self::caller(&state.principal)) == Reaction::Close
        {
            state.closing = true;
        }
        transport
            .send_control(ControlMessage::SuggestionAnswer(SuggestionAnswer {
                request_id,
                outcome,
            }))
            .await
            .map_err(transport_err)
    }
}
