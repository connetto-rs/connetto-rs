//! The waking declarations a connection keeps at the server (R101).

use std::collections::HashMap;
use std::sync::Arc;

use connetto_core::SessionId;
use connetto_core::auth::{CapabilityKey, Principal};
use connetto_core::messages::{
    ControlMessage, DurableAcknowledge, DurableAnswer, DurableBoundary, DurableDeclare, DurableEnd,
    DurableList, DurableListAnswer, DurableListed, DurableOutcome, DurableRefusal, DurableRetired,
    DurableState, SubscriptionSpec,
};
use connetto_core::traits::ContentTicketSigner;
use subql::backend::Postgres;
use subql::visibility::PolicyReach;
use subql::{DefaultIds, PgCommitPosition, PgLsn, PgXid, SubscriptionRequest};
use tokio::sync::mpsc;

use super::{
    FailedAuthorization, LiveSession, Outbound, OutboundTx, SessionManager, SessionState,
    SnapshotSource, retry_ms,
};
use crate::durable::{
    CaptureError, Declaration, DurableCallError, DurableStoreError, PgDurableStore, Retirement,
};
use crate::materializer::{ReadConnector, RequestCaller};
use crate::oplog::Oplog;
use crate::reexec::FailedRead;
use crate::schema::ConnettoSchema;
use crate::throttle::Tier;

/// How many calls a connection may have waiting on its durable worker.
const MAILBOX: usize = 16;

/// How long a client waits before resending a call its connection's full mailbox turned away.
const MAILBOX_FULL_RETRY_MS: u64 = 1_000;

/// One durable call of a connection, run in arrival order by its worker.
pub(super) enum DurableCall {
    /// Declare a waking query.
    Declare(DurableDeclare),
    /// End a declaration's live instance, retiring it with this cause.
    End(DurableEnd, Retirement),
    /// Say what became of each listed declaration.
    List(DurableList),
    /// Acknowledge an instance's changes.
    Acknowledge(DurableAcknowledge),
}

/// Who a connection's durable calls act for.
struct Caller<Key> {
    owner: SessionId,
    principal: Arc<Principal<Key>>,
    outbound: OutboundTx,
}

/// Queue `outcome` as the answer to `request_id`.
fn answer(outbound: &OutboundTx, request_id: String, outcome: DurableOutcome) {
    let _ = outbound.send(Outbound::Control(ControlMessage::DurableAnswer(
        DurableAnswer {
            request_id,
            outcome,
        },
    )));
}

/// The outcome a failed registration answers.
fn registration_outcome(error: &DurableCallError) -> DurableOutcome {
    match error {
        DurableCallError::Unhosted => DurableOutcome::Refused(DurableRefusal::Unhosted),
        DurableCallError::Expired => DurableOutcome::Refused(DurableRefusal::Expired),
        DurableCallError::Refused(_) | DurableCallError::Capture(CaptureError::Catalog(_)) => {
            DurableOutcome::Refused(DurableRefusal::Unsupported)
        }
        DurableCallError::Unknown(_)
        | DurableCallError::Denied(_)
        | DurableCallError::Future
        | DurableCallError::Superseded
        | DurableCallError::Capture(_)
        | DurableCallError::TimedOut
        | DurableCallError::Unanswered
        | DurableCallError::Owners(_)
        | DurableCallError::Host(_) => DurableOutcome::Unsettled,
    }
}

/// The wire boundary of the change at `position`.
const fn boundary(position: PgCommitPosition) -> DurableBoundary {
    DurableBoundary::new(position.commit_lsn().0, position.xid().0)
}

/// What became of the declaration `listed` of `owner`.
async fn listed_state(
    store: &PgDurableStore,
    owner: SessionId,
    listed: &DurableListed,
) -> Result<DurableState, DurableStoreError> {
    let binds = serde_json::to_value(&listed.binds)?;
    if let Some(live) = store
        .declared(owner, &listed.name, &binds)
        .await?
        .into_iter()
        .next()
    {
        let unread = store.unread_of(live.instance).await?.map(boundary);
        return Ok(DurableState::Live {
            instance: live.instance,
            unread,
        });
    }
    Ok(store
        .latest_retirement(owner, &listed.name, &binds)
        .await?
        .map_or(DurableState::Unknown, |cause| {
            DurableState::Retired(cause.into())
        }))
}

impl<Snap, Auth, C, O, Key, D, S> SessionManager<Snap, Auth, D, C, O, Key, S>
where
    Snap: SnapshotSource<Key>,
    Auth: PolicyReach<Watcher = crate::auth::Watcher<Key>, Backend = Postgres>,
    Auth::Error: core::fmt::Display + FailedAuthorization,
    C: ReadConnector,
    C::Error: FailedRead,
    O: Oplog,
    Key: CapabilityKey,
    D: ConnettoSchema,
    S: ContentTicketSigner + 'static,
    Self: Send + Sync + 'static,
{
    /// Hand `call` to the connection's durable worker, starting it on the first call, so a slow admission never holds up the connection's other frames.
    ///
    /// A declaration spends the session's subscription allowance first, and is answered as rate limited when it is spent.
    pub(super) fn handle_durable(
        self: &Arc<Self>,
        call: DurableCall,
        state: &mut SessionState<Key>,
    ) {
        if let DurableCall::Declare(declare) = &call
            && let Some(wait) = self
                .guard
                .subscription(state.session_id, Tier::of(&state.principal))
        {
            answer(
                &state.outbound,
                declare.request_id.clone(),
                DurableOutcome::RateLimited {
                    retry_after_ms: retry_ms(wait),
                },
            );
            return;
        }
        if state
            .durable_calls
            .as_ref()
            .is_none_or(mpsc::Sender::is_closed)
        {
            let (calls, mailbox) = mpsc::channel(MAILBOX);
            let caller = Caller {
                owner: state.session_id,
                principal: Arc::clone(&state.principal),
                outbound: state.outbound.clone(),
            };
            tokio::spawn(Arc::clone(self).run_durable(caller, mailbox));
            state.durable_calls = Some(calls);
        }
        let Some(calls) = &state.durable_calls else {
            return;
        };
        let Err(mpsc::error::TrySendError::Full(call) | mpsc::error::TrySendError::Closed(call)) =
            calls.try_send(call)
        else {
            return;
        };
        tracing::warn!("a connection's durable calls passed its mailbox, turning one away");
        let refused = DurableOutcome::RateLimited {
            retry_after_ms: MAILBOX_FULL_RETRY_MS,
        };
        match call {
            DurableCall::Declare(DurableDeclare { request_id, .. })
            | DurableCall::End(DurableEnd { request_id, .. }, _) => {
                answer(&state.outbound, request_id, refused);
            }
            // A list unanswered is listed again at the next attach, and evidence unacknowledged stays.
            DurableCall::List(_) | DurableCall::Acknowledge(_) => {}
        }
    }

    /// Run `caller`'s durable calls one at a time, in the order they arrived, until the connection drops its sender.
    async fn run_durable(
        self: Arc<Self>,
        caller: Caller<Key>,
        mut calls: mpsc::Receiver<DurableCall>,
    ) {
        while let Some(call) = calls.recv().await {
            match call {
                DurableCall::Declare(declare) => {
                    let outcome = self.declare(&caller, &declare).await;
                    answer(&caller.outbound, declare.request_id, outcome);
                }
                DurableCall::End(end, cause) => {
                    let outcome = self.end(caller.owner, &end, cause).await;
                    answer(&caller.outbound, end.request_id, outcome);
                }
                DurableCall::List(list) => {
                    if let Some(states) = self.list(caller.owner, &list.declarations).await {
                        let _ = caller.outbound.send(Outbound::Control(
                            ControlMessage::DurableListAnswer(DurableListAnswer {
                                request_id: list.request_id,
                                states,
                            }),
                        ));
                    }
                }
                DurableCall::Acknowledge(acknowledge) => {
                    let through = PgCommitPosition::at_commit(
                        PgLsn(acknowledge.through.commit_lsn()),
                        PgXid(acknowledge.through.xid()),
                    );
                    if let Err(error) = self
                        .acknowledge_durable(caller.owner, acknowledge.instance, through)
                        .await
                    {
                        tracing::debug!(
                            %error,
                            instance = acknowledge.instance,
                            "an acknowledgement did not apply, so its evidence stays"
                        );
                    }
                }
            }
        }
    }

    /// The store and the per-session limit of the hosted durable engine.
    async fn durable_store(&self) -> Option<(PgDurableStore, u64)> {
        let host = self.durable.get()?.lock().await;
        Some((host.store().clone(), host.instance_limit()))
    }

    /// Admit `declare` for `caller` under its read rule, replacing the declaration's live instance unless it already holds the same query, per the server table of slice 4.
    async fn declare(&self, caller: &Caller<Key>, declare: &DurableDeclare) -> DurableOutcome {
        let Some((store, limit)) = self.durable_store().await else {
            return DurableOutcome::Refused(DurableRefusal::Unhosted);
        };
        let Ok(declaration) =
            Declaration::new(declare.name.as_str(), &declare.spec, declare.alert.clone())
        else {
            return DurableOutcome::Refused(DurableRefusal::Unsupported);
        };
        let live = match store
            .declared(caller.owner, &declaration.name, &declaration.binds)
            .await
        {
            Ok(live) => live,
            Err(error) => {
                tracing::warn!(%error, "the live instances of a declaration could not be read");
                return DurableOutcome::Unsettled;
            }
        };
        // The client lost the answer to its earlier declaration of the same query.
        if declare.observed.is_none()
            && let Some(current) = live.first()
            && current.query == declaration.query
            && current.alert == declaration.alert
        {
            return DurableOutcome::Declared {
                instance: current.instance,
            };
        }
        if live.is_empty() {
            match store.live_count(caller.owner).await {
                Ok(count) if count >= limit => {
                    return DurableOutcome::Refused(DurableRefusal::Limit);
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(%error, "a session's live waking queries could not be counted");
                    return DurableOutcome::Unsettled;
                }
            }
        }
        let Some(spec) = self.durable_spec(caller, &declare.spec).await else {
            return DurableOutcome::Refused(DurableRefusal::Unsupported);
        };
        match self.register_durable(caller.owner, declaration, spec).await {
            Ok(instance) => {
                for replaced in live {
                    if let Err(error) = self
                        .remove_durable(caller.owner, replaced.instance, Retirement::Replaced)
                        .await
                    {
                        tracing::warn!(
                            %error,
                            instance = replaced.instance,
                            "a replaced waking query could not be retired"
                        );
                    }
                }
                DurableOutcome::Declared { instance }
            }
            Err(error) => {
                tracing::debug!(%error, name = %declare.name, "a waking query was not admitted");
                registration_outcome(&error)
            }
        }
    }

    /// The durable request of `spec` read as `caller`, stating the caller as a live subscription of the same query does, so subql folds the caller's read rule into its filter, absent when the query is refused.
    async fn durable_spec(
        &self,
        caller: &Caller<Key>,
        spec: &SubscriptionSpec,
    ) -> Option<SubscriptionRequest<DefaultIds, Postgres>> {
        let watcher = self.watchers.watcher(Arc::clone(&caller.principal));
        let reader = RequestCaller {
            kind: caller.principal.kind(),
            request: &watcher.request,
        };
        let consumer = self.next_consumer_id();
        // Held across the seed read, as a live subscription's registration holds it, so no change lands between the seed and the request.
        let mut materializer = self.materializer.lock().await;
        let pg_sql = materializer
            .translate_subscription_sql(&spec.query, Some(reader.kind))
            .inspect_err(|error| tracing::debug!(%error, "a waking query did not translate"))
            .ok()?;
        let stated = Self::caller_seed(&caller.principal);
        // A refusal here is not one, since the registration below re-raises anything genuinely refused.
        let terms = materializer
            .describe_terms(
                consumer,
                reader,
                &pg_sql,
                &spec.binds,
                stated.subscriber,
                stated.subjects,
            )
            .unwrap_or_default();
        let seed = self
            .seed_for_terms(&terms, &caller.principal)
            .await
            .inspect_err(|error| tracing::debug!(%error, "a waking query could not be seeded"))
            .ok()?;
        materializer
            .durable_request(consumer, reader, &pg_sql, &spec.binds, seed)
            .inspect_err(|error| tracing::debug!(%error, "a waking query was refused"))
            .ok()
    }

    /// End `owner`'s live instance of `end` with `cause` when it is the one the client observed.
    async fn end(&self, owner: SessionId, end: &DurableEnd, cause: Retirement) -> DurableOutcome {
        let Some((store, _)) = self.durable_store().await else {
            return DurableOutcome::Refused(DurableRefusal::Unhosted);
        };
        // Binds that do not encode key no declaration.
        let Ok(binds) = serde_json::to_value(&end.binds) else {
            return DurableOutcome::Ended;
        };
        let current = match store.declared(owner, &end.name, &binds).await {
            Ok(live) => live.into_iter().next(),
            Err(error) => {
                tracing::warn!(%error, "the live instances of a declaration could not be read");
                return DurableOutcome::Unsettled;
            }
        };
        let Some(current) = current else {
            return DurableOutcome::Ended;
        };
        if current.instance != end.observed {
            return DurableOutcome::Conflict {
                current: current.instance,
            };
        }
        match self.remove_durable(owner, current.instance, cause).await {
            Ok(()) | Err(DurableCallError::Unknown(_)) => DurableOutcome::Ended,
            Err(error) => {
                tracing::warn!(%error, instance = current.instance, "a waking query could not be ended");
                DurableOutcome::Unsettled
            }
        }
    }

    /// What became of each of `owner`'s `declarations`, absent when the store could not say, so the client lists them again at its next attach.
    async fn list(
        &self,
        owner: SessionId,
        declarations: &[DurableListed],
    ) -> Option<Vec<DurableState>> {
        let Some((store, _)) = self.durable_store().await else {
            return Some(vec![DurableState::Unknown; declarations.len()]);
        };
        let mut states = Vec::with_capacity(declarations.len());
        for listed in declarations {
            match listed_state(&store, owner, listed).await {
                Ok(state) => states.push(state),
                Err(error) => {
                    tracing::warn!(%error, "a session's declarations could not be listed");
                    return None;
                }
            }
        }
        Some(states)
    }
}

/// Tell each attached owner in `sessions` of `retired` that its instance retired, except for the causes its own call answered.
pub(super) async fn tell_retired(
    sessions: &tokio::sync::Mutex<HashMap<SessionId, LiveSession>>,
    retired: Vec<(u64, SessionId, Retirement)>,
) {
    if retired.is_empty() {
        return;
    }
    let sessions = sessions.lock().await;
    for (instance, owner, cause) in retired {
        if matches!(
            cause,
            Retirement::Released | Retirement::Replaced | Retirement::Kept
        ) {
            continue;
        }
        if let Some(live) = sessions.get(&owner) {
            let _ = live
                .tx
                .send(Outbound::Control(ControlMessage::DurableRetired(
                    DurableRetired {
                        instance,
                        cause: cause.into(),
                    },
                )));
        }
    }
}
