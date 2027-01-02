//! The fixed SQL functions that fork, refresh, submit, accept, dismiss,
//! withdraw and publish a root.
//!
//! The application's generated migrations define each function once for every
//! table with forks. Each one refuses what the caller may not do and takes
//! the root's table as a value, so the server holds no application code.

use connetto_core::RetryPolicy;
use connetto_core::messages::{
    AcceptProposal, ConflictingCell, DismissProposal, ForkRoot, PublishRoot, RefreshFork,
    ResourceKey, SubmitFork, SuggestionOutcome, SuggestionRefusal, WithdrawFork,
};
use diesel::QueryResult;
use diesel::pg::sql_state;
use diesel::result::{Error, SqlStateClass};
use diesel::sql_types::{Array, BigInt, Nullable, Record, SqlType, Text};
use diesel_async::pooled_connection::bb8::Pool;
use diesel_async::{AsyncPgConnection, RunQueryDsl as _};
use rosetta_uuid::sql_types::Uuid as IdentifierSql;

use crate::capability::CallerBinding;
use crate::reexec::{ReadFailure, diesel_failure};
use crate::session::retry_ms;

/// PostgreSQL's `void`, the return type of a function that answers nothing.
#[derive(Debug, Clone, Copy, SqlType)]
#[diesel(postgres_type(oid = 2278, array_oid = 0))]
pub struct Void;

/// A key as the fixed functions answer one.
type KeySql = Record<(IdentifierSql, IdentifierSql)>;

/// A conflict as `connetto_accept` answers one, its table, its row key and
/// its column.
type ConflictSql = Record<(Text, Array<Text>, Nullable<Text>)>;

#[diesel::expression::functions::declare_sql_function]
extern "SQL" {
    /// Fork a live root, answering the fork.
    #[sql_name = "public.connetto_fork"]
    fn connetto_fork(
        root_table: Text,
        live_namespace_id: IdentifierSql,
        live_id: IdentifierSql,
        open_fork_cap: BigInt,
    ) -> KeySql;
    /// Merge the live root into a fork, answering the fork's new savepoint.
    #[sql_name = "public.connetto_refresh"]
    fn connetto_refresh(
        root_table: Text,
        fork_namespace_id: IdentifierSql,
        fork_id: IdentifierSql,
    ) -> KeySql;
    /// Submit a fork, answering its proposal.
    #[sql_name = "public.connetto_submit"]
    fn connetto_submit(
        root_table: Text,
        fork_namespace_id: IdentifierSql,
        fork_id: IdentifierSql,
        user_ids: Array<IdentifierSql>,
        grantee_namespace_ids: Array<IdentifierSql>,
        grantee_ids: Array<IdentifierSql>,
    ) -> KeySql;
    /// Accept a proposal, answering a row per conflict when nothing was
    /// written.
    #[sql_name = "public.connetto_accept"]
    fn connetto_accept(
        root_table: Text,
        proposal_namespace_id: IdentifierSql,
        proposal_id: IdentifierSql,
    ) -> ConflictSql;
    /// Dismiss the submission of a proposal.
    #[sql_name = "public.connetto_dismiss"]
    fn connetto_dismiss(
        root_table: Text,
        proposal_namespace_id: IdentifierSql,
        proposal_id: IdentifierSql,
    ) -> Void;
    /// Withdraw the open submission of a fork.
    #[sql_name = "public.connetto_withdraw"]
    fn connetto_withdraw(
        root_table: Text,
        fork_namespace_id: IdentifierSql,
        fork_id: IdentifierSql,
    ) -> Void;
    /// Publish a live root, answering its newest revision.
    #[sql_name = "public.connetto_publish"]
    fn connetto_publish(
        root_table: Text,
        live_namespace_id: IdentifierSql,
        live_id: IdentifierSql,
    ) -> KeySql;
}

/// One request, as the client sent it.
#[derive(Debug)]
pub(crate) enum SuggestionRequest {
    Fork(ForkRoot),
    Refresh(RefreshFork),
    Submit(SubmitFork),
    Accept(AcceptProposal),
    Dismiss(DismissProposal),
    Withdraw(WithdrawFork),
    Publish(PublishRoot),
}

impl SuggestionRequest {
    /// The client's correlation token.
    pub(crate) fn request_id(&self) -> &str {
        match self {
            Self::Fork(request) => &request.request_id,
            Self::Refresh(request) => &request.request_id,
            Self::Submit(request) => &request.request_id,
            Self::Accept(request) => &request.request_id,
            Self::Dismiss(request) => &request.request_id,
            Self::Withdraw(request) => &request.request_id,
            Self::Publish(request) => &request.request_id,
        }
    }

    /// Call the operation's function on `connection`, inside the caller's
    /// transaction.
    async fn call(
        &self,
        connection: &mut AsyncPgConnection,
        open_fork_cap: u32,
    ) -> QueryResult<SuggestionOutcome> {
        match self {
            Self::Fork(ForkRoot {
                root_table, live, ..
            }) => diesel::select(connetto_fork(
                root_table,
                live.namespace_id,
                live.id,
                i64::from(open_fork_cap),
            ))
            .get_result(connection)
            .await
            .map(|fork| SuggestionOutcome::Forked(key(fork))),
            Self::Refresh(RefreshFork {
                root_table, fork, ..
            }) => diesel::select(connetto_refresh(root_table, fork.namespace_id, fork.id))
                .get_result(connection)
                .await
                .map(|savepoint| SuggestionOutcome::Refreshed(key(savepoint))),
            Self::Submit(SubmitFork {
                root_table,
                fork,
                users,
                grantees,
                ..
            }) => {
                let (grantee_namespaces, grantee_ids): (Vec<_>, Vec<_>) = grantees
                    .iter()
                    .map(|grantee| (grantee.namespace_id, grantee.id))
                    .unzip();
                diesel::select(connetto_submit(
                    root_table,
                    fork.namespace_id,
                    fork.id,
                    users,
                    grantee_namespaces,
                    grantee_ids,
                ))
                .get_result(connection)
                .await
                .map(|proposal| SuggestionOutcome::Submitted(key(proposal)))
            }
            Self::Accept(AcceptProposal {
                root_table,
                proposal,
                ..
            }) => {
                let conflicts: Vec<(String, Vec<String>, Option<String>)> = diesel::select(
                    connetto_accept(root_table, proposal.namespace_id, proposal.id),
                )
                .load(connection)
                .await?;
                if conflicts.is_empty() {
                    return Ok(SuggestionOutcome::Accepted);
                }
                Ok(SuggestionOutcome::Conflicts(
                    conflicts
                        .into_iter()
                        .map(|(table, row_key, column)| ConflictingCell {
                            table,
                            row_key,
                            column,
                        })
                        .collect(),
                ))
            }
            Self::Dismiss(DismissProposal {
                root_table,
                proposal,
                ..
            }) => diesel::select(connetto_dismiss(
                root_table,
                proposal.namespace_id,
                proposal.id,
            ))
            .execute(connection)
            .await
            .map(|_| SuggestionOutcome::Dismissed),
            Self::Withdraw(WithdrawFork {
                root_table, fork, ..
            }) => diesel::select(connetto_withdraw(root_table, fork.namespace_id, fork.id))
                .execute(connection)
                .await
                .map(|_| SuggestionOutcome::Withdrawn),
            Self::Publish(PublishRoot {
                root_table, live, ..
            }) => diesel::select(connetto_publish(root_table, live.namespace_id, live.id))
                .get_result(connection)
                .await
                .map(|revision| SuggestionOutcome::Published(key(revision))),
        }
    }
}

/// The wire key of a row the database answered.
fn key((namespace_id, id): (rosetta_uuid::Uuid, rosetta_uuid::Uuid)) -> ResourceKey {
    ResourceKey { namespace_id, id }
}

/// Settle `request` as the caller `binding` renders, one transaction per run.
///
/// The functions wait for each other's locks and then read what the other
/// committed, which only `READ COMMITTED` shows them, so the transaction
/// names it whatever the database's default is. A run PostgreSQL cancelled
/// for a deadlock or a serialization failure rolled back whole, so the
/// request runs again while `retry` allows. Every other failure is answered
/// at once.
pub(crate) async fn settle(
    pool: &Pool<AsyncPgConnection>,
    binding: CallerBinding,
    request: SuggestionRequest,
    open_fork_cap: u32,
    retry: &RetryPolicy,
) -> SuggestionOutcome {
    let request_id = request.request_id();
    let mut episode = retry.start();
    let error = loop {
        let mut connection = match pool.get().await {
            Ok(connection) => connection,
            Err(error) => {
                tracing::warn!(request_id, %error, "a suggestion request could not reach the database");
                return SuggestionOutcome::Refused(SuggestionRefusal::Unavailable);
            }
        };
        let settled = connection
            .build_transaction()
            .read_committed()
            .run::<_, Error, _>(async |connection| {
                binding.apply(connection).await?;
                request.call(connection, open_fork_cap).await
            })
            .await;
        drop(connection);
        let error = match settled {
            Ok(outcome) => return outcome,
            Err(error) => error,
        };
        if !cancelled(&error) {
            break error;
        }
        let Some(wait) = episode.next_wait() else {
            break error;
        };
        tracing::warn!(request_id, %error, wait_ms = retry_ms(wait), "PostgreSQL cancelled a suggestion request, running it again");
        // The backoff is the wait itself, which no event ends.
        tokio::time::sleep(wait).await;
    };
    let forks = matches!(request, SuggestionRequest::Fork(_));
    let refusal = refusal(&error, forks.then_some(open_fork_cap));
    log_refusal(request_id, &error, &refusal);
    SuggestionOutcome::Refused(refusal)
}

/// Whether PostgreSQL cancelled the transaction to break a deadlock or to
/// keep transactions serializable, which rolls it back whole.
fn cancelled(error: &Error) -> bool {
    let Error::DatabaseError(_, information) = error else {
        return false;
    };
    information.sqlstate().is_some_and(|state| {
        state == sql_state::T_R_DEADLOCK_DETECTED || state == sql_state::T_R_SERIALIZATION_FAILURE
    })
}

/// Log why `request_id` was answered with `refusal`, loudly where the client
/// hears no reason.
fn log_refusal(request_id: &str, error: &Error, refusal: &SuggestionRefusal) {
    match refusal {
        SuggestionRefusal::Failed => {
            tracing::error!(request_id, %error, "a suggestion request failed");
        }
        SuggestionRefusal::NotAllowed | SuggestionRefusal::Unavailable => {
            tracing::warn!(request_id, %error, "a suggestion request was refused");
        }
        _ => tracing::debug!(request_id, %error, "a suggestion request was refused"),
    }
}

/// The refusal `error` answers, `open_fork_cap` being the cap a fork was
/// made under.
fn refusal(error: &Error, open_fork_cap: Option<u32>) -> SuggestionRefusal {
    if let Error::DatabaseError(_, information) = error
        && let Some(state) = information.sqlstate()
    {
        let detail = || information.message().to_owned();
        match (state, open_fork_cap) {
            (sql_state::NO_DATA_FOUND, _) => return SuggestionRefusal::NotFound,
            (sql_state::INSUFFICIENT_PRIVILEGE, _) => return SuggestionRefusal::NotAllowed,
            (sql_state::OBJECT_NOT_IN_PREREQUISITE_STATE, _) => {
                return SuggestionRefusal::NotReady { detail: detail() };
            }
            (sql_state::INVALID_PARAMETER_VALUE, _) => {
                return SuggestionRefusal::Invalid { detail: detail() };
            }
            (sql_state::CONFIGURATION_LIMIT_EXCEEDED, Some(cap)) => {
                return SuggestionRefusal::OpenForkCap { cap };
            }
            (sql_state::LOCK_NOT_AVAILABLE, _) => return SuggestionRefusal::Unavailable,
            _ if state.class() == SqlStateClass::INTEGRITY_CONSTRAINT_VIOLATION => {
                return SuggestionRefusal::Constraint { detail: detail() };
            }
            _ => {}
        }
    }
    match diesel_failure(error) {
        ReadFailure::Transient | ReadFailure::Timeout => SuggestionRefusal::Unavailable,
        ReadFailure::Deterministic | ReadFailure::Other => SuggestionRefusal::Failed,
    }
}

#[cfg(test)]
mod tests {
    use core::time::Duration;
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    use connetto_core::SessionId;
    use connetto_core::auth::Principal;
    use diesel::result::DatabaseErrorKind;
    use diesel_async::pooled_connection::AsyncDieselConnectionManager;
    use tracing::instrument::WithSubscriber as _;

    use super::*;
    use crate::capability::BindingSettings;
    use crate::reexec::coded_error;

    /// What a test logged, every level included.
    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<u8>>>);

    impl Write for Log {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("the log").write(bytes)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Log {
        fn subscriber(&self) -> impl tracing::Subscriber + Send + Sync + use<> {
            let log = self.clone();
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::DEBUG)
                .with_ansi(false)
                .with_writer(move || log.clone())
                .finish()
        }

        fn text(&self) -> String {
            String::from_utf8(self.0.lock().expect("the log").clone()).expect("the log is text")
        }
    }

    /// An operator finds the database's reason under the request's id, at a
    /// level that stands out where the client was told none.
    #[test]
    fn a_refusal_without_a_reason_is_logged_with_one() {
        for (code, level) in [
            ("42883", "ERROR"),
            ("42501", "WARN"),
            ("40P01", "WARN"),
            ("P0002", "DEBUG"),
        ] {
            let log = Log::default();
            let error = coded_error(DatabaseErrorKind::Unknown, code, "the reason");
            tracing::subscriber::with_default(log.subscriber(), || {
                log_refusal("logged-request", &error, &refusal(&error, None));
            });
            let text = log.text();
            for part in [level, "the reason", "logged-request"] {
                assert!(text.contains(part), "{code} logged {text}");
            }
        }
    }

    /// The states no request test raises. A caller told `Failed` has no
    /// reason to try again, so an outage must never read as one.
    #[test]
    fn a_passing_outage_is_unavailable_and_a_defect_failed() {
        let answered = |code| {
            refusal(
                &coded_error(DatabaseErrorKind::Unknown, code, "detail"),
                Some(3),
            )
        };
        for code in ["40P01", "55P03", "57014", "57P01", "08006", "40001"] {
            assert_eq!(answered(code), SuggestionRefusal::Unavailable, "{code}");
        }
        for code in ["42883", "XX000"] {
            assert_eq!(answered(code), SuggestionRefusal::Failed, "{code}");
        }
        // PostgreSQL raises the cap's state for its own limits too, which
        // only a fork reads as the cap.
        let limit = coded_error(DatabaseErrorKind::Unknown, "53400", "detail");
        assert_eq!(
            refusal(&limit, Some(3)),
            SuggestionRefusal::OpenForkCap { cap: 3 }
        );
        assert_eq!(refusal(&limit, None), SuggestionRefusal::Failed);
        // An answer that does not decode carries no state.
        assert_eq!(refusal(&Error::NotFound, None), SuggestionRefusal::Failed);
    }

    /// Only a transaction PostgreSQL rolled back whole runs again. A lost
    /// connection can hide a commit, so running it again could apply a
    /// request twice.
    #[test]
    fn only_a_cancelled_transaction_runs_again() {
        for code in ["40P01", "40001"] {
            let error = coded_error(DatabaseErrorKind::Unknown, code, "detail");
            assert!(cancelled(&error), "{code}");
        }
        for code in [
            "08006", "08000", "57014", "57P01", "55P03", "40002", "XX000",
        ] {
            let error = coded_error(DatabaseErrorKind::Unknown, code, "detail");
            assert!(!cancelled(&error), "{code}");
        }
        assert!(!cancelled(&Error::NotFound));
    }

    #[tokio::test]
    async fn an_unreachable_database_answers_unavailable() {
        let pool = Pool::builder()
            .connection_timeout(Duration::from_millis(50))
            .build_unchecked(AsyncDieselConnectionManager::new(
                "postgres://nobody@127.0.0.1:9/none",
            ));
        let caller = Principal::unidentified(SessionId::from_uuid(uuid::Uuid::nil()));
        let key = ResourceKey {
            namespace_id: rosetta_uuid::Uuid::new_v4(),
            id: rosetta_uuid::Uuid::new_v4(),
        };
        let request = SuggestionRequest::Withdraw(WithdrawFork {
            request_id: "unreachable".to_owned(),
            root_table: "recipes".to_owned(),
            fork: key,
        });
        let log = Log::default();
        let outcome = settle(
            &pool,
            CallerBinding::of(&caller, &BindingSettings::default()),
            request,
            1,
            &RetryPolicy::new(),
        )
        .with_subscriber(log.subscriber())
        .await;
        assert_eq!(
            outcome,
            SuggestionOutcome::Refused(SuggestionRefusal::Unavailable)
        );
        let text = log.text();
        assert!(
            text.contains("WARN") && text.contains("unreachable"),
            "{text}"
        );
    }
}
