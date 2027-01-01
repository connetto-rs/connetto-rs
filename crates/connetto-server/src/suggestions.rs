//! The fixed SQL functions that fork, refresh, submit, accept, dismiss,
//! withdraw and publish a root.
//!
//! The application's generated migrations define each function once for every
//! table with forks. Each one refuses what the caller may not do and takes
//! the root's table as a value, so the server holds no application code.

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
        self,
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
                    .into_iter()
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

/// Settle `request` as the caller `binding` renders, in one transaction.
///
/// The functions wait for each other's locks and then read what the other
/// committed, which only `READ COMMITTED` shows them, so the transaction
/// names it whatever the database's default is.
pub(crate) async fn settle(
    pool: &Pool<AsyncPgConnection>,
    binding: CallerBinding,
    request: SuggestionRequest,
    open_fork_cap: u32,
) -> SuggestionOutcome {
    let request_id = request.request_id().to_owned();
    let forks = matches!(request, SuggestionRequest::Fork(_));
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
        .run::<_, Error, _>(async move |connection| {
            binding.apply(connection).await?;
            request.call(connection, open_fork_cap).await
        })
        .await;
    settled.unwrap_or_else(|error| {
        let refusal = refusal(&error, forks.then_some(open_fork_cap));
        log_refusal(&request_id, &error, &refusal);
        SuggestionOutcome::Refused(refusal)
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
