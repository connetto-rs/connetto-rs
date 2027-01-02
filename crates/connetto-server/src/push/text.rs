//! Alert texts the server makes from the current rows of a waking query.

use crate::authn::{AuthService, AuthStoreError, provider::BoxFuture};
use crate::capability::{BindingSettings, CallerBinding};
use crate::materializer::{
    Materializer, MaterializerError, ReadConnector, RuntimeWritableCatalog, TranslatedQuery,
};
use crate::reexec::{ReadFailure, diesel_failure, statement_timeout_ms};
use crate::schema::ConnettoSchema;
use crate::snapshot::{attach_binds, page_sql};
use connetto_core::SessionId;
use connetto_core::auth::{AuthContext, CallerKind, Principal, Subject, VerifiedSession};
use connetto_core::messages::SqliteValue;
use core::error::Error;
use core::panic::AssertUnwindSafe;
use core::time::Duration;
use diesel::query_builder::{BoxedSqlQuery, SqlQuery};
use diesel::{QueryResult, QueryableByName, pg::Pg, sql_query};
use diesel_async::pooled_connection::bb8::Pool;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use futures_util::FutureExt as _;
use std::collections::HashMap;
use std::sync::Arc;

const DEFAULT_ROW_LIMIT: u32 = 100;

/// The current rows of a waking query, as its owner may read them.
#[derive(Debug)]
pub struct AlertRows<'rows, Row> {
    /// The rows, at most as many as [`AlertText::with_row_limit`] allows.
    pub rows: &'rows [Row],
    /// Whether the query has further rows.
    pub more: bool,
}

impl<Row> Clone for AlertRows<'_, Row> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<Row> Copy for AlertRows<'_, Row> {}

type TextError = Box<dyn Error + Send + Sync>;
type MakeText<'text> = Box<dyn FnOnce() -> Result<String, TextError> + Send + 'text>;

/// Loads the rows of a query, the struct they decode into erased.
trait LoadRows: Send + Sync {
    /// Loads `query`, answering what makes the text, so the connection is free before it runs.
    fn load<'load, 'text: 'load>(
        &'text self,
        connection: &'load mut AsyncPgConnection,
        query: BoxedSqlQuery<'static, Pg, SqlQuery>,
        row_limit: u32,
    ) -> BoxFuture<'load, QueryResult<MakeText<'text>>>;
}

struct Typed<Row, Text> {
    text: Text,
    row: core::marker::PhantomData<fn() -> Row>,
}

impl<Row, Failure, Text> LoadRows for Typed<Row, Text>
where
    Row: QueryableByName<Pg> + Send + 'static,
    Failure: Into<TextError>,
    Text: Fn(AlertRows<'_, Row>) -> Result<String, Failure> + Send + Sync,
{
    fn load<'load, 'text: 'load>(
        &'text self,
        connection: &'load mut AsyncPgConnection,
        query: BoxedSqlQuery<'static, Pg, SqlQuery>,
        row_limit: u32,
    ) -> BoxFuture<'load, QueryResult<MakeText<'text>>> {
        Box::pin(async move {
            let mut rows: Vec<Row> = query.load(connection).await?;
            let row_limit = usize::try_from(row_limit).unwrap_or(usize::MAX);
            let more = rows.len() > row_limit;
            rows.truncate(row_limit);
            Ok(
                Box::new(move || (self.text)(AlertRows { rows: &rows, more }).map_err(Into::into))
                    as MakeText<'text>,
            )
        })
    }
}

/// How the server makes the alert text of one waking query.
///
/// ```
/// use connetto_server::{AlertRows, AlertText};
///
/// #[derive(diesel::QueryableByName)]
/// struct Message {
///     #[diesel(sql_type = diesel::sql_types::Text)]
///     author: String,
/// }
///
/// let text = AlertText::new("New messages", |messages: AlertRows<'_, Message>| {
///     match messages.rows {
///         [] => Err("no message"),
///         [message] if !messages.more => Ok(format!("A message from {}", message.author)),
///         _ => Ok("Several messages".to_owned()),
///     }
/// })
/// .with_row_limit(1);
/// ```
#[derive(Clone)]
pub struct AlertText {
    rows: Arc<dyn LoadRows>,
    fixed: String,
    row_limit: u32,
}

impl core::fmt::Debug for AlertText {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("AlertText")
            .field("fixed", &self.fixed)
            .field("row_limit", &self.row_limit)
            .finish_non_exhaustive()
    }
}

impl AlertText {
    /// The text `text` makes from the query's rows, or `fixed` when it fails or
    /// panics, or when the rows cannot be read or do not decode into `Row`.
    ///
    /// An empty text leaves the query without one. `text` runs on the async
    /// runtime, so it must not block.
    pub fn new<Row, Failure, Text>(fixed: impl Into<String>, text: Text) -> Self
    where
        Row: QueryableByName<Pg> + Send + 'static,
        Failure: Into<Box<dyn Error + Send + Sync>> + 'static,
        Text: Fn(AlertRows<'_, Row>) -> Result<String, Failure> + Send + Sync + 'static,
    {
        Self {
            rows: Arc::new(Typed {
                text,
                row: core::marker::PhantomData,
            }),
            fixed: fixed.into(),
            row_limit: DEFAULT_ROW_LIMIT,
        }
    }

    /// Reads at most `row_limit` rows, 100 by default.
    #[must_use]
    pub const fn with_row_limit(mut self, row_limit: u32) -> Self {
        self.row_limit = row_limit;
        self
    }
}

/// The deployment's alert texts by the name of their waking query.
pub(crate) type AlertTexts = HashMap<String, AlertText>;

/// Who a session's waking queries are read as.
pub(crate) trait Callers: Send + Sync {
    /// The caller `session` signed in, `None` when it has no login.
    fn caller(
        &self,
        session: SessionId,
    ) -> BoxFuture<'_, Result<Option<Principal>, AuthStoreError>>;
}

impl<D: ConnettoSchema> Callers for AuthService<D> {
    fn caller(
        &self,
        session: SessionId,
    ) -> BoxFuture<'_, Result<Option<Principal>, AuthStoreError>> {
        Box::pin(async move {
            Ok(self.session_record(session).await?.map(|record| {
                let mut caller = Principal::unidentified(session);
                let accepted = caller.accept(Subject::Identity(VerifiedSession {
                    context: Some(AuthContext::new(record.user_id)),
                    acting_app: None,
                    session_id: session,
                    bot_list: None,
                    verified_email: record.verified_email,
                }));
                debug_assert!(
                    accepted.is_ok(),
                    "a fresh principal takes its first identity"
                );
                caller
            }))
        })
    }
}

/// Translates a stored waking query as a live subscription of it is.
pub(crate) trait Translate: Send + Sync {
    /// The Postgres form of `query` for a caller of `kind`.
    fn translate<'query>(
        &'query self,
        query: &'query str,
        kind: CallerKind,
    ) -> BoxFuture<'query, Result<TranslatedQuery, MaterializerError>>;
}

impl<C: ReadConnector + 'static> Translate
    for tokio::sync::Mutex<Materializer<RuntimeWritableCatalog, C>>
{
    fn translate<'query>(
        &'query self,
        query: &'query str,
        kind: CallerKind,
    ) -> BoxFuture<'query, Result<TranslatedQuery, MaterializerError>> {
        Box::pin(async move { self.lock().await.translate_subscription(query, Some(kind)) })
    }
}

/// Why a text could not be made.
#[derive(Debug, thiserror::Error)]
pub(crate) enum AlertTextError {
    #[error("the owner could not be read: {0}")]
    Owner(#[from] AuthStoreError),
    #[error("no connection to read the rows on: {0}")]
    Connection(#[source] diesel_async::pooled_connection::bb8::RunError),
    #[error("the query does not translate: {0}")]
    Query(#[from] MaterializerError),
    #[error("the stored binds do not decode: {0}")]
    Binds(#[from] serde_json::Error),
    #[error("the rows could not be read: {0}")]
    Rows(#[from] diesel::result::Error),
    #[error("the function failed: {0}")]
    Function(#[source] TextError),
    #[error("the function panicked")]
    Panicked,
}

impl AlertTextError {
    /// Whether the same call may succeed later.
    fn is_transient(&self) -> bool {
        match self {
            Self::Owner(_) | Self::Connection(_) => true,
            Self::Rows(error) => diesel_failure(error) == ReadFailure::Transient,
            Self::Query(_) | Self::Binds(_) | Self::Function(_) | Self::Panicked => false,
        }
    }
}

/// Reads the rows of changed waking queries as their owner and makes their texts.
pub(crate) struct TextMaker {
    pub(crate) texts: Arc<AlertTexts>,
    pub(crate) callers: Arc<dyn Callers>,
    pub(crate) queries: Arc<dyn Translate>,
    pub(crate) reader: Pool<AsyncPgConnection>,
    pub(crate) binding: BindingSettings,
    pub(crate) timeout: Duration,
}

impl TextMaker {
    /// Whether the query `name` has a text.
    pub(crate) fn makes(&self, name: &str) -> bool {
        self.texts.contains_key(name)
    }

    /// Who `session`'s queries are read as, `None` when it has no login.
    pub(crate) async fn caller(
        &self,
        session: SessionId,
    ) -> Result<Option<Principal>, AlertTextError> {
        Ok(self.callers.caller(session).await?)
    }

    /// The text of the query `name` for `caller`, `None` when the deployment makes none for it.
    ///
    /// # Errors
    ///
    /// The failure, when the same call may succeed later.
    pub(crate) async fn text(
        &self,
        caller: &Principal,
        name: &str,
        query: &str,
        binds: serde_json::Value,
    ) -> Result<Option<String>, AlertTextError> {
        let Some(text) = self.texts.get(name) else {
            tracing::warn!(name, "no function makes the text of a waking query");
            return Ok(None);
        };
        match AssertUnwindSafe(self.make(text, caller, query, binds))
            .catch_unwind()
            .await
            .unwrap_or(Err(AlertTextError::Panicked))
        {
            Ok(made) => Ok(Some(made)),
            Err(error) if error.is_transient() => Err(error),
            Err(error) => {
                tracing::warn!(%error, name, "a waking query shows its fixed text");
                Ok(Some(text.fixed.clone()))
            }
        }
    }

    async fn make(
        &self,
        text: &AlertText,
        caller: &Principal,
        query: &str,
        binds: serde_json::Value,
    ) -> Result<String, AlertTextError> {
        let translated = self.queries.translate(query, caller.kind()).await?;
        let binds: Vec<SqliteValue> = serde_json::from_value(binds)?;
        let limited = page_sql(
            &translated.read_sql,
            &[],
            None,
            text.row_limit.saturating_add(1),
        );
        // The client wrote the query, so no `table!` names what it reads.
        let rows = attach_binds(
            sql_query(limited).into_boxed::<Pg>(),
            &translated.binds(&binds),
        )?;
        let binding = CallerBinding::of(caller, &self.binding);
        let timeout_ms = statement_timeout_ms(self.timeout);
        let make = {
            let mut connection = self
                .reader
                .get()
                .await
                .map_err(AlertTextError::Connection)?;
            connection
                .transaction::<_, diesel::result::Error, _>(async move |connection| {
                    sql_query("SET TRANSACTION READ ONLY")
                        .execute(connection)
                        .await?;
                    sql_query(format!("SET LOCAL statement_timeout = {timeout_ms}"))
                        .execute(connection)
                        .await?;
                    binding.apply(connection).await?;
                    text.rows.load(connection, rows, text.row_limit).await
                })
                .await?
        };
        make().map_err(AlertTextError::Function)
    }
}
