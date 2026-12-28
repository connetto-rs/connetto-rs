//! The Postgres binds of uploaded values, each given its column's declared
//! type as the served catalog states it.

use bigdecimal::BigDecimal;
use connetto_core::quote_ident;
use diesel::QueryResult;
use diesel::pg::Pg;
use diesel::query_builder::{AstPass, Query, QueryFragment, QueryId};
use diesel_async::RunQueryDsl;
use sql_traits::prelude::DataTypeLike as _;
use sqlite_diff_rs::{Adapter, Binder, DefaultBinder, Value};
use subql::backend::{Postgres, ScalarFamily};
use subql::patchset::{PgAdapter, bind_as};
use subql::{ColumnLike as _, PgDieselDatabase, catalog_helpers};

use crate::materializer::MaterializerError;

/// One boxed bind of an uploaded value.
pub(crate) type UploadBind<'value> = Box<dyn Binder<Pg> + Send + 'value>;

/// The catalog's Postgres binds, casting to its declared type a value whose
/// domain Postgres does not assign from the replica's form of it.
///
/// The value is read as the domain's base type first, since a cast of the
/// replica's form is refused for a `uuid` blob or an integer boolean and
/// takes a decimal's minor units for its value.
pub(crate) struct UploadBinds<'db> {
    catalog: &'db PgDieselDatabase,
    native: PgAdapter<'db>,
}

impl<'db> UploadBinds<'db> {
    /// # Errors
    ///
    /// [`MaterializerError::Catalog`] when the catalog fails to yield a
    /// table's columns.
    pub(crate) fn new(catalog: &'db PgDieselDatabase) -> Result<Self, MaterializerError> {
        let native =
            PgAdapter::new(catalog).map_err(|err| MaterializerError::Catalog(err.to_string()))?;
        Ok(Self { catalog, native })
    }

    /// The name of the column at `ordinal` of `table` beside its bind of
    /// `value`.
    ///
    /// # Errors
    ///
    /// When the value is not in the replica's form of the column's type.
    pub(crate) fn column<'value>(
        &'value self,
        table: &str,
        ordinal: usize,
        value: &'value Value<String, Vec<u8>>,
    ) -> QueryResult<(&'value str, UploadBind<'value>)> {
        let name = Adapter::<Pg, String, Vec<u8>>::column_name(self, table, ordinal);
        Ok((name, self.bind(table, ordinal, value)?))
    }

    /// [`Self::column`] for the column of `table` named `name`.
    ///
    /// # Errors
    ///
    /// [`MaterializerError::Catalog`] when the catalog has no such column, and
    /// [`MaterializerError::Apply`] when the value is not in the replica's form
    /// of the column's type.
    pub(crate) fn column_named<'value>(
        &'value self,
        table: &str,
        name: &str,
        value: &'value Value<String, Vec<u8>>,
    ) -> Result<(&'value str, UploadBind<'value>), MaterializerError> {
        let ordinal = catalog_helpers::table_id::<Postgres>(self.catalog, table)
            .and_then(|table| catalog_helpers::column_id::<Postgres>(self.catalog, table, name))
            .ok_or_else(|| MaterializerError::Catalog(format!("no column {table}.{name}")))?;
        Ok(self.column(table, usize::from(ordinal), value)?)
    }

    /// `value` read as the base type of the domain at `ordinal` of `table` and
    /// cast to the domain, or [`None`] when the native bind serves it.
    ///
    /// A domain over a string, a number or `bytea` is left to Postgres's
    /// assignment, which refuses a value too long for the domain where an
    /// explicit cast truncates it.
    fn domain_bind<'value, S, B>(
        &self,
        table: &str,
        ordinal: usize,
        value: &'value Value<S, B>,
    ) -> Option<UploadBind<'value>>
    where
        S: AsRef<str> + Sync,
        B: AsRef<[u8]> + Sync,
    {
        let table = catalog_helpers::table_id::<Postgres>(self.catalog, table)?;
        let declared = catalog_helpers::table_columns(self.catalog, table)
            .ok()?
            .nth(ordinal)?
            .data_type(self.catalog);
        let base = declared.base_type(self.catalog)?;
        let family = catalog_helpers::classify_scalar_kind::<Postgres>(&base.name(self.catalog))
            .and_then(|kind| kind.family())?;
        let value: UploadBind<'value> = match (family, value) {
            (ScalarFamily::Bool, Value::Integer(flag)) => {
                bind_as::<diesel::sql_types::Bool, bool>(*flag != 0)
            }
            (ScalarFamily::Uuid, Value::Blob(bytes)) => {
                bind_as::<diesel::sql_types::Uuid, uuid::Uuid>(
                    uuid::Uuid::from_slice(bytes.as_ref()).ok()?,
                )
            }
            (ScalarFamily::Decimal, Value::Integer(units)) => {
                let scale = catalog_helpers::minor_unit_scale(self.catalog, base)?;
                bind_as::<diesel::sql_types::Numeric, BigDecimal>(BigDecimal::new(
                    (*units).into(),
                    i64::from(scale),
                ))
            }
            (
                ScalarFamily::Uuid
                | ScalarFamily::Decimal
                | ScalarFamily::Date
                | ScalarFamily::Time
                | ScalarFamily::Timestamp
                | ScalarFamily::TimestampTz
                | ScalarFamily::Interval
                | ScalarFamily::Json
                | ScalarFamily::Jsonb,
                Value::Text(_),
            ) => Box::new(DefaultBinder::from(value)),
            _ => return None,
        };
        Some(Box::new(DeclaredCast {
            declared: declared.name(self.catalog).into_owned(),
            value,
        }))
    }
}

impl<S, B> Adapter<Pg, S, B> for UploadBinds<'_>
where
    S: AsRef<str> + Sync,
    B: AsRef<[u8]> + Sync,
{
    fn column_name(&self, table_name: &str, column_index: usize) -> &str {
        Adapter::<Pg, S, B>::column_name(&self.native, table_name, column_index)
    }

    fn bind<'value>(
        &self,
        table_name: &str,
        column_index: usize,
        value: &'value Value<S, B>,
    ) -> QueryResult<UploadBind<'value>> {
        match self.domain_bind(table_name, column_index, value) {
            Some(bind) => Ok(bind),
            None => self.native.bind(table_name, column_index, value),
        }
    }
}

/// `CAST(value AS declared)`, `declared` as Postgres prints the type's name.
struct DeclaredCast<'value> {
    declared: String,
    value: UploadBind<'value>,
}

impl Binder<Pg> for DeclaredCast<'_> {
    fn walk<'bind>(&'bind self, output: &mut AstPass<'_, 'bind, Pg>) -> QueryResult<()> {
        output.push_sql("CAST(");
        self.value.walk(output)?;
        output.push_sql(" AS ");
        output.push_sql(&self.declared);
        output.push_sql(")");
        Ok(())
    }
}

/// A one-column read of the rows of a table whose columns equal uploaded
/// values, `head column = value AND … tail`, answering `Answer`.
pub(crate) struct MatchingRows<'query, Answer> {
    head: String,
    columns: Vec<(&'query str, UploadBind<'query>)>,
    tail: &'static str,
    answer: core::marker::PhantomData<fn() -> Answer>,
}

impl<'query> MatchingRows<'query, diesel::sql_types::Bool> {
    /// Whether a row of `table` equals `columns`.
    pub(crate) fn exists(table: &str, columns: Vec<(&'query str, UploadBind<'query>)>) -> Self {
        Self {
            head: format!("SELECT EXISTS(SELECT 1 FROM {} WHERE ", quote_ident(table)),
            columns,
            tail: ")",
            answer: core::marker::PhantomData,
        }
    }
}

impl<'query> MatchingRows<'query, diesel::sql_types::Text> {
    /// The row of `table` equal to `columns` as the text of a JSON object
    /// holding `select_list`.
    pub(crate) fn json(
        table: &str,
        select_list: &str,
        columns: Vec<(&'query str, UploadBind<'query>)>,
    ) -> Self {
        Self {
            head: format!(
                "SELECT row_to_json(r)::text FROM (SELECT {select_list} FROM {} t WHERE ",
                quote_ident(table)
            ),
            columns,
            tail: ") r LIMIT 1",
            answer: core::marker::PhantomData,
        }
    }
}

impl<Answer> QueryId for MatchingRows<'_, Answer> {
    type QueryId = ();
    const HAS_STATIC_QUERY_ID: bool = false;
}

impl<Answer> Query for MatchingRows<'_, Answer> {
    type SqlType = Answer;
}

impl<Answer, Connection> RunQueryDsl<Connection> for MatchingRows<'_, Answer> {}

impl<Answer> QueryFragment<Pg> for MatchingRows<'_, Answer> {
    fn walk_ast<'bind>(&'bind self, mut output: AstPass<'_, 'bind, Pg>) -> QueryResult<()> {
        output.unsafe_to_cache_prepared();
        output.push_sql(&self.head);
        for (index, (column, value)) in self.columns.iter().enumerate() {
            if index != 0 {
                output.push_sql(" AND ");
            }
            output.push_identifier(column)?;
            output.push_sql(" = ");
            value.walk(&mut output)?;
        }
        output.push_sql(self.tail);
        Ok(())
    }
}
