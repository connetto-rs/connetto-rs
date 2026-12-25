//! The queries a [`LiveSpec`](crate::LiveSpec) builds.
//!
//! [`Watchable`] marks every typed diesel query a spec can return, and the
//! client's [`live`](ConnettoClient::live) picks the right live handle for
//! the query's shape by the type system: a row projection produces a
//! [`LiveQuery`], a scalar aggregate produces a [`LiveValue`] and a grouped
//! aggregate a [`LiveGroups`]. A misrouted query does not compile.
//!
//! The dispatch projects diesel's own aggregation discriminator: a built
//! [`SelectStatement`]'s select clause exposes its expression through
//! [`SelectClauseExpression`], and that expression's
//! [`ValidGrouping`]`<()>::IsAggregate` names one of the [`is_aggregate`]
//! markers. [`SelectionMarker`] captures both, and [`WatchDispatch`] is keyed
//! on the marker as a type parameter so the row, scalar and grouped impls
//! never overlap.
//!
//! Every computed value rests in the replica's storage form and loads through
//! diesel with the query's own SQL types, so any type that loads from the
//! query with `get_result` or `load` is a valid value, key or row type,
//! application types and composite keys included. Annotate it on the binding,
//! as with diesel's `load`.
//!
//! Boxed queries (`.into_boxed()`) erase their select clause into a trait
//! object, so no type-level marker survives boxing. A spec wraps a dynamic
//! query in [`Boxed`], [`Scalar`] or [`Groups`] instead, whose shape the
//! server checks, and a row query the server computes by re-execution in
//! [`Rows`]. A row query Diesel's DSL cannot express yet goes live as SQL
//! through [`RawSql`].

use core::future::Future;

use connetto_core::traits::{MaybeSend, Transport};
use diesel::expression::{Expression, ValidGrouping, is_aggregate};
use diesel::query_builder::{
    AsQuery, GroupByClause, NoGroupByClause, Query, QueryFragment, SelectClauseExpression,
    SelectStatement,
};
use diesel::query_dsl::methods::LoadQuery;
use diesel::sql_types::Untyped;
use diesel::sqlite::{Sqlite, SqliteConnection};

use crate::ClientError;
use crate::live::{
    ConnettoClient, LiveGroups, LiveHandle, LiveQuery, LiveRows, LiveValue, Loadable,
};

/// The token only this crate builds, so a [`Watchable`] goes live through
/// [`ConnettoClient::live`] alone.
pub struct Sealed(pub(crate) ());

/// Compile-time dispatch marker for a grouped query, carrying its `GROUP BY`
/// expression.
pub struct Grouped<G>(core::marker::PhantomData<G>);
/// The selection expression and aggregation marker of a built select
/// statement, projected purely at the type level.
pub trait SelectionMarker {
    /// The select clause's expression type.
    type Selection;
    /// One of the [`is_aggregate`] marker types for that expression.
    type Marker;
}

impl<F, S, D, W, O, LOf, H, LC> SelectionMarker
    for SelectStatement<F, S, D, W, O, LOf, NoGroupByClause, H, LC>
where
    S: SelectClauseExpression<F>,
    S::Selection: ValidGrouping<()>,
{
    type Selection = S::Selection;
    type Marker = <S::Selection as ValidGrouping<()>>::IsAggregate;
}

impl<F, S, D, W, O, LOf, G, H, LC> SelectionMarker
    for SelectStatement<F, S, D, W, O, LOf, GroupByClause<G>, H, LC>
where
    S: SelectClauseExpression<F>,
    G: Expression,
    S::Selection: ValidGrouping<G>,
{
    type Selection = S::Selection;
    type Marker = Grouped<G>;
}

/// A grouped selection, or its SQL type, split into its key columns and its
/// last column, the aggregate a keyed map holds as its value.
pub trait SplitLast {
    /// Every column but the last, bare for one and a tuple for several.
    type Init;
    /// The last column.
    type Last;
}

/// Implement [`SplitLast`] for one tuple arity.
macro_rules! split_last {
    ($first:ident ; $last:ident) => {
        impl<$first, $last> SplitLast for ($first, $last) {
            type Init = $first;
            type Last = $last;
        }
    };
    ($($init:ident),+ ; $last:ident) => {
        impl<$($init,)+ $last> SplitLast for ($($init,)+ $last) {
            type Init = ($($init,)+);
            type Last = $last;
        }
    };
}

split_last!(A; V);
split_last!(A, B; V);
split_last!(A, B, C; V);
split_last!(A, B, C, D; V);
split_last!(A, B, C, D, E; V);
split_last!(A, B, C, D, E, F; V);
split_last!(A, B, C, D, E, F, G; V);
split_last!(A, B, C, D, E, F, G, H; V);

/// Dispatch machinery behind [`Watchable`], keyed on the aggregation marker
/// `M` as a type parameter so the row, scalar and grouped impls stay
/// coherent. `R` is the handle's element type: the row type for a row query,
/// the value type for a scalar aggregate, and the key and value pair for a
/// grouped one.
pub trait WatchDispatch<T: Transport, M, R>: Sized {
    /// The live handle this dispatch produces.
    type Handle: LiveHandle;

    /// Subscribe through `client` and return the live handle.
    fn dispatch<'a>(
        self,
        client: &'a ConnettoClient<T>,
    ) -> impl Future<Output = Result<Self::Handle, ClientError>> + MaybeSend + 'a
    where
        Self: 'a;
}

impl<T, Q, R> WatchDispatch<T, is_aggregate::No, R> for Q
where
    T: Transport + MaybeSend + 'static,
    T::Error: core::fmt::Display,
    Q: AsQuery,
    Q::Query: QueryFragment<Sqlite> + Clone + Send + 'static,
    Q::Query: for<'query> LoadQuery<'query, diesel::SqliteConnection, R>,
    R: Clone + PartialEq + Send + Sync + 'static,
{
    type Handle = LiveQuery<R>;

    fn dispatch<'a>(
        self,
        client: &'a ConnettoClient<T>,
    ) -> impl Future<Output = Result<Self::Handle, ClientError>> + MaybeSend + 'a
    where
        Self: 'a,
    {
        client.watch(self.as_query())
    }
}

impl<T, Q, V> WatchDispatch<T, is_aggregate::Yes, V> for Q
where
    T: Transport + MaybeSend + 'static,
    T::Error: core::fmt::Display,
    Q: AsQuery + Query + QueryFragment<Sqlite> + Send + 'static,
    Q::Query: SelectionMarker,
    V: Loadable<<Q as Query>::SqlType> + Clone + PartialEq + Send + Sync,
{
    type Handle = LiveValue<V>;

    fn dispatch<'a>(
        self,
        client: &'a ConnettoClient<T>,
    ) -> impl Future<Output = Result<Self::Handle, ClientError>> + MaybeSend + 'a
    where
        Self: 'a,
    {
        client.watch_value(self)
    }
}

impl<T, Q, G, K, V> WatchDispatch<T, Grouped<G>, (K, V)> for Q
where
    T: Transport + MaybeSend + 'static,
    T::Error: core::fmt::Display,
    Q: AsQuery + Query + QueryFragment<Sqlite> + Send + 'static,
    Q::Query: SelectionMarker,
    <Q::Query as SelectionMarker>::Selection: SplitLast,
    <<Q::Query as SelectionMarker>::Selection as SplitLast>::Init:
        ValidGrouping<(), IsAggregate = is_aggregate::No>,
    <<Q::Query as SelectionMarker>::Selection as SplitLast>::Last:
        ValidGrouping<(), IsAggregate = is_aggregate::Yes>,
    G: ValidGrouping<<<Q::Query as SelectionMarker>::Selection as SplitLast>::Init>,
    <Q as Query>::SqlType: SplitLast,
    K: Loadable<<<Q as Query>::SqlType as SplitLast>::Init>
        + Eq
        + core::hash::Hash
        + Clone
        + Send
        + Sync,
    V: Loadable<<<Q as Query>::SqlType as SplitLast>::Last> + Clone + PartialEq + Send + Sync,
{
    type Handle = LiveGroups<K, V>;

    fn dispatch<'a>(
        self,
        client: &'a ConnettoClient<T>,
    ) -> impl Future<Output = Result<Self::Handle, ClientError>> + MaybeSend + 'a
    where
        Self: 'a,
    {
        client.watch_groups(self)
    }
}

/// A typed diesel query that can go live with `query.live(&client)`.
///
/// Implemented for every non-boxed select statement. The handle type is
/// chosen at compile time from the query's aggregation marker: row
/// projections produce a [`LiveQuery`], scalar aggregates a [`LiveValue`]
/// and grouped aggregates a [`LiveGroups`]. Annotate the row, value or key
/// and value types on the binding, as with diesel's `load`.
///
/// A grouped query selects every `GROUP BY` column first and one aggregate
/// last, the order its keyed map splits each row by.
///
/// ```
/// # use connetto_client::Watchable;
/// # use connetto_core::LoopbackTransport;
/// # use diesel::prelude::*;
/// # diesel::table! { orders (id) { id -> Integer, status -> Text, region -> Text, } }
/// fn grouped<K, Q: Watchable<LoopbackTransport, (K, i64)>>(_: Q) {}
/// grouped::<String, _>(
///     orders::table
///         .group_by(orders::status)
///         .select((orders::status, diesel::dsl::count_star())),
/// );
/// grouped::<(String, String), _>(
///     orders::table
///         .group_by((orders::region, orders::status))
///         .select((orders::status, orders::region, diesel::dsl::count_star())),
/// );
/// ```
///
/// The aggregate ahead of its group column does not compile.
///
/// ```compile_fail
/// # use connetto_client::Watchable;
/// # use connetto_core::LoopbackTransport;
/// # use diesel::prelude::*;
/// # diesel::table! { orders (id) { id -> Integer, status -> Text, region -> Text, } }
/// fn grouped<Q: Watchable<LoopbackTransport, (i64, String)>>(_: Q) {}
/// grouped(
///     orders::table
///         .group_by(orders::status)
///         .select((diesel::dsl::count_star(), orders::status)),
/// );
/// ```
///
/// Nor does a `GROUP BY` column left out of the selection.
///
/// ```compile_fail
/// # use connetto_client::Watchable;
/// # use connetto_core::LoopbackTransport;
/// # use diesel::prelude::*;
/// # diesel::table! { orders (id) { id -> Integer, status -> Text, region -> Text, } }
/// fn grouped<Q: Watchable<LoopbackTransport, (String, i64)>>(_: Q) {}
/// grouped(
///     orders::table
///         .group_by((orders::status, orders::region))
///         .select((orders::status, diesel::dsl::count_star())),
/// );
/// ```
///
/// Nor does a second aggregate in the key.
///
/// ```compile_fail
/// # use connetto_client::Watchable;
/// # use connetto_core::LoopbackTransport;
/// # use diesel::prelude::*;
/// # diesel::table! { orders (id) { id -> Integer, status -> Text, region -> Text, } }
/// fn grouped<Q: Watchable<LoopbackTransport, ((String, i64), i64)>>(_: Q) {}
/// grouped(
///     orders::table
///         .group_by(orders::status)
///         .select((orders::status, diesel::dsl::count_star(), diesel::dsl::count_star())),
/// );
/// ```
pub trait Watchable<T: Transport, R>: Sized {
    /// The live handle this query produces.
    type Handle: LiveHandle;

    /// Subscribe and return the live handle, which only
    /// [`ConnettoClient::live`] calls.
    fn live<'a>(
        self,
        client: &'a ConnettoClient<T>,
        sealed: Sealed,
    ) -> impl Future<Output = Result<Self::Handle, ClientError>> + MaybeSend + 'a
    where
        Self: 'a;
}

impl<T, Q, R> Watchable<T, R> for Q
where
    T: Transport + MaybeSend + 'static,
    T::Error: core::fmt::Display,
    Q: AsQuery,
    Q::Query: SelectionMarker,
    Q: WatchDispatch<T, <Q::Query as SelectionMarker>::Marker, R>,
{
    type Handle = <Q as WatchDispatch<T, <Q::Query as SelectionMarker>::Marker, R>>::Handle;

    fn live<'a>(
        self,
        client: &'a ConnettoClient<T>,
        _sealed: Sealed,
    ) -> impl Future<Output = Result<Self::Handle, ClientError>> + MaybeSend + 'a
    where
        Self: 'a,
    {
        self.dispatch(client)
    }
}

/// A live row query written in SQLite's SQL through [`diesel::sql_query`],
/// the escape hatch for a query Diesel's DSL cannot express yet, moved back to
/// the DSL once Diesel can.
///
/// Rows load through [`QueryableByName`](diesel::deserialize::QueryableByName).
/// Every refresh re-runs a clone of the query, so a bind list of runtime
/// length is built on
/// [`SqlQuery::into_boxed_clone`](diesel::query_builder::SqlQuery::into_boxed_clone).
///
/// ```
/// use connetto_client::RawSql;
/// use diesel::sql_types::Integer;
/// use diesel::sqlite::Sqlite;
///
/// let templates = [(1, 1), (2, 2)];
/// let tuples = vec!["(?, ?)"; templates.len()].join(", ");
/// let mut query = diesel::sql_query(format!(
///     "SELECT id, label FROM slots WHERE (template_namespace, template_id) IN ({tuples})"
/// ))
/// .into_boxed_clone::<Sqlite>();
/// for (namespace, id) in templates {
///     query = query.bind::<Integer, _>(namespace).bind::<Integer, _>(id);
/// }
/// let slots = RawSql::new(query);
/// ```
pub struct RawSql<Q>(Q);

impl<Q> RawSql<Q> {
    /// Wrap `query` so a spec can return it.
    pub const fn new(query: Q) -> Self {
        Self(query)
    }
}

impl<T, Q, R> Watchable<T, R> for RawSql<Q>
where
    T: Transport + MaybeSend + 'static,
    T::Error: core::fmt::Display,
    Q: Query<SqlType = Untyped> + QueryFragment<Sqlite> + Clone + Send + 'static,
    Q: for<'query> LoadQuery<'query, SqliteConnection, R>,
    R: Clone + PartialEq + Send + Sync + 'static,
{
    type Handle = LiveQuery<R>;

    fn live<'a>(
        self,
        client: &'a ConnettoClient<T>,
        _sealed: Sealed,
    ) -> impl Future<Output = Result<LiveQuery<R>, ClientError>> + MaybeSend + 'a
    where
        Self: 'a,
    {
        client.watch(self.0)
    }
}

/// A live row query built afresh by a factory closure, for a boxed
/// (`.into_boxed()`) or otherwise dynamically built query, which carries no
/// compile-time aggregation marker and is not `Clone`.
///
/// The factory runs once to render the server subscription, once for the
/// first local read and again on every refresh, so each call builds the same
/// SQL, tables and binds. A boxed aggregate goes through [`Scalar`] instead.
pub struct Boxed<F>(F);

impl<F> Boxed<F> {
    /// Wrap the factory `build` so a spec can return it.
    pub const fn new(build: F) -> Self {
        Self(build)
    }
}

impl<T, F, Q, R> Watchable<T, R> for Boxed<F>
where
    T: Transport + MaybeSend + 'static,
    T::Error: core::fmt::Display,
    F: Fn() -> Q + Send + 'static,
    Q: QueryFragment<Sqlite> + 'static,
    Q: for<'query> LoadQuery<'query, SqliteConnection, R>,
    R: Clone + PartialEq + Send + Sync + 'static,
{
    type Handle = LiveQuery<R>;

    fn live<'a>(
        self,
        client: &'a ConnettoClient<T>,
        _sealed: Sealed,
    ) -> impl Future<Output = Result<LiveQuery<R>, ClientError>> + MaybeSend + 'a
    where
        Self: 'a,
    {
        client.watch_fn(self.0)
    }
}

/// A scalar aggregate checked by the server, for a boxed query that carries
/// no compile-time aggregation marker. The query must be ungrouped and
/// aggregated, custom aggregates included.
pub struct Scalar<Q>(Q);

impl<Q> Scalar<Q> {
    /// Wrap `query` so a spec can return it.
    pub const fn new(query: Q) -> Self {
        Self(query)
    }
}

impl<T, Q, V> Watchable<T, V> for Scalar<Q>
where
    T: Transport + MaybeSend + 'static,
    T::Error: core::fmt::Display,
    Q: Query + QueryFragment<Sqlite> + Send + 'static,
    V: Loadable<Q::SqlType> + Clone + PartialEq + Send + Sync,
{
    type Handle = LiveValue<V>;

    fn live<'a>(
        self,
        client: &'a ConnettoClient<T>,
        _sealed: Sealed,
    ) -> impl Future<Output = Result<LiveValue<V>, ClientError>> + MaybeSend + 'a
    where
        Self: 'a,
    {
        client.watch_value(self.0)
    }
}

/// A grouped aggregate checked by the server, for a boxed query that carries
/// no compile-time aggregation marker. The query selects exactly its `GROUP
/// BY` expressions first, in any order, and one aggregate last.
pub struct Groups<Q>(Q);

impl<Q> Groups<Q> {
    /// Wrap `query` so a spec can return it.
    pub const fn new(query: Q) -> Self {
        Self(query)
    }
}

impl<T, Q, K, V> Watchable<T, (K, V)> for Groups<Q>
where
    T: Transport + MaybeSend + 'static,
    T::Error: core::fmt::Display,
    Q: Query + QueryFragment<Sqlite> + Send + 'static,
    Q::SqlType: SplitLast,
    K: Loadable<<Q::SqlType as SplitLast>::Init> + Eq + core::hash::Hash + Clone + Send + Sync,
    V: Loadable<<Q::SqlType as SplitLast>::Last> + Clone + PartialEq + Send + Sync,
{
    type Handle = LiveGroups<K, V>;

    fn live<'a>(
        self,
        client: &'a ConnettoClient<T>,
        _sealed: Sealed,
    ) -> impl Future<Output = Result<LiveGroups<K, V>, ClientError>> + MaybeSend + 'a
    where
        Self: 'a,
    {
        client.watch_groups(self.0)
    }
}

/// A row query the server computes by re-execution (joins, `DISTINCT`,
/// expression projections), each answer row loaded as `R` and the whole
/// answer replaced in the order the server produced it. Whether a query is
/// re-executed is the server's tiering decision, which the type system
/// cannot see, so the spec asks for it by name.
pub struct Rows<Q>(Q);

impl<Q> Rows<Q> {
    /// Wrap `query` so a spec can return it.
    pub const fn new(query: Q) -> Self {
        Self(query)
    }
}

impl<T, Q, R> Watchable<T, R> for Rows<Q>
where
    T: Transport + MaybeSend + 'static,
    T::Error: core::fmt::Display,
    Q: Query + QueryFragment<Sqlite> + Send + 'static,
    R: Loadable<Q::SqlType> + Clone + PartialEq + Send + Sync,
{
    type Handle = LiveRows<R>;

    fn live<'a>(
        self,
        client: &'a ConnettoClient<T>,
        _sealed: Sealed,
    ) -> impl Future<Output = Result<LiveRows<R>, ClientError>> + MaybeSend + 'a
    where
        Self: 'a,
    {
        client.watch_rows(self.0)
    }
}
