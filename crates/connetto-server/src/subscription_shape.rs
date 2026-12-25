//! The answer layout a translated subscription query has, which the server
//! holds a subscriber's declared [`SubscriptionShape`] to.
//!
//! A call aggregates when every function its name reaches in the served
//! catalog is an aggregate, so a custom aggregate classifies like a built-in
//! one. A window call and every call inside a nested query aggregate nothing
//! at the query's own level.

use core::ops::ControlFlow;

use connetto_core::messages::SubscriptionShape;
use sql_traits::prelude::{DatabaseLike, FunctionLike as _};
use sql_traits::structs::{FunctionKind, IdentifierCase};
use sqlparser::ast::{
    Expr, Function, GroupByExpr, ObjectNamePart, Query, Select, SelectItem, SetExpr, Statement,
    Value, Visitor,
};

/// The class of `statement` over `catalog`.
///
/// A scalar query is one `SELECT` with no `GROUP BY` whose select items or
/// `HAVING` aggregate. A grouped query groups by a plain expression list,
/// selects exactly those expressions first in any order, none aggregated,
/// and one aggregated item last. Every other query is rows.
pub(crate) fn classify<DB: DatabaseLike>(catalog: &DB, statement: &Statement) -> SubscriptionShape {
    let Statement::Query(query) = statement else {
        return SubscriptionShape::Rows;
    };
    let SetExpr::Select(select) = query.body.as_ref() else {
        return SubscriptionShape::Rows;
    };
    let GroupByExpr::Expressions(grouped, modifiers) = &select.group_by else {
        return SubscriptionShape::Rows;
    };
    if grouped.is_empty() {
        let items = select.projection.iter().filter_map(item_expr);
        let mut aggregating = items.chain(select.having.as_ref());
        return if aggregating.any(|expr| aggregates(catalog, expr)) {
            SubscriptionShape::Scalar
        } else {
            SubscriptionShape::Rows
        };
    }
    if modifiers.is_empty() && keyed(catalog, select, grouped) {
        SubscriptionShape::Groups
    } else {
        SubscriptionShape::Rows
    }
}

/// Whether `select` selects exactly its `grouped` expressions first, none
/// aggregated, and one aggregated item last, a written ordinal standing for
/// the select item it numbers.
fn keyed<DB: DatabaseLike>(catalog: &DB, select: &Select, grouped: &[Expr]) -> bool {
    let Some((last, leading)) = select.projection.split_last() else {
        return false;
    };
    let Some(leading) = leading.iter().map(item_expr).collect::<Option<Vec<_>>>() else {
        return false;
    };
    let Some(last) = item_expr(last) else {
        return false;
    };
    let Some(keys) = grouped
        .iter()
        .map(|expr| resolve_ordinal(expr, &select.projection))
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    keys.len() == leading.len()
        && keys
            .iter()
            .all(|key| plain(key) && !aggregates(catalog, key))
        && keys.iter().all(|key| leading.contains(key))
        && leading.iter().all(|item| keys.contains(item))
        && aggregates(catalog, last)
}

/// The expression a select item computes, `None` for a wildcard.
fn item_expr(item: &SelectItem) -> Option<&Expr> {
    match item {
        SelectItem::UnnamedExpr(expr) | SelectItem::ExprWithAlias { expr, .. } => Some(expr),
        SelectItem::ExprWithAliases { .. }
        | SelectItem::Wildcard(_)
        | SelectItem::QualifiedWildcard(..) => None,
    }
}

/// The expression a `GROUP BY` entry groups by, the numbered select item for
/// an integer literal, `None` for an ordinal numbering no item.
fn resolve_ordinal<'query>(
    expr: &'query Expr,
    projection: &'query [SelectItem],
) -> Option<&'query Expr> {
    let Expr::Value(value) = expr else {
        return Some(expr);
    };
    let Value::Number(number, _) = &value.value else {
        return Some(expr);
    };
    let ordinal: usize = number.parse().ok()?;
    item_expr(projection.get(ordinal.checked_sub(1)?)?)
}

/// Whether `expr` is a plain grouping expression, not one of the grouping
/// set forms.
const fn plain(expr: &Expr) -> bool {
    !matches!(
        expr,
        Expr::GroupingSets(_) | Expr::Rollup(_) | Expr::Cube(_)
    )
}

/// Whether `expr` calls an aggregate outside every nested query and every
/// window.
fn aggregates<DB: DatabaseLike>(catalog: &DB, expr: &Expr) -> bool {
    let mut calls = LevelAggregates { catalog, depth: 0 };
    sqlparser_walk::walk(expr, &mut calls).is_break()
}

/// Walks one expression for an aggregate call at its own query level.
struct LevelAggregates<'db, DB> {
    catalog: &'db DB,
    /// How many nested queries the walk is inside.
    depth: usize,
}

impl<DB: DatabaseLike> Visitor for LevelAggregates<'_, DB> {
    type Break = ();

    fn pre_visit_query(&mut self, _query: &Query) -> ControlFlow<()> {
        self.depth += 1;
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<()> {
        self.depth -= 1;
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<()> {
        match expr {
            Expr::Function(call) if self.depth == 0 && aggregate_call(self.catalog, call) => {
                ControlFlow::Break(())
            }
            _ => ControlFlow::Continue(()),
        }
    }
}

/// Whether `call` runs an aggregate over its query's rows: no window, and
/// every function of its name in `catalog` an aggregate.
fn aggregate_call<DB: DatabaseLike>(catalog: &DB, call: &Function) -> bool {
    if call.over.is_some() {
        return false;
    }
    let Some(ObjectNamePart::Identifier(name)) = call.name.0.last() else {
        return false;
    };
    let quoted = name.quote_style.is_some();
    let mut named = catalog
        .functions()
        .filter(|function| {
            IdentifierCase::AsWritten.identifiers_match(function.name(), false, &name.value, quoted)
        })
        .peekable();
    named.peek().is_some()
        && named.all(|function| {
            function
                .kind(catalog)
                .is_ok_and(|kind| kind == FunctionKind::Aggregate)
        })
}

#[cfg(test)]
mod tests {
    use connetto_core::messages::SubscriptionShape::{Groups, Rows, Scalar};
    use sqlparser::dialect::PostgreSqlDialect;
    use sqlparser::parser::Parser;

    use super::classify;

    /// Every class boundary over a catalog holding a custom aggregate.
    #[test]
    fn queries_classify_by_the_catalogs_aggregates() {
        let catalog = connetto_test_harness::catalog(
            "CREATE TABLE orders (id integer PRIMARY KEY, status text, region text, quantity integer);
             CREATE AGGREGATE total(integer) (SFUNC = int4pl, STYPE = integer);",
        );
        let cases = [
            ("SELECT * FROM orders", Rows),
            ("SELECT count(*) FROM orders", Scalar),
            ("SELECT total(quantity) FROM orders", Scalar),
            ("SELECT count(*), max(quantity) FROM orders", Scalar),
            ("SELECT 1 FROM orders HAVING count(*) > 1", Scalar),
            ("SELECT count(*) OVER () FROM orders", Rows),
            ("SELECT (SELECT count(*) FROM orders) AS n", Rows),
            (
                "SELECT * FROM orders WHERE id IN (SELECT max(id) FROM orders)",
                Rows,
            ),
            ("SELECT upper(status) FROM orders", Rows),
            (
                "SELECT status, count(*) FROM orders GROUP BY status",
                Groups,
            ),
            (
                "SELECT status, total(quantity) FROM orders GROUP BY status",
                Groups,
            ),
            ("SELECT status, count(*) FROM orders GROUP BY 1", Groups),
            (
                "SELECT status, region, count(*) FROM orders GROUP BY region, status",
                Groups,
            ),
            (
                "SELECT upper(status), count(*) FROM orders GROUP BY upper(status)",
                Groups,
            ),
            ("SELECT count(*), status FROM orders GROUP BY status", Rows),
            ("SELECT count(*) FROM orders GROUP BY status", Rows),
            (
                "SELECT status, count(*), max(quantity) FROM orders GROUP BY status",
                Rows,
            ),
            (
                "SELECT status, quantity, count(*) FROM orders GROUP BY status",
                Rows,
            ),
            (
                "SELECT status, count(*) FROM orders GROUP BY ROLLUP (status)",
                Rows,
            ),
            ("SELECT status, count(*) FROM orders GROUP BY 3", Rows),
            ("SELECT status, count(*) FROM orders GROUP BY 0", Rows),
            ("SELECT status, count(*) FROM orders GROUP BY 1.5", Rows),
            (
                "SELECT status, count(*) FROM orders GROUP BY 'status'",
                Rows,
            ),
            ("SELECT status, count(*) FROM orders GROUP BY ALL", Rows),
            ("SELECT *, count(*) FROM orders GROUP BY status", Rows),
            ("SELECT status, * FROM orders GROUP BY status", Rows),
            ("SELECT FROM orders GROUP BY status", Rows),
            ("INSERT INTO orders (id) VALUES (1)", Rows),
            ("SELECT status FROM orders GROUP BY status", Rows),
            (
                "SELECT count(*) FROM orders UNION SELECT count(*) FROM orders",
                Rows,
            ),
        ];
        for (sql, expected) in cases {
            let statement = Parser::parse_sql(&PostgreSqlDialect {}, sql)
                .expect("parses")
                .remove(0);
            assert_eq!(classify(catalog.as_ref(), &statement), expected, "{sql}");
        }
    }
}
