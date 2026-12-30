# 05: Aggregate Queries

Aggregate queries answer over rows the caller may not hold, and they split by where the data lives. This chapter covers the two answer paths, the server-side delta family and its grouped folds, the declared shape, the client resting table, per-viewer re-execution on row-level-secured tables, and the client live handles. Row subscriptions are [04-subscriptions.md](04-subscriptions.md), the server mechanics and the re-execution failure classes are [10-subscription-materializer.md](10-subscription-materializer.md), the client-query mechanism is [13-client-connection.md](13-client-connection.md), and the `subql` capabilities the paths follow are [subql.md](subql.md).

## Two answer paths

Where an aggregate is answered is dictated by where the data lives, and it splits cleanly in two.

**The client-authorized view.** The client holds a local SQLite replica of exactly the rows it is authorized to see, kept current by CDC. Any aggregate scoped to that view, the count of my orders, the average of my amounts, the full statistical family, is computed locally over the replica. This is the primary answer path. It is immediate, available offline, and correct as of the last sync. The server subscription for such a table carries row patches, not aggregate values, so its role is to keep the replica fresh. On reconnect, catch-up reconciles whatever was missed offline.

**Global, cross-client statistics, non-RLS only.** A statistic over rows the client does not hold, a total order count across all users, an anonymized average, cannot be computed on the device. Only these go through the server-side delta accumulator that `subql` maintains in process and pushes as `AggregateUpdate`. `subql` rejects an aggregator on an RLS-protected table at registration (`RegisterError::AggregatorOnRlsTable`), and connetto surfaces the refusal as [`connetto_client::ClientEvent::NonFatal`] with the session intact. A single shared accumulator cannot represent a value that differs per viewer, and a materialized view has the same problem. A materialized view is one computed result, and under RLS `COUNT(*) FROM orders` returns a different value per user, so there is no single server-side value to mirror. The server-side family is therefore global statistics only, by construction.

## The server-side delta family

The delivered server-side delta family is `COUNT`, `COUNT(col)`, `SUM`, `AVG`, `VAR_POP`, `VAR_SAMP`, `STDDEV_POP`, and `STDDEV_SAMP`. The value is seeded once through the connector and folded per CDC event. The `GROUP BY` variants of that family fold per group. The wire carries one keyed upsert per changed group and an emptied group as a keyed removal, and the group key stays opaque bytes end to end.

A subscription whose groups outgrow the group budget, which defaults to 1024 groups and connetto leaves at that default, demotes to whole re-reads under the same identity. The demotion is logged and counted server-side and never told to the client. The tier model, its budget, and its costs are recorded in [R30](https://github.com/connetto-rs/connetto-rs/blob/82983dff19effa9cfb521370a7794d29e51afb51/plans/master-implementation-plan.md#r30-grouped-aggregates-revisited-from-the-research).

`MIN` and `MAX` are served by the re-execution tier. They are seeded under the caller's own read tier and re-read under the shared server bound when a change retires the extreme. A re-execution read is not shared state, so per-viewer statistics are served the same way, and the replica stays the primary path for anything the client already holds.

Multi-table aggregates, aggregates that `JOIN` several tables, have no in-process maintenance and ride the same re-execution tier. `subql` tracks the tables a query touches and re-reads it when a change lands on any of them.

## The declared shape

The method or wrapper a caller watches through declares the subscription's shape, rows, a scalar aggregate or a grouped aggregate, and `SubscriptionSpec.shape` carries it on the wire and in the stored subscription record. The server classifies the translated query over its served catalog, where a call aggregates when the catalog's functions of its name are aggregates, custom aggregates included, and refuses a declaration of another shape with a `NonFatal` naming both. A scalar query is one `SELECT` with no `GROUP BY` that aggregates in its select items or `HAVING`. A grouped query selects exactly its `GROUP BY` expressions first and one aggregate last. Every other query is rows, which `Rows` serves. A typed diesel query's shape comes from its type, so a grouped selection out of that layout does not compile, and offline a boxed query is stored as declared until the server checks it on reconnect.

`TOTAL` has no server-side variant at all. `subql` has no `AggSpec` member for it and no re-execution class, so it rides the registration-refusal path and surfaces as `NonFatal`, loud rather than silently wrong, though that exact fate is untested end to end.

## Resting results

Every server-computed answer rests in its own `STRICT` table `_connetto_stat_<query_id>` ([aggregates.rs](../../crates/connetto-client/src/aggregates.rs)), where `query_id` references the query-text row the subscription already persists, because a wire subscription id is minted fresh each run and could not be found again after a restart. Each row is keyed by the binds, verbatim in one canonical blob, and the row's opaque key, and carries `updated_at` beside one data column per select-list item. The data columns are declared with the types the server names in `AggregateColumns`, `ANY` for an output no catalog column stands behind. A type mismatch at a later registration drops and recreates the table, and the forget sweep drops it with its query row. The protocol 6 table `_connetto_aggregates` is dropped at open, since no handle decodes its JSON values and the server's next push returns them.

Every value on the wire is a typed SQLite cell in the form the replica stores the column it comes from, encoded by `subql` with the same per-column wire types the row path decodes through. `AggregateColumns` arrives once per registration, ahead of the first `AggregateUpdate` and also when the answer starts empty. Each `AggregateUpdate` carries one `AggregateChange`, an `Upsert` of one keyed row, a `Remove` of one key, or a `Replace` of the whole answer, where a scalar is one row of one cell. [`connetto_client::ClientEvent::AggregateColumns`] and [`connetto_client::ClientEvent::Aggregate`] are their client-side deliveries. A handle reads its rested values back through diesel with the query's own SQL types, so any type that loads from the query with `load` is a valid value, key or row type, application types and composite keys included.

A value is held in memory on its handle and is `None` until the server's bootstrap push. The handle bootstraps from the resting table and exposes the value's as-of time, so an offline restart shows the last synced value rather than `None`, and an online restart re-bootstraps through the startup re-declaration. A `FullResyncRequired` naming the statistic drops its whole resting answer, and the re-bootstrap that follows rebuilds it.

Aggregate results are connetto-managed client storage, not application schema. The schema symmetry between replica and server applies to row-level data only. Aggregate results have no PostgreSQL counterpart.

## Per-viewer re-execution on RLS tables

The per-viewer statistic over rows the client does not hold is served by re-execution rather than by a shared accumulator. An aggregate registration `subql` refuses on an RLS table is re-registered with per-consumer database reads under the asking viewer's own binding. The read setup appends `set_config` statements for the identity, the held links in `app.link_ids` and the role of the viewer's kind after the budget statement, so every read the engine runs for that subscription executes as that viewer under its kind role, reached through the deployment's non-superuser reader role.

Each session registers its own `subql` subscription, so results key by query and viewer with no new routing. A change re-executes each affected viewer's read and moves only their answer. An unidentified caller keeps the refusal, since there is nobody to read as, and non-RLS folds keep the shared fast path untouched. The engine answers such a read as whole rows, which the server sends as a `Replace` of the whole answer. The catalog DDL must carry the table's `ENABLE ROW LEVEL SECURITY` marker, which is what `subql` classifies from. The two-viewer proof is [`rls_computed.rs`](../../crates/connetto-server/tests/it/rls_computed.rs).

## The client handles

The grouped handle is [`connetto_client::live::LiveGroups`], holding one typed entry per group. The query projects its plain `GROUP BY` columns first and its one aggregate last, so each rested row splits by position into the key and the value. A fold delta upserts one entry, a group's departure removes one, and a server-side demotion to whole answers rebuilds the map from the rested rows, so the tier change never surfaces. A grouped query a spec returns dispatches at compile time from diesel's group clause and splits the projection's SQL type into the key columns and the aggregate, deriving scalar or tuple `K` and aggregate `V`. A key needs `Eq` and `Hash`, so a floating-point key does not compile. [`connetto_client::live::LiveRows`] is the explicit full-replacement handle for wider re-executed row shapes. The proofs are the tests in [`grouped_live.rs`](../../crates/connetto-client/tests/it/grouped_live.rs), and the Dioxus desktop demo exercises generic `use_live` with `COUNT(*) GROUP BY quantity`.

The Dioxus and Yew demos render the `COUNT(*)` for each quantity in ascending quantity order, with `none` for an empty group map.

## Re-execution cost and control

A re-execution read is bounded by the per-read budget its registration carries, and a failed read is classified, retried, paused, or given up by the policy in [10-subscription-materializer.md](10-subscription-materializer.md#reliability-and-retry). Scheduling is `subql`'s. Debounce and in-flight collapse live inside the engine's read planning, and connetto sets none of the engine's concurrency or debounce knobs. The tracking item is [subql.md](subql.md#re-execution-rate-limiting-q55).

Accumulator state is in process and owned by `subql`. On a server restart it is rebuilt by re-execution, and persisting it to avoid the rebuild cost is a `subql` optimization, not a connetto concern.
