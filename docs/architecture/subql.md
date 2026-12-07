# subql: Required Features & Responsibilities

Tracking document for the features and responsibilities that connetto's architecture decisions assign to `subql`. Each item records whether it has shipped. `subql` has grown from an in-process predicate filter into a CDC subscription runtime, so the loop surface below is shipped and consumed by the [Subscription Materializer](10-subscription-materializer.md), which pins the boundary. The items below track the finer-grained responsibilities and their status.

## Loop surface

`subql` closes the CDC round trip and exposes it as a library the materializer drives.

- **CDC ingestion.** The `CdcSource` trait plus `PgStreamingCdcSource`, `PollingPgCdcSource`, and `SqliteCdcSource`. The source holds the replication connection. The materializer drives the consume loop and acks. The WAL parsers for pgoutput, wal2json v1 and v2, and Maxwell feed one path, and the wal2json v2 path wraps `wal2json_events::MessageV2`, the Debezium envelope. **Shipped.**
- **Event to patchset conversion.** `wal2json_patchset`, `pgoutput_patchset`, and `maxwell_patchset`, plus changeset counterparts, fold events over a source-agnostic catalog into one `sqlite-diff-rs` diffset. **Shipped.**
- **Inbound apply.** `SubscriptionEngine::apply_diffset_bytes` applies uploaded SQLite session bytes to the source through the native diesel adapters. The `diesel-async` counterpart `apply_diffset_bytes_async` (plus `apply_patchset_async` and `apply_changeset_async`) runs the same reconstructed batch over an `AsyncConnection` for Postgres and MySQL, behind the `apply-patchset-postgres-async` and `apply-patchset-mysql-async` features. SQLite apply stays synchronous. **Shipped.**
- **Re-execution engine.** `SubscriptionEngine` registers every query, and triggers come out of the dispatch as `ReExecutionTrigger`. Resolution is `AutoResolvingEngine`, parameterised by `SyncMode` or `AsyncMode`. The async side is `reexec::AsyncMode` parameterising one `AutoResolvingEngine`, with the shipped `PgAsyncDieselConnector` and `MysqlAsyncDieselConnector` built on `diesel-async` (bb8-pooled) behind the `executor-diesel-async-postgres` and `executor-diesel-async-mysql` features. The `AsyncConnector` trait is the async seam, and `SessionSetup` carries the per-registration statements the engine runs inside every read transaction. **Shipped.**

## Predicate Evaluation

### UPDATE transition detection (Q3.4)

**Shipped.** `subql` evaluates both `old_row` and `new_row` for UPDATE and returns the transition per consumer through `ConsumerNotifications`. **enter** surfaces in `inserted`, **exit** in `deleted`, **update** in `updated`, and **no-op** yields nothing. connetto delivers correct INSERT and DELETE events when rows move in and out of a subscription's result set.

### SQL WHERE clause input (Q4.1)

**Shipped.** `subql` accepts SQL `WHERE` clause text directly, with no custom AST. The compiler parses the text and rejects unsupported constructs at registration (`src/compiler/parser`, `RegisterError::UnsupportedSql`). Supported are `=`, `!=`, `<`, `>`, `IN`, `BETWEEN`, `LIKE`, `ILIKE`, `IS NULL`, `AND`, `OR`, `NOT`, and arithmetic.

## Visibility

### The visibility trait

`VisibilityPolicy` associates a `Watcher`, an `Error` and a `Backend`. `may_see` and `may_see_columns` fill caller-owned verdict buffers for a row and its watchers, while `may_write` judges one operation. Connetto's watcher implements `Reader` with its request and shown columns.

### Row visibility and reach

`PostgresPolicy` judges row-level security through `rlsish`, settling row-local questions in process and using the supplied reader pool for the rest. `LocalPolicy` supplies local evaluation. Construction fails as a whole on a policy the walker cannot handle.

`PolicyReach` supplies the tables a changed row reaches, the watchers concerned there, the tables and columns policies read, and the tables a caller setting affects. The policy owns its reach index, so a rules follow swaps both together. Connetto turns reach into subscription resnapshots and uses the dependency indexes for publication checks, tracked columns and replica-identity refusals.

## Schema drift

### The drift guard

**Shipped**, as `src/drift`. `DriftGuard` wraps a `CdcSource` and judges each table's live shape, read through a `LiveCatalog` (`PgLiveCatalog` over `pg_diesel` for PostgreSQL), against the consumer's catalog before the first event, on every schema message naming the table, such as a pgoutput `Relation`, and every reconciliation interval. A shape the catalog can ignore passes. Any other change refuses only that table, whose events the guard drops while it yields `DriftSignal::Refused` with every reason, and a table whose undrained changes the source lost yields `DriftSignal::ChangesLost`. `RefusedTables` answers the apply path as a `RefusalView`, so an upload naming a refused table is refused before any op applies. The connetto side, the schema refusal of the table's subscriptions and writes, is [20-deployment.md](20-deployment.md#running-the-server).

### The rules signal

**Shipped.** A consumer that hands the guard the rules it runs, `RulesFollowing`, has every live read compare each table's `TableRules` too, its owner and row-security flags, its policies, every function they reach and its table and column grants. A difference, or an event on the marker table the consumer names, makes the guard read every table it has not refused and yield one `DriftSignal::RulesChanged` naming each table whose rules changed, with the database it read. The connetto side, which translates and serves the new rules, is [08-authorization.md](08-authorization.md#following-live-rules).

## Resource Management

### Subscription registry limits (Q4.2)

Memory management for the subscription registry is owned by `subql`. The surface is `with_max_subscriptions`, which takes a cap and an `EvictionPolicy` (`Reject`, `EvictOldest`, `EvictLeastActive`, `EvictColdest`, `EvictBySession`, `EvictByConsumer`), plus `with_custom_eviction` for a caller-supplied evictor. When the registry is full and the policy is `Reject`, registration fails with `RegisterError::RegistryFull`. The engine is uncapped by default and connetto sets none of this, so the registry runs uncapped. The connetto metering that stands in for a cap is [04-subscriptions.md](04-subscriptions.md).

## Aggregate IVM

### MIN/MAX incremental maintenance (Q5.1)

**Shipped (v1).** The `reexec` module maintains single-table scalar MIN and MAX incrementally. Inserts and most updates and deletes fold in memory from the event's row image. A re-execution fires only when the current extreme is removed or displaced, re-querying through the engine's read connector rather than a full scan. This is the `pg_ivm` approach. Streaming-style ordered state per group (Flink or RisingWave) remains overkill. Tie refinement and multi-group extents are future work.

### DISTINCT aggregates (Q5.1b)

**Not shipped, rejected at registration.** `COUNT(DISTINCT col)`, `SUM(DISTINCT col)`, and the like need a per-group frequency map, and the in-process fold does not maintain one. The compiler refuses `COUNT(DISTINCT ...)` and its siblings at registration with `RegisterError::UnsupportedSql`, so the shape is loud rather than silently wrong. The design for a frequency-map fold, shared per distinct column with per-call counters (the RisingWave model), is recorded here for the owner who builds it.

### HAVING evaluation (Q5.2)

The HAVING fast path is **shipped**. `AggHaving` (with `HavingOp`, `HavingFunction`, and `HavingSubject` in `src/compiler/sql_shape.rs`) is the `HAVING` comparison a grouped fold checks per group after each fold, against in-memory accumulator state such as `HAVING COUNT(*) > 10`. The re-execution fallback half is the caller's. Unsupported HAVING constructs go into the per-session re-execution map rather than being claimed in-process, and the goal is to expand the fast solver's coverage over time to reduce that re-execution.

## Re-execution

### Multi-table CDC routing (Q5.3)

**Shipped.** For queries involving `JOIN`s, `subql` tracks the tables each query touches and re-reads it when a change lands on any of them, so a per-session map of unanswerable queries routes efficiently.

### Re-execution rate limiting (Q5.5)

The collapse of duplicate re-execution within a dispatch is internal to the engine. `AsyncMode` keeps a per-subscription read queue and plans its pending reads, so a burst collapses into the reads the engine issues, and there is no named batch entry point. The per-subscription debounce and the global concurrency cap (`with_max_concurrent_reexecutions`) are engine knobs that connetto leaves unset. The goals for them, coalescing rapid bursts into one re-execution and bounding the concurrent reads against Postgres, are owned by the [reliability section](10-subscription-materializer.md#reliability-and-retry).

### Accumulator lifecycle (Q5.4)

Accumulators are in-memory. On a server restart they are rebuilt via re-execution. Persisting accumulator state to avoid the rebuild cost is a future `subql` optimization, not a connetto concern.
