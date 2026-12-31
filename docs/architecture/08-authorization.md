# 08: Authorization

This chapter covers which caller may see which row at snapshot time, at change time, on writes and on file access, and what happens when that answer changes. The credential side of the handshake is owned by [11-authentication.md](11-authentication.md), the wire shape of a session, an identity and a capability by [12-identity-session-capability.md](12-identity-session-capability.md), the delivery cost by [17-fan-out.md](17-fan-out.md), and the file content ticket by [18-file-handling.md](18-file-handling.md).

## Principles

1. **Every row delivered has been authorized.** There is no client-trusted filtering.
2. **One policy source.** PostgreSQL row-level-security policies govern snapshots, mutations and point questions.
3. **Authorization is evaluated server-side.** A client never receives rows it may not see, even partially.
4. **Read denials are silent, and silence includes existence.** A row that fails a check is omitted rather than reported, and a deletion the caller could never see must not be forwarded either.
5. **A withdrawal is as much a delivery obligation as a grant.** A caller who loses access must have the rows withdrawn from its local copy.

## The caller

Every check takes a [`connetto_core::auth::Principal`], which carries an optional identity, the capability subjects resolved from the grants the caller presented, and a session handle that is never absent. Every combination of the four reaches the policy, as the table shows.

| Identity | Capabilities | May read | May write |
|---|---|---|---|
| none | none | whatever the policy shows a caller with no identity | nothing |
| none | some | whatever those capabilities grant | where those capabilities grant it |
| some | none | whatever the identity grants | where the identity grants it |
| some | some | the union | the union |

An authorization change does not require a new session, because permissions resolve per question rather than being cached at connect time. The caller carries no tenant, so a deployment that isolates tenants writes the boundary into the policies and connetto answers it as any other visibility question.

### Binding the caller

Every path that runs SQL as a caller goes through one shared binding, `CallerBinding` in [capability.rs](../../crates/connetto-server/src/capability.rs), because the snapshot and the change path are different executors and a caller bound in one but not the other would see a shared row once and never see it update. The binding includes the identity, held links, bot list and verified email.

- The identity, under `app.user_id` by default. A policy that names its own identity setting sees nothing when the binding is left at the default, because connetto would set a name the policy never reads.
- The held share links, under `app.link_ids` as a `JSON` array of objects containing `namespace_id` and `id`, read by `authz.link_ids()`.
- The caller's bot list, under `app.bot_list`, with a wildcard value for a caller holding no login, so the ticket and the connection hold the caller to one list.
- The verified email of the session's login, under `app.verified_email`, read by `authz.verified_email()`. A session whose login kept no email binds `''`, as does every caller other than a signed-in person. A courier range and a data export bind the author's newest live session email, and a content ticket carries the email of the caller it was issued to. The replica answers the same value from `current_verified_email`, kept with the replica so an offline write is judged as the server judges it, and `NULL` while it judges a peer author or a standalone colleague.

Every caller binds every setting, and an empty held-link set leaves `app.link_ids` unset for `authz.link_ids()`.

A deployment may declare that its policies find the identity unset, through [`connetto_core::auth::UnsetSettings`]. The deployment passes the declaration to the translation step through `connetto_translate::Documents::with_unset_settings`, and the artifact carries it to the client build and the server. A half so declared binds `''` when the caller does not hold it, which a policy reads as absent through `NULLIF(current_setting('app.user_id', true), '')`. That form survives a cast such as `::uuid`, which the marker fails. The server's translation of the policies refuses a `NULLIF` over a setting declared always bound, and a bare read of one declared may be unset, so a policy and its declaration cannot disagree. The declaration is part of the schema version, so a client and a server holding different declarations refuse each other at the handshake.

The change path carries the principal and the same role and settings in [`connetto_server::Watcher`], whose `rlsish::Request` states the caller for each question.

A policy comparing the identity with a `uuid` column casts it, as `NULLIF(current_setting('app.user_id', true), '')::uuid`, and the translators accept that cast only for a value declared canonical for the type, because a cast can rename a value. `UnsetSettings::with_uuid_user` declares the identity a `uuid` that may be unset, and every identity the deployment resolves must then be a canonical lowercase `uuid`. An identity always bound stays text, since the marker it takes for an anonymous caller is no `uuid`.

Leaving the setting unbound would not do either. Once any transaction binds a Postgres custom setting, `current_setting(name, true)` answers the empty string for the rest of the session and no `RESET` or `DISCARD ALL` clears it, so on a pooled connection an unbound half reads as the blank identity to the next caller. Absence is therefore a value no caller can be, rather than `NULL`.

## Policy source and executors

`subql`'s `PostgresPolicy` judges row-level security through `rlsish`, using connetto's reader pool for questions the row image cannot settle locally.

The executors split by the shape of the question.

| Path | Question shape | Executor |
|---|---|---|
| Snapshot | set filter, one query, many rows | Postgres row-level security, inline in the query |
| Change delivery | point check against the current image and, when needed, the previous image | `PostgresPolicy` |
| Write | point check per operation | `PostgresPolicy` |

Connetto's session layer uses `VisibilityPolicy` for verdicts, `PolicyReach` for dependencies and affected watchers, [`connetto_server::FailedAuthorization`] for failure classification, and `RulesFollower` for live rules. Another authorization system supplies these seams without changing the session layer. [`connetto_server::Authorization`] is the shipped composition.

### Why PostgreSQL answers point questions

PostgreSQL keeps one store with no second copy of the rules and answers every policy PostgreSQL accepts. On the APS schema at a scale of 4.95 million relationship rows, measured per-watcher visibility questions take 5 to 13 ms, with pipelining saving 4 to 13%.

A snapshot is a set filter that row-level security answers in one query using the planner's indexes. Point questions judge supplied row images, including a deleted row's previous image.

### Following live rules

The server builds the live database's policies, reached helpers and table and column grants at boot and whenever the drift guard reports a change. A rules follow constructs `PostgresPolicy::following` and swaps the policy, its reach index and the engine's access rules under the dispatch gate. Subscriptions reading affected tables receive `FullResyncReason::AuthorizationChange` and a replacement snapshot under the new rules.

The guard reads rules at every connection, relation message and published marker event, and at each reconciliation interval when one is set. A migration reloads the rules by calling `connetto_mark_policy_changes()`, as described in [chapter 20](20-deployment.md#live-authorization-migrations). A returning client whose cursor predates a followed change receives the same authorization replacement.

Each rules change records its affected tables in the major's reconnect log, and returning clients with cursors predating that record receive `AuthorizationChange`. Per-table fingerprints hash `subql::drift::TableRules`, the same rules compared by change detection. A boot compares the live fingerprints with the stored ones, using the schema documents for a table without a stored fingerprint.

Policy construction fails as a whole when `rlsish` cannot walk a policy. Failure on the schema documents stops boot. Failure on live rules keeps the installed policy and refuses every changed table and its reach, while a database failure holds the follow. At boot an unplannable live policy serves the documents' policy with the affected tables refused.

## The replica's policy

The client's local SQLite replica carries the policy translated by `pg2sqlite` into backing tables, views and triggers.

One replica schema serves every kind of caller. Its statements ask [`connetto_core::schema::ACTING_ROLE_FUNCTION`] which role the connection acts as, and answer policies, table and column grants and `current_user` for that role. The client registers the function on every replica connection with the role its bundle names for the caller's kind. An SQLite authorizer refuses a statement naming a table or column the role holds no privilege on, from the refusals the replica records for each role. Under a role outside the deployment a gate raises an error, and where SQLite evaluates no gate, over an empty table or when an index probe finds no candidate row, the statement returns nothing and writes nothing.

The replica keeps the rules and grants it was built with until the application updates. Every running server follows the live rules, including servers serving an older schema major.

Triggers in a SQLite file protect nothing from whoever owns the file, and [14-at-rest-encryption.md](14-at-rest-encryption.md#what-is-encrypted) already concedes the unlocked machine. What they buy is three things. A write the server would reject is refused locally before it is queued. A row that reached the replica through a server-side defect does not surface to the application. And the same query returns the same rows locally and remotely. That last promise has an untested seam, because no test runs one policy text through both translators, and [G8](../../plans/master-implementation-plan.md#g8) names the missing test.

The replica's policy is fail-closed on writes. The translation emits check triggers on the backing table that admit a write only while a SQLite function it names returns true, and connetto registers that function, [`connetto_core::schema::WRITE_EXEMPTION_FUNCTION`], on every replica connection and holds it true exactly while it applies the server's patches. The application's writes always see it false, so the policy judges them. Server-authored rows go to the backing table, under the triggers, because the server's patches name the plain table and applying one to the view fails every row as a constraint conflict. The backing-table mechanics and the retention pass are in [03-sync-pipeline.md](03-sync-pipeline.md#3-authorization-filter) and [15-replica-retention.md](15-replica-retention.md).

A row the server delivers was already judged and computed there, so connetto also holds [`connetto_core::schema::DELIVERY_FUNCTION`] true while it applies one. The translation reads it in every trigger it translates from a `CREATE TRIGGER` and in the checks the replica holds as triggers, which then stay silent, as no trigger fires where a PostgreSQL subscriber applies replicated rows. The two are separate because a standalone replica's colleague call lifts row-level security alone, as PostgreSQL's table owner writes, and the deployment's triggers still stamp and refuse its rows ([13-client-connection.md](13-client-connection.md#a-replica-with-no-server)).

One build-time coupling follows. A policy naming the caller cannot translate until the deployment says what the caller means locally, so the translation refuses with `SessionVariableMappingNotFound`, naming the pattern and pointing at the option that supplies it, rather than emitting a trigger that silently evaluates the caller as nothing and admits every row. The deployment's schema build [`connetto_translate::translate`] in [lib.rs](../../crates/connetto-translate/src/lib.rs) supplies that option.

## Read authorization

### At snapshot time

The snapshot query runs on a pool whose role is subject to row-level security, with the caller bound, so only rows that pass the policy enter the snapshot. Postgres does not apply policies to a superuser or to the table owner, and the reference binary refuses to start without a separate reader connection, so snapshots never run on the owner pool. Startup also refuses a reader connection whose `session_user` or `current_user` is not the reader role the roles document creates, a kind role that is missing, can log in, is a superuser, bypasses row-level security, belongs to `pg_read_all_data` or `pg_write_all_data`, is inherited by the reader or cannot be switched to by it, and a reader or kind role that owns a synced table or inherits its owner's privileges, since none of them is bound by the rules both translators model. `a_kind_role_the_reader_cannot_safely_act_as_is_refused` in [`preflight_reader_role.rs`](../../crates/connetto-server/tests/it/preflight_reader_role.rs) asserts the kind role checks.

The owner pool must read policy dependencies, move-out withdrawals and registry rows without filtering. `ReadInFull` checks `SELECT`, schema `USAGE` and PostgreSQL's `row_security_active` for every policy dependency and server-catalog table. Missing privileges or active row-level security refuse startup with the table and connecting role.

Every caller acts as its kind's role, named through `connetto_translate::Documents::with_kind_roles` and carried by the artifact. The reader holds each kind role `WITH INHERIT FALSE, SET TRUE`, and the caller binding sets that role beside the caller's settings for the transaction. `PostgresPolicy` judges the policies applying to that role. A policy outside every kind role is logged at `warn` and serves none of connetto's callers. The replica holds the table and column grants of every kind and applies those of the role it acts as.

A subscription reading a table, or a column of one, that the caller's kind holds no `SELECT` on is refused before registration with [`connetto_core::messages::SubscriptionNotGranted`], naming the table and the kind, when some kind may read the table, because every application binary carries the one replica schema and so already shows that table. A table no kind may read keeps the fixed detail. A `REVOKE` read at a policy-change marker ends that kind's live subscriptions reading the table with the same frame, and every other kind keeps serving. The relay forwards the frame unchanged, and the client refuses such a subscription itself, with `ClientError::NotGranted` and nothing recorded or sent, when the replica records that its kind may not read the table or a column the query names.

### Columns a kind may not read

A kind whose role holds `SELECT` on only some columns is served those columns, and its replica stores the others as `NULL`. `NOT NULL` holds there for the reading roles alone, and a unique key over such a column takes a marker column where two of those `NULL`s would conflict, which no upload carries. Row subscriptions, a wildcard included, widen to the columns the kind reads and are refused when it may not read a key or version column. On the device a local `SELECT *` on the table is refused with `ClientError::NotGranted`, as PostgreSQL refuses it. The columns served are those the artifact's roles document grants, while the live database's grants decide whether the subscription stands, so a column revoked after the build ends the kind's row subscriptions on that table. Snapshots, live patches and catch-up carry only shown values, while the change log keeps full images. `PolicyReach::policy_columns` supplies the policy's column dependencies so an update to a hidden column can still grant or withdraw visibility. A hidden-only update sends nothing when visibility and subscription membership both stay unchanged.

### At change time

For each candidate subscription, authorization is checked against both versions of the row, and the pair decides what is delivered.

| Previous visible | Current visible | Delivered |
|---|---|---|
| no | no | nothing |
| no | yes | insert, the row became visible |
| yes | no | delete, the row became invisible |
| yes | yes | update, or insert plus delete if the row identity changed |

The second check is conditional. The previous version only matters where the current version is invisible, so the order is check the current version, deliver and stop if it is visible, and only then check the previous one. A deletion has no current version, so it always checks the previous one, which is exactly what filters a tombstone, and an invisible insertion delivers nothing. The cost is one check per subscriber plus one more for each subscriber who cannot see the current version.

`subql::visibility::transition::transitions` writes `Nothing`, `Deliver` or `Withdraw` per watcher, with `Withdraw` the default and the buffer pre-filled with it, so a call that fails partway leaves every watcher it did not reach withdrawing rather than leaking.

A withdrawal is a plain unmarked delete carrying the key alone, never the event's own patch. The caller cannot tell a withdrawal from a deletion. A frame that said which would disclose that the row still exists for somebody else, and a delete's own patch is already that shape, so only an update pays for a second fold.

`PostgresPolicy` judges the supplied row image through `rlsish`, so the previous-version question remains answerable after a deletion.

The change log requires `REPLICA IDENTITY FULL` on every published table for previous row images. The preflight artifact `PreviousImages` checks the publication's tables at startup, including the layer's writer and settlement tables.

A table whose replica identity is weakened after startup is refused, and every other table keeps serving. The drift guard reports the change, so the table's events never reach the change path, its subscriptions and every subscription whose policy reads it are closed, and a write to it is answered `SchemaMismatch`. The table stays refused until the process restarts, and the restart meets the startup refusal naming the table.

Reconnect catchup re-answers per client from connetto's own oplog rather than from the change stream, and the oplog stores the whole change event, so the previous image survives the round trip.

### The two-check form does not handle a policy change

The table above covers data changes, and the section below covers authorization changes. With no data change there is no change event on which to run either check.

## When an authorization change arrives

### A rules change

The drift guard reports changed rules, and the [rules follow](#following-live-rules) installs the policy and reach index under the dispatch gate before delivery resumes.

### A grant change

A row change can alter access to rows in another table. `PolicyReach::reaching` names those tables and `PolicyReach::concerned` identifies affected watchers from the previous and resulting images. An evaluation error keeps a watcher concerned.

Connetto matches this reach against live subscriptions and queues `Outbound::Resnapshot` with `FullResyncReason::AuthorizationChange`. The session reads the replacement before sending the resync notice and its snapshot frames, so a failed read leaves the client's existing rows intact. Each connection told receives one audit row.

The changed table's own subscriptions follow the ordinary transition path. A subscription whose membership term watches the changed table follows `fan_out_moves` instead of receiving a reach resnapshot. Move-out reads use the owner pool and recheck visibility through the policy.

`PolicyReach::depending` names the tables affected by a caller's key swap or expiry under that caller's role. Its read index also supplies publication checks and the refusal of tables whose policies read a table with weakened replica identity.

### The promise a deployment can rely on

Point questions read PostgreSQL under the caller's role and settings. Committed authorization changes reach connected replicas through the change stream and the affected subscriptions' replacement snapshots.

A session revoked through [`connetto_server::authn::AuthService::revoke`] closes its connection with [`connetto_core::messages::error::FatalErrorReason::SessionRevoked`] and records the ending, so a connection the revocation did not reach is closed by the hook the builder installs.

## Write authorization

Before either check, a write is held against the privileges the caller's kind role holds, exactly as PostgreSQL would check them, columns included. An `INSERT` needs `INSERT` on the columns it assigns, an `UPDATE` needs `UPDATE` on those and `SELECT` on the columns it reads to find the row, and a `DELETE` needs `DELETE` and the same `SELECT`. The privileges are read from the live database at boot and again at each policy-change marker, through sql-traits. A write the kind's privileges do not cover settles as [`connetto_core::messages::MutationRejectReason::NotGranted`], naming the table and the kind, when some kind may read the table, and as `Unauthorized` otherwise.

An upload's insert carries a value for every column, so a `NULL` in a column the kind holds no `INSERT` on counts as unassigned. The check passes over that column, and the server's `INSERT` leaves it out, so the row takes the column's default, as the replica stores it. A value other than `NULL` there is an assignment and is refused. This is what lets a schema grant `INSERT` on some columns, as connetto-schema grants `INSERT (id, created_by_id)` on `organizations`.

The client refuses such a write itself, before anything is queued, because the replica records the refusals of its role. A grant revoked since the build is refused by the server alone, and the client then rolls the write back. An application write made through `ConnettoClient::write` or `ConnettoConnection::write` then fails with `ClientError::NotGranted`, naming the table and the connection's kind, and its transaction rolls back. A write made on the raw `conn()` meets the same refusal as a plain `ClientError::Db`.

The mutation handler asks `VisibilityPolicy::may_write` about a write's first operation, and capability minting asks it per certified verb. `PostgresPolicy` answers through `rlsish` on the reader pool, which reads committed rows and cannot see a row an earlier operation of the same write inserts, so row-level security inside the apply transaction alone judges every later operation.

Separately from the trait, a mutation applied through the write target runs inside a transaction that binds the caller first, so Postgres row-level security gates the write itself. A policy's `USING` clause doubles as `WITH CHECK`, an insert or update violating it is a hard error, and an update or delete of an invisible row shows up as a zero-row shortfall. That is a second, independent enforcement point.

`UpdateUsing` is judged as a locking read under the update policies' `USING` clauses, and `Delete` is judged against the delete policies.

## Capabilities

A capability names a concrete `ShareLinkKey`, the namespace and id of a `share_links` row. The link's `grants` and their roles decide access through the database policies.

The caller writes the link and its grants through ordinary synced writes, then calls `CapabilityIssuer::issue(principal, link, ttl)`. Minting reads the link as the caller and requires it to be visible, unrevoked and unexpired. The token expires at the earlier of its requested lifetime and the link's `expires_at`.

Revocation, deletion and expiry remove held links from live sessions and resend affected subscriptions. `ShareKeysDropped` tells the client which links to remove from its store and report to the application. Changing a link's grants uses the permission-change resend.

## File authorization

File metadata is authorized as an ordinary row on the files table, by the same policy as every other row.

The content path binds the caller the same way the data path does, at four places. The ticket mint, where the session checks the file's visibility on the reader pool before it mints anything, and the file server's serve recheck, its needed-hashes answer and its commit dedup check. In each, the caller is bound under the names the deployment's policies read, by [`connetto_file_server::CallerSettings`] and `bind_caller` in [caller.rs](../../crates/connetto-file-server/src/caller.rs), so a caller whose rights come from a share key is answered on its keys and a caller with a login on its login. The ticket carries the caller, so the checks after the mint run on what the ticket says rather than on what the connection says. The ticket model itself is in [18-file-handling.md](18-file-handling.md#the-wire-tickets-and-the-mint).

Every fetch rechecks the file's visibility to the ticket's caller, so a revoked share or grant denies at once. A ticket minted under a login also dies with its session, because every ticketed request and the mint ask the auth store whether that session is still live, [18-file-handling.md](18-file-handling.md#the-wire-tickets-and-the-mint).

## When authorization is unavailable

A policy failure that clears by itself holds the event and pauses delivery. [`connetto_server::FailedAuthorization::pause_cause`] supplies the cause on `ControlMessage::DeliveryPaused`. The shipped policy reports `PauseCause::DatabaseUnreachable`, while a service-backed policy can report `PauseCause::AuthServiceUnreachable`.

A refused write must not be reported as unauthorized. Rejecting it that way says the caller lacks permission when the truth is that the server cannot tell, and a client that believes itself unauthorized stops retrying and may discard the mutation, turning a transient outage into permanent data loss. [`connetto_core::messages::MutationRejectReason::Indeterminate`] is the answer instead. A client that receives it must retry rather than retire its pending record, and every later write on the connection is answered the same way until the write settles.

Snapshots use the reader pool too, so a database outage can prevent snapshot reads as well as point questions.

## Audit

High-volume denials, connection events and per-row visibility questions go to structured logging. Account events, including permission changes and session ends, are persisted to core's `account_events`.

A refused subscription goes the same way. Every refusal carries the one fixed detail [`connetto_core::messages::error::SUBSCRIPTION_REFUSED`], on the server and through the relay, and no frame precedes it, because a frame sequence that varied with the cause would disclose what the fixed text stops disclosing. The cause is logged at `warn` inside the connection context. The kind privilege refusal under [Read authorization](#read-authorization) is the one exception.

Core records sign-ins, bans and every session end with its cause in the transaction that makes the change. connetto records the rest, a minted share link and a permission change that resent a subscription, through `authz.record_account_event` as `account_auditor`, which [`connetto_server::audit::AccountEventStore`] calls. Boot requires the table and probes that the owner login can act as `account_auditor` and execute the functions the store calls. connetto no longer reads or writes `auth_events`, and rows a deployment already has there stay the deployment's.

[`connetto_server::audit::AuthEvent`] has one constructor per operation connetto records. `SyncOp` covers `write_forked`, `write_redelivered`, `write_couriered`, `data_downloaded`, `data_erased` and `content_carried`, stored through `SyncStore` in the layer's `connetto_sync_events`. Each synchronization store transaction uses `connetto_sync_service` on the owner pool.

Both event tables use nullable `UUID` account identifiers. A mint names its link as the affected row, `table_name` `share_links` with the link's namespace and id, and a permission change names only the changed table. Synchronization events name writers through `writer_id` and `seq`, deliveries through `path` and `other_path`, and couriers through `courier_user_id`.

`file_id` and `query_list_hash` are 32-byte values, and `archive_size` counts downloaded bytes. Data requests record either `session_id` or `operator_id`, never both. `DataRequester::Operator` takes the operator's `rosetta_uuid::Uuid`.

Recording is always on. Ending a person's sessions answers the share keys those sessions minted, read back from their `capability_minted` rows, so a deployment without the table could miss an intruder's keys without anyone noticing. The reference binary has no switch for it and the mint takes its audit hook, so no mint goes unrecorded.

The account and synchronization hooks each queue events for an ordered writer task. Failures are logged without failing the originating operation. A mint, downloads and erasures await their records and fail when those records cannot be written, so no token goes out unrecorded.

`SyncStore::courier_receipts` returns distinct requested sequences whose `write_couriered` rows name the authenticated viewer as author or courier. Its private subscription observes `writer_id` and `seq` through `subql`. Client subscriptions to account and synchronization event tables are refused. The layer publishes synchronization events with `REPLICA IDENTITY FULL`. A person reads their own account events under core's `account_events_own_select`.

## Cost on the change path

`PostgresPolicy` settles row-local questions in process. An undecided event opens one transaction on the reader pool for its watchers, so the transaction count does not grow with the watcher count.

[`connetto_server::counters::AUTHORIZATION_CALLS`] counts authorization transactions through the pool's connection instrumentation. [`fanout_counters.rs`](../../crates/connetto-test-harness/tests/it/fanout_counters.rs) covers row-settled policies, and [`fanout_delegated.rs`](../../crates/connetto-test-harness/tests/it/fanout_delegated.rs) covers cross-table policies. The per-watcher delivery floor is in [17-fan-out.md](17-fan-out.md#the-unit-of-computation).
