# Master implementation plan: identity, session, capability, and the change path

## How to read this

The `Status` table is the one status record of the programme, and every statement of a phase's state or a blocker elsewhere in this file restates it. Phases that are not done or dropped have a section under `Phases`, holding their purpose, the decisions still binding, the remaining steps, the proof and the done-when, and a phase that is not done carries a `Changes state` line beside its status naming the persistent state it changes, the rule being that two unfinished phases sharing a state carry a dependency between them before either starts. Done and dropped phases are rows only, with what they built, their proof and their merged pull requests in the table. `Gaps` holds the defects and risks no phase owns yet, and a phase that takes one links it and the entry goes when the phase lands. `Designs without a phase` holds decided designs nothing builds yet. Everything else, the dates, the measurement history, the resolved upstream requests and what execution changed, lives in `git log` and in the architecture chapters, which hold the decisions of the built system and outrank this plan where the two disagree about a decision.

## Step zero

**Never assume an external system's capabilities, API or performance.** Read the protobuf, the config schema, the vendor documentation or the installed source first. This matters most when a claim argues against a decision already taken, because an unverified assumption then reopens settled ground.

## The gate

The gate is what a session runs in full before any push, and CI runs the same gate on every pull request. `.github/workflows/ci.yml` checks each of the eight workspaces in ten legs, fmt, `cargo +stable clippy --all-targets` and the doc build with `-D warnings`, and runs the browser suites as four shards of `connetto-browser-stack --shard`. `.github/workflows/coverage.yml` runs the native tests as `server`, `client` and `rest` under `cargo llvm-cov nextest` with `--test-threads 4` inside a `keyctl session` and uploads them to Codecov, on each push to `main` and on pull requests from the repository itself. `.github/workflows/rust-tests.yml` runs the same tests uninstrumented as `server`, `client`, `files` and `rest`, on pull requests from forks and Dependabot, and nightly on `main` in the release profile through `.github/workflows/nightly.yml`. There is no task runner reconciling this prose, the workflows and `.config/nextest.toml`, so the workflows and the config are the executable record of what CI proves.

Eight workspaces, each with its own lockfile, the root, `crates/connetto-web`, the four demos, `examples/wasm-smoke` and `examples/webauthn-unlock`.

The root workspace runs the four proof legs.

```sh
cargo +stable fmt --all -- --check
cargo +stable clippy --all-targets --all-features -- -D warnings
cargo +stable test --release --all-features
RUSTDOCFLAGS="-D warnings" cargo +stable doc --no-deps --all-features
```

**`cargo +stable` for every build, test and lint, on every target.** The rule is load-bearing, because nightly has been observed to ICE on tokio in release, and there is no `rust-toolchain.toml`, so the plus-selector is the only thing enforcing it.

Tests run `--release`. Debug builds of these workloads are one to two orders of magnitude slower, and a full debug run is a session-eating trap. Use debug only when targeting overflow checks, `debug_assert!` bodies, or a bug that only appears unoptimized, and say so when you do.

**Iteration is not the gate.** Each big crate has ONE integration target, `tests/it`, and a `[profile.testfast]`, release minus `lto` with `codegen-units = 16` and incremental, exists in seven of the eight workspaces, all but `examples/tauri-leptos-demo`. The day-to-day loop runs on the `testfast` profile.

```sh
cargo nextest run --cargo-profile testfast --all-features
cargo nextest run --cargo-profile testfast --all-features -E 'test(retention::)'
cargo +stable test --profile testfast --all-features -p connetto-server --test it openfga_live
```

`connetto_test_harness::container_slot` lets at most four of one user's harness fixtures run a Postgres container at once, across test processes. `.config/nextest.toml` bounds the file server's tests, whose fixtures always start a container, to four at a time, serializes the `keyring` and `discovery` groups, and kills a wedged test at five slow periods instead of hanging the invocation. The `keyctl session` wrapper is optional locally, since every OS-keyring test joins its own fresh session keyring in-process through `connetto_test_harness::isolated_session_keyring`, called first in each such test, and CI still wraps its runs in one out of caution. The gate commands above still run `--release`, unchanged, so the proof profile is untouched.

Fixtures can start a native PostgreSQL 16 cluster copied from a stopped template in place of a container, keeping one cluster per test without Docker. On the `connetto-server` suite that took 100 s against 854 s with containers. `scripts/native-postgres.sh` makes the template once and prints the two variables that select it. The Linux test and coverage jobs run this way through the `native-postgres` action. OpenFGA and MySQL stay containers.

```sh
eval "$(scripts/native-postgres.sh /mnt/nvme/scratch/$USER/connetto-pg16)"
cargo nextest run --cargo-profile testfast --all-features
```

The browser suites run per suite through `connetto-browser-stack`, a binary of `connetto-test-harness`. It starts the stack and drives one `wasm-pack test --headless --chrome` invocation per suite, and the suite list covers the `tests` targets of `crates/connetto-web`, `examples/wasm-smoke`, `examples/yew-web-demo` and `examples/leptos-demo`, the lib suites of `connetto-web` and `connetto-file-client`, and the dioxus demo's `web` feature. Bare, the binary runs the verified-topology step and then the default suites in series, and `--shard I/N` runs the suites whose position lands on `I`, which is how CI quarters them.

Docker-gated Postgres tests and headless Chrome may both be run freely.

**A silence assertion is bounded by the change it is about.** A live patch carries the position of the change that caused it, and `live_until` returns the moment the replica holds what a test waited for, so that change's settling tail is still in flight when the next assertion starts, and a test records the position it has accounted for on a subscription. The frames a test meets understate the change it waited for, because a membership move reads the live table and can deliver a row before the row's own event is dispatched, whose frame then arrives above every position seen. So before writing the change it wants silence about, a test accounts for everything the database has committed, `Fixture::committed_position` with `pg_current_wal_lsn` as a byte offset, which is exactly the set of changes it asked for and nothing after. A silence assertion refuses any frame past that position and applies what arrives at or below it, so a tail frame that adds a row fails as well, while a wait for the next change refuses to be satisfied by such a tail. The harness client keeps the live patches it meets while waiting for a control frame, so nothing it received is invisible to those comparisons. An assertion on a subscription that has been delivered nothing needs no bound, because there is no settling tail there to confuse with a violation.

## Status

| Phase | State | Blocked on | Scope | Proof | PRs |
|---|---|---|---|---|---|
| PostgreSQL visibility phase 5 | in progress | `subql` reach signal | Trait-based authorization with `PostgresPolicy` on the reader pool, `PolicyReach`, atomic rules follow and whole-policy construction refusals | Grant withdrawal, cross-table reach, write-policy and fan-out counter suites | [#686](https://github.com/connetto-rs/connetto-rs/pull/686) |
| [R101](#r101-live-query-lifetimes-and-waking-a-closed-client) | in progress |  | The client API for the three lifetimes, the server's durable engine, the wire declarations, the notification keys and the provider sending |  | [#151](https://github.com/connetto-rs/connetto-rs/pull/151), [#201](https://github.com/connetto-rs/connetto-rs/pull/201) |
| [R99](#r99-bot-login-and-lifetime) | not started | R118 slice 8 | Key login at connect, the installation as the connection's identity, an agent acting for a user under a consent, the closures on removal, ban and consent end, the awaiting-acceptance refusal, the metering and the audit ops |  |  |
| [R103](#r103-the-bot-runtime-and-template) | not started | R99, R101 | The `connetto-bot` crate with the bot trait, the installation loop, the reactors and the wake receiver, and `examples/bot-template` |  |  |
| [R104](#r104-the-bot-screens-and-template-bots) | not started | R103, R118 slice 8, R80 slice 3 | The bot screens in the Leptos front end and the two template bots, on the demo's connetto-schema deployment |  |  |
| [R74](#r74-device-identity-enrolment-and-certificates) | in progress | R76 (slice 9d) | The last open proof, the Windows `unproven` enrolment record the slice 9d run produces on hardware |  | [#130](https://github.com/connetto-rs/connetto-rs/pull/130), [#132](https://github.com/connetto-rs/connetto-rs/pull/132), [#138](https://github.com/connetto-rs/connetto-rs/pull/138), [#139](https://github.com/connetto-rs/connetto-rs/pull/139), [#146](https://github.com/connetto-rs/connetto-rs/pull/146), [#161](https://github.com/connetto-rs/connetto-rs/pull/161) |
| [R76](#r76-the-peer-link) | in progress |  | Slices 9d (Windows hosting, joining, beacon and proof) and 9e (the recorded home run) remain, parked while the work goes mobile first |  | [#134](https://github.com/connetto-rs/connetto-rs/pull/134), [#135](https://github.com/connetto-rs/connetto-rs/pull/135), [#136](https://github.com/connetto-rs/connetto-rs/pull/136), [#137](https://github.com/connetto-rs/connetto-rs/pull/137), [#140](https://github.com/connetto-rs/connetto-rs/pull/140), [#141](https://github.com/connetto-rs/connetto-rs/pull/141), [#142](https://github.com/connetto-rs/connetto-rs/pull/142), [#143](https://github.com/connetto-rs/connetto-rs/pull/143), [#148](https://github.com/connetto-rs/connetto-rs/pull/148), [#158](https://github.com/connetto-rs/connetto-rs/pull/158), [#162](https://github.com/connetto-rs/connetto-rs/pull/162), [#163](https://github.com/connetto-rs/connetto-rs/pull/163), [#204](https://github.com/connetto-rs/connetto-rs/pull/204) |
| [R57](#r57-the-demo-feature-gaps-the-export-audit-found) | in progress |  | The application-visible features the export audit found missing from the demos, steps 1 to 5 and 7 found built in the demos on `examples/demo-support` (2026-10-26), step 6 found already fixed (2026-09-12), step 8 merged (2026-10-20), and the human proof pass remaining |  | [#205](https://github.com/connetto-rs/connetto-rs/pull/205), [#216](https://github.com/connetto-rs/connetto-rs/pull/216) |
| R78 | done |  | The server's courier rules and wire, audit, meter and notices, the receiver's courier hold, rebuild and archive, the explicit offer on the main wire, retained rows offered again after a restore, older-major rows on a drain wire the call opens, and the author's re-send after a restore on the main and drain wires | The Docker-gated [courier_offer.rs](../crates/connetto-test-harness/tests/it/courier_offer.rs), a courier through another account's session, and [courier_restore.rs](../crates/connetto-test-harness/tests/it/courier_restore.rs), the restored server getting its writes back from a courier and a retired author's held copies leaving nothing to courier | [#384](https://github.com/connetto-rs/connetto-rs/pull/384), [#387](https://github.com/connetto-rs/connetto-rs/pull/387), [#391](https://github.com/connetto-rs/connetto-rs/pull/391), [#396](https://github.com/connetto-rs/connetto-rs/pull/396), [#400](https://github.com/connetto-rs/connetto-rs/pull/400), [#403](https://github.com/connetto-rs/connetto-rs/pull/403), [#412](https://github.com/connetto-rs/connetto-rs/pull/412), [#418](https://github.com/connetto-rs/connetto-rs/pull/418), [#453](https://github.com/connetto-rs/connetto-rs/pull/453), [#465](https://github.com/connetto-rs/connetto-rs/pull/465), [#466](https://github.com/connetto-rs/connetto-rs/pull/466), [#467](https://github.com/connetto-rs/connetto-rs/pull/467), [#468](https://github.com/connetto-rs/connetto-rs/pull/468), [#469](https://github.com/connetto-rs/connetto-rs/pull/469), [#470](https://github.com/connetto-rs/connetto-rs/pull/470), [#471](https://github.com/connetto-rs/connetto-rs/pull/471), [#475](https://github.com/connetto-rs/connetto-rs/pull/475) |
| R79 | done |  | A device's files over the peer link, each range verified against the file id through BLAKE3 outboards, the media frames and the port, the holder and the receiver judged through the policy views, a file kept while a provisional row names it and swept on retraction, thumbnails fetched unasked, and opt-in replication, with holder reports and link rates, copies placed across linked devices within their budgets, holders asked fastest first, a held copy uploaded credited to its file's owner, and custody copies carried in the device archive | The Docker-gated [peer_media.rs](../crates/connetto-test-harness/tests/it/peer_media.rs), a photo crossing the camp and its retraction sweeping it, and [peer_loss.rs](../crates/connetto-test-harness/tests/it/peer_loss.rs), a lost author's photo reaching the server through its teammates | [#371](https://github.com/connetto-rs/connetto-rs/pull/371), [#373](https://github.com/connetto-rs/connetto-rs/pull/373), [#376](https://github.com/connetto-rs/connetto-rs/pull/376), [#379](https://github.com/connetto-rs/connetto-rs/pull/379), [#383](https://github.com/connetto-rs/connetto-rs/pull/383), [#385](https://github.com/connetto-rs/connetto-rs/pull/385), [#388](https://github.com/connetto-rs/connetto-rs/pull/388), [#394](https://github.com/connetto-rs/connetto-rs/pull/394), [#415](https://github.com/connetto-rs/connetto-rs/pull/415), [#490](https://github.com/connetto-rs/connetto-rs/pull/490), [#491](https://github.com/connetto-rs/connetto-rs/pull/491), [#503](https://github.com/connetto-rs/connetto-rs/pull/503), [#530](https://github.com/connetto-rs/connetto-rs/pull/530), [#531](https://github.com/connetto-rs/connetto-rs/pull/531), [#532](https://github.com/connetto-rs/connetto-rs/pull/532), [#533](https://github.com/connetto-rs/connetto-rs/pull/533), [#538](https://github.com/connetto-rs/connetto-rs/pull/538), [#540](https://github.com/connetto-rs/connetto-rs/pull/540), [#543](https://github.com/connetto-rs/connetto-rs/pull/543), [#544](https://github.com/connetto-rs/connetto-rs/pull/544), [#546](https://github.com/connetto-rs/connetto-rs/pull/546), [#547](https://github.com/connetto-rs/connetto-rs/pull/547) |
| [R80](#r80-peer-sync-in-every-demo) | in progress | R118 slices 1 to 7, for slice 3 and every slice after it | The camp flow in every native-capable demo on Android, iOS, iPadOS, macOS and Linux, the demo's schema on connetto-schema with generated models, and the grown phone and home runs. Windows is outside it |  | [#550](https://github.com/connetto-rs/connetto-rs/pull/550), [#560](https://github.com/connetto-rs/connetto-rs/pull/560) |
| R107 | done |  | The expand and contract procedure for a major change, the old major's sunset sent on every handshake acknowledgement and enforced at its instant, a running server refusing only the tables whose live shape or replica identity no longer matches its catalog, live and from its first connect, and a server that follows every change of a table's live policies, reached helpers and grants, marked in the stream by `connetto_policy_changes` and its optional event trigger, by replacing every subscription over the changed table | The Docker-gated [catalog_reads.rs](../crates/connetto-server/tests/it/catalog_reads.rs), an added nullable column leaving the old major's reads and writes in its catalog's shape, [sunset.rs](../crates/connetto-client/tests/it/sunset.rs), the sunset raised as an event and enforced on the next handshake and on a live connection, [drift_refusal.rs](../crates/connetto-server/tests/it/drift_refusal.rs), a dropped column refusing only its table, live, before boot and through reconciliation, and [live_rules.rs](../crates/connetto-server/tests/it/live_rules.rs), a tightened policy replacing a subscriber's rows and judging later events under it, a helper change followed at its commit through the event trigger and within a reconciliation interval without one, an untranslatable live policy refusing only its table, and a client offline across a change resyncing, whether the change came at runtime or between processes | [#369](https://github.com/connetto-rs/connetto-rs/pull/369), [#397](https://github.com/connetto-rs/connetto-rs/pull/397), [#581](https://github.com/connetto-rs/connetto-rs/pull/581), [#596](https://github.com/connetto-rs/connetto-rs/pull/596), [#616](https://github.com/connetto-rs/connetto-rs/pull/616) |
| [R107-MySQL](#r107-mysql-refused-tables-on-mysql-and-mariadb) | not started |  | subql's drift guard on MySQL and MariaDB, through a Maxwell change source and a live read over `my_diesel` |  |  |
| [R108](#r108-caller-kinds-as-database-roles) | in progress | R99, for the bot kinds | Caller kinds as database roles, every startup refusal before OpenFGA, five flat kind roles switched per transaction, grants per kind read from the live database, and one replica schema deciding by the caller's role |  | [#498](https://github.com/connetto-rs/connetto-rs/pull/498), [#609](https://github.com/connetto-rs/connetto-rs/pull/609), [#614](https://github.com/connetto-rs/connetto-rs/pull/614), [#622](https://github.com/connetto-rs/connetto-rs/pull/622), [#629](https://github.com/connetto-rs/connetto-rs/pull/629), [#639](https://github.com/connetto-rs/connetto-rs/pull/639), [#654](https://github.com/connetto-rs/connetto-rs/pull/654), [#691](https://github.com/connetto-rs/connetto-rs/pull/691) |
| [R118](#r118-connetto-on-the-standard-schema) | in progress |  | connetto translating and serving connetto-schema per kind, its core modelling bots and agents and holding the general-use tables, its `connetto` layer holding every table only connetto needs, share keys on share links, the verified email bound, and connetto-schema as the one bot registry |  | [#612](https://github.com/connetto-rs/connetto-rs/pull/612), [#617](https://github.com/connetto-rs/connetto-rs/pull/617) |
| [R110](#r110-a-session-bound-by-provider-staleness) | not started |  | Session lifetime bounded by the time since the identity provider last confirmed the user, replacing the fixed idle window and ceiling |  |  |
| [R111](#r111-a-durable-replica-where-opfs-is-refused) | blocked | the JSPI IndexedDB VFS upstream in `sqlite-wasm-rs` | A durable browser replica on IndexedDB through JSPI where OPFS is refused, memory kept only where JSPI is missing |  |  |
| [R112](#r112-an-apple-peer-to-peer-link) | not started |  | A link between Apple devices over Apple's peer-to-peer Wi-Fi, for an all-Apple group with no hotspot host and no shared network, after its gate run and open points |  |  |
| [R113](#r113-tests-that-wait-on-events) | in progress |  | CI-backed sequential test and event-hook fixes, ranked by downstream impact and observed flakiness, with targeted repetition only | | |
| [R119](#r119-end-to-end-encryption-a-design) | not started |  | A design, end-to-end encrypted user data that only the user and the principals they share it with can read, with [chapter 22](../docs/architecture/22-end-to-end-encryption.md) as its normative record and the build phases derived from it |  |  |
| [R120](#r120-disk-encryption-for-a-deployment) | not started |  | At-rest protection for everything a deployment holds, researched and documented in chapter 20, the recipe shipped as `examples/demo-stack` scripts a CI job runs on a VM, and a startup refusal of an unencrypted location unless the deployment acknowledges it |  |  |
| [R121](#r121-a-standalone-replica-with-no-server) | not started |  | A replica booted from a build-time snapshot as a fixed identity with no server, its writes final where they commit, kept in OPFS with a reset, a call writing as a scripted colleague, and the native snapshot builder, for a static demo on GitHub Pages |  |  |
| [R21](#r21-one-page-codec-on-both-backends) | in progress |  | Slice 5, `libsqlite3-sys` from a release instead of a pin |  | [#402](https://github.com/connetto-rs/connetto-rs/pull/402), [#728](https://github.com/connetto-rs/connetto-rs/pull/728), [#777](https://github.com/connetto-rs/connetto-rs/pull/777), [#433](https://github.com/connetto-rs/connetto-rs/pull/433) |
| R117 | done |  | Aggregate values, group keys and computed rows carried and rested in the replica's storage encoding, one `STRICT` table per statistic, decoded through diesel's `FromSql` into any type a generated model loads, and grouped watches over local tables answered by re-execution | The Docker-gated [typed_statistics.rs](../crates/connetto-client/tests/it/typed_statistics.rs), a uuid group key, a `BYTEA` key whose two values differ only in invalid UTF-8 and a `max` over a `TimestampUTC` column decoding into the application's types on a fresh subscribe, after a reconnect and after an offline restart, each resting byte-identical to the replica's rows of its column | [#597](https://github.com/connetto-rs/connetto-rs/pull/597), [#604](https://github.com/connetto-rs/connetto-rs/pull/604), [#606](https://github.com/connetto-rs/connetto-rs/pull/606) |
| R0 | done | | The always-on change-path counters in `counters.rs` and the `fanout_load` harness that priced the dispatch loop, with the ceiling measured as one sequential visibility round trip per subscriber per event and the lock wait at zero | [fanout_counters.rs](../crates/connetto-test-harness/tests/it/fanout_counters.rs), [fanout_load.rs](../crates/connetto-test-harness/tests/it/fanout_load.rs) | |
| R1 | done | | The three permissive stand-ins reachable from configuration alone are gone, and the reference binary refuses to start without a reader role and a recognised `CONNETTO_OIDC_PROVIDER` | [e2e.rs](../examples/demo-tools/tests/it/e2e.rs) | |
| R2 | done | | The durable session handle is the operational key. Cursors and the `_connetto_mutations` watermark key on `session_id`, the connection registry serves revocation and supersession, and `TrustingSessionVerifier` is deleted with the verifier a required constructor argument | [session_handle.rs](../crates/connetto-test-harness/tests/it/session_handle.rs), [authn_flow.rs](../crates/connetto-server/tests/it/authn_flow.rs) | |
| R3 | done | | The handshake carries a grant list instead of a single credential, `HandshakeAuthority` checks each grant into a `Principal` with a non-optional handle, a refused grant is logged and silent on the wire, and the type guard keeps an ephemeral replica paired only with an ephemeral tier | [grants.rs](../crates/connetto-server/tests/it/grants.rs), [verified_topology.rs](../crates/connetto-client/tests/it/verified_topology.rs) | |
| R4 | done | | Capabilities as connetto-signed tokens naming subjects that are not people, the `CapabilityIssuer` mint that asks the read question through the same seam, the `app.subjects` binding every transaction applies, the expiry bounds, and the permission as a relation in the model | [capabilities.rs](../crates/connetto-server/tests/it/capabilities.rs), [capability_live.rs](../crates/connetto-test-harness/tests/it/capability_live.rs) | |
| R5a | done | | Every authorization call site asks through subql's `VisibilityPolicy` trait, the Postgres row-level-security implementation sits behind it as `RlsAuth`, the minting path reads its row as the caller, and `AuthPolicy` is deleted | [fanout_counters.rs](../crates/connetto-test-harness/tests/it/fanout_counters.rs) | |
| R5b | done | | The authorization service as the change-path executor. `openfga.rs` translates the deployment's policies, refuses an untranslated one at startup, loads the store from the rule text, holds the event and pauses delivery while the answer is unknown, and the counter test asserts zero round trips on connetto's own policy shape | [outage.rs](../crates/connetto-test-harness/tests/it/outage.rs), [transitions.rs](../crates/connetto-test-harness/tests/it/transitions.rs) | |
| R6 | done | | The two-check change form on subql's `transitions`. The current version is asked first and the previous one only on loss, a withdrawal is a plain unmarked delete whose key is read off the changeset, and the startup check refuses a publication table without `REPLICA IDENTITY FULL` | [transitions.rs](../crates/connetto-test-harness/tests/it/transitions.rs), [preflight_previous_image.rs](../crates/connetto-server/tests/it/preflight_previous_image.rs), [oplog_previous_image.rs](../crates/connetto-server/tests/it/oplog_previous_image.rs) | |
| R7 | done | | Revocation teardown. A moved grant fact resyncs exactly the subscriptions that read the tables it reaches, the `GrantReach` index in `reach.rs` maps facts to those tables, and a failed replacement read retries with backoff on the connection's own task | [revocation.rs](../crates/connetto-client/tests/it/revocation.rs), [grant_withdrawal.rs](../crates/connetto-test-harness/tests/it/grant_withdrawal.rs) | |
| R8 | done | | The inert surface removed. Dead configuration fields and unconstructible variants are gone, `SessionManager::shutdown` walks the registry and closes every live connection, and a mid-session close reaches the client as `ClientEvent::ServerClosed` | [wire.rs](../crates/connetto-core/tests/wire.rs), [session_handle.rs](../crates/connetto-test-harness/tests/it/session_handle.rs), [conflict.rs](../examples/wasm-smoke/tests/conflict.rs) | |
| R9 | done | | The permissive policy out of the test suite. `PermissiveAuth` is gone, the harness `RosterAuth` stand-in carries a per-fixture roster and a withheld row, and every fixture that asks the policy asserts the row stays absent | [rls_write_filter.rs](../crates/connetto-server/tests/it/rls_write_filter.rs) | |
| R11 | done |  | A shared public store attached to every identity's replica connection, with the outbox capture and the row holdings in place of recomputed coverage | [shared_store.rs](../crates/connetto-client/tests/it/shared_store.rs), [holdings.rs](../crates/connetto-client/tests/it/holdings.rs), [storage_use.rs](../crates/connetto-client/tests/it/storage_use.rs) | [#179](https://github.com/connetto-rs/connetto-rs/pull/179), [#238](https://github.com/connetto-rs/connetto-rs/pull/238), [#239](https://github.com/connetto-rs/connetto-rs/pull/239), [#259](https://github.com/connetto-rs/connetto-rs/pull/259), [#270](https://github.com/connetto-rs/connetto-rs/pull/270), [#286](https://github.com/connetto-rs/connetto-rs/pull/286), [#298](https://github.com/connetto-rs/connetto-rs/pull/298), [#318](https://github.com/connetto-rs/connetto-rs/pull/318), [#327](https://github.com/connetto-rs/connetto-rs/pull/327), [#334](https://github.com/connetto-rs/connetto-rs/pull/334), [#337](https://github.com/connetto-rs/connetto-rs/pull/337), [#340](https://github.com/connetto-rs/connetto-rs/pull/340), [#349](https://github.com/connetto-rs/connetto-rs/pull/349) |
| R12 | done | | Structured logging through `tracing` in every crate. Native programs write JSON lines to stdout, browser programs to the console, events carry the session handle from the connection context, and a refused grant is named in the log and nowhere else | [logging.rs](../crates/connetto-server/tests/it/logging.rs), [logging.rs](../crates/connetto-web/tests/logging.rs), [grants.rs](../crates/connetto-server/tests/it/grants.rs) | |
| R13 | done | | The deployment-owned `auth_events` contract. The `ConnettoAuditSchema` trait and macro, the `AuthOp` enum, the `AuditHook` seam, and the producers for the three ways a login ends, the share mint and the bans, with state changes in the table and denials in the log | [audit_producers.rs](../crates/connetto-server/tests/it/audit_producers.rs), [audit_table.rs](../crates/connetto-server/tests/it/audit_table.rs) | |
| R14 | dropped | | The dispatch loop's own per-subscriber cost, dropped after measurement, because throughput falls 5 percent between ten and a hundred subscribers at both patch sizes and the loop is not the ceiling | | |
| R15 | done |  | Replica retention, eviction of the uncovered rows, and the trimming pass that returns the freed pages to storage | [retention.rs](../crates/connetto-client/tests/it/retention.rs) |  |
| R16 | done | | The fan-out research and the `17-fan-out.md` architecture. The unit of computation is one change event, and the socket write is the only work charged per subscriber | | |
| R17 | done | | The local tier is named from the identity's replica file with the `-tier` ending, so the name and the key have one scope, the delete-my-data path destroys the tier beside the replica, and the browser storage pool grows per account | [account_switch.rs](../crates/connetto-web/tests/account_switch.rs), [teardown.rs](../crates/connetto-web/tests/teardown.rs) | |
| R18 | done |  | The SQLite hardening surface on replica connections, defensive mode, trusted schema off, attach windows and the asserted limits | [hardening.rs](../crates/connetto-client/tests/it/hardening.rs) |  |
| R19 | done | | Request throttling tiered by identity. Subscription creation, connections and credential refusals meter on the durable handle, an over-limit caller draws the typed refusal or `429`, and the mutation bytes join the per-identity meter beside the upload | [throttle.rs](../crates/connetto-server/tests/it/throttle.rs), [reserve.rs](../crates/connetto-server/tests/it/reserve.rs), [mutation_budget.rs](../crates/connetto-server/tests/it/mutation_budget.rs) | |
| R20 | done | | Start with no reachable server. A connection constructs without a transport, the device persists the account identifier beside the credential, the `Run` and `Wire` split lets a reconnect resume, subscriptions persist in the replica and replay on attach, and the never-synced flag distinguishes an empty dataset from an unreachable one | [offline_start.rs](../crates/connetto-client/tests/it/offline_start.rs), [offline_boot.rs](../crates/connetto-web/tests/offline_boot.rs) | [#129](https://github.com/connetto-rs/connetto-rs/pull/129) |
| R22 | dropped | | The compile-time query set, deleted before starting, because a hand-maintained list of permitted requests defeats the stack, and its pieces went to R38, R19 and R27 | | |
| R23 | done | | User-verified unlock of the locally stored secrets. The browser derives the key-encryption key from a passkey PRF, the ceremony runs in a tab and the key crosses the private port to the worker, a declined unlock refuses the boot, and custody reports three levels with their reasons | [unlock.rs](../examples/wasm-smoke/tests/unlock.rs) | |
| R24 | done |  | A design, the ten positions on how connetto integrates a file-sync stack, chapter 18 carries them |  |  |
| R25 | done |  | A design, device-to-device sync without a server, chapter 19 is the normative record and R74 to R80 derived from it |  |  |
| R26 | done |  | A device export of the synced replica and the device-private tier as a zip of plain SQLite databases, superseded the same day by the R56 changeset format and the R61 portability download | [local_export.rs](../crates/connetto-client/tests/it/local_export.rs), [local_export.rs](../crates/connetto-web/tests/local_export.rs) |  |
| R27 | done |  | A membership term in the subscription language, one filter compiled to two executors, served end to end behind a hidden membership subscription | [membership_term.rs](../crates/connetto-test-harness/tests/it/membership_term.rs) |  |
| R28 | done |  | The row route installed before the snapshot read, and the aggregate bootstrap gap closed by buffering the deltas until the seed | [subscribe_window.rs](../crates/connetto-server/tests/it/subscribe_window.rs) |  |
| R29 | done |  | Persisted subscriptions and the resync delete built from the surviving subscriptions' coverage | [coverage_resync.rs](../crates/connetto-client/tests/it/coverage_resync.rs) |  |
| R30 | done |  | A design, grouped aggregates revisited, R82 to R85 derived from it |  |  |
| R31 | done |  | Application schema majors checked at the handshake, the in-place replica rebuild with held work draining under the old major, and the local-tier migration | [two_majors.rs](../crates/connetto-client/tests/it/two_majors.rs), [held_drain.rs](../crates/connetto-client/tests/it/held_drain.rs), [tier_majors.rs](../crates/connetto-client/tests/it/tier_majors.rs), [tier_majors.rs](../crates/connetto-web/tests/tier_majors.rs), [held_files.rs](../crates/connetto-file-client/tests/it/held_files.rs) | [#190](https://github.com/connetto-rs/connetto-rs/pull/190), [#191](https://github.com/connetto-rs/connetto-rs/pull/191), [#193](https://github.com/connetto-rs/connetto-rs/pull/193), [#194](https://github.com/connetto-rs/connetto-rs/pull/194), [#195](https://github.com/connetto-rs/connetto-rs/pull/195) |
| R32 | done |  | The replication slot lifecycle, the startup refusal, the lag watch, and the resync epoch when the slot's retained WAL is lost | [slot_watch.rs](../crates/connetto-server/tests/it/slot_watch.rs), [stream_gap.rs](../crates/connetto-server/tests/it/stream_gap.rs) |  |
| R33 | done |  | A snapshot completion frame that waits for its own data on the server and at the relay, with no resume position persisted ahead of the applied rows | [snapshot_order.rs](../crates/connetto-server/tests/it/snapshot_order.rs), [credits.rs](../examples/wasm-smoke/tests/credits.rs) |  |
| R34 | dropped | | Replaced by R118's share links, whose mint certifies a caller-visible, unrevoked and unexpired `share_links` row and leaves every write its holder makes to the policies | | |
| R35 | done | | The over-broad columns narrowed to their values. The deadline columns carry `TIMESTAMPTZ`, the browser tab id is a version 4 `Uuid` the relay validates, the demo `quantity` is required and non-negative, and `client_id_prefix` is deleted | [authn_db.rs](../crates/connetto-server/tests/it/authn_db.rs) | |
| R36 | done |  | Abuse detection over four signals, identity bans with a permanent default, and the enforcement callback that asks the application | [abuse.rs](../crates/connetto-server/tests/it/abuse.rs), [ban_doors.rs](../crates/connetto-server/tests/it/ban_doors.rs) |  |
| R37 | done |  | One configuration style, the five settings types and their setters replacing the plain structs in the server and the client |  |  |
| R38 | done | | A refusal stops disclosing what exists. The subscribe path and the relay send one `SUBSCRIPTION_REFUSED` for every cause, nothing precedes the refusal frame, and the cause goes to the structured log | [snapshot_nonfatal.rs](../crates/connetto-server/tests/it/snapshot_nonfatal.rs), [nonfatal.rs](../examples/wasm-smoke/tests/nonfatal.rs) | |
| R39 | done |  | The reserved pool share, so an identified caller still completes a handshake and a snapshot while every other connection is unidentified | [reserve.rs](../crates/connetto-server/tests/it/reserve.rs) |  |
| R40 | done |  | Replica policy enforcement wired into sync, the type-directed pk codec, the relay hub's split tables and the browser pass | [rls_name_mapping.rs](../crates/connetto-client/tests/it/rls_name_mapping.rs), [rls_sync_path.rs](../crates/connetto-client/tests/it/rls_sync_path.rs) |  |
| R41 | done | | One seam for the two secret stores. `RefreshTokenStore` and `ReplicaKeyStore` live in `connetto-core` and address the account by name on both targets, the browser stores are `IdbKeyStore` and `RefreshStore`, and `connetto_refresh` holds one row per account | [secret_stores.rs](../crates/connetto-client/tests/it/secret_stores.rs), [secret_stores.rs](../crates/connetto-web/tests/secret_stores.rs) | |
| R42 | done | | Several accounts stay signed in at once. The account key is the encoded identity, the credential store lists the stored accounts, a cold boot resumes the last used and can ask the tab which account, and a switch replaces the whole database worker | [account_boot.rs](../crates/connetto-web/tests/account_boot.rs), [browser_auth.rs](../examples/wasm-smoke/tests/browser_auth.rs) | |
| R43 | done | | The browser holds one handle on the local tier. The tier stays attached to the replica connection, the relay's standalone connection and `LocalTier` are gone, and a tab's device-private writes replay as statements against the attachment | [local_tier_one_handle.rs](../crates/connetto-web/tests/local_tier_one_handle.rs), [notes_fanout.rs](../examples/wasm-smoke/tests/notes_fanout.rs) | |
| R44 | done |  | A departure delete synthesized per subscriber and marked indirect, applied only while no surviving subscription covers the row | [replay_departures.rs](../crates/connetto-server/tests/it/reconnect/failures/replay_departures.rs), [holdings.rs](../crates/connetto-client/tests/it/holdings.rs) |  |
| R45 | done |  | The reconciliation fix bundle, the grace-period unsubscription, the cursor persist, the expired share key and the launch pin | [verified_topology.rs](../crates/connetto-client/tests/it/verified_topology.rs) |  |
| R46 | done |  | The wasm-smoke intermittent hang, the upstream wasm-bindgen finding and the local workaround that passes ten consecutive runs | [authenticated_boot.rs](../examples/wasm-smoke/tests/authenticated_boot.rs) |  |
| R47 | done |  | One helper per job, the client's auth, HTTP and worker helpers consolidated to one definition each |  |  |
| R48 | done | | A `TRUNCATE` empties the client's copy. The `TableTruncated` resync reason clears the table unconditionally, catchup abandons the replay on a truncate it meets, and the pending local writes reapply after every resync | [truncate_resync.rs](../crates/connetto-client/tests/it/truncate_resync.rs), [truncate.rs](../crates/connetto-test-harness/tests/it/truncate.rs) | |
| R49 | done | | The startup refusal for a policy shape whose withdrawal cannot reach the authorization store, the upstream finding, and the deletion of the re-run machinery the refusal made unreachable, with the shape booting again after R86 adopted the upstream repair | [rules.rs](../crates/connetto-server/src/rules.rs) | |
| R50 | done | | The row-level-security policy answers the write question from the database. `Authorization::may_write` asks the update and delete verbs through a locking read, and refuses the delete verb where the schema writes a separate rule | [rls_write_question.rs](../crates/connetto-server/tests/it/rls_write_question.rs) | |
| R51 | done | | The native Apple gate on the two keychain items, gated through `AccessPolicy::RequireUserPresence` behind one shared `LAContext` unlock per launch, macOS joins the protected store under the provisioned app, and custody reports `Verified` | [gate_recheck.rs](../crates/connetto-client/tests/it/gate_recheck.rs), [connetto-ios-proof.rs](../examples/demo-stack/src/bin/connetto-ios-proof.rs) | [#112](https://github.com/connetto-rs/connetto-rs/pull/112) |
| R52 | done | | The native Android gate through the unlock-once store option. One approval opens the store until connetto locks it, the `BiometricPrompt` waits for the app's window focus, and a lost store key wipes and resyncs | [gate_recheck.rs](../crates/connetto-client/tests/it/gate_recheck.rs), [connetto-android-proof.rs](../examples/demo-stack/src/bin/connetto-android-proof.rs) | [#112](https://github.com/connetto-rs/connetto-rs/pull/112) |
| R53 | done | | The Windows gate through the `HelloStore`, sealing each secret under a key derived from a Windows Hello passkey PRF. One approval unlocks each launch, and whether the credential survives a fingerprint re-enrolment is measured in R76 slice 9d | [gate.rs](../crates/connetto-client/src/keyring/gate.rs) | [#112](https://github.com/connetto-rs/connetto-rs/pull/112) |
| R54 | done | | Every demo carries every application-visible feature. The multi-account picker and switch, the passkey gate with its custody display, the session expiry warning, the over-limit signal, the several-provider `CONNETTO_OIDC_PROVIDERS` environment, and the parity fills | [browser_auth.rs](../examples/wasm-smoke/tests/browser_auth.rs) | |
| R55 | done | | Containerised test services and the CI that runs them. `testcontainers` behind the service-backed suites, `connetto-browser-stack` driving the browser gates, the `ci.yml` workflow as the gate, and `docs/devstack-local.md` deleted | [ci.yml](../.github/workflows/ci.yml) | |
| R56 | done |  | A device import that restores the device-private tier and the unsent writes from the archive, on the changeset format R26's plain databases gave way to | [local_import.rs](../crates/connetto-client/tests/it/local_import.rs), [apply_behaviour.rs](../crates/connetto-client/tests/it/apply_behaviour.rs), [local_import.rs](../crates/connetto-web/tests/local_import.rs) |  |
| R58 | done |  | A read tier that bounds a large read by a byte budget and a statement timeout and serves it in keyset pages | [read_ceiling.rs](../crates/connetto-server/tests/it/read_ceiling.rs) |  |
| R59 | dropped |  | The subscription ceiling and its paging, absorbed into R58 whose decision 6 made paging the mechanism |  |  |
| R60 | done |  | A `LIMIT n` request that registers as a computed read holding no replica rows, a raw unsubscribe that reclaims, and the default residual pass on a threshold | [subscription_translate.rs](../crates/connetto-server/tests/it/subscription_translate.rs), [retention.rs](../crates/connetto-client/tests/it/retention.rs), [residual.rs](../crates/connetto-client/tests/it/residual.rs) | [#2](https://github.com/connetto-rs/connetto-rs/pull/2) |
| R61 | done |  | A portability download of a person's rows and files from the registered queries, and the erasure recipe in chapter 20 | [portability.rs](../crates/connetto-server/tests/it/portability.rs), [numeric.rs](../crates/connetto-server/tests/it/numeric.rs) | [#288](https://github.com/connetto-rs/connetto-rs/pull/288), [#269](https://github.com/connetto-rs/connetto-rs/pull/269), [#271](https://github.com/connetto-rs/connetto-rs/pull/271), [#284](https://github.com/connetto-rs/connetto-rs/pull/284), [#313](https://github.com/connetto-rs/connetto-rs/pull/313), [#341](https://github.com/connetto-rs/connetto-rs/pull/341) |
| R62 | done |  | A refusal, at open and before every write, of a table with no declared primary key wherever changes are recorded | [key_requirement.rs](../crates/connetto-client/tests/it/key_requirement.rs), [key_requirement.rs](../crates/connetto-web/tests/key_requirement.rs) |  |
| R63 | done |  | The membership term planned and seeded through subql's own `describe_terms`, with the caller bind retired onto the self-seeding caller term | [membership_term.rs](../crates/connetto-test-harness/tests/it/membership_term.rs) |  |
| R64 | done |  | The file core, content-defined chunking, BLAKE3 identity and per-write AEAD with the chunk hash as AAD, agreeing byte for byte between the native and wasm paths |  |  |
| R65 | done |  | The file server, the storage backends, the two-phase upload, ticket serving, the sweep and the byte metering under the deployment's own visibility function |  |  |
| R66 | done |  | The file seam in connetto, `FileStore` deleted, the ticket request and grant on the control plane and the per-identity upload token bucket |  |  |
| R67 | done |  | The native file client, the encrypted chunk store, the manifests and outbox committed with the entry row, the boot integrity pass, the resolver and `tidy_content` |  |  |
| R68 | done |  | The browser file client, worker-owned encrypted OPFS with memory fallback, reference-counted object URLs and the version 3 archive that restores unsent content |  |  |
| R69 | done |  | Files in every demo, the offline and online photo flows on the browser stack and the native photos surface in the desktop demo | [photo_flow.rs](../examples/wasm-smoke/tests/photo_flow.rs), [photo_offline.rs](../examples/wasm-smoke/tests/photo_offline.rs), [photo_visibility.rs](../examples/wasm-smoke/tests/photo_visibility.rs), [demo_photos_flow.rs](../examples/dioxus-demo/tests/demo_photos_flow.rs) | [#28](https://github.com/connetto-rs/connetto-rs/pull/28), [#29](https://github.com/connetto-rs/connetto-rs/pull/29), [#30](https://github.com/connetto-rs/connetto-rs/pull/30), [#31](https://github.com/connetto-rs/connetto-rs/pull/31), [#34](https://github.com/connetto-rs/connetto-rs/pull/34), [#35](https://github.com/connetto-rs/connetto-rs/pull/35) |
| R70 | done |  | The backup and restore story, the `connetto-local-data` archive at version 6 with each queued write carrying its number's secret, the restore procedure in chapter 20 | [restore.rs](../examples/demo-tools/tests/it/restore.rs) | [#59](https://github.com/connetto-rs/connetto-rs/pull/59), [#131](https://github.com/connetto-rs/connetto-rs/pull/131), [#302](https://github.com/connetto-rs/connetto-rs/pull/302), [#306](https://github.com/connetto-rs/connetto-rs/pull/306), [#317](https://github.com/connetto-rs/connetto-rs/pull/317) |
| R71 | done |  | Linux key custody across a reboot, the sealed records, the sandbox keyring, the systemd credential, the wrap key and the desktop proofs | [linux_custody.rs](../crates/connetto-client/tests/it/linux_custody.rs), [desktop-proofs](../scripts/desktop-proofs/) |  |
| R72 | done |  | Clock discipline, the wall-clock rule per timer class, chapter 21 states it and X6 is closed |  | [#211](https://github.com/connetto-rs/connetto-rs/pull/211), [#212](https://github.com/connetto-rs/connetto-rs/pull/212), [#214](https://github.com/connetto-rs/connetto-rs/pull/214), [#215](https://github.com/connetto-rs/connetto-rs/pull/215) |
| R73 | done |  | Failover verification, every cursor carries its timeline and one past where that timeline ended resyncs, X7 closed | [failover.rs](../crates/connetto-server/tests/it/failover.rs) | [#55](https://github.com/connetto-rs/connetto-rs/pull/55) |
| R75 | done |  | The per-device applied frontier, the writer frontiers, the courier dedup on the same frontier and the audit records | [writer_frontier.rs](../crates/connetto-server/tests/it/writer_frontier.rs), [courier_frontier.rs](../crates/connetto-server/tests/it/courier_frontier.rs), [mutation_replay.rs](../crates/connetto-client/tests/it/mutation_replay.rs) | [#196](https://github.com/connetto-rs/connetto-rs/pull/196), [#197](https://github.com/connetto-rs/connetto-rs/pull/197), [#199](https://github.com/connetto-rs/connetto-rs/pull/199), [#200](https://github.com/connetto-rs/connetto-rs/pull/200), [#206](https://github.com/connetto-rs/connetto-rs/pull/206) |
| R77 | done |  | The offline exchange of device writer entries between certified peers under one signed offer, the provisional tier that applies a policy-passing peer write and spares it from eviction, online adjudication that confirms or rolls back with the reason, pushed when the author's write settles, and Apple devices that only join | [peer_exchange.rs](../crates/connetto-test-harness/tests/it/peer_exchange.rs), [provisional_adjudication.rs](../crates/connetto-test-harness/tests/it/provisional_adjudication.rs), the handheld run in [chapter 19](../docs/architecture/19-device-to-device.md) | [#296](https://github.com/connetto-rs/connetto-rs/pull/296), [#297](https://github.com/connetto-rs/connetto-rs/pull/297), [#300](https://github.com/connetto-rs/connetto-rs/pull/300), [#304](https://github.com/connetto-rs/connetto-rs/pull/304), [#310](https://github.com/connetto-rs/connetto-rs/pull/310), [#342](https://github.com/connetto-rs/connetto-rs/pull/342), [#344](https://github.com/connetto-rs/connetto-rs/pull/344), [#348](https://github.com/connetto-rs/connetto-rs/pull/348), [#351](https://github.com/connetto-rs/connetto-rs/pull/351), [#354](https://github.com/connetto-rs/connetto-rs/pull/354), [#357](https://github.com/connetto-rs/connetto-rs/pull/357), [#365](https://github.com/connetto-rs/connetto-rs/pull/365), [#377](https://github.com/connetto-rs/connetto-rs/pull/377), [#404](https://github.com/connetto-rs/connetto-rs/pull/404), [#405](https://github.com/connetto-rs/connetto-rs/pull/405), [#406](https://github.com/connetto-rs/connetto-rs/pull/406), [#419](https://github.com/connetto-rs/connetto-rs/pull/419), [#420](https://github.com/connetto-rs/connetto-rs/pull/420), [#422](https://github.com/connetto-rs/connetto-rs/pull/422) |
| R81 | done |  | The aggregate read time bound, the seed plans, the re-execution bound and the caller-assigned read ceilings | [read_ceiling.rs](../crates/connetto-server/tests/it/read_ceiling.rs) |  |
| R82 | done |  | Grouped and re-executed delivery, the grouped seed, the keyed deltas and the demotion at the wire | [grouped_wire.rs](../crates/connetto-server/tests/it/grouped_wire.rs) |  |
| R83 | done |  | The client resting table, the aggregate resting state keyed on the query identity | [grouped_live.rs](../crates/connetto-client/tests/it/grouped_live.rs) |  |
| R84 | done |  | Keyed and row-shaped handles, the typed aggregate handles on the client | [grouped_live.rs](../crates/connetto-client/tests/it/grouped_live.rs) |  |
| R85 | done |  | Per-viewer RLS re-execution, the computed subscription's per-viewer identity on the reader pool | [rls_computed.rs](../crates/connetto-server/tests/it/rls_computed.rs) |  |
| R86 | done |  | The re-run path, the boot refusal asks the real question and the composite-join grading is adopted | [grant_withdrawal.rs](../crates/connetto-test-harness/tests/it/grant_withdrawal.rs) |  |
| R87 | done |  | The per-identity commit quota answered `507` under a per-uploader advisory lock, the cached deployment storage and bandwidth ceilings answered `503` with `Retry-After`, the per-day `_cfs_traffic` ledger, one warning and one error per crossing and the client treating `507` as permanent and `503` as transient | [quotas.rs](../crates/connetto-file-server/tests/it/quotas.rs) | [#46](https://github.com/connetto-rs/connetto-rs/pull/46), [#47](https://github.com/connetto-rs/connetto-rs/pull/47), [#49](https://github.com/connetto-rs/connetto-rs/pull/49) |
| R88 | done |  | The mobile build of a demo, the dioxus demo on Android and iOS through the proof drivers, the emulator and simulator legs on the Tauri demo | [connetto-android-proof.rs](../examples/demo-stack/src/bin/connetto-android-proof.rs), [connetto-ios-proof.rs](../examples/demo-stack/src/bin/connetto-ios-proof.rs) | [#58](https://github.com/connetto-rs/connetto-rs/pull/58), [#60](https://github.com/connetto-rs/connetto-rs/pull/60), [#66](https://github.com/connetto-rs/connetto-rs/pull/66), [#73](https://github.com/connetto-rs/connetto-rs/pull/73), [#165](https://github.com/connetto-rs/connetto-rs/pull/165) |
| R89 | done |  | A failing re-execution read ends its subscription, the `ReadFailure` three classes with the one retry for the codeless error | [reexec_failure.rs](../crates/connetto-server/tests/it/reexec_failure.rs) | [#51](https://github.com/connetto-rs/connetto-rs/pull/51) |
| R90 | done |  | The browser's refresh token in an `HttpOnly` cookie, the websocket keeps its bearer, the cross-site refusal proven |  | [#53](https://github.com/connetto-rs/connetto-rs/pull/53) |
| R91 | done |  | The bot registry and the list cap, the five registry tables, the four `AS RESTRICTIVE` cap policies per synced and registry table and the registration over the connection's challenge | [bot_cap.rs](../crates/connetto-server/tests/it/bot_cap.rs), [bot_registration.rs](../crates/connetto-server/tests/it/bot_registration.rs) | [#152](https://github.com/connetto-rs/connetto-rs/pull/152), [#153](https://github.com/connetto-rs/connetto-rs/pull/153), [#154](https://github.com/connetto-rs/connetto-rs/pull/154) |
| R92 | done |  | Synced tables carry no local references, the DDL strips `REFERENCES` and `FOREIGN KEY` while the tier keeps them and the foreign keys stay enforced | [hardening.rs](../crates/connetto-client/tests/it/hardening.rs) | [#167](https://github.com/connetto-rs/connetto-rs/pull/167), [#168](https://github.com/connetto-rs/connetto-rs/pull/168), [#169](https://github.com/connetto-rs/connetto-rs/pull/169) |
| R93 | dropped |  | Absorbed into R103, its two decisions carried there as amended |  |  |
| R94 | done |  | One client builder per platform, the durable and the anonymous builders with the compile-fail gates | [builder_lifecycle.rs](../crates/connetto-client/tests/it/builder_lifecycle.rs) | [#110](https://github.com/connetto-rs/connetto-rs/pull/110) |
| R95 | done |  | Share keys on a running client, the mid-session add, remove and expiry with no reconnect, natively and in the browser | [share_keys.rs](../crates/connetto-server/tests/it/share_keys.rs) | [#177](https://github.com/connetto-rs/connetto-rs/pull/177), [#180](https://github.com/connetto-rs/connetto-rs/pull/180), [#181](https://github.com/connetto-rs/connetto-rs/pull/181), [#182](https://github.com/connetto-rs/connetto-rs/pull/182), [#219](https://github.com/connetto-rs/connetto-rs/pull/219), [#231](https://github.com/connetto-rs/connetto-rs/pull/231) |
| R96 | done |  | One server builder, the parts mount into the application's own router and the binary and both stacks serve on one port | [lifecycle.rs](../crates/connetto-server/tests/it/lifecycle.rs) | [#122](https://github.com/connetto-rs/connetto-rs/pull/122) |
| R97 | done |  | A desktop login that brings the app window back to the front and closes the loopback tab where the browser allows it |  | [#114](https://github.com/connetto-rs/connetto-rs/pull/114), [#125](https://github.com/connetto-rs/connetto-rs/pull/125) |
| R98 | done |  | One schema contract, `ConnettoSchema` with its members and the startup preflight that refuses a missing member | [builder_coverage.rs](../crates/connetto-server/tests/it/builder_coverage.rs) | [#126](https://github.com/connetto-rs/connetto-rs/pull/126) |
| R100 | dropped |  | Replaced by the standard schema of the external [connetto-schema](https://github.com/connetto-rs/connetto-schema) repository, which the demo adopts in R80 slice 3 and connetto serves through R118 |  |  |
| R105 | done |  | Answering a stolen account, the session record, the session surfaces, the revocation of a second session and the `auth_events` rows |  | [#262](https://github.com/connetto-rs/connetto-rs/pull/262), [#268](https://github.com/connetto-rs/connetto-rs/pull/268), [#274](https://github.com/connetto-rs/connetto-rs/pull/274), [#283](https://github.com/connetto-rs/connetto-rs/pull/283), [#287](https://github.com/connetto-rs/connetto-rs/pull/287), [#289](https://github.com/connetto-rs/connetto-rs/pull/289) |
| R106 | done |  | Database failures classified by their SQLSTATE, the named transient list for reads, writes and the oplog, the `Deterministic` class and the `42501` refusal as `Unauthorized` | [reexec_failure.rs](../crates/connetto-server/tests/it/reexec_failure.rs) | [#343](https://github.com/connetto-rs/connetto-rs/pull/343), [#356](https://github.com/connetto-rs/connetto-rs/pull/356) |
| R109 | done |  | A login's content ticket names its session, and the mint and every read and upload request confirm the session is live, so a ticket dies with the session that minted it, and reads are cached privately | [ticket_logout.rs](../crates/connetto-server/tests/it/ticket_logout.rs), [ticket_session.rs](../crates/connetto-server/tests/it/ticket_session.rs), [session_bound.rs](../crates/connetto-file-server/tests/it/session_bound.rs) | [#583](https://github.com/connetto-rs/connetto-rs/pull/583) |
| R114 | done |  | Every session asks the server about its retained rows, so a `Pending` candidacy outlives a restart, and an `Abandoned` verdict deletes the retained rows it names | [courier_tests.rs](../crates/connetto-client/src/courier_tests.rs), [courier_restore.rs](../crates/connetto-test-harness/tests/it/courier_restore.rs) | [#492](https://github.com/connetto-rs/connetto-rs/pull/492), [#493](https://github.com/connetto-rs/connetto-rs/pull/493) |
| R115 | done |  | Every session asks about provisional records and stored entries up to each author's signed offer frontier, including provisional entries with no records | [provisional_adjudication.rs](../crates/connetto-client/tests/it/provisional_adjudication.rs), [courier_tests.rs](../crates/connetto-client/src/courier_tests.rs), [courier_restore.rs](../crates/connetto-test-harness/tests/it/courier_restore.rs) | [#495](https://github.com/connetto-rs/connetto-rs/pull/495), [#496](https://github.com/connetto-rs/connetto-rs/pull/496) |
| R116 | done |  | One live-query hook, `use_live(&source, spec)`, in `connetto-yew`, `connetto-dioxus` and `connetto-leptos` over one loop in `connetto-client`, the Tauri plugin and page source that serve it in a webview, and every demo on it with no hand-written subscription loop | [live_source.rs](../crates/connetto-client/tests/it/live_source.rs), [hook.rs](../crates/connetto-leptos/tests/hook.rs), [tests.rs](../crates/tauri-plugin-connetto/src/tests.rs), [tests.rs](../crates/connetto-tauri-page/src/tests.rs), [live.rs](../crates/connetto-test-harness/src/android_phone/live.rs) | [#563](https://github.com/connetto-rs/connetto-rs/pull/563), [#564](https://github.com/connetto-rs/connetto-rs/pull/564), [#568](https://github.com/connetto-rs/connetto-rs/pull/568), [#569](https://github.com/connetto-rs/connetto-rs/pull/569), [#570](https://github.com/connetto-rs/connetto-rs/pull/570), [#572](https://github.com/connetto-rs/connetto-rs/pull/572) |
| R122 | done |  | A boot that finds the reconnect log empty records the slot's resume position as the log's first commit, so a same-cluster or point-in-time restore of any later backup revokes every session, and a slot past the log revokes every session on a running server as at boot | [restore_revocation.rs](../crates/connetto-server/tests/it/restore_revocation.rs), [restore.rs](../examples/demo-tools/tests/it/restore.rs) | [#675](https://github.com/connetto-rs/connetto-rs/pull/675), [#676](https://github.com/connetto-rs/connetto-rs/pull/676) |
| R123 | done |  | Uploaded values bound as their column's declared type. `UploadBinds` reads a value for a domain over a boolean, `uuid`, decimal, date, time, interval or JSON type as the domain's base type and casts it to the domain, so its insert applies with the value the replica wrote, and the conflict probe and the conflict row's read bind keys and versions the same way, so a versioned update keyed or versioned by an enum, `uuid` or `timestamptz` is no longer refused. Postgres still refuses an unknown enum label, a value failing its domain's check, a string too long for its domain, a `uuid` blob that is not sixteen bytes and a write to a row keyed or versioned by a domain over an enum, for which it has no `=` operator | [typed_uploads.rs](../crates/connetto-server/tests/it/typed_uploads.rs) | [#801](https://github.com/connetto-rs/connetto-rs/pull/801) |

## Gaps

Defects and unowned risks with no phase yet. Each states what the code does and why it matters. A phase that takes one links it and the entry goes when the phase lands.

### G3

**Browser tabs do not receive membership rows.** The relay in [relay.rs](../crates/connetto-web/src/relay.rs) neither forwards `MembershipOpened` nor opens tab-level membership subscriptions, so a tab reading through a membership-shaped policy sees empty results.

Fixed in one pull request in `relay.rs`. The hub forwards `MembershipOpened`, mirrors membership tables into tab snapshots, live routing and resync, proven by a tab reading the demo's membership-shaped `team_notes_p` policy.

### G6

**Session lifetime does not follow the provider.** `RefreshLifetimes` runs a 336 h idle window, extended by connetto's own refresh, under a 2160 h absolute ceiling. A user deactivated at the provider keeps a session until one of those lapses, and a continuously active user is signed out at the ceiling.

Taken by [R110](#r110-a-session-bound-by-provider-staleness).

### G7

**Policies cannot tell kinds of caller apart.** Every caller acts as the reader role, so both translators settle a policy's `TO` clause against that one role. A policy the reader is subject to serves every caller, and one only other roles are subject to is logged at startup and left out of the model and the client copy. A deployment cannot scope a policy to anonymous callers, signed-in users or bots, and every caller holds the reader's table grants.

Taken by [R108](#r108-caller-kinds-as-database-roles), whose decision 4 settles each `TO` clause against connetto's caller roles.

### G8

**The two translators disagree, and only `pg2sqlite`'s refusals keep OpenFGA from being wider than Postgres.** Each translator owns its own answer to which policies apply to a caller, what `current_user` means, how a session setting is typed and split, which privileges gate a command, and what to refuse. A probe of one schema in Postgres, the replica and OpenFGA found OpenFGA wider in three cases. It ran `pg2sqlite` 963e08927, the pinned revision, and `rls2fga` 3004d6b86, ahead of the pinned 40437eb, so the `rls2fga` side of every case below awaits reproduction at the pin. `owner = current_user` is read by `rls2fga` as the caller with no note, where Postgres compares the pool role. A policy splitting `app.subjects` on another separator is refused by `pg2sqlite` and accepted by `rls2fga`, which grants rows Postgres hides. The restrictive role scope of [G7](#g7). Narrower or contradictory answers also exist. An `UPDATE` moving a row out of the caller's `SELECT` policy is refused by Postgres, applied by the replica, and allowed by `rls2fga` when `USING` and `WITH CHECK` differ. A `::uuid` cast over an untyped `pg2sqlite` mapping is dropped, hiding every row on the replica. `->>` on a non-string `jsonb` value compares an integer on SQLite. `pg2sqlite` gates writes on any write privilege while Postgres gates per command. connetto declares the caller twice, for `pg2sqlite` in `connetto-schema` and for `rls2fga` in `Translated::of`, in two vocabularies, and the `pg2sqlite` refusal, which runs before anything is written to OpenFGA, is the only guard at the probed revisions. No test compares the engines on a deployment's policies. The fixes proposed are one caller declaration consumed by both translators and a differential test with Postgres as the oracle seeded by those probes.

Taken by [R108](#r108-caller-kinds-as-database-roles), which has both translators adopt one set of sql-traits answers and whose proof includes the differential harness.

### G11

**Over-restriction is noted only as faithful.** At the pinned `rls2fga`, a policy translated to no access, a self-referential read policy for one, hides every row and is noted at the `Faithful` severity, which connetto does not log. connetto logs as a warning every note that leaves the boot running and asks something of the operator or names whom the rules do not reach. Postgres answers a self-referential policy with `42P17` and `pg2sqlite` refuses it, so a deployment carrying one is refused at startup before anything reaches OpenFGA.

A diverging note from `rls2fga` for a policy translated to no access is an upstream request.

## Upstream dependencies

**No phase waits on an upstream merge.** A phase that needs a change in a dependency requests it upstream, then builds against the fork through a `[patch.crates-io]` entry pinned to a revision, and drops the entry once a release carries the change. A review that takes months therefore holds nothing, and an upstream finding lists no phase in its blockers. What follows holds only the requests still open, each checked against its upstream.

1. **R21, the page codec on both backends.** Slice 5 waits on a `libsqlite3-sys` release carrying [rusqlite #2033](https://github.com/rusqlite/rusqlite/pull/2033), merged, which moves its pin to `sqlcipher-src` 422.0.0, the release `sqlite-wasm-rs` 0.7.1 builds. Every workspace pins that merge until then.

2. **R108 slices 2 to 5.** sql-traits answering the deployment's caller contract, merged as [sql-traits #213](https://github.com/connetto-rs/sql-traits/pull/213), the privileges per command and column, and the policies that apply to an acting role, with `pg2sqlite` and `rls2fga` adopting those answers. `rls2fga` #93, #94 and #95 are held and rebuilt on them. The server's live model also needs `pg_diesel` to read function `EXECUTE` (open as `pg_diesel` #21) and schema `USAGE`, which no branch reads yet.

3. **The keyring store pins, R51 and R53, done phases whose patches retire when a release carries the change.** The R51 pin waits on the shared-authentication change, [`apple-native-keyring-store` #26](https://github.com/open-source-cooperative/apple-native-keyring-store/pull/26), which stands on `rust-security-framework`'s typed authentication context, [#263](https://github.com/kornelski/rust-security-framework/pull/263) and [#264](https://github.com/kornelski/rust-security-framework/pull/264), all open, and the keychain crate cannot release while it depends on the unreviewed `security-framework` pull requests, so those decide when the patch goes. The R53 pin, shared with R74's TPM signing key, waits on [`windows-native-keyring-store` #19](https://github.com/open-source-cooperative/windows-native-keyring-store/pull/19), open.

4. **Merged and pinned, holding no build.** `diesel`'s SQLSTATE stack, #5332 to #5336, and `diesel_async`'s half, [#306](https://github.com/diesel-rs/diesel_async/pull/306) and [#307](https://github.com/diesel-rs/diesel_async/pull/307), are merged on their `main` branches and unreleased, and the root workspace follows both through its `[patch.crates-io]` entries for R106. `diesel_async` `main` also carries #214, the async DSL bound to diesel's marked types, and `sqlite-diff-rs` 0.18.1 carries the adjustment that bound needed. `pg_walstream` [#173](https://github.com/isdaniel/pg-walstream/pull/173), a `Relation` event for every pgoutput `Relation` message, which R107's rules follow reads, is merged on `isdaniel/pg-walstream` `main` and unreleased, and the subql durable engine and replication reader, `LucaCappelletti94/subql` #207 and #208 and `connetto-rs/subql` #223 and #224, are merged on `connetto-rs/subql` `main` and unreleased. None of these gates a build step, and each pin retires when a release carries the change.

# Designs without a phase

Decided designs no phase builds yet. A phase that takes one moves it into its section.

## Shared frames

Decided in R16 part B, which wrote no implementation phase. The shared frame cuts the per-subscriber copies the send budget bounds.

**The unit is one change event, not one subscriber and not one subscription.** Every computation a change requires happens once per event. What remains per subscriber is a route lookup, a verdict entry and a socket write, and none of the three recomputes anything the event already produced. The reason the unit is the event rather than the subscriber is that a change event is the only thing in the system that happens once. A subscriber is a destination, not a computation.

The built rows of the per-event and per-subscriber tables are in [17-fan-out.md](../docs/architecture/17-fan-out.md). This design adds the frame row to the per-event table (one frame built, header and body together) and turns the per-subscriber socket write into one carrying shared bytes.

### The frame

A bulk frame becomes the tag, a short encoded header, then the compressed payload appended untouched. Two records already describe that shape. The bulk-plane row in [02-protocol.md](../docs/architecture/02-protocol.md) gives the encoding as Zstd-precompressed opaque bytes, and the module comment on `crates/connetto-core/src/messages/bulk.rs` says the payload is carried so the transport never re-compresses it. The code disagrees with both. `encode_bulk` runs `rmp_serde::to_vec_named` over a `BulkMessage` whose variants embed the payload as a field, so every send copies the payload into a MessagePack buffer and then again into the tagged frame.

The layout, in order, on a message-delimited transport where the frame boundary is the WebSocket frame.

| Field | Size | Content |
|---|---|---|
| Tag | 1 byte | The bulk tag |
| Header length | 4 bytes | Big-endian `u32` |
| Header | Header length | The encoded header |
| Payload | The rest of the frame | The compressed payload, untouched |

The header is a MessagePack-encoded enum mirroring `BulkMessage`'s variants with the payload field removed, so it carries the subscription handle and the cursor on a live patch, the handle alone on a snapshot patch, and the client sequence on a mutation patch. On a byte-stream transport `encode_bulk_framed` wraps the same three parts in the existing outer length, so the length-prefixed pair needs the identical split and nothing else.

**Consequences, all of them accepted.** Three decoder sites change, and all three are today the identical two lines that split the tag and call `decode_bulk`. `WebSocketTransport::recv` in `crates/connetto-core/src/transport.rs`, `BrowserSocket::recv` in `crates/connetto-web/src/lib.rs`, and the single `recv` of the `MessageTransport<S: MessageSink>` that serves both the broadcast transport and the port transport in `crates/connetto-web/src/frames.rs`. `decode_bulk` keeps its signature and performs the split internally, so those sites change only if they stop paying for a copy. `BulkMessage` stops being a plain serde round-trip, so the wire round-trip test is rewritten rather than adjusted. The upload path benefits identically, which was not the motivation.

**No browser client makes this more expensive.** None of the decoders inspects the payload. The one browser participant that reads a bulk payload structurally is the relay. `patch_tables` in `crates/connetto-web/src/relay.rs` decompresses each upstream patch once to learn which tables it touches, then re-frames it per tab. That decompression is per upstream patch and independent of frame layout, and the per-tab re-framing currently copies the payload once per tab, so the relay is a second fan-out with the same shape and the same saving available to it.

#### Copies per subscriber per event

| Stage | Today | After the split and the shared payload | After a shared frame |
|---|---|---|---|
| Clone into `MatchedPatch`, `Materializer::dispatch` | 1 | 0, shared handle | 0 |
| MessagePack encode embedding the payload, `encode_bulk` | 1 | 0, the body is not encoded | 0 |
| Concatenate into the tagged frame, `send_bulk` | 1 | 1 | 0, built once per event |
| **Total** | **3** | **1** | **0** |

### Subscription identity

**A data frame carries a server handle derived from the question, not the name the client chose.** The client keeps its own name and the subscribe reply maps it to the handle. This is ElectricSQL's shape handle and Zero's transformation hash expressed in connetto's terms, and it is what makes two clients' frames capable of being identical at all. A client-chosen name (`sub_id` in `crates/connetto-core/src/messages/subscription.rs`, documented as client-chosen and unique per session) guarantees they never are.

**It needs nothing upstream.** `subql`'s `RegisterResult` already returns `predicate_hash` and `created_new_predicate`, and `Materializer`'s `register_request` in `crates/connetto-server/src/materializer.rs` discards both, keeping only the subscription id. The signal is handed over on every registration and dropped one line later.

**What the client gives up. Nothing on the bulk plane.** The client never routes a bulk frame by the name. The `SnapshotPatch` and `LivePatch` arms of `ConnettoConnection::next_event` both apply the patch to the one replica, and the name only rides out as a label on `ClientEvent`. The relay already discards the upstream name, destructuring `ClientEvent::LivePatch { cursor, patchset_zstd, .. }` and choosing each tab's own subscription by table intersection. The one load-bearing use of the name on the receive path is a control frame, `FullResyncRequired`, which drives `clear_subscription_rows`, and control frames are untouched by this design. That function resolves the resyncing subscription and its siblings from the subscription set persisted in the replica, so the name has to match a stored subscription id.

### Frames shared across clients

**One frame per distinct pair of handle and event, cloned per socket.** A live frame's three parts are then all shared. The handle is derived from the question. The cursor is already per event rather than per client. `Materializer::dispatch` stamps every `MatchedPatch` with the same value taken from the event's checkpoint. The payload is already computed once. So the whole frame, tag included, is identical for every allowed subscriber on that handle, and a subscriber the verdict denied simply does not receive it.

**Nothing in this mechanism waits on R5b.** The shape it needs is R5a's and is already in the tree. `may_see` takes one row and every watcher and returns one verdict each, so the partition over subscribers exists today. R5b makes that partition cheap enough for the sharing to pay. For connetto's own policy shape the round-trip count is zero, so the work saved by sharing one frame dominates. No permission-class identifier has to be invented, which the sequencing record expected to be the blocker.

Sharing applies to the allowed subset, and its value is proportional to how often that subset has more than one member.

#### Reaching zero copies

The dependency bump is necessary and not sufficient. `tungstenite` 0.28 changes `Message::Binary` to take `Bytes`, and that version is already in this workspace's lock file through `dioxus-devtools`, so nothing in the ecosystem blocks it. But `Message::Binary` takes one contiguous region, so a per-subscriber header ahead of a shared body still forces a per-subscriber concatenation that copies the body. **Zero copies therefore needs the handle, the shared frame and the transport bump together**, at which point the one frame is built once per event, held as one `Bytes`, and cloned per socket for a refcount bump.

Sending the header and the body as separate WebSocket continuation fragments would avoid the concatenation without the handle. Declined. `tungstenite` does not expose fragmentation through `Message`, and it would put a cross-frame sequencing rule on the wire to save a copy that the handle removes anyway.

### Payload ownership

**The compressed payload is held by shared reference, as `Arc<[u8]>`, with no new dependency.** The copy table above is where the shared payload stops being one copy fewer and starts being the thing that makes a frame shareable at all. `subql`'s `pgoutput_patchset` returns an owned `Vec<u8>`, so wrapping it costs nothing and changes no `subql` signature. The type flows through `MatchedPatch`, the bulk message variants, and the `Transport` trait.

`Arc<[u8]>` is precedent here rather than a new convention. `ClientEvent::LivePatch` in `crates/connetto-client/src/lib.rs` already carries `patchset_zstd: Arc<[u8]>`, for exactly this reason, so a relay can forward without re-encoding.

It does not foreclose the zero-copy send. `bytes::Bytes::from_owner` accepts any `AsRef<[u8]> + Send + 'static` owner and takes ownership without copying, and `Arc<[u8]>` satisfies that bound. So after the transport bump the frame is converted once per event and cloned per socket, and `connetto-core`'s public types never grow a `bytes` dependency.

### The cost

| Change | Where |
|---|---|
| Bulk frame becomes tag, header length, header, body | `codec.rs`, `messages/bulk.rs` in `connetto-core` |
| Header type mirroring the bulk variants without the payload | `messages/bulk.rs` |
| Three decoders keep their shape, `decode_bulk` splits internally | `transport.rs`, and `lib.rs` and `frames.rs` in `connetto-web` |
| Length-prefixed pair takes the same split, wire round-trip test rewritten | `codec.rs`, `connetto-core/tests/wire.rs` |
| Payload as `Arc<[u8]>` through `MatchedPatch`, the bulk variants and `Transport` | `materializer.rs`, `connetto-core` |
| `Transport` gains a send taking an already-framed shared buffer | `traits.rs` in `connetto-core`, every transport impl |
| Server handle derived from `predicate_hash`, returned on the subscribe reply, carried in the header | `materializer.rs`, `session.rs`, `messages` |
| One frame built per handle per event, cloned per socket | `session.rs` |
| `tokio-tungstenite` from 0.24, and the frame handed over as `Bytes` | `connetto-core/Cargo.toml`, `transport.rs` |

Breaking changes to `ControlMessage`, `BulkMessage`, framing or compression require a `PROTOCOL_VERSION` bump.

# Phases

## R101: live-query lifetimes and waking a closed client

**Status.** IN PROGRESS. First of the redesign's phases by the maintainer's priority. Step 0, the device experiment, is done and its findings are decision 2. Step 1, the design, is done and agreed. Step 2, the build, is in progress.

**Blocked on nothing upstream.** The server's durable engine registers a waking query while the stream runs through `pg-walstream`'s `AlignedSnapshot::capture`, merged as `isdaniel/pg-walstream` #142, replacing the stack #136 to #138, and relies on subql's durable engine changes (connetto-rs/subql #207 and #208, #223) and its move to `pg-walstream`'s replication reader (connetto-rs/subql #224). `main` follows all of them through its git pins, and the pins govern only when they retire.

**Changes state.** Client tables, the local declaration store (caller binding, name, typed key, query specification, marker, rendering policy, observed revision and pending operation or retirement intent) and the notification store (notification keys, trusted sender public keys, opaque ownership bindings and replay state). Server tables, a deployment-owned table set holding declarations, verified ownership facts, endpoint bindings and generations, per-instance dirty, notified and acknowledged high-water marks, detector capacity failures, delivery claims and replay checkpoints, and the durable engine's receipt row with its changed-instance and failure tables and a first-receipt flag in connetto's one-row commit table.

### Purpose

An app wants updates while a screen element exists, while it runs, or even when closed, and a closed app must be woken when a query it cares about changes. Bots use the same mechanism in R103.

### Decisions

1. **Three lifetimes per live query.** The first two are Rust and Dioxus scope (a query held by a component, a query held at the app root). The third outlives the process, so it is a named registration the server keeps and evaluates while the client is away, woken per parked query and never per table.
2. **The API comes out of a device experiment**, in a Dioxus app on an iPhone and on the Galaxy M52, swiped away. On iOS a closed app is reached only by an alert notification, rewritten within about 30 seconds by a notification service extension, while background notifications are throttled and dropped for force-quit apps. On Android a data message wakes the app's service for about 10 seconds. The maintainer expects upstream findings, each through the upstream procedure. The reconnect storm the experiment measured, 1,000 apps each missing one change, is addressed by building each catch-up patch once and matching it only against the reconnecting consumer, then sharing one catch-up walk across reconnecting subscriptions.
3. **The iPhone and Android channels belong here.** Web Push here or in a later phase as the experiment shows. The bot's wake URL is R103's.

### Agreed inputs

One query entry point uses the `Element`, `App`, `Kept` and `Waking` markers. Durable declarations have stable names, and `release` ends a durable declaration. `Kept` persists on the client, and `Waking` additionally leaves a registration at the server. The server stores waking registrations in Postgres and restores eligible registrations before replaying the change stream. Notification rendering is chosen per waking declaration, the modes being application code, server-rendered encrypted text and fixed text. A notification key is separate from the biometric-protected replica key, and notification processing does not unlock the replica. `pushups` owns platform registration, token delivery, received-message delivery and background entry points. Connetto owns kept-query authorization, persistence, wake coalescing, server-side sending and payload semantics. The native extension and presentation hooks belong to `pushups`, and Connetto implementation waits for the real API contract rather than supplying parallel native glue.

### The design decisions

1. **Eligibility after login renewal expires.** A login-bound waking registration is eligible only while its login is unrevoked and refreshable. Wake delivery stops at the earlier refresh idle deadline or absolute deadline, a successful refresh slides the idle deadline within the absolute ceiling, and re-enabling delivery after expiry requires a fresh authenticated registration.
2. **Notification scheduling while the app is present.** System wakes are suppressed only while an explicitly foreground client is receiving updates. Background and disconnected clients remain eligible, including a background client whose transport is still open.
3. **The mobile notification rendering boundary.** The server-encrypted iOS mode needs a Rust rendering hook in the notification service extension, and the Android modes need a presentation boundary for the content produced by a data-message handler. Connetto retains encryption, query interpretation, notification keys and server-side sending.
4. **Coalesced alert text.** One device wake combines the changed declarations' fixed or server-rendered text into one alert within provider limits. Every changed declaration name is retained for catch-up, including declarations whose text exceeds the visible alert's budget. The application controls its own `on_wake` output.
5. **Caller coverage.** `Waking` supports anonymous callers, capability-only callers, signed-in callers and signed-in callers holding capabilities. No-login ownership expires with the signed operational resume lease, whose default is 14 days. Capability expiry and current policy remain independent authorization bounds.
6. **Keyed durable instances.** A declaration type supports independently retained keyed instances. `release(Album { id: 42 })` ends that instance, and `release(AssignedToMe)` ends a unit declaration through the same method.
7. **Device-only recipient private keys.** Notification decryption uses device-only recipient private keys with RFC 9180 authenticated HPKE. The server registers each recipient's public encryption key, the notification key remains independent of the replica key, and provider-visible fallback content is non-sensitive.
8. **Delayed release after replacement.** A release targets the observed declaration revision. If another process has replaced that instance before the release reaches the server, the server preserves the replacement and reports a revision conflict, and the client does not retry against the newer revision automatically.
9. **Durable lifetime replacement.** The latest marker defines the durable instance's lifetime. Re-declaring `Waking` as `Kept` retires its server wake registration without releasing the client declaration, and re-declaring `Kept` as `Waking` enables its server registration.
10. **Coalescing duration.** The default per-device coalescing window is one second, configurable by the deployment. The first pending change starts the window, and further writes do not extend its deadline.
11. **Mixed-mode application rendering.** When the replica is readable, the application callback controls the complete combined alert and may keep, replace or suppress it. While the replica is locked, only fixed or server-rendered text is available.
12. **Verified suppression capability.** App-controlled no-alert results require real platform suppression support. On Apple platforms, enabling that result requires verified filtering entitlement approval and SDK suppression support, and missing capability is an explicit error.
13. **Release-time Apple suppression assurance.** Apple suppression requires signed-artifact release checks and real device acceptance. Runtime capability remains explicitly unverified, and the SDK reports `SuppressionRequested` without claiming observed suppression.
14. **Every intervening change survives recovery.** A waking query that changes and returns to its earlier answer during server downtime must still produce a wake. Recovery requires replayable query state or equivalent durable change evidence.
15. **Exact committed-result evidence.** Only actual query-result changes create unread evidence across all requested tiers. Source invalidation may schedule re-evaluation and cannot manufacture unread evidence.

### The server's durable engine

The server hosts one `subql::DurableEngine` beside the live `Materializer`. It admits waking registrations, folds every complete source transaction into them, persists each receipt in the deployment's Postgres before the source is acknowledged, and restores from the stored receipt at boot. Wire declarations, the client API, notification keys and provider sending are later steps. This step exposes a server-side registration call that the protocol step wires.

- `DurableContext.source` names the database system identifier and the slot name. The timeline stays out, because a failover onto a standby keeps every commit position, and the existing `check_before_stream` already verifies that the new timeline's history contains the last ingested commit and reports a gap when it does not. `authority` is a fixed tag naming PostgreSQL row-level security.
- The ingest loop buffers a transaction's row events until its commit item, then calls `prepare_transaction(source, after, at, events)` once with the whole commit.
- The receipt persists in one Postgres transaction that compares and replaces the stored revision and writes the checkpoint, operation, changed instances, failures and source progress. Only then does the ingest loop record the commit and acknowledge the slot. A confirmed rollback retries the same preparation, and an unknown outcome reloads the stored receipt and restores it.
- A duplicate commit at or behind the published boundary answers `Ok(None)` and is acknowledged without a receipt.
- Quota exhaustion records the instance's failure in the same receipt and leaves unrelated instances running.
- Boot restores the engine from the stored receipt before the ingest loop starts and resumes the stream from the receipt's boundary. A receipt that is missing while the first-receipt marker is set fails startup instead of seeding from current answers, and a receipt whose context no longer matches, and a feed that resumed past what it delivered, retire every waking query.

One new member of the deployment-owned table set, checked at startup like the others, holds the single current receipt row, its revision, boundary, checkpoint bytes and last operation. Changed-instance evidence and failures persist in their own tables keyed by instance, which the later steps read for catch-up and wakes.

1. **`DurableContext.authority` is a fixed tag naming PostgreSQL row-level security**. Only a change of authorization mechanism erases every waking query. subql folds the owner's read rule into each instance's filter at admission and refuses a query whose rule does not fold. A policy deploy that leaves an instance's folded rule unchanged keeps it, and one whose new rule refuses the instance retires it with cause `PoliciesChanged`. Restore and every acknowledgement deny an owner whose session is revoked or past its idle or absolute deadline, an anonymous owner's resume lease included, and a denied instance is retired. The default per-instance quota is 1 MiB, a builder setting.
2. **A declaration that no longer authorizes, or no longer fits the catalog, is refused alone at restore.** subql's `DurableEngine::restore` changes to restore every other instance and report the refused ones with their cause, instead of returning the first error. An envelope, context, revision or boundary mismatch and an undecodable or inconsistent record still fail the whole restore, since those mean the stored receipt is wrong. The restored engine leaves the refused instances out and keeps the stored revision, so its next receipt drops them. connetto records each refusal as a retirement in its own storage before the ingest loop starts.
3. **A first boot is told apart from a lost receipt by a marker beside the commit row.** Persisting the first receipt also sets a flag in connetto's existing one-row commit table, in the same transaction. At boot, no receipt and no flag is a first boot that creates the empty engine at the stored commit position, while no receipt with the flag set fails startup.
4. **A feed gap, a stored receipt from another cluster or slot, or a failing `prepare_transaction` retires every waking query and starts a fresh engine.** connetto records each instance in its own instance table as retired with the cause, so the sending step can tell its owner, then creates an empty engine at the resume position and persists its first receipt. Owners register again, the way clients resynchronise after a gap.

**Capturing bootstrap inputs at the published boundary (option 1, taken).** `prepare_register` needs every dependency table's complete rows exactly at the engine's published boundary, and the stream keeps moving while Postgres already holds commits past it. A plain read at the current snapshot would include those commits, and the engine would fold them a second time when the stream delivers them. Option 1 creates a temporary logical slot with `SNAPSHOT 'use'` inside a `REPEATABLE READ` transaction and reads the dependency tables there, and the ingest loop then stops after the last commit below the slot's consistent point, so the boundary matches the snapshot, admits the instance, drops the slot and resumes. It is the only option that keeps writes and runtime registration available. `AlignedSnapshot::capture` and `EventType::commit_lsn` carry it upstream, `capture` takes a plain connection string, runs its blocking setup off the async runtime, resolves each table through the publication's column lists and row filters, and refuses an unpublished table with a `Config` error naming it. It adds a replication-connection requirement to the deployment and a per-registration slot cost.

**Build order.** Each part lands with its tests before the next. Step 1, each source event applied once across retries, is open in the work with its stacked follow-up. Step 2, the storage, is `PgDurableStore` beside `PgOplog`. connetto-schema's layer holds the receipt table, the instance table, the unread evidence table and the failure table, each keyed by the schema major so each change feed keeps its own rows, and the commit table's first-receipt marker column. Then boot, restoring before the ingest loop with first boot, lost receipt, refused instances retired, and context mismatch retiring every instance. Then ingest, buffering each transaction's events beside `EventProgress`, preparing at the commit item, persisting through the store in place of `record_commit`, then acknowledging. Then acknowledge and remove, server-side calls taking the owner's current authority, persisted through the same store. Then registration, the server-side call that admits an instance at the published boundary through the aligned capture, using the in-order keepalive position of subql's `pg-walstream` replication reader.

#### The durable engine, every event against every situation

The boot check runs at every connect of the change feed, after `settle_resume` has settled the commit row and before `ingest` starts. `B` is the stored receipt's boundary, `P` the commit row's position, `L0` the WAL insert position a registration reads before its capture and `C` the capture's consistent point. Retiring an instance marks its instance row retired with the cause and deletes its evidence and failure rows, in the transaction that persists the receipt dropping it.

| Stored state at connect | First connect of the process | Reconnect with an engine in memory |
|---|---|---|
| No receipt, marker unset | first boot, an empty engine at `P`, its receipt persisted with the marker | not reachable, since the engine's first receipt set the marker |
| No receipt, marker set | startup fails naming the lost receipt | the feed stays closed, the reconnect loop reporting it |
| Receipt naming another system identifier, slot or authority | every instance retired with cause `Context`, an empty engine at `P` persisted | same |
| `B` behind `P`, a gap `settle_resume` recorded | every instance retired with cause `FeedGap`, an empty engine at `P` persisted | same, the transaction buffer dropped |
| `B` ahead of `P`, or a receipt that does not decode or is inconsistent | startup fails naming the receipt | the feed stays closed |
| `B` equals `P`, stored revision equals the engine's | restore | engine kept, only the revision read |
| `B` equals `P`, stored revision differs from the engine's, receipts a timeline switch lost | restore | restore, replacing the engine |

| Restore event | Outcome |
|---|---|
| An instance authorizes and its operator verifies | restored |
| Authorization denied | retired with cause `Denied` before `ingest` starts |
| The operator no longer verifies, a changed read rule or catalog | retired before `ingest` starts, with cause `PoliciesChanged` when it reads a table whose RLS policies were edited and `Operator` otherwise |
| Authorization cannot answer | the connect fails, failing the build on the first connect and retried by the reconnect loop after it |
| A store read or write fails | the connect fails the same way |

| Ingest event | Between transactions | Inside a transaction | Retrying a receipt | Registration capturing, `C` unknown | Registration admitting, `C` known |
|---|---|---|---|---|---|
| Row event of a served table, including `TRUNCATE` | dispatched live as today, then starts the buffer | dispatched live, then appended to the buffer | not reachable, no item is pulled | as between or inside | as between or inside |
| Row event of a refused table | skipped live and durable, its dependents retired at the refusal | same | not reachable | same | same |
| Live dispatch pauses on authorization or reads | the event is held as today, the buffer untouched until it dispatches | same | not reachable | same | same |
| Drift refuses a table | refused live as today, then each instance depending on it retired with cause `TableRefused` through a `prepare_remove` receipt | same, the buffer kept | not reachable | same, the registration failing when it depends on the table | same |
| Drift changes the rules | followed live as today, then the tables the new rules read captured at a consistent point, the engine rewound to it under the new rules, its unread evidence kept, and each instance the new rules refuse retired with cause `PoliciesChanged` | same, the buffer kept | not reachable | same, the running registration capturing again under the new rule | same |
| Commit past `B` | `prepare_transaction` with the empty buffer, receipt and commit row persisted in one transaction, then `settle_commit`, the acknowledgement, the resume point and `ingested_commits` | same with the buffer, which is cleared after | not reachable | a commit below `L0` as between, one at or past `L0` held until `C` is known | a commit below `C` as between, one at or past `C` waits for the admission at `B`, then folds |
| Commit at or behind `B` | acknowledged without a receipt | same, the buffer cleared | not reachable | same | same |
| `prepare_transaction` fails | every instance retired with cause `Engine`, an empty engine at `B` persisted, then the commit folds into it | same | not reachable | same, the registration failing | same, the registration failing |
| An instance exhausts its quota | its failure persisted in the commit's receipt and failure table, the other instances advancing | same | not reachable | same | same |
| Receipt transaction rolls back | not reachable | not reachable | the same preparation retried on the read backoff under `DeliveryPaused` with `DatabaseUnreachable` | the held commit waits behind the retry | same |
| Receipt outcome unknown | not reachable | not reachable | stored revision read, published without a write when it is the prepared revision, retried when it is the expected one, a conflict otherwise | same | same |
| Revision conflict | not reachable | not reachable | the preparation dropped, the stored receipt restored through the boot tables, the commit prepared again | same, the registration failing | same, the registration failing |
| Acknowledgement or stream error, reconnect | the boot check runs | the buffer kept while the resume point names its last event, dropped otherwise | the preparation dropped, the redelivered commit prepared again from the kept buffer | the hold kept, the registration failing when the boot check replaced the engine | same |
| Acknowledge call | `prepare_acknowledge` with a fresh authorization, its receipt updating or deleting the evidence row, a denial answered with nothing persisted | waits for the commit's receipt | waits for the retry | as between | as between |
| Remove call | `prepare_remove`, the instance retired with cause `Released` | waits for the commit's receipt | waits for the retry | as between | as between |
| Register call | authorized, `L0` read, the hold armed, `AlignedSnapshot::capture` read into `ReplayTable`s, `C` set | same | same, the hold arming after the retry | waits for the running registration | waits for the running registration |
| Capture or admission fails, including over quota or an unsupported query | not reachable | not reachable | not reachable | the hold released, the caller told, nothing persisted | same |
| Every commit below `C` delivered and the feed idle | not reachable | not reachable | not reachable | not reachable | admitted at `B` once the reader's keepalive position reaches `C`, its `Register` receipt persisting the instance row |
| Shutdown | nothing held | the buffer dropped, the slot redelivering the transaction at restart | the preparation dropped, the same | the registration failing | same |

**Registration mechanics.** The register call takes the owner and a built durable `SubscriptionRequest`, which the protocol step builds from the caller's session. It asks `DurableEngine::dependencies` (subql #384) for the tables to capture, refusing an unsupported request before any slot is taken, and draws the instance id as one past every id the log stored. A hold does not stop the reader: the ingest loop keeps reading and dispatching live, and queues each commit at or past `L0` with its events, unfolded and unacknowledged, so the walsender keeps getting its replies. Once `C` is known the queued commits below `C` fold, a queued commit at or past `C` proves every earlier one delivered and admits the instance at `B` before it folds, and with none queued the loop reads through `DriftGuard::next_item_before(C)` until it answers `None`. A loop blocked in `next_item` on an idle feed is woken by racing the read against the registration's signal, which `DriftGuard` and pg-walstream's reader support by design. The capture runs through `capture_aligned` forwarded by subql, which checks that its side connection reaches the feed's cluster and timeline. A capture deadline, a builder setting defaulting to 30 seconds, fails the registration and folds the queue, and pg-walstream cancels the abandoned capture's own side walsender. The deadline counts from the call and covers the wait for a registration in flight, the capture and the admission, and the caller waits ten seconds past it for an admission already under way, answering an unknown outcome after. The loop starts the capture, since only the source can, and a queued commit is held whole, its commit row, writers' settle, acknowledgement and broadcast together, with the resume point past it so a reconnect does not redeliver it. The host counts the engines it publishes, and an admission prepared for an engine a settle, restore or replacement since replaced is refused as superseded.

### The client API

1. **A declaration is the app's own type.** The app writes a struct whose fields are the key and implements a connetto trait giving its stable name and its query. `release` takes the same value, so `release(Album { id: 42 })` ends that instance and `release(AssignedToMe)` ends a unit declaration.
2. **One entry point replaces the `watch` functions.** Every query, an element's included, goes through the trait and a marker. `watch`, `watch_value`, `watch_rows` and `watch_groups` go, and their callers in the demos and in both `use_live` hooks move to the entry point in the same change.
3. **`Element` and `App` bind to Leptos first.** `Element` ends with the Leptos owner that declared it and `App` with the root. `connetto-dioxus` gets the same hooks where the shared code allows.
4. **Stored declarations reopen at startup.** The client resubscribes every stored `Kept` and `Waking` declaration before app code runs, and app code gets a handle by declaring the same struct again.
5. **A retirement after a fresh server engine is redeclared by the client.** For `Context`, `FeedGap` and `Engine` the client declares the same struct again by itself. For `PoliciesChanged`, `Operator`, `Denied` and `TableRefused` the declaration stays `Kept` and the handle reports the cause to the app.
6. **The client acknowledges.** Once a reopened declaration's handle holds the new answer, the client acknowledges through the boundary that answer reflects, with no app call.
7. **Declarations stay with their caller.** When another caller signs in on the device, or the caller signs out, the client stops the previous caller's declarations and keeps them in the store under that caller, reopening them when the caller signs in again. Their server registrations expire with the old login.
8. **`pin`, `unpin` and `pins` fold into `Kept`.** A pin is a `Kept` declaration of a raw SQL `LiveSpec`, so the three methods go and their callers move to `Kept` and `release`. Pins a replica already stores end at the upgrade. `pin_content` is a file-content pin and stays.
9. **A browser tab declares through its worker.** The worker stores a tab's `Kept` and `Waking` declarations in its replica and sends them, and the first slice includes this route.
10. **An anonymous caller gets an explicit error for `Kept` and `Waking`** until anonymous ownership through the resume lease of design decision 5 lands as its own slice, with a persistent anonymous replica and the server's lease.

**First slice.** The client API without push, including the browser tab's route through its worker. The trait, the four markers with their Leptos hooks, the local declaration store, reopening at startup, retirement handling, acknowledgement and release land together, proved against real Postgres and a real client. The walk declares a `Waking` struct, disconnects, changes relevant rows, reconnects, sees the declaration listed as changed, catches up and acknowledges, then releases it and sees a later relevant change leave it out. Notification keys and `on_wake` are later slices.

#### The client API surface

- `ConnettoClient::live(spec, lifetime)` and `LiveSource::subscribe(spec, lifetime)` are the entry point, where `spec` is a `LiveSpec` value and `lifetime` is `Lifetime::Element`, `Lifetime::App`, `Lifetime::Kept` or `Lifetime::Waking(DurableAlert)`. `Element` ends after its last handle drops and the client's grace runs out. `App` holds its subscription until the client stops. A `Kept` or `Waking` handle's drop leaves the declaration standing.
- `release(spec)` ends a stored declaration, and `declarations()` lists the stored ones by name and key.
- `LiveHandle::retirement()` answers the retirement cause or refusal a stored declaration holds, and `changed()` resolves when it changes. `Element` and `App` handles always answer none.
- `insert_live(values, spec_of_row, lifetime)` inserts a row and then declares the `LiveSpec` naming it, the pending-write guard sparing the row in between, returning the row and its handle, and replaces `insert_pinned`. The runtime-checked query shapes the removed verbs served are the `Boxed`, `Scalar`, `Groups` and `Rows` wrappers a spec returns.
- `watch`, `watch_with_grace`, `watch_fn`, `watch_fn_with_grace`, `watch_value`, `watch_rows`, `watch_groups`, `pin`, `unpin`, `pins` and `insert_pinned` go, and `Watchable::live` stops being a public verb. Every query shape they served is a `LiveSpec` query, so the tests that call them gain named specs.
- The Leptos, Dioxus and Yew `use_live(source, spec, lifetime)` hooks pass the lifetime through, and `UseLive` gains a `retirement` signal beside `value` and `error`. The Tauri page sends the lifetime over `invoke`, and the plugin gains `release`.
- `Waking` needs a query that is one server subscription, so a query reading a device-private table fails with an error. `Kept` and `Waking` fail with an error for an anonymous caller.

#### The client's declarations, every event against every situation

A stored declaration is a row of `_connetto_declaration` in the caller's replica, keyed by the spec's `NAME` and its serialized value, holding the marker, the alert, the query, the instance the server last answered, the operation the server is still owed and the cause the handle reports. The replica is per caller, so another caller's sign-in opens another replica and its declarations, and the previous caller's rows wait in its own replica. `_connetto_declaration_hold` links a declaration to the wire subscriptions it holds, replacing the `pin_name` column, so a stored declaration's rows stay covered, its subscriptions are sent again at every attach and none of them expires while it stands. `Element` and `App` are never stored. A `Kept` row sees only the app's declare and release, process start and the caller's replica, and the table below is a `Waking` row's.

The situations are Owed (a declaration is owed, with no live instance stored), Sent (a declaration, release or move to `Kept` is on the wire under its request id, bounded by the share-key wait), Live (an instance is stored and nothing is owed), End owed (a release or a move to `Kept` is owed for the stored instance), and Held (the row is `Kept` with a cause from a retirement or a refusal, and nothing is owed). Sent is in memory only, so a process start or a disconnect turns it back into the operation it carried, still owed.

| Event | Owed | Sent | Live | End owed | Held |
|---|---|---|---|---|---|
| The app declares it `Waking` with the same query and alert | the handle, nothing sent | the handle | the handle | the owed end dropped, Live | the handle with the cause, nothing sent |
| The app declares it `Waking` with another query or alert | the row updated, still owed | the row updated, the declaration owed again once the answer lands | the row updated, a declaration owed naming the stored instance as observed | the owed end replaced by the declaration | the cause cleared, the declaration owed |
| The app declares it `Kept` | the row `Kept`, nothing owed | the row `Kept`, a move to `Kept` owed if the answer declares | a move to `Kept` owed | a release becomes a move to `Kept` | the cause cleared |
| The app releases it | the row and its holds deleted | its handles ended, a release owed once the answer lands | its handles ended, a release owed | a move to `Kept` becomes a release | the row and its holds deleted |
| Attach to a server hosting the durable engine | the declaration sent, observed none | not reachable | listed with the other Live rows | the end sent | an `Unhosted` refusal cleared and its declaration sent, any other cause kept |
| Attach to a server hosting none | the handle answers `Unhosted`, still owed | not reachable | the handle answers `Unhosted` | still owed | kept |
| Disconnect | nothing | the carried operation owed again | nothing | nothing | nothing |
| `Declared { instance }` | not reachable | the instance stored, any cause cleared, Live, or the next owed operation sent | not reachable | not reachable | not reachable |
| `Ended` | not reachable | a release deletes the row and its holds, a move to `Kept` leaves a `Kept` row | not reachable | not reachable | not reachable |
| `Conflict { current }` | not reachable | as `Ended`, with `current` left standing at the server, `ClientEvent::DurableConflict` raised and no retry (design decision 8) | not reachable | not reachable | not reachable |
| `Refused(refusal)` | not reachable | a declaration Held with the refusal, a release or a move to `Kept` owed again at the next attach | not reachable | not reachable | not reachable |
| `RateLimited { retry_after_ms }` | not reachable | owed again, sent once the wait passes on the monotonic clock | not reachable | not reachable | not reachable |
| `Unsettled` | not reachable | owed again, sent at the next attach | not reachable | not reachable | not reachable |
| The answer's wait passes | not reachable | the connection dropped, as for a share-key replacement, so the reattach settles it | not reachable | not reachable | not reachable |
| Listed `Live { unread: None }` | not reachable | not reachable | the instance stored | not reachable | not reachable |
| Listed `Live { unread: Some(boundary) }` | not reachable | not reachable | the instance stored, the boundary held in memory | not reachable | not reachable |
| Listed `Retired(Context or FeedGap or Engine)` | not reachable | not reachable | the instance cleared, the declaration owed and sent (decision 5) | not reachable | not reachable |
| Listed `Retired` with any other cause | not reachable | not reachable | Held with the cause | not reachable | not reachable |
| Listed `Unknown` | not reachable | not reachable | the instance cleared, the declaration owed and sent | not reachable | not reachable |
| `DurableRetired` for the stored instance | not reachable | the answer settles it | as the listed retirement of that cause | a release deletes the row, a move to `Kept` leaves a `Kept` row | not reachable |
| The first coverage published after the list answer | nothing | nothing | `DurableAcknowledge` through the held boundary sent, the boundary dropped | nothing | nothing |
| Process start | the subscriptions sent again at the first attach | not reachable | the same | the same | the same |

An identical declaration keeps a Held cause, so an app that declares the same struct at every start sees the cause and sends nothing, and a changed query or alert, or a release followed by a declaration, declares again. The acknowledgement waits for the client's next published coverage, the moment every subscription sent at the attach has its snapshot in the replica, so the declaration's rows hold the answer the boundary reflects whether or not the app holds a handle yet.

#### A browser tab's declarations, every event against every situation

A browser tab's declare and release are tab requests to its hub, bounded like the share-key change, which the worker applies to its own rows and answers once stored. The worker holds a tab's declaration with a subscription of its own, `declared-{id}`, so a release ends that subscription at once, as the native release does. A declaration's name and key are the application's data, so the hub states them to a tab only while the gate is open, the way it states the worker's unsynced work, and states the whole set again when the gate opens. A tab keeps the list it last heard while locked, as its handles keep their last answer.

The situations are the tab's, as the hub sees it. Handshaking (connected, no ack yet), Open (handshaken, the gate unlocked), and Locked (handshaken, the gate `Locked` or `UnlockDismissed`).

| Event | Handshaking | Open | Locked |
|---|---|---|---|
| The tab's handshake is acked | a `TabDeclaration` for every standing declaration with its cause when the gate is open, nothing about declarations when it is not | not reachable | not reachable |
| The worker states a declaration's cause | nothing, the handshake states it | `TabDeclaration` | nothing, the unlock states it |
| The worker raises `DeclarationConflict` | nothing | `TabDeclarationConflict` | held by the hub until the unlock |
| The gate locks | nothing | Locked, nothing sent | not reachable |
| The gate unlocks | nothing | not reachable | a `TabDeclaration` for every standing declaration, then each held `TabDeclarationConflict`, the held conflicts dropped |
| `TabDeclare` or `TabRelease` | not reachable, answered only after the ack | applied by the worker and answered, the cause reaching every tab as above | answered `Locked`, nothing written |
| The worker stores a tab's release | its `declared-{id}` subscription unsubscribed at once, or ended while offline, its rows evictable once nothing else holds them | same | not reachable |
| The tab goes | nothing | nothing | nothing |

A tab receiving `TabDeclaration` adds or updates one entry, or drops it on `Released`, and raises `ClientEvent::Declaration`. Only a release removes a declaration, and the locked gate answers every release `Locked`, so a tab's list never holds one the unlock leaves unstated. `TabDeclarationConflict` raises `ClientEvent::DeclarationConflict` on the tab, which does not retry (design decision 8).

### Steps

1. Done, the design, agreed as the decisions and inputs above.
2. In progress, the build, each source event applied once across retries first, then the server's durable engine, then the wire declarations, the client API, the notification keys and provider sending.

### Done when

The acceptance below passes against real Postgres and a real client. Use real Postgres and a real connetto client with a controlled provider endpoint. Register one waking declaration, disconnect, restart the server, change relevant rows, observe one coalesced wake, reconnect and catch up, release the declaration, and prove a later relevant change produces no wake. The decision 1 contract is exercised with a controlled clock. No production mock or placeholder sender is part of this deliverable.

The decision 14 recovery proof repeats the walk for row, scalar and grouped answers with an insertion and compensating deletion while the server is stopped. The final answer equals its earlier value, and the instance still appears in one coalesced wake and the durable unread set. The exact detector requires a tied-minimum regression. Deleting one of two equal minima leaves the scalar instance clean. A companion query that selects item identity observes the actual row removal and becomes unread.

The required boundaries include a change during an in-flight send, an uncertain provider result, token and recipient-key rotation, stale release after replacement, permission withdrawal, foreground progress loss, login idle and hard deadlines, capability expiry, caller change and policy movement during downtime. A pruned-oplog full resync clears only its proved applied boundary.

The ingest proof injects computed-read, authorization, oplog, dirty-write, checkpoint and source-ack failures independently. Healthy fold results and successful sibling reads survive, each source event applies once per engine lifetime, and every process restart resumes from a complete durable boundary. No passing compiler model substitutes for these runtime checks.

The capacity proof exhausts one running query's total detector-state quota while another query continues. It checks the durable failure and last valid boundary, absence of false changed-answer evidence, preservation of prior unread evidence and source-progress blocking when failure-record persistence fails.

iPhone background execution, extension limits, notification presentation and locked-device key access pass the device acceptance the design names.

---

## R99: bot login and lifetime

**Status.** NOT STARTED. Built after R101 by the maintainer's priority.

**Blocked on R118 slice 8**, which makes connetto-schema the bot registry and the registration contract R99's login reads, and on R108's `delegated` kind for decision 9.

**Changes state.** Client tables, none. Server tables, the audit contract's `connetto_auth_op` enum gains `BotRegistered`, `BotListRegistered`, `BotKeyRotated`, `BotRemoved` and `BotLoginRefused` (decision 6), the registry cache answering the handshake from memory. Wire messages, the bot's login answer to `Challenge`, its bot id, the installation or none and its signature (decision 1), and the "awaiting acceptance" refusal and close reason (decision 2). Archive format, none.

### Purpose

A registered bot connects, for one installation or as itself, proves its key, and lives under the state table below. A bot proves itself at connect, SSH style, and never goes through a provider.

### Decisions

1. **Key login at connect.** On a new connection the server sends a fresh random challenge, and the bot answers with its bot id, the installation it connects for or none, and its signature over the challenge with its registered key. The server verifies against the bot's registered public key from the registry cache, which it seeds at boot and keeps current from the change log, so the handshake reads no table. A challenge lives only on its own connection and no state is shared between server processes, so a signature cannot be replayed. No route, no access token, no session id, no replay memory.
2. **An installation connection binds `app.user_id` to the installation id** and the cap setting to its effective list. The effective list is the installation's accepted version plus the optional entries its admin accepted. When the bot registers a later version whose required entries grew past what an installation accepted, that installation's logins are refused with a distinct "awaiting acceptance" reason and its open connection closes with them. A list that only adds optional entries or narrows does not, and a narrowing applies at once, by the cache updating the setting on the next statement and closing the subscriptions over a table that left the list.
3. **One connection per installation**, a newer one evicting the older, as the one-connection-per-handle rule of chapter 12 does for sessions, so a reactor that must run once runs once. Different installations of one bot may run in different processes.
4. **Removal, a ban on the bot or on one installation, a deleted bot and a key rotation close the affected connections at once.** Deleting an installation closes its connection with `SessionRevoked`, a ban of the bot or of one installation id refuses the logins it names and closes the connections, and deleting the bot refuses everything and closes its connections. A key rotation registers the new key through a fresh one-time code and stops the old one at once, so the connections the old key held close and re-login under the new key. A woken bot costs one signature per wake and catches up from its cursor, kept per installation. R19's throttle counts failed logins per bot id after the signature verifies and per connection before it.
5. **Metering.** An installation connection bills the owner it serves (`owner:<id>`), a bot-level connection the bot's owner. The bot identity holds no bucket. A delegated connection (decision 9) charges its user's own bucket, and all of a user's agents together draw at most a share of it, 50 percent unless the user sets another in a per-user setting in connetto-schema's core, so the user's own devices always keep the rest. A consent may carry its own percentage, dividing that share among apps.
6. **Audit.** `BotRegistered`, `BotListRegistered`, `BotKeyRotated`, `BotRemoved` and `BotLoginRefused`. Successful logins are not audited, since a woken bot logs in on every wake. Adding and accepting are the installation row's own changes.
7. **A key login's principal says so.** The principal a key login yields is marked as holding no stored session, so the content ticket mint names no session for it and the file server never asks the auth store about a session it never held, as [18-file-handling.md](../docs/architecture/18-file-handling.md#the-wire-tickets-and-the-mint) states for every ticket minted with no login.
8. **On connetto-schema the installation is its own caller.** connetto-schema's core holds the registry (R118). An installation connection binds `app.user_id` to the installation id under the `bot_installation` kind and reaches only the roles granted to that installation, capped by its list. An installation belongs to one organization, the owner it serves in decision 5, and reaches a team through a grant, so the membership rows of the table below are the installation's grants.
9. **An agent acts for a user through its key and a consent row.** The signed-in user writes a consent row in connetto-schema's core naming an installation, with an optional expiry. The agent logs in with its own key naming the installation and the user, and while a live consent row exists connetto binds `app.user_id` to the user, `app.installation_id` to the installation and `app.bot_list` to the installation's effective list, under the `delegated` kind (R108 decision 1). The connection reaches only what the user reaches, within the organizations and maximum roles of `installation_permissions` and the tables and verbs of the list, and the installation's own grants never add to it, GitHub's user-to-server rule. Expiry, deletion of the row, the user's ban or departure from the organization, and the installation's removal close it at once with `SessionRevoked`. Rejected: connetto as an OAuth 2.1 authorization server issuing key-bound tokens, since a tool that only knows OAuth still needs connetto's wire protocol to sync, and a required expiry under a deployment ceiling.

### Lifetime, every event against every situation

| Event | No connection | Installation connection open | Bot-level connection open | Delegated connection open |
|---|---|---|---|---|
| Admin adds the bot | next login for it succeeds | n/a | the bot's live query on its installations shows the new row | n/a |
| Admin removes it (deletes installation and membership) | login refused, unknown installation | closed with `SessionRevoked` | the row leaves its live query | closed with `SessionRevoked` |
| Bot registers a new list | logins refused if required entries grew and not accepted | closed with "awaiting acceptance" in that case, else continues | the request shows as pending | as the installation connection |
| Admin accepts the new list | logins succeed under the new list | n/a (was closed) | the acceptance shows | n/a (was closed) |
| Rotation code registers a new key | old key refused | closed, re-login with the new key | closed, re-login with the new key | closed, re-login with the new key |
| Operator bans the bot | every login refused | every connection closed | closed | closed |
| Operator bans one installation id | that installation's logins refused | closed | unaffected | closed |
| Owner of the bot deletes it | everything refused | every connection closed | closed | closed |
| Membership row deleted, installation row kept | login succeeds and sees nothing | rows leave through R7 | unaffected | unaffected |
| User writes a consent | that user's delegated logins succeed | unaffected | unaffected | n/a |
| Consent deleted or expired | that user's delegated logins refused | unaffected | unaffected | closed with `SessionRevoked` |
| User banned or leaves the organization | that user's delegated logins refused | unaffected | unaffected | closed with `SessionRevoked` |
| User's own grants or memberships change | nothing | unaffected | unaffected | rows arrive or leave through R7 |
| Store unreachable | logins refused, the bot retries | continues, closures queue under `DeliveryPaused` | same | same |

### Proof

Every row of the table above against a real server. A replayed signature on a second connection is refused, a newer connection evicts the older, installation traffic lands on its owner's bucket and never on the bot's, and the cache answers the handshake with the database's registry tables locked.

### Done when

A bot logs in for any of its installations and as itself, and every event of the state table has its tested outcome.

---

## R103: the bot runtime and template

**Status.** NOT STARTED. R93 is absorbed here, its two decisions carried over as amended, and R71's headless custody, which it needed, is built.

**Blocked on R99 and R101**, R91 having merged.

**Changes state.** Client tables, one encrypted file replica per installation, named from the installation id, with each reactor's previous answer stored beside it (decisions 2 and 3). Server tables, the wake URL on `connetto_bots`, which R91 left empty for this phase. Wire messages, the server's public key on the registration answer, which the bot pins to verify wake notes (decision 4), the notes themselves arriving over HTTP. Archive format, none.

### Purpose

Writing a bot is implementing one trait and some reactors, and the `connetto-bot` crate runs it for every installation, connected or woken. A bot is a program with no screen that holds a query, is told when it changed and writes values back. It runs on the same `ConnettoClient`, the same live handles and the same `with_conn` write path as a screen, and the pieces it needs live in a crate UI apps never compile.

### Decisions

1. **A `connetto-bot` crate on top of `connetto-client`** with the bot trait (name and list, by hand until synql generates it), the `register --code` entry point reading the operator's key file, the installation loop, reactors and the wake receiver. The wake receiver's web server stays out of the client.
2. **One encrypted file replica per installation**, named from the installation id and wiped on removal (R93's decisions as amended), opened for every woken bot and for any bot declaring device-local tables, in memory for a connected bot without them.
3. **Reactors are parked queries per installation.** The runtime persists each one's previous answer beside the replica and passes the diff and the current answer, exact across restarts and wakes, at least once. A run that fails is retried with the same diff, so a reactor's writes tolerate a repeat.
4. **Two running modes**, connected or woken, with the same reactors. The wake URL receives server-signed notes naming an installation and a parked query, never data, verified against the server key pinned at registration. The server coalesces per installation and retries with backoff, and a note that never arrives costs nothing, since the bot catches up whenever it next connects.

### Design

**The bot trait.** `name` and `list()`, each entry a table, its verbs and whether it is optional, written by hand until synql's macro generates it. The list is what registration sends.

**Registration and key.** The bot binary carries a `register --code <code>` entry point that reads the operator's Ed25519 key file, sends key and list (R91), and is the same path for a new list or a rotated key. The key never leaves the host. The server's public key, returned at registration, is pinned to verify wake notes.

**The installation loop.** A bot-level connection follows the bot's installations (R91 point 2). Each installation gets its own connection and its own replica, the file replica of R93 named from the installation id, and removal wipes that replica. A bot runs connected, holding every installation's connection, or woken, connecting per installation only when a wake note or a restart asks for it. An installation refused for "awaiting acceptance" (R99) is parked and retried when the bot-level connection shows the acceptance.

**Reactors.** A reactor names a query and is registered as a third-tier, parked query of R101 for each installation, so a woken bot is called back when its answer changes. Each run gets the persisted diff and the current answer and writes through the installation's client, with `insert_awaited` to wait for the server's verdict on its own write.

**The wake receiver.** An HTTP endpoint the operator exposes, verifying each note against the pinned server key, coalescing, and scheduling that installation's run.

**Testing and template.** The `testing` module gives the corner cases as named stages (a list change awaiting acceptance, removal mid-run, a restart between two runs, a wake for a removed installation, a repeated run after a failure, a refusal outside the list). `examples/bot-template` ships the scripted, semantics, property and bench targets and `mutants.toml`, copied rather than read, so a second bot written from it needs no change to `connetto-bot`.

### Proof

Two installations never see each other's rows on disk or in memory, a restart between two changes yields the exact diff, a wake reconnects only the named installation, a failed run repeats with the same diff, removal wipes the replica. The template's scripted, semantics, property and bench targets pass.

### Done when

A second bot written from the template by someone other than the author needs no change to `connetto-bot`.

---

## R104: the bot screens and template bots

**Status.** NOT STARTED.

**Blocked on R103, R118 slice 8 and R80 slice 3**, the bot runtime, the registry on connetto-schema and the demo's deployment on connetto-schema.

**Changes state.** Client tables, none of connetto's. Server tables, none of connetto's, the demo deployment on connetto-schema since R80 slice 3. Wire messages, none. Archive format, none.

### Purpose and decisions

The bot model end to end, so a reader sees a bot registered, installed, held to its list, changed, accepted and removed. The screens join the shared Leptos front end as one tab, in the Tauri demo and its browser build, and Dioxus and Yew follow only where the shared `View` lets them (demo UI decision B11). An organization admin creates an app with its registration code, browses the organization's apps with their lists, installs an app in the organization and grants the installation a role on a team or on the organization, confirms on a consent screen naming each table and verb with a toggle per optional table, and sees the installed apps with a pending "requested different access" to accept and removal. All live queries and the one install transaction. A bot is installed in an organization and reaches a team through a grant, the same `grants` row a person gets, with its list capping tables and verbs (R99 decision 8). Two bots from the template, under `examples/`, the importer installed in lab A and granted on team T with `orders` insert and update and `photos` read and insert, running connected, importing a folder into orders with their pictures' bytes, and the totaliser granted on lab A with `order_lines` read and `orders` read and update, running woken, writing each order's total quantity whenever its lines change. Between them both running modes and both scopes are exercised.

The scenario is scripted on the browser build, register both with codes, install both in lab A, grant the importer on team T and the totaliser on lab A, import, watch totals follow, register importer v2 asking for an optional `customers` read and see it keep working, register a v2 asking for a new required table and see the installation paused until lab A's admin accepts, uninstall the importer and see its replica wiped, and a hand-written raw query by the importer on an unlisted table refused.

### Done when

One scripted scenario on the browser build passes, register, install and grant, import, totals follow, an optional-table list pauses nobody, a required-table list pauses the installation until accepted, uninstalling wipes the replica, and a raw query on an unlisted table is refused.
---

## R74: device identity, enrolment, and certificates

**Status.** IN PROGRESS. Steps 1 through 9 are done, with proofs 1, 2 and 7 and proof 6's event half built, and the desktop demo enrolling under the CA its stack mints (decision 30), proven on the CI-shaped emulator, a Galaxy A35 and an iOS simulator. Step 4's attestation verification is built on the server, with the status list and the accepted levels, on Android with the key carrying the fixed challenge and sending its chain under decision 10's OID, and on the Apple client through `connetto-app-attest` (decision 35). What remains is proof 5's `unproven` run on Windows, which rides R76's slice 9d.

**Blocked on nothing.** This phase adds a third secret beside the two stores R94 decision 15 injects by setter, an application-requested certificate lifetime, and an enrolment run after sign-in inside the connection sequence R94 step 3 moves into `connect()`. R94 decisions 11 and 15 make `ClientConfig` and `ConnettoConnection::connect` internal, so the device key's store, its protection report under R94 decision 13, the lifetime setting and the enrolment are built once, on the builders. R96 does not gate it, because the server half (the issuer key checked at startup, its chain and the lifetime ceiling) is server settings types with R37 setters, which R96's builder gathers. Two edges left unblocking. R71, on Linux the device key shares the replica key's custody, which R71 made survive a reboot, so the device key uses R71's stores and needs nothing of its own. R72, certificate validity is the one wall-clock check a peer cannot correct against a server, so step 7 below states the clock rule itself and R72's inventory cites it.

**Changes state.** Client tables, the `_connetto_device_certificate` and `_connetto_revocation_list` tables in the enrolment store. Server tables, connetto-schema core's `device_enrolments`, `device_enrolment_scopes`, `device_certificates`, `device_certificate_numbers` and `revoked_device_certificates`. Wire messages, the enrolment exchange, `EnrolRequest`, `EnrolGrant`, `RevokeDeviceRequest`, `DeviceRevokedAck` and `EnrolRefused`, the `RevocationUpdate` broadcast, and `DevicesRequest` with its `DevicesList` answer. Archive format, none, the archive holding no enrolment state.

### Purpose

Nothing today lets two devices authenticate each other offline, since clients hold only server-signed credentials. This phase gives a native device a durable identity the server vouches for, a P-256 key created inside the device's security chip and an X.509 certificate the deployment's issuer signs binding that key to the account, plus the signed lost-device notices peers carry to one another.

### Decisions, taken with the maintainer

1. **Lost-device notices travel between peers, and expiry bounds the rest.** The deployment signs notices that devices hand to one another when they meet, so a peer rejects a reported device once any notice reaches it. A group no notice reaches trusts the certificate until it expires.
2. **The root key stays offline, and a replaceable issuer lives on the server.** The online issuer signs certificates and notices, and the offline root signs issuers.
3. **The application is built with the expected deployment root.** A device checks the chain it receives against the root or roots it was built with, and never adopts a root it is handed (RFC 7030 section 4.1.1 contrasts the two).
4. **The server ceiling defaults to 30 days, a certificate lasts 24 hours unless the application asks otherwise, and a connected client can ask again.** The ceiling is server configuration. The application requests a lifetime per case at connect and can request a new certificate with another lifetime while connected.
5. **Validity allows five minutes of clock difference at both ends.**
6. **The device key lives in the security chip.** It is a P-256 key the Secure Enclave, Android Keystore or Windows TPM creates and never releases, and a locked software P-256 key in R71's stores on Linux. P-256 is the one curve all three chips hold. How it signs writes is decision 12.
7. **Chip attestation is verified where a device offers it and recorded in its certificate.** Each deployment decides whether peers or the server refuse unproven devices.
8. **The lost-device list shows each key with its enrolment times, and the application keeps what makes a device recognisable.** connetto keeps only what it needs to work. A name, a model or a location belongs in an application table keyed to the device key.
9. **The deployment is named by a UUID `connetto-ca` generates into the root.** Creating a root mints a random UUID, as SPIFFE advises for trust domain names made without operator input, and writes it as the root's subject common name. A rolled-over root carries the same UUID, so device identities survive a rollover. Server and client read it from the root they already hold, so no setting names it.
10. **connetto's OIDs live under its own IANA Private Enterprise Number.** The attestation extension is `1.3.6.1.4.1.<number>.1`, and any later connetto OID takes the next arc, the way Android places its key attestation extension under Google's number 11129 and Apple places App Attest's under its own arc. The maintainer registers the number, free of charge, and only the attestation step waits for it. IANA assigned connetto the number 67105, so the extension is `1.3.6.1.4.1.67105.1`.
11. **The device key signs once the device has been unlocked since its last restart.** It is created with Apple's after-first-unlock accessibility, which Apple recommends for items background work needs, with no Android unlocked-device requirement and no Windows prompt, so peer exchange and courier keep working with the screen locked. The app exchanges data only once the R51 or R52 prompt has opened its replica in that launch, so the key adds no access the prompt has not granted.
12. **Queued writes form a hash chain whose newest entry the chip signs at each hand-off to a peer.** Each pending entry carries the hash of the entry before it in its writer's queue, as Scuttlebutt feeds link each message to the previous one, and the chip signs only the newest entry each time the queue is handed to a peer. A receiver checks the chain back to its last verified entry, and a courier forwards only a range ending at a signed entry. A connection to the server proves its device writer once, by the chip's signature over the handshake challenge in `BindDevice`, and the server attributes every write on that connection to the key, so no newest-entry signature travels to the server, the once-per-channel proof of possession RFC 8705 gives a certificate-bound token.
13. **Attestation has three levels, set once at enrolment.** `chip-proven` means Android attested the device key at the `TrustedEnvironment` or `StrongBox` level, never `Software`. `app-attested` means Apple's App Attest signed over the certificate request on iPhone or iPad (a Mac cannot, see the design's **Attestation.**), which proves a genuine copy of the app asked and says nothing about where the key lives, since App Attest attests its own separate key. Every other device is `unproven`. Renewals keep the enrolment's level and never attest again, since Apple warns its servers may throttle attestation.
14. **The issuer is replaced every year and the root lasts 10 years.** `connetto-ca` signs a new issuer yearly, valid one year plus the certificate ceiling so its last certificates stay checkable, within NIST SP 800-57's one-to-three-year bound for a private signature key. The root lasts 10 years. A device trusts every root its build carries, so the next root is signed and carried beside the current one well before the current one expires. The server warns at startup when its issuer has less than 60 days left.
15. **`connetto-ca` stores the root key encrypted under an operator passphrase.** The root key is written as PKCS #8 encrypted with PBES2 (scrypt and AES-256-CBC, RFC 8018) and the passphrase is asked at every ceremony, so a copy found on a backup is useless without the passphrase and the operator can keep several copies apart. The issuer key on the server stays a plain file, provisioned like `CONNETTO_CONTENT_KEY`.
16. **A device without a usable key chip gets a software key in its secret store.** A Windows machine without a TPM the app can use, an Intel Mac without Touch ID, or a Mac build without the keychain entitlement creates its P-256 key in software and keeps it unprompted in the plain store beside its secrets (R51 to R53 and R71), so it still enrols and peer-syncs. Its certificate records `unproven`, so a deployment refusing unproven devices shuts it out. Android needs no fallback, since every handheld backs its keystore with an isolated environment (CDD 9.11 H-0-2).
17. **Enrolments and their certificates live in connetto-schema's core device tables.** One `device_enrolments` row per device key holds the account, attestation, session and times, and one `device_certificates` row per issued certificate holds its X.509 serial, its key and its expiry, so a lost-device report lists every unexpired serial of the key by a join. The serial is 16 random bytes, the RFC 5280 identifier a revocation list names a certificate by. The first byte is drawn in 1 to 127, so the serial is positive and minimal, the form RFC 5280 and the DER encoding rules ask of it. A key already enrolled under one account is refused to any other.
18. **A native client enrols from a task beside its pump.** On every attach and when half-life passes on a live connection, the shared client asks for a challenge, signs on the key's own thread and sends the request. The pump routes each `Enrol*` answer to the waiting request by its `request_id` and never to `ClientEvent`, every wait ends after 30 seconds on a monotonic clock and at once on disconnect, and `reissue_certificate` uses the same path. Sync starts without waiting for enrolment.
19. **The client keeps its certificate and lists in connetto's own replica tables.** `_connetto_device_certificate` holds the chain, its validity and the stored lifetime, created like `_connetto_pending`, so it exists for every application, belongs to its account, is encrypted under the replica key and goes with the replica on `forget_device`. Step 5's lists go in `_connetto_revocation_list` beside it.
20. **An Android application hands the enrolment its JNI access through the builder.** `NativeDurable::with_java_access(Arc<dyn JavaAccess>)` exists on Android only, and `connetto-auth-session` offers `java_access()` over `manganis::android::with_activity`, so a Dioxus application writes one line. An Android build with `device-identity` that connects without it fails with a typed error naming the setter, and decision 16 keeps Android without a software fallback.
21. **Only a build on the platform keyring has a device identity.** The enrolment setters exist on keyring builds only, and on any other build `reissue_certificate` answers `CertificateError::NoIdentity` and `device_certificate` answers `None`, so a build whose stores the application names (`NoKeyring`, R71's headless runs) stays a spectator to peer sync. Its `ReplicaKeyStore` holds gated 32-byte keys and cannot keep the software key ungated as decision 11 requires.
22. **Step 5 builds the one list intake, and R76 brings the peer frames.** Every revocation list a client receives goes through one intake that verifies it against the deployment roots, keeps per issuer the highest CRL Number, ignores and logs an equal number with other content, and treats the device's own listed serial as its revocation. Server pushes and enrolment grants use it in step 5, and R76's first link frames call the same intake.
23. **A build with a device identity names its deployment roots.** `NativeDurable::with_deployment_roots` takes the DER roots the application ships, on keyring builds, and a build with `device-identity` that connects without one fails with a typed error naming the setter. Every grant chain and every list is verified against those roots, and one that fails is refused and logged.
24. **A device whose issuer the root revokes drops its certificate and re-enrols its key.** A root-signed list naming the issuer of the device's own certificate withdraws that certificate, since every peer now refuses its chain, but leaves the key, which nothing compromised. The device deletes the certificate, emits `ClientEvent::CertificateWithdrawn`, and enrols the same key under the current issuer on its next connection, which the server grants because the key's enrolment stands.
25. **No offline enrolment and no sub-issuance.** A device enrols only online, against the server's issuer, after signing in, so a device that never met the server stays a spectator to peer sync.
26. **An enrolment carries no descriptor.** The request holds the certificate request, the lifetime and the attestation, and the device list answers each key with its enrolment, last-seen and revocation times. Anything a device reports about itself is untrusted input a stolen device can falsify, so connetto stores none of it.
27. **Each issuer's list number lives in a counter row beside decision 17's tables.** `device_certificate_numbers` holds one row per issuer with its last list number, advanced by `next_device_certificate_number` in one atomic upsert that returns the new number, as OpenSSL's `crlnumber` file, EJBCA and smallstep's step-ca keep theirs. Numbers then rise strictly across restarts and across every server instance, whatever their clocks do, which RFC 5280 section 5.2.3's monotonic CRL Number and the clients' replay check need.
28. **connetto reaches the device tables through core's enrolment functions.** `EnrolmentStore` acts as `enrolment_service` and calls core's functions for each statement it runs, inside one transaction, and keeps every decision, a revoked key, a key held by another account, a key already revoked (R118 decision 16).
29. **R74 builds step 7's event, and R76 refuses peers with it.** A client learns its clock is wrong from its own certificate. A certificate the server just granted that the local clock already puts outside its window says the clock is off, the server's issuance serving as the trusted time the way Chromium's bad-clock page compares against network time, and a certificate held at open that is not yet valid by more than the tolerance says the clock is behind. Either moves the client to `ClockOff` and emits `ClientEvent::ClockOutsideWindow { ahead }` once. While `ClockOff`, the hourly look re-evaluates the window and never renews, so a device with a wrong clock no longer re-enrols every hour, and a connection still renews once. R76's peer link reuses the same check to refuse peers.
30. **The demo stack mints the demo's certificate authority.** `connetto-demo-stack` creates a root and an issuer with `connetto-ca` under `target/demo-device-ca/` on its first run and reuses them, signing a new issuer once the current one has under sixty days left. It gives the server `CONNETTO_DEVICE_*`, creates the enrolment tables, and hands the root's path to the program it runs as `CONNETTO_DEMO_BUILD_DEVICE_ROOT`, which the demo's `device-identity` feature embeds at build time, as decision 3 has applications ship their root. A build without the feature shows that it has no device identity.
31. **The Android device key carries a fixed attestation challenge.** Android attests a key once, at creation, with the challenge set through `KeyGenParameterSpec.Builder.setAttestationChallenge`, and returns no attestation chain without one. The device key keeps being created at first open, now with the fixed challenge `connetto device key`, and enrolment sends its attestation chain. The server checks the chain names the request's key and that challenge, while freshness comes from the request itself, which the same key signs over the server's single-use nonce, so a replayed chain is useless without a private key that never leaves the chip.
32. **The server lists the App IDs App Attest vouches for.** `DeviceCertConfig::with_app_attest(app_ids, environment)`, and in the binary `CONNETTO_DEVICE_APP_ATTEST_APP_IDS` (`TEAMID.bundle.id`, comma-separated) with `CONNETTO_DEVICE_APP_ATTEST_ENVIRONMENT` (`production`, the default, or `development`). An attestation that passes Apple's checks for a listed App ID under that environment records `app-attested`, one for any other App ID, or with none configured, records `unproven`, since it proves nothing about the deployment's own app, and one that fails Apple's checks is refused with `InvalidRequest`. The demo stack lists the demo's App ID under `development`.
33. **A deployment names the attestation levels it accepts.** `DeviceCertConfig::with_accepted_attestation`, and in the binary `CONNETTO_DEVICE_ACCEPTED_ATTESTATION`, a comma-separated set of `chip-proven`, `app-attested` and `unproven`, all three by default so nothing is refused until the operator narrows it. An enrolment, or a renewal of an enrolment, whose level is outside the set is refused with `AttestationRequired`, and the client raises `ClientEvent::AttestationRequired` once and asks again only on its next connection, since its level cannot change. Every platform keeps the key in hardware but Linux, while only Android can prove it to the server, so the levels state what was proven, not where the key lives.
34. **The server keeps Google's attestation status list and falls back to `unproven` without it.** It fetches `https://android.googleapis.com/attestation/status` at startup and again when the response's `Cache-Control` age runs out, keeping the last good copy across failures, and checks every certificate of an Android chain against it. An Android attestation checked with no copy, or with one older than 7 days, records `unproven` and logs why, so such a device is refused only where the deployment narrowed its accepted set. `CONNETTO_DEVICE_ANDROID_STATUS` names a URL or a local file instead, for air-gapped deployments and tests.
35. **App Attest goes through `connetto-app-attest`, the one crate allowed `unsafe`.** `DCAppAttestService`'s instance methods stay `unsafe` in objc2, since their first call lazily builds a private controller without a lock and two concurrent first calls crash (objc2 #869, reproduced on macOS 26.6.2), and reading their completion handlers' results takes `unsafe` until objc2 #837. The crate opts out of the workspace's `forbid(unsafe_code)`, holds one process-wide lock around each whole attestation, copies the handlers' results before they return, and exposes a safe blocking `attest`, so every other crate keeps `forbid`. A device where App Attest is unsupported sends no evidence and records `unproven`, while any other App Attest failure fails that enrolment so the next connection retries it, since a transient Apple outage would otherwise record `unproven` for good. Its one limit is documented, other code in the same process calling App Attest outside the lock could still race.
36. **Revoking a revoked key repeats every side effect.** Revocation records `revoked_at` before it publishes, so a publish that fails left the device connected and signed in, and every retry saw the key already revoked and did nothing. A revoke request on a `Revoked` key now publishes again and repeats the close, the push and the auth-store session revocation against the session the enrolment records, and a failed publish drops the cached lists. The table is in the server revocation table under the certificate lifecycle.

### Design

**Certificate profile.** Device certificates follow the SPIFFE X509-SVID profile. The leaf has `cA` false, critical key usage `digitalSignature` only, extended key usage `serverAuth` and `clientAuth`, an empty subject, and exactly one critical URI subject alternative name, `connetto://<deployment-id>/account/<user-id>/device/<key-id>`, where `<deployment-id>` is the root's UUID (decision 9) and `<key-id>` is the SHA-256 of the public key. Attestation evidence is a non-critical extension under connetto's enterprise number (decision 10), holding `chip-proven` or `app-attested` with the platform, or `unproven` (decision 13). `notAfter` is the issue time plus the granted lifetime, and the verifier applies the five-minute tolerance. Issuers are CA certificates the root signs, with `pathLenConstraint` 0 and key usage `keyCertSign` and `cRLSign`, valid one year plus the ceiling, under a 10-year root (decision 14).

**Enrolment, renewal and reissue on the wire.** Request and answer pairs join `ControlMessage`, modelled on `ContentTicketRequest` and `ContentTicketGrant`, each request carrying a `request_id` its answer quotes.

- `EnrolChallengeRequest` is answered by `EnrolChallenge { nonce, expires_in_ms }`, a single-use 32-byte nonce bound to the session and valid for 60 seconds, its validity relative so no two clocks have to agree. The next enrolment request spends it whatever its outcome.
- `EnrolRequest { csr_der, lifetime_secs, attestation }` is answered by `EnrolGrant { chain_der, revocation_lists_der }` or `EnrolRefused { reason }`, the reason being `Unidentified`, `OverCeiling { ceiling_secs }`, `Revoked`, `ChallengeExpired`, `InvalidRequest`, `AttestationRequired` or `IssuerUnavailable`. The `attestation` field and `AttestationRequired` arrive with step 4. An enrolment table out of reach answers `IssuerUnavailable` and logs the cause.
- `DevicesRequest` is answered by `DevicesList`, the caller's own enrolments with their first and last enrolment times and revocation time, and `RevokeDeviceRequest { key_id }` by `DeviceRevokedAck`, or by `EnrolRefused` with `InvalidRequest` for a key that is not the caller's.
- `RevocationUpdate { lists }` is pushed to every identified session after its handshake and whenever a list changes, each list beside the certificate that signed it, so a device checks it against its roots without holding that issuer's certificate. `EnrolGrant` carries the same pairs, and `FatalErrorReason::DeviceRevoked` joins `SessionRevoked`. A list promises its next by `thisUpdate` plus the lifetime ceiling, the longest any certificate it can name stays valid.

**Proof of possession.** The request is a PKCS #10 request (RFC 2986) the chip key signs, carrying the server nonce as its `challengePassword` attribute. EST binds proof of possession to the TLS session itself (RFC 7030 section 3.5), and connetto-server speaks plain WebSocket behind a TLS edge (R94 decision 14), so the nonce on the authenticated session plays that role. `rcgen` 0.14 writes requests with attributes and signs through its `SigningKey` trait, which the chip key implements.

**Server.** `DeviceCertConfig` holds the issuer key and chain, the retired issuers still signing lists, a default lifetime of 24 hours and a ceiling of 30 days, with R37 setters in the style of `AuthConfig`. A lifetime over the ceiling is refused and never shortened, as `ShareError::TtlTooLong` refuses a share. The issuer key is provisioned like `CONNETTO_CONTENT_KEY` and checked at startup. The core tables `device_enrolments` and `device_certificates` (decision 17), which `preflight::require` requires, record per enrolment the account, the key id, every issued serial with its expiry, the attestation result, the auth-store session that last enrolled or renewed it, and the enrolment, last-seen and revocation times.

**Client.** `NativeDurable` gains `with_certificate_lifetime(Duration)`, on the durable stage because peer features need a durable replica (R94 decision 6). `NativeClient` gains `reissue_certificate(lifetime)`, failing with `Offline`, `OverCeiling { ceiling }`, `Revoked` or `Refused`, plus `device_certificate()`, `devices()` and `revoke_device(key_id)`. Renewal runs on any connection past half-life with the stored lifetime. A renewal refused over a ceiling the operator lowered is repeated at the returned ceiling and emits `ClientEvent::CertificateLifetimeCapped`.

**Lost-device notices are X.509 revocation lists**, one per issuer, built by `rcgen` and checked by webpki for the whole chain through rustls's `with_crls`. The peer link wraps webpki in its own client and server verifiers, since rustls names a server only by DNS name or IP address and a device's identity is a URI, and since webpki checks validity at a single instant, so the wrapper also applies the five-minute tolerance.

- Each list carries the CRL Number, which RFC 5280 defines as increasing per issuer. A device keeps per issuer the verified list with the highest number, ignores a lower one, and ignores and logs an equal number with other content.
- A complete list names only revoked unexpired certificates, so its size is bounded by the certificates issued within one ceiling.
- `enforce_revocation_expiration` stays off, since an offline device's lists would otherwise expire and refuse every peer, against decision 1. A certificate from an issuer with no known list is accepted on expiry alone (`allow_unknown_revocation_status`).
- The server pushes lists online. Peers exchange lists as the first frames inside an established link, verify each against the chain to a built-in root, store a newer one at once, and close any live link the new list revokes.
- Lists live in `_connetto_revocation_list` in the replica, keyed by issuer key identifier (decision 19).

**Revoking a device.** Reporting a device lost adds every unexpired serial of its key to the next list, publishes it, closes the device's connections with `DeviceRevoked`, and revokes the auth-store sessions its enrolment row records. Revoking the sessions keeps a stolen device that is still signed in from enrolling a fresh key and undoing the report. The account owner reports from any live session, and the deployment operator through `AuthService`. A device that learns its own revocation deletes its key and certificate, stops its peer link and emits `ClientEvent::DeviceRevoked`. R78's courier refusals and R36's ban machinery consult the enrolment table.

**Describing a device.** `NativeClient::devices()` returns `DeviceEntry` values, each the device key with its enrolment, last-seen and revocation times, and the application renders the list. An application that shows a name, a model or a location keeps it in its own table keyed to the device key and never consults it in a security decision, since a stolen device can falsify it. Sessions follow the same rule with an application table keyed to the session id.

**Issuer rotation and compromise.** Peers verify any chain to a built-in root, so a new issuer needs no change on devices. A retired issuer stays on the server, signing lists for its own certificates, until its last certificate expires. Root rollover ships the new root beside the old one in an application update, as SPIFFE trust bundles carry several roots during rotation, through `with_deployment_roots`. A compromised issuer is revoked by a list the root signs offline, distributed like any other list. The operator tool `connetto-ca` runs the offline ceremonies, creating the root, an issuer and signing a root list, and never runs on the server. The server takes a retired issuer with `DeviceCertConfig::with_retired_issuer`, which signs a list for its own certificates until it expires, and a root list with `with_root_list`. `connetto-ca revoke-issuer` keeps the root's one complete list in the CA directory, adds the issuer under the next number and signs it again, refusing an issuer another root signed or one already listed.

**Attestation.** Android sends its key attestation chain, which the server validates against Google's attestation roots and revocation list, taking the first attestation extension only, checking the attested key and challenge, and requiring the `TrustedEnvironment` or `StrongBox` level for `chip-proven`. Google signs with two roots, so the set of Google roots is server configuration with both as its default. iOS and iPadOS send an App Attest attestation whose client data hash is the SHA-256 of the request, recorded as `app-attested`. A Mac records `unproven`, since `DCAppAttestService.isSupported` answers `NO` on every Mac, Mac Catalyst and iOS apps on Apple silicon included, by Apple's documentation. Windows records `unproven`, since Microsoft documents application-level key claims only for virtualisation-protected keys and its CA-side TPM attestation only for RSA keys. Linux records `unproven`. Attestation runs at enrolment only (decision 13).

### Certificate lifecycle on a native client, every event in every situation

`NoKey` is a device with no key, never enrolled or with its custody record gone. `Fresh` holds a valid certificate before half-life, `Aging` one past half-life, `Expired` one past `notAfter` plus tolerance by the local clock. `ClockOff` is a local clock that puts the held certificate outside its window, known when a certificate held at open is not yet valid by more than the tolerance, or when a certificate just granted is outside its window by the local clock (decision 29). A revoked device moves to `NoKey` at once, so revocation appears as an event.

| Event | NoKey | Fresh | Aging | Expired | ClockOff |
|---|---|---|---|---|---|
| Connected and signed in | create key, enrol | take lists | renew | renew | renew, keep `ClockOutsideWindow` raised |
| Connection lost | stay a spectator | keep certificate, peer link continues | same as Fresh | peer link stays refused | peer link stays refused |
| Half-life crossed | not applicable | becomes Aging, renews if connected | not applicable | not applicable | not applicable |
| `reissue_certificate` called | enrol with that lifetime, or `Offline` | reissue, or `Offline` | reissue, or `Offline` | reissue, or `Offline` | reissue, or `Offline` |
| Opened with the replica | open or create the key | hold the certificate | hold it, renew when connected | hold it, renew when connected | emit `ClockOutsideWindow { ahead: false }` |
| Grant received | store with the lists it carries, then publish the certificate, start peer link, and a certificate the local clock puts outside its window moves to ClockOff and emits `ClockOutsideWindow` | replace certificate after keeping its lists, restart listeners, the same window check | same as Fresh | same as Fresh | store, leave ClockOff once the window holds the certificate |
| Refused over ceiling | `OverCeiling` to the caller, or a renewal retried at the ceiling with `CertificateLifetimeCapped` | same as NoKey | same | same | same |
| Refused as attestation required | raise `AttestationRequired` once, ask again on the next connection only | keep the certificate until it expires, raise `AttestationRequired` once, ask again on the next connection only | same as Fresh | same as NoKey | same as Fresh |
| Refused as revoked, or `DeviceRevoked` | not applicable | delete key and certificate, emit `DeviceRevoked`, become NoKey | same as Fresh | same as Fresh | same as Fresh |
| Newer list from server or peer | store | store, close revoked peers, own serial listed means revoked | same as Fresh | same as Fresh | same as Fresh |
| Root list naming own issuer | store | store, delete certificate, keep key, emit `CertificateWithdrawn`, re-enrol the same key when connected | same as Fresh | same as Fresh | same as Fresh |
| Peer link attempt (R76) | refuse, spectator | mutual TLS with lists | same as Fresh | refuse, emit `CertificateExpired` | refuse, emit `ClockOutsideWindow` |
| Bluetooth exchange attempt (R76) | refuse | run the exchange | same as Fresh | refuse | refuse |
| Custody record missing at open | stays NoKey | becomes NoKey, the old enrolment expires | same | same | same |
| Wall clock changes, or the hourly look | not applicable | re-evaluate the window | same | same | re-evaluate the window, never renew, leave ClockOff once the window holds the certificate |
| Plain logout | nothing | keep key and certificate for that account's next sign-in | same | same | same |
| `forget_device` | nothing | revoke the enrolment if connected, delete key and certificate | same | same | same |
| Archive import (R75) | enrol a fresh key | retire the archived enrolment, mint a fresh key | same | same | same |
| Account switch (R42) | each account follows its own row | same | same | same | same |

Server side, an enrolment row is `Active` from its grant, `Revoked` from a report until its last serial expires, then purged. Renewing a `Revoked` row is refused as revoked.

**Server revocation, every request in every situation (decision 36).** A key is `Absent` (no enrolment, or not the asking account's), `Active`, or `Revoked`. Publishing builds every list from the enrolment table under fresh numbers, so it can always be run again.

| Request | Absent | Active | Revoked |
|---|---|---|---|
| Owner's `RevokeDeviceRequest` | `EnrolRefused` with `InvalidRequest` | record the revocation, publish, then ack, close the key's session's connections, push the lists to every identified connection and revoke the auth-store session | publish, then the same ack, close, push and session revocation, against the session the enrolment last recorded |
| Operator's `SessionManager::revoke_device` | `RevokeError::NotFound` | as the owner's, answering `true` | as the owner's, answering `false` |
| Publishing fails after the revocation is recorded | not applicable | the revocation stays recorded, the cached lists are dropped so the next handshake or grant rebuilds them from the table, nothing is closed, and the owner gets `IssuerUnavailable` or the operator `RevokeError::Unavailable` | same as Active, and a later request retries everything |
| `EnrolRequest`, first or renewal | enrol | renew | refused as `Revoked` |
| Handshake and `EnrolGrant` lists | the cached lists, rebuilt from the table when none are cached | same | same |

### Steps

Steps 1 through 9 are done. They cover the certificate profile and the `connetto-ca` operator tool, the chip-held device key per platform with decision 16's software fallback, enrolment with renewal past half-life and `reissue_certificate` and the enrolment tables under `preflight::require`, attestation verification and its certificate extension on the server, Android and the Apple client, the revocation lists with their push and peer exchange and device revocation, issuer rotation with retired issuers signing their lists, the clock rule that step 7 states and R72's inventory cites, and the lost-key path on every platform stated in chapter 19. What remains is proof 5's `unproven` run on Windows, which R76's slice 9d provides.

### Proof

1. Enrolment, renewal past half-life, reissue with a new lifetime, refusal over the ceiling and refusal after revocation, Docker-gated against the real server. Built.
2. A list with a lower number never replaces a higher one, and an equal number with other content is ignored. Built.
3. A reported device is refused by a peer that learned the list only from another peer, with the server unreachable. Proven in R76, whose link frames feed step 5's list intake (decision 22), by `a_reported_device_is_refused_by_a_peer_that_learned_it_from_a_peer`.
4. Issuer rotation with one offline peer on each issuer, linking both ways, and a root-signed list making a revoked issuer's certificates refused. Proven in R76.
5. Attestation recorded as `chip-proven` on the A35s, as `app-attested` on the iPhone and the iPad, and as `unproven` on Windows and Linux. The Windows run rides R76's slice 9d.
6. A clock set outside the window refuses every peer and emits `ClockOutsideWindow`. The event half is built, the peer half is proven in R76.
7. A device with a cleared custody record enrols again under a fresh key, and a fresh Linux process reopens the device key from R71's durable stores. Built.

### Done when

A native device enrols while online, holds its chip key and certificate across restarts, renews past half-life, is refused a lifetime over the ceiling, reissues at a new lifetime on request, is refused by peers once any notice of its revocation reaches them, survives an issuer rotation, re-enrols under a fresh key after losing its custody record, and refuses every peer with the reason when its clock is outside the window, all proven by the list above including native runs on the maintainer's devices.

---

## R76: the peer link

**Status.** IN PROGRESS. Slices 1 to 5, 8, 9a, 9b, 9c and 9f are merged, the `connetto-peer` crate, the client's peer link and discovery, Android hosting, joining and the Android central, the text and QR fallback, the on-demand run, and the iPhone, iPad, Linux, macOS and handheld-star legs. Slice 9d, Windows, and 9e, the recorded home run, are parked by choice while the work goes mobile first, and 9e's home run needs every local machine in one place.

**Blocked on** nothing.

**Changes state.** Client tables, none, the client's half being the `connetto-peer` crate's peer link and the platform hosting and discovery (slices 3 to 9). Server tables, none. Wire messages, the peer link's frames below. Archive format, none.

### Purpose

The local data plane R25 decided, discovery by gateway-probe first (a hotspot host is the gateway) with mDNS as the general case, then mutual TLS over plain TCP between certified devices, native targets only. Every native machine takes part, phones, tablets, laptops and desktops alike, so this phase also gives a group with no shared network a way to make one and to hand its details to every member.

### Decisions, taken with the maintainer

1. **Android, Windows and Linux start a hotspot from the application, and Apple devices only join.** Android uses `startLocalOnlyHotspot`, Windows a Wi-Fi Direct advertisement in legacy mode, which ordinary devices join as an access point, and Linux NetworkManager's hotspot. macOS has no application API to host (`startIBSSMode` is deprecated since macOS 11), and iPhone and iPad host only through Personal Hotspot, which connetto leaves alone (decision 26).
2. **A Bluetooth beacon hands out the hotspot details, with a QR code and text as fallback.** Every machine in the set can scan and connect over Bluetooth from Rust through btleplug, which a desktop without a camera needs. With Bluetooth off, the host shows a `WIFI:` QR code and the same details as text.
3. **The beacon is public, and each joining device gets the password through a short exchange in which both sides prove their identity.** The beacon carries the protocol version and the host certificate's fingerprint, as the mDNS TXT record does. A joining device connects to the host over Bluetooth, the two run the same mutual TLS as the Wi-Fi link with the same certificate and revocation-list checks, exchange lists, and only then does the host send `HotspotOffer { ssid, passphrase, security, port }`. A revoked or foreign device is refused.
4. **An on-demand run on two attached phones and a recorded home run prove it.** `connetto-android-proof --peer-serial <second> --every-join` builds and installs once, runs the single-phone proof once, then joins the second phone to the first one's hotspot by the typed form, by the Bluetooth beacon and by the pasted `WIFI:` payload in turn, the runner tapping the system's approval (decision 16) with permissions granted by adb, restoring both phones between joins, recording a failed join and running the next, and writing one `summary.txt` beside the evidence. It runs whenever two phones are at hand and before each peer phase closes. Before each peer phase closes, the maintainer also runs a recorded session at home across every local machine (pippo on Linux, the Mac, the Windows machine, the iPhone, the iPad and the Galaxy M52) as a mesh. Every machine that can host (pippo, the Windows machine, the iPhone and the M52) hosts one round, every other machine joins that round's hotspot, and every pair of machines on it holds a link (decision 14's camp shape), so the four rounds prove every host with every joiner and every pair of systems linked. The Mac never hosts (decision 1) and the house's iPad is the Wi-Fi model, so both only join.
5. **The link lives in its own crate, `connetto-peer`.** It takes the certificate chain, the device key, the deployment roots, the kept lists and the accepted levels as inputs and knows nothing of the replica, and `connetto-client` wires it to the enrolment task behind a `peer` feature. Discovery, hosting and Bluetooth land in the same crate in later slices, so their platform dependencies never reach builds without peers, as `connetto-auth-session` and `connetto-file-client` keep theirs apart.
6. **A client listens as soon as it holds a valid certificate, at an address the builder names.** `NativeDurable::with_peer_listener(SocketAddr)` defaults to `0.0.0.0:0`, every interface on a port the system picks, `NativeClient::peer_address()` answers the bound address, and `NativeClient::link_peer(SocketAddr)` dials. A new grant swaps the certificate the listener presents and keeps its port, so an advertised address stays right.
7. **A link pings every 15 seconds, closes after 45 seconds of silence, and two devices keep one link.** Any frame counts as a sign of life, measured on a monotonic clock, and a silent link closes with `PeerLost`. When a second link to the same device key completes, the link dialled by the device with the lower key ID stays and the other closes with `Duplicate`, so both ends close the same one, and of two links the same device dialled the one with the higher dial counter stays, a number the dialler sends in its `Hello` so both ends compare the same value. The side closing a duplicate sends `Close { Duplicate }` first, and the other side keeps reporting the peer linked for at most the 10-second `Hello` bound while the kept link completes, so two devices dialling each other at once raise no `PeerUnlinked`.
8. **A peer refuses a certificate whose attestation level is outside its own accepted set.** `NativeDurable::with_peer_accepted_attestation` takes the set, all three levels by default as on the server (R74 decision 33), and a refused peer closes with `AttestationRefused`. A set narrowed in an application update then takes effect at once.
9. **A certificate's expiry reaches every live link on time, at both ends.** The device's task wakes at its own `not_after` plus the five-minute tolerance, and when a `ClockOff` certificate's window opens, so the table's standing rows apply when the standing changes. Each link closes at its peer's `not_after` plus the tolerance with `PeerExpired`, which a modified peer that never closes its own links cannot escape. Both are monotonic sleeps up to a wall-clock deadline, checked again against the wall clock when they fire, and a jumped clock is caught by the next look.
10. **A renewed certificate travels to every live link in a `Certificate` frame.** After a grant the device sends `Certificate { leaf, issuer }` on every link, and the far end verifies the chain exactly as at a handshake, requires the same device key the handshake proved, and moves that link's expiry deadline. A chain the verifier refuses closes the link, with `PeerRevoked` for a revoked chain, `PeerExpired` for an expired one, and `Protocol` for any other refusal or another key.
11. **The gateway probe dials the port the join handed over.** A device that joined a hotspot through the Bluetooth `HotspotOffer`, the text fallback or the join API learns the host's peer port with the network and dials the gateway at that port at once, so decision 6's system-picked port stays. Every other network relies on mDNS, whose SRV record carries the port. A failed dial is redialed every 2 seconds while the network stays joined and no link to the gateway stands, for at most 60 seconds after the join, then `ClientEvent::JoinedHostUnreached` reports it. iOS refuses an application's first connection to a local address with `EHOSTUNREACH` while it asks the user for local-network access, so a single dial never links a fresh install.
12. **Discovery reports every peer it finds, and the client dials them itself unless the application turns that off.** While the device serves, discovery advertises and browses, and reports `ClientEvent::PeerFound { address, fingerprint }` and `PeerGone { fingerprint }`. `NativeDurable::with_peer_autolink(bool)`, on by default, lets the client dial what it finds under the table below, which keeps every application from rebuilding the backoff and refusal rules. With autolink off the application dials with `link_peer`, for a picker the user confirms, for linking only while a screen is open, or for not revealing the device to every certified device nearby. Inbound links are accepted either way, since the listener verifies every peer.
13. **Discovery bounds what an unauthenticated network can make it do.** At most 8 dials run at once and a due dial waits its turn, so every row still dials, and at most 256 instances are tracked, a find beyond that evicting the oldest instance not Linked without an event. A dial holds its slot until its outcome arrives, whatever happens to its instance meanwhile, and queued dials start oldest first. The listener runs at most 16 inbound handshakes at once and closes a connection beyond that at accept, and a failed accept waits 100 ms before the next.
14. **A hosted hotspot follows the client and the application, independent of the certificate.** The expected use is a group with no shared network, a camp or a field site, where the host is mostly the group's network provider and every device links to every other through discovery. `host_hotspot` therefore needs no valid certificate, the `HotspotOffer` carries the peer port only while the device serves, and the hotspot stops on `stop_hotspot`, on the client's close, or when the system or the user stops it. An expired host keeps the group's network up, and the Bluetooth exchange still hands out the password only after both sides prove their identity (decision 3).
15. **A device joined to a hotspot binds only its peer sockets to that network.** Android gives a network requested through a `WifiNetworkSpecifier` to the requesting application alone and routes nothing to it unless the application binds, and an A35 supports no two concurrent Wi-Fi connections, measured, so the joined phone also loses its usual Wi-Fi. The link's dial and listen sockets and the mDNS sockets bound for the joined network go through `Network.bindSocket`, and the server connection keeps the default network, mobile data on an A35.
16. **The emi proof joins the second phone through the application.** The runner reads the host's offer from its page, types it into the joiner's form, taps the system's approval through uiautomator, and asserts that the joiner reaches the host at the gateway and both report the link, so `requestNetwork`, the socket binding and the gateway probe run on hardware.
17. **Each system needing foreign code or `unsafe` gets its own small crate, and `connetto-client` owns the rules.** `connetto-client` holds the hotspot API, the backend trait each system implements, and the tables. Android's backend needs Kotlin compiled into the application, since `LocalOnlyHotspotCallback` and `NetworkCallback` are abstract classes, so `connetto-peer-android` ships the plugin through manganis, and the client drives it by class name over `JavaAccess` (R74 decision 20). Apple's and Windows's backends need `unsafe` and arrive as `connetto-peer-apple` and `connetto-peer-windows`, as App Attest lives in `connetto-app-attest`. Linux's NetworkManager backend is safe Rust over zbus and stays in `connetto-peer`.
18. **The beacon is a legacy advertisement carrying the first 8 bytes of the leaf's fingerprint.** A legacy advertisement is the format every joiner receives, iPhone, iPad and the Mac's CoreBluetooth included, and its 31 bytes hold connetto's 128-bit service UUID, the frame version and an 8-byte prefix of the SHA-256 of the presented leaf beside the flags. The prefix lets a joiner tell nearby hosts apart, and the exchange's TLS proves the full identity.
19. **A joiner scans in the background by default and joins on its own only when the application asks.** `set_hotspot_scan(bool)`, on by default, scans whenever the device serves and has joined no hotspot and reports `HostNearby` and `HostGone`. `set_hotspot_autojoin(bool)`, off by default, also joins the strongest host it sees through the exchange, one attempt per host until its beacon changes. Both are settable on the builder and at run time, since whether unattended joining fits depends on where and how the application is used. `join_nearby` and `fetch_offer` stay for a manual join.
20. **Every joiner's central is btleplug, Android's included, once btleplug's Android `init` resolves its classes through the context class loader.** Measured between the two A35s inside the demo with btleplug 0.13.4, scanning saw the advertised UUID and service data within a second, and connecting, service discovery, an MTU of 517, writes with response and notifications all worked, once one call in btleplug's `init` looked up `Adapter` through `LoaderContext` instead of raw `FindClass`, which on a thread manganis attached never sees application classes. That fix is deviceplug/btleplug#495, released in btleplug 0.13.5 with #497's fix of the Java notification queue, and the workspace depends on that release. `connetto-peer-android` bundles btleplug's Java in its Gradle module with R8 keep rules for `com.nonpolynomial.**` and `io.github.gedgygedgy.**`, sets each calling thread's context class loader to the application's, and hands btleplug the virtual machine under its jni 0.22. deviceplug/btleplug#480, a use-after-free in `FnAdapter` on notifications reported at about 1.1% of sessions, stays open, and the emi runs watch for it.
21. **Every backend reports one Bluetooth readiness and prompts only inside a call the user triggered.** `BluetoothState::{Ready, Off, NotPermitted, Unsupported}` is read with `bluetooth_state()` and reported as `ClientEvent::BluetoothChanged`. The background scan and the host's beacon never prompt, wait while the state is not `Ready` and resume when it is, and the hotspot runs throughout. `host_hotspot`, `join_nearby`, `fetch_offer` and `enable_bluetooth()` run the platform's strongest action once inside the call, the system dialog on Android, switching the radio on through `Windows.Devices.Radios` or BlueZ's `Powered`, and Core Bluetooth's power alert or the Bluetooth settings pane on Apple, then go on or answer `BluetoothOff` or `BluetoothNotPermitted`.
22. **`connetto-client` implements the btleplug central for every system, and `connetto-peer-android` only bridges Android's virtual machine to it.** btleplug's Android `init` takes a jni 0.22 environment, connetto and manganis stand on jni 0.21, and jni 0.22 learns the running virtual machine only through the `unsafe` `JavaVM::from_raw`. So `connetto-peer-android` offers a safe `java_vm()` building it from the virtual machine manganis hands out, its one `unsafe` call documented under the crate's own lints as decision 17 places it, and ships btleplug's Java in its Gradle module. `connetto-client` depends on it on Android only and runs btleplug on one dedicated thread, attached, its class loader set to the application's, and btleplug's start first reads `Ready`, never while the client is built. On iPhone and iPad btleplug's start waits for the system's Bluetooth state, which arrives only once the user answers the permission alert.
23. **The QR code carries the standard `WIFI:` fields and the peer port, and the application draws and scans it.** The payload is `WIFI:T:<WPA or SAE>;S:<ssid>;P:<password>;X:<port>;;` with the format's backslash escapes, so a phone's system camera joins the Wi-Fi and skips `X`, which parsers of the format pass over, and an application that scans the code or takes the string learns the port and dials the gateway at once (decision 11). `HotspotOffer::to_wifi_payload` writes it and `HotspotOffer::from_wifi_payload` reads it with a typed refusal, and the application renders and scans the code with its own tools.
24. **The text form is the offer's three lines, and the payload travels as one string.** A person on a machine without a camera types the network and password into the system's own settings, which ask for exactly those, and the port into the application, while a chat message or a scanner carries the payload whole into `from_wifi_payload`.
25. **A beacon without a prefix is the Windows host's shape, read from slice 9d on, and a user-facing name comes only after the exchange.** A Windows host's advert carries connetto's service UUID alone (decision 37), and a joiner keys such a host by its Bluetooth address, a reading slice 9d brings with the Windows host. Until then a joiner ignores a connetto beacon with no prefix. `HostNearby` carries the prefix where the beacon has one. No beacon carries a name, since the beacon is public (decision 3) and a name in it would tell anyone nearby who hosts. `fetch_offer` and `join_nearby` answer the host identity the handshake proved, so an application can ask "Join Luca's phone?" from its own account names before it joins.
26. **An Apple device never hosts** (R77 decision 23). Personal Hotspot shares the phone's mobile data, Apple's guide says so and the switch greys out with mobile data off, measured on the iPhone 15 Pro Max on iOS 26.6.2, so a group able to use it reaches the server instead. iOS lets no application start, name or read it (decision 27). connetto asks no user for a Personal Hotspot's name or password, and no Apple device advertises a beacon or serves the exchange.
27. **iOS tells an application nothing about Personal Hotspot.** It reports neither whether it is on, nor who joined, nor whether a typed password is right. Measured on the iPhone 15 Pro Max on iOS 26, `bridge100` at 172.20.10.1 exists exactly while a device is joined to the hotspot, and switching Personal Hotspot on with nobody joined shows no interface. Since iOS 16 `UIDevice`'s name is a generic "iPhone" without Apple's per-application device-name entitlement, so the hotspot's network name is unreadable too.
28. **An Apple joiner asks the system for the network once more when its first join lands nowhere.** iOS can refuse to join a Personal Hotspot switched on seconds earlier, showing its own "unable to join" alert while `applyConfiguration` still answers success, so the device stays on its previous network. When the system has answered and the interface has not moved off the address it stood on before the join after 15 seconds, the joiner applies the configuration a second time, once per join, within the join table's 60-second bound.
29. **The Linux proof drives a headless client in the runner's own process tree.** `connetto-android-proof --linux-peer --every-join` starts itself again as a child that signs in, enrols and serves a line-based command stream, while the runner drives the phone's demo as in decision 4. pippo has no desktop session, and the demo's screens are the Dioxus code the phones already prove.
30. **A Linux host names its network `connetto-` and four random hex digits**, new for each hotspot, beside a fresh random 16-character passphrase held in memory only.
31. **The Linux peripheral is `bluer`**, BlueZ's own binding, in `connetto-peer` for Linux only.
32. **A Linux host tries 5 GHz for 10 seconds, then 2.4 GHz**, and remembers for the life of the process each device whose 5 GHz attempt failed. Intel's Linux driver refuses some 5 GHz access points, and NetworkManager's own give-up takes 25 seconds.
33. **One Wi-Fi device refuses the second of hosting and joining.** A join while the device hosts answers `JoinError::Hosting` and a host while it is joined answers `HotspotError::Joined`, so the application decides and a group never loses its host's network as a side effect.
34. **A Mac joins a network by name only with Location Services access.** macOS 26 hands a process without it scanned networks that carry no name, and refuses to join them with `-3900 tmpErr`, measured at the Mac against the iPhone's Personal Hotspot. So a Mac join answers `JoinError::MissingPermission("Location Services")` until the user allows it, and the application asks once through `connetto_peer_apple::hotspot::request_location_access()`.
35. **A Mac's join scans for the offered network for up to 30 seconds.** An iPhone's Personal Hotspot answers a directed scan only now and then, even with its settings pane open, and a scan soon after another can fail with `tmpErr`, so the join scans every 5 seconds until the name shows or the bound runs out, inside the machine's 60-second join bound.
36. **A Windows host is a Wi-Fi Direct legacy access point with an autonomous group owner.** `WiFiDirectAdvertisementPublisher` with `LegacySettings` enabled and `IsAutonomousGroupOwnerEnabled` set starts a WPA2 access point that ordinary devices join, named as decision 30 names a Linux host. Measured on a borrowed Windows 11 machine (Intel Wireless-AC 9560) from an unpackaged process, the access point came up at `192.168.137.1/24` on a Wi-Fi Direct virtual adapter and the M52 saw it on 5805 MHz while the machine stayed joined to its home network on 5 GHz channel 56, and without the autonomous flag it started but never beaconed.
37. **A Windows host's beacon is connetto's service UUID alone**, decision 25's shape, so joiners key it by its Bluetooth address. `GattServiceProvider` advertised the UUID from an unpackaged process, measured, and answered `StartedWithoutAllAdvertisementData` when given decision 18's version and prefix as service data, so the UUID and the data do not both fit one legacy advertisement there.
38. **A Windows join is a per-user WLAN profile, deleted on leave.** `WlanSetProfile` with the offer's SSID and passphrase, then `WlanConnect`, and `WlanDeleteProfile` on leave and on the client's close. The joined address, prefix and gateway are read from `GetAdaptersAddresses`, since Windows 11 24H2 refuses `WlanQueryInterface` for the current connection without location consent while profile and connect calls are not gated.
39. **Windows's platform code lives in `connetto-peer-windows`**, over the `windows` crate's WinRT projections and `windows-sys`'s Native Wifi and IP Helper bindings, behind small I/O traits the client's `WindowsHotspotBackend` and `WindowsBluetoothBackend` drive, so every table row is proven against a fake as on Linux. The central is btleplug's own Windows backend, widened in `connetto-client` as decision 22 states, and the readiness switches the radio on through `Windows.Devices.Radios`, which answered `Allowed` to an unpackaged process, measured.
40. **The Windows proof waits for a Windows machine the maintainer can use for radio work.** The machine measured for decisions 36 to 38 is borrowed and is not available for hosting, Bluetooth or the proof. The runner's place, the phone's cable and how the iPhone's steps are taken are settled once such a machine is at hand, since a runner on a machine whose only network is Wi-Fi is cut off from pippo whenever it joins the phone's hotspot. Until then the pull requests of slice 9d are proven by their tables against fakes on Linux and by the Windows check job.
41. **CI gains a Windows check job.** A `windows-latest` job runs clippy and the docs build over the crates with Windows-gated code, no tests, since nothing on main compiled Windows before and the Android and iOS peer code had already shipped broken while unchecked.

### Design

- **The Bluetooth exchange.** The host serves through the platform's server role (`BluetoothGattServer` on Android, `GattServiceProvider` on Windows, BlueZ through `bluer` on Linux), Android's in its platform plugin on the `connetto-auth-session` pattern. The joiner writes to one characteristic and reads notifications on another. Frames are length-prefixed and split to the negotiated packet size, and rustls runs over that stream through `read_tls` and `write_tls`, which take any reader and writer. An A35 supports 16 advertising sets and 1,650 bytes of advertising data, measured.
- **Joining.** iPhone and iPad join through `NEHotspotConfigurationManager`, which the user confirms. The Mac uses `CWInterface.associate`, which may ask for an administrator password. Windows saves a profile and calls `WlanConnect`. Linux calls NetworkManager's `AddAndActivateConnection2` with a volatile profile its user owns, which needs `network-control` and `settings.modify.own`. Android uses the platform's network request with the user's approval in the application, in tests too, with the approval tapped by the runner (decision 16).
- **Hosting permissions.** Android needs `CHANGE_WIFI_STATE`, `NEARBY_WIFI_DEVICES`, `BLUETOOTH_ADVERTISE` and `BLUETOOTH_CONNECT`. Linux needs NetworkManager's `wifi.share.protected` beside the two joining rights. A desktop user holds all three, and outside a desktop session NetworkManager answers `no` or `auth`, measured on pippo, so a refused hotspot maps to a typed error naming the permission. pippo, which runs the proof headless, grants its user the three through the polkit rule `/etc/polkit-1/rules.d/49-connetto-peer-proof.rules`. A host keeps its hotspot credentials in memory only, for the life of the hotspot.
- **Revocation lists on the link.** Each side sends its CRL Numbers per issuer as the first frames inside the established TLS session and then any list the other lacks (R74). A live link whose peer the new list revokes closes with a typed reason.
- **Discovery networks.** emi's eduroam put the two A35s in separate subnets, measured, so they reach each other by direct connection and never by mDNS. Devices on such a network meet through a hotspot.

- **Beacon and exchange.** While the device both hosts a hotspot and serves its peer link, it advertises the beacon of decision 18 and runs a GATT service under connetto's service UUID, with one characteristic the joiner writes and one it reads notifications from. The exchange runs the link's TLS 1.3 with the same verifier over frames split to the negotiated packet size, swaps `Hello` frames and the lists either side lacks into the one intake, and then the host sends `Offer { ssid, passphrase, security, port }`, the hotspot's details with the peer port, and closes. Every exchange is bounded at 30 seconds, at most 4 run at once on a host, and a fifth connection is refused at once. Android needs `BLUETOOTH_ADVERTISE`, `BLUETOOTH_CONNECT` and `BLUETOOTH_SCAN` (with `neverForLocation`), which `connetto-peer-android`'s manifest declares, and Bluetooth `Ready` as decision 21 states it.

The host's beacon against its state, beside the hotspot tables.

| Event | Off | Advertising |
| --- | --- | --- |
| The device hosts a hotspot and serves | start the GATT service and the advertisement, become Advertising | not applicable |
| The hotspot stops, or the device stops serving | nothing | stop advertising, close the GATT service and every running exchange, become Off |
| A renewal changes the leaf | nothing | advertise again under the new prefix, running exchanges finish under the chain they began with |
| A joiner connects while fewer than 4 exchanges run | not applicable | run the exchange |
| A joiner connects while 4 exchanges run | not applicable | disconnect it at once |
| The joiner's chain is refused | not applicable | end that exchange with no offer, log it |
| The joiner's handshake and hellos complete | not applicable | hand its lists to the intake, send the offer, end the exchange |
| 30 seconds pass in one exchange | not applicable | end that exchange with no offer |
| Bluetooth leaves `Ready` | nothing | stop advertising, close every running exchange, become Off |
| Bluetooth becomes `Ready` while the device hosts and serves | start the GATT service and the advertisement, become Advertising | not applicable |
| `host_hotspot` called while Bluetooth is not `Ready` | the hotspot starts, then decision 21's action runs once unless the prompt is switched off, and the call answers `Hosted { offer, beacon }` with `beacon` holding `BluetoothOff` or `BluetoothNotPermitted` when Bluetooth stays unavailable, the hotspot left running | not applicable |
| Client closed | nothing | stop advertising, close the service |

The joiner's scan and exchange against its state. Scanning runs while scan is on, the device serves, and no hotspot is joined, and autojoin implies scan.

| Event | Idle | Scanning | Exchanging |
| --- | --- | --- | --- |
| Scan or autojoin turned on while the device serves with no joined hotspot | start scanning, become Scanning | nothing | nothing |
| Scan turned off, the device stops serving, or a hotspot is joined | nothing | stop scanning, emit `HostGone` for every reported host, become Idle | finish the exchange, then become Idle |
| A beacon with connetto's UUID is seen | not applicable | a new host, by its prefix where the beacon carries one and else by its Bluetooth address (decision 25), emits `HostNearby`, a known one refreshes its signal | remember it |
| A host's beacon is unseen for 30 seconds | not applicable | emit `HostGone`, forget it | same |
| Autojoin is on and a host not yet tried is seen | not applicable | pick the strongest untried host, become Exchanging | wait |
| `join_nearby(host)` or `fetch_offer(host)` while Bluetooth is not `Ready` | decision 21's action runs once unless the prompt is switched off, then go on as below or answer `BluetoothOff` or `BluetoothNotPermitted` | same | answer `Busy` |
| `join_nearby(host)` or `fetch_offer(host)` | run the exchange, become Exchanging | stop scanning, run the exchange, become Exchanging | answer `Busy` |
| The exchange yields the offer | not applicable | not applicable | `fetch_offer` answers it, `join_nearby` and autojoin hand it to `join_hotspot`, become Idle while joined |
| The host's chain is refused, the exchange times out, or Bluetooth fails | not applicable | not applicable | answer the typed error, mark the host tried until its beacon changes, become Scanning or Idle |
| The join is declined or times out | not applicable | not applicable | mark the host tried until its beacon changes, become Scanning |
| Bluetooth leaves `Ready` | nothing | stop scanning, emit `HostGone` for every reported host, become Idle | fail the exchange with `BluetoothOff` |
| Bluetooth becomes `Ready` while scan is on, the device serves and no hotspot is joined | start scanning, become Scanning | not applicable | not applicable |
| Client closed | nothing | stop scanning | cancel the exchange |

The joiner's central against its state, on a system that runs one (decision 22). A system without a central answers `join_nearby` and `fetch_offer` with `Unsupported` and never leaves Absent.

| Event | Absent | Starting | Running |
| --- | --- | --- | --- |
| The readiness lets the central start, Bluetooth reading `Ready`, or on Apple the app's Bluetooth permission allowing it (the Apple readiness table below) | start btleplug's thread, become Starting | nothing | nothing |
| The start answers the central | not applicable | become Running, then the joiner table's "Bluetooth becomes `Ready`" row applies | not applicable |
| The start fails or passes its 10-second bound | not applicable | log the failure, become Absent, and start again 30 seconds later while the readiness still lets it start | not applicable |
| Bluetooth leaves `Ready` | nothing | let the start finish | the joiner table's rows apply, the central stays |
| The readiness asks for the central's restart (Apple, a prompt while the radio is off) | nothing, the ask waits | nothing, the ask waits | stop the central, become Absent, and start it again on the same look |
| `join_nearby(host)` or `fetch_offer(host)` while Bluetooth reads `Ready` | start btleplug's thread, become Starting, answer `CentralStarting` | answer `CentralStarting` | the joiner table's rows apply |
| Client closed | nothing | drop the start's answer, which stops its thread | stop the central |

An Apple device's readiness, which runs no peripheral manager (R77 decision 23). The permission is `CBManager.authorization`, a class property read with no manager. The power is btleplug's, its `adapter_state` once the central starts and its `StateUpdate` events after, unknown again when a start fails. btleplug creates its `CBCentralManager` when the central starts, so that start asks for the permission and shows the platform's power alert where the radio is off.

| Situation | `state()` | The central may start | `prompt()` | Prompt outcome |
| --- | --- | --- | --- | --- |
| Permission not asked yet | `NotPermitted` | only after a prompt | mark the prompt asked, so the central's start asks for the permission | none until the user answers |
| Permission denied or restricted | `NotPermitted` | no | nothing to show | `Declined` |
| Permission allowed, power unknown | `Off` | yes | nothing, the start under way settles the power | none |
| Permission allowed, power on | `Ready` | yes | nothing | `NotAsked` |
| Permission allowed, power off | `Off` | yes | ask for the central's restart, whose new manager shows the power alert | none, the caller's bound ends it |

- **Hotspot.** The application calls `NativeClient::host_hotspot()`, answered by a `HotspotOffer { ssid, passphrase, security, port }` or a `HotspotError` (`Unsupported`, `MissingPermission(name)`, `Incompatible`, `NoChannel`, `Disallowed`, `TimedOut`, `Failed`), and `stop_hotspot()`. A joiner calls `join_hotspot(offer)`, answered by the joined network's gateway or a `JoinError` (`Unsupported`, `MissingPermission(name)`, `Declined`, `TimedOut`, `Failed`), and `leave_hotspot()`. `ClientEvent::HotspotStopped` and `HotspotLeft` report what the system ended. Android needs `CHANGE_WIFI_STATE`, `NEARBY_WIFI_DEVICES` (with `neverForLocation`), `ACCESS_WIFI_STATE`, `CHANGE_NETWORK_STATE` and `ACCESS_NETWORK_STATE`, which `connetto-peer-android`'s manifest declares, and the application asks the user for `NEARBY_WIFI_DEVICES` at run time, which the plugin offers to do. A system whose backend has not arrived answers `Unsupported` to every call, Linux, Windows and the Apple systems until slice 8. Every wait is bounded, 30 seconds for a hotspot to start and 60 seconds for a join including the user's approval.

The hosting side against its state, beside the link's and discovery's tables. Nothing in it depends on the device's standing (decision 14).

| Event | Off | Starting | Hosting |
| --- | --- | --- | --- |
| `host_hotspot` | a missing permission answers `MissingPermission`, else request the hotspot, become Starting | wait on the same request | answer the current offer |
| Hotspot started | not applicable | become Hosting, answer the offer, its port present while the device serves | not applicable |
| Hotspot failed | not applicable | become Off, answer the mapped `HotspotError` | not applicable |
| 30 seconds without an answer | not applicable | cancel, become Off, answer `TimedOut` | not applicable |
| System or user stops it | not applicable | become Off, answer `Failed` | become Off, emit `HotspotStopped` |
| `stop_hotspot` | nothing | cancel, become Off, the pending call answers `Failed` | close the reservation, become Off |
| Standing changes | nothing | nothing | nothing, a later `host_hotspot` answers the port as the standing then has it |
| Client closed | nothing | cancel | close the reservation |

The joining side against its state.

| Event | Idle | Requesting | Joined |
| --- | --- | --- | --- |
| `join_hotspot(offer)` | a missing permission answers `MissingPermission`, else request the network for the offer's SSID and passphrase, become Requesting | cancel the earlier request, request this one | release the joined network, request this one |
| Network available | not applicable | become Joined, bind peer sockets for its subnet (decision 15), read its gateway, answer it, and with autolink dial the gateway at the offer's port, discovery taking over after | ignore |
| The dial to the gateway fails | not applicable | not applicable | dial again 2 seconds later while no link to the gateway stands, and 60 seconds after the join stop and emit `JoinedHostUnreached` |
| A link to the gateway stands | not applicable | not applicable | stop dialing |
| Network unavailable, the user declined or the request timed out | not applicable | become Idle, answer `Declined` or `TimedOut` | not applicable |
| 60 seconds without an answer | not applicable | cancel, become Idle, answer `TimedOut` | not applicable |
| Network lost | not applicable | not applicable | stop dialing and binding, become Idle, emit `HotspotLeft`, the links over it close by liveness |
| `leave_hotspot` | nothing | cancel, become Idle, the pending call answers `Declined` | release the network, stop dialing and binding, become Idle |
| Standing changes | nothing | nothing | nothing |
| Client closed | nothing | cancel | stop dialing, release the network |

- **Discovery.** `mdns-sd` advertises `_connetto-peer._tcp.local` under a random instance name drawn at each registration, at the bound port, with a TXT record of `v`, the frame version, and `fp`, the hex SHA-256 of the presented leaf, so the instance and fingerprint change at every renewal and nothing in it names an account. A found instance is dialled at each resolved address, IPv4 first, until one answers. On Android the client holds a `WifiManager.MulticastLock` while it browses, taken through the application's `JavaAccess`.

Discovery against the device's standing and the found instance's state, beside the link's table above. `Serving` is the link's `Serving`, `Idle` is every other standing. An instance is `New` when found, `Linked` while a live link carries its fingerprint, `Waiting` while a retry is pending, and `Barred` after a refusal until its fingerprint changes. Autolink off removes every dial and retry from the table and keeps the rest.

| Event | Idle | Serving, instance New | Serving, Linked | Serving, Waiting | Serving, Barred |
| --- | --- | --- | --- | --- | --- |
| Standing becomes Serving | register the advertisement, start browsing | not applicable | not applicable | not applicable | not applicable |
| Standing leaves Serving | not applicable | unregister, stop browsing, forget every instance | same | same, drop the retry | same |
| Renewal changes the leaf | not applicable | register again under a new name and fingerprint | same | same | same |
| Instance found carrying the device's own fingerprint | not applicable | ignore it | not applicable | not applicable | not applicable |
| Instance found or resolved | not applicable | emit `PeerFound`, dial | emit `PeerFound`, no dial | emit `PeerFound`, keep the retry | emit `PeerFound`, no dial |
| Dial links | not applicable | becomes Linked | not applicable | becomes Linked | not applicable |
| Dial unreachable or timed out | not applicable | becomes Waiting, retry after 5 s | not applicable | retry after twice the last wait, at most 5 min | not applicable |
| Dial refused, or link closed with `PeerRevoked`, `PeerExpired` or `Protocol` | not applicable | becomes Barred | becomes Barred | becomes Barred | not applicable |
| Link closed with `PeerLost`, `Closed` or `Duplicate` | not applicable | not applicable | becomes Waiting, retry after 5 s | not applicable | not applicable |
| Instance found under a new fingerprint for a Barred peer | not applicable | not applicable | not applicable | not applicable | becomes New, dial |
| Instance removed | not applicable | emit `PeerGone`, forget it | emit `PeerGone`, forget it, the link stays | emit `PeerGone`, drop the retry | emit `PeerGone`, forget it |
| Local addresses change | not applicable | browse again | the link stays | drop the retry, become New | stay Barred |
| Inbound link from a found peer | not applicable | becomes Linked | not applicable | becomes Linked, drop the retry | becomes Linked, since the verifier accepted it |
| Instance found while 256 are tracked | not applicable | evict the oldest instance not Linked without an event, then as found | same | same | same |
| A dial is due while 8 dials run | not applicable | queue it, dial when a running dial ends | not applicable | queue the retry the same way | not applicable |
| Inbound connection while 16 handshakes run | close it at accept | close it at accept | same | same | same |
| Autolink turned off at build | browse and report only | no dial | no change | no retry | no change |
- **The link.** TLS 1.3 alone over TCP with rustls and ring, each side presenting its leaf and issuer and signing through the device key, which signs ECDSA P-256 SHA-256 in DER exactly as TLS 1.3's `ecdsa_secp256r1_sha256` needs. Both verifiers wrap webpki over the deployment roots and the kept lists, checking the whole chain against them with unknown status allowed and list expiry ignored (R74), at the local time and, when that fails on validity alone, five minutes either side. They then require the R74 certificate profile, an attestation level in the accepted set, and a device key other than the device's own. The dialled name is ignored, since a device's identity is its URI. TCP connect and the handshake are bounded at 10 seconds each.
- **Frames.** A 4-byte big-endian length, then a MessagePack `PeerFrame` as `connetto-core::codec` encodes the server protocol, at most 4 MiB, a longer one closing the link with `Protocol`. `Hello { version, dial, numbers }` goes first from each side, `dial` the dialler's counter for decision 7 and `numbers` the CRL Number kept per issuer key, then `List` carries each list the other side's numbers lack, `Ping` and `Pong` keep it alive, `Certificate { leaf, issuer }` carries a renewed chain (decision 10), and `Close { reason }` precedes a deliberate close. A received reason other than `Duplicate` is reported as `Closed`, since it names the sender's view. A received list goes to the client's one intake (R74 decision 22), and every list the intake keeps, from the server or from a peer, comes back to the link, which forwards it to every link whose numbers lack it and closes every link it revokes.
- **Events.** `ClientEvent::PeerLinked { peer }` once a link survives decision 7, `PeerUnlinked { peer, reason }` when it closes, `CertificateExpired` on a refused `link_peer`, and `PeerListenFailed` when the listener cannot bind. A refused inbound handshake is logged and raises nothing, since any scanner on the network could cause one.

The link against the device's standing (R74's lifecycle table), the one place a peer event meets a situation. `Serving` is R74's `Fresh` or `Aging`, and `Idle` is `NoKey` or a build without a device identity.

| Event | Idle | Serving | Expired | ClockOff |
| --- | --- | --- | --- | --- |
| Standing becomes `Fresh` or `Aging` | bind the listener | swap the presented certificate, send it as `Certificate` on every link, keep the port and every link | bind the listener | bind the listener |
| Standing becomes `Expired` | not applicable | close every link with `CertificateExpired`, close the listener | not applicable | close the listener |
| Standing becomes `ClockOff` | not applicable | close every link with `ClockOutsideWindow`, close the listener | close nothing more | not applicable |
| Certificate withdrawn or device revoked | not applicable | close every link with `Withdrawn` or `Revoked`, close the listener | become Idle | become Idle |
| `link_peer` | refuse with `NoIdentity` | dial, handshake, `Hello` | refuse with `CertificateExpired` and emit it | refuse with `ClockOutsideWindow`, the event already raised |
| Inbound connection | none arrives | handshake | none arrives | none arrives |
| Handshake verified | not applicable | send `Hello`, emit `PeerLinked` once decision 7 keeps the link | not applicable | not applicable |
| Peer refused by chain, list, window, level or own key | not applicable | close, `link_peer` answers the reason, an inbound one is logged | not applicable | not applicable |
| `Hello` received | not applicable | send each kept list the peer lacks, another version closes with `UnsupportedVersion` | not applicable | not applicable |
| `List` received | not applicable | hand it to the intake | not applicable | not applicable |
| Newer list kept, from the server or a peer | keep it | keep it, forward it to links lacking it, close links it revokes with `PeerRevoked` | keep it | keep it |
| Second link to one device key | not applicable | keep one by decision 7, close the other with `Duplicate` | not applicable | not applicable |
| 15 seconds since the last `Ping` | not applicable | `Ping` the link | not applicable | not applicable |
| 45 seconds without a frame | not applicable | close with `PeerLost` | not applicable | not applicable |
| The peer's certificate passes `not_after` plus five minutes | not applicable | close with `PeerExpired` | not applicable | not applicable |
| `Certificate` received | not applicable | verify the chain as at a handshake for the same key, move the link's deadline, or close with `PeerRevoked`, `PeerExpired` or `Protocol` | not applicable | not applicable |
| `Ping` received | not applicable | `Pong` | not applicable | not applicable |
| Peer closes, I/O fails, or a frame is malformed or too long | not applicable | close with `Closed` or `Protocol`, emit `PeerUnlinked` | not applicable | not applicable |
| Server connection lost | nothing | nothing, links continue | nothing | nothing |
| Listener bind fails | not applicable | emit `PeerListenFailed`, keep dialling, bind again at the next standing change | not applicable | not applicable |
| Client closed | nothing | close every link with `Closed`, close the listener | nothing | nothing |

### Steps

1. Discovery, gateway-probe plus `mdns-sd` under service type `_connetto-peer._tcp.local`, the TXT record carrying protocol version and certificate fingerprint only, discovery treated as fully public with authentication only at the handshake.
2. The link, `rustls` mutual TLS on TCP, both sides verifying against the built-in roots with the revocation lists, refusing expired certificates.
3. Hosting on Android, Windows and Linux.
4. The Bluetooth beacon and exchange on every platform, and joining from every platform.
5. The QR code and text fallback.
6. Platform notes made real, `MulticastLock` for mDNS reception, iOS and macOS local-network permission, Android hotspot and Bluetooth permissions.
7. The on-demand run on two attached phones and the recorded home run.

### Slices

Slices 1 to 8 each merged as one pull request and proved as stated below, and slice 9's 9a, 9b, 9c and 9f legs merged, each ending with an end-to-end join on its own machine.

1. **The `connetto-peer` link on loopback** (step 2, decisions 5, 7 and 8), the crate alone, its verifiers, frames, list forwarding, ping and duplicate rule, taking its certificate, key, roots, lists and clock as inputs, proven by its seventeen loopback tests, which carry R74's proof 4 and proof 6's refusal with a clock set outside the window.
2. **The client's peer link** (R74 step 7's peer half, decision 6), the `peer` feature, the builder setters, the link's table against the enrolment task's standing, the events, and received lists through the one intake, proven against the real server, which carries R74's proof 3, three clients and a server stopped before the reported device dials.
3. **Discovery** (step 1, decisions 12 and 13), `mdns-sd` under `_connetto-peer._tcp.local`, the TXT record carrying the frame version and the leaf fingerprint only, `PeerFound` and `PeerGone`, autolink under the discovery table, and Android's `MulticastLock`, with the gateway probe of decision 11 arriving with slice 4's join API, which knows the gateway and the port.
   **Amended (R76 slice 9f).** An iOS app may send or receive raw multicast only with Apple's managed multicast entitlement, so `mdns-sd` on the iPhone and the iPad never heard another device. Discovery runs behind `connetto-peer`'s `DnsSd` seam, `mdns-sd` stays the default on every other platform, and iOS advertises and browses the declared `_connetto-peer._tcp` through the system Bonjour service in `connetto-peer-apple`.
4. **Android hosting and joining** (step 3's Android part and step 6's Wi-Fi permissions, decisions 11 and 14 to 17), `startLocalOnlyHotspot` and the joining network request through `connetto-peer-android`'s Kotlin plugin, the hotspot tables, the per-socket binding, the gateway probe, the typed refusals naming a missing permission, and the demo hosting, joining and showing its peers, proven on emi with one A35 hosting and the other joining through its application, the runner tapping the approval (decision 16).
5. **The Bluetooth beacon and exchange on Android, without the central** (step 4's Android host part and step 6's Bluetooth permissions, decisions 18, 19 and 21), `BluetoothGattServer` and the legacy advertisement as host, decision 21's readiness on Android, the beacon codec, the framed exchange with rustls over a transport trait, `HotspotOffer` only after both sides proved their identity, and both tables, the joiner's driven through a scanning and connecting backend trait.
6. **The Android central** (step 4's Android joiner part, decision 20), the backend trait over btleplug 0.13.5, with `connetto-peer-android`'s `java_vm` and `use_application_class_loader` and btleplug's Java in its Gradle module (decision 22), proven on emi between the two A35s, one hosting and the other joining through the beacon and exchange.
7. **The text and QR fallback** (step 5, decisions 23 and 24), the `WIFI:` payload, its parser and the offer's three lines, the demo showing the code and the copyable payload and joining from a pasted one, with the reader requiring the closing `;;`, so a payload cut short in a message is refused and never read with a shortened password.
8. **The on-demand run** (step 7's first half, decision 4), `--every-join` on `connetto-android-proof`, every join in one run on the same signed-in phones, with its summary, proven by one run on the two A35s with every join green.
9. **Every other machine** (step 3, 4 and 6 for Windows, Linux, macOS, iPhone and iPad, and step 7's home run), one pull request per system, ordered handhelds first, since the feature is above all for handheld devices where the network is poor or absent. 9a, 9b, 9c and 9f are merged, 9d and 9e are parked.
   - 9a. **iPhone and iPad**, merging both halves in one pull request, since the devices at hand are an iPhone, an iPad and the Mac in one place, and the only end-to-end pair among them is the iPhone hosting and the iPad joining. Joining is the btleplug central over CoreBluetooth, `NEHotspotConfiguration` behind the system's join alert, and the gateway dial under iOS's local-network permission. Hosting is the typed Personal Hotspot and the beacon through `CBPeripheralManager`, which only an iPhone or a cellular iPad can do, and the house's iPad is the Wi-Fi model (`iPad15,7`). Apple lets an application's advert carry only a local name and service UUIDs, so the iPhone's beacon shape is decision 25's. The joined network carries no gateway, so the joined network's gateway is read from the routing table through `sysctl`, the iPhone's listener answers at 172.20.10.1, and iOS refuses an application's first connection to a local address with `EHOSTUNREACH` while it asks for local-network access, which decision 11's redial covers. A Personal Hotspot shows its name to devices outside the owner's account only while its pane is open, so the join asks for the network by name as a hidden one.
     **Amended (R77 decision 23).** Apple devices only join, so R77 slice 12 takes out the hosting half, the typed Personal Hotspot and the beacon through `CBPeripheralManager`, and keeps the joining half.
   - 9b. **Linux.** Hosting and joining through NetworkManager, the beacon on BlueZ, and the btleplug central, proven by a native client on pippo against a phone in radio range of it, since emi has neither Wi-Fi nor Bluetooth, with decisions 29 to 33.
   - 9c. **macOS.** Joining through CoreWLAN and the btleplug central, the Mac never hosting (decision 1), with decisions 34 and 35, proven by an unattended run of the iPhone's single-phone proof and all three joins.
   - 9d. **Windows**, parked. Hosting through a Wi-Fi Direct advertisement in legacy mode, joining through the WLAN API, the beacon through `GattServiceProvider`, and the btleplug central, with decisions 36 to 41, in four pull requests in this order.
     1. The Windows check job of decision 41 and the btleplug central widened to Windows, so the joiner's Bluetooth half builds and is checked from the start.
     2. `connetto-peer-windows` with hosting and joining (decisions 36 and 38) and `WindowsHotspotBackend`, every table row under a fake of the crate's I/O trait.
     3. The beacon and exchange through `GattServiceProvider` (decision 37) and the readiness through `Windows.Devices.Radios`, as `WindowsBluetoothBackend` under a fake.
     4. The Windows proof leg of decision 40 and its six-join run against a phone, which also records R74 proof 5's Windows `unproven` record, once decision 40's machine is at hand. The same machine measures whether a Windows Hello PRF credential survives a fingerprint re-enrolment, which R53 left unmeasured because its only Windows machine was lent. A credential that does not survive takes the bounded wipe and resync of `start_over` in [windows.rs](../crates/connetto-client/src/keyring/windows.rs).
   - 9e. **The recorded home run**, parked, across every local machine as decision 4's mesh, one round per machine that can host, every other machine joining and every pair linked.
   - 9f. **The handheld star**, the iPhone, the iPad and an Android phone, taken before 9d and 9e, since a field group carries handhelds and these three are the first that must work together offline. Two rounds, the Android phone hosting while the iPhone and the iPad join, then the iPhone hosting while the Android phone and the iPad join, and in each round every device links to every other over the one hotspot. One runner on the Mac drives the iPhone and the iPad through the XCUITest tapper and the Android phone, cabled to the Mac, through adb. It proves what no earlier slice has, an Apple device joining Android's local-only hotspot, an Android joiner reading the iPhone's UUID-only beacon (decision 25), and two joiners on one host at once, and R77 then carries data over this star first. An Android phone under a VPN it cannot bypass cannot dial out over a joined hotspot, so its client reports `JoinedNetworkBlockedByVpn` and stops redialling, while the other devices still reach it by dialling in.
     **Amended (R77 decision 23).** R77 slice 12 takes out the iPhone-hosted round, so the Android phone hosting while the iPhone and the iPad join is the star's one round, and an Android joiner reads a prefixless beacon only from slice 9d on.

### Done when

Two native processes with valid certificates discover each other on one network and hold an authenticated link, a device with an expired, revoked or foreign certificate is refused, a device with no shared network learns the hotspot through the Bluetooth exchange or the QR fallback and links, proven by tests on loopback, by the on-demand run on two attached phones, and by the recorded home run's mesh, in which every local machine that can host hosts one round while every other joins and every pair holds a link.

---

## R57: the demo feature gaps the export audit found

**Status.** IN PROGRESS. Steps 1 to 5 and 7 were found built in the demos on `examples/demo-support`, step 6 was found already fixed, and step 8 was built and merged. The remaining work is the human pass of the Proof, of which only the aggregate tracking a write has been watched by hand, on the Tauri app.

**Blocked on nothing.** `R54` claimed every demo carries every application-visible feature. It was true for what it audited and these are what it missed, so this is `R54`'s follow-through rather than a new idea.

**Changes state.** Client tables: none. Server tables: none. Wire messages: none, the step 8 `MutationRejectReason` surfacing riding the client's event stream. Archive format: none, the export pane exercising the archive as it stands.

### Purpose

A capability no demo drives is one nobody has held. That is the lesson `R42` and `R54` already paid for, since auditing the demos against the public API found five library defects a green test suite had hidden. Two of the gaps were worse than an absence, because a demo actively asserted the feature did not exist.

### Steps

The eight steps are all closed. Steps 1 to 5 and 7 were found built in the demos on `examples/demo-support`, a live `COUNT(*)` line in all four UIs, the passkey gate through `Membership::enrol_gate` in the Yew demo beside the Dioxus demo's own gate, the `SyncStatus`, `NonFatal` and `FullResync` status line in every UI, and the device-private tier in the desktop demo. Step 6 was found already fixed, both web demos propagating `await_db_worker_ready()`'s result with `?`. Step 8 was built and merged, `ClientEvent::MutationRejected` carrying the server's `MutationRejectReason` beside the rolled-back rows, the relay forwarding the worker's reason to the tab, and every demo printing it in its status line.

### Proof

Each item is demonstrated in the demo it drives, by a human running it, an aggregate that tracks a write, a gate that enrols, a status line that goes offline and back, a refused subscription that says why, a resync that announces itself, an archive from the desktop demo carrying two databases, and a refused write whose reason reaches the screen. Of the pass, the aggregate tracking a write has been watched by hand on the Tauri app, and the rest remains.

### Done when

Every item above is driven by the demo it names, and no demo comment claims a capability does not exist that the library provides.

### Out of scope

Making the demos runnable in CI, which `R55` settled, since they need a browser, a served bundle and a full stack, and their value is a human clicking them.

---

## R80: peer sync in every demo

**Status.** IN PROGRESS. Designed with the maintainer on 2026-11-14, decisions 1 to 6 below, and placed on the tabbed demo UI of `plans/demo-account-badges.md` on 2026-11-15. The demo's move onto connetto-schema, synql and diesel-builders, decisions 7 to 15, was designed on 2026-11-21 and 2026-11-22 as slice 3, ahead of the tabs. Slices 1 and 2 are merged. A retraction undoes a peer entry in the views' backing tables, since the receiver may be unable to read a row the author wrote, which slice 2's proof met when a teammate's order was retracted.

**Blocked on** R118 slices 1 to 6 for slice 3, the demo's move onto connetto-schema, and through it every later slice (decision 8). The demo UI's slices 5 to 7 (navigator, Connectivity tab, Log tab) also block slices 4 and 5, which put the photos and the courier offer into those tabs.

**Out of scope.** Windows. The camp flow serves handhelds where the network is poor or absent, and a Windows desktop rarely if ever needs it, so R76's slice 9d blocks nothing here.

**Changes state.** None of connetto's. Client tables, server tables, wire messages and the archive format stay as R78 and R79 left them (decision 1). The demo deployment's own tables move onto connetto-schema (decision 7).

### Purpose

R76 to R79 built the camp in the library and proved it in the harness and on phones through the demos' peer panel. The native demos already host and join a hotspot, discover and list linked peers, exchange peer writes, show a provisional row with its author and print retractions, on every target they build for. No demo offers a courier call or moves a photo over the link, so R78's courier and R79's media are capabilities no demo drives, which R54's rule forbids. The builder's content piece drives the outbox but takes no peer declaration and runs no media driver, so an application built through the builder cannot reach R79's media without wiring the driver itself.

### Decisions, taken with the maintainer

1. **R80 adds no stored or wire format.** A fetched file is R79's manifest and outboard rows, announced by `ContentEvent::Fetched`, and who holds what is R79's holder reports and `_connetto_content_custody`, so a table of completed media or a completed-media entry on the link would record what already stands.
2. **The content piece carries the peer declarations, and the native client runs the media driver.** `Content::with_peer_content(table, column)` takes R79's declaration with its `prefetch` and `replicate`, applied to the content client before it is shared, and a native client built with the `peer` feature takes its device's media port at connect and runs `drive_media` on it beside the outbox driver the piece already runs, so an application declares its columns and writes no driver code. A build that declares no peer content takes no port, and a port some other caller took first leaves the driver unstarted, which `NativeClient::media_port` already reports by answering `None`. Rejected: each application taking the port and spawning the driver, the same wiring copied into every application.
3. **The demos declare both photo columns, each replicated to three devices.** `photos.content_id` with `content_state`, and `photos.thumb_id` with `thumb_state` and `prefetch`, both `replicate(3, ...)`, declared once in `examples/demo-support`. A peer shows a teammate's thumbnail at once and fetches the full photo on tap through `resolve`, and a lost author's photo and thumbnail both reach the server, the thumbnail costing little budget. Every demo, native and browser, makes the thumbnail at stage with the `image` crate in `examples/demo-support`, JPEG and PNG decoding only, scaled to 256 px on the longest side and encoded as JPEG, staged before the full photo whose row names it. A photo is posted to the team picked in the Photos tab, so the account's teammates read it and an account with no team keeps it private (decided with the maintainer on 2026-11-14). The Photos tab shows each photo with its author's account badge and the sync mark of the demo UI's C1.
4. **The courier offer sits in the Connectivity tab, and its outcome in the Log tab.** The Connectivity tab lists `ClientEvent::CourierCandidates` as one row per author, the author's account badge with the sequences held, the bytes and the last verdict heard, each row with a Courier button calling `courier` for that author. The report and every `CourierNotices` entry become Log tab entries naming the settled, refused and kept counts and any retry wait, so the phone runners read the outcome from the Log tab.
5. **Each platform keeps the role the demos already enforce.** Linux and Android host and join, and the iPhone, the iPad and the Mac only join (R77 decision 23, R76 decision 1).
6. **The Tauri demo with the Leptos front end carries R80's demo work.** The Dioxus and Yew demos keep building and follow where the shared `View` lets them, with no work of their own (demo UI decision B11).
7. **The demo runs on connetto-schema (2026-11-21).** `examples/deployment` adopts the core schema of the [connetto-schema](https://github.com/connetto-rs/connetto-schema) repository, with the demo's own tables on top, each row joining the resource tree through `ownables`. The repository replaces R100.
8. **The schema moves first.** Slice 3 moves the demo onto connetto-schema and the generated models before slices 4 to 7, so the Photos tab, the courier offer and the grown runs are built once on the new schema.
9. **Private orders, team projects.** The demo seeds one organization, lab A. Each team gets one project, granted to the team, which holds its photos and team notes. Each user gets one personal project for that user's orders and order lines. This keeps today's visibility, so the R69 and R80 proofs keep their meaning.
10. **The move waits for R108's kind roles and R118, with no workaround.** The maintainer: "if there are blockers upstream, we wait for the blockers to clear. We do not want patches." The demo never logs in as a connetto-schema role and never routes one through `connetto_reader`, and it keeps R108's default kind names, which connetto-schema names (R118 decision 10).
11. **The sign-in hook registers users as `identity_writer`.** The reader role holds `identity_writer` with `INHERIT FALSE, SET TRUE`. The demo's hook runs `SET LOCAL ROLE identity_writer`, inserts the `users` row and runs `RESET ROLE`, all inside the sign-in transaction, so the row commits with the session or not at all. connetto-schema's trigger writes the `grantees` row.
12. **Display names live in a demo table beside `users`.** The demo adds `user_profiles (id` referencing `users`, `login_name)`. The sign-in hook inserts it as `identity_writer` in the same role switch as `users`, and the kinds that read `users` read it under the same rule, the caller and the users it shares an organization with. connetto-schema is unchanged.
13. **Generated models are committed and checked by regeneration.** A generator program under `examples/`, in its own workspace with its own `Cargo.lock`, runs synql over the demo's tables on top of connetto-schema's `DESCRIPTION` and writes a committed models crate under `examples/`. CI regenerates it and fails on any diff, as connetto-schema's "Generated crates" workflow does. Ordinary builds never run synql.
14. **Every demo table declaration uses the generated models.** Every hand-written declaration of the demo's deployment tables goes, in `demo-support`, `demo-tools`, `demo-stack`, the test harness and its tests, the web demos' tests and `wasm-smoke`, and every write goes through the generated diesel-builders builders. Test-only tables (`items`), connetto's bookkeeping tables (`_connetto_*`, `_cfs_*`) and `pg_roles` stay hand-written.
15. **The local tier's `notes` comes from the generator too.** The generator also reads `examples/demo-support/frontend.sql`, so the device-private `notes` model sits in the same committed crate and no demo table is declared by hand.

### Every event in every situation

The media driver of one native client is **D0** not wanted, no peer content declared or no `peer` feature, **D1** wanted but not running, **D2** running.

| Event | D0 | D1 | D2 |
|---|---|---|---|
| Connect with a device and peer content declared, the port free | n/a | take the port, spawn `drive_media`, enter D2 | n/a |
| Connect with no device, or the port already taken by another caller | n/a | stay, the port reads `None` | n/a |
| The client closes, logs out destructively or wipes its data | nothing | nothing | the port's client ends, `drive_media` returns, enter D1 |
| A link comes up, falls or is replaced | nothing | nothing | `drive_media` handles it (R79's Q, H and C tables) |
| A later connect after the client closed | n/a | as the first two rows | n/a |

The Photos tab holds rows and display sources while subscribed. Thumbnail resolution runs serially with row refreshes. Opening a full photo runs independently.

| Event or job | Subscribed | Ended |
|---|---|---|
| Initial snapshot or changed photo rows | Publish rows, then resolve each row's thumbnail | Nothing |
| `ContentEvent::Fetched` | Refresh thumbnail sources | Nothing |
| Other content event | Preserve sources and process status or refusal information | Nothing |
| Tauri content receiver lag | Refresh sources from the current snapshot | Nothing |
| Photo subscription closes | End subscription | Nothing |
| Content receiver closes | End content subscription | Nothing |
| Thumbnail resolution completes | Publish sources while the session still stands | Nothing |
| Full photo tap | Resolve `content_id` in an independent job | Nothing |
| Full photo resolution completes | Publish full preview | Nothing |
| Tab or session drops | Cancel owned jobs and subscriptions | Nothing |

Browser object URLs remain owned by the displayed sources.

### Steps

1. The Tauri demo carries the camp flow per R54's rule, on Android, iOS, iPadOS, macOS and Linux, meaning hosting or joining a hotspot, discovery, exchange, provisional display with provenance, retraction display, the courier offer, and photos over the link with their thumbnails prefetched and both replicated, each in its tab of the demo UI.
2. The on-demand phone run grows to the full camp flow, and a recorded home run exercises it before the phase closes, R76 decision 4's mesh over pippo on Linux, the Mac, the iPhone, the iPad and the Galaxy M52.
3. The gate section and CI gain whatever new legs the peer crates added.
4. The demo's deployment moves onto connetto-schema, its models generated by synql through diesel-builders (decisions 7 to 15).

### Slices

One pull request each, in this order, each green and useful on its own. Slices 4 and 5 follow the demo UI's slices 5 to 7.

1. **The builder's media driver** (decision 2). `Content::with_peer_content` with its `prefetch` and `replicate`, and the native client taking the media port at connect and running `drive_media`, with the event table above, proven Docker-gated in the harness by two builder-built clients on loopback, one fetching the other's photo through `resolve` with no driver code of its own.
2. **The demos' photo declarations and thumbnails** (decision 3, no screen). The two declarations and the thumbnail made at stage in `examples/demo-support`, proven Docker-gated in the harness by two clients built with the demo's declarations on loopback, a photo staged offline on one reaching the other's thumbnail through `ContentEvent::Fetched` with no server.
3. **The demo on connetto-schema** (step 4). One pull request, since every demo table changes shape and every declaration moves with it. `examples/deployment` on connetto-schema with the seed of decision 9 and `user_profiles`, the sign-in hook as `identity_writer`, the generator with its committed models crate and the CI regeneration check, and every declaration of decision 14 replaced. Proven by the demo, harness and browser suites passing on the new schema, slices 1 and 2's proofs among them, and by a builder insert uploading and reaching a teammate's replica.
4. **The Photos tab over the link** (decisions 3 and 6). The tab with its badges, sync marks and the event table above, proven by the on-demand run's two phones, a photo taken offline on one showing its thumbnail on the other at once and its full image on tap.
5. **The courier offer** (decision 4). The candidate rows in the Connectivity tab and the Log tab entries, proven by the on-demand run, one phone's offline note reaching the server through the other.
6. **The grown runs** (step 2). `connetto-android-proof`'s on-demand run and `connetto-ios-proof`'s star walk the Photos, Connectivity and Log tabs for the photo and courier legs, and the recorded home run over the five machines closes the phase.
7. **The CI legs** (step 3). The emulator leg runs the grown camp walk on the Tauri demo, and the gate section names every new leg.

### Done when

The demo runs on connetto-schema with generated models, and the camp flow runs through the Tauri demo on pippo, the Mac, the iPhone, the iPad and the M52 in the recorded home run, and in the on-demand run on two attached phones, a photo authored offline showing on a teammate's device in camp and reaching the server through a teammate's courier.

---

## R107-MySQL: refused tables on MySQL and MariaDB

**Status.** NOT STARTED. Parked by the maintainer until resumed, since other work is more pressing. Which Maxwell producer the source reads is open.

**Changes state.** None. The phase builds in subql, and connetto's server reads PostgreSQL only.

### Purpose

[R107](https://github.com/connetto-rs/connetto-rs/blob/6494d7b686b81ad88c771a4c7734bfdc006a2b6e/plans/master-implementation-plan.md#r107-schema-changes-under-running-servers) slice 2 rests on subql's drift guard, which refuses only the tables whose live shape no longer matches the catalog. The guard covers subql's PostgreSQL and SQLite sources. subql folds Maxwell's JSON for MySQL and MariaDB, but no `CdcSource` reads it and no `LiveCatalog` loads a MySQL table, so a subql consumer on MySQL or MariaDB has no guard.

### Decisions, taken with the maintainer

1. **A Maxwell source in subql.** MySQL and MariaDB get a `CdcSource` reading Maxwell's JSON from a producer, so the drift guard covers them unchanged. Maxwell's `table-alter`, `table-create` and `table-drop` messages are its schema signals.
2. **The live read over `my_diesel`.** A MySQL table's live shape loads through subql's diesel-based `LiveCatalog` implemented over `my_diesel`, as PostgreSQL's loads over `pg_diesel`, never through a hand-typed `information_schema` query.
3. **The row image is checked at connect.** MySQL's `binlog_row_image` is a server and session setting with no per-table counterpart, so the Maxwell source checks it once when it connects.
4. **Collations compare under MySQL's rule.** A column's catalog and live collations compare through sql-traits' MySQL rule, [sql-traits #514](https://github.com/connetto-rs/sql-traits/pull/514).

### Steps

1. The Maxwell `CdcSource` in subql.
2. The `LiveCatalog` over `my_diesel` in subql, once `my_diesel` exists.
3. The MySQL collation verdict, over step 2's live read.

### Proof

Against MySQL and MariaDB servers streamed through Maxwell, a column dropped under a running subql consumer refuses that table while another table keeps flowing, on the `table-alter` message, at reconciliation and again at the next start.

### Done when

A subql consumer on MySQL or MariaDB refuses only the tables a schema change touched, as it does on PostgreSQL and SQLite.

---

## R21: one page codec on both backends

**Status.** IN PROGRESS, ten decisions below. Slices 1 to 4 are built, and both targets run SQLCipher 4.22.0 on SQLite 3.55.0.

**Blocked on nothing.** Slice 5 waits on a release of a change already merged upstream, listed under [Upstream dependencies](#upstream-dependencies).

**Changes state.** Client tables: none. Server tables: none. Wire messages: none. Archive format: none. Every replica, tier and shared store file is in the SQLCipher 4 format with decision 9's cipher page size on both targets.

### Purpose

Both targets compile SQLCipher from one `sqlcipher-src` release, natively through `libsqlite3-sys` and in the browser through `sqlite-wasm-rs`, so one source, one explicit format and one SQL capability set hold on both and a file written on one opens on the other.

### Decisions

1. **One codec source.** Both targets build SQLCipher from the same exact `sqlcipher-src` release, which `libsqlite3-sys` and `sqlite-wasm-rs` each pin with `=`. Native builds keep their platform crypto provider, OpenSSL, CommonCrypto, or vendored OpenSSL on Android and Windows, and the browser uses LibTomCrypt. Rejected, SQLite3MC with ChaCha20-Poly1305 on both targets, whose native half needs a `bundled-sqlite3mc` feature `rusqlite`'s maintainer declined in [discussion #1908](https://github.com/rusqlite/rusqlite/discussions/1908).
2. **One explicit format.** Each encrypted open declares the SQLCipher 4 compatibility settings and decision 9's cipher page size after the raw key and before the first schema read, and both targets prove the codec through `PRAGMA cipher_version`. An `ATTACH` keys the database and reads its schema in one statement, with the settings SQLCipher holds as process-wide defaults, so connetto sets those defaults to SQLCipher 4 before every attach. The cost is that an application's own SQLCipher database keyed later in the same process takes SQLCipher 4 settings unless it declares others. The defaults are shared by every thread, so an application changing them between connetto's statement and its `ATTACH` can still make that attach fail. Rejected, relying on SQLCipher's built-in defaults for attachments, which an application changing them breaks.
3. **Recovery owns unreadable files.** A file that fails the declared format reports `ReplicaUndecryptable` and takes chapter 14's recovery, and device-local rows cross a format change through the R26 export and import. No migration code ships, since no deployment exists.
4. **Published releases first, pinned revisions meanwhile.** Native takes `libsqlite3-sys` 0.41 from crates.io with `bundled-sqlcipher`, or `bundled-sqlcipher-vendored-openssl` on Android and Windows, and the browser takes `sqlite-wasm-rs` 0.7 with `sqlcipher`. A change no release carries yet comes from a fork revision pinned through `[patch.crates-io]` in every affected workspace, and a published `connetto-client` waits for the release.
5. **Providers own compiled APIs.** The compile options are recorded separately for each target, with the differences in platform integration, crypto provider, compiled C API surface and defaults overridden at open justified. Connetto's resulting connection behaviour is what gets verified, and matching `PRAGMA compile_options` output is not a correctness criterion.
6. **Hardening applies to owned connections.** Extension loading is off on every connection. The SQL function is off by default, and the hardening pass turns off the C API, which a build with the native loader leaves on. Native opens and attachments of a file use a `cache=private` URI, `:memory:` keeps its private behaviour, and the process-global cache policy is left alone. R18's hardening is preserved, and no downstream compile-removal feature is requested.
7. **One SQL capability set through build-time flags.** Both targets compile one flag list, natively through `libsqlite3-sys`'s `LIBSQLITE3_FLAGS` and in the browser through `sqlite-wasm-rs`'s `SQLITE_WASM_RS_FLAGS`, released in 0.6.2. The list gives each build what only the other had, the math functions, FTS3 and FTS4 with the enhanced query syntax, SOUNDEX, STAT4, `sqlite_offset`, and the `bytecode`, `tables_used`, `sqlite_dbpage` and `sqlite_stmt` tables, while FTS5, R*Tree, `dbstat`, JSON, the session extension and the preupdate hook are on in both. Connetto's workspaces read the list from the root `.cargo/config.toml`, an application on a published `connetto-client` copies that block, and the first open refuses a build missing any listed capability with `CapabilityMissing`, as it refuses a build without the codec with `CodecMissing`. Rejected, per-capability Cargo features, which need combinatorial testing, and enabling the list unconditionally inside the wrappers, which imposes it on every other user.
8. **Foreign keys are R92's.** Native enforces them by compile default and the browser does not, and R92 keeps enforcement on at every open on both. This phase preserves that and introduces no foreign-key policy.
9. **Page and cache sizes are measured.** 4096-byte and 8192-byte cipher pages are compared on representative native and browser workloads. The cache setting with the best measured latency wins, lower memory breaking ties within measurement noise, and the accounting counts every attached database. The chosen page size is declared at every encrypted open, and a negative `PRAGMA cache_size` is applied after it.
10. **Releases retire pins.** Each pin records its source revision, the change it carries and the release that retires it. The first release carrying the change replaces the pin and the proof reruns. A cipher major or file-format change needs its own decision.

### Delivery slices

Each slice is one pull request with its behaviour proof and the chapter updates it implies.

1. **The native codec from the registry**, merged as [#402](https://github.com/connetto-rs/connetto-rs/pull/402). `libsqlite3-sys` builds SQLCipher from `sqlcipher-src`, and the root `.cargo/config.toml` sets `LIBSQLITE3_FLAGS`.
2. **The browser on `sqlite-wasm-rs` 0.7**, on `sqlite3mc`. [#728](https://github.com/connetto-rs/connetto-rs/pull/728) carries `sqlite-wasm-vfs` 0.3 with its `sahpool` feature and the file-management API in `connetto-web`, whose `storage.rs` calls the unsafe `MemVfsUtil::get` under one `expect(unsafe_code)` with its reason, the crate denying `unsafe_code` everywhere else. `SQLITE_WASM_RS_FLAGS` sits beside `LIBSQLITE3_FLAGS`, and `crates/connetto-web/tests/sql_capabilities.rs` queries each capability it adds in a browser.
3. **One codec and one open contract.** [#433](https://github.com/connetto-rs/connetto-rs/pull/433). The browser selects `sqlcipher`. `cipher::unlock` declares the SQLCipher 4 settings and the page size on the main database of both targets, `harden.rs` sets the process-wide defaults before every attach, and every opened or attached store takes the measured cache size. One `PRAGMA cipher_version` probe serves both targets, and a database's URL names only its storage VFS. Every workspace pins `libsqlite3-sys` to the merge of [rusqlite #2033](https://github.com/rusqlite/rusqlite/pull/2033), `bf5fe478`.
4. **The capability and hardening proof.** `capabilities.rs` asks SQLite once per process for each listed flag through `sqlite_compileoption_used()`, and the first open fails with `CapabilityMissing` naming the missing ones. The capability queries in `tests/shared/sql_capabilities.rs` run on both targets. `connetto-sqlite-proof` holds the native tests that call SQLite's C API, extension loading denied by both routes and private caches for main and attached databases while the process shares caches. Rejected, probing each capability by behaviour at every open, which needs scratch full-text and `ANALYZE` tables on every start.
5. **Pin retirement.** The `libsqlite3-sys` pin of slice 3 goes with the first release carrying rusqlite #2033, which builds the `sqlcipher-src` 422.0.0 that `sqlite-wasm-rs` 0.7.1 builds.

### Steps

1. Before slice 3, measure on real native files and browser OPFS. The harness lives in scratch and is never committed, and its numbers are recorded in this section and never become test thresholds. Settled with the maintainer on 2026-12-17 and 2026-12-18.
   - **Workload.** Connetto's own SQLite operations on the demo schema, with no server. Rejected, the full demo stack, whose network and server noise swamps page-cache effects, and SQLite's speedtest1, which has no sessions or attachments.
   - **Sizes.** Replicas of 2, 16 and 64 MiB, about 8k, 77k and 314k demo rows, below, inside and above the top of the cache sweep, with the device tier and the shared store each 1/8 of the replica. Rejected, one 16 MiB replica, and 4 and 64 MiB.
   - **Grid.** 4096-byte and 8192-byte cipher pages against SQLite's `-2000` KiB default cache and 4, 8, 16 and 32 MiB, on both targets. `cache_size` is per schema, so the replica and each attachment get the setting.
   - **Medium.** The grid runs on tmpfs, with native replicas and Chrome's profile, which holds OPFS, in `/dev/shm`. On the shared NVMe disk about 90% of a run waits on fsync under SQLite's default `synchronous = FULL`, a wait no page or cache size changes that varies 6 to 15% between runs. Pages written are recorded per run. After the pick, 30 NVMe runs per page size at the picked cache, for every replica size and target, are recorded beside the grid. Rejected, the grid on NVMe, and tmpfs with no disk runs.
   - **One run.** A sync-day sequence over a copy of a fixture built once per page size and replica size. It opens and keys the replica with both attachments, applies a server changeset over 5% of the rows, and runs 1,000 writes the outbox captures and 500 live-query reads, interleaved two writes per read. Each step's time is recorded and the total is the run's latency. Rejected, separate runs per operation, and reads only.
   - **Cold and warm.** A cold run opens a fresh native process or browser worker, so SQLite's cache starts empty while the OS file cache stays warm, since dropping that cache needs root natively and no browser can. A warm run is a second sequence on the connection the cold run left open, with its own changeset and write keys. Each cell gets 30 runs in random order, recording median and p95 latency, cache hits, misses and spills from `sqlite3_db_status`, and memory across the replica and its attachments.
   - **The pick.** Cold and warm days are separate cells. Each cell's median is divided by the best median of its target, replica size and day. One page size wins on the geometric mean of those ratios over both targets, all three sizes and both days, because the file format must match across targets. The cache size is picked per target the same way. Settings whose bootstrap 95% confidence intervals of the median overlap are tied, and the lower memory wins a tie. Rejected, the browser alone deciding the page size, a fixed 5% tie band, cold and warm totals summed per run, and either day alone deciding.
   - **Result, page size.** 4096 bytes, scoring 1.195 (95% interval 1.192 to 1.203) against 1.287 (1.283 to 1.296) for 8192. With each page size at its fastest cache the scores are 1.006 and 1.095. A score is the geometric mean of the ratios to the best median, so 1 is the best.
   - **Result, cache size.** 32 MiB in the browser and 16 MiB natively, where 32 MiB ties and takes more memory. Scores at the 4096-byte page, with SQLite's default first.

     | Target | 2000 KiB | 4 MiB | 8 MiB | 16 MiB | 32 MiB |
     |---|---|---|---|---|---|
     | Browser | 1.844 | 1.446 | 1.230 | 1.034 | 1.003 |
     | Native | 1.280 | 1.160 | 1.068 | 1.016 | 1.016 |

   - **Result, NVMe.** The page sizes tie on disk, 1.045 (1.014 to 1.091) for 4096 bytes and 1.014 (1.008 to 1.075) for 8192. The browser runs shared a heavily loaded machine. Median and p95 seconds per run at the picked caches follow.

     | Target | Replica | Day | 4096 median | 4096 p95 | 8192 median | 8192 p95 |
     |---|---|---|---|---|---|---|
     | Browser | 2 MiB | cold | 32.3 | 61.7 | 27.4 | 75.4 |
     | Browser | 2 MiB | warm | 33.9 | 52.5 | 29.9 | 72.4 |
     | Browser | 16 MiB | cold | 35.2 | 85.0 | 38.2 | 65.1 |
     | Browser | 16 MiB | warm | 37.3 | 61.1 | 35.8 | 77.6 |
     | Browser | 64 MiB | cold | 54.6 | 76.5 | 49.2 | 83.4 |
     | Browser | 64 MiB | warm | 51.0 | 79.8 | 49.7 | 78.6 |
     | Native | 2 MiB | cold | 5.9 | 10.0 | 6.1 | 9.1 |
     | Native | 2 MiB | warm | 5.9 | 10.0 | 6.0 | 10.6 |
     | Native | 16 MiB | cold | 8.2 | 11.7 | 8.4 | 12.2 |
     | Native | 16 MiB | warm | 8.0 | 12.2 | 8.1 | 11.6 |
     | Native | 64 MiB | cold | 18.2 | 23.0 | 17.2 | 20.9 |
     | Native | 64 MiB | warm | 16.6 | 21.3 | 16.4 | 20.8 |
2. Build the slices in order with failing-before and passing-after behaviour tests, keeping the encrypted open ordering and R92's enforcement intact.
3. Update chapters 13 and 14 with each built slice, chapter 13 showing the flag block an application copies.

### Proof

1. A native-written encrypted replica and tier open in the browser with identical rows, and browser-written files open natively. The browser proof uses real OPFS and its in-memory fallback, including close and reopen.
2. The raw 32-byte key opens without a passphrase KDF, a wrong key fails the first schema read, and neither plaintext markers nor schema text appear in the encrypted file bytes.
3. `PRAGMA cipher_version` and `sqlite_version()` match the common source on both targets, and a build on plain `bundled` reports `CodecMissing`.
4. The cipher settings and page size agree on every encrypted open, attachments included, on both targets and after an application changed SQLCipher's process-wide defaults. The cache settings agree after create, reconnect and reopen.
5. Extension loading stays denied on every connetto-owned connection, including a native build containing the loader, and private caches isolate main and attached databases when another consumer enables the process-global shared cache.
6. Consumer-visible queries prove the capability set on both targets, and a build without the flag list fails its first open with `CapabilityMissing`. Target-specific `PRAGMA compile_options` expectations support diagnosis and do not replace behaviour.
7. Session capture, `sqlite3changeset_apply_v3`, `encrypted_replica`, tier writes, recovery, export and import, and R18's hardening stay correct.
8. Linux, Android, Apple and Windows builds keep their crypto provider, changed browser surfaces pass a real browser smoke run, and changed native surfaces pass the platform gates.
9. After each pin retires, the registry graph resolves without the patch entry and the same storage, hardening, capability and version proof reruns in every affected workspace.

### Done when

One SQLCipher source, one explicit format, measured runtime settings and the shared SQL capability set work on both targets, with connection hardening, private caches, file interchange and persistent reopen proven, the build differences documented, chapter 14 accurate, and every remaining pin tied to the release that retires it.

### Codec and pragma API cleanup

The local codec statements, including the device-key attach the shared store uses, are raw SQL for now. Their removal is required once [`diesel-sqlite-cipher`](https://github.com/connetto-rs/diesel-sqlite-cipher) and Diesel's typed SQLite pragmas, the series from [diesel-rs/diesel#5321](https://github.com/diesel-rs/diesel/pull/5321) on, are usable together in connetto's dependency pins on native and browser targets. The prerequisite includes borrowed quoted text and secret-safe query diagnostics. Compatible fork pins can satisfy it without a published Diesel release.

| Owner | Required cleanup |
|---|---|
| `diesel-sqlite-cipher` | Replace `cipher.rs`'s `raw_key_literal`, `unlock_statement` and the raw codec probes with typed codec operations, and remove the local key formatting. |
| `diesel-sqlite-cipher` | Replace the raw keyed attachment statement inside `harden::attach_keyed_in_window`. Keep connetto's attachment permission window and the resealing on success and failure. |
| Diesel | Replace the raw `journal_mode`, `case_sensitive_like` and `defer_foreign_keys` statements in `connetto-client/src/lib.rs`, and the `schema_cookie` and `harden::attached_count` pragma queries, with typed APIs. Remove the obsolete pragma result structs and formatting. |
| Diesel | Replace `pragma_table_info` in `connetto-client/src/replay.rs`'s `table_shape`, its `defer_foreign_keys` read and writes, and the `defer_foreign_keys` statement of `connetto-web/src/relay.rs`'s local-tier transaction with typed APIs. Remove the obsolete pragma result structs and formatting. |

Connetto retains key custody, store naming, unlock ordering, wrong-key validation, attachment hardening and browser VFS selection. Existing typed Diesel calls stay typed. Deployment DDL emitted by pg2sqlite remains pg2sqlite's responsibility. Remove obsolete helpers and comments throughout the consumers without retaining a parallel raw-SQL path.

The local key statements can expose key material through Diesel instrumentation or debug query formatting. Zeroizing rendered text and binding the attachment key do not provide diagnostic redaction. Adoption must prove that key literals and binds stay absent from debug output, errors and instrumentation, including instrumentation installed at connection establishment.

Completion requires native and headless-browser proof of encrypted replica opens, two identities reading and writing one independently keyed store, rejection of wrong keys without occupying the attachment name, and resealing after failed attachment. Preserve missing-codec rejection, codec compatibility, per-open connection settings and transaction-scoped foreign-key deferral.

## R108: caller kinds as database roles


**Blocked on R99, for the two bot kinds.** pg2sqlite and rls2fga take the answers of which policies apply to a role, which privileges gate a command, what `current_user` means and how a session setting is typed and split from one deployment description in sql-traits (merged as sql-traits #213), with privileges per command and column and the policies PostgreSQL applies to an acting role, so each rule exists once. The server reads the roles, memberships, grants and helper functions its translation needs from the live database, through the `PgDieselDatabase` R107 loads at boot and reloads at each marker row ([#616](https://github.com/connetto-rs/connetto-rs/pull/616)). The `bot_installation`, `bot` and `delegated` kinds take effect once R99 gives bots their logins.

**Changes state.** Client tables: the replica holds one schema for every kind, with the refusals of each kind's role recorded in it and a marker column on a table whose unique key some kind may not read. Server tables: none of connetto's. The deployment adds a third document, its kind roles and their grants, which its migration applies and the build translates into the replica. Wire messages: a refusal reason naming a table and a kind, for a subscription and for a write. Archive format: none.

### Purpose

Every caller reaches Postgres through connetto's one reader role, and a policy tells callers apart only through the settings connetto binds (`app.user_id`, `app.subjects`, `app.bot_list`). Both translators settle a policy's `TO` clause against the reader role, so a policy written `TO app_admin` serves no connetto caller and is logged at startup and left out, while one the reader is subject to serves every caller alike. This phase gives each kind of caller its own database role, so policies can name kinds and table grants can differ per kind.

### Decisions, taken with the maintainer

1. **Five kind roles, flat.** Anonymous callers, signed-in users, an installation acting as itself, an app acting as itself, and an agent acting for a user under a consent (R99 decision 9), by default named `anon`, `authenticated`, `bot_installation`, `bot` and `delegated`, each renameable in the server builder. No kind implies another, as in Hasura's flat model ("Roles in Hasura are defined in a flat, non-hierarchical model"), so a rule for every caller has no `TO` clause. A role per user is rejected, and so is a role bypassing row-level security in the manner of Supabase's `service_role`, whose own guide warns that "A leaked secret key exposes all of your project's data". connetto's callers are devices, and a machine acting through connetto comes as a bot or an agent, held to its list. `delegated` exists so a grant can refuse an agent what its user may do, such as writing consents, apps, share links or invitations.
2. **Finer states stay settings.** Share keys, the bot list, and any later assurance level or attestation stay in the settings connetto binds, as Supabase keeps anonymous sign-ins and MFA as claims under one role.
3. **The switch is per transaction.** The reader role holds every kind role `WITH INHERIT FALSE, SET TRUE`, since Postgres applies a `TO` clause by `has_privs_of_role` and an inherited membership would apply every kind's rules before any switch. `CallerBinding` runs `SET LOCAL ROLE` beside the settings it binds today, so no path runs a caller's statements as the bare reader role.
4. **A `TO` clause is settled against connetto's caller roles**. A policy every caller role reaches applies to every caller, one some reach is scoped to those kinds, and one no caller role reaches, such as a policy for an admin tool that logs in outside connetto, is left out of connetto's model and of the replica and reported, never refused. Every refusal runs before anything is written to OpenFGA. Until the kind roles exist, the reader role is the only caller role.
5. **The kind roles and their grants follow the live database.** The deployment's migration creates the kind roles and applies their grants from a third document, which the build translates into the replica. The server reads the live roles, memberships, grants and helper functions from the `PgDieselDatabase` R107 loads for the policies, sql-traits computes each kind's privileges from them, and a marker row reloads them with the policies (R107). A live grant that differs from the document is followed, never refused, and a device keeps the grants its replica was built with until the next app update, as with a live policy change. At startup the server refuses a kind role that can log in, is `SUPERUSER` or `BYPASSRLS`, belongs to `pg_read_all_data` or `pg_write_all_data`, or is held by the reader role with inheritance. It also refuses a kind role that owns a table the schema declares or inherits the privileges of its owner (`pg_has_role(kind, owner, 'USAGE')`), since PostgreSQL skips an owner's policies unless the table forces row-level security, and sql-traits answers every table as owned by a role other than each acting role. A deployment that shares a role name with another API on the same database, such as Supabase's own `anon`, renames connetto's kinds, since that API's grants would otherwise reach connetto's callers.
6. **connetto's own bookkeeping is never granted to a kind.** The write path writes `_connetto_writers`, `_connetto_settled` and `_connetto_session_writers` after `RESET ROLE`, back under the reader role, in the same transaction as the caller's change.
7. **The registry tables are granted per kind.**

   | Table | `anon` | `authenticated` | `bot_installation` | `bot` | `delegated` |
   |---|---|---|---|---|---|
   | `connetto_registration_codes` | none | create and read its own | none | none | none |
   | `connetto_bots`, `connetto_bot_lists` | none | read | read its own bot | read its own rows | read its own bot |
   | `connetto_installations`, `connetto_installation_optional_tables` | none | read and write as admin of the owner served | read its own | read its own | read its own |

   R118 moves these tables into connetto-schema's core, with the consent table of R99 decision 9 beside them, and its grants by kind carry this table (R118 decisions 10, 12 and 14).

8. **A command a kind lacks is refused up front.** A subscription to a table the kind cannot read is refused at subscribe with the new reason, and a write it cannot make is refused before it is applied and settles as refused. The device refuses both first, from the refusals its replica records for the kind's role. A `permission denied` that still arrives is classified through R106 as a permanent refusal and never retried.
9. **One replica schema serves every kind.** pg2sqlite translates once for the five roles, and the SQL it emits asks the function `connetto_acting_role` which role the connection acts as. Policies, memberships, table and column grants, `NOT NULL` and `current_user` are decided per connection through it. The client registers the function on every replica connection with the role the bundle names for its kind, and loads the refusals recorded for that role, so a statement on a table or column the role holds no privilege on is refused when SQLite prepares it. A role the replica records nothing for refuses the open.

   Every table is stored with every column. A column the kind cannot read is stored as `NULL`, and a unique key some role cannot read keeps its native index, with a marker column where two such `NULL`s would conflict. The client never records or uploads the marker. SQLite evaluates no gate over an empty table or when an index probe finds no candidate row, so there a statement under a role outside the deployment returns nothing and writes nothing without an error. Translation refuses a deployment whose kind roles resolve to different time zones.

   Each replica file holds the rows of one kind only, since an anonymous caller runs in memory and signing in opens the file named from the identity. The version covers the role each kind acts as, so renaming one asks for a new build.
10. **Each check tells OpenFGA the caller's kind**. The kind belongs to the connection, not to the person, since one share key may be held by an anonymous and by a signed-in caller. So no kind is stored as a fact. Each check carries the caller's kind as a contextual tuple, the pattern of OpenFGA's token-claims guide, which `BatchCheck` accepts per item, and connetto's local answers take the kind as an input in the same way.
11. **The deployment's migration creates the kind roles.** connetto applies no server DDL ([R107](https://github.com/connetto-rs/connetto-rs/blob/6494d7b686b81ad88c771a4c7734bfdc006a2b6e/plans/master-implementation-plan.md#r107-schema-changes-under-running-servers) decision 9), so a missing kind role refuses startup.
12. **connetto binds `''` for a setting that may be unset.** connetto's absent marker `connetto:absent:<hex>` fails a `uuid` cast, so on connetto-schema every anonymous caller and every caller without a share key would fail on Postgres 18. connetto binds `''` for every setting the deployment description declares may be unset, which Postgres and connetto-schema read as absent through `NULLIF`, and keeps the marker only for settings declared always bound. A deployment may also declare an identity that may be unset a `uuid`, since rls2fga translates a `uuid` cast of the identity only for a value declared that type, which connetto-schema's policies need.
13. **connetto declares every setting connetto-schema reads.** pg2sqlite refuses a policy reading a setting the deployment description does not declare, so connetto-schema translates only once its eight settings are all declared. Besides its own three, connetto declares the six connetto-schema reads, as connetto-schema declares them, each one a request may leave unset: the installation pair (`app.installation_namespace_id`, `app.installation_id`) and the app pair (`app.app_namespace_id`, `app.app_id`) as `uuid`, each pair set together, `app.link_ids` as a JSON array of objects keyed by `namespace_id` and `id`, and `app.verified_email` as text. Each has a replica function. No request binds them yet, so the server and every replica read each as unset. R99 binds the installation pair, R118 slice 6 binds `app.link_ids`, R118 slice 7 binds `app.verified_email` and R118 slice 8 binds the app pair.

### Slices

1. **Refusals before OpenFGA.** Step 1. Merged.
2. **One deployment description.** Step 2, in two pull requests. The first builds the description from the roles document and hands it to both translators, and waits on subql's follow-up to rls2fga's acting roles, which every check now states. The second is the preflight refusals of the reader role. Merged as [#498](https://github.com/connetto-rs/connetto-rs/pull/498) and [#609](https://github.com/connetto-rs/connetto-rs/pull/609).
3. **The kind roles.** Steps 3 to 5. Merged with slice 4 as [#622](https://github.com/connetto-rs/connetto-rs/pull/622). The two bot kinds take effect once R99 gives bots their logins.
4. **The replica schema.** Step 6. The kinds reached the client in [#622](https://github.com/connetto-rs/connetto-rs/pull/622), and [#782](https://github.com/connetto-rs/connetto-rs/pull/782) serves them all from one schema.
5. **Refusing what a kind lacks.** Step 7. An insert's `NULL` in a column the kind holds no `INSERT` on counts as not assigned, and the server leaves that column out of its `INSERT` through sqlite-diff-rs's `Adapter::omits_from_insert` ([connetto-rs/sqlite-diff-rs#131](https://github.com/connetto-rs/sqlite-diff-rs/pull/131)). Merged as [#629](https://github.com/connetto-rs/connetto-rs/pull/629).
6. **Unset settings bound empty.** Step 8. Merged as [#614](https://github.com/connetto-rs/connetto-rs/pull/614).
7. **A kind reading part of a table.** A row subscription from a kind that may `SELECT` only some columns of a table is served with rows narrowed to those columns, in its snapshot, its live patches and its catch-up. The replica stores the columns the kind cannot read as `NULL`, since pg2sqlite holds `NOT NULL` there for the reading roles alone, and pg2sqlite leaves to the server a foreign key into a column the kind cannot read ([connetto-rs/pg2sqlite#624](https://github.com/connetto-rs/pg2sqlite/pull/624)). A live update touching only hidden columns of a row the subscription keeps sends it nothing, through subql's kept-row verdict ([connetto-rs/subql#357](https://github.com/connetto-rs/subql/pull/357)), and a catch-up still sends the narrowed patch. The subscription also follows the columns the table's read policies read ([connetto-rs/rls2fga#306](https://github.com/connetto-rs/rls2fga/pull/306), [connetto-rs/subql#361](https://github.com/connetto-rs/subql/pull/361)), so an update to such a column alone takes the row back from the kind or sends it, and subql judges the row's previous version on its own image ([connetto-rs/subql#365](https://github.com/connetto-rs/subql/pull/365)). Merged as [#639](https://github.com/connetto-rs/connetto-rs/pull/639) and [#654](https://github.com/connetto-rs/connetto-rs/pull/654).
8. **connetto-schema's settings declared.** Step 9, on the pins of pg2sqlite, sql-traits and sqlparser `main` that connetto-schema's helper sets need. Merged as [#691](https://github.com/connetto-rs/connetto-rs/pull/691).

### Steps

1. Every startup refusal runs before connetto first writes to OpenFGA, so a refused deployment leaves the store untouched, the replica translation's included. A refusal names the policy and the role it could not settle, never a translator's builder call. Every `rls2fga` note that leaves the boot running and asks something of the operator or names whom the rules do not reach is logged as a warning, apart from the check parameter connetto supplies itself.
2. connetto builds sql-traits' deployment description once, with the reader role as the only acting role and its three settings declared always bound, and hands it to pg2sqlite at build time and to rls2fga at boot. The reader role comes from the roles document, which the build and the server both parse and which must create it, while connetto's bookkeeping grants stay in a document neither translator reads. Every OpenFGA check states the reader role as the acting role, since rls2fga gates every relation on it. A policy for a role outside connetto is then reported and left out on both sides instead of refusing startup through pg2sqlite. In a second pull request, preflight refuses a reader URL whose `session_user` or `current_user` is another role than the one the description names, since a role setting on the login role switches `current_user`, and a reader role that owns a table the schema declares or inherits its owner, as decision 5 refuses it for a kind role.
3. The server builder takes the five kind role names. Preflight reads the kind roles from the live model and refuses a missing one and the attributes of decision 5, and the five kinds become the description's acting roles.
4. `CallerBinding` switches to the caller's kind role, and the write path resets to the reader role for connetto's bookkeeping.
5. The server translates with each kind's live privileges, every check, remote and local, carries the caller's kind per decision 10, and a marker row reloads grants and memberships with the policies.
6. `connetto_translate` translates once per table placement for the five roles, the bundle carries one replica and the role of each kind, and the client opens it acting as the role of its kind.
7. The subscription and write refusals of decision 8, and the client's error for a table or column its kind may not use.
8. The deployment description declares, per setting, whether it may be unset, and for the identity whether it is a `uuid`, and `CallerBinding` binds `''` for an unset setting so declared and the absent marker for one declared always bound (decision 12).
9. The deployment description declares the six settings of decision 13 with their replica functions, the client registers each function answering `NULL` on every replica connection, and translation of a deployment reading them succeeds for every kind.

### Proof

Docker-gated. A deployment refused at startup leaves the OpenFGA store untouched. A policy `TO support_staff` for a role outside connetto is reported and serves no connetto caller, in OpenFGA and on the replica alike. With the five kind roles and grants that differ per kind, an anonymous caller's write to a table it may only read is refused before the database, its subscription to a table it may not read is refused at subscribe, and its replica refuses that table, while a signed-in caller reads and writes both from the same schema. Both hold with every kind role renamed. A kind reading part of a table is delivered its columns beside a kind reading it whole, two rows whose unique column it cannot read included, and a kind that cannot read the key is refused the rows. A share key used by an anonymous and by a signed-in caller is answered by each one's kind. A `REVOKE` from one kind applied with a marker row takes effect for that kind at the marker, and one applied without a marker at the next boot. A write the device still accepts after such a `REVOKE` is refused by the server and rolled back. A missing kind role, a kind role with an attribute decision 5 refuses, and a kind role or the reader role that owns a synced table or inherits its owner, with and without `FORCE ROW LEVEL SECURITY`, each refuse startup. The differential harness that compares PostgreSQL, OpenFGA and the SQLite copy for one policy set, built on the same deployment description, agrees for each kind on connetto's example deployment. The harness is seeded with the alignment review's probes, including a dropped `::uuid` cast over an untyped `pg2sqlite` mapping and `->>` on a non-string `jsonb` value, the two replica-side defects that go to `pg2sqlite` as upstream requests. An anonymous caller on a deployment declaring `app.user_id` may be unset reaches a policy over `NULLIF(current_setting('app.user_id', true), '')::uuid` without an error and matches no row, on Postgres and the replica, while a setting declared always bound still carries the marker.

### Done when

A deployment can name connetto's kinds in its policies and grant each kind its own table privileges, a policy for a role outside connetto serves none of connetto's callers, every refusal comes before anything is written, and Postgres, OpenFGA and the replica agree for each kind on what each kind may read and write.

---

## R118: connetto on the standard schema

**Status.** IN PROGRESS. Designed with the maintainer on 2026-11-22 while R80's move onto connetto-schema was designed, and on 2026-12-01 for the connetto layer, fifteen decisions below, in eight slices. Slice 1 merged in [#612](https://github.com/connetto-rs/connetto-rs/pull/612), slice 2 in [#617](https://github.com/connetto-rs/connetto-rs/pull/617), slice 3 in [connetto-schema #58](https://github.com/connetto-rs/connetto-schema/pull/58) and [connetto-schema #61](https://github.com/connetto-rs/connetto-schema/pull/61), slice 4 in [connetto-schema #67](https://github.com/connetto-rs/connetto-schema/pull/67), [connetto-schema #73](https://github.com/connetto-rs/connetto-schema/pull/73) and [connetto-schema #74](https://github.com/connetto-rs/connetto-schema/pull/74), slice 5 in [#705](https://github.com/connetto-rs/connetto-rs/pull/705), [#709](https://github.com/connetto-rs/connetto-rs/pull/709), [#740](https://github.com/connetto-rs/connetto-rs/pull/740) and [#762](https://github.com/connetto-rs/connetto-rs/pull/762), slice 6 in [#790](https://github.com/connetto-rs/connetto-rs/pull/790), and slice 7 in [#833](https://github.com/connetto-rs/connetto-rs/pull/833).

**Blocked on** nothing.

**Changes state.** Client tables, none of connetto's, every replica connection gaining pg2sqlite's JSONB functions and collation and decision 8's marker function. Server tables, every table connetto-server and connetto-file-server ship as DDL text moves into connetto-schema, the registry and the general-use tables into its core and the rest into its `connetto` layer (decisions 12, 13 and 15). Wire messages, a share key rendered as a bare `share_links` id (decision 2), and registration with a code naming an existing app (decision 11). Archive format, none.

### Purpose

connetto-schema is the standard schema a deployment adopts, and R80 moves the demo onto it. connetto's build step refuses it today, connetto's share keys, settings and bot registry follow a different shape, and a connetto deployment assembles its schema from DDL text several crates ship. This phase has connetto translate and serve connetto-schema per kind, models bots and LLM agents completely in its core, and gives it a connetto layer, so connetto-schema alone is a complete schema a connetto deployment runs on.

### Decisions, taken with the maintainer

1. **connetto-rs's build step becomes `connetto-translate`.** The crate at `crates/connetto-schema`, which translates a deployment's Postgres sources at build and at boot, is renamed `connetto-translate`, with its manifests and every `connetto_schema::` path. The standard schema's generated models keep the name `connetto-schema`.
2. **The share key is a connetto-schema share link.** connetto has one concrete share key, the `(namespace_id, id)` of a `share_links` row, bound into `app.link_ids`, which R108 decision 13 declares as connetto-schema reads it, a JSON array of objects keyed by `namespace_id` and `id`. Every deployment on the standard schema works without a key type of its own, and connetto's own share system goes (maintainer, 2026-12-18, since two share systems cannot stand side by side). Docs and tests naming `app.subjects` or the `key:` form move with it.
3. **A mint names a share link.** The caller writes the `share_links` row and its `grants` rows as ordinary synced writes under connetto-schema's policies, then asks connetto to mint a signed grant for that row, and the minted key is the row's id. connetto's signature proves possession, so connetto-schema drops `token_hash`. Revoking stays `revoked_at`, which Postgres and every replica check in SQL.
4. **The session keeps and binds the verified email.** connetto keeps the login's verified email (`ResolvedIdentity.email`) with the session and binds `app.verified_email` on every transaction of that caller, empty when the provider gave none (R108 decision 12). An invitation is then accepted as an ordinary synced write, and the replica answers the same policies.
5. **connetto-schema drops the original actor.** `app.original_actor_id`, `authz.original_actor_id()` and the `original_actor_id` columns of `audit_events` and `platform_audit_events` go. connetto-schema has no impersonation, since a platform operator acts as itself through a grant a trigger requires to expire, and an installation's acting is recorded in `installation_id`.
6. **pg2sqlite reads references for analysis and emits none.** connetto translates with pg2sqlite's `with_foreign_keys_omitted()`, merged in [pg2sqlite #437](https://github.com/connetto-rs/pg2sqlite/pull/437), which uses `REFERENCES` and `FOREIGN KEY` for its helper analysis and leaves them out of the emitted DDL. connetto passes the full schema and deletes `without_references`, and R92's guarantee holds unchanged, no references on synced tables and enforcement on at every open for the device-private tier. With the references read, the team-membership and parent-team arms of `authz.caller_grantees()` translate.
7. **connetto supports `jsonb`.** pg2sqlite translates `jsonb` to SQLite's own JSON functions over text, so no connection registers a function or a collation for it and any deployment may use `jsonb`, connetto-schema's audit row images included. A deployment acknowledges each place where the replica compares or prints a document as text.
8. **The replica runs server-derived writes and leaves them out of the upload.** connetto translates with pg2sqlite's `with_server_derived_write_function(name)`, merged in [pg2sqlite #528](https://github.com/connetto-rs/pg2sqlite/pull/528). The replica runs every trigger whole, so a client sees its grantee, audit, founding-grant and invitation-acceptance rows as soon as it writes. Each trigger's writes run between `SELECT name(1)` and `SELECT name(-1)`, and connetto keeps the rows written between them out of the changeset, so a client never uploads a row its kind may not insert and the server writes those rows itself when it applies the upload. A trigger whose owner-level read of rows hidden from the acting role decides a branch, a raise or a returned value stays on the server as `LeftToServer`, like connetto-schema's last-admin, tree-depth and ancestor-cycle checks, and the client learns their refusal when the server refuses the upload.

   The rows the marked runs write are provisional. The client records them per upload, in a marked changeset stored beside the uploaded one, and inverts it with the conflict-aware inverse both when the server refuses or conflicts the upload and when the server's own derived rows are about to arrive. The server derives them again with its own identity values, `now()` and sequences, so keeping the replica's copies would leave two audit rows for one event. The inverse always runs before the server's copy is applied, because after it a deterministic derived value such as `invitations.accepted_by_id` matches the provisional one and would be reverted, and a derived delete would be undone. The cursor stays opaque (Q6.5, Q6.6). Settling follows Replicache's `lastMutationIDChanges` and PowerSync's write checkpoints. The server tells a writer's sessions the writer's applied frontier, `WritesSettled { writer, through_seq, kind }`, in band. Live, the write's transaction id is registered in memory with the writer and sequence before the commit, and an `Ahead` mark goes directly ahead of the first patch of that transaction queued for each bound session. Every catch-up, snapshot and resnapshot batch is preceded by an `Ahead` mark with the frontier read after the batch's rows were read, which covers every upload those rows can hold. After an `Ahead` mark each patch inverts that writer's provisional changes at or below it on exactly the keys the patch writes, inside the patch's transaction and before its rows, so no moment shows neither copy. An `End` mark follows the write's last patch to every bound session, or stands alone at the commit's point when no row reaches it, and the client drops what no patch replaced, monotonically and idempotently. `_connetto_settled` is published, so every settling transaction reaches the ingest loop. At attach the handshake's frontier is an `Ahead` mark, and it ends once the replayed subscriptions' catch-up ping is answered. The frame stays apart from `LivePatch`, which keeps every live patch identical for all its subscribers. A drop never reverts a column a later held change touched, read from the changesets themselves, and moves the dropped old image into the later change where the values continue, into a later marked changeset or a pending upload's local rollback changeset, so an overlapping run never resurrects a dropped value or erases a pending application value. A derived write into a shared table goes to an overlay in the writing identity's own replica, which that identity's reader merges over the shared rows (pg2sqlite's attached-table overlay), so another identity's copy of the server's rows never meets it and the server never learns which identities share a device. The relay hub maps an upstream mark to the highest tab sequence it covers. Mutation events carry their writer. The wire change bumps the protocol version, and the archive format moves to 9.
9. **connetto shows every translation warning and refuses unacknowledged harm.** Every warning of the translation report prints at build as a `cargo:warning` and logs at boot. `LossyDowngrade`, `UnreadableRowKey` and `RlsDeniesEveryRow` refuse the build unless the deployment acknowledges each one by where pg2sqlite places it, with a reason, like `#[expect]`: a column by table and column, an index by table and index, and a cast by the table, view, policy or trigger whose statement holds it. A function body counts as the statement that calls it, so a body inlined into a view counts as the view and a trigger function's body as the trigger. A cast in a top-level write, such as a backfill in the schema migration, counts as the table or updatable view the write changes, which pg2sqlite names once the finding `upstream/pg2sqlite-write-cast-location.md` lands. A cast in a top-level query writes no relation, has no place, and refuses. The acknowledgements are a typed value the deployment's build script passes to `connetto_translate::emit`, as it passes `UnsetSettings`, and one that matches no warning refuses the build as an unfulfilled `#[expect]` does. The server logs the same warnings at boot and refuses none. `LossyDrop`, `LeftToServer`, `HiddenReferencedRows` and `ReadsLeftToServer` are shown only, since the server stays the judge of what the replica leaves to it. A warning kind pg2sqlite adds later refuses the build until connetto classifies it.
10. **connetto-schema names connetto's kinds.** connetto-schema's single `app` role gives way to R108's five kind roles, `anon`, `authenticated`, `bot_installation`, `bot` and `delegated`, in its policies and table grants, so each kind holds only what it needs in grants as well as in row-level security. An anonymous caller holds the link reads its `app.link_ids` open. A bot installation, bound as its own caller (R99 decision 8), holds what its grants reach, capped by its list. A bot-level connection, bound to the app's own id, reads its own `apps` row, its list and its installations. A delegated connection (R99 decision 9) reaches what its user reaches within `installation_permissions` and the list, and holds no grant on consents, apps, installations, share links or invitations, with one exception. A restrictive policy on every table and command requires a live consent row for the caller's user and acting installation, unexpired or with no expiry, so a delegated connection holds `SELECT` on that one consent row and no write grant. `identity_writer` stays. Rejected: every kind role a member of `app`, which leaves an anonymous caller holding `app`'s insert and update grants, refused only by row-level security.
11. **A registration code names an `apps` row the admin created.** An organization admin's synced write creates the `apps` row and a single-use, short-lived code for it, stored hashed, the pattern of RFC 7591's initial access token. The bot process generates its own key pair and presents the code, and connetto writes only the public key and the list onto that row, so the row passes connetto-schema's insert, audit and block policies and the private key never travels. First registration and key rotation are one path. Rejected: the admin pasting the public key, which makes every list change a manual write and lets a typo bind the wrong key.
12. **connetto-schema's core is the one bot registry.** The core gains the code table, the list table keyed by `apps.id`, the optional-tables table keyed by `app_installations.id`, and the registry columns on `apps` and `app_installations`. connetto-server deletes `BOTS_DDL` and its five R91 tables, keeps the `ConnettoBotSchema` trait following decision 11, and its default implementation targets connetto-schema's tables. A deployment not on connetto-schema implements the trait over its own tables.
13. **A `connetto` layer holds every table only connetto needs.** connetto-schema keeps a core free of connetto. A layer in its own directory, applied after the core, creates in `public` the epoch, R107's policy-change marker, the writers bookkeeping (writers, settled entries, session writers, courier notices), the sync events of the audit contract and the file server's tables, each named with a `connetto_` prefix, with row-level security and kind grants where callers reach them. The core applies without the layer, and the layer's down script drops its tables. The layer uses no Postgres schema, because pg2sqlite flattens every schema into SQLite's `main` and a Diesel table renders one schema on every backend, so a schema would make the PostgreSQL and SQLite models diverge. The prefix keeps every layer name apart from the core's by construction. synql generates the layer's models into the `connetto-schema` crate with no cargo feature. connetto-server and connetto-file-server stop shipping DDL text, and their `ConnettoSchema` member defaults use the generated models. A deployment not on connetto-schema still implements the traits over its own tables.
14. **The core models bots and LLM agents completely.** The maintainer: "I think it is extremely important nowadays to have a complete modelling for bots and llms in the core schema." The core holds the five kinds, the registry, and all three acting modes, an app as itself, an installation as itself, and an agent acting for a user through a consent row naming an installation with an optional expiry and an optional share of the user's allowance (R99 decisions 5 and 9), capped by `installation_permissions` and the app's list. A per-user setting holds the share all of a user's agents may draw together.
15. **General-use tables join the core.** Any application on connetto-schema needs a platform-wide user ban beside the per-organization `user_blocks`, an account audit table for logins, logouts, session revocations and ends, replayed tokens, bans, minted capabilities and permission changes, login sessions with their identity provider's tokens, and enrolled devices with their certificates and certificate lists (R74), so these join the core instead of the `connetto` layer. connetto-server's ban, session, provider-token, device and account-audit stores target these core tables. The audit contract's sync events (forked, redelivered and couriered writes, downloads, erasures, carried content, model changes) stay in the `connetto` layer with their writer, sequence and path columns.
16. **connetto reaches core's account and device tables only through core's service functions.** Sign-in, refresh and session ends call the login session functions as `account_service`, enrolment and revocation the enrolment functions as `enrolment_service`, and bans the platform user block functions as `abuse_service`, and a sign-in provisions the account's `users` row as `identity_writer`. Core records `logged_in`, every session end with its cause, `banned` and `ban_lifted` itself, and ends a blocked person's sessions. connetto records mints and permission changes in core's `account_events` as `account_auditor`. Neither a session nor a device carries an application descriptor, and `ConnettoSchema` names only the push, bot and file stores the deployment owns.

### Slices

One pull request each, in this order. Pull requests on connetto-schema are named in their slice.

1. **The rename** (decision 1).
2. **The translation step** (decisions 7 to 9), pg2sqlite's pin moved to its `main`. connetto registers decision 8's marker function on every replica connection, native and browser, pauses session capture while a marked run is open and records the run's rows into the upload's marked changeset instead, resets the run at every statement because a failed statement never makes the closing call, inverts the marked changeset on refusal and on conflict, drops it at the writer's settled frontier on every delivery path decision 8 names, and routes derived writes into shared tables through the overlay. Proven on connetto's test deployments, a `jsonb` column under a policy answering on the replica as on Postgres, a trigger-derived row present on the replica before sync and absent from the uploaded changeset, a statement failing inside a trigger leaving capture running for the next write, a refused upload leaving no derived row behind, an accepted upload leaving exactly the server's derived rows with a deterministic derived value intact, the same after a reconnect between the acknowledgement and the server's rows and through catch-up and resnapshot, overlapping provisional runs keeping the pending application value, a shared table's derived row visible only to its author until the server's copy lands, and an unacknowledged lossy downgrade refusing the build.
3. **The core on connetto's kinds, with bots and agents** (decisions 5, 10, 12 and 14), connetto-schema pull requests naming the five kinds, dropping the original actor, and adding the registry and consent tables. Proven by its own lint and replica harness, an agent's consent capping it to the intersection and an agent unable to write a consent. Merged as [connetto-schema #58](https://github.com/connetto-rs/connetto-schema/pull/58) and [connetto-schema #61](https://github.com/connetto-rs/connetto-schema/pull/61).
4. **The general-use core tables and the `connetto` layer** (decisions 13 and 15), connetto-schema pull requests carrying decision 15's core tables and the `connetto_` prefixed layer with its grants. Proven by the replica harness applying the core alone and the core with the layer. Merged as [connetto-schema #67](https://github.com/connetto-rs/connetto-schema/pull/67), [connetto-schema #73](https://github.com/connetto-rs/connetto-schema/pull/73) and [connetto-schema #74](https://github.com/connetto-rs/connetto-schema/pull/74).
5. **connetto serves connetto-schema** (decisions 6, 13 and 15), on the pg2sqlite `main` slice 2 moves to, `without_references` deleted, and every DDL text but the registry's deleted from connetto-server and connetto-file-server. Proven Docker-gated, a server and a file server booting on connetto-schema alone, each kind's replica applying its copy, a signed-in user reading an organization's resources and an anonymous caller without a key reading none. Merged as [#705](https://github.com/connetto-rs/connetto-rs/pull/705), [#709](https://github.com/connetto-rs/connetto-rs/pull/709), [#740](https://github.com/connetto-rs/connetto-rs/pull/740) and [#762](https://github.com/connetto-rs/connetto-rs/pull/762).
6. **Share keys on share links** (decisions 2 and 3), with the connetto-schema pull request dropping `token_hash`. The key binds `app.link_ids`, declared by R108 slice 8. Proven by an anonymous holder of a minted key reading the granted rows, and `revoked_at` hiding them on the server and the replica. Merged as [#790](https://github.com/connetto-rs/connetto-rs/pull/790).
7. **The verified email** (decision 4), bound into `app.verified_email`, declared by R108 slice 8. Proven by an invitation accepted as a synced write, on the server and the replica. Merged as [#833](https://github.com/connetto-rs/connetto-rs/pull/833).
8. **One bot registry** (decisions 11 and 12), `ConnettoBotSchema` following decision 11 and `BOTS_DDL` deleted. connetto meets the contract slice 3 settled in connetto-schema's core. `app.bot_list` stays in `BotList::text` form, comma-joined `table:verb` pairs over unqualified tables with `*` for a person, and a missing or empty list admits nothing for a bot kind. Every bot kind's login binds `app.app_id` and `app.app_namespace_id`, declared by R108 slice 8, beside the installation, so the `app_blocks` refusal evaluates on a delegated replica. `app_installations.accepted_version` is `NOT NULL`, so registration writes the first list before any installation exists. Proven by R91's registration tests on connetto-schema, a code registering a key on the admin-created row, a rotation through the same path, a bot-level connection reading its installations, and a delegated replica refusing a write once its app is blocked.

### Done when

connetto-schema alone boots a connetto server and file server, each kind's replica translates it with no unacknowledged warning, share keys, invitations and the bot registry run on its tables, and no connetto crate ships DDL text.

---

## R110: a session bound by provider staleness

**Blocked on** nothing.

**Changes state.** Client tables, none. Server tables, the session record gains the time of the provider's last confirmation. Wire messages, none. Archive format, none.

### Purpose

A session lives for a fixed idle window extended by connetto's own refresh, under a fixed absolute ceiling, [G6](#g6). A user the identity provider deactivated keeps a session until one of those lapses, and a user active every day is signed out at the ceiling. This phase bounds a session by how long ago the provider last confirmed the user.

### Decisions, taken with the maintainer

The recommended default bounds staleness. The clock measures the time since the identity provider last confirmed the user, and it resets on every successful provider refresh. It does not measure how old the session is. A continuously connected user therefore never reaches it, for months or for years, and a user the provider has deactivated is cut off at their next reconnect, sooner than any fixed deadline would manage.

What counts as a check, and what a failure means. A successful provider refresh resets the clock. A failure does not end the session and does not touch local data. It means the provider's answer is unknown, and the clock simply keeps running until the bound is reached, at which point an interactive login is required. That login is where the answer becomes unambiguous, because a genuinely removed user fails it and everyone else succeeds and resets the clock. This is forced by the protocol rather than chosen. RFC 6749 defines a single `invalid_grant` code covering a token that is "invalid, expired, revoked, does not match the redirection URI... or was issued to another client", and Google documents its own causes as including a password change, six months of disuse, and exceeding a cap on live tokens. Most are benign, none are distinguishable from the error, so no destructive action may depend on that signal.

Long-lived access is always requested, so the check always exists. Without a retained provider refresh token there is no probe, and the staleness bound silently degenerates into the session-age ceiling it replaced. connetto therefore requests offline access at login even when the application never calls provider APIs, and treats the probe as part of the session mechanism rather than a side effect of whatever scopes were configured. The cost is not uniform. Microsoft lists `offline_access` among the scopes a user consents to, while Google grants the refresh token through a request parameter with no separate consent line.

A failed provider refresh means unknown, never revoked. It ends nothing and destroys nothing, it only stops resetting the clock, because `invalid_grant` cannot distinguish revocation from a password change or six months of disuse. The interactive login at the bound is where the answer becomes unambiguous.

### Open points

1. **The default bound**, asked of the maintainer when the phase starts.

### Steps

1. Every login requests offline access, and the session record keeps the time the provider last confirmed the user.
2. A refresh past the bound refreshes against the provider. A success resets the clock, and a failure leaves it running until the bound, past which the session requires an interactive login.
3. The fixed idle window and absolute ceiling of `RefreshLifetimes` go.

### Proof

Docker-gated, against the mock identity provider. A session the provider keeps confirming outlives the old ceiling. A user the provider deactivates is refused at the next refresh past the bound. A provider outage alone ends no session before the bound.

### Done when

A session ends when the provider has not confirmed the user within the bound, and at no fixed age.

---

## R111: a durable replica where OPFS is refused

**Blocked on** a durable IndexedDB VFS for `sqlite-wasm-rs`, built in Luca's fork for an upstream pull request that answers Spxg/sqlite-wasm-rs #193. Its xSync suspends through JSPI until an IndexedDB transaction opened with `durability: "strict"` completes.

**Changes state.** Client tables, none. Server tables, none. Wire messages, none. Archive format, none. The browser replica gains a second storage backend.

### Purpose

A browser that refuses OPFS, Firefox private windows among them, runs the replica in memory and reports it in the boot result, so a reload loses every unsent write. Firefox private windows keep IndexedDB for the life of the private session. A synchronous VFS over IndexedDB loses commits, which for connetto means a reused writer sequence the server refuses as forked, and `sqlite-wasm-vfs` removed the one it had for that reason. JSPI, in Chrome 137 and Firefox 153, lets a VFS wait for IndexedDB before SQLite's commit returns.

### Decisions, taken with the maintainer

1. **The VFS is built upstream first.** It is proven in Luca's `sqlite-wasm-rs` fork before any issue or pull request, and it depends on `rsqlite-vfs` alone so it can become a standalone crate if upstream declines it.
2. **The storage order is OPFS, then the IndexedDB VFS where JSPI is present, then memory**, and the boot report says which one the replica runs on.

### Open points

1. **Loading the fallback.** A wasm module built with JSPI imports fails to instantiate where `WebAssembly.Suspending` or exnref is missing (Safari, Firefox before 153, Chrome before 137), before any Rust runs, so one binary cannot fall back by itself. Either the worker ships two builds and picks one in JavaScript by `typeof WebAssembly.Suspending`, or wasm-bindgen gains suspending imports that degrade to a throwing stub, an upstream change.

### Steps

1. The DB worker builds with JSPI and opens the replica on the IndexedDB VFS when OPFS is refused and JSPI is present.
2. The boot report names the backend, and the memory case keeps its warning.

### Proof

A browser suite in a Firefox private window writes, reloads and finds every acknowledged write and the writer chain intact, and a killed worker after a commit loses nothing the client reported committed.

### Done when

A browser that refuses OPFS but runs JSPI keeps the replica and its queued writes across reloads.

---

## R112: an Apple peer-to-peer link

**Blocked on** nothing. The gate run comes first and the open points are settled with the maintainer before code.

**Changes state.** Client tables, none. Server tables, none. Wire messages, none, the link's frames and TLS run unchanged over a new transport. Archive format, none.

### Purpose

Apple devices only join ([R77 decision 23](https://github.com/connetto-rs/connetto-rs/blob/729d2f2321d0e8866472f8dcab8455715243d1a2/plans/master-implementation-plan.md#r77-the-exchange-and-the-provisional-tier)), so a group of iPhones, iPads and Macs with no Android phone, no Linux machine and no shared Wi-Fi has no link. Apple's peer-to-peer Wi-Fi (AWDL), reached through Network framework's [`includePeerToPeer`](https://developer.apple.com/documentation/network/nwparameters/includepeertopeer), links iOS 12, iPadOS and macOS 10.14 devices and later with no access point, no managed entitlement and no pairing screen, needing only the local-network permission and `NSBonjourServices`.

### Findings

1. **Wi-Fi Aware is set aside.** iOS 26 requires Aware 4.0 pairing through the system's own screen and an encrypted data path, macOS reaches Aware only through Mac Catalyst, and none of the Android phones at hand can pair with an iPhone, read with `pm list features` and `dumpsys wifiaware` on 2026-11-05 (the A35s 5 data paths, the M52 2 with no pairing API before Android 14, the Fairphone 4 no Aware). Nobody has published a working iPhone to Android phone link.
2. **A Network framework connection exposes no socket.** `connetto-peer`'s link is TLS over a `TcpStream` with the remote known by its `SocketAddr`, while the Bluetooth exchange already runs over any `AsyncRead` and `AsyncWrite`. The link needs an entry point that takes a byte stream and names the remote by something other than an address.
3. **The Rust bindings are young.** `objc2-network` sits in objc2's main branch, unreleased, its frameworks 0.4.0 milestone due 2026-09-30 still open, and its types are not yet `Send` ([objc2 #884](https://github.com/madsmtm/objc2/issues/884)). [`networkframework`](https://crates.io/crates/networkframework) 0.15.0 binds the C Network API with `set_include_peer_to_peer`.
4. **Apple warns that peer-to-peer Wi-Fi can cost Wi-Fi performance**, and MultipeerConnectivity broke on iOS 26 ([forum 803339](https://developer.apple.com/forums/thread/803339)), Network framework being the documented path.

### Open points

1. **The bindings.** Wait for the `objc2-network` release, take the `networkframework` crate, or bind the C Network API in `connetto-peer-apple`.
2. **Discovery.** Bonjour over peer-to-peer Wi-Fi beside mDNS on a shared network, and what the Bluetooth beacon does in an all-Apple group.
3. **The link's shape in `connetto-peer`.** The byte-stream entry point and the remote's identity in the link's table and events.

### Steps

1. The gate run, an iPhone and an iPad linked over peer-to-peer Wi-Fi with mobile data off and Wi-Fi on, from a throwaway Network framework application.
2. The open points settled with the maintainer and written here as decisions.
3. The link over peer-to-peer Wi-Fi in `connetto-peer-apple` and `connetto-peer`, discovery and autolink as the decisions state, and the demos' join flow on Apple devices taking it.

### Proof

An iPhone, an iPad and a Mac with mobile data off and no shared network discover each other, link and exchange offline writes through R77, on the star runner.

### Done when

An all-Apple group with no hotspot host and no shared Wi-Fi links and syncs offline.

---

## R113: tests that wait on events

**Status.** In progress. The client and server test targets build against the Git dependency tips, shown on 2026-12-01 by a full native run of 2927 tests on `main` merged into PR #617.

**Dependencies.** R78 owns the courier restore and retired-writer proofs. R113 proceeds independently outside those files.

**Changes state.** Client tables, none. Server tables, none. Wire messages, none planned, and a missing hook that needs one names it in its own slice. Archive format, none.

### Purpose

A wait that synchronises on time assumes the machine is fast enough. It passes on an idle machine and fails under load, so it merges green and returns as a flake, as the R78 courier proofs did once the CI runners and the local machine were busy. An event says the state was reached at the moment it was reached. This phase moves every wait onto an event hook wherever one exists or can be built, so timing flakes cannot happen by construction.

A first heuristic pass over `main` at 7cffaf2d5 found about 270 sleeps in code following a `#[cfg(test)]` line or under `tests`, across about 90 files, sorted by the code around each into fixed sleeps, polls until a deadline, polls with no deadline and fixed windows asserting that nothing happened. Those counts are candidates. Some sites are product timers sitting below a test module, and slice 1 establishes the verified baseline. The shared harness helpers `wait_roster`, `wait_unsynced_empty` and `assert_bodies` poll, and every end-to-end proof since R77 copies them.

### Rules

1. **A wait listens to the event that signals its state**, subscribed before the action that causes it, through the client's event stream, a live query, the awaited action or a process exit.
2. **A state with no event is a finding.** The slice names the state, the code that changes it and the hook that would expose it, and the hook is one a consumer of the API can use, never a test-only seam. Server-side changes reach clients through subql.
3. **A bound stays on every event wait as failure detection only**, so a broken run fails instead of hanging.
4. **A timer wait stays only where time is the subject**, a product backoff, keepalive or throttle, a test of one on a paused clock where the test runs in process, a silence assertion bounded by the change it is about, or an external system with no notification, each with its reason at the site.

### Slices

Each candidate below is a separate pull request, investigated and completed before starting the next. A candidate already corrected on `main` leaves the queue. Each pull request contains only its consumer-usable hook, affected callers, one test migration and required API documentation. Open it after its checks pass. Dependent fixes stack on the preceding branch, independent fixes start from `main`.

1. **Live column updates.** `column_subset::a_left_out_column_matches_the_server` protects replica freshness. Two failures in the sampled CI runs, [41912933385](https://github.com/connetto-rs/connetto-rs/actions/runs/41912933385) and [41912925956](https://github.com/connetto-rs/connetto-rs/actions/runs/41912925956), each reporting that the change to the left-out `body` never reached the replica while the test drove the pump in 500 ms windows. Both came from the `iOS simulator crate tests` job on GitHub's macOS runners, which CI shelved on 2026-11-09 with #474. Corrected on `main` by #504, which waits for the subscription's `LivePatch` event under one 30 s bound, so the candidate leaves the queue. Among the 318 failed or retried `ci.yml` and `coverage.yml` runs since 2026-11-05, none failed this test or candidate 2's. On `main` 7cb9c702e in the `testfast` profile on Linux, 50 sequential runs of the test passed 50 of 50, the slowest taking 2.17 s, and 50 sequential runs of the old 500 ms window loop also passed 50 of 50. In an iOS 26.5 simulator on a Mac, with the tests built for `aarch64-apple-ios-sim` and run against native Postgres 16.15 clusters the way the shelved job ran them, 50 sequential runs passed 50 of 50 and the test passed in each of 11 runs of the whole `it` suite. The historical missing update does not reproduce on `main` in either environment. That simulator build needs a `libpq` compiled for the simulator, since `diesel`'s Postgres backend reaches the client's test graph through `rosetta-uuid` since #554.
2. **Writes with invisible parents.** `synced_references::a_child_whose_parent_is_invisible_lands_and_uploads` protects writes through row-level security. Two failures in the same runs and the same iOS simulator job, each after 30 s of waiting for the `LivePatch` event of a note the fixture inserted on the server. The test waited on that event already, so its wait does not explain the missed change. On `main` 7cb9c702e it passed 50 of 50 sequential runs on Linux, 50 of 50 in the iOS simulator and each of the 11 whole-suite runs there, so the candidate leaves the queue.
3. **Revocation across reconnect.** `enrolment::tests::a_revoked_device_stays_spectator_when_its_pump_says_connected_again` protects device-key revocation. One failure in [42350971834](https://github.com/connetto-rs/connetto-rs/actions/runs/42350971834) on 2026-11-07, where the poll for the initial enrolment never saw its condition within its bound. Corrected on `main` by #506, which lets an application watch each connection's completed enrolment decision. The test awaits the initial `Enrolled` decision and the reconnect's `Revoked` decision through that watch, each under a 10 s bound, in place of the poll and the one-second silence window, so the candidate leaves the queue. Among the 318 failed or retried `ci.yml` and `coverage.yml` runs since 2026-11-05, only 42350971834 failed this test. On `main` 5632c1b59 in the `testfast` profile, 50 sequential runs passed 50 of 50, the slowest taking 0.039 s.
4. **Startup sunset notification.** `sunset::the_ack_carries_the_configured_sunset_and_raises_the_event` protects upgrade notifications. One failure in [42291879651](https://github.com/connetto-rs/connetto-rs/actions/runs/42291879651) on 2026-11-06, where the test spawned the pump before taking its event receiver and missed the `Sunset` event. Corrected on `main` by #595, which takes the receiver before spawning the pump. The handshake queues `Sunset` ahead of `Connected` among the client's notices and only the pump publishes them, so the receiver cannot miss it, and the candidate leaves the queue. Among the 318 failed or retried `ci.yml` and `coverage.yml` runs since 2026-11-05, only 42291879651 failed this test. On `main` 5632c1b59 in the `testfast` profile, 50 sequential runs passed 50 of 50, the slowest taking 3.46 s.
5. **Keepalive through a locked gate.** `keepalive::the_probe_runs_while_the_gate_is_locked` protects connection continuity while authentication is pending. Two failures among the 318 failed or retried `ci.yml` and `coverage.yml` runs since 2026-11-05, with two causes. In [42184627708](https://github.com/connetto-rs/connetto-rs/actions/runs/42184627708) on 2026-11-06, in the iOS simulator job, the build never returned after the test approved its launch prompt. The test's `LockedMechanism` counted an ask before it stored the prompt's answer channel, so `until_asked` could return before the prompt was resolvable and `resolve` then dropped the approval without a word. The mechanism now stores and counts each prompt in one `watch` update, `until_asked` waits on that `watch` in place of a 5 ms poll, and `resolve` fails when no prompt is pending. In [44411682268](https://github.com/connetto-rs/connetto-rs/actions/runs/44411682268) on 2026-11-18, in the `Coverage client` job, the build had not reached the launch prompt after the 5 s bound, and its `loopback peer has hung up` panic came only as the failed test shut its runtime down. Which startup stage held it is unknown, since the startup stage logging of #613 came later, so the bound stays at 5 s and the next such failure names its stage. A probe that drops the silent link while the prompt is pending is excluded, since a pending prompt held the link open for 5 s locally without a probe. The probe assertion now waits for the scripted server to draw the probe the keepalive timer sends, in place of a fixed sleep of four probe bounds. With the change on `main` ab527b904 in the `testfast` profile, 200 sequential runs passed 200 of 200, the slowest taking 0.74 s. The `gate_recheck` suite's own `FakeMechanism` counts its asks the same way and is left to its own candidate.
6. **Browser photo readiness.** `a_photo_round_trips_through_stage_commit_resolve_and_http_fetch` protects browser media startup. Among the 92 failed browser jobs of the 489 failed, retried or recent `ci.yml` and `coverage.yml` runs searched since 2026-11-05, the `leptos-demo` copy failed 5 times and the `yew-web-demo` copy 6 times, in two kinds.

   The first kind is the second mint's account index answering `Unable to open the database file` on `multipleciphers-opfs-sahpool`, or `init: unable to open database file`, in [46469339258](https://github.com/connetto-rs/connetto-rs/actions/runs/46469339258) for leptos and [44413603546](https://github.com/connetto-rs/connetto-rs/actions/runs/44413603546), [44411682181](https://github.com/connetto-rs/connetto-rs/actions/runs/44411682181) and [44096448631](https://github.com/connetto-rs/connetto-rs/actions/runs/44096448631) for yew. The Dioxus copy failed the same way in [46636066249](https://github.com/connetto-rs/connetto-rs/actions/runs/46636066249) and [46652804172](https://github.com/connetto-rs/connetto-rs/actions/runs/46652804172). In all four leptos and yew failures the photo worker's connection opened before the alignment worker's connection closed, and in 57 of 59 sampled passing runs the alignment worker's closed first. A boot that starts while a terminated worker still holds the sahpool's sync access handles gets a lock conflict from `sqlite_wasm_vfs::sahpool::install`, and `ReplicaStorage::install` then opens the replica in memory, the fallback chapter 9 reserves for a browser that refuses OPFS. The signed-in boot reports `replica_persistent` as `false` and a reload loses its unsent writes. The test worker's own `ReplicaStorage::install` then takes the pool the boot left free, and the mint's open on it is refused. On `main` dd622b705 with a probe of which backend each worker held, the photo worker booted in memory in 1 of 10 local runs with the test's 200 ms pause after `terminate` and in 10 of 10 without it. Which limit refused the CI opens was not observed.

   The second kind is a readiness wait that heard no progress for 15 s, at stage none in [43402750244](https://github.com/connetto-rs/connetto-rs/actions/runs/43402750244) and [45027867064](https://github.com/connetto-rs/connetto-rs/actions/runs/45027867064), at `signed-in` in [42395628048](https://github.com/connetto-rs/connetto-rs/actions/runs/42395628048) and [45038280873](https://github.com/connetto-rs/connetto-rs/actions/runs/45038280873), at `upstream-dialed` in 45027867064 and at `alive-lock-held` in [43575911434](https://github.com/connetto-rs/connetto-rs/actions/runs/43575911434). The stall moves between stages and the runners were loaded, one taking 24 s to start Chrome, so no single missing transition is established and this kind stays open.

   The boot waits for its storage pool before installing it, through `ReplicaStorage::acquire`. It waits for the alive lock to be free, the event of its predecessor's death, and then opens and closes a sync access handle on the pool's `.opfs-sahpool/.lock` file and on every file in its `.opaque` directory, retrying every 50 ms while one answers `NoModificationAllowedError`, because OPFS signals no release. Only then does it install, so the install's own acquisition cannot collide with a dying predecessor. A context that already installed the pool holds it itself and skips the wait. The probe exists because `sqlite-wasm-vfs` 0.2.0 leaves the handles it took open when an install fails partway, so an install cannot be retried in the same worker. Version 0.3.0 closes them on drop, and the probe is replaced by retrying the install once R21 slice 2 brings it. One 10 s bound covers the whole wait, shorter than the page's 15 s readiness silence so the page hears the named `BootError::Storage(AcquireError::Held)` rather than a timeout.

   A test worker that installs the pool holds it for the rest of its binary, so every DB worker it spawned afterwards booted in memory. With the wait, the first such boot failed with `AcquireError::Held` in `wasm-smoke`'s `failover`, `gate`, `unlock` and `writer`, so their worker generations had been running in memory. The sign-in helpers of `wasm-smoke`'s common module and of the leptos, yew and Dioxus photo flows open their account index through `ReplicaStorage::in_memory`, which leaves the pool to the DB worker. A durable worker also leaves its account index and replicas to the next test of its binary. `parity`'s second worker refreshed the session of the test's own writer instead of signing in, and the server closed the writer's connection, and `gate`'s second worker found a replica whose key the test had reset. `gate`, `unlock` and the parity fixture therefore clear the pool before each worker through the common `clear_the_pool`, which deletes every database and hands the pool over with `ReplicaStorage::release`, closing the VFS's handles. `writer` releases the pool once the replica its own client kept in the test worker closes. `wasm-smoke`'s `successor_boot` starts a boot in its own worker while a spawned predecessor is alive, terminates the predecessor once the boot's request for the alive lock is queued, and asserts a durable replica. Without the wait it failed 3 of 3 runs, the boot opening its replica in memory. The post-`terminate` pauses in `leptos-demo`'s `photo_flow` and `catalogue_flow` and `yew-web-demo`'s `photo_flow` go.

   | Situation at the storage step | Event or check | Boot |
   | --- | --- | --- |
   | OPFS refused, `getDirectory` rejects | the probe's directory lookup | installs at once, and the install falls back to memory as chapter 9 records |
   | No pool directory yet, a first boot | the probe's directory lookup answers `NotFoundError` | installs at once |
   | This worker installed the pool itself | the install it made | installs at once |
   | No predecessor, pool free | alive lock free, every handle opens | installs at once |
   | Predecessor alive and holding the alive lock | the alive lock's release | waits for it within the bound |
   | Predecessor released the alive lock, handles not yet | `NoModificationAllowedError` on a pool file | probes again after 50 ms within the bound |
   | Predecessor died before taking the alive lock, holding the pool | `NoModificationAllowedError` on a pool file | probes again after 50 ms within the bound |
   | A live page or test worker installed the pool | `NoModificationAllowedError` on a pool file | probes again after 50 ms within the bound |
   | A pool file answers another error | the probe's acquisition | stops probing and installs, whose own handling applies |
   | The bound runs out in any waiting row | the 10 s bound | fails with `BootError::Storage(AcquireError::Held)`, reported to the page |

7. **Lifecycle frame waits.** `live_rules::reconciliation_finds_a_helper_change_without_a_marker_event` and `live_rules::live_only_non_key_column_moves_database_queried_facts_and_subscriber_rows` timed out locally on `main` 9f885c4e1 in the unoptimised `test` profile, each passing 18 of 20 sequential runs, and never in CI, which runs the optimised `testfast` and `release` profiles. Each failure received its `FullResyncRequired(AuthorizationChange)` after 10.09 to 16.36 s, because `lifecycle::next_control` declared a 30 s bound and enforced a 10 s receive timeout. The helper enforces the one 30 s bound. No caller relied on the shorter timeout. The callers that loop past unwanted frames re-arm the bound per frame and keep the runner's five-minute termination as their outer limit. No timer or poll sits between the rules installation and the queued `RulesSnapshot`. Instrumented `testfast` runs of both tests put about 0.24 s there in `subql`'s `Engine::follow_access_rules`, which matches the served tables against the followed rules and rebuilds the read rules under the dispatch gate, and the unoptimised profile stretches it to about 4 s. The reconciliation test's delay before the server sees the change is its own one-second reconciliation interval, where time is the subject. After the change, 20 sequential iterations of both tests in the `test` profile passed 40 of 40, the slowest runs taking 48.6 s and 60.8 s.
8. **Android live trace markers.** The live checks of `connetto-android-proof`, in `examples/demo-stack/src/bin/connetto-android-proof/live.rs`, protect the demo's live channel on a device. Each check correlates its trace with a marker that `adb shell log` writes and the proof's `logcat` reader must consume within 30 s. Two failures among the 157 completed `Android emulator proof` jobs in `ci.yml` runs since 2026-11-19, both at `live trace deadline`. In [47088931251](https://github.com/connetto-rs/connetto-rs/actions/runs/47088931251) on the plan-only `test/r113-column-subset`, the `log` command for `connetto-live-proof-4`, the first marker of the paused page check, exited successfully after 23 ms and the reader never saw the marker. In [45727348212](https://github.com/connetto-rs/connetto-rs/actions/runs/45727348212) on `feat/state-bot-list-per-request`, the deadline expired in the account switch check. The marker is lost inside `logd`. A streaming reader of several buffers drops runs of 100 to 400 ms of entries after one entry from another writer thread lands behind a higher sequence number already flushed, and `logcat`'s default buffer set includes `kernel`, which `logd` writes from its own thread. On an API 35 emulator, readers of `main` lost 0 of 25000 markers, readers of `main,system,crash` 0 of 7500 and readers of the default set 41 of 12500, the lost runs taking `RustStdoutStderr` events the account switch check counts as well. The reader streams `main` alone, which holds the app's trace and the markers, and the maintainer reports the `logd` defect to AOSP.
9. **Keepalive connection notice.** `keepalive::an_answered_probe_keeps_the_link_and_probes_again` protects a link whose probes are answered. Two failures in the `Coverage client` job, [45672904342](https://github.com/connetto-rs/connetto-rs/actions/runs/45672904342) on `main` on 2026-11-25 and [46716390575](https://github.com/connetto-rs/connetto-rs/actions/runs/46716390575) on 2026-12-01, each reporting that the connection never stood within 5 s, and one more locally under a parallel run. The suite's `running` helper spawns the pump before the test takes its event receiver, so the pump can publish `Connected` first, the way candidate 4 missed `Sunset`. `a_silent_upstream_is_dropped_and_the_client_recovers` and `a_pong_with_another_nonce_does_not_answer_the_probe` wait on the same helper. The helper now takes the receiver before it spawns the pump and hands it to all three, and the answered probe test waits for the server to draw a third probe with no `Offline` event in between, in place of a window of six probe bounds. In the `testfast` profile, 200 sequential runs passed 200 of 200, the slowest taking 0.67 s.
10. **Desktop keyring dialogs.** The GNOME and KDE stages of the `Custody tests` job, in `scripts/desktop-proofs/gnome/scenario.sh` and `scripts/desktop-proofs/kde/scenario.sh`, protect the Linux secret store's prompts on both desktops. Five failures on `main` among the 245 completed `ci.yml` runs since 2026-11-19, and three more on branches. GNOME's `1-create` reported `the desktop keyring stayed locked: the dialog was dismissed or could not be shown` in [45019739164](https://github.com/connetto-rs/connetto-rs/actions/runs/45019739164) on 2026-11-22 and [47121332120](https://github.com/connetto-rs/connetto-rs/actions/runs/47121332120) on 2026-12-03, and once on a branch. KDE's `1-create` reported `Can't find session /org/freedesktop/secrets/session/1` in [45672904188](https://github.com/connetto-rs/connetto-rs/actions/runs/45672904188) on 2026-11-25, and twice on branches. KDE's `2-unlock` reported `Wrong padding error: Unpad Error` in [45051822979](https://github.com/connetto-rs/connetto-rs/actions/runs/45051822979) on 2026-11-22 and [47363098921](https://github.com/connetto-rs/connetto-rs/actions/runs/47363098921) on 2026-12-04. The kinds come from two upstream defects, and none is a wait in the scripts.
    - **GNOME `1-create` is an upstream gcr 3 defect.** The screenshots of all three failures show the dialog answered correctly, and the daemon logged `Cannot import an invalid key`. `gcr-prompter`'s secret exchange strips leading zero bytes from the Diffie-Hellman shared secret before deriving its key, while `gnome-keyring` pads the secret to the prime's length, so about one exchange in 256 derives two different keys. The maintainer reports it to gcr. Until a fixed gcr 3 reaches the image, `scenario.sh` reruns a GNOME stage once, only when the daemon logged that message, and keeps the first attempt's logs and screenshots under a `-first` suffix. The retry goes once the fix ships.
    - **Both KDE kinds are a `ksecretd` defect fixed upstream in KF 6.25.0** (KDE bug 514194). `ksecretd` derived its session key from an unpadded Diffie-Hellman secret and read public keys as signed integers, so some sessions held two different keys. `2-unlock` fails when the client decrypts what `ksecretd` encrypted. `1-create` fails when `ksecretd` cannot decrypt the client's secret, which `CreateItem` reports as `Can't find session`. The KDE image moves from `fedora:41`, past its end of life, to `fedora:44`, whose `kf6-kwallet` 6.32.0 carries the fix. Locally, 400 runs of the KDE scenario on `fedora:41` (`kf6-kwallet` 6.18.0) failed 9 times, 6 at `1-create` and 3 at `2-unlock`, and 600 runs on `fedora:44` passed 600 of 600.
11. **Abuse proposal silence.** `abuse::the_application_decides_the_outcome_and_silence_takes_the_proposal` protects the application's verdict over an abuse proposal. Two failures in `Coverage server 2/4`, [44736162086](https://github.com/connetto-rs/connetto-rs/actions/runs/44736162086) on `main` at 080a89d14 on 2026-11-20 and [44483120387](https://github.com/connetto-rs/connetto-rs/actions/runs/44483120387) on `feat/stored-account-deletion-browser` on 2026-11-19, each reporting `the application was asked`. Corrected on `main` by #600 on 2026-11-21, after both failures. The policy reports each answer on a `watch` channel, and the declined half waits for that answer and then for a later refused probe before it asserts that no ban was written, so the policy's answer is the boundary open point 1 asks for, and the candidate leaves the queue. On `main` 57fb48309 in the `release` profile, 100 sequential runs passed 100 of 100, the slowest taking 0.72 s.
12. **Catch-up read shutdown.** `reconnect::failures::shutdown_interrupts_a_pending_catchup_read_and_sends_its_fatal_frame` protects the fatal frame a shutdown sends to a session blocked in catch-up. One failure in `Coverage server 2/4` of [46470881263](https://github.com/connetto-rs/connetto-rs/actions/runs/46470881263) on `main` on 2026-11-30, where `manager.shutdown()` interrupted 0 sessions and the test expects 1. The test was right and the count was wrong. `SessionManager::shutdown` set its flag and woke the catch-up walker before it drained the registry, so a session in catch-up could see the flag, send its own `ServerShuttingDown` and unregister first, and the drain then counted nobody although the client was told. A failing run recorded one live connection just before the call, a 0 from it and the client's `ServerShuttingDown` frame after it. The flag is now set under the registry lock that drains it, so a session reacting to it unregisters only after the drain counted it, which also corrects the count `ServerHandle::shutdown` returns. On `main` 57fb48309 in the `release` profile, the test failed 1 of 200 and 1 of 1500 sequential runs, and with the fix it passed 4000 of 4000 runs, four at a time.
13. **Outage notice.** `outage::an_outage_stalls_delivery_loudly_and_recovers_without_a_reconnect` protects the client's report of a stalled upstream. One failure in `Coverage rest` of [46636740925](https://github.com/connetto-rs/connetto-rs/actions/runs/46636740925) on `main` on 2026-12-01, at `outage.rs:101`, reporting that the client was never told of the outage within the test's bound. The test collected frames for a fixed 3 s window after the insert and then required a `DeliveryPaused` among them, so it assumed the change stream carried the row and its first authorization attempt failed within 3 s. The failing run took 23.7 s beside membership tests taking 32 to 55 s, where passing runs take about 5 s. The ingest loop holds the row's event until an authorization attempt succeeds and announces the pause at the first one that fails, so the pause is the boundary open point 1 asks for. The test now waits for the pause under a 30 s bound and fails on any row delivered before it. In the `release` profile, 100 sequential runs and 100 runs four at a time passed 200 of 200, the slowest taking 6.8 s.
14. **Withdrawal after an unencodable old value.** `failure_arms::a_withdrawal_from_a_wire_unencodable_old_value_must_not_kill_the_stream` protects a stream that must survive a row it cannot encode. One failure in `Rust tests server` of [45051822979](https://github.com/connetto-rs/connetto-rs/actions/runs/45051822979) on `main` on 2026-11-22, at `failure_arms.rs:490`, reporting that bob's own row stopped arriving on a stream his subscription never left. The test is right, and the delay is a Postgres defect. Locally 7 of 1417 runs on `postgres:16` 16.15 delivered bob's row after 9479 to 9481 ms where the others took 4 to 24 ms. In the traced slow runs bob's `INSERT` committed in 0 ms and the logical walsender then sent nothing for 9.48 s while the client waited for data. A logical walsender reads the flush position before it joins the wakeup condition variable, so a commit flushed in between leaves it asleep until its timeout. Postgres fixed the race in [bc85373ff134](https://github.com/postgres/postgres/commit/bc85373ff134), backpatched to 16 as [2161e1732f5a](https://github.com/postgres/postgres/commit/2161e1732f5a), and no release before the minors of 2027-02-11 carries it. The test stays unchanged, and the candidate leaves the queue once `postgres:16` resolves to 16.17, when a hammer of the test confirms it.
15. **Remaining classified waits.** Extend the CI-backed queue after the named candidates, retaining one test per pull request and ordering by downstream impact followed by observed flakiness.
16. **The guard.** A separate `disallowed-methods` pull request for `tokio::time::sleep` and `std::thread::sleep`, with each legitimate timer carrying an `expect` and a reason.

Candidates 10 to 14 come from the 83 failed `ci.yml` and `coverage.yml` runs since 2026-11-19, whose 113 failed test jobs were read for the failing test. The rest of those failures are compile errors on branches, runner failures (an `apt` fetch, a Docker container that could not start for `openfga_live::a_changed_owner_reaches_the_store_before_the_row_is_delivered`, a page fetch in `Passkey gate`), candidates already named, and `connetto-ios-proof`'s `tests::a_star_matrix_needs_current_answers_after_the_freshness_boundary`, which failed six times on 2026-11-19 alone and not after. Browser test failures in `wasm-smoke` appear only on `feat/state-bot-list-per-request` and `r107-follow-live-rules-slice3` and stay out of the queue until one fails on `main`.

These are observed failure counts in a selected historical sample, not estimated failure probabilities. Every named test also passed in sampled logs. The failing branches are `feat/r77-s11c-pushed-verdicts`, `feat/r77-s11b-bookkeeping-catalog`, `test/harness-container-slots`, `refactor/fold-harness-and-android-duplicates`, `ci/apt-lock-timeout` and `main`, respectively. Current source was inspected for candidates 1 to 5. Their current runtime behaviour and other branches are unchecked. PR #457 changes different tests and does not discharge candidates 1 or 2.

Outside the candidates, the client `it` suite on `main` 7cb9c702e fails in the iOS simulator. In each of 11 runs, `courier_dial::a_refused_courier_dial_backs_off_under_the_live_pump`, from #471, failed its child-process phase, three `background_run` tests, from #657, answered `Foreground` where `CaughtUp`, `Adopted` or `Gated` was expected, and `background_run::a_launch_with_another_client_type_closes_the_run_and_opens_its_own` failed its outcome check. In some of the runs `background_run::a_background_run_that_never_reached_a_server_answers_unreached` and `native_auth::a_background_run_for_an_account_without_a_refresh_token_answers_no_identity` also answered `Foreground`, for 5 to 7 failures a run. No CI job has run the suite in the simulator since #474, so reviving that job starts from these failures and from the simulator `libpq` candidate 1 names.

### Verification

Use CI history as the source of flakiness evidence. After an edit, hammer only the affected test. No companion suite or unrelated tests as stress load. Keep deadlines solely for failure detection. Record the exact repetition count and outcomes with each fix.

### Open points

1. **Silence assertions.** Determine the processing boundary for the specific test when its slice is reached.

### Done when

No wait in the workspace synchronises on a timer except sites carrying an `expect` and a reason, the clippy guard refuses a new one, and each converted test passes its targeted repetition run.

---

## R119: end-to-end encryption, a design

**Status.** NOT STARTED. Minted 2026-11-29 with the maintainer as a design, the way R24, R25 and R30 were. Its deliverable is [chapter 22](../docs/architecture/22-end-to-end-encryption.md) as the normative record, every open point below settled there, and the build phases derived from it.

**Blocked on** nothing.

**Changes state.** None, since a design writes no code. Each derived phase names its own, and one touching connetto-schema's core or R74's enrolment tables carries R118 or R74 as a dependency while either is unfinished.

### Purpose

Protected user data must be readable only by the user and by whoever the user shares it with. Today every row and every file chunk is plaintext to the server process, the database, its backups, its standbys and its operators, and the replica is encrypted only at rest on the device ([chapter 14](../docs/architecture/14-at-rest-encryption.md)). This phase designs encryption on the user's devices, so the server stores and relays ciphertext and never holds a key that opens it, and a compromised server learns no sealed plaintext.

### Decisions, taken with the maintainer on 2026-11-29

Chapter 22 carries each as a **Decided** statement.

1. **The adversary is the server.** A sealed value is readable only by the user and the principals the user shared its key with. The server, its database, its backups and its operators hold only ciphertext, wrapped keys and public keys.
2. **The key tables live in connetto-schema's core.** Every deployment on the standard schema has them, and rls2fga and pg2sqlite translate their policies like those of any other core table.
3. **No cryptography runs on the server.** No `pgcrypto` or `pgsodium` call encrypts or decrypts sealed data, and no key that opens sealed data reaches the server, its logs or its SQL.
4. **Declared columns of a sealed resource are sealed.** The schema declares which columns can be sealed. A resource is marked sealed when it is created and stays sealed, its declared columns are ciphertext, and it is never granted to `everyone` or `signed_in`, so public material stays plaintext and moderatable on the server.
5. **Every defence against a compromised server is in scope.** Signed grants and memberships, signed wraps and writes, key transparency for public keys, and rollback and fork detection.
6. **Files are in scope.** A sealed resource's files are sealed with it.
7. **Bots reach sealed data by an explicit share.** An installation has its own key pair and opens a sealed resource only once it is shared with that installation, like any user. A delegated agent (R99 decision 9) never receives a user's keys.
8. **The browser seals.** The web client seals and opens like a native one and publishes a WAICT integrity manifest, so a browser enforcing WAICT refuses modified code. Chapter 22 states that a browser without it trusts whatever code the server serves.
9. **Recovery is an offline recovery code plus a synced passkey.** A user who loses every device, the code and the passkey loses the sealed data, and no key escrow exists on the server.
10. **A user fetches the public keys of the principals the user can already name in a grant**, so key lookup reveals nothing granting does not.
11. **Abuse is answered by franked reports and a share cap.** A recipient reports sealed content with a franking proof that the reported principal sent it, operators act on reports through R36's bans, and a cap the deployment sets bounds how many principals and links a sealed resource reaches. No device scans content before sealing it.

### The design this phase starts from

The shape presented to the maintainer on 2026-11-29, following Jazz groups, Keyhive, Proton Drive and Matrix cross-signing, which chapter 22 records as proposed until this phase settles it.

- Every grantee that can hold keys, a user, an installation, a team, an organization or a link, has a key pair per epoch. `everyone` and `signed_in` hold none.
- Every device of a user or an installation has an encryption key and a signing key, certified by a device the principal already trusts.
- Every resource has a symmetric key per epoch.
- Each wrap table mirrors a table the core already has. A principal's private key is sealed to its devices, a team or organization key to its members after `memberships`, `team_members` and `team_parents`, a resource key to a grantee after `grants`, and a child resource key under its parent's after `resource_parents` and the project of an ownable.
- A sealed column carries its key epoch, its ciphertext under XChaCha20-Poly1305 with the table, row, column and epoch as associated data, its author device and a signature.
- A removal of access marks the affected keys due for rotation through a trigger, and the marker reaches clients through subql. The next client allowed to share mints the next epoch, wraps it to the remaining holders and re-wraps the descendants. A removed party keeps what it already decrypted.

### Open points

Settled with the maintainer one at a time, each recorded in chapter 22 with its rejected alternatives.

1. **Where the client seals.** The sync layer seals on upload and opens on arrival, so the replica keeps plaintext under the replica key and local queries, pg2sqlite's local policy checks and search keep working, or the replica keeps ciphertext and the application opens values.
2. **How authorization is signed.** Signing devices and signatures on the `grants`, `memberships` and `team_members` rows themselves, or a separate signed log, and how the rows R118 decision 8 has triggers derive are signed.
3. **Readers and writers.** Both roles hold the same key, so only signatures checked against the signed grant history keep a reader from writing a sealed value other clients accept.
4. **Device keys.** A P-256 key in the same chip as R74's signing key, used through HPKE's DHKEM(P-256), or an X25519 key in the stores of R51 to R53 and R71, and whether shares wrap to a principal key each device unwraps or to every device.
5. **Key transparency and fork detection.** Which log, who audits it, and how rollback and fork detection hold under R77's offline exchange between peers.
6. **Share links.** R118 decision 3 makes a minted link key the `share_links` id. A sealed resource also needs a decryption secret in the link's URL fragment, which the server never receives, and the link grantee's key pair derived from it.
7. **The share cap.** What it counts, direct grantees, links, or the principals reached through teams and organizations, and its default.
8. **Franking.** Which writes carry a franking commitment and how a report reaches the operators and R36.
9. **Archives and restores.** What R26's `connetto-local-data` archive carries for sealed data and keys, and what a restore under chapter 20 does to key epochs and wraps.
10. **Files.** Per-file keys and ciphertext chunks stop the file server from assembling plaintext, serving `Range` through the manifest and tagging responses with the plaintext hash ([chapter 18](../docs/architecture/18-file-handling.md)), and shrink deduplication to chunks sharing a key. R79's peer media carries the same chunks.
11. **Server features over sealed columns.** Policies, `CHECK` constraints, triggers, subql filters and the server aggregates of R82 to R85 cannot read a sealed value. Which of them the build refuses over a sealed column, and the SQLippy rules that report them, among them a public-key table writable by another principal, a wrap insertable without the share right, and any server-side encrypt or decrypt call.
12. **Large groups.** One wrap per member costs a row per member on every rotation. Per-member wraps, MLS (RFC 9420) or Keyhive's BeeKEM.
13. **Recovery details.** The recovery code's form, passkey sync on each platform, and how a recovered user re-enrols devices.
14. **WAICT.** Which browsers enforce it when the design lands, and how a deployment publishes its manifest.

### Slices

The research comes first, each open point checked against the specification or source of the systems that settled it, Jazz, Keyhive, Proton Drive, Matrix, Messenger's Labyrinth and franking, MLS and WAICT, never against an assumption about them (Step zero). Then one pull request each, in this order.

1. **One per settled open point.** Each open point, once settled with the maintainer, lands in chapter 22 as a **Decided** statement with its rejected alternatives, and leaves this section in the same pull request.
2. **The event table.** Chapter 22 gains, before any build phase is minted, the full table of every event that grants or removes access against every key it touches and the job each event triggers.
3. **The build phases.** The plan gains the build phases with their blockers, `Changes state` lines and their own slices, provisionally the core tables, the client key crate, sealing in the sync layer, rotation, signed authorization with key transparency, sealed files, the SQLippy rules and every demo, the Tauri and Leptos demos first.

### Proof

Chapter 22 carries a decision for every open point and the event table, and every cryptographic choice cites the specification or crate source it was checked against.

### Done when

No open point remains in this section, chapter 22 is the normative record, and the build phases stand in the Status table.

---

## R120: disk encryption for a deployment

**Status.** NOT STARTED. Minted 2026-11-29 with the maintainer.

**Blocked on** nothing.

**Changes state.** Client tables, none. Server tables, none. Wire messages, none. Archive format, none. The server's settings gain the acknowledgement of an unencrypted location.

### Purpose

[Chapter 20](../docs/architecture/20-deployment.md#what-a-deployment-holds) lists everything a deployment holds, its Postgres cluster, the chunk store and the key files, and says nothing about protecting any of it at rest. A copied disk, snapshot or backup today hands over every row and every file chunk, and with `CONNETTO_JWT_PRIVATE_KEY_FILE` and `CONNETTO_CONTENT_KEY` whoever holds the copy can mint tokens and content tickets for any user. This phase researches current practice, documents what an operator does for every artifact of that table, ships the recipe as scripts, and has the server refuse an unencrypted location.

### Decisions, taken with the maintainer on 2026-11-29

1. **A key that opens data lives only in RAM.** At rest it exists only wrapped, under a TPM or a key management service that answers to the machine's identity, so a copied disk carries neither the key nor a credential that fetches it.
2. **The server refuses an unencrypted location unless the deployment acknowledges it.** At startup the server checks the block devices under its key files, its chunk store and a local `PGDATA`, and refuses to start over an unencrypted one unless the deployment acknowledges that location with a reason, the pattern of R118 decision 9.
3. **The recipe ships as scripts.** `examples/demo-stack` carries the full-disk encryption, swap and core-dump setup as scripts, and a CI job runs them on a QEMU VM with a software TPM (`swtpm`).

### Starting position

The host's full-disk encryption protects the server at rest, LUKS2 on Linux unlocked through the TPM (`systemd-cryptenroll`) or a Tang server (Clevis), or the cloud provider's disk encryption under a customer-managed key, in preference to database TDE (`pg_tde`) or `pgcrypto`. It protects copies taken away from the running host and does nothing against an attacker on the live host, which is R119's adversary. The research confirms or overturns this.

### Questions the research answers

Each answer cites primary sources, vendor documentation, manual pages and standards.

1. **Unlock methods.** TPM2 under which PCR policy (Secure Boot state, `systemd-pcrlock`, signed PCR 11 policies), Tang, a passphrase over SSH in the initramfs, and what each leaves open among a cloned disk, a stolen whole machine and a tampered boot chain.
2. **Cloud hosts.** What each major provider's disk encryption under a customer-managed key protects, what the provider can still read, and what confidential VMs (SEV-SNP, TDX) add.
3. **Paths from RAM to disk.** Swap, core dumps, kernel crash dumps, hibernation, VM memory snapshots and `/tmp`, how each is closed and how an operator checks it is closed.
4. **What Postgres writes beyond its tables.** WAL, temporary files, the logical decoding spill files under `pg_replslot` for connetto's slot, and server logs carrying statements or bound parameters (`log_statement`, `log_parameter_max_length`, `auto_explain`).
5. **Backups and standbys.** pgBackRest's repository encryption, WAL-G's, encrypted `pg_dump` output, the chunk store's own backup, object-store encryption, and standbys on their own encrypted disks.
6. **Key files.** How `CONNETTO_JWT_PRIVATE_KEY_FILE`, `CONNETTO_CONTENT_KEY`, the device issuer key and the provider client secrets reach the process with no plaintext copy on disk, through systemd credentials encrypted to the TPM (`LoadCredentialEncrypted=`), Vault or OpenBao, or a cloud secret manager.
7. **TDE.** What `pg_tde` and the commercial TDE servers add over full-disk encryption, recorded so a deployment knows when it would want one.
8. **Decommissioning.** Destroying a disk's key slots so a retired disk needs no wipe.

### Open points

1. **What the check does where it cannot see the device.** An object-store chunk store, a Postgres on another host, an overlay filesystem inside a container and a non-Linux host each hide the block device, and a key held on `tmpfs` or as a systemd credential is on no disk at all.

### Slices

The research comes first, notes answering each question with their sources, untracked like every research document. Then one pull request each, in this order.

1. **The chapter 20 section.** A column in its artifact table naming what protects each artifact at rest and how an operator checks it, the Linux recipe, the cloud notes, the checklist of paths from RAM to disk with the command that checks each, and backups, linked from chapter 14 so the client and server halves of at-rest protection point at each other.
2. **The startup check.** The check and its acknowledgement setting on `ServerBuilder`, in the configuration style R37 set, proven by the loop-device refusal below.
3. **The recipe.** The `examples/demo-stack` scripts and the CI job running them, proven by the clone test below.

### Proof

The CI job applies the scripts on a QEMU VM with `swtpm`. A copy of its disk attached to a second VM fails to unlock, a forced crash of the server process leaves no core dump, and swap holds no plaintext page. The server started over a key file on an unencrypted loop device refuses, starts once that location is acknowledged, and starts unacknowledged on the encrypted VM. Every claim in the section cites its source.

### Done when

Chapter 20 says for every artifact of its table how it is protected at rest and how an operator checks it, the CI job passes the clone test, and the server refuses every unacknowledged unencrypted location it can see.

---

## R121: a standalone replica with no server

**Status.** NOT STARTED. Requested on 2026-12-03 by the APS procedure runner components (`earth-metabolome-initiative/aps-ui-components`, decisions D28 to D30 of its `plans/procedure-runner.md`), and designed with the maintainer the same day.

**Blocked on** nothing.

**Changes state.** Client tables, `_connetto_standalone` holding the snapshot a replica was seeded from. Server tables, none. Wire messages, `SyncStatus` gains `Standalone`, which bumps `PROTOCOL_VERSION`. Archive format, none, and an import into a standalone replica is refused.

### Purpose

A demo served as static files, as GitHub Pages serves them, has no connetto server, yet its components read through `use_live` and write through the replica as they do against a deployment. Today a client with no reachable server keeps every write pending forever, answers no aggregate, cannot start from rows nobody delivered, and has no way to show another person's writes arriving. This phase boots a replica from a snapshot built at build time, acting as a fixed identity, with every write final once the replica's policies and triggers accept it, and lets the page script a colleague whose writes arrive the way the server's rows do.

### Decisions, taken with the maintainer

1. **The snapshot is a seed applied like a first sync.** It carries the identity, the bundle's version and one zstd patchset of the seeded rows under their logical names, the bytes a server sends as `SnapshotPatch`. A boot opens a fresh replica from the build's own DDL through the ordinary open path, under a key minted on the device, then applies the seed under the write exemption with the server-wins resolver. A whole database image was rejected, because a durable replica is ciphertext under a key that does not exist at build time.
2. **The colleague writes under the write exemption.** A call runs the application's Diesel statements with the caller functions answering the colleague, a user or an app installation, and the exemption raised, so row-level security is skipped as it is for every row a server delivers while the deployment's own triggers, the claim lock among them, still run and can refuse. Its rows reach live queries as any change does and are never the visitor's pending writes. Judging them by the colleague's own policies was rejected, because a replica holds one kind's policy copy and a tab's mirror lacks the colleague's grant rows.
3. **The colleague runs in the worker, woken by committed changes.** In the browser the application registers its script from its worker entry point, and the script is woken by the first boot, its own timers and every committed write of the visitor. A UI event that writes nothing wakes nothing, so no tab-to-worker request carries script events.
4. **A changed seed merges and a changed schema resets.** The replica records the snapshot it was seeded from. A snapshot whose seed changed under the same bundle version applies the difference as a delivery, every row of the new seed landing with the server-wins resolver and every row the old seed held and the new one dropped deleted, so the visitor's other rows stay. A snapshot of another bundle version resets the replica to it, since rows of the old shape cannot be carried and nothing is unsynced.
5. **Standalone is a status of its own.** `SyncStatus::Standalone` is stated at open and never changes, so a component tells a demo apart from a lost server, shows the colleague's markers live, and marks nothing pending.

### Design

**The identity.** A standalone build names the values the replica binds for its caller, the caller function, the subject set, `NULL` for a caller holding no key, and the bot list, the wildcard for a person, under the signed-in copy. The snapshot carries them with the replica name, derived from the identity's serde encoding as a held credential's is. The colleague's identity names the same three values.

**Writes are final where they commit.** A standalone connection installs no outbox triggers, so a write the replica's policies and triggers accept commits and nothing records it. A server-derived write a trigger brackets (R118 decision 8) stays as the trigger computed it, since no server will derive it again. The shared store is off, its tables living in `main` as a relay mirror's do, because one identity has nothing to share and an overlay exists only to wait for the server. `unsynced_work` is empty, so the components' pending marks never appear.

**Every answer is local.** A replica with no server holds everything its caller sees, so `watch_value`, `watch_groups` and `watch_rows` re-execute against the replica on change, the path a device-private aggregate already takes. A subscription is recorded and never sent. A call that needs a server answers `ClientError::NotConnected` as it does offline, and a share-key change, an archive import and a forget are refused with `ClientError::Standalone`.

**Reset.** A reset deletes every synced row and every tier row in one transaction under the exemption, applies the seed again, and refreshes every live query, with no reload.

**The snapshot builder.** A native function in `connetto-client` opens a standalone replica of the bundle in memory with an empty seed, runs the application's seed closure through the colleague call, as many identities as the seed names, captures a session patchset over every synced table, renames it to logical names and returns the encoded snapshot. A build script or an `xtask` calls it and writes the bytes the page includes.

**The browser.** `WebClientBuilder::standalone(snapshot)` boots the worker as a signed-in durable boot does, OPFS where the browser allows it and memory where it refuses, minting the replica key in the key store at first boot with the gate off. The hub is the terminal authority for the synced tier as it already is for the device-private tier, so a tab's synced mutation is applied, acknowledged and fanned out at once, with what the worker's triggers wrote. The boot hands the worker entry point a handle whose calls run the colleague's statements between hub requests and whose stream yields each committed change, and a tab resets through a request the hub serves.

### Every event in every situation

At boot, by what the replica entry holds.

| Situation | Boot |
|---|---|
| No replica | Fresh open, seed applied, snapshot recorded, `Standalone` stated |
| Seeded from this snapshot | Opened as it is |
| Seeded from another seed under this bundle version | The seed difference applied as a delivery (decision 4), snapshot recorded |
| Seeded under another bundle version or major | Wiped, then booted as with no replica |
| A replica that is no standalone one | Refused with `ClientError::Standalone`, since its unsynced writes would be lost |
| A replica whose key is gone | Wiped, then booted as with no replica, since nothing in it is unsynced |
| OPFS refused | In memory, booted as with no replica on every load |

While running, by event.

| Event | Native or worker connection | Browser tab |
|---|---|---|
| Visitor write | Judged by the replica's policies and triggers, committed, nothing recorded, live queries refreshed | Sent to the hub, judged and committed there, acknowledged at once, its effect fanned out to every tab reading a touched table |
| Colleague call | One transaction, caller functions answering the colleague, exemption up, triggers running, caller restored after commit or failure, live queries refreshed | Runs in the worker only, its effect fanned out like a visitor write |
| Aggregate or re-executed row watch | Answered from the replica on every change | Answered from the mirror, which subscribes the tables the query reads |
| Reset | Rows deleted and the seed applied in one transaction, live queries refreshed | A request the hub serves, fanned out as a full resync to every tab |
| Share-key change, import, forget | Refused with `ClientError::Standalone` | Refused with `ClientError::Standalone` |
| A call needing a server | `ClientError::NotConnected` | `ClientError::NotConnected` |
| Tab attach | Not reachable | `Standalone` stated after the tab's acknowledgement with its identity |
| Close or reload | The replica stays, durable or not by the storage chosen | The worker's replica stays |

### Slices

One pull request each, in this order, each recording its part in chapters 09 and 13.

1. **This record.**
2. **The standalone connection.** The snapshot type, `ClientBuilder::standalone` and its in-memory terminals, the seed applied at a fresh open, writes final where they commit, and `SyncStatus::Standalone` with the wire bump. Proven natively over a seed patchset the test builds, a visitor write a policy refuses refused, an accepted write leaving `unsynced_work` empty, a trigger-derived row kept, and every seeded row read back.
3. **Local answers and reset.** Aggregates and re-executed row watches answered from the replica, and reset. Proven by a `watch_value` count following a write, and a reset restoring a seeded row the visitor deleted while live queries follow.
4. **The colleague call and the snapshot builder**, the builder seeding through the call. Proven by a claim trigger stamping the colleague as editor, the visitor's caller restored after a failing call, a trigger refusing the colleague's write to a field the visitor holds, and a built snapshot booting with every row the seed closure wrote.
5. **The durable standalone replica.** The durable stage, the recorded snapshot and every boot row of the table above. Proven natively over a file, one test per row.
6. **The browser boot.** `WebClientBuilder::standalone` over OPFS and the memory fallback, and the hub as the synced tier's authority, with a `wasm-smoke` suite booting a snapshot, writing from a tab and reloading.
7. **The worker's colleague and the tab's reset.** The worker handle and its change stream, the reset request, and the Leptos proof below.

### Proof

A Leptos page in the `wasm-smoke` suite boots a standalone snapshot with no network, reads every seeded row through `use_live`, writes as the visitor, keeps its rows across a reload until a reset, and shows a worker-side colleague's rows through the same live query.

### Done when

A static page boots a standalone snapshot in OPFS or in memory, writes with no pending mark, survives a reload and a redeploy by the rules above, resets on request, and shows a scripted colleague's writes live.

---

# Cross-cutting checklist

**Wire changes.** A phase that breaks the wire bumps `PROTOCOL_VERSION` in the same pull request, by the rule [02-protocol.md](../docs/architecture/02-protocol.md#the-wire-version) states. Nothing is released, so a bump needs no coordination with older clients, and a mismatch stays detectable at the handshake.

**Type-enforced guards, not documentation.** The value handed to `connect` carries a marker for what the run keeps at rest and owns the device-private database beside it, so a durable one paired with an unkeyed replica is not a program, proven by `compile_fail` doctests on `Replica`. `Principal` makes all four arrival cases representable and, being an optional identity beside a set of capabilities, has no fifth state.

---

# Parked, with reasons

These are decided or recorded and belong to **no** phase. They are here so nobody treats their absence as an oversight.

**The unsynced-data warning as a session nears expiry needs no phase.** `expiry_warning` in `crates/connetto-client/src/teardown.rs` already takes the expiry, a lead time and the unsynced sequence numbers, and `session_expires_at` already reaches the client on the auth response. Its caller is the embedding application by design.

---

# What must not be done

Handoff, prompt, upstream and roadmap documents are process artifacts and are never committed. `docs/upstream-*.md` and `docs/handoff-*.md` are untracked and must stay so. This file and the architecture chapters are committed only when the maintainer names them in that moment.

Do not commit at all without an explicit instruction in the moment. Do not push. Do not open a pull request.

Do not treat a phase as done because it compiles. Every phase above has an acceptance section naming an observable result.

Do not implement R6 before R5b. R5b has landed, so this is discharged, and it is kept because the reason was never a cost preference: row-level security cannot answer a question about a row that is no longer in the table.

Do not build the local negative filter before R0 shows it is needed. Its trigger is a measured failure of the counter test with the caches enabled, and not before.
