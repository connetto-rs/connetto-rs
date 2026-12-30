# 09: WASM / Browser

This chapter covers what it takes to run the sync client in a browser. It states the platform constraints, the worker topology the database runs in, the hub the worker runs and how it schedules the tabs' requests, the storage the replica lives in, the transport, the seam the native and browser clients share, and the browser floors the build supports. The connection a tab holds and how the tabs and the worker speak is [the client connection layer](13-client-connection.md), the key handoff between a tab and the worker is [key custody](14-at-rest-encryption.md#key-custody), the worker's custody of the unlock is [authentication's browser and worker topology](11-authentication.md#browser-and-worker-topology), and the file content beside the replica is [client storage](18-file-handling.md#client-storage).

## Core constraints

| Constraint | Native | Browser |
|---|---|---|
| Threading | OS threads | One dedicated `Worker` per origin, the Web Locks election winner, with no shared memory beside the main thread |
| Filesystem | Direct, `std::fs` | OPFS through sync access handles, or the in-memory VFS where OPFS is refused |
| WebSocket | OS socket through `tokio-tungstenite` | The browser `WebSocket` through `web-sys` |
| SQLite | File-backed libsqlite3 | `sqlite-wasm-rs` over the same VFS |
| Blocking I/O | Available | Async only |
| Memory | OS-managed | The WASM linear memory, grown on demand |

All sync logic runs in a background `Worker`, never on the main thread, and the worker is the owner of every sync state. Whichever tab wins a Web Locks election spawns it through `spawn_db_worker` in [workers.rs](../../crates/connetto-web/src/workers.rs), and the tabs and the worker speak over `BroadcastChannel` and `MessagePort` through the `MessageTransport` framing the server wire uses.

Two interfaces pin the topology, one per direction. `createSyncAccessHandle` is `[Exposed=DedicatedWorker]` in the WHATWG File System IDL, so the database cannot live anywhere but a dedicated `Worker`, and a `SharedWorker` cannot host it in any conforming browser. Chrome does not even expose the `Worker` constructor in a `SharedWorker`, so a nested dedicated worker is no route either. `PublicKeyCredential` is `[SecureContext, Exposed = Window]`, so the unlock that produces the replica's key runs in a tab, and the key crosses from tab to worker as a non-extractable `CryptoKey` rather than as bytes. [Key custody](14-at-rest-encryption.md#key-custody) specifies the handoff and its residual exposure, and [authentication](11-authentication.md#browser-and-worker-topology) states the worker-custody invariant the handoff qualifies. Tokens travel in neither direction.

There is no `ServiceWorker` half of the topology. The worker lives as long as the tab that spawned it is open, leadership moves to another tab when that tab closes, and a reopened client reconnects and receives the pending `PatchSet` through [the reconnect path](06-reconnect.md#pending-mutations-on-reconnect). Authorization deadlines read `performance.now()` from the current global scope, in workers and windows alike.

## Communication with the tabs

A tab holds no connection to the replica. It runs its own [`connetto_client::ConnettoConnection`] over the wire, and the tab-to-worker leg carries the full protocol the server speaks, `ControlMessage` and `BulkMessage` frames over a `MessageTransport` in [frames.rs](../../crates/connetto-web/src/frames.rs). The worker side is the `RelayHub` in [relay.rs](../../crates/connetto-web/src/relay.rs), and `handle_tab_control` dispatches a tab's `Handshake`, `Subscribe` and `Unsubscribe`, `MutationHeader` and its patchset, `AckCredits`, `Ping`, `TabShareKeyChange`, `TabStorageUse` and `CourierNoticeAck`. The hub answers a handshake with the ack, the tab's identity, the gate state and the current sync status right after, so a tab attaching during an outage is not left showing stale rows in silence.

The worker's connection relays courier notices, [`connetto_client::ConnettoConnection::relay_courier_notices`], switched on by the boot before it first connects. It holds each [`connetto_core::messages::CourierNotice`] it receives on its current transport unacked, the hub sends the frame under the server's id to every handshaken tab and to every tab that handshakes while it is held, and the first tab's `CourierNoticeAck` is the one [`connetto_client::ConnettoConnection::ack_courier_notice`] sends upstream, a later tab's naming a frame no longer held and sending nothing. A dropped transport takes the held frames with it, and the server sends their rows again at the next handshake.

Courier receipt observations belong to the requesting tab. The hub maps each tab's `CourierAuditRequest` ID to a connection-owned observation and returns its `CourierAuditAnswer` only to that tab. Equal IDs in different tabs remain independent. An identical duplicate retains its deadline, and changed inputs cancel and refuse that ID. `CourierAuditCancel` and tab departure release the observation and its shared capacity. A same-account reconnect assigns a fresh upstream route while preserving the intake deadline. These read-only controls remain live with the gate locked and during content uploads.

[`connetto_core::messages::SyncStatus`] carries `Connected`, `Offline` or `Standalone`. A reconnect attempt in progress is indistinguishable to an application from being offline, and both mean the same thing, that what is being read may be stale. `Standalone` means no server exists, the replica booted from a snapshot and nothing it holds is pending (R121). The status rides `ControlMessage::SyncStatus`, so the hub forwards it to the tabs on the same channel as every other control frame. It defaults to `Offline`, because claiming a server is reachable before one has answered is the one answer that is certainly wrong.

## The worker hub

The hub's core is the `HubEvent` select in [relay.rs](../../crates/connetto-web/src/relay.rs), one select that arms every timer, the keepalive and the share-key deadlines among them, beside the gate prompt. The recovery loop serves the requests it would have refused while `main` owns the connection, and the table is the list of situations it handles. A cell says whether the request is served where it arrives, held until the upstream is back, or refused because the hub has ended. Tab work that the replica or the hub can answer stays live offline, so a tab can boot, subscribe, mutate and ask content questions before the worker reaches the server. The internal-lane content frames the replica answers, `Resolve`, `Pin`, `Unpin`, `ListPins`, `RefusedContent`, `RetryRefused`, `RetiredContent`, `ForgetRetiredContent` and `Tidy`, are served at idle and interrupt an attach or replay like the other replica-answered requests. The `Gate` event is the hub's own state, recorded and forwarded the way the hub's own sync status is.

| Request | Connected | Sleeping before retry | Connecting | Attaching | Replaying subscriptions | Closed |
|---|---|---|---|---|---|---|
| `Attached` | Served | Served | Served | Served if nothing is queued, else held | Served if nothing is queued, else held | Refused |
| `Frame` | Served | Served | Served | Interrupts on `TabShareKeyChange` and `TabStorageUse`, else held | Interrupts on `TabShareKeyChange` and `TabStorageUse`, else held | Refused |
| `CourierAuditRequest` and `CourierAuditCancel` after handshake | Served | Served | Served | Served independently | Served independently | Refused |
| `Gone` | Served | Served | Served | Audit ownership released, application teardown held | Audit ownership released, application teardown held | Refused |
| `Kill` | Served | Served | Served | Audit ownership released, application teardown held | Audit ownership released, application teardown held | Refused |
| `Unsynced` | Served | Served | Served | Interrupts | Interrupts | Refused |
| `LeaveShared` | Served | Served | Served | Interrupts | Interrupts | Refused |
| `Export` | Served | Served | Served | Interrupts | Interrupts | Refused |
| `Import` | Served | Served | Served | Interrupts | Interrupts | Refused |
| `ForgetRetired` | Served | Served | Served | Interrupts | Interrupts | Refused |
| `RefusedContent` | Served | Served | Served | Interrupts | Interrupts | Refused |
| `RetryRefused` | Served | Served | Served | Interrupts | Interrupts | Refused |
| `Internal` | Served | Served | Served | Interrupts on the replica-answered content frames, else held | Interrupts on the replica-answered content frames, else held | Refused |
| `CatchUp` | Probed at the cycle's next turn, a probe that cannot be sent recovering as any loss | Ends the sleep, never inside a rate-limited refusal's window, dropped when the floor covers the whole sleep | Kept until connected, a failed dial ends the next sleep at its floor | Kept until connected, a failed attach ends the next sleep at its floor | Kept until connected, a failed replay ends the next sleep at its floor | Refused |
| `PushBinding` and `Presence` | Sent when the server offers push | Remembered for attach | Remembered for attach | Interrupts | Interrupts | Refused |

An offline stage is a tab completing its full protocol, handshake, subscribe and mutation, against the relay while the upstream is absent. Every `Frame` the relay receives during idle recovery can be answered from local state. A handshake reads the tab's watermark from the replica, a subscribe reads the snapshot from the replica, and a mutation commits to the replica and to `_connetto_pending`, then replays exactly once when the upstream first attaches, under the exactly-once watermark. This is the same contract as the native client's offline write path, and serving frames during idle recovery makes the browser relay a true local peer rather than a proxy that requires a reachable server. The `with_connect_gate` default of `None` does not change any other row of the table.

A frame is held while attachment or subscription replay owns the connection unless it is one the replica answers or an audit control from a handshaken tab with live audit ownership. Application departure and kill teardown keep their queue positions because they unsubscribe through that connection. Audit controls from departed tabs leave connection and drain attempts unchanged. An interruption before the worker handshake acknowledgement drops the pending transport and redials. After acknowledgement, attachment resumes on the installed transport. Existing audit observations can expire without interrupting the handshake.

Application requests preserve arrival order. A serviceable application request is queued while an older application request is queued, and that queue drains in order once the upstream is back. After a tab's handshake, audit controls use an independent lane with per-tab ordering and can pass deferred application frames. Audit expiry and ownership cleanup continue while attachment or replay is stalled. Before the handshake, audit controls retain their place behind it. Refused means the intake has closed and the hub has ended, so every waiting reply sender drops and its caller reads the hub as gone.

The page reports push tokens and their alerts permission through `connetto_web::push::report_binding` on the `connetto-visibility` channel. The worker stores the registration in its process-wide push value and binds it on the upstream connection. Visibility aggregation sends foreground presence while any tab is visible and background presence otherwise, alongside the gate's `away` and `back` transitions.

With the optional `pushups` feature, the page calls `push::handle(&event)` from its own handler. A token reads notification permission before reporting, messages and dropped-message events call `visibility::report_wake`, and a failed registration is retried when the page becomes visible. A foreground permission read also retries registration after a refused permission becomes granted.

| Background job | Runs while | Held while | One turn is | Interrupted by |
|---|---|---|---|---|
| Outbox upload | Connected | Sleeping, connecting, attaching, replaying | One sendable entry, the one after the last attempt | A served request across its transfer, and a ticket wait that yields |
| Content ticket retry | Connected | Sleeping, connecting, attaching, replaying | One ticket request for the deferred entry | Queued local work, which takes the turn |
| Integrity walk | Connected, sleeping, connecting | Attaching, replaying | Eight chunks of the head file | Every other source, because the walk is one branch of the same wait |
| Orphan sweep | Connected, sleeping, connecting | Attaching, replaying | One listing, then eight deletions | Every other source, and a failure waits for the retry timer |
| Audit completion and expiry | Connected, sleeping, connecting, attaching, replaying, content transfer | Never | One tab-owned outcome or cancellation | Hub teardown |
| Drain dial and attachment | Held work owes a dial | Existing drain backoff | One correlated drain attempt | Audit controls, audit completion and tab departure cancel the attempt and reschedule retained work |

The upload and the ticket retry need a ticket the server mints, so they cannot run while the upstream is down and the table states that rather than leaving it to be rediscovered. The walk and the sweep read only the replica and the chunk store, so they run through the retry sleep and the connect, which is when a device is most likely to sit for a long time. They stop while the attach and the subscription replay own the connection, because the walk reads the replica through it.

**What a commit invalidates.** A resumable job carries a decision taken over state a later commit can change, so each commit says what it invalidates rather than each job guessing.

An import commit invalidates four things. The scan cursor, because the import can restore the chunk an earlier slice found missing, so the current file is scanned again. The orphan list, because a listed chunk can be exactly what the import wrote, so the list is taken again. The sweep schedule, which is owed a turn again because a failed import leaves chunks nothing names. And the outbox wake, because the restored writes and files are queued. A scan cursor is bound to the file and to a fingerprint of its ordered chunk list, so a manifest replaced under the same identity starts again even without this invalidation, and a retirement is decided by reading the missing chunk again at the end rather than by what a slice saw.

An upload success schedules two things. The retention pass, because an uploaded file is no longer unsent and nothing else releases it. And the next outbox attempt from what the walk left. A failed sweep keeps its turn owed and waits for the upload retry backoff rather than the next cycle, because a sweep lists everything the store holds and retrying that in a loop is worse than waiting. A retirement keeps the file identity in `_connetto_content_retired` until the application acknowledges it, because the dequeue destroys the only record that this device declared the file.

The worker relay runs the content integrity pass at boot and retries its outbox after import, reconnect, mutation acknowledgement, and backoff. Each wake attempts the entry after the one the last wake took, so a file whose ticket keeps being refused cannot starve the rest of the outbox. A ticket wait uses the connection's cancel-safe pump, returns unrelated upstream events to the relay, and yields to queued local relay work while remaining resumable, so a refused or slow mint cannot hold a tab's request.

**A standalone worker.** `WebClientBuilder::standalone(snapshot, prefix)` boots the worker from a snapshot with no server (R121), its replica under the application's `prefix` in OPFS, or in memory where the browser refuses OPFS. The boot dials and subscribes nothing and builds the hub with no reconnect, so no transport, keepalive, drain or content timer is ever armed, and every tab handshake is answered with `Standalone`. The hub is the synced tier's terminal authority as it is the device-private tier's. A tab's synced mutation commits on the worker replica under its policies and triggers with the tab's watermark, is acknowledged at once, and its captured effect, trigger rows included, fans out under logical names to every tab reading a touched table. A mutation carrying staged content is refused, since the build keeps no content. A replica whose key the key store lacks is removed through `ReplicaPlace::remove` with its tier and the hub's state, and a fresh key is minted before the durable step, since the core build carries no random source in the browser.

**The worker's colleague.** `WebStandalone::boot` returns a `StandaloneSession`, the `BootedSession` beside a `StandaloneWorker`, so the handle exists on every standalone boot and on no other. `StandaloneWorker::write_as(colleague, f)` runs `f` as one hub turn between tab requests under the connection's `write_as`, its captured effect fanned out under logical names to every tab reading a touched table, and answers the closure's value, the replica's refusal with nothing fanned out, or an error once the hub has ended or past thirty seconds. `StandaloneWorker::changes()` yields one `StandaloneChange` per commit that changed a synced row, its sorted logical tables and its `ChangeAuthor`, the visitor, a colleague or a reset, so a script reads what it needs through a colleague call. A device-private write names nothing, since a colleague never reads the visitor's private tier. A reader that falls 64 items behind is told how many it missed.

**A tab's reset.** A relay tab of a standalone hub asks for `reset_to_snapshot()` with `TabReset` quoting a request id, as a share-key change is asked. The hub resets its replica in one turn, sends every tab subscription `FullResyncRequired` with `FullResyncReason::SnapshotReset` and a fresh snapshot, names the reset on the change stream, and answers `TabResetAnswer` queued behind the asking tab's fresh rows. A reset the replica refuses is rolled back and answered `Refused` with nothing sent, and a tab of a hub with a server refuses the call itself with `StandaloneRefusal::NotStandalone` before asking.

## Storage

The replica is a `SQLite` file, encrypted with the page codec on both backends. The durable default is OPFS through the sahpool VFS, which allows one handle per file, and that is why the worker holds one database connection and the tabs reach it over the wire rather than over a second handle. `ReplicaStorage::install` in [storage.rs](../../crates/connetto-web/src/storage.rs) installs the OPFS pool when the browser allows it, and the same code runs against the in-memory VFS when it refuses.

When the browser refuses OPFS, the client boots the full topology on an in-memory replica. A Firefox private window refuses `getDirectory` with a `SecurityError`, which is the case the code names. The session gets a working, encrypted client, but the replica, the queued writes and the device-private tier all evaporate when the page reloads, and there is no cross-window sharing. The boot reports it in `BootedSession::replica_persistent`, which is `false` here and for every anonymous boot, so the application can warn that a reload loses the writes not yet sent. A durable fallback on IndexedDB through JSPI is planned in [R111](../../plans/master-implementation-plan.md#r111-a-durable-replica-where-opfs-is-refused).

The pool is one per origin, so a DB worker booted while another context still holds it would open its replica in memory. The boot installs through `ReplicaStorage::acquire`, which waits for the alive lock to be free and then for the pool's lock file and every slot file to open, probing every 50 ms because OPFS announces no release of a terminated worker's handles. A context that installed the pool itself skips the wait, and the boot fails with `BootError::Storage` when the pool stays held for 10 s. A page or test that keeps a database of its own outside the DB worker opens it through `ReplicaStorage::in_memory`, and one that prepares the pool before spawning a worker hands it over with `ReplicaStorage::release`.

The replica's key and signed grants paired with concrete `ShareLinkKey` values live in IndexedDB, and [key custody](14-at-rest-encryption.md#browser-key-store) owns that store. The database never runs on IndexedDB, and no SQLite adapter over it exists.

## Transport

The browser client speaks `web-sys::WebSocket`, and the same [`connetto_core::traits::Transport`] the native client implements backs it, with the same reconnect and keepalive logic and only the socket and the timer different. The relay hub fires the worker connection's keepalive deadline beside its other wakes. Individual browser waits fit the signed `i32` millisecond range, and callers retain their original monotonic deadline across waits.

The per-origin connection limit is why the topology is one connection. The elected worker holds the one upstream socket across all the tabs of the origin, and a browser that caps concurrent connections per origin never sees its limit, since the tabs share the worker's connection over the relay.

## File content

Without a filesystem, the file content rides the file crates' own browser storage, OPFS for the chunks beside the replica, and [client storage](18-file-handling.md#client-storage) owns the seam. Chunks are written to storage as they arrive rather than buffered whole, since the WASM linear memory is limited and a full file in memory would exhaust it.

## The platform seam

The native and the browser clients expose the same public API, and the platform-specific code sits behind [`connetto_core::traits::Transport`] and [`connetto_core::traits::Store`] in [traits.rs](../../crates/connetto-core/src/traits.rs), which is the signature of record. The native half implements them with `tokio-tungstenite` and `diesel` over `SQLite`, and the browser half with `web-sys::WebSocket` and `sqlite-wasm-rs` over the worker's VFS. The sync engine depends on the traits alone and holds no direct dependency on a platform I/O primitive. The async futures run on `tokio` natively and on `wasm-bindgen-futures` in the browser. Chunk storage is not among the seams, since the file crates own it.

The consumers are Rust web apps, so the bindings carry no TypeScript surface, and a bundle-size budget belongs to the embedding application, since only it knows what its own bundle can afford. The heavy component is `SQLite` at roughly 300 to 400 KB gzipped. WASM-specific behaviour is tested against the real browser APIs in a headless Chrome build, with no mocked browser environment.

## Supported browsers

The minimum supported browser is the strictest floor of the APIs the build uses, a dedicated `Worker`, `BroadcastChannel`, `navigator.locks`, OPFS and `createSyncAccessHandle`, all in a trustworthy origin, since `navigator.storage` and `navigator.locks` are `[SecureContext]`.

| Browser | Minimum | Binding constraint |
|---|---|---|
| Chrome desktop | 102 | `createSyncAccessHandle` |
| Edge | 102 | `createSyncAccessHandle` |
| Firefox desktop | 111 | OPFS |
| Firefox Android | 111 | OPFS |
| Safari desktop | 15.4 | `BroadcastChannel` and Web Locks |
| Safari iOS | 15.4 | `BroadcastChannel` and Web Locks |
| Chrome for Android | 109 | OPFS on Android |
| Android WebView | 102 | `createSyncAccessHandle` |

Android on the web is supported, on both Chrome for Android and Android WebView, and Android is also served by the native app. A browser below its floor is unsupported.
