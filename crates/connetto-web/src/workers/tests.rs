use core::time::Duration;
use std::cell::Cell;
use std::rc::Rc;

use connetto_client::away::Clock as _;
use connetto_client::{ExportScope, ImportOutcome, SystemClock};
use connetto_file_client::BrowserStore;
use connetto_file_core::{ChunkHash, ChunkStore};
use js_sys::Reflect;
use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::{JsFuture, spawn_local};
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};
use web_sys::{Blob, BroadcastChannel, DedicatedWorkerGlobalScope, MessageEvent};

use super::archive_channel::{
    decode_export_request, decode_import_request, export_generation_reply, export_reply_ok,
    import_generation_reply, import_reply_failed, import_reply_ok, is_import_generation_request,
};
use super::helpers::content_store_namespace;
use super::{
    BootIdentity, DB_ALIVE_LOCK, EXPORT_CHANNEL, HELLO_CHANNEL, IMPORT_CHANNEL, IntakeError,
    announce_tab, request_export, request_import,
};

wasm_bindgen_test_configure!(run_in_dedicated_worker);

#[wasm_bindgen_test]
async fn one_seed_keeps_two_account_replicas_in_separate_content_namespaces() {
    let worker: DedicatedWorkerGlobalScope = js_sys::global().unchecked_into();
    let alice = content_store_namespace("shared-seed", "replica-alice");
    let bob = content_store_namespace("shared-seed", "replica-bob");
    let hash = ChunkHash::from_bytes([0x41; 32]);
    BrowserStore::remove(&worker, &alice)
        .await
        .expect("clear alice store");
    BrowserStore::remove(&worker, &bob)
        .await
        .expect("clear bob store");

    let alice_store = BrowserStore::install(&worker, &alice)
        .await
        .expect("open alice store");
    alice_store
        .write_chunk(&hash, b"alice content")
        .await
        .expect("stage alice content");
    let bob_store = BrowserStore::install(&worker, &bob)
        .await
        .expect("open bob store");

    assert_ne!(alice, bob);
    assert!(!bob_store.has_chunk(&hash).await.expect("probe bob store"));
    BrowserStore::remove(&worker, &alice)
        .await
        .expect("remove alice store");
    BrowserStore::remove(&worker, &bob)
        .await
        .expect("remove bob store");
}

#[wasm_bindgen_test]
async fn export_without_a_worker_follows_the_liveness_lock() {
    let started = SystemClock.monotonic();
    let error = request_export(ExportScope::Unsynced)
        .await
        .expect_err("no worker can answer");

    assert!(matches!(error, crate::relay::ExportRefused::Gone(_)));
    assert!(
        SystemClock.monotonic().saturating_sub(started) < Duration::from_secs(1),
        "worker absence must not wait for an archive-size deadline"
    );
}

#[wasm_bindgen_test]
async fn an_export_wait_refuses_a_replacement_worker_generation() {
    let alive = crate::locks::hold_lock(DB_ALIVE_LOCK).await;
    let channel = BroadcastChannel::new(EXPORT_CHANNEL).expect("open export responder");
    let replaced = Rc::new(Cell::new(false));
    let on_message = {
        let channel = channel.clone();
        let replaced = Rc::clone(&replaced);
        Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
            let kind = Reflect::get(&event.data(), &JsValue::from_str("kind"))
                .ok()
                .and_then(|value| value.as_string());
            match kind.as_deref() {
                Some("export?") => replaced.set(true),
                Some("generation?") => {
                    let generation = if replaced.get() {
                        "replacement-worker"
                    } else {
                        "original-worker"
                    };
                    let reply = export_generation_reply(generation).expect("generation reply");
                    channel.post_message(&reply).expect("answer generation");
                }
                _ => {}
            }
        })
    };
    channel.set_onmessage(Some(on_message.as_ref().unchecked_ref()));
    let started = SystemClock.monotonic();

    let error = request_export(ExportScope::Unsynced)
        .await
        .expect_err("replacement worker must not satisfy the old wait");

    assert!(
        replaced.get(),
        "the export request reached the original worker"
    );
    assert!(matches!(error, crate::relay::ExportRefused::Gone(_)));
    assert!(
        SystemClock.monotonic().saturating_sub(started) < Duration::from_secs(1),
        "generation replacement must end the old wait promptly"
    );
    channel.set_onmessage(None);
    channel.close();
    drop(on_message);
    alive.release();
}

/// Two callers on one channel: each reply carries the request it answers, so
/// neither caller can be handed the other's archive.
#[wasm_bindgen_test]
async fn two_concurrent_exports_each_receive_their_own_archive() {
    let alive = crate::locks::hold_lock(DB_ALIVE_LOCK).await;
    let channel = BroadcastChannel::new(EXPORT_CHANNEL).expect("open export responder");
    let on_message = {
        let channel = channel.clone();
        Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
            let data = event.data();
            if Reflect::get(&data, &JsValue::from_str("kind"))
                .ok()
                .and_then(|value| value.as_string())
                .as_deref()
                == Some("generation?")
            {
                let reply = export_generation_reply("one-worker").expect("generation reply");
                channel.post_message(&reply).expect("answer generation");
                return;
            }
            let Some((tag, scope)) = decode_export_request(&data) else {
                return;
            };
            // The archive names the scope it was asked for, which is what makes
            // a crossed reply visible.
            let bytes: &[u8] = match scope {
                ExportScope::Everything => b"everything",
                ExportScope::Unsynced => b"unsynced",
            };
            let arr = js_sys::Uint8Array::from(bytes);
            let blob = Blob::new_with_u8_array_sequence(&js_sys::Array::of1(&arr))
                .expect("create archive blob");
            let reply = export_reply_ok(&tag, &blob).expect("export reply");
            channel.post_message(&reply).expect("answer export");
        })
    };
    channel.set_onmessage(Some(on_message.as_ref().unchecked_ref()));

    let (everything, unsynced) = futures_util::future::join(
        request_export(ExportScope::Everything),
        request_export(ExportScope::Unsynced),
    )
    .await;

    let everything_blob = everything.expect("whole archive");
    let everything_buf = JsFuture::from(everything_blob.array_buffer())
        .await
        .expect("read everything blob");
    assert_eq!(
        js_sys::Uint8Array::new(&everything_buf).to_vec(),
        b"everything"
    );
    let unsynced_blob = unsynced.expect("unsynced archive");
    let unsynced_buf = JsFuture::from(unsynced_blob.array_buffer())
        .await
        .expect("read unsynced blob");
    assert_eq!(js_sys::Uint8Array::new(&unsynced_buf).to_vec(), b"unsynced");
    channel.set_onmessage(None);
    channel.close();
    drop(on_message);
    alive.release();
}

/// Two callers on one channel: each reply is correlated by both generation
/// and request id, so neither caller receives the other's outcome.
///
/// Caller A sends a file whose first byte is `A` (success, 3 `rows_restored`).
/// Caller B sends a file whose first byte is `B` (failure). A swap would
/// cause A to receive a failure and B to receive a success: the per-caller
/// assertions catch it. Before per-request tag correlation, both callers
/// accepted the first broadcast reply and both returned `Ok`.
#[wasm_bindgen_test]
async fn two_concurrent_imports_each_receive_their_own_outcome() {
    let alive = crate::locks::hold_lock(DB_ALIVE_LOCK).await;
    let channel = BroadcastChannel::new(IMPORT_CHANNEL).expect("open import responder");
    let on_message = {
        let channel = channel.clone();
        Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
            let data = event.data();
            if is_import_generation_request(&data) {
                let reply = import_generation_reply("gen-1").expect("build gen reply");
                channel.post_message(&reply).expect("post gen reply");
                return;
            }
            let Some((tag, blob)) = decode_import_request(&data) else {
                return;
            };
            let channel = channel.clone();
            spawn_local(async move {
                let buffer = JsFuture::from(blob.array_buffer())
                    .await
                    .expect("read blob buffer");
                let bytes = js_sys::Uint8Array::new(&buffer).to_vec();
                let reply = if bytes.first() == Some(&b'A') {
                    import_reply_ok(
                        &tag,
                        &ImportOutcome {
                            rows_restored: 3,
                            rows_kept: 0,
                            writes_restored: 0,
                        },
                        0,
                    )
                } else {
                    import_reply_failed(&tag, "blob B rejected intentionally")
                };
                channel
                    .post_message(&reply.expect("build import reply"))
                    .expect("post reply");
            });
        })
    };
    channel.set_onmessage(Some(on_message.as_ref().unchecked_ref()));

    let make_blob = |content: &'static str| {
        let parts = js_sys::Array::new();
        parts.push(&JsValue::from_str(content));
        Blob::new_with_str_sequence(&parts).expect("create blob")
    };

    let (result_a, result_b) = futures_util::future::join(
        request_import(make_blob("A-blob content")),
        request_import(make_blob("B-blob content")),
    )
    .await;

    assert!(
        matches!(
            result_a,
            Ok((
                ImportOutcome {
                    rows_restored: 3,
                    ..
                },
                0
            ))
        ),
        "caller A expected success, got {result_a:?}"
    );
    assert!(
        matches!(result_b, Err(crate::relay::ImportRefused::Failed(_))),
        "caller B expected failure, got {result_b:?}"
    );
    channel.set_onmessage(None);
    channel.close();
    drop(on_message);
    alive.release();
}

/// An import wait ends with `Gone` when the answering worker is replaced by a
/// new generation rather than polling until the alive lock drops.
///
/// The assertion that would have failed before the fix:
/// `matches!(result, Err(ImportRefused::Gone(_)))` — the caller polled
/// indefinitely because the import channel does not replay the request to the
/// replacement worker and there was no generation check to break the loop.
#[wasm_bindgen_test]
async fn import_wait_ends_when_worker_generation_is_replaced() {
    let alive = crate::locks::hold_lock(DB_ALIVE_LOCK).await;
    let channel = BroadcastChannel::new(IMPORT_CHANNEL).expect("open import responder");
    // Phase 0: first gen request -> "gen-1"; phase 1+: -> "gen-2"
    let gen_phase: Rc<Cell<u32>> = Rc::new(Cell::new(0));
    let on_message = {
        let channel = channel.clone();
        let gen_phase = Rc::clone(&gen_phase);
        Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
            if !is_import_generation_request(&event.data()) {
                return;
            }
            let phase = gen_phase.get();
            gen_phase.set(phase + 1);
            let generation_name = if phase == 0 { "gen-1" } else { "gen-2" };
            let reply = import_generation_reply(generation_name).expect("build gen reply");
            channel.post_message(&reply).expect("post gen reply");
        })
    };
    channel.set_onmessage(Some(on_message.as_ref().unchecked_ref()));

    let arr = js_sys::Uint8Array::from(b"x".as_ref());
    let blob =
        Blob::new_with_u8_array_sequence(&js_sys::Array::of1(&arr)).expect("create test blob");
    let result = request_import(blob).await;

    assert!(
        matches!(result, Err(crate::relay::ImportRefused::Gone(_))),
        "expected Gone when generation replaced, got {result:?}"
    );
    channel.set_onmessage(None);
    channel.close();
    drop(on_message);
    alive.release();
}

/// A failure whose identity the caller does not know is ignored, so the wait expires instead.
#[wasm_bindgen_test]
async fn await_db_worker_ready_ignores_a_failure_with_foreign_identity() {
    let hello = "connetto-hello-foreign-failure";
    let channel = BroadcastChannel::new(hello).expect("hello channel");
    let sender = channel.clone();
    spawn_local(async move {
        crate::workers::sleep(core::time::Duration::from_millis(20)).await;
        let _ = sender.post_message(&JsValue::from_str("failed:foreign00000000:some-error"));
    });
    let error = crate::workers::intake::await_db_worker_ready_bounded(
        hello,
        &[],
        Duration::from_millis(300),
        Duration::from_millis(300),
    )
    .await
    .expect_err("deadline must expire");
    assert!(
        matches!(&error, IntakeError::NotReady { .. }),
        "expected NotReady, not a foreign failure: {error:?}"
    );
    channel.close();
}

/// A failure whose identity matches the one this caller was given is reported with its detail.
///
/// The assertion that would have failed before the fix: callers had to call
/// `err.as_string()` (a `JsValue` method) to inspect the failure; now `matches!`
/// on the enum variant suffices.
#[wasm_bindgen_test]
async fn await_db_worker_ready_reports_failure_for_own_identity() {
    let identity = BootIdentity::mint();
    let id_str = identity.to_string();
    let hello = "connetto-hello-own-failure";
    let channel = BroadcastChannel::new(hello).expect("hello channel");
    let sender = channel.clone();
    spawn_local(async move {
        crate::workers::sleep(core::time::Duration::from_millis(20)).await;
        let _ = sender.post_message(&JsValue::from_str(&format!(
            "failed:{id_str}:schema-mismatch"
        )));
    });
    let error = crate::workers::intake::await_db_worker_ready_bounded(
        hello,
        &[identity],
        Duration::from_millis(2_000),
        Duration::from_millis(2_000),
    )
    .await
    .expect_err("own-identity failure is reported");
    assert!(
        matches!(&error, IntakeError::BootFailed { detail } if detail.contains("schema-mismatch")),
        "expected BootFailed with the worker detail, got {error:?}"
    );
    channel.close();
}

/// An identity announced via `booting:` while waiting is learned and later matched against a
/// failure, so a follower tab fails fast for the boot that was announced.
#[wasm_bindgen_test]
async fn await_db_worker_ready_reports_failure_for_announced_identity() {
    let identity = BootIdentity::mint();
    let id_str = identity.to_string();
    let hello = "connetto-hello-announced-failure";
    let channel = BroadcastChannel::new(hello).expect("hello channel");
    let sender = channel.clone();
    spawn_local(async move {
        crate::workers::sleep(core::time::Duration::from_millis(20)).await;
        let _ = sender.post_message(&JsValue::from_str(&format!("booting:{id_str}")));
        crate::workers::sleep(core::time::Duration::from_millis(20)).await;
        let _ = sender.post_message(&JsValue::from_str(&format!(
            "failed:{id_str}:network-error"
        )));
    });
    let error = crate::workers::intake::await_db_worker_ready_bounded(
        hello,
        &[],
        Duration::from_millis(2_000),
        Duration::from_millis(2_000),
    )
    .await
    .expect_err("announced failure is reported");
    assert!(
        matches!(&error, IntakeError::BootFailed { detail } if detail.contains("network-error")),
        "expected BootFailed with the worker detail, got {error:?}"
    );
    channel.close();
}

/// A mock worker that acknowledges the wire causes `announce_tab` to return the kind
/// the acknowledgement names.
///
/// The typed `Result<CallerKind, IntakeError>` return makes this success case matchable; before
/// the fix the return was `Result<(), JsValue>`, so the caller had to treat errors as
/// opaque strings.
#[wasm_bindgen_test]
async fn announce_tab_returns_ok_when_worker_acknowledges() {
    let channel = BroadcastChannel::new(HELLO_CHANNEL).expect("hello channel");
    let wire = "mock-wire-ack-test";
    let replier = channel.clone();
    let on_message = {
        Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
            if event.data().as_string().as_deref() == Some(&format!("tab:{wire}")) {
                let _ = replier.post_message(&JsValue::from_str(&format!(
                    "attached:bot_installation:{wire}"
                )));
            }
        })
    };
    channel.set_onmessage(Some(on_message.as_ref().unchecked_ref()));
    assert_eq!(
        announce_tab(wire)
            .await
            .expect("mock worker acknowledged the tab wire"),
        connetto_core::CallerKind::BotInstallation
    );
    channel.set_onmessage(None);
    channel.close();
    drop(on_message);
}

/// Without a running worker, `request_custody` returns the typed timeout variant.
///
/// The assertion that would have failed before the fix:
/// `matches!(error, IntakeError::Timeout { .. })` — previously the function returned
/// `Result<_, JsValue>`.
#[wasm_bindgen_test]
async fn request_custody_without_worker_returns_timeout() {
    let error = crate::workers::intake::request_custody_bounded(Duration::from_millis(300))
        .await
        .expect_err("no worker is running");
    let IntakeError::Timeout { elapsed_ms } = error else {
        panic!("expected Timeout, got {error:?}")
    };
    assert!(
        (300.0..=500.0).contains(&elapsed_ms),
        "expected the wait to run about the base, got {elapsed_ms}"
    );
}

/// A relative glue URL resolves against the current location rather than failing to parse.
#[wasm_bindgen_test]
fn boot_spawn_db_worker_relative_glue_url_resolves_against_current_location() {
    let result =
        super::boot::spawn_db_worker("./db-worker.js", &super::boot::WorkerBootstrap::Generated);
    assert!(
        !matches!(result, Err(super::boot::BootError::BootstrapUrl(_))),
        "a relative glue URL must resolve against the current location"
    );
}

/// A wait scoped to one boot ignores the failure of a boot spawned after it, because a caller
/// that named an identity asked about that one.
#[wasm_bindgen_test]
async fn a_wait_scoped_to_one_boot_ignores_a_later_spawn() {
    let older = super::boot::BootIdentity::mint();
    let newer = super::boot::BootIdentity::mint();
    let hello = "connetto-hello-scoped-wait";
    let announcer = crate::workers::intake::announce_boot_on(hello, &newer)
        .expect("the hello channel must open");
    spawn_local({
        let newer = newer.to_string();
        async move {
            crate::workers::sleep(core::time::Duration::from_millis(50)).await;
            if let Ok(sender) = BroadcastChannel::new(hello) {
                let _ =
                    sender.post_message(&JsValue::from_str(&format!("failed:{newer}:later-spawn")));
            }
        }
    });

    let error = crate::workers::intake::await_db_worker_ready_bounded(
        hello,
        &[older],
        Duration::from_millis(500),
        Duration::from_millis(500),
    )
    .await
    .expect_err("no worker reports readiness here");
    assert!(
        matches!(&error, IntakeError::NotReady { .. }),
        "the newer boot {newer}'s failure must not resolve this wait, got {error:?}"
    );
    drop(announcer);
}

/// A waiter that named nothing, in a context whose own boot is in flight, still refuses another
/// boot announced beside it.
#[wasm_bindgen_test]
async fn an_implicit_wait_refuses_another_boot_while_its_own_is_in_flight() {
    let mine = super::boot::BootIdentity::mint();
    crate::workers::intake::announce_current_boot(&mine);
    let other = super::boot::BootIdentity::mint().to_string();

    spawn_local(async move {
        crate::workers::sleep(core::time::Duration::from_millis(50)).await;
        if let Ok(sender) = BroadcastChannel::new(crate::workers::HELLO_CHANNEL) {
            let _ = sender.post_message(&JsValue::from_str(&format!("booting:{other}")));
            crate::workers::sleep(core::time::Duration::from_millis(50)).await;
            let _ = sender.post_message(&JsValue::from_str(&format!(
                "failed:{other}:someone-elses-boot"
            )));
        }
    });

    let error = crate::workers::intake::await_db_worker_ready_bounded(
        HELLO_CHANNEL,
        &[],
        Duration::from_millis(600),
        Duration::from_millis(600),
    )
    .await
    .expect_err("no worker reports readiness here");
    assert!(
        matches!(&error, IntakeError::NotReady { .. }),
        "another boot's failure must not resolve a wait for this context's boot, got {error:?}"
    );
}

/// A failure arriving in the same turn as readiness does not undo it, because a worker that
/// answered the wait booted.
#[wasm_bindgen_test]
async fn a_failure_after_readiness_does_not_undo_it() {
    let identity = BootIdentity::mint();
    let id_str = identity.to_string();
    // Readiness carries no identity, so it is spoken on a channel of this test's own rather
    // than on the one every other waiter in this context is listening to.
    let hello = "connetto-hello-terminal-readiness";
    spawn_local(async move {
        crate::workers::sleep(core::time::Duration::from_millis(20)).await;
        if let Ok(sender) = BroadcastChannel::new(hello) {
            let _ = sender.post_message(&JsValue::from_str("ready"));
            let _ = sender.post_message(&JsValue::from_str(&format!("failed:{id_str}:late-throw")));
        }
    });

    crate::workers::intake::await_db_worker_ready_bounded(
        hello,
        &[identity],
        Duration::from_millis(2_000),
        Duration::from_millis(2_000),
    )
    .await
    .expect("readiness stands even when the worker throws right after it");
}

/// A waiter never announces a boot, because a waiter can hold an identity whose boot has been
/// replaced and an announcement from it would silence the announcer of the boot that replaced it.
#[wasm_bindgen_test]
async fn a_waiter_does_not_announce_the_boot_it_holds() {
    let held = super::boot::BootIdentity::mint();
    let announcement = format!("booting:{held}");
    let heard = Rc::new(Cell::new(false));
    let hello = "connetto-hello-waiter-silence";
    let listener = BroadcastChannel::new(hello).expect("hello channel");
    let on_message = {
        let heard = Rc::clone(&heard);
        Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
            if event.data().as_string().as_deref() == Some(announcement.as_str()) {
                heard.set(true);
            }
        })
    };
    listener.set_onmessage(Some(on_message.as_ref().unchecked_ref()));

    spawn_local(async move {
        let _ = crate::workers::intake::await_db_worker_ready_bounded(
            hello,
            &[held],
            Duration::from_millis(600),
            Duration::from_millis(600),
        )
        .await;
    });
    crate::workers::sleep(core::time::Duration::from_millis(100)).await;
    let _ = listener.post_message(&JsValue::from_str("ask"));
    crate::workers::sleep(core::time::Duration::from_millis(300)).await;

    assert!(
        !heard.get(),
        "a waiter must not answer an ask with the boot it holds"
    );
    listener.set_onmessage(None);
    listener.close();
    drop(on_message);
}

/// A worker that throws after it reported ready has not failed its boot, so a later wait is not
/// told that it did.
#[wasm_bindgen_test]
async fn an_error_after_ready_is_not_replayed_as_a_boot_failure() {
    let identity = super::boot::BootIdentity::mint();
    let hello = "connetto-hello-spent-announcer";
    let announcer = crate::workers::intake::announce_boot_on(hello, &identity)
        .expect("the hello channel must open");
    if let Ok(sender) = BroadcastChannel::new(hello) {
        let _ = sender.post_message(&JsValue::from_str(&format!("ready:{identity}")));
        let _ = sender.post_message(&JsValue::from_str(&format!("failed:{identity}:late-crash")));
    }
    crate::workers::sleep(core::time::Duration::from_millis(100)).await;

    let error = crate::workers::intake::await_db_worker_ready_bounded(
        hello,
        &[],
        Duration::from_millis(400),
        Duration::from_millis(400),
    )
    .await
    .expect_err("no worker answers this wait");
    assert!(
        matches!(&error, IntakeError::NotReady { .. }),
        "a completed boot must not be replayed as failed, got {error:?}"
    );
    drop(announcer);
}

/// A worker that has reported ready booted, so an exception it throws afterwards is not posted
/// as its boot's failure to whoever asks next.
#[wasm_bindgen_test]
async fn a_ready_boot_stops_reporting_worker_errors() {
    let parts = js_sys::Array::of1(&JsValue::from_str("// nothing to boot\n"));
    let options = web_sys::BlobPropertyBag::new();
    options.set_type("text/javascript");
    let blob = web_sys::Blob::new_with_str_sequence_and_options(&parts, &options)
        .expect("the empty module blob");
    let module_url = web_sys::Url::create_object_url_with_blob(&blob).expect("the module URL");
    let (worker, identity) =
        super::boot::spawn_db_worker(&module_url, &super::boot::WorkerBootstrap::Glue)
            .expect("spawning the worker must succeed");

    // What the worker posts once it is serving.
    if let Ok(sender) = BroadcastChannel::new(HELLO_CHANNEL) {
        let _ = sender.post_message(&JsValue::from_str(&format!("ready:{identity}")));
    }
    crate::workers::sleep(core::time::Duration::from_millis(50)).await;

    // The exception arrives while a later tab is waiting, which is the ordering that matters.
    spawn_local({
        let worker = worker.clone();
        async move {
            crate::workers::sleep(core::time::Duration::from_millis(150)).await;
            let event = web_sys::ErrorEvent::new("error").expect("the error event");
            let _ = worker.dispatch_event(&event);
        }
    });

    let error = crate::workers::intake::await_db_worker_ready_bounded(
        HELLO_CHANNEL,
        &[identity],
        Duration::from_millis(600),
        Duration::from_millis(600),
    )
    .await
    .expect_err("nothing answers this wait");
    assert!(
        matches!(&error, IntakeError::NotReady { .. }),
        "a booted worker's later error must not read as a boot failure, got {error:?}"
    );
    worker.terminate();
    let _ = web_sys::Url::revoke_object_url(&module_url);
}

/// A superseded boot's failure says nothing about whether a worker is coming, so a waiter that
/// named nothing drops it when a replacement is announced.
#[wasm_bindgen_test]
async fn a_replacement_announcement_drops_the_boot_it_replaced() {
    let replaced = super::boot::BootIdentity::mint();
    let replacement = super::boot::BootIdentity::mint();
    let hello = "connetto-hello-superseded-boot";

    spawn_local(async move {
        crate::workers::sleep(core::time::Duration::from_millis(50)).await;
        if let Ok(sender) = BroadcastChannel::new(hello) {
            let _ = sender.post_message(&JsValue::from_str(&format!("booting:{replaced}")));
            crate::workers::sleep(core::time::Duration::from_millis(50)).await;
            let _ = sender.post_message(&JsValue::from_str(&format!("booting:{replacement}")));
            crate::workers::sleep(core::time::Duration::from_millis(50)).await;
            // The replaced boot's failure was already in flight.
            let _ = sender.post_message(&JsValue::from_str(&format!("failed:{replaced}:too-late")));
        }
    });

    let error = crate::workers::intake::await_db_worker_ready_bounded(
        hello,
        &[],
        Duration::from_millis(600),
        Duration::from_millis(600),
    )
    .await
    .expect_err("nothing reports readiness here");
    assert!(
        matches!(&error, IntakeError::NotReady { .. }),
        "a superseded boot's failure must not resolve this wait, got {error:?}"
    );
}

/// A readiness that names another boot does not spend this one, because readiness carries no
/// identity for the waiters and an outgoing worker can answer after its replacement is announced.
#[wasm_bindgen_test]
async fn an_unscoped_readiness_does_not_spend_a_pending_boot() {
    let replacement = super::boot::BootIdentity::mint();
    let hello = "connetto-hello-outgoing-readiness";
    let announcer = crate::workers::intake::announce_boot_on(hello, &replacement)
        .expect("the hello channel must open");
    if let Ok(sender) = BroadcastChannel::new(hello) {
        // What the worker being replaced left on the channel.
        let _ = sender.post_message(&JsValue::from_str("ready"));
    }
    crate::workers::sleep(core::time::Duration::from_millis(50)).await;
    if let Ok(sender) = BroadcastChannel::new(hello) {
        let _ = sender.post_message(&JsValue::from_str(&format!(
            "failed:{replacement}:no-replacement"
        )));
    }
    crate::workers::sleep(core::time::Duration::from_millis(50)).await;

    let error = crate::workers::intake::await_db_worker_ready_bounded(
        hello,
        &[],
        Duration::from_millis(1_000),
        Duration::from_millis(1_000),
    )
    .await
    .expect_err("the replacement's failure must still be tellable");
    assert!(
        matches!(&error, IntakeError::BootFailed { detail } if detail.contains("no-replacement")),
        "expected the replacement's failure, got {error:?}"
    );
    drop(announcer);
}

/// A boot that failed before anyone started waiting still explains itself, because a reconnect
/// can begin after both the announcement and the failure have been broadcast.
#[wasm_bindgen_test]
async fn a_failure_broadcast_before_the_wait_is_replayed_to_it() {
    let identity = super::boot::BootIdentity::mint();
    let hello = "connetto-hello-replayed-failure";
    let announcer = crate::workers::intake::announce_boot_on(hello, &identity)
        .expect("the hello channel must open");
    if let Ok(sender) = BroadcastChannel::new(hello) {
        let _ = sender.post_message(&JsValue::from_str(&format!(
            "failed:{identity}:already-gone"
        )));
    }
    crate::workers::sleep(core::time::Duration::from_millis(100)).await;

    let error = crate::workers::intake::await_db_worker_ready_bounded(
        hello,
        &[],
        Duration::from_millis(2_000),
        Duration::from_millis(2_000),
    )
    .await
    .expect_err("a wait that starts after the failure must still learn of it");
    assert!(
        matches!(&error, IntakeError::BootFailed { detail } if detail.contains("already-gone")),
        "expected the failure to be replayed, got {error:?}"
    );
    drop(announcer);
}

/// A boot stays obtainable while it is in flight, so a waiter that joined after the announcement
/// gets it from the announcer rather than from another waiter.
#[wasm_bindgen_test]
async fn an_announcer_answers_a_waiter_that_joined_late() {
    let identity = super::boot::BootIdentity::mint();
    let id_str = identity.to_string();
    let hello = "connetto-hello-late-joiner";
    let announcer = crate::workers::intake::announce_boot_on(hello, &identity)
        .expect("the hello channel must open");

    spawn_local(async move {
        crate::workers::sleep(core::time::Duration::from_millis(300)).await;
        if let Ok(sender) = BroadcastChannel::new(hello) {
            let _ =
                sender.post_message(&JsValue::from_str(&format!("failed:{id_str}:late-joiner")));
        }
    });

    let error = crate::workers::intake::await_db_worker_ready_bounded(
        hello,
        &[],
        Duration::from_millis(3_000),
        Duration::from_millis(3_000),
    )
    .await
    .expect_err("the late joiner must act on the announced boot's failure");
    assert!(
        matches!(&error, IntakeError::BootFailed { detail } if detail.contains("late-joiner")),
        "expected the announcer to make the boot attributable, got {error:?}"
    );
    drop(announcer);
}

/// A waiter that knows the boot it is waiting for does not adopt another boot announced beside
/// it, because two boots can overlap while one worker replaces another.
#[wasm_bindgen_test]
async fn a_waiter_with_its_own_boot_ignores_another_announced_boot() {
    let mine = super::boot::BootIdentity::mint();
    let other = super::boot::BootIdentity::mint().to_string();
    let hello = "connetto-hello-own-boot-only";

    spawn_local(async move {
        crate::workers::sleep(core::time::Duration::from_millis(50)).await;
        if let Ok(sender) = BroadcastChannel::new(hello) {
            let _ = sender.post_message(&JsValue::from_str(&format!("booting:{other}")));
            crate::workers::sleep(core::time::Duration::from_millis(50)).await;
            let _ = sender.post_message(&JsValue::from_str(&format!(
                "failed:{other}:someone-elses-boot"
            )));
        }
    });

    let error = crate::workers::intake::await_db_worker_ready_bounded(
        hello,
        &[mine],
        Duration::from_millis(400),
        Duration::from_millis(400),
    )
    .await
    .expect_err("no worker reports readiness here");
    assert!(
        matches!(&error, IntakeError::NotReady { .. }),
        "another boot's failure must not be adopted, got {error:?}"
    );
}

/// Posts `messages` on `hello` in order, `gap_ms` apart, after an initial `gap_ms`.
fn post_later(hello: &'static str, gap_ms: u64, messages: Vec<String>) {
    spawn_local(async move {
        let Ok(sender) = BroadcastChannel::new(hello) else {
            return;
        };
        for message in messages {
            crate::workers::sleep(core::time::Duration::from_millis(gap_ms)).await;
            let _ = sender.post_message(&JsValue::from_str(&message));
        }
    });
}

/// Progress keeps a boot alive past its base deadline, so a slow boot that keeps reporting
/// never times out.
#[wasm_bindgen_test]
async fn progress_keeps_a_boot_alive_past_the_base_deadline() {
    let identity = super::boot::BootIdentity::mint();
    let hello = "connetto-hello-progress-keeps-alive";
    post_later(
        hello,
        200,
        vec![
            format!("progress:{identity}"),
            format!("progress:{identity}"),
            format!("progress:{identity}"),
            format!("ready:{identity}"),
        ],
    );
    // The ready lands at about 800 ms, well past the 400 ms base; the beats keep the deadline
    // ahead of it.
    crate::workers::intake::await_db_worker_ready_bounded(
        hello,
        &[identity],
        Duration::from_millis(400),
        Duration::from_millis(500),
    )
    .await
    .expect("progress must keep the boot alive past the base");
}

/// Silence after the last progress fails the wait at the silence, not at the base.
#[wasm_bindgen_test]
async fn silence_after_the_last_progress_fails_at_silence() {
    let identity = super::boot::BootIdentity::mint();
    let hello = "connetto-hello-silence-after-progress";
    post_later(hello, 200, vec![format!("progress:{identity}")]);
    let started = SystemClock.monotonic();
    let error = crate::workers::intake::await_db_worker_ready_bounded(
        hello,
        &[identity],
        Duration::from_millis(400),
        Duration::from_millis(600),
    )
    .await
    .expect_err("silence must fail the wait");
    let elapsed = SystemClock.monotonic().saturating_sub(started);
    assert!(
        matches!(&error, IntakeError::NotReady { .. }),
        "expected NotReady, got {error:?}"
    );
    // The beat at about 200 ms pushes the deadline to about 800 ms, past the 400 ms base.
    assert!(
        (Duration::from_millis(700)..=Duration::from_millis(1_200)).contains(&elapsed),
        "the deadline must count from the last progress, expired after {elapsed:?}"
    );
}

/// Progress named for a boot stage keeps a boot alive the way a plain beat does.
#[wasm_bindgen_test]
async fn progress_named_for_a_stage_keeps_the_boot_alive() {
    let identity = super::boot::BootIdentity::mint();
    let hello = "connetto-hello-stage-keeps-alive";
    post_later(
        hello,
        200,
        vec![
            format!("progress:{identity}:storage-prepared"),
            format!("progress:{identity}:signed-in"),
            format!("progress:{identity}:replica-opened"),
            format!("ready:{identity}"),
        ],
    );
    crate::workers::intake::await_db_worker_ready_bounded(
        hello,
        &[identity],
        Duration::from_millis(400),
        Duration::from_millis(500),
    )
    .await
    .expect("stage progress must keep the boot alive past the base");
}

/// A readiness timeout names the last stage the boot reported and when it last heard any
/// progress, and a plain beat counts as progress without replacing the stage.
#[wasm_bindgen_test]
async fn a_readiness_timeout_names_the_last_stage_and_the_last_progress() {
    let identity = super::boot::BootIdentity::mint();
    let hello = "connetto-hello-names-the-stage";
    post_later(
        hello,
        200,
        vec![
            format!("progress:{identity}:replica-opened"),
            format!("progress:{identity}"),
        ],
    );
    let error = crate::workers::intake::await_db_worker_ready_bounded(
        hello,
        &[identity],
        Duration::from_millis(400),
        Duration::from_millis(500),
    )
    .await
    .expect_err("silence after the beat must fail the wait");
    let IntakeError::NotReady { progress, .. } = &error else {
        panic!("expected NotReady, got {error:?}");
    };
    let (stage, stage_ms) = progress.stage.clone().expect("the stage must be recorded");
    assert_eq!(stage, "replica-opened", "{progress:?}");
    assert!(
        (150.0..=550.0).contains(&stage_ms),
        "the stage arrives at about 200 ms: {progress:?}"
    );
    let last_ms = progress.last_ms.expect("the beat must be recorded");
    assert!(
        last_ms > stage_ms,
        "the beat at about 400 ms is later progress than the stage: {progress:?}"
    );
    assert!(
        error.to_string().contains("replica-opened"),
        "the message must name the stage: {error}"
    );
}

/// Without any progress, the wait fails at the base deadline.
#[wasm_bindgen_test]
async fn no_progress_fails_at_the_base_deadline() {
    let identity = super::boot::BootIdentity::mint();
    let hello = "connetto-hello-no-progress";
    let started = SystemClock.monotonic();
    let error = crate::workers::intake::await_db_worker_ready_bounded(
        hello,
        &[identity],
        Duration::from_millis(400),
        Duration::from_millis(400),
    )
    .await
    .expect_err("no progress and no readiness must time out");
    let elapsed = SystemClock.monotonic().saturating_sub(started);
    assert!(
        matches!(&error, IntakeError::NotReady { .. }),
        "expected NotReady, got {error:?}"
    );
    assert!(
        (Duration::from_millis(350)..=Duration::from_millis(800)).contains(&elapsed),
        "the deadline must be the base, expired after {elapsed:?}"
    );
}

/// Progress while the boot waits on the user does not move the deadline, and the resume
/// restarts it at the base.
#[wasm_bindgen_test]
async fn progress_while_at_user_does_not_move_the_deadline() {
    let identity = super::boot::BootIdentity::mint();
    let hello = "connetto-hello-progress-at-user";
    post_later(
        hello,
        100,
        vec![
            format!("waiting:{identity}:1"),
            format!("progress:{identity}"),
            format!("resumed:{identity}:1"),
        ],
    );
    let started = SystemClock.monotonic();
    let error = crate::workers::intake::await_db_worker_ready_bounded(
        hello,
        &[identity],
        Duration::from_millis(400),
        Duration::from_millis(3_000),
    )
    .await
    .expect_err("silence after the resume must fail the wait");
    let elapsed = SystemClock.monotonic().saturating_sub(started);
    assert!(
        matches!(&error, IntakeError::NotReady { .. }),
        "expected NotReady, got {error:?}"
    );
    // The resume at about 300 ms restarts the deadline at 300 + 400 = 700 ms; a progress that
    // wrongly aimed at the 3000 ms silence would push it far later.
    assert!(
        (Duration::from_millis(600)..=Duration::from_millis(1_000)).contains(&elapsed),
        "the deadline must restart at the base on resume, expired after {elapsed:?}"
    );
}

/// Progress for a boot this wait does not act on does not extend the deadline.
#[wasm_bindgen_test]
async fn progress_for_an_unknown_identity_does_not_extend() {
    let mine = super::boot::BootIdentity::mint();
    let other = super::boot::BootIdentity::mint();
    let hello = "connetto-hello-progress-foreign";
    post_later(
        hello,
        200,
        vec![format!("progress:{other}"), format!("progress:{other}")],
    );
    let started = SystemClock.monotonic();
    let error = crate::workers::intake::await_db_worker_ready_bounded(
        hello,
        &[mine],
        Duration::from_millis(400),
        Duration::from_millis(3_000),
    )
    .await
    .expect_err("foreign progress must not hold the wait");
    let elapsed = SystemClock.monotonic().saturating_sub(started);
    assert!(
        matches!(&error, IntakeError::NotReady { .. }),
        "expected NotReady, got {error:?}"
    );
    // The base is 400 ms; a foreign progress that wrongly aimed at the 3000 ms silence would
    // push it far later.
    assert!(
        (Duration::from_millis(350)..=Duration::from_millis(800)).contains(&elapsed),
        "the deadline must stay at the base, expired after {elapsed:?}"
    );
}

/// A boot waiting on the user is not late, so the wait outlasts its deadline for as long as the
/// user takes and then ends with the readiness that follows.
#[wasm_bindgen_test]
async fn a_boot_waiting_on_the_user_is_not_timed_out() {
    let identity = super::boot::BootIdentity::mint();
    let hello = "connetto-hello-waits-on-user";
    post_later(
        hello,
        400,
        vec![
            format!("waiting:{identity}:1"),
            format!("resumed:{identity}:1"),
            format!("ready:{identity}"),
        ],
    );
    // The user step runs from about 400 ms to 800 ms and the ready lands at about 1200 ms, past a
    // 1000 ms deadline counted from the start. Each message keeps 600 ms of slack inside its
    // window, and a delayed message only lands later, past the deadline still.
    crate::workers::intake::await_db_worker_ready_bounded(
        hello,
        &[identity],
        Duration::from_millis(1_000),
        Duration::from_millis(1_000),
    )
    .await
    .expect("the user step must pause the deadline");
}

/// Once the user has answered, the boot is on the clock again, from the moment it resumed.
#[wasm_bindgen_test]
async fn a_resumed_boot_gets_a_fresh_deadline_and_no_more() {
    let identity = super::boot::BootIdentity::mint();
    let hello = "connetto-hello-resumed-deadline";
    post_later(
        hello,
        100,
        vec![
            format!("waiting:{identity}:1"),
            format!("resumed:{identity}:1"),
        ],
    );
    let started = SystemClock.monotonic();
    let error = crate::workers::intake::await_db_worker_ready_bounded(
        hello,
        &[identity],
        Duration::from_millis(400),
        Duration::from_millis(400),
    )
    .await
    .expect_err("nothing reports readiness after the resume");
    let elapsed = SystemClock.monotonic().saturating_sub(started);
    assert!(
        matches!(&error, IntakeError::NotReady { .. }),
        "expected NotReady, got {error:?}"
    );
    assert!(
        elapsed >= Duration::from_millis(550),
        "the deadline must count from the resume at about 200 ms, expired after {elapsed:?}"
    );
}

/// Another boot waiting on its user says nothing about this one, so it pauses nothing.
#[wasm_bindgen_test]
async fn another_boot_waiting_on_its_user_pauses_nothing() {
    let mine = super::boot::BootIdentity::mint();
    let other = super::boot::BootIdentity::mint();
    let hello = "connetto-hello-foreign-waiting";
    post_later(hello, 50, vec![format!("waiting:{other}:1")]);
    let error = crate::workers::intake::await_db_worker_ready_bounded(
        hello,
        &[mine],
        Duration::from_millis(300),
        Duration::from_millis(300),
    )
    .await
    .expect_err("a foreign pause must not hold this wait");
    assert!(
        matches!(&error, IntakeError::NotReady { .. }),
        "expected NotReady, got {error:?}"
    );
}

/// A boot that fails while the user is being asked reports that failure, pause or not.
#[wasm_bindgen_test]
async fn a_boot_failing_during_the_user_step_is_reported() {
    let identity = super::boot::BootIdentity::mint();
    let hello = "connetto-hello-fails-at-user";
    post_later(
        hello,
        50,
        vec![
            format!("waiting:{identity}:1"),
            format!("failed:{identity}:login-cancelled"),
        ],
    );
    let error = crate::workers::intake::await_db_worker_ready_bounded(
        hello,
        &[identity],
        Duration::from_millis(2_000),
        Duration::from_millis(2_000),
    )
    .await
    .expect_err("the failure must be reported");
    assert!(
        matches!(&error, IntakeError::BootFailed { detail } if detail.contains("login-cancelled")),
        "expected the failure, got {error:?}"
    );
}

/// A waiter that joins while the boot waits on the user learns both the boot and the pause from
/// the announcer, since neither broadcast is replayed.
#[wasm_bindgen_test]
async fn a_late_waiter_learns_the_boot_is_waiting_on_the_user() {
    let identity = super::boot::BootIdentity::mint();
    let hello = "connetto-hello-late-waiting";
    let announcer = crate::workers::intake::announce_boot_on(hello, &identity)
        .expect("the hello channel must open");
    if let Ok(sender) = BroadcastChannel::new(hello) {
        let _ = sender.post_message(&JsValue::from_str(&format!("waiting:{identity}:1")));
    }
    crate::workers::sleep(core::time::Duration::from_millis(100)).await;
    post_later(hello, 900, vec![format!("ready:{identity}")]);
    crate::workers::intake::await_db_worker_ready_bounded(
        hello,
        &[],
        Duration::from_millis(300),
        Duration::from_millis(300),
    )
    .await
    .expect("the announcer must tell a late waiter the boot is paused");
    drop(announcer);
}

/// The worker's own announcement of a user step is what pauses a page waiting on its boot.
#[wasm_bindgen_test]
async fn a_user_step_the_worker_runs_pauses_the_wait() {
    let identity = super::boot::BootIdentity::mint();
    let id = identity.to_string();
    let hello = "connetto-hello-worker-user-step";
    spawn_local(async move {
        crate::workers::sleep(core::time::Duration::from_millis(50)).await;
        crate::workers::intake::awaiting_user_on(
            hello,
            Some(id.clone()),
            crate::workers::sleep(core::time::Duration::from_millis(700)),
        )
        .await;
        if let Ok(sender) = BroadcastChannel::new(hello) {
            let _ = sender.post_message(&JsValue::from_str(&format!("ready:{id}")));
        }
    });
    crate::workers::intake::await_db_worker_ready_bounded(
        hello,
        &[identity],
        Duration::from_millis(300),
        Duration::from_millis(300),
    )
    .await
    .expect("a user step the worker announces must pause the deadline");
}

/// The announcer's replay of a user step and the worker's resume come from two senders, so the
/// replay can reach a page after the resume. That page must stay on the clock, or a worker that
/// then goes silent is never timed out.
#[wasm_bindgen_test]
async fn a_replayed_user_step_arriving_after_its_resume_pauses_nothing() {
    let identity = super::boot::BootIdentity::mint();
    let id = identity.to_string();
    let recorded = "connetto-hello-replay-recorded";
    let heard: Rc<std::cell::RefCell<Vec<String>>> = Rc::default();
    let listener = BroadcastChannel::new(recorded).expect("hello channel");
    let on_message = {
        let heard = Rc::clone(&heard);
        Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
            if let Some(message) = event.data().as_string() {
                heard.borrow_mut().push(message);
            }
        })
    };
    listener.set_onmessage(Some(on_message.as_ref().unchecked_ref()));
    let announcer = crate::workers::intake::announce_boot_on(recorded, &identity)
        .expect("the hello channel must open");
    // What the real worker and announcer say around one user step, with a page asking midway.
    crate::workers::intake::awaiting_user_on(recorded, Some(id.clone()), async {
        crate::workers::sleep(core::time::Duration::from_millis(100)).await;
        let _ = listener.post_message(&JsValue::from_str("ask"));
        crate::workers::sleep(core::time::Duration::from_millis(100)).await;
    })
    .await;
    crate::workers::sleep(core::time::Duration::from_millis(100)).await;
    drop(announcer);
    listener.set_onmessage(None);
    listener.close();
    let heard = heard.borrow().clone();
    let waitings: Vec<&String> = heard.iter().filter(|m| m.starts_with("waiting:")).collect();
    let resumed = heard
        .iter()
        .find(|m| m.starts_with("resumed:"))
        .expect("the worker announces the resume");
    let (worker_waiting, replay) = match waitings.as_slice() {
        [worker, replay] => (*worker, *replay),
        other => panic!("expected the worker's announcement and one replay, heard {other:?}"),
    };

    // The page hears them in the order the two senders can race into.
    let page = "connetto-hello-replay-late";
    post_later(
        page,
        50,
        vec![worker_waiting.clone(), resumed.clone(), replay.clone()],
    );
    let known = [identity];
    let outcome = tokio::select! {
        outcome = crate::workers::intake::await_db_worker_ready_bounded(page, &known, Duration::from_millis(400), Duration::from_millis(400)) => outcome,
        () = crate::workers::sleep(core::time::Duration::from_secs(3)) => {
            panic!("the stale replay paused the wait for good")
        }
    };
    assert!(
        matches!(&outcome, Err(IntakeError::NotReady { .. })),
        "a silent worker after the resume must time out, got {outcome:?}"
    );
}

/// A module that cannot be fetched fails before any Rust runs, and the spawning context
/// reports it, so a reconnect attempt handed no identity still learns why.
#[wasm_bindgen_test]
async fn a_worker_error_is_reported_by_the_context_that_spawned_it() {
    // An empty module loads, so the worker exists and carries the spawn's error listener
    // without the page also taking an uncaught module failure.
    let parts = js_sys::Array::of1(&JsValue::from_str("// nothing to boot\n"));
    let options = web_sys::BlobPropertyBag::new();
    options.set_type("text/javascript");
    let blob = web_sys::Blob::new_with_str_sequence_and_options(&parts, &options)
        .expect("the empty module blob");
    let module_url = web_sys::Url::create_object_url_with_blob(&blob).expect("the module URL");
    let (worker, _identity) =
        super::boot::spawn_db_worker(&module_url, &super::boot::WorkerBootstrap::Glue)
            .expect("spawning the worker must succeed");

    spawn_local({
        let worker = worker.clone();
        async move {
            crate::workers::sleep(core::time::Duration::from_millis(50)).await;
            let event = web_sys::ErrorEvent::new("error").expect("the error event");
            let _ = worker.dispatch_event(&event);
        }
    });

    let error = crate::workers::intake::await_db_worker_ready_bounded(
        HELLO_CHANNEL,
        &[],
        Duration::from_millis(2_000),
        Duration::from_millis(2_000),
    )
    .await
    .expect_err("a worker that raised an error must not report readiness");
    assert!(
        matches!(&error, IntakeError::BootFailed { .. }),
        "expected the failure to be attributed, got {error:?}"
    );
    worker.terminate();
    let _ = web_sys::Url::revoke_object_url(&module_url);
}

/// A relative worker URL resolves against the page's base, which a page can move with a
/// `base href` and which the `Worker` constructor honours.
#[wasm_bindgen_test]
fn a_relative_worker_url_resolves_against_the_page_base() {
    let identity = super::boot::BootIdentity::mint();
    let tagged = super::boot::tagged_url_against(
        "http://example.test/app/index.html",
        "./db-worker.js",
        &identity,
    )
    .expect("a relative worker URL must resolve against the base");
    assert!(
        tagged.starts_with("http://example.test/app/db-worker.js?"),
        "the base must decide the path: {tagged}"
    );
}

/// A boot parameter already on the worker URL is replaced, not duplicated, because the worker
/// reads the first value of the name.
#[wasm_bindgen_test]
fn boot_tagged_url_replaces_an_existing_boot_parameter() {
    let identity = super::boot::BootIdentity::mint();
    let tagged = super::boot::boot_tagged_url("./db-worker.js?boot=stale&keep=yes", &identity)
        .expect("a relative worker URL must be taggable");
    let url = web_sys::Url::new(&tagged).expect("the tagged URL must parse");
    let params = url.search_params();
    assert_eq!(
        params.get_all("boot").length(),
        1,
        "the boot parameter must appear once: {tagged}"
    );
    assert!(
        identity.matches_str(&params.get("boot").unwrap_or_default()),
        "the boot parameter must name this boot: {tagged}"
    );
    assert_eq!(
        params.get("keep").as_deref(),
        Some("yes"),
        "an unrelated parameter must survive: {tagged}"
    );
}

/// The generated bootstrap leaves its boot identity in a global, because a blob worker's own
/// location carries no query for it to read.
#[wasm_bindgen_test]
fn boot_generated_bootstrap_carries_its_identity() {
    let identity = super::boot::BootIdentity::mint();
    let source = super::boot::generated_bootstrap_source("./db-worker.js", &identity, None)
        .expect("a relative glue URL must produce a bootstrap source");
    assert!(
        source.contains(&format!("self.connettoBoot = \"{identity}\"")),
        "the source must carry the identity: {source}"
    );
}

/// The generated bootstrap module imports the glue by absolute URL, because a blob module
/// resolves a relative specifier against `blob:`.
#[wasm_bindgen_test]
fn boot_generated_bootstrap_imports_the_glue_by_absolute_url() {
    let identity = super::boot::BootIdentity::mint();
    let source = super::boot::generated_bootstrap_source("./db-worker.js", &identity, None)
        .expect("a relative glue URL must produce a bootstrap source");
    assert!(
        !source.contains("\"./db-worker.js\""),
        "the import specifier must not stay relative: {source}"
    );
    assert!(
        source.contains("await import(\"http"),
        "the import specifier must be absolute: {source}"
    );
}

/// The generated bootstrap source embeds the boot identity in the failure message, so a waiter
/// that holds the identity can match the failure rather than waiting out the deadline.
#[wasm_bindgen_test]
fn boot_generated_bootstrap_source_carries_the_boot_identity() {
    let identity = super::boot::BootIdentity::mint();
    let id_str = identity.to_string();
    let source = super::boot::generated_bootstrap_source("./db-worker.js", &identity, None)
        .expect("a relative glue URL must produce a bootstrap source");
    assert!(
        source.contains(&format!("\"failed:{id_str}:\" + err")),
        "the failure message must carry the boot identity: {source}"
    );
}

/// The DB worker's deadlines are monotonic readings, so the monotonic clock
/// must count the time that passes in a worker, which has no window.
#[wasm_bindgen_test]
async fn the_monotonic_clock_counts_time_in_a_worker() {
    use connetto_client::away::Clock;
    let before = connetto_client::SystemClock.monotonic();
    super::helpers::sleep_ms(50).await;
    let after = connetto_client::SystemClock.monotonic();
    assert!(
        after.saturating_sub(before) >= core::time::Duration::from_millis(49),
        "a 50 ms sleep moved the monotonic clock from {before:?} to {after:?}"
    );
}

/// The generated bootstrap with an entry point awaits that entry call on the glue after init and
/// still carries the boot identity and the progress beat, so a slow load keeps the wait alive.
#[wasm_bindgen_test]
fn boot_generated_bootstrap_with_entry_point_calls_it_after_init() {
    let identity = super::boot::BootIdentity::mint();
    let source = super::boot::generated_bootstrap_source(
        "./db-worker.js",
        &identity,
        Some("db_worker_photo_boot()"),
    )
    .expect("a relative glue URL must produce a bootstrap source");
    assert!(
        source.contains("await mod.db_worker_photo_boot();"),
        "the source must call the entry point: {source}"
    );
    let init_pos = source
        .find("await mod.default(")
        .expect("the init call must be present");
    let call_pos = source
        .find("await mod.db_worker_photo_boot();")
        .expect("the entry call must be present");
    assert!(
        init_pos < call_pos,
        "the entry call must come after init: {source}"
    );
    assert!(
        source.contains(&format!("self.connettoBoot = \"{identity}\"")),
        "the source must carry the identity: {source}"
    );
    assert!(
        source.contains(&format!("\"progress:{identity}\"")),
        "the source must carry the progress beat: {source}"
    );
}
