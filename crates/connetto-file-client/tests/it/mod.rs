//! Integration tests for the native file client.
#![cfg(not(all(target_family = "wasm", target_os = "unknown")))]
// Proving an offline device's client future well formed walks the whole
// client and server state, which nests deeper than the default 128.
#![recursion_limit = "256"]

mod archive;
mod bookkeeping_write;
mod builder_content;
mod held;
mod held_files;
mod held_wire;
mod negotiation;
mod offline_photo;
mod outboards;
#[cfg(feature = "peer")]
mod peer_custody;
#[cfg(feature = "peer")]
mod peer_fetch;
#[cfg(feature = "peer")]
mod peer_holder;
#[cfg(feature = "peer")]
mod peer_placement;
#[cfg(feature = "peer")]
mod peer_prefetch;
#[cfg(feature = "peer")]
mod peer_retention;
#[cfg(feature = "peer")]
mod peer_support;
#[cfg(feature = "peer")]
mod peer_upload;
mod photo_fixture;
mod resolving;
mod retention;
mod staging;
mod store;
mod support;
mod transport;
mod unsynced_files;
