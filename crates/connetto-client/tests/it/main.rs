//! Single merged integration-test target. Each module below was a standalone
//! `tests/*.rs` binary; merging into one target removes per-binary link steps.
//! Feature gates that lived as file-level `#![cfg]` attributes now live on the
//! `mod` declarations here.

#![recursion_limit = "256"]

mod aggregate_relay;

mod apply_behaviour;

#[cfg(all(feature = "native-auth", target_os = "macos"))]
mod apple_keychain;

mod authentication_client;

#[cfg(feature = "bot")]
mod bot;
#[cfg(any(feature = "native-transport", feature = "native-auth"))]
mod bots;
#[cfg(feature = "native-auth")]
mod builder_harness;

#[cfg(feature = "native-transport")]
mod background_run;

mod builder_lifecycle;

mod builder_schema;

mod core_builder;

mod column_subset;

mod changed_signal;

mod courier_audit;

mod courier_notice;

mod coverage_resync;

mod deferred_checks;

mod derived_writes;

mod encrypted_replica;

// Its phases run on Linux's sealed-file keyring, like `linux_custody`.
#[cfg(all(feature = "device-identity", target_os = "linux"))]
mod enrolment;

mod full_resync;

mod generated_columns;

#[cfg(feature = "native-auth")]
mod gate_recheck;

mod grouped_live;

mod hardening;
mod keepalive;

mod held_drain;

mod holdings;

mod key_requirement;

mod live_dispatch;

mod live_source;

mod live_wire;

#[cfg(all(feature = "native-auth", target_os = "linux"))]
mod linux_custody;

mod local_export;

mod local_import;

mod local_tier;

#[cfg(feature = "native-auth")]
mod invitations;

mod mismatch_recovery;

mod mutation_replay;

#[cfg(feature = "native-auth")]
mod native_auth;

#[cfg(feature = "native-auth")]
mod refresh_cancel;

mod never_synced;

mod offline_start;

mod outbox;

mod outbox_push;

mod partial_update;
#[cfg(feature = "peer")]
mod peer_media;

#[cfg(feature = "peer")]
mod courier_client;

#[cfg(feature = "peer")]
mod courier_dial;

#[cfg(feature = "peer")]
mod courier_hold;

#[cfg(feature = "peer")]
mod peer_apply;

#[cfg(feature = "peer")]
mod peer_archive;

#[cfg(feature = "peer")]
mod peer_support;

mod policy_reads;

#[cfg(feature = "native-auth")]
mod pump_fault;

#[cfg(feature = "peer")]
mod provisional;
#[cfg(feature = "peer")]
mod provisional_adjudication;
mod raw_sql;

mod reconnect_live;

mod references;

mod residual;

mod restart_sequence;

mod resume_cursor;

mod retention;

mod revocation;

mod rls_name_mapping;

mod rls_sync_path;

mod schema_detection;
mod schema_handshake;

mod schema_majors;

#[cfg(feature = "native-auth")]
mod secret_stores;

mod share_key_protocol;
mod share_key_relay;
#[cfg(feature = "native-transport")]
mod share_key_storage;
mod share_keys;
mod shared_coverage;
mod shared_derived_writes;
mod shared_holdings;
mod shared_majors;
mod shared_outbox;
mod shared_reads;
mod shared_roles;
mod shared_store;
mod shared_teardown;
mod shared_writes;

mod sql_capabilities;
mod sql_functions;

mod standalone;

mod standalone_relay;

mod sunset;

mod storage_relay;
mod storage_use;
mod subscription_refusal;

mod synced_references;

mod support;

#[cfg(feature = "native-auth")]
mod teardown;

mod tier_majors;

mod truncate_resync;

mod two_majors;

mod typed_statistics;

#[cfg(feature = "native-auth")]
mod unsynced_live;

mod uuid_rls_default;

#[cfg(feature = "native-auth")]
mod verified_topology;

mod wake;

mod push_binding;

mod write_surface;

mod writer;
