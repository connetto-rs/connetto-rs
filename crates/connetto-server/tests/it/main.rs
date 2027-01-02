//! Single merged integration-test target. Each module below was a standalone
//! `tests/*.rs` binary until 2026-08-31; merging them into one target removes
//! 37 fat link steps from every build.
//!
//! Run one old target's tests via a nextest filter, e.g.
//! `cargo nextest run --cargo-profile testfast --all-features -E 'test(subscription_translate::)'`.

// Proving a session's `serve` future `Send` for a policy the helper takes as a
// generic, as `reconnect::failures::wave_client` spawns it, nests deeper than
// the default 128.
#![recursion_limit = "256"]

/// Lets a scripted feed drive the ingest loop, which no registration in these tests asks to bound or capture.
macro_rules! scripted_feed {
    ($feed:ty) => {
        impl subql::BoundedCdcSource for $feed {
            type Boundary = subql::PgLsn;

            fn next_item_before(
                &mut self,
                _boundary: subql::PgLsn,
            ) -> impl Future<Output = Result<Option<subql::SourceItemOf<Self>>, Self::Error>> + Send
            {
                subql::CdcSource::next_item(self)
            }

            fn at_or_past<Relation>(
                item: &subql::SourceItem<subql::PgChangeEvent, subql::PgCommit, Relation>,
                boundary: subql::PgLsn,
            ) -> bool {
                <subql::PgStreamingCdcSource as subql::BoundedCdcSource>::at_or_past(item, boundary)
            }
        }

        impl connetto_server::durable::AlignedFeed for $feed {
            fn capture_aligned(
                &mut self,
                _tables: &[(&str, &str)],
            ) -> impl Future<Output = Result<pg_walstream::AlignedSnapshot, subql::PgStreamingError>>
            + Send
            + 'static {
                std::future::ready(Err(subql::PgStreamingError::SourceClosed))
            }
        }
    };
}

macro_rules! wide_policy_reach {
    ($policy:ty, $tables:expr) => {
        impl subql::visibility::PolicyReach for $policy {
            fn reaching(&self, _: subql::TableId) -> std::sync::Arc<[subql::TableId]> {
                std::sync::Arc::from($tables)
            }

            fn read_by(&self, _: subql::TableId) -> std::sync::Arc<[subql::TableId]> {
                std::sync::Arc::from($tables)
            }

            fn concerned<Row>(
                &self,
                _: Option<&Row>,
                _: Option<&Row>,
                _: subql::TableId,
                watchers: &[Self::Watcher],
                concerned: &mut [bool],
            ) -> Result<(), Self::Error>
            where
                Row: subql::visibility::RowView<Version = Self::Version> + ?Sized,
            {
                for answer in concerned.iter_mut().take(watchers.len()) {
                    *answer = true;
                }
                Ok(())
            }

            fn policy_columns(
                &self,
                _: subql::TableId,
                _: &subql::rlsish::Request,
            ) -> Option<std::sync::Arc<[subql::ColumnId]>> {
                None
            }

            fn depending(&self, _: &str, _: &Self::Watcher) -> std::sync::Arc<[subql::TableId]> {
                std::sync::Arc::from($tables)
            }
        }
    };
}

/// The integer first-column keys a patch inserts or updates.
fn upserted_ids(patchset_zstd: &[u8]) -> std::collections::BTreeSet<i64> {
    use sqlite_diff_rs::{ParsedDiffSet, PatchsetOp, Value};
    let bytes = zstd::decode_all(patchset_zstd).expect("decompress");
    let Ok(ParsedDiffSet::Patchset(set)) = ParsedDiffSet::parse(&bytes) else {
        return std::collections::BTreeSet::new();
    };
    set.iter()
        .filter_map(|op| match op {
            PatchsetOp::Insert { values, .. } | PatchsetOp::Update { pk: values, .. } => {
                match values.first() {
                    Some(Value::Integer(id)) => Some(*id),
                    _ => None,
                }
            }
            PatchsetOp::Delete { .. } => None,
        })
        .collect()
}

fn served_tables(catalog_sql: &str) -> std::sync::Arc<[subql::TableId]> {
    let catalog = connetto_test_harness::catalog(catalog_sql);
    connetto_test_harness::served_tables(catalog.as_ref())
}

/// The change stream of the fixture's slot and publication at `url`, resuming
/// at `resume`, with the catalog `catalog_sql` declares.
async fn change_stream(
    url: String,
    catalog_sql: String,
    resume: connetto_server::ResumePoint,
) -> Result<subql::PgStreamingCdcSource, subql::PgStreamingError> {
    use connetto_test_harness::{PUBLICATION, SLOT};
    let catalog = connetto_test_harness::catalog(&catalog_sql);
    let config = subql::PgStreamingConfig::new(url, SLOT, PUBLICATION).start(resume.get());
    subql::PgStreamingCdcSource::connect(config, subql::PgDieselDatabase::clone(&catalog)).await
}

/// Feed `manager` the change stream at `url`, reconnecting with a brisk
/// backoff, `catalog_sql` declaring every table the publication carries.
async fn reconnecting_ingest<Snapshot>(
    manager: std::sync::Arc<
        connetto_server::SessionManager<
            Snapshot,
            connetto_test_harness::RosterAuth,
            connetto_test_harness::ConnettoDefaults,
        >,
    >,
    url: String,
    catalog_sql: String,
) where
    Snapshot: connetto_server::SnapshotSource + 'static,
{
    use std::time::Duration;
    let policy = connetto_server::ReconnectPolicy::new()
        .with_initial_backoff(Duration::from_millis(100))
        .with_max_backoff(Duration::from_secs(2))
        .with_max_attempts(Some(50))
        .with_healthy_after(Duration::from_secs(1));
    let connect = |resume| change_stream(url.clone(), catalog_sql.clone(), resume);
    manager
        .ingest_with_reconnect(connect, &policy, |_| {})
        .await
        .expect("ingest");
}

mod abuse;
mod anonymous_writer;
mod ban_doors;
mod bot_cap;
mod bot_proof;
mod bot_registration;
mod bots;
mod bots_client;

mod builder_coverage;

mod catalog_reads;

mod ticket_shared;

mod ticket_budget;

mod ticket_mint;

mod ticket_carried;

mod ticket_session;

mod ticket_logout;

mod audit_catalog;

mod audit_producers;

mod auth_hooks;
mod auth_hooks_events;

mod audit_table;

mod courier_audit;

mod auth_retry;

mod authentication;

mod authn_db;

mod authn_flow;

mod capabilities;

mod cdc_reconnect;

mod delta_aggregate;

mod deployment_schema;

mod device_identity;

mod drift_refusal;

mod durable_boot;
mod durable_calls;
mod durable_client;
mod durable_declare;
mod durable_follow;
mod durable_ingest;
mod durable_register;

mod durable_store;
mod durable_wire;

mod enrolment;

mod enrolment_store;

mod revocation;

mod restore_revocation;

mod session_record;

mod session_contract;

mod session_surfaces;

mod epoch;

mod grant_move_fence;

mod grants;

mod grouped_wire;

mod failover;

mod idle_limit;
mod invitations;
mod kind_grants;
mod lifecycle;
mod live_rules;
mod logging;
mod loopback_session;

mod owner_policy;

mod macro_hygiene;

mod numeric;

mod oidc_spine;

mod oplog_previous_image;
mod oplog_retry;

mod pg_async;

mod portability;

mod preflight_owner_rls;

mod preflight_previous_image;

mod preflight_reader_role;

mod preflight_oplog_payload;

mod provider;

mod provider_oauth;

mod one_event;

mod one_schema_grants;

mod read_ceiling;

mod reconnect;

mod failure_arms;
mod reexec;
mod reexec_failure;

mod mutation_budget;

mod reserve;

mod rls_computed;

mod rls_read_filter;

mod rls_write_filter;

mod rls_write_question;

mod same_write_reads;

mod session_loop;

mod share_key_clock;
mod share_key_reach;
mod share_key_terms;
mod share_keys;
mod share_link_fixture;

mod slot_watch;

mod snapshot_nonfatal;

mod snapshot_order;

mod resume_point;

mod stream_gap;

mod subscribe_window;

mod subscription_translate;

mod suggestions;

mod typed_binds;
mod typed_uploads;

mod throttle;

mod write_path;

mod write_attribution;

mod writer_frontier;

mod writer_shared;

mod provisional;

mod provisional_push;

mod courier_frontier;

mod courier_wire;

mod push_binding;

mod push_trigger;

mod push_senders;
