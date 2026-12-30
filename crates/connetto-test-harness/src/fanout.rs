//! The R0 fan-out load fixture: N subscribers over one table, rows written
//! through Postgres, and the dispatch-path counters read around exactly that
//! window.
//!
//! Two shapes share the fixture. [`fanout_run`] writes a fixed number of rows
//! and returns the counter deltas, which is part A's scaling proof.
//! [`fanout_load`] writes flat out for a fixed stretch of wall-clock time and
//! returns a throughput figure beside the share of that stretch the dispatch
//! path spent blocked on the materializer lock, which is part B's measurement.
//!
//! Authorization transactions are counted on the policy's connection pool.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use connetto_core::messages::BulkMessage;
use connetto_core::traits::IncomingFrame;
use connetto_server::CallerMappings;
use connetto_server::builder::AuthorizationConnections;
use connetto_server::counters::{self, CountersSnapshot};
use connetto_server::{
    Authorization, PgSnapshotSource, RequestGuard, RuntimeWritableCatalog, SessionConfig,
};
use diesel::sql_query;
use diesel_async::AsyncPgConnection;
use diesel_async::pooled_connection::AsyncDieselConnectionManager;
use diesel_async::pooled_connection::bb8::Pool;

use crate::{
    Client, Fixture, HarnessAuth, PUBLICATION, Server, ServerConfig, drop_slot, pool_for,
    spawn_server, with_user,
};

/// The one-table catalog the fan-out fixture serves.
///
/// It carries an owner column because the executor under measurement answers
/// from the row's own values, and a table with no policy would leave nothing to
/// answer and nothing to count.
pub const FANOUT_PG_DDL: &str =
    "CREATE TABLE items (id INT PRIMARY KEY, owner TEXT NOT NULL, label TEXT);";
/// The owner policy for the one-table fixture.
pub const FANOUT_PG_POLICIES: &str = "ALTER TABLE items ENABLE ROW LEVEL SECURITY;
CREATE POLICY items_p ON items FOR ALL USING (
  owner = current_setting('app.user_id', true)
);";
/// Every subscriber registers this query, so every event matches every one.
const QUERY: &str = "SELECT * FROM items WHERE id > 0";
/// The non-superuser role the snapshot source and the read checks run as.
const READER: &str = "r0_reader";
/// The identity every subscriber authenticates as, and the owner of every row
/// written.
///
/// One identity rather than one per subscriber, so every subscriber may see
/// every row and the per-event delivery counts stay exactly what they were
/// before the policy existed. Distinct identities would change what is
/// delivered as well as what is asked, and the run would measure two things at
/// once.
const OWNER: &str = "fanout-owner";
/// The share key the team is granted to under [`PolicyShape::SubjectSet`],
/// spelled the way the handshake's grant checker reads one.
pub const SHARE_KEY: &str = r#"{"namespace_id":"a18f0000-0000-4000-8000-000000000000","id":"a18f0000-0000-4000-8000-000000000030"}"#;
/// The team every row belongs to under [`PolicyShape::CrossTable`].
pub const TEAM: &str = "a18f0000-0000-4000-8000-000000000001";

/// Must match the founder's owned namespace when seeding core.
pub const TEAM_NAMESPACE: &str = "a18f0000-0000-4000-8000-000000000000";

/// Founding requires its resource and active founder membership in the same transaction.
pub const ORGANIZATION: crate::standard_schema::Organization<'static> =
    crate::standard_schema::Organization {
        namespace: TEAM_NAMESPACE,
        id: "a18f0000-0000-4000-8000-000000000010",
    };
/// The key [`PolicyShape::KeyedShare`] grants paper 1 to, held by a caller with
/// no identity at all, which is what a share link produces.
pub const SHARE_KEY_A: &str = r#"{"namespace_id":"a18f0000-0000-4000-8000-000000000000","id":"a18f0000-0000-4000-8000-000000000031"}"#;
/// The key [`PolicyShape::KeyedShare`] grants paper 2 to, whose own access no
/// test touches.
pub const SHARE_KEY_B: &str = r#"{"namespace_id":"a18f0000-0000-4000-8000-000000000000","id":"a18f0000-0000-4000-8000-000000000032"}"#;

/// Which policy the fixture serves, and so which half of the criterion the run
/// measures.
///
/// Two shapes rather than one, because the phase claims two different things
/// and a single fixture can only ever defend one of them. Choosing the shape at
/// the call site keeps everything else about the run identical, so a difference
/// in the counters is a difference in the policy and nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyShape {
    /// Ownership resolved from the changed row.
    Row,
    /// A policy that has to look in another table, which one row never settles,
    /// so every watcher becomes a question.
    CrossTable,
    /// The cross-table catalog with a policy that never reads the membership:
    /// items are visible to their owner alone. The membership term expresses
    /// interest through `team_members` while permission ignores it, so the two
    /// can disagree and R27's intersection is observable in both directions.
    OwnerOverTeams,
    /// A share written as a row of a join table, granted to a key the caller
    /// holds rather than to a person. Withdrawing one produces no event on the
    /// subscribed table, and the grant names one bearer, so this is the shape a
    /// narrowed announcement is observable on.
    KeyedShare,
    /// The cross-table catalog with a membership matched against the set of
    /// subjects the caller holds rather than its identity, which is what a
    /// share key grants through.
    SubjectSet,
}

impl PolicyShape {
    /// Grants access to the fixture table while preserving core privileges.
    #[must_use]
    pub fn roles(self) -> String {
        format!(
            "CREATE ROLE app_reader LOGIN; \
             GRANT USAGE ON SCHEMA public TO app_reader; \
             GRANT anon, authenticated, bot_installation, bot, delegated, connetto_sync_service \
                 TO app_reader WITH INHERIT FALSE, SET TRUE; \
             GRANT USAGE ON SCHEMA public TO anon, authenticated, bot_installation, bot, delegated; \
             GRANT SELECT, INSERT, UPDATE, DELETE ON {} \
                 TO anon, authenticated, bot_installation, bot, delegated;",
            self.data_table(),
        )
    }

    /// The statements that create this shape's tables and policy.
    fn setup(self) -> Vec<String> {
        let owner = crate::ids::user(OWNER);
        match self {
            Self::Row => vec![
                "CREATE TABLE items (id INT PRIMARY KEY, owner TEXT NOT NULL, label TEXT)".into(),
                "ALTER TABLE items ENABLE ROW LEVEL SECURITY".into(),
                "CREATE POLICY items_p ON items FOR ALL USING (owner = current_setting('app.user_id', true))".into(),
            ],
            Self::CrossTable | Self::OwnerOverTeams => vec![
                core_seed(&owner.to_string()),
                CROSS_TABLE_PG_DDL.into(),
                self.policies().into(),
            ],
            Self::KeyedShare => vec![
                KEYED_SHARE_PG_DDL.into(),
                KEYED_SHARE_PG_POLICIES.into(),
                self.insert(1, ""),
                self.insert(2, ""),
                self.insert(3, ""),
            ],
            Self::SubjectSet => vec![
                core_seed(&owner.to_string()),
                SUBJECT_SET_PG_DDL.into(),
                SUBJECT_SET_PG_POLICIES.into(),
            ],
        }
    }

    /// The catalog the materializer and the snapshot source parse.
    fn ddl(self) -> &'static str {
        match self {
            Self::Row => FANOUT_PG_DDL,
            Self::CrossTable | Self::OwnerOverTeams => CROSS_TABLE_PG_DDL,
            Self::SubjectSet => SUBJECT_SET_PG_DDL,
            Self::KeyedShare => KEYED_SHARE_PG_DDL,
        }
    }

    /// The policy document the translator reads.
    fn policies(self) -> &'static str {
        match self {
            Self::Row => FANOUT_PG_POLICIES,
            Self::CrossTable => CROSS_TABLE_PG_POLICIES,
            Self::OwnerOverTeams => OWNER_OVER_TEAMS_PG_POLICIES,
            Self::KeyedShare => KEYED_SHARE_PG_POLICIES,
            Self::SubjectSet => SUBJECT_SET_PG_POLICIES,
        }
    }

    /// One row, written so this shape's policy grants every subscriber, with
    /// `filler` appended to the label so a run chooses how wide the row is.
    fn insert(self, n: u64, filler: &str) -> String {
        let owner = crate::ids::user(OWNER);
        match self {
            Self::Row => format!(
                "INSERT INTO items (id, owner, label) VALUES ({n}, '{owner}', 'row-{n}{filler}')"
            ),
            Self::CrossTable | Self::OwnerOverTeams | Self::SubjectSet => format!(
                "INSERT INTO items (id, owner, team_namespace_id, team_id, label) \
                 VALUES ({n}, '{owner}', '{TEAM_NAMESPACE}', '{TEAM}', 'row-{n}{filler}')"
            ),
            Self::KeyedShare => {
                format!(
                    "INSERT INTO papers (id, owner, resource_id) VALUES ({n}, '{owner}{filler}', '{}')",
                    paper_resource(i32::try_from(n).expect("paper id"))
                )
            }
        }
    }

    /// The tables the publication carries.
    fn published(self) -> &'static [&'static str] {
        match self {
            Self::Row | Self::CrossTable | Self::OwnerOverTeams | Self::SubjectSet => &["items"],
            Self::KeyedShare => &["papers"],
        }
    }

    /// The tables this shape creates, in an order that drops cleanly.
    fn drop_order(self) -> &'static [&'static str] {
        match self {
            Self::Row | Self::CrossTable | Self::OwnerOverTeams | Self::SubjectSet => &["items"],
            Self::KeyedShare => &["papers"],
        }
    }

    /// The table a subscriber reads and a mutation writes.
    fn data_table(self) -> &'static str {
        match self {
            Self::Row | Self::CrossTable | Self::OwnerOverTeams | Self::SubjectSet => "items",
            Self::KeyedShare => "papers",
        }
    }
}

fn core_seed(owner: &str) -> String {
    format!(
        "DO $$ BEGIN \
         IF NOT EXISTS (SELECT FROM users WHERE id = '{owner}') THEN {}; END IF; \
         IF NOT EXISTS (SELECT FROM organizations WHERE namespace_id = '{TEAM_NAMESPACE}' AND id = '{}') THEN \
         {}; {}; {}; \
         END IF; END $$",
        crate::standard_schema::user(owner, TEAM_NAMESPACE),
        ORGANIZATION.id,
        ORGANIZATION.founded_by(owner),
        ORGANIZATION.team(TEAM),
        ORGANIZATION.team_member(TEAM, owner),
    )
}

/// How wide the rows a load run writes are, and so how large each event's
/// compressed patch is.
///
/// Two widths because the per-subscriber payload copy scales with patch size as
/// well as with subscriber count, and `docs/architecture/17-fan-out.md` rests
/// the case for sharing the payload on that scaling rather than on the narrow
/// row R0 happened to measure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowWidth {
    /// The two-column row R0 measured, whose compressed patch is tens of bytes.
    Narrow,
    /// A row carrying [`WIDE_FILL`] characters of high-entropy text, whose
    /// compressed patch is kilobytes.
    Wide,
}

impl RowWidth {
    /// The text this width appends to every row's label.
    fn filler(self) -> String {
        match self {
            Self::Narrow => String::new(),
            Self::Wide => noise(WIDE_FILL),
        }
    }
}

/// Filler characters [`RowWidth::Wide`] carries. Kilobytes, which is the range a
/// row of a dozen ordinary text columns reaches, rather than a size picked to
/// flatter either reading.
pub const WIDE_FILL: usize = 8192;

/// The catalog the cross-table shape serves.
pub const CROSS_TABLE_PG_DDL: &str = "CREATE TABLE items (id INT PRIMARY KEY, owner UUID NOT NULL, team_namespace_id UUID NOT NULL, team_id UUID NOT NULL, label TEXT, FOREIGN KEY (team_namespace_id, team_id) REFERENCES teams (namespace_id, id));";

/// Items backed by a shared core resource.
pub const SUBJECT_SET_PG_DDL: &str = "CREATE TABLE items (id INT PRIMARY KEY, owner UUID NOT NULL, team_namespace_id UUID NOT NULL, team_id UUID NOT NULL, label TEXT, resource_namespace_id UUID NOT NULL DEFAULT 'a18f0000-0000-4000-8000-000000000000', resource_id UUID NOT NULL DEFAULT 'a18f0000-0000-4000-8000-000000000020', FOREIGN KEY (team_namespace_id, team_id) REFERENCES teams (namespace_id, id), FOREIGN KEY (resource_namespace_id, resource_id) REFERENCES resources (namespace_id, id));";

/// The cross-table policy: membership of the row's team, which is not in the
/// row.
pub const CROSS_TABLE_PG_POLICIES: &str = "ALTER TABLE items ENABLE ROW LEVEL SECURITY;
CREATE POLICY items_p ON items FOR SELECT USING (
  EXISTS (SELECT 1 FROM team_members
          WHERE team_members.team_namespace_id = items.team_namespace_id
            AND team_members.team_id = items.team_id
            AND team_members.user_id = current_setting('app.user_id', true)::uuid)
);";

/// An owner-only policy over the cross-table catalog, for the intersection
/// half of R27's proof.
pub const OWNER_OVER_TEAMS_PG_POLICIES: &str = "ALTER TABLE items ENABLE ROW LEVEL SECURITY;
CREATE POLICY items_p ON items FOR SELECT USING (owner = NULLIF(current_setting('app.user_id', true), '')::uuid);";

/// Papers backed by distinct core resources.
pub const KEYED_SHARE_PG_DDL: &str = "CREATE TABLE papers (id INT PRIMARY KEY, owner TEXT NOT NULL, resource_namespace_id UUID NOT NULL DEFAULT 'a18f0000-0000-4000-8000-000000000000', resource_id UUID NOT NULL, FOREIGN KEY (resource_namespace_id, resource_id) REFERENCES resources (namespace_id, id));";

/// Paper visibility through ownership or core grants.
pub const KEYED_SHARE_POLICY: &str = "CREATE POLICY papers_p ON papers FOR SELECT USING (owner = current_setting('app.user_id', true) OR EXISTS (SELECT 1 FROM resources WHERE resources.namespace_id = papers.resource_namespace_id AND resources.id = papers.resource_id))";

/// Enables the paper ownership and grant policy.
pub const KEYED_SHARE_PG_POLICIES: &str = "ALTER TABLE papers ENABLE ROW LEVEL SECURITY;
CREATE POLICY papers_p ON papers FOR SELECT USING (owner = current_setting('app.user_id', true) OR EXISTS (SELECT 1 FROM resources WHERE resources.namespace_id = papers.resource_namespace_id AND resources.id = papers.resource_id));";

/// Item visibility through the backing resource's core grants.
pub const SUBJECT_SET_PG_POLICIES: &str = "ALTER TABLE items ENABLE ROW LEVEL SECURITY;
CREATE POLICY items_p ON items FOR SELECT USING (EXISTS (SELECT 1 FROM resources WHERE resources.namespace_id = items.resource_namespace_id AND resources.id = items.resource_id));";

/// Names the ownable resource backing a paper.
///
/// # Panics
///
/// A negative identifier
#[must_use]
pub fn paper_resource(identifier: i32) -> rosetta_uuid::Uuid {
    format!("a18f0000-0000-4000-8001-{identifier:012}")
        .parse()
        .expect("paper resource")
}

/// How long one live patch may take to arrive before the run is declared hung.
const LIVE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long to let routes settle after the last snapshot. The route is
/// installed just after `SnapshotEnd` is sent (R28), so an earlier write could
/// miss a not-yet-routed subscriber and the exact per-event counts would drift.
const ROUTE_SETTLE: Duration = Duration::from_millis(300);
/// How long a load consumer blocks on one frame before rechecking whether the
/// run has ended.
const CONSUMER_POLL: Duration = Duration::from_millis(100);
/// How long a load run writes and delivers before its measured window opens, so
/// the writer, the replication stream and the fan-out are all in steady state
/// when counting starts.
const WARMUP: Duration = Duration::from_secs(2);
/// Whether the writer waits for the WAL flush on each row.
///
/// It does not, and that is what keeps the source ahead of the dispatch path.
/// One row per transaction with a durable commit tops out near the disk's
/// commit latency, roughly 280 rows a second here, which at ten subscribers is
/// close enough to the dispatch path's own rate to leave the figure ambiguous.
/// **Concurrent writers were tried instead and destabilised the measurement**:
/// at eight the replication stream reconnected six times inside one window
/// (`logical decoding found consistent point` repeating at one LSN in the
/// Postgres log) and the run reported the backoff rather than the dispatch
/// path. The cause was not chased, because R0 measures and does not fix. One
/// writer keeps transactions serial, which is the shape that stayed stable.
const WRITER_SETUP: &str = "SET synchronous_commit TO off";

/// Counter deltas measured across one fan-out window.
#[derive(Debug, Clone, Copy)]
pub struct FanoutRun {
    /// Rows written inside the measured window, one CDC event each.
    pub events: u64,
    /// Dispatch-path counter deltas bracketing exactly that window.
    pub counters: CountersSnapshot,
}

/// Drive one measured fan-out run: provision the table, reader role,
/// publication, and slot, connect `subscribers` clients with one subscription
/// each, write `events` rows as admin, wait until every client received every
/// patch, and return the counter deltas bracketing exactly the
/// write-and-deliver window. Tears the replication state down afterwards so
/// the next run starts clean under the same [`Fixture`].
pub async fn fanout_run(
    fixture: &Fixture,
    subscribers: u64,
    events: u64,
    shape: PolicyShape,
) -> FanoutRun {
    run_through(fixture, subscribers, events, shape, Executor::Shipped).await
}

async fn run_through(
    fixture: &Fixture,
    subscribers: u64,
    events: u64,
    shape: PolicyShape,
    executor: Executor,
) -> FanoutRun {
    let server = provision_with(fixture, shape, executor, None, std::convert::identity).await;
    let mut clients = connect_subscribers(&server, subscribers).await;
    tokio::time::sleep(ROUTE_SETTLE).await;

    let before = counters::snapshot();
    for n in 1..=events {
        fixture.exec(&shape.insert(n, "")).await;
    }
    // The dispatch loop delivers subscribers in order per event, so once the
    // last client holds its last patch, every counted operation has happened.
    for client in &mut clients {
        for _ in 0..events {
            client.wait_for_live(LIVE_TIMEOUT).await;
        }
    }
    let after = counters::snapshot();

    for mut client in clients {
        client.close().await;
    }
    teardown(fixture, server).await;

    FanoutRun {
        events,
        counters: after.since(&before),
    }
}

/// One fixed-duration load run: what got through, and what it cost.
///
/// Two of these fields exist to say whether the throughput figure means
/// anything. [`writes`](Self::writes) well above [`events`](Self::events)
/// proves the writer stayed ahead, so the rate is the dispatch path's ceiling
/// rather than the writer's, and [`events_dispatched`](Self::events_dispatched)
/// close to `events` proves frames reached subscribers instead of queueing
/// behind spent delivery credits.
#[derive(Debug, Clone, Copy)]
pub struct LoadRun {
    /// Subscribers connected for the whole run, one subscription each.
    pub subscribers: u64,
    /// The measured window, wall clock.
    pub elapsed: Duration,
    /// Source events every subscriber received inside the window: live patches
    /// delivered across all subscribers, over the subscriber count.
    pub events: u64,
    /// Rows the writer committed inside the window.
    pub writes: u64,
    /// Dispatch-path counter deltas bracketing exactly the window.
    pub counters: CountersSnapshot,
}

impl LoadRun {
    /// Source events delivered to every subscriber, per second. This is R0's
    /// baseline figure.
    pub fn events_per_second(&self) -> f64 {
        rate(self.events, self.elapsed)
    }

    /// Rows the writer committed per second.
    pub fn writes_per_second(&self) -> f64 {
        rate(self.writes, self.elapsed)
    }

    /// Source events the dispatch loop fanned out, from the per-subscriber
    /// route clone.
    pub fn events_dispatched(&self) -> u64 {
        self.counters.fanout_route_clones / self.subscribers.max(1)
    }

    /// Time the dispatch path spent blocked waiting for the materializer lock.
    pub fn lock_wait(&self) -> Duration {
        Duration::from_nanos(self.counters.materializer_lock_wait_nanos)
    }

    /// That wait as a share of the window, which is the number R14's trigger was
    /// read from. The wait is summed across tasks, so a share above one means
    /// callers were queued behind each other rather than merely waiting.
    pub fn lock_wait_fraction(&self) -> f64 {
        let window = self.elapsed.as_secs_f64();
        if window > 0.0 {
            self.lock_wait().as_secs_f64() / window
        } else {
            0.0
        }
    }
}

impl fmt::Display for LoadRun {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "{} subscribers, {:.1?} window",
            self.subscribers, self.elapsed
        )?;
        writeln!(
            f,
            "  events delivered per second  {:.1}",
            self.events_per_second()
        )?;
        writeln!(
            f,
            "  rows written per second      {:.1}",
            self.writes_per_second()
        )?;
        writeln!(
            f,
            "  events dispatched, delivered {}, {}",
            self.events_dispatched(),
            self.events
        )?;
        writeln!(
            f,
            "  materializer lock takes      {}",
            self.counters.materializer_lock_takes
        )?;
        writeln!(
            f,
            "  materializer lock wait       {:.3?}, {:.4} of the window",
            self.lock_wait(),
            self.lock_wait_fraction()
        )?;
        writeln!(
            f,
            "  authorization round trips    {}",
            self.counters.authorization_calls
        )?;
        writeln!(
            f,
            "  route clones                 {}",
            self.counters.fanout_route_clones
        )?;
        write!(
            f,
            "  payload bytes copied         {}",
            self.counters.fanout_payload_bytes
        )
    }
}

/// Drive one fixed-duration load run at `subscribers` subscribers over rows of
/// `width`: provision the fixture, connect the subscribers, then write rows as
/// fast as Postgres accepts them while every subscriber consumes what it is
/// sent, and bracket a `duration` window of that steady state with the
/// dispatch-path counters and a wall clock.
///
/// Consuming means acknowledging delivery credits as well as reading frames.
/// Without that the server stops sending after the handshake's credit
/// allowance and queues the rest, and the run would report the rate at which
/// frames pile up in memory instead of the rate at which they arrive.
pub async fn fanout_load(
    fixture: &Fixture,
    subscribers: u64,
    duration: Duration,
    width: RowWidth,
) -> LoadRun {
    let server = provision(fixture, PolicyShape::Row).await;
    let clients = connect_subscribers(&server, subscribers).await;
    tokio::time::sleep(ROUTE_SETTLE).await;

    let stop = Arc::new(AtomicBool::new(false));
    let delivered = Arc::new(AtomicU64::new(0));
    let written = Arc::new(AtomicU64::new(0));
    // Half the credit window: often enough that the server never runs dry,
    // rarely enough to avoid a control frame per patch.
    let ack_batch = (SessionConfig::new().initial_credits() / 2).max(1);

    let consumers: Vec<_> = clients
        .into_iter()
        .map(|client| {
            tokio::spawn(consume(
                client,
                Arc::clone(&delivered),
                Arc::clone(&stop),
                ack_batch,
            ))
        })
        .collect();
    let writer = tokio::spawn(write_rows(
        fixture.admin().clone(),
        Arc::clone(&written),
        Arc::clone(&stop),
        width.filler(),
    ));

    tokio::time::sleep(WARMUP).await;
    let delivered_open = delivered.load(Ordering::Relaxed);
    let written_open = written.load(Ordering::Relaxed);
    let counters_open = counters::snapshot();
    let opened = Instant::now();

    tokio::time::sleep(duration).await;

    let elapsed = opened.elapsed();
    let counters_close = counters::snapshot();
    let delivered_close = delivered.load(Ordering::Relaxed);
    let written_close = written.load(Ordering::Relaxed);

    stop.store(true, Ordering::Relaxed);
    let _ = writer.await;
    for consumer in consumers {
        let _ = consumer.await;
    }
    teardown(fixture, server).await;

    LoadRun {
        subscribers,
        elapsed,
        events: (delivered_close - delivered_open) / subscribers.max(1),
        writes: written_close - written_open,
        counters: counters_close.since(&counters_open),
    }
}

/// Provision the table, its policy, the reader role, the publication and the
/// slot, put the rules and facts on the authorization service, and start a
/// server answering through the executor the shipped binary answers through.
/// Provision the row-shaped fixture and serve it behind a flag a test lowers
/// to stage an authorization-service outage.
///
/// The flag starts up. Lowering it makes every question fail the way an
/// unreachable service makes it fail, so what a test drives through it is
/// connetto's response rather than the service's failure mode.
pub async fn outage_fixture(fixture: &Fixture) -> (Server, Arc<AtomicBool>) {
    let reachable = Arc::new(AtomicBool::new(true));
    let server = provision_with(
        fixture,
        PolicyShape::Row,
        Executor::Reachable(Arc::clone(&reachable)),
        None,
        std::convert::identity,
    )
    .await;
    (server, reachable)
}

/// Serves papers through core resource grants to share links.
pub async fn keyed_share_fixture(fixture: &Fixture) -> Server {
    provision_with(
        fixture,
        PolicyShape::KeyedShare,
        Executor::Shipped,
        None,
        std::convert::identity,
    )
    .await
}

/// The row-shaped fixture served through the shipped executor, for a test that
/// drives what visibility delivers rather than measuring what it costs.
///
/// A fan-out run writes every row to one owner so every subscriber sees
/// everything, which is the opposite of what a visibility test needs. This
/// provisions the stack and writes nothing beyond the seed row, leaving the
/// caller to own its rows and their owners.
pub async fn visibility_fixture(fixture: &Fixture) -> Server {
    provision_with(
        fixture,
        PolicyShape::Row,
        Executor::Shipped,
        None,
        std::convert::identity,
    )
    .await
}

/// A server whose policy reads another table: `items` is visible to a member of
/// the row's team, so a grant is a `team_members` row and the rows it decides
/// are in `items`. What R7's teardown needs, because withdrawing a grant here
/// produces no row event on the subscribed table at all.
pub async fn cross_table_visibility_fixture(fixture: &Fixture) -> Server {
    provision_with(
        fixture,
        PolicyShape::CrossTable,
        Executor::Shipped,
        None,
        std::convert::identity,
    )
    .await
}

/// The membership-policy stack with the term enabled end to end: the engine
/// carries the deployment's translator, reverse translation carries the caller
/// pairing, and the snapshot source knows the publication, which is the
/// binary's wiring exactly (R27).
pub async fn membership_term_fixture(fixture: &Fixture) -> Server {
    membership_term_fixture_with(fixture, SessionConfig::new()).await
}

/// [`membership_term_fixture`] whose sessions run under `session`.
pub async fn membership_term_fixture_with(fixture: &Fixture, session: SessionConfig) -> Server {
    provision_with(
        fixture,
        PolicyShape::CrossTable,
        Executor::Shipped,
        Some(caller_mapping()),
        |config| {
            config
                .with_session(session)
                .with_kind_roles(connetto_core::KindRoles::defaults().clone())
        },
    )
    .await
}

/// [`subject_set_term_fixture`] metered by `guard`, for a test of the tier limits a term's reads run under.
pub async fn subject_set_term_fixture_guarded(
    fixture: &Fixture,
    guard: Arc<RequestGuard>,
) -> Server {
    provision_with(
        fixture,
        PolicyShape::SubjectSet,
        Executor::Shipped,
        Some(caller_mapping()),
        |config| config.with_guard(guard),
    )
    .await
}

/// The term whose membership is matched against the caller's subject set, so
/// a share key reaches rows its holder does not own.
pub async fn subject_set_term_fixture(fixture: &Fixture) -> Server {
    provision_with(
        fixture,
        PolicyShape::SubjectSet,
        Executor::Shipped,
        Some(caller_mapping()),
        std::convert::identity,
    )
    .await
}

/// The term over a policy that never reads the membership, so R27's
/// intersection is observable in both directions.
pub async fn term_over_owner_fixture(fixture: &Fixture) -> Server {
    provision_with(
        fixture,
        PolicyShape::OwnerOverTeams,
        Executor::Shipped,
        Some(caller_mapping()),
        std::convert::identity,
    )
    .await
}

/// Maps caller identity and link settings to their replica functions.
///
/// # Panics
///
/// Never, since the fixture deployment's description holds.
#[must_use]
pub fn caller_mapping() -> CallerMappings {
    CallerMappings::of(
        crate::FIXTURE_READER,
        connetto_core::KindRoles::defaults(),
        connetto_core::auth::UnsetSettings::ALWAYS_BOUND,
    )
    .expect("the fixture deployment's description holds")
}

async fn provision(fixture: &Fixture, shape: PolicyShape) -> Server {
    provision_with(
        fixture,
        shape,
        Executor::Shipped,
        None,
        std::convert::identity,
    )
    .await
}

#[derive(Debug, Clone)]
enum Executor {
    Shipped,
    /// The shipped one behind a flag a test lowers, for an outage run.
    Reachable(Arc<AtomicBool>),
}

/// Seed the core resources and links used by share fixtures.
async fn seed_share_links(fixture: &Fixture, shape: PolicyShape) {
    if shape == PolicyShape::SubjectSet {
        fixture
            .exec(&core_seed(&crate::ids::user(OWNER).to_string()))
            .await;
    }
    let shares = crate::share_links::ShareFixture::new(crate::ids::user(OWNER));
    shares.seed(fixture.admin()).await;
    if shape == PolicyShape::KeyedShare {
        for identifier in 0..=3 {
            shares
                .resource(fixture.admin(), paper_resource(identifier))
                .await;
        }
        for (identifier, rendered) in [(1, SHARE_KEY_A), (2, SHARE_KEY_B)] {
            let link = serde_json::from_str(rendered).expect("fixture share link");
            shares.link(fixture.admin(), link).await;
            shares
                .grant(
                    fixture.admin(),
                    paper_resource(identifier),
                    link,
                    connetto_schema::authz_role::Role::Reader,
                )
                .await;
        }
    } else {
        let link = serde_json::from_str(SHARE_KEY).expect("fixture share link");
        shares.link(fixture.admin(), link).await;
        shares
            .grant(
                fixture.admin(),
                shares.project_id,
                link,
                connetto_schema::authz_role::Role::Reader,
            )
            .await;
    }
}

async fn provision_with(
    fixture: &Fixture,
    shape: PolicyShape,
    executor: Executor,
    caller: Option<CallerMappings>,
    configure: impl FnOnce(ServerConfig) -> ServerConfig,
) -> Server {
    if matches!(shape, PolicyShape::KeyedShare | PolicyShape::SubjectSet) {
        seed_share_links(fixture, shape).await;
    }
    let mut statements: Vec<String> = shape
        .drop_order()
        .iter()
        .map(|table| format!("DROP TABLE IF EXISTS {table} CASCADE"))
        .collect();
    statements.extend(shape.setup());
    statements.push(
        "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'r0_reader') \
         THEN CREATE ROLE r0_reader LOGIN PASSWORD 'r0_reader'; END IF; END $$"
            .into(),
    );
    statements.push("GRANT USAGE ON SCHEMA public TO r0_reader".into());
    statements.push(format!(
        "GRANT SELECT ON {} TO r0_reader",
        shape.data_table()
    ));
    statements.push(shape.insert(0, ""));
    let borrowed: Vec<&str> = statements.iter().map(String::as_str).collect();
    fixture.setup(&borrowed).await;
    let role_document = shape.roles();
    fixture.setup_roles(&role_document).await;
    fixture.exec("GRANT anon, authenticated, bot_installation, bot, delegated, connetto_sync_service, account_service, enrolment_service, account_auditor, abuse_service, identity_writer TO r0_reader WITH INHERIT FALSE, SET TRUE").await;
    let reader_pool = pool_for(&with_user(fixture.admin_url(), READER, READER)).await;
    // Keep catalog table IDs aligned across the policy and materializer.
    let engine_ddl = crate::engine_ddl(shape.ddl());
    let snapshot = PgSnapshotSource::new(reader_pool.clone(), crate::catalog(&engine_ddl))
        .expect("snapshot source")
        .with_publication(PUBLICATION)
        .with_kind_roles(connetto_core::KindRoles::defaults().clone());
    let rules = crate::document_rules::<crate::ConnettoDefaults>(
        connetto_translate::Documents::new(
            shape.ddl(),
            shape.policies(),
            &role_document,
            crate::FIXTURE_READER,
        )
        .with_core(connetto_schema::SQL),
    )
    .expect("fixture policy rules");
    let policy_pool = authorization_pool(&with_user(fixture.admin_url(), READER, READER)).await;
    let policy = Authorization::new(&rules, policy_pool).expect("fixture authorization");
    let auth = match executor {
        Executor::Shipped => HarnessAuth::shipped(policy),
        Executor::Reachable(flag) => HarnessAuth::reachable(flag, policy),
    };
    // The binary always carries the deployment's caller pairing, so a fixture
    // that names none gets the canonical one.
    let caller = caller.unwrap_or_else(caller_mapping);
    let config = ServerConfig::new(shape.ddl(), fixture.admin_url())
        .with_policies(shape.policies())
        .with_writable(
            RuntimeWritableCatalog::builder()
                .writable(shape.data_table())
                .build(),
        )
        .with_deployment(rules.deployment().clone(), Some(caller))
        .with_replication(shape.published().iter().copied());
    spawn_server(
        configure(config),
        snapshot,
        auth,
        fixture.admin().clone(),
        fixture.admin().clone(),
    )
    .await
}

async fn authorization_pool(url: &str) -> Pool<AsyncPgConnection> {
    let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(url);
    Pool::builder()
        .connection_customizer(Box::new(AuthorizationConnections))
        .build(manager)
        .await
        .expect("authorization pool")
}

/// Connect `subscribers` clients, each with one subscription over the whole
/// table, and drain each one's initial snapshot.
async fn connect_subscribers(server: &Server, subscribers: u64) -> Vec<Client> {
    let capacity = usize::try_from(subscribers).expect("subscriber count fits usize");
    let mut clients = Vec::with_capacity(capacity);
    for i in 0..subscribers {
        let mut client = server.connect();
        // One identity for every subscriber, so the policy grants each of them
        // every row and the delivery counts stay what they were before it
        // existed. The run suffix is what keeps them apart: the durable session
        // handle is hashed from the whole grant, so without it every connection
        // would supersede the last and only one subscriber would survive.
        client
            .handshake_with(
                &format!("sub-{i}"),
                &format!("user:{}#{i}", crate::ids::user(OWNER)),
            )
            .await;
        client.subscribe("fanout", QUERY).await;
        client.expect_snapshot("fanout").await;
        clients.push(client);
    }
    clients
}

/// Drop the server and every piece of replication state it left, so the next
/// run starts clean under the same [`Fixture`].
async fn teardown(fixture: &Fixture, server: Server) {
    drop(server);
    drop_slot(fixture.admin()).await;
    fixture
        .exec(&format!("DROP PUBLICATION IF EXISTS {PUBLICATION}"))
        .await;
    fixture.exec("DROP TABLE IF EXISTS items CASCADE").await;
}

/// Read one subscriber's frames until the run ends, counting live patches and
/// returning delivery credits as they are spent.
async fn consume(mut client: Client, delivered: Arc<AtomicU64>, stop: Arc<AtomicBool>, batch: u32) {
    let mut unacked = 0;
    while !stop.load(Ordering::Relaxed) {
        let Ok(frame) = tokio::time::timeout(CONSUMER_POLL, client.recv()).await else {
            continue;
        };
        match frame {
            Some(IncomingFrame::Bulk(BulkMessage::LivePatch(_))) => {
                delivered.fetch_add(1, Ordering::Relaxed);
                unacked += 1;
                if unacked >= batch {
                    client.ack_credits(unacked).await;
                    unacked = 0;
                }
            }
            Some(_) => {}
            None => return,
        }
    }
    client.close().await;
}

/// Insert rows as admin, one transaction each, until the run ends.
///
/// Holds one connection for the whole run rather than checking one out per
/// row, so [`WRITER_SETUP`] applies to every insert and the pool round trip
/// leaves the writer's rate.
async fn write_rows(
    pool: Pool<AsyncPgConnection>,
    written: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    filler: String,
) {
    let mut conn = pool.get().await.expect("writer connection");
    run(&mut conn, WRITER_SETUP.to_owned()).await;
    let mut row: u64 = 0;
    while !stop.load(Ordering::Relaxed) {
        row += 1;
        run(&mut conn, PolicyShape::Row.insert(row, &filler)).await;
        written.fetch_add(1, Ordering::Relaxed);
    }
}

/// Run one statement on the writer's own connection. The diesel trait is
/// imported here rather than at module scope because its blanket `load` shadows
/// the one on an atomic behind an `Arc`.
async fn run(conn: &mut AsyncPgConnection, sql: String) {
    use diesel_async::RunQueryDsl;

    sql_query(sql)
        .execute(conn)
        .await
        .expect("writer statement");
}

/// A per-second rate. Every count here is far below the range `f64` holds
/// exactly, so the cast loses nothing.
#[expect(
    clippy::cast_precision_loss,
    reason = "every count here is far below the range f64 holds exactly"
)]
fn rate(count: u64, window: Duration) -> f64 {
    let seconds = window.as_secs_f64();
    if seconds > 0.0 {
        count as f64 / seconds
    } else {
        0.0
    }
}

/// Pseudo-random lowercase alphanumerics, `count` of them, from a fixed seed.
///
/// High entropy on purpose: repetitive filler compresses away, so a run would
/// pay a wide row's write cost and still measure a narrow patch. Alphanumeric
/// on purpose too, since the writer interpolates it into a SQL literal.
fn noise(count: usize) -> String {
    const ALPHABET: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";

    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let index = usize::try_from(state % 36).expect("a value below 36 fits a usize");
        out.push(ALPHABET[index]);
    }
    String::from_utf8(out).expect("the alphabet is ASCII")
}
