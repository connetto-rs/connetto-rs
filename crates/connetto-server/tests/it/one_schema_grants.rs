//! Docker-gated tests of the server's grants against the one replica schema
//! every kind of caller opens (R108 decision 9).
//!
//! Each test starts a server and clients of two kinds on one artifact, so
//! what the server sends lands in the schema both kinds share.

use core::time::Duration;

use connetto_client::{
    ClientBuilder, ClientError, ClientEvent, ConnettoClient, Grant, HeldCredential, Lifetime,
    LiveQuery, LiveSpec, SyncSchema, SyncTuning, Watchable,
};
use connetto_core::messages::MutationRejectReason;
use connetto_core::traits::{MaybeSend, Transport};
use connetto_core::{CallerKind, KindRoles};
use connetto_server::WebSocketTransport;
use connetto_test_harness::server_fixture::{PG_DDL, PG_SERIAL, exec, orders, reset_fixture};
use connetto_test_harness::{FIXTURE_READER, FIXTURE_ROLES, Fixture, provision_cap_policies};
use diesel::{ExpressionMethods as _, QueryDsl as _, RunQueryDsl as _};
use tokio::net::TcpStream;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;

use super::lifecycle::{BOUND, admin_pool};
use super::live_rules::Running;

const PARTS_DDL: &str = "CREATE TABLE parts (id INT PRIMARY KEY, code TEXT NOT NULL, \
    label TEXT NOT NULL, UNIQUE NULLS NOT DISTINCT (code));";

/// Every kind but `authenticated` reads the whole table.
const SIGNED_IN_READS_KEY_AND_LABEL: [&str; 2] = [
    "REVOKE ALL ON parts FROM authenticated",
    "GRANT SELECT (id, label) ON parts TO authenticated",
];

diesel::table! {
    /// The table as an application reads it.
    parts (id) {
        /// The key.
        id -> Integer,
        /// The unique code.
        code -> Text,
        /// The label.
        label -> Text,
    }
}

diesel::table! {
    /// The table the served rows are stored in, which no grant hides.
    #[sql_name = "parts_rls"]
    stored_parts (id) {
        /// The key.
        id -> Integer,
        /// The code, `NULL` where the server withheld it.
        code -> Nullable<Text>,
        /// The label.
        label -> Text,
    }
}

/// Declares the spec `$name` following the rows of `$query`.
macro_rules! row_spec {
    ($(#[$doc:meta])* $name:ident, $row:ty, $query:expr) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
        struct $name;

        impl LiveSpec for $name {
            const NAME: &'static str = stringify!($name);
            type Row = $row;
            type Handle = LiveQuery<$row>;

            fn query<T>(&self) -> impl Watchable<T, $row, Handle = LiveQuery<$row>> + use<T>
            where
                T: Transport + MaybeSend + 'static,
                T::Error: core::fmt::Display,
            {
                $query
            }
        }
    };
}

type Part = (i32, String, String);
type Labelled = (i32, String);

row_spec!(
    /// Every column.
    WholeParts,
    Part,
    parts::table
        .select((parts::id, parts::code, parts::label))
        .order(parts::label)
);
row_spec!(
    /// The key and the label.
    LabelledParts,
    Labelled,
    parts::table
        .select((parts::id, parts::label))
        .order(parts::label)
);
row_spec!(
    /// The columns beside the key.
    KeylessParts,
    (String, String),
    parts::table
        .select((parts::code, parts::label))
        .order(parts::label)
);

row_spec!(
    /// The orders the policies show.
    VisibleOrders,
    i32,
    orders::table.select(orders::id).order(orders::id)
);

fn part(id: i32, code: &str, label: &str) -> Part {
    (id, code.to_owned(), label.to_owned())
}

fn labelled(id: i32, label: &str) -> Labelled {
    (id, label.to_owned())
}

type Socket = WebSocketTransport<TcpStream>;

/// A server and the schema its clients open.
struct Deployment {
    server: Running,
    schema: SyncSchema,
}

impl Deployment {
    /// Serve `parts` under `policies` to callers acting as `kind_roles`, the
    /// roles document and the live database both ending with `grants`.
    async fn start(
        fixture: &Fixture,
        policies: &str,
        kind_roles: &KindRoles,
        grants: &[&str],
    ) -> Self {
        let schema = format!("{PG_DDL}\n{PARTS_DDL}");
        let roles = format!("{FIXTURE_ROLES}\n{};", grants.join(";\n"));
        let pool = admin_pool(fixture).await;
        reset_fixture(&pool, fixture).await;
        exec(&pool, "DROP TABLE IF EXISTS parts CASCADE").await;
        exec(&pool, PARTS_DDL).await;
        exec(
            &pool,
            &format!("GRANT SELECT, INSERT, UPDATE, DELETE ON parts TO {FIXTURE_READER}"),
        )
        .await;
        fixture.setup_roles(&roles).await;
        if !policies.is_empty() {
            fixture.exec(policies).await;
        }
        provision_cap_policies(&pool, &schema, policies).await;
        exec(
            &pool,
            "INSERT INTO parts VALUES (1, 'a', 'first'), (2, 'b', 'second')",
        )
        .await;
        fixture.start_replication(&["orders", "parts"]).await;
        fixture.provision_auth_tables().await;

        let documents =
            connetto_translate::Documents::new(&schema, policies, &roles, FIXTURE_READER)
                .with_kind_roles(kind_roles);
        let bundle = connetto_test_harness::bundle(documents);
        Self {
            server: Running::start_serving(fixture, None, documents, &["parts"]).await,
            schema: SyncSchema::new(bundle),
        }
    }

    /// An anonymous client of the server, not connected yet.
    fn builder(&self) -> ClientBuilder<Socket> {
        let address = self.server.address().to_owned();
        let dial = move || {
            let address = address.clone();
            async move {
                let socket = TcpStream::connect(&address)
                    .await
                    .map_err(|failure| failure.to_string())?;
                WebSocketTransport::connect(&format!("ws://{address}/sync"), socket)
                    .await
                    .map_err(|failure| failure.to_string())
            }
        };
        ClientBuilder::new(self.schema.clone(), dial)
            .with_tuning(SyncTuning::default().with_watch_grace(Duration::ZERO))
    }

    fn credential(&self) -> HeldCredential {
        let (token, user) = self.server.login();
        HeldCredential::new(Grant::new(token), user).expect("the credential holds")
    }

    /// A connected client acting as `kind`, anonymous or signed in.
    async fn open(&self, kind: CallerKind) -> Device {
        let builder = self.builder();
        let (client, pump) = if kind == CallerKind::Anon {
            let (core, pump) = builder.connect_with_pump().await.expect("connect");
            (core.client().clone(), tokio::spawn(pump))
        } else {
            let (core, pump) = builder
                .signed_in(self.credential())
                .connect_with_pump()
                .await
                .expect("connect");
            (core.client().clone(), tokio::spawn(pump))
        };
        Device {
            events: client.events(),
            client,
            pump,
        }
    }
}

/// A connected client and the task driving its pump.
struct Device {
    client: ConnettoClient<Socket>,
    events: broadcast::Receiver<ClientEvent>,
    pump: JoinHandle<()>,
}

impl Device {
    async fn follow<S: LiveSpec>(&self, spec: S) -> S::Handle {
        self.client
            .live(spec, Lifetime::Element)
            .await
            .expect("the kind may follow the query")
    }

    /// The rows the replica stores, whatever the kind may read of them.
    async fn stored(&self) -> Vec<(i32, Option<String>, String)> {
        self.client
            .with_conn(|conn| {
                stored_parts::table
                    .order(stored_parts::id)
                    .load(conn.conn())
                    .expect("read the stored rows")
            })
            .await
            .expect("the gate is open")
    }

    async fn insert(&self, id: i32, code: &str, label: &str) -> Result<usize, ClientError> {
        self.client
            .write(|conn| {
                diesel::insert_into(parts::table)
                    .values((
                        parts::id.eq(id),
                        parts::code.eq(code),
                        parts::label.eq(label),
                    ))
                    .execute(conn)
            })
            .await
    }

    /// How the server settled the client's next write, `None` when it applied it.
    async fn settled(&mut self) -> Option<MutationRejectReason> {
        tokio::time::timeout(BOUND, async {
            loop {
                match self.events.recv().await.expect("the client runs") {
                    ClientEvent::MutationApplied { .. } => return None,
                    ClientEvent::MutationRejected { reason, .. } => return Some(reason),
                    _ => {}
                }
            }
        })
        .await
        .expect("the server settles the write")
    }

    async fn close(self) {
        self.client.close().await;
        drop(self.client);
        self.pump.await.expect("the pump ends");
    }
}

/// Wait until `handle` holds `expected`, bounded.
async fn reads<R>(handle: &mut LiveQuery<R>, expected: &[R])
where
    R: Clone + PartialEq + core::fmt::Debug,
{
    let deadline = tokio::time::Instant::now() + BOUND;
    while handle.rows() != expected {
        tokio::time::timeout_at(deadline, handle.changed())
            .await
            .unwrap_or_else(|_| panic!("the handle reads {:?}, not {expected:?}", handle.rows()))
            .expect("the subscription stands");
    }
}

/// Wait until the server ends `handle`'s subscription, and answer the error.
async fn ended<R: Clone>(handle: &mut LiveQuery<R>) -> ClientError {
    tokio::time::timeout(BOUND, async {
        loop {
            if let Err(error) = handle.changed().await {
                return error;
            }
        }
    })
    .await
    .expect("the server ends the subscription")
}

fn assert_not_granted(refusal: &ClientError, kind: CallerKind) {
    assert!(
        matches!(
            refusal,
            ClientError::NotGranted { table, kind: refused } if table == "parts" && *refused == kind
        ),
        "{refusal:?}"
    );
}

/// Run `statements` and mark them as a policy change, in one transaction.
async fn mark(fixture: &Fixture, statements: &str) {
    fixture
        .exec(&format!(
            "BEGIN; {statements}; SELECT public.connetto_mark_policy_changes(); COMMIT;"
        ))
        .await;
}

/// Two kinds open one schema, and the one reading part of a table stores
/// `NULL` for the unique, not-null column it may not read, in as many rows as
/// it is served, while the other stores every value.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_partial_reader_and_a_whole_reader_share_the_schema() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let deployment = Deployment::start(
        &fixture,
        "",
        KindRoles::defaults(),
        &SIGNED_IN_READS_KEY_AND_LABEL,
    )
    .await;
    let partial = deployment.open(CallerKind::Authenticated).await;
    let whole = deployment.open(CallerKind::Anon).await;

    let refused = partial.client.live(WholeParts, Lifetime::Element).await;
    assert_not_granted(
        &refused.err().expect("the kind may not read the code"),
        CallerKind::Authenticated,
    );
    let mut labels = partial.follow(LabelledParts).await;
    let mut parts = whole.follow(WholeParts).await;
    reads(&mut labels, &[labelled(1, "first"), labelled(2, "second")]).await;
    reads(&mut parts, &[part(1, "a", "first"), part(2, "b", "second")]).await;

    fixture
        .exec("INSERT INTO parts VALUES (3, 'c', 'third')")
        .await;
    fixture
        .exec("UPDATE parts SET code = 'z' WHERE id = 1")
        .await;
    fixture
        .exec("UPDATE parts SET label = 'renamed' WHERE id = 1")
        .await;
    reads(
        &mut labels,
        &[
            labelled(1, "renamed"),
            labelled(2, "second"),
            labelled(3, "third"),
        ],
    )
    .await;
    reads(
        &mut parts,
        &[
            part(1, "z", "renamed"),
            part(2, "b", "second"),
            part(3, "c", "third"),
        ],
    )
    .await;
    assert_eq!(
        partial.stored().await,
        [(1, "renamed"), (2, "second"), (3, "third")].map(|(id, label)| (
            id,
            None,
            label.to_owned()
        )),
        "no code reaches the partial reader",
    );

    drop((labels, parts));
    partial.close().await;
    whole.close().await;
    deployment.server.stop().await;
}

/// A wildcard an application subscribes to delivers the columns its kind may
/// read, while its own `SELECT *` on the replica is refused, as PostgreSQL
/// refuses it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wildcard_subscription_delivers_the_columns_the_kind_reads() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let deployment = Deployment::start(
        &fixture,
        "",
        KindRoles::defaults(),
        &SIGNED_IN_READS_KEY_AND_LABEL,
    )
    .await;
    let mut partial = deployment
        .builder()
        .signed_in(deployment.credential())
        .connect_driven()
        .await
        .expect("connect");
    partial
        .subscribe("wildcard", "SELECT * FROM parts")
        .await
        .expect("the server answers for the wildcard");
    tokio::time::timeout(BOUND, async {
        while !matches!(
            partial.pump_one().await.expect("the session stands"),
            ClientEvent::SnapshotEnd { .. }
        ) {}
    })
    .await
    .expect("the snapshot ends");

    let stored: Vec<(i32, Option<String>, String)> = stored_parts::table
        .order(stored_parts::id)
        .load(partial.conn())
        .expect("read the stored rows");
    assert_eq!(
        stored,
        [
            (1, None, "first".to_owned()),
            (2, None, "second".to_owned())
        ],
    );
    let refused = partial
        .write(|conn| diesel::sql_query("SELECT * FROM parts").execute(conn))
        .expect_err("the kind may not read every column");
    assert_not_granted(&refused, CallerKind::Authenticated);

    drop(partial);
    deployment.server.stop().await;
}

/// The subscription a client opens itself, on a table only a policy reads,
/// delivers the columns its kind may read, so the policy answers on the device.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_table_a_policy_reads_arrives_with_the_columns_the_kind_reads() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let deployment = Deployment::start(
        &fixture,
        "ALTER TABLE orders ENABLE ROW LEVEL SECURITY;
         CREATE POLICY orders_labelled ON orders USING (EXISTS (
           SELECT 1 FROM parts WHERE parts.id = orders.id AND parts.label = 'first'));",
        KindRoles::defaults(),
        &SIGNED_IN_READS_KEY_AND_LABEL,
    )
    .await;
    let partial = deployment.open(CallerKind::Authenticated).await;

    let mut visible = partial.follow(VisibleOrders).await;
    reads(&mut visible, &[1]).await;
    assert_eq!(
        partial.stored().await,
        [
            (1, None, "first".to_owned()),
            (2, None, "second".to_owned())
        ],
    );

    drop(visible);
    partial.close().await;
    deployment.server.stop().await;
}

/// A deployment naming its own role for each kind is served, on the server
/// and on the device, by the policies and the grants of those roles, while
/// the default names hold every privilege.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn renamed_roles_decide_on_the_server_and_on_the_device() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let kind_roles = KindRoles::default()
        .with_role(CallerKind::Anon, "guest")
        .with_role(CallerKind::Authenticated, "member")
        .with_role(CallerKind::BotInstallation, "unit")
        .with_role(CallerKind::Bot, "robot")
        .with_role(CallerKind::Delegated, "agent");
    let deployment = Deployment::start(
        &fixture,
        "ALTER TABLE parts ENABLE ROW LEVEL SECURITY;
         CREATE POLICY parts_member ON parts TO member USING (true) WITH CHECK (true);
         CREATE POLICY parts_guest ON parts TO guest
           USING (current_user = 'guest' AND label <> 'second');",
        &kind_roles,
        &[
            "CREATE ROLE guest NOLOGIN",
            "CREATE ROLE member NOLOGIN",
            "CREATE ROLE unit NOLOGIN",
            "CREATE ROLE robot NOLOGIN",
            "CREATE ROLE agent NOLOGIN",
            "GRANT guest, member, unit, robot, agent TO app_reader WITH INHERIT FALSE, SET TRUE",
            "GRANT USAGE ON SCHEMA public TO guest, member, unit, robot, agent",
            "GRANT SELECT ON ALL TABLES IN SCHEMA public TO guest, member, unit, robot, agent",
            "GRANT INSERT ON parts TO member",
        ],
    )
    .await;
    let guest = deployment.open(CallerKind::Anon).await;
    let mut member = deployment.open(CallerKind::Authenticated).await;

    let mut public = guest.follow(WholeParts).await;
    let mut every = member.follow(WholeParts).await;
    reads(&mut public, &[part(1, "a", "first")]).await;
    reads(&mut every, &[part(1, "a", "first"), part(2, "b", "second")]).await;

    assert_not_granted(
        &guest
            .insert(3, "c", "third")
            .await
            .expect_err("a guest holds no INSERT"),
        CallerKind::Anon,
    );
    member
        .insert(3, "c", "third")
        .await
        .expect("a member may insert");
    assert_eq!(member.settled().await, None, "the server applies the write");
    reads(&mut public, &[part(1, "a", "first"), part(3, "c", "third")]).await;

    drop((public, every));
    guest.close().await;
    member.close().await;
    deployment.server.stop().await;
}

/// A kind that may not read a table's key is refused its rows by the server,
/// though the schema it opens holds the key for the kinds that may.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_kind_that_may_not_read_the_key_is_refused_the_rows() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let deployment = Deployment::start(
        &fixture,
        "",
        KindRoles::defaults(),
        &[
            "REVOKE ALL ON parts FROM authenticated",
            "GRANT SELECT (code, label) ON parts TO authenticated",
        ],
    )
    .await;
    let keyless = deployment.open(CallerKind::Authenticated).await;
    let whole = deployment.open(CallerKind::Anon).await;

    let mut refused = keyless.follow(KeylessParts).await;
    assert_not_granted(&ended(&mut refused).await, CallerKind::Authenticated);
    assert_eq!(keyless.stored().await, []);
    let mut parts = whole.follow(WholeParts).await;
    reads(&mut parts, &[part(1, "a", "first"), part(2, "b", "second")]).await;

    drop((refused, parts));
    keyless.close().await;
    whole.close().await;
    deployment.server.stop().await;
}

/// The server follows a `REVOKE` and a `GRANT` at their marker while the
/// schema on the device keeps the grants it was built with, so a write the
/// device still accepts is refused by the server and rolled back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_live_grant_change_overrides_the_schema_the_device_holds() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let deployment = Deployment::start(&fixture, "", KindRoles::defaults(), &[]).await;
    let mut anonymous = deployment.open(CallerKind::Anon).await;
    let signed_in = deployment.open(CallerKind::Authenticated).await;
    let seeded = [part(1, "a", "first"), part(2, "b", "second")];
    let mut revoked = anonymous.follow(WholeParts).await;
    let mut kept = signed_in.follow(WholeParts).await;
    reads(&mut revoked, &seeded).await;
    reads(&mut kept, &seeded).await;

    mark(&fixture, "REVOKE SELECT, INSERT ON parts FROM anon").await;
    assert_not_granted(&ended(&mut revoked).await, CallerKind::Anon);
    drop(revoked);
    anonymous
        .insert(3, "c", "third")
        .await
        .expect("the schema on the device still grants the insert");
    assert_eq!(
        anonymous.settled().await,
        Some(MutationRejectReason::NotGranted {
            table: "parts".to_owned(),
            kind: CallerKind::Anon,
        }),
    );
    assert!(
        anonymous.stored().await.iter().all(|(id, ..)| *id != 3),
        "the refused row is rolled back",
    );

    fixture
        .exec("INSERT INTO parts VALUES (4, 'd', 'fourth')")
        .await;
    let grown = [
        part(1, "a", "first"),
        part(4, "d", "fourth"),
        part(2, "b", "second"),
    ];
    reads(&mut kept, &grown).await;

    mark(
        &fixture,
        "GRANT SELECT ON parts TO anon; REVOKE SELECT ON parts FROM authenticated; \
         GRANT SELECT (id, label) ON parts TO authenticated",
    )
    .await;
    assert_not_granted(&ended(&mut kept).await, CallerKind::Authenticated);
    let mut granted = anonymous.follow(WholeParts).await;
    reads(&mut granted, &grown).await;

    drop((kept, granted));
    anonymous.close().await;
    signed_in.close().await;
    deployment.server.stop().await;
}
