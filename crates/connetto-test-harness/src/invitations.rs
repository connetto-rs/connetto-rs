//! A server over connetto-schema's core serving organizations, invitations
//! and memberships, and people signed in to it through the mock provider
//! holding the email their login verified, each founding, inviting and
//! accepting from their own client.

use core::time::Duration;
use std::path::Path;

use connetto_client::{
    ClientBuilder, ClientError, ClientEvent, ConnettoClient, DataDir, Grant, HeldCredential,
    Lifetime, LiveQuery, LiveSpec, MemoryKeyStore, MemoryRefreshStore, SyncSchema, Watchable,
};
use connetto_core::messages::MutationRejectReason;
use connetto_core::traits::{MaybeSend, ReplicaKeyStore as _, Transport};
use connetto_schema::authz_membership_state::MembershipState;
use connetto_schema::authz_resource_kind::ResourceKind;
use connetto_schema::authz_role::Role;
use connetto_schema::{
    app_list_versions, apps, invitations, memberships, organizations, resources, user_grants, users,
};
use connetto_server::builder::{Database, OidcProvider, ServeError, ServerBuilder, TokenKeys};
use connetto_server::{OidcProviderConfig, RuntimeWritableCatalog, WebSocketTransport};
use diesel::{ExpressionMethods as _, QueryDsl as _};
use diesel_async::RunQueryDsl as _;
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, oneshot};
use tokio::task::JoinHandle;

use crate::server_fixture::{signing_keys, with_user_url};
use crate::{
    FIXTURE_READER, Fixture, MOCK_OAUTH_CLIENT_ID, MOCK_OAUTH_CLIENT_SECRET, MOCK_OAUTH_PROVIDER,
    MockOauth, PUBLICATION, RowValue, SLOT, exec,
};

/// The bound on every sign-in, delivery and settlement.
pub const BOUND: Duration = Duration::from_secs(30);

/// The tables the server serves, with the users and grants a replica judges
/// founding and inviting by.
pub const TABLES: [&str; 6] = [
    "organizations",
    "invitations",
    "memberships",
    "users",
    "user_grants",
    "resources",
];

/// When every invitation the proofs issue expires.
const EXPIRES_AT: &str = "2999-01-01T00:00:00Z";

/// The provider whose logins carry no email, the mock's issuer that maps no
/// claim beside the subject.
pub const EMAILLESS_PROVIDER: &str = "mock_emailless";

const SCHEMA: &str = "-- connetto:major 1\n-- connetto-schema's core alone\n";

/// The fixture's kind roles without a grant on every table, since one would
/// widen the column grants core gives `authenticated` on its own tables, the
/// reader granting `SELECT` on the served tables `$tables` names.
macro_rules! roles {
    ($tables:literal) => {
        concat!(
            "CREATE ROLE app_reader LOGIN;\n\
     GRANT USAGE ON SCHEMA public TO app_reader;\n\
     CREATE ROLE anon NOLOGIN;\n\
     CREATE ROLE authenticated NOLOGIN;\n\
     CREATE ROLE bot_installation NOLOGIN;\n\
     CREATE ROLE bot NOLOGIN;\n\
     CREATE ROLE delegated NOLOGIN;\n\
     CREATE ROLE connetto_sync_service NOLOGIN;\n\
     CREATE ROLE account_service NOLOGIN;\n\
     CREATE ROLE enrolment_service NOLOGIN;\n\
     CREATE ROLE account_auditor NOLOGIN;\n\
     CREATE ROLE abuse_service NOLOGIN;\n\
     CREATE ROLE identity_writer NOLOGIN;\n\
     GRANT anon, authenticated, bot_installation, bot, delegated TO app_reader \
       WITH INHERIT FALSE, SET TRUE;\n\
     GRANT connetto_sync_service, account_service, enrolment_service, account_auditor, abuse_service, identity_writer \
       TO app_reader WITH INHERIT FALSE, SET TRUE;\n\
     GRANT USAGE ON SCHEMA public TO anon, authenticated, bot_installation, bot, delegated;\n\
     GRANT SELECT ON ",
            $tables,
            " TO app_reader;"
        )
    };
}

/// The served tables and the roles document granting the reader them.
struct Served {
    tables: &'static [&'static str],
    writable: &'static [&'static str],
    roles: &'static str,
}

/// The organizations, invitations and memberships alone.
const INVITATIONS: Served = Served {
    tables: &TABLES,
    writable: &["organizations", "resources", "invitations", "memberships"],
    roles: roles!("organizations, invitations, memberships, users, user_grants, resources"),
};

/// [`INVITATIONS`] and the bot registry, its codes and installations
/// writable.
const WITH_REGISTRY: Served = Served {
    tables: &[
        "organizations",
        "invitations",
        "memberships",
        "users",
        "user_grants",
        "resources",
        "apps",
        "app_registration_codes",
        "app_list_versions",
        "app_list_entries",
        "app_installations",
        "installation_optional_tables",
    ],
    writable: &[
        "organizations",
        "resources",
        "invitations",
        "memberships",
        "app_registration_codes",
        "app_installations",
        "installation_optional_tables",
    ],
    roles: roles!(
        "organizations, invitations, memberships, users, user_grants, resources, apps, \
         app_registration_codes, app_list_versions, app_list_entries, app_installations, \
         installation_optional_tables"
    ),
};

/// `base64url(sha256(PKCE_VERIFIER))`.
const PKCE_CHALLENGE: &str = "Ast5dH2Rp4Ww-2yUBBcswbR_8wo5ha90LmXZhMEWx14";
const PKCE_VERIFIER: &str = "connetto-native-pkce-verifier-fixed-value-abc123";
const LOOPBACK: &str = "http://127.0.0.1:9999/cb";

type Socket = WebSocketTransport<TcpStream>;

/// The documents the server and its clients are translated from.
fn documents(roles: &'static str) -> connetto_translate::Documents<'static> {
    connetto_translate::Documents::new(SCHEMA, "", roles, FIXTURE_READER)
        .with_core(connetto_schema::SQL)
}

/// What the server's token answer names for a login.
#[derive(Debug, Clone)]
pub struct Login {
    /// The access token.
    pub access_token: String,
    /// The signed-in user.
    pub user_id: rosetta_uuid::Uuid,
    /// The email the login verified, if the provider gave one.
    pub verified_email: Option<String>,
}

impl Login {
    /// The credential a client holds for this login, naming its email.
    ///
    /// # Panics
    ///
    /// When the user id does not serialize, a setup failure.
    #[must_use]
    pub fn into_credential(self) -> HeldCredential {
        HeldCredential::new(Grant::new(self.access_token), &self.user_id)
            .expect("the credential holds the user id")
            .with_verified_email(self.verified_email)
    }
}

/// An organization and an invitation to it.
#[derive(Debug, Clone, Copy)]
pub struct Invited {
    /// The organization's namespace.
    pub organization_namespace: rosetta_uuid::Uuid,
    /// The organization.
    pub organization: rosetta_uuid::Uuid,
    /// The invitation's namespace.
    pub namespace: rosetta_uuid::Uuid,
    /// The invitation.
    pub id: rosetta_uuid::Uuid,
}

impl Invited {
    /// The membership row accepting the invitation as `user`, as a changeset
    /// a session uploads in the server's column order.
    #[must_use]
    pub fn acceptance_changeset(&self, user: &rosetta_uuid::Uuid) -> Vec<u8> {
        let blob = |id: &rosetta_uuid::Uuid| RowValue::Blob(id.as_bytes().to_vec());
        crate::insert_changeset(
            "memberships",
            &[
                "organization_namespace_id",
                "organization_id",
                "user_id",
                "state",
                "invitation_namespace_id",
                "invitation_id",
            ],
            &[0, 1, 2],
            vec![
                blob(&self.organization_namespace),
                blob(&self.organization),
                blob(user),
                RowValue::Text("active".to_owned()),
                blob(&self.namespace),
                blob(&self.id),
            ],
        )
    }

    /// Who accepted the invitation, read by the superuser.
    ///
    /// # Panics
    ///
    /// When the invitation cannot be read.
    pub async fn accepted_by(&self, fixture: &Fixture) -> Option<rosetta_uuid::Uuid> {
        let mut connection = fixture.admin().get().await.expect("admin connection");
        invitations::table
            .find((self.namespace, self.id))
            .select(invitations::accepted_by_id)
            .get_result(&mut *connection)
            .await
            .expect("read the invitation")
    }

    /// Insert the invitation for `email`, issued by `invited_by`, on the
    /// replica behind `connection`, judged by its translated policies.
    ///
    /// # Errors
    ///
    /// The replica's refusal.
    ///
    /// # Panics
    ///
    /// When the fixed expiry does not parse.
    pub fn issue(
        &self,
        connection: &mut diesel::SqliteConnection,
        email: &str,
        invited_by: &rosetta_uuid::Uuid,
    ) -> diesel::QueryResult<usize> {
        let expires_at: rosetta_utc::TimestampUTC =
            EXPIRES_AT.parse().expect("the expiry is a timestamp");
        diesel::RunQueryDsl::execute(
            diesel::insert_into(invitations::table).values((
                invitations::namespace_id.eq(self.namespace),
                invitations::id.eq(self.id),
                invitations::organization_namespace_id.eq(self.organization_namespace),
                invitations::organization_id.eq(self.organization),
                invitations::email.eq(email),
                invitations::expires_at.eq(expires_at),
                invitations::invited_by_id.eq(*invited_by),
            )),
            connection,
        )
    }

    /// Insert the membership accepting the invitation as `user` on the
    /// replica behind `connection`, judged by its translated policies.
    ///
    /// # Errors
    ///
    /// The replica's refusal.
    pub fn accept(
        &self,
        connection: &mut diesel::SqliteConnection,
        user: &rosetta_uuid::Uuid,
    ) -> diesel::QueryResult<usize> {
        diesel::RunQueryDsl::execute(
            diesel::insert_into(memberships::table).values((
                memberships::organization_namespace_id.eq(self.organization_namespace),
                memberships::organization_id.eq(self.organization),
                memberships::user_id.eq(*user),
                memberships::state.eq(MembershipState::Active),
                memberships::invitation_namespace_id.eq(self.namespace),
                memberships::invitation_id.eq(self.id),
            )),
            connection,
        )
    }
}

/// An invitation as a replica holds it, its id, email and acceptor.
pub type HeldInvitation = (rosetta_uuid::Uuid, String, Option<rosetta_uuid::Uuid>);

/// The invitations the replica shows its caller.
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub struct Invitations;

impl LiveSpec for Invitations {
    const NAME: &'static str = "invitations";
    type Row = HeldInvitation;
    type Handle = LiveQuery<HeldInvitation>;

    fn query<T>(
        &self,
    ) -> impl Watchable<T, HeldInvitation, Handle = LiveQuery<HeldInvitation>> + use<T>
    where
        T: Transport + MaybeSend + 'static,
        T::Error: core::fmt::Display,
    {
        invitations::table
            .select((
                invitations::id,
                invitations::email,
                invitations::accepted_by_id,
            ))
            .order(invitations::id)
    }
}

/// A membership as a replica holds it, its user and the invitation it
/// accepted.
pub type HeldMembership = (rosetta_uuid::Uuid, Option<rosetta_uuid::Uuid>);

/// The memberships the replica shows its caller.
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub struct Memberships;

impl LiveSpec for Memberships {
    const NAME: &'static str = "memberships";
    type Row = HeldMembership;
    type Handle = LiveQuery<HeldMembership>;

    fn query<T>(
        &self,
    ) -> impl Watchable<T, HeldMembership, Handle = LiveQuery<HeldMembership>> + use<T>
    where
        T: Transport + MaybeSend + 'static,
        T::Error: core::fmt::Display,
    {
        memberships::table
            .select((memberships::user_id, memberships::invitation_id))
            .order(memberships::user_id)
    }
}

/// A user as a replica holds it, its id and owned namespace.
type HeldUser = (rosetta_uuid::Uuid, rosetta_uuid::Uuid);

/// The users the replica shows its caller.
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
struct Users;

impl LiveSpec for Users {
    const NAME: &'static str = "users";
    type Row = HeldUser;
    type Handle = LiveQuery<HeldUser>;

    fn query<T>(&self) -> impl Watchable<T, HeldUser, Handle = LiveQuery<HeldUser>> + use<T>
    where
        T: Transport + MaybeSend + 'static,
        T::Error: core::fmt::Display,
    {
        users::table
            .select((users::id, users::owned_namespace_id))
            .order(users::id)
    }
}

/// An organization the caller administers, its namespace and id.
type Administered = (rosetta_uuid::Uuid, rosetta_uuid::Uuid);

/// The organizations the replica's grants make its caller admin of.
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
struct AdminGrants;

impl LiveSpec for AdminGrants {
    const NAME: &'static str = "admin_grants";
    type Row = Administered;
    type Handle = LiveQuery<Administered>;

    fn query<T>(&self) -> impl Watchable<T, Administered, Handle = LiveQuery<Administered>> + use<T>
    where
        T: Transport + MaybeSend + 'static,
        T::Error: core::fmt::Display,
    {
        user_grants::table
            .filter(user_grants::resource_kind.eq(ResourceKind::Organization))
            .filter(user_grants::role.eq(Role::Admin))
            .select((
                user_grants::organization_namespace_id,
                user_grants::organization_id,
            ))
            .order(user_grants::organization_id)
    }
}

/// Wait until `found` answers for the rows `handle` holds, bounded.
///
/// # Panics
///
/// When the subscription ends or `found` answers nothing at the bound.
pub async fn until<R, A>(handle: &mut LiveQuery<R>, found: impl Fn(&[R]) -> Option<A>) -> A
where
    R: Clone + core::fmt::Debug,
{
    let deadline = tokio::time::Instant::now() + BOUND;
    loop {
        if let Some(answer) = found(&handle.rows()) {
            return answer;
        }
        tokio::time::timeout_at(deadline, handle.changed())
            .await
            .unwrap_or_else(|_| panic!("the handle reads {:?}", handle.rows()))
            .expect("the subscription stands");
    }
}

/// Wait until `handle` holds `expected`, bounded.
///
/// # Panics
///
/// When the subscription ends or the rows differ at the bound.
pub async fn reads<R>(handle: &mut LiveQuery<R>, expected: &[R])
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

/// The server, its identity provider and its signing keys, serving until
/// [`Self::stop`].
pub struct InvitationServer {
    address: String,
    schema: SyncSchema,
    _identity_provider: MockOauth,
    shutdown: Option<oneshot::Sender<()>>,
    task: JoinHandle<Result<(), ServeError>>,
    _keys: TempDir,
}

impl InvitationServer {
    /// Provision `fixture` and serve its core tables, with `invitations` and
    /// `memberships` writable.
    ///
    /// # Panics
    ///
    /// When provisioning, the translation or the build fails, all setup
    /// failures.
    pub async fn start(fixture: &Fixture) -> Self {
        Self::start_with(fixture, |builder| builder).await
    }

    /// [`Self::start`] over the builder `configure` returns.
    ///
    /// # Panics
    ///
    /// When provisioning, the translation or the build fails, all setup
    /// failures.
    pub async fn start_with(
        fixture: &Fixture,
        configure: impl FnOnce(ServerBuilder) -> ServerBuilder,
    ) -> Self {
        Self::serving(fixture, &INVITATIONS, configure).await
    }

    /// [`Self::start`], serving the bot registry's tables too, with the codes
    /// and installations writable.
    ///
    /// # Panics
    ///
    /// As [`Self::start`].
    pub async fn with_registry(fixture: &Fixture) -> Self {
        Self::serving(fixture, &WITH_REGISTRY, |builder| builder).await
    }

    /// Provision `fixture` and serve the tables `served` names over the
    /// builder `configure` returns.
    async fn serving(
        fixture: &Fixture,
        served: &Served,
        configure: impl FnOnce(ServerBuilder) -> ServerBuilder,
    ) -> Self {
        let pool = fixture.admin();
        exec(
            pool,
            "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'app_reader') \
             THEN CREATE ROLE app_reader LOGIN PASSWORD 'app_reader'; END IF; END $$",
        )
        .await;
        fixture.setup_roles(served.roles).await;
        crate::provision_cap_policies(pool, SCHEMA, "").await;
        fixture.start_replication(served.tables).await;

        let artifact = crate::artifact_acknowledging(
            documents(served.roles),
            &connetto_translate::Acknowledgements::new().with_core(),
        )
        .expect("the core translates");
        let schema = SyncSchema::new(artifact.bundle().clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let address = listener.local_addr().expect("address").to_string();
        let callback = format!("http://{address}/auth/callback");
        let identity_provider = MockOauth::start().await;
        let emailless_issuer = format!(
            "{}/emailless",
            identity_provider
                .issuer()
                .rsplit_once('/')
                .expect("the issuer names its id")
                .0
        );
        let keys = TempDir::new().expect("key directory");
        let (private, public) = signing_keys(&keys);
        let provider = |name: &str, issuer: String| {
            OidcProvider::Generic(
                OidcProviderConfig::new(name, MOCK_OAUTH_CLIENT_ID, issuer, callback.as_str())
                    .with_client_secret(Some(MOCK_OAUTH_CLIENT_SECRET.to_owned())),
            )
        };
        let mut builder = ServerBuilder::new(
            Database::new(
                fixture.admin_url().to_owned(),
                with_user_url(fixture.admin_url(), "app_reader", "app_reader"),
            ),
            artifact,
            TokenKeys::from_pem(
                std::fs::read(private).expect("private key"),
                std::fs::read(public).expect("public key"),
            ),
        )
        .auth_hooks(std::sync::Arc::new(connetto_server::DefaultAuthHooks))
        .slot(SLOT)
        .publication(PUBLICATION)
        .writable(
            served
                .writable
                .iter()
                .fold(RuntimeWritableCatalog::builder(), |catalog, table| {
                    catalog.writable(*table)
                })
                .build(),
        )
        .oidc_providers(vec![
            provider(MOCK_OAUTH_PROVIDER, identity_provider.issuer().to_owned()),
            provider(EMAILLESS_PROVIDER, emailless_issuer),
        ]);
        if let Some(certificate) = identity_provider.root_certificate() {
            builder = builder.identity_provider_root_certificate(certificate.to_vec());
        }
        let parts = Box::pin(configure(builder).build())
            .await
            .expect("the server builds");
        let (shutdown, signal) = oneshot::channel();
        let task = tokio::spawn(parts.serve(listener, async move {
            let _ = signal.await;
        }));
        Self {
            address,
            schema,
            _identity_provider: identity_provider,
            shutdown: Some(shutdown),
            task,
            _keys: keys,
        }
    }

    /// The `host:port` the server listens on.
    #[must_use]
    pub fn address(&self) -> &str {
        &self.address
    }

    /// The schema the server's clients open.
    #[must_use]
    pub const fn schema(&self) -> &SyncSchema {
        &self.schema
    }

    /// Sign `subject` in through the mock provider, whose login names
    /// `subject@example.test` as verified.
    pub async fn sign_in(&self, subject: &str) -> Login {
        self.sign_in_through(MOCK_OAUTH_PROVIDER, subject).await
    }

    /// Sign `subject` in through [`EMAILLESS_PROVIDER`].
    pub async fn sign_in_without_email(&self, subject: &str) -> Login {
        self.sign_in_through(EMAILLESS_PROVIDER, subject).await
    }

    /// The loopback code flow through `provider` and the token answer.
    ///
    /// # Panics
    ///
    /// When a hop fails or the answer lacks a field, all setup failures.
    async fn sign_in_through(&self, provider: &str, subject: &str) -> Login {
        let agent = crate::mock_oauth_http_client();
        let base = format!("http://{}", self.address);
        let location = async |response: openidconnect::reqwest::Response| {
            let Some(location) = response.headers().get("location") else {
                let (url, status) = (response.url().clone(), response.status());
                panic!(
                    "{url} answered {status} {}",
                    response.text().await.unwrap_or_default()
                );
            };
            url::Url::parse(location.to_str().expect("utf-8 location"))
                .expect("the location is a URL")
        };
        let query = |url: &url::Url, key: &str| {
            url.query_pairs()
                .find_map(|(name, value)| (name == key).then(|| value.into_owned()))
                .unwrap_or_else(|| panic!("no {key} in {url}"))
        };
        let login = agent
            .get(format!("{base}/auth/login"))
            .query(&[
                ("provider", provider),
                ("redirect_uri", LOOPBACK),
                ("code_challenge", PKCE_CHALLENGE),
                ("state", "invitation-proof"),
            ])
            .send()
            .await
            .expect("GET /auth/login");
        let authorized = agent
            .post(location(login).await)
            .form(&[("username", subject)])
            .send()
            .await
            .expect("POST the provider's authorize");
        let callback = agent
            .get(location(authorized).await)
            .send()
            .await
            .expect("GET /auth/callback");
        let client_redirect = location(callback).await;
        assert!(
            client_redirect.as_str().starts_with(LOOPBACK),
            "{client_redirect}"
        );
        let body = serde_json::json!({
            "code": query(&client_redirect, "code"),
            "code_verifier": PKCE_VERIFIER,
        });
        let answer = agent
            .post(format!("{base}/auth/token"))
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&body).expect("serialize"))
            .send()
            .await
            .expect("POST /auth/token");
        assert!(answer.status().is_success(), "{}", answer.status());
        let mut token: serde_json::Value =
            serde_json::from_slice(&answer.bytes().await.expect("token body")).expect("token JSON");
        Login {
            access_token: token["access_token"]
                .as_str()
                .expect("access_token")
                .to_owned(),
            user_id: token["user_id"]
                .as_str()
                .expect("user_id")
                .parse()
                .expect("a UUID user_id"),
            verified_email: serde_json::from_value(token["verified_email"].take())
                .expect("verified_email is text or null"),
        }
    }

    /// A client of the server, not connected yet.
    #[must_use]
    pub fn builder(&self) -> ClientBuilder<Socket> {
        crate::native_client::socket_client(self.schema.clone(), self.address.clone())
    }

    /// A connected client holding `login`'s credential over an in-memory
    /// replica.
    ///
    /// # Panics
    ///
    /// When the client cannot connect.
    pub async fn connect(&self, login: Login) -> Device {
        let (core, pump) = self
            .builder()
            .signed_in(login.into_credential())
            .connect_with_pump()
            .await
            .expect("connect");
        Device::over(core.client().clone(), pump)
    }

    /// A connected client holding `login`'s credential over the replica file
    /// in `dir`, keyed with the suite's test replica key.
    ///
    /// # Panics
    ///
    /// When the client cannot connect.
    pub async fn connect_durable(&self, login: Login, dir: &Path) -> Device {
        let credential = login.into_credential();
        let keys = MemoryKeyStore::default();
        keys.store(
            credential.replica_name(),
            &connetto_core::test_support::replica_key(),
        )
        .await
        .expect("the in-memory store never fails");
        let (core, pump) = self
            .builder()
            .signed_in(credential)
            .durable(
                DataDir::new(dir.to_path_buf()),
                keys,
                MemoryRefreshStore::default(),
            )
            .connect_with_pump()
            .await
            .expect("connect");
        Device::over(core.client().clone(), pump)
    }

    /// The person `login` names on a connected client, once its replica
    /// holds the person's own `users` row.
    ///
    /// # Panics
    ///
    /// When the client cannot connect or the row does not arrive.
    pub async fn organizer(&self, login: Login) -> Organizer {
        let user = login.user_id;
        let device = self.connect(login).await;
        let mut own = device.follow(Users, Lifetime::Element).await;
        let namespace = until(&mut own, |rows| {
            rows.iter()
                .find_map(|(id, namespace)| (*id == user).then_some(*namespace))
        })
        .await;
        let grants = device.follow(AdminGrants, Lifetime::Element).await;
        Organizer {
            device,
            user,
            namespace,
            own,
            grants,
        }
    }

    /// End `serve` and wait for it, bounded.
    ///
    /// # Panics
    ///
    /// When the server fails or does not stop within the bound.
    pub async fn stop(mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        tokio::time::timeout(BOUND, &mut self.task)
            .await
            .expect("bounded shutdown")
            .expect("server task")
            .expect("clean shutdown");
    }
}

impl Drop for InvitationServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A connected client and the task driving its pump.
pub struct Device {
    client: ConnettoClient<Socket>,
    events: broadcast::Receiver<ClientEvent>,
    pump: JoinHandle<()>,
}

impl Device {
    /// The device of `client`, listening to its events before `pump` runs.
    fn over(
        client: ConnettoClient<Socket>,
        pump: impl Future<Output = ()> + Send + 'static,
    ) -> Self {
        Self {
            events: client.events(),
            client,
            pump: tokio::spawn(pump),
        }
    }

    /// The client.
    #[must_use]
    pub const fn client(&self) -> &ConnettoClient<Socket> {
        &self.client
    }

    /// Follow `spec` for `lifetime`, which keeps its rows on a closed
    /// replica only when stored.
    ///
    /// # Panics
    ///
    /// When the subscription is refused.
    pub async fn follow<S: LiveSpec>(&self, spec: S, lifetime: Lifetime) -> S::Handle {
        self.client
            .live(spec, lifetime)
            .await
            .expect("the caller may follow the query")
    }

    /// Accept `invited` as `user` through the replica.
    ///
    /// # Errors
    ///
    /// The replica's refusal.
    pub async fn accept(
        &self,
        invited: Invited,
        user: rosetta_uuid::Uuid,
    ) -> Result<usize, ClientError> {
        self.client
            .write(move |connection| invited.accept(connection, &user))
            .await
    }

    /// How the server settled the client's next write, `None` when it
    /// applied it.
    ///
    /// # Panics
    ///
    /// When the client ends or nothing settles within the bound.
    pub async fn settled(&mut self) -> Option<MutationRejectReason> {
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

    /// Close the client and wait for its pump, freeing the replica file.
    ///
    /// # Panics
    ///
    /// When the pump panicked.
    pub async fn close(self) {
        self.client.close().await;
        drop(self.client);
        self.pump.await.expect("the pump ends");
    }
}

/// An organization, its namespace and id.
#[derive(Debug, Clone, Copy)]
pub struct Founded {
    /// The organization's namespace, its founder's.
    pub namespace: rosetta_uuid::Uuid,
    /// The organization.
    pub id: rosetta_uuid::Uuid,
}

/// A person founding organizations and inviting to them as synced writes,
/// each judged by the replica's translated policies before it uploads.
pub struct Organizer {
    device: Device,
    user: rosetta_uuid::Uuid,
    namespace: rosetta_uuid::Uuid,
    own: LiveQuery<HeldUser>,
    grants: LiveQuery<Administered>,
}

impl Organizer {
    /// The client.
    #[must_use]
    pub const fn device(&self) -> &Device {
        &self.device
    }

    /// The client, for awaiting how the server settles a write.
    pub const fn device_mut(&mut self) -> &mut Device {
        &mut self.device
    }

    /// The signed-in person.
    #[must_use]
    pub const fn user(&self) -> rosetta_uuid::Uuid {
        self.user
    }

    /// The namespace the person owns.
    #[must_use]
    pub const fn namespace(&self) -> rosetta_uuid::Uuid {
        self.namespace
    }

    /// Found an organization in the person's namespace, the organization,
    /// its resource and the founder's membership in one transaction, and
    /// wait until the admin grant the server completes it with reaches the
    /// replica.
    ///
    /// # Panics
    ///
    /// When the replica or the server refuses the founding, or the grant
    /// does not arrive.
    pub async fn found(&mut self) -> Founded {
        let organization = Founded {
            namespace: self.namespace,
            id: rosetta_uuid::Uuid::new_v4(),
        };
        let founder = self.user;
        self.device
            .client
            .write(move |connection| found(connection, organization, founder))
            .await
            .expect("the replica admits the founding");
        let settled = self.device.settled().await;
        assert!(
            settled.is_none(),
            "the server settles the founding {settled:?}"
        );
        until(&mut self.grants, |rows| {
            rows.contains(&(organization.namespace, organization.id))
                .then_some(())
        })
        .await;
        organization
    }

    /// Invite `email` to `organization` in the person's namespace and wait
    /// until the server applies it.
    ///
    /// # Panics
    ///
    /// When the replica or the server refuses the invitation.
    pub async fn invite(&mut self, organization: Founded, email: &str) -> Invited {
        let invited = Invited {
            organization_namespace: organization.namespace,
            organization: organization.id,
            namespace: self.namespace,
            id: rosetta_uuid::Uuid::new_v4(),
        };
        let (email, invited_by) = (email.to_owned(), self.user);
        self.device
            .client
            .write(move |connection| invited.issue(connection, &email, &invited_by))
            .await
            .expect("the replica admits the invitation");
        let settled = self.device.settled().await;
        assert!(
            settled.is_none(),
            "the server settles the invitation {settled:?}"
        );
        invited
    }

    /// Close the client.
    pub async fn close(self) {
        let Self {
            device,
            own,
            grants,
            ..
        } = self;
        drop((own, grants));
        device.close().await;
    }
}

/// An app as a replica holds it, its namespace and id.
type HeldApp = (rosetta_uuid::Uuid, rosetta_uuid::Uuid);

/// A list version as a replica holds it, its app's namespace and id and the
/// version.
type HeldVersion = (rosetta_uuid::Uuid, rosetta_uuid::Uuid, i64);

/// The apps the replica shows its caller.
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
struct Apps;

impl LiveSpec for Apps {
    const NAME: &'static str = "apps";
    type Row = HeldApp;
    type Handle = LiveQuery<HeldApp>;

    fn query<T>(&self) -> impl Watchable<T, HeldApp, Handle = LiveQuery<HeldApp>> + use<T>
    where
        T: Transport + MaybeSend + 'static,
        T::Error: core::fmt::Display,
    {
        apps::table
            .select((apps::namespace_id, apps::id))
            .order(apps::id)
    }
}

/// The list versions the replica shows its caller.
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
struct ListVersions;

impl LiveSpec for ListVersions {
    const NAME: &'static str = "app_list_versions";
    type Row = HeldVersion;
    type Handle = LiveQuery<HeldVersion>;

    fn query<T>(&self) -> impl Watchable<T, HeldVersion, Handle = LiveQuery<HeldVersion>> + use<T>
    where
        T: Transport + MaybeSend + 'static,
        T::Error: core::fmt::Display,
    {
        app_list_versions::table
            .select((
                app_list_versions::app_namespace_id,
                app_list_versions::app_id,
                app_list_versions::version,
            ))
            .order((app_list_versions::app_id, app_list_versions::version))
    }
}

/// A server serving core with its registry, alice signed in to it as the
/// admin of the organization she founded, and the app `bot-a` seeded in it,
/// which her replica holds.
pub struct RegistryServer {
    server: InvitationServer,
    admin: Organizer,
    app: crate::registry::RegistryApp,
    apps: LiveQuery<HeldApp>,
    versions: LiveQuery<HeldVersion>,
}

impl RegistryServer {
    /// Serve core with its registry on `fixture`, sign alice in, found her
    /// organization and seed the app in it, waiting until her replica holds
    /// the app.
    ///
    /// # Panics
    ///
    /// When a setup step fails or the app does not arrive.
    pub async fn start(fixture: &Fixture) -> Self {
        let server = InvitationServer::with_registry(fixture).await;
        let mut admin = server.organizer(server.sign_in("alice").await).await;
        let organization = admin.found().await;
        let app = crate::registry::RegistryApp {
            admin: admin.user(),
            namespace: admin.namespace(),
            organization: connetto_core::auth::NamespacedId {
                namespace_id: organization.namespace,
                id: organization.id,
            },
            app: connetto_core::auth::NamespacedId {
                namespace_id: admin.namespace(),
                id: rosetta_uuid::Uuid::new_v4(),
            },
        };
        app.seed_app(fixture.admin(), "bot-a").await;
        let mut apps = admin.device().follow(Apps, Lifetime::Element).await;
        let versions = admin.device().follow(ListVersions, Lifetime::Element).await;
        let pair = (app.app.namespace_id, app.app.id);
        until(&mut apps, |rows| rows.contains(&pair).then_some(())).await;
        Self {
            server,
            admin,
            app,
            apps,
            versions,
        }
    }

    /// The server.
    #[must_use]
    pub const fn server(&self) -> &InvitationServer {
        &self.server
    }

    /// The admin.
    #[must_use]
    pub const fn admin(&self) -> &Organizer {
        &self.admin
    }

    /// The admin, for awaiting how the server settles a write.
    pub const fn admin_mut(&mut self) -> &mut Organizer {
        &mut self.admin
    }

    /// The app, its organization and its admin.
    #[must_use]
    pub const fn app(&self) -> &crate::registry::RegistryApp {
        &self.app
    }

    /// Publish list version one, reading `organizations` and optionally
    /// `resources`, and wait until the admin's replica holds it.
    ///
    /// # Panics
    ///
    /// When the statements fail or the version does not arrive.
    pub async fn publish(&mut self, fixture: &Fixture) {
        self.app
            .publish(
                fixture.admin(),
                1,
                &[
                    ("organizations", "read", false),
                    ("resources", "read", true),
                ],
            )
            .await;
        let version = (self.app.app.namespace_id, self.app.app.id, 1);
        until(&mut self.versions, |rows| {
            rows.contains(&version).then_some(())
        })
        .await;
    }

    /// Mint a code valid for `valid_for` on the admin's replica, and how the
    /// server settled it, `None` when it applied it.
    ///
    /// # Panics
    ///
    /// When the replica refuses the code or nothing settles within the
    /// bound.
    pub async fn mint(&mut self, valid_for: Duration) -> (String, Option<MutationRejectReason>) {
        self.try_mint(valid_for)
            .await
            .expect("the replica admits the code")
    }

    /// Mint a code as [`Self::mint`] does, answering the replica's refusal.
    ///
    /// # Errors
    ///
    /// The replica's refusal of the code, which then never reaches the
    /// server.
    ///
    /// # Panics
    ///
    /// When `valid_for` overflows the clock or nothing settles within the
    /// bound.
    pub async fn try_mint(
        &mut self,
        valid_for: Duration,
    ) -> Result<(String, Option<MutationRejectReason>), ClientError> {
        let (creator, app) = (self.admin.user(), self.app.app);
        let code =
            connetto_client::bots::RegistrationCode::mint(valid_for).expect("the code mints");
        let display = code.as_str().to_owned();
        self.admin
            .device()
            .client()
            .write(move |connection| {
                connetto_client::bots::store_registration_code(connection, creator, app, &code)
            })
            .await?;
        let settled = self.admin.device_mut().settled().await;
        Ok((display, settled))
    }

    /// Close the admin's client and stop the server.
    ///
    /// # Panics
    ///
    /// When the server does not stop cleanly.
    pub async fn stop(self) {
        drop((self.apps, self.versions));
        self.admin.close().await;
        self.server.stop().await;
    }
}

/// Insert `organization`, its resource and `founder`'s active
/// membership on the replica behind `connection`.
fn found(
    connection: &mut diesel::SqliteConnection,
    organization: Founded,
    founder: rosetta_uuid::Uuid,
) -> diesel::QueryResult<()> {
    diesel::RunQueryDsl::execute(
        diesel::insert_into(organizations::table).values((
            organizations::namespace_id.eq(organization.namespace),
            organizations::id.eq(organization.id),
            organizations::created_by_id.eq(founder),
        )),
        connection,
    )?;
    diesel::RunQueryDsl::execute(
        diesel::insert_into(resources::table).values((
            resources::namespace_id.eq(organization.namespace),
            resources::id.eq(organization.id),
            resources::kind.eq(ResourceKind::Organization),
            resources::organization_namespace_id.eq(organization.namespace),
            resources::organization_id.eq(organization.id),
        )),
        connection,
    )?;
    diesel::RunQueryDsl::execute(
        diesel::insert_into(memberships::table).values((
            memberships::organization_namespace_id.eq(organization.namespace),
            memberships::organization_id.eq(organization.id),
            memberships::user_id.eq(founder),
            memberships::state.eq(MembershipState::Active),
        )),
        connection,
    )
    .map(drop)
}
