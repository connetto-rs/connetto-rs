//! connetto-schema's recipe fixture, an application whose recipes are forked,
//! submitted, accepted and published. The server serves the core's tables
//! beside it, no replica holding a recipe.

use connetto_core::messages::ResourceKey;
use connetto_schema::users;
use connetto_server::builder::ServerBuilder;
use diesel::{ExpressionMethods as _, QueryDsl as _};
use diesel_async::{
    AsyncConnection as _, AsyncPgConnection, RunQueryDsl as _, SimpleAsyncConnection as _,
};

use crate::Fixture;
use crate::invitations::{InvitationServer, Login};

/// The fixture's tables and the two documents connetto-schema generates for them.
const SCHEMA: &str = concat!(
    include_str!(concat!(env!("OUT_DIR"), "/recipes.sql")),
    "\n",
    include_str!(concat!(env!("OUT_DIR"), "/recipes_generated.sql")),
    "\n",
    include_str!(concat!(
        env!("OUT_DIR"),
        "/recipes_generated_server_only.sql"
    )),
);

/// The functions connetto-schema's own tests seed the core with.
const SEED_FUNCTIONS: &str = include_str!(concat!(env!("OUT_DIR"), "/schema_test_functions.sql"));

/// The table of the recipes, the root every request names.
pub const ROOT_TABLE: &str = "recipes";

/// A server over the recipe fixture and the people signed in to it.
pub struct RecipeServer {
    /// The running server.
    pub server: InvitationServer,
    /// The organization's admin, who wrote the live recipe.
    pub admin: Login,
    /// A member who reads the live recipe.
    pub author: Login,
    /// A member who writes the live recipe.
    pub recipient: Login,
    /// A member who reads no recipe.
    pub stranger: Login,
    /// The organization everyone belongs to.
    pub organization: ResourceKey,
    /// The live recipe, named `soup`, with one step.
    pub soup: ResourceKey,
}

impl RecipeServer {
    /// Apply the recipe fixture to `fixture`, start a server over
    /// the builder `configure` returns, and seed the organization and its live recipe.
    ///
    /// # Panics
    ///
    /// When provisioning, signing in or seeding fails, all setup failures.
    pub async fn start(
        fixture: &Fixture,
        configure: impl FnOnce(ServerBuilder) -> ServerBuilder,
    ) -> Self {
        crate::standard_schema::provision(fixture.admin()).await;
        fixture.exec(SCHEMA).await;
        let server = InvitationServer::start_with(fixture, configure).await;
        let admin = server.sign_in("a").await;
        let author = server.sign_in("b").await;
        let recipient = server.sign_in("c").await;
        let stranger = server.sign_in("d").await;
        // The seeding functions are temporary and bind the session, so they
        // get a connection of their own.
        let mut connection = AsyncPgConnection::establish(fixture.admin_url())
            .await
            .expect("admin connection");
        let soup = ResourceKey {
            namespace_id: users::table
                .filter(users::id.eq(admin.user_id))
                .select(users::owned_namespace_id)
                .get_result(&mut connection)
                .await
                .expect("the admin owns a namespace"),
            id: rosetta_uuid::Uuid::new_v4(),
        };
        let organization = ResourceKey {
            namespace_id: soup.namespace_id,
            id: rosetta_uuid::Uuid::new_v4(),
        };
        connection
            .batch_execute(SEED_FUNCTIONS)
            .await
            .expect("create the seeding functions");
        connection
            .batch_execute(&seed(
                &soup,
                &organization.id,
                &admin,
                &author,
                &recipient,
                &stranger,
            ))
            .await
            .expect("seed the live recipe");
        Self {
            server,
            admin,
            author,
            recipient,
            stranger,
            organization,
            soup,
        }
    }
}

/// SQL founding the organization as `admin` and writing `soup` in it, in one
/// batch since core checks the organization at commit.
fn seed(
    soup: &ResourceKey,
    organization: &rosetta_uuid::Uuid,
    admin: &Login,
    author: &Login,
    recipient: &Login,
    stranger: &Login,
) -> String {
    let ResourceKey {
        namespace_id: namespace,
        id: soup,
    } = soup;
    let project = rosetta_uuid::Uuid::new_v4();
    let step = rosetta_uuid::Uuid::new_v4();
    let (admin, author, recipient, stranger) = (
        admin.user_id,
        author.user_id,
        recipient.user_id,
        stranger.user_id,
    );
    format!(
        "SELECT pg_temp.act('{admin}'); \
         SELECT pg_temp.found_organization('{namespace}', '{organization}'); \
         SELECT pg_temp.add_member('{namespace}', '{organization}', member) \
           FROM unnest(ARRAY['{author}', '{recipient}', '{stranger}']::uuid[]) member; \
         INSERT INTO resources (namespace_id, id, kind, organization_namespace_id, organization_id, \
           parent_namespace_id, parent_id, parent_kind, created_by_id) VALUES \
           ('{namespace}', '{project}', 'project', '{namespace}', '{organization}', \
            '{namespace}', '{organization}', 'organization', NULL), \
           ('{namespace}', '{soup}', 'ownable', '{namespace}', '{organization}', \
            '{namespace}', '{project}', 'project', '{admin}'); \
         INSERT INTO user_grants (resource_namespace_id, resource_id, resource_kind, \
           organization_namespace_id, organization_id, user_id, role) VALUES \
           ('{namespace}', '{soup}', 'ownable', '{namespace}', '{organization}', '{author}', 'reader'), \
           ('{namespace}', '{soup}', 'ownable', '{namespace}', '{organization}', '{recipient}', 'writer'); \
         INSERT INTO recipes (namespace_id, id, organization_namespace_id, organization_id, \
           live_namespace_id, live_id, project_namespace_id, project_id, name) VALUES \
           ('{namespace}', '{soup}', '{namespace}', '{organization}', \
            '{namespace}', '{soup}', '{namespace}', '{project}', 'soup'); \
         INSERT INTO recipe_steps (recipe_namespace_id, recipe_id, namespace_id, id, \
           organization_namespace_id, organization_id, instruction) VALUES \
           ('{namespace}', '{soup}', '{namespace}', '{step}', '{namespace}', '{organization}', 'boil');"
    )
}
