//! Core's bot registry as a fixture seeds and reads it as the superuser: an
//! organization its admin founded, an app in it, and the codes, list
//! versions, installations and account events of that app.

use connetto_core::auth::NamespacedId;
use diesel::sql_types::{BigInt, Bool, Bytea, Nullable, Text};
use diesel_async::pooled_connection::bb8::Pool;
use diesel_async::{AsyncPgConnection, RunQueryDsl as _, SimpleAsyncConnection as _};

use crate::ids;
use crate::standard_schema::{Organization, user};

/// One app of one organization, every id derived from a label so two apps
/// of one test never collide.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistryApp {
    /// The organization's founder and admin, who issues the codes.
    pub admin: rosetta_uuid::Uuid,
    /// The namespace the admin owns, holding the organization and the app.
    pub namespace: rosetta_uuid::Uuid,
    /// The organization.
    pub organization: NamespacedId,
    /// The app.
    pub app: NamespacedId,
}

/// One stored list entry, its table, verb and whether it is optional.
pub type StoredEntry = (String, String, bool);

#[derive(diesel::QueryableByName)]
struct Entry {
    #[diesel(sql_type = Text)]
    table_name: String,
    #[diesel(sql_type = Text)]
    verb: String,
    #[diesel(sql_type = Bool)]
    optional: bool,
}

#[derive(diesel::QueryableByName)]
struct Count {
    #[diesel(sql_type = BigInt)]
    count: i64,
}

#[derive(diesel::QueryableByName)]
struct Key {
    #[diesel(sql_type = Nullable<Bytea>)]
    public_key: Option<Vec<u8>>,
}

#[derive(diesel::QueryableByName)]
struct Version {
    #[diesel(sql_type = BigInt)]
    version: i64,
}

#[derive(diesel::QueryableByName)]
struct Operation {
    #[diesel(sql_type = Text)]
    operation: String,
}

#[derive(diesel::QueryableByName)]
struct Owned {
    #[diesel(sql_type = rosetta_uuid::sql_types::Uuid)]
    owned_namespace_id: rosetta_uuid::Uuid,
}

#[derive(diesel::QueryableByName)]
struct Installed {
    #[diesel(sql_type = rosetta_uuid::sql_types::Uuid)]
    id: rosetta_uuid::Uuid,
}

#[derive(diesel::QueryableByName)]
struct Accepted {
    #[diesel(sql_type = Text)]
    table_name: String,
}

/// Run `sql`, one statement or several, on the database `pool` reaches.
///
/// # Panics
///
/// When the batch fails, a setup failure.
async fn batch(pool: &Pool<AsyncPgConnection>, sql: &str) {
    let mut conn = pool.get().await.expect("admin connection");
    conn.batch_execute(sql)
        .await
        .unwrap_or_else(|err| panic!("statement failed ({sql}): {err}"));
}

/// The rows `sql` answers.
///
/// # Panics
///
/// When the query fails.
async fn rows<T>(pool: &Pool<AsyncPgConnection>, sql: &str) -> Vec<T>
where
    T: diesel::QueryableByName<diesel::pg::Pg> + Send + 'static,
{
    let mut conn = pool.get().await.expect("admin connection");
    diesel::sql_query(sql)
        .load(&mut *conn)
        .await
        .unwrap_or_else(|err| panic!("query failed ({sql}): {err}"))
}

impl RegistryApp {
    /// The app the label `label` names, not yet seeded.
    #[must_use]
    pub fn named(label: &str) -> Self {
        let namespace = ids::user(&format!("{label}:namespace"));
        Self {
            admin: ids::user(&format!("{label}:admin")),
            namespace,
            organization: NamespacedId {
                namespace_id: namespace,
                id: ids::user(&format!("{label}:organization")),
            },
            app: NamespacedId {
                namespace_id: namespace,
                id: ids::user(&format!("{label}:app")),
            },
        }
    }

    /// The app the label `label` names in an organization `admin`, an
    /// existing user, founds in the namespace it owns, not yet seeded.
    ///
    /// # Panics
    ///
    /// When the query fails or `admin` is no user.
    pub async fn for_user(
        pool: &Pool<AsyncPgConnection>,
        admin: rosetta_uuid::Uuid,
        label: &str,
    ) -> Self {
        let namespace = rows::<Owned>(
            pool,
            &format!("SELECT owned_namespace_id FROM public.users WHERE id = '{admin}'"),
        )
        .await
        .pop()
        .expect("the admin is a user")
        .owned_namespace_id;
        Self {
            admin,
            namespace,
            organization: NamespacedId {
                namespace_id: namespace,
                id: ids::user(&format!("{label}:organization")),
            },
            app: NamespacedId {
                namespace_id: namespace,
                id: ids::user(&format!("{label}:app")),
            },
        }
    }

    /// Seed the admin, the organization it founded and the app `name`, with
    /// no key and no list yet.
    ///
    /// # Panics
    ///
    /// When a statement fails.
    pub async fn seed(&self, pool: &Pool<AsyncPgConnection>, name: &str) {
        batch(
            pool,
            &format!(
                "{admin}; {founding}",
                admin = user(&self.admin.to_string(), &self.namespace.to_string()),
                founding = self.founding(name),
            ),
        )
        .await;
    }

    /// Seed the organization the admin, an existing user, founds and the
    /// app `name` in it, with no key and no list yet.
    ///
    /// # Panics
    ///
    /// When a statement fails.
    pub async fn found(&self, pool: &Pool<AsyncPgConnection>, name: &str) {
        batch(pool, &self.founding(name)).await;
    }

    /// Make `member`, an existing user, an active member of the
    /// organization, holding no admin grant.
    ///
    /// # Panics
    ///
    /// When the statement fails.
    pub async fn admit(&self, pool: &Pool<AsyncPgConnection>, member: rosetta_uuid::Uuid) {
        let sql = self.with_organization(|organization| organization.member(&member.to_string()));
        batch(pool, &sql).await;
    }

    /// The statements founding the organization and inserting the app
    /// `name`, one batch since core checks the founding admin at commit.
    fn founding(&self, name: &str) -> String {
        format!(
            "{organization}; {app}",
            organization = self
                .with_organization(|organization| organization.founded_by(&self.admin.to_string())),
            app = self.app_insert(name),
        )
    }

    /// What `statement` answers for the organization as [`Organization`]
    /// writes its statements.
    fn with_organization(&self, statement: impl FnOnce(Organization<'_>) -> String) -> String {
        let (namespace, id) = (
            self.organization.namespace_id.to_string(),
            self.organization.id.to_string(),
        );
        statement(Organization {
            namespace: &namespace,
            id: &id,
        })
    }

    /// Seed the app `name` alone, in an organization that stands already.
    ///
    /// # Panics
    ///
    /// When the statement fails.
    pub async fn seed_app(&self, pool: &Pool<AsyncPgConnection>, name: &str) {
        batch(pool, &self.app_insert(name)).await;
    }

    /// The statement inserting the app `name`.
    fn app_insert(&self, name: &str) -> String {
        format!(
            "INSERT INTO public.apps (namespace_id, id, organization_namespace_id, organization_id, name) \
             VALUES ('{}', '{}', '{}', '{}', '{name}')",
            self.app.namespace_id,
            self.app.id,
            self.organization.namespace_id,
            self.organization.id,
        )
    }

    /// Publish list `version` of the app with `entries`, each a table, a verb
    /// and whether it is optional, as a redemption stores one.
    ///
    /// # Panics
    ///
    /// When a statement fails.
    pub async fn publish(
        &self,
        pool: &Pool<AsyncPgConnection>,
        version: i64,
        entries: &[(&str, &str, bool)],
    ) {
        let key = format!(
            "'{}', '{}', '{}', '{}', {version}",
            self.app.namespace_id,
            self.app.id,
            self.organization.namespace_id,
            self.organization.id,
        );
        let rows = entries
            .iter()
            .map(|(table, verb, optional)| {
                format!(
                    "; INSERT INTO public.app_list_entries \
                     (app_namespace_id, app_id, organization_namespace_id, organization_id, version, table_name, verb, optional) \
                     VALUES ({key}, '{table}', '{verb}', {optional})"
                )
            })
            .collect::<Vec<_>>()
            .concat();
        let sql = format!(
            "INSERT INTO public.app_list_versions \
             (app_namespace_id, app_id, organization_namespace_id, organization_id, version) VALUES ({key}){rows}"
        );
        batch(pool, &sql).await;
    }

    /// Issue `code` for the app as the admin, expiring `expires_in_secs`
    /// after the database clock, its `code_hash` the SHA-256 of the code's
    /// canonical form. A past expiry is written with core's triggers off,
    /// since core refuses one.
    ///
    /// # Panics
    ///
    /// When a statement fails, including core refusing a second live code
    /// for the app.
    pub async fn code(&self, pool: &Pool<AsyncPgConnection>, code: &str, expires_in_secs: i64) {
        let insert = self.code_insert(code, expires_in_secs);
        let sql = if expires_in_secs < 0 {
            format!("BEGIN; SET LOCAL session_replication_role = replica; {insert}; COMMIT")
        } else {
            insert
        };
        batch(pool, &sql).await;
    }

    /// Issue `code` as [`Self::code`] does, answering core's refusal.
    ///
    /// # Errors
    ///
    /// Core's refusal of the code.
    ///
    /// # Panics
    ///
    /// When `pool` hands out no connection.
    pub async fn try_code(
        &self,
        pool: &Pool<AsyncPgConnection>,
        code: &str,
    ) -> Result<(), diesel::result::Error> {
        let mut conn = pool.get().await.expect("admin connection");
        conn.batch_execute(&self.code_insert(code, 1800)).await
    }

    /// The statement issuing `code`.
    fn code_insert(&self, code: &str, expires_in_secs: i64) -> String {
        format!(
            "INSERT INTO public.app_registration_codes \
             (namespace_id, id, app_namespace_id, app_id, organization_namespace_id, organization_id, \
             code_hash, created_by_id, expires_at) \
             VALUES ('{namespace}', gen_random_uuid(), '{namespace}', '{app}', '{namespace}', '{organization}', \
             sha256(convert_to('{canonical}', 'UTF8')), '{admin}', \
             now() + make_interval(secs => {expires_in_secs}))",
            namespace = self.namespace,
            app = self.app.id,
            organization = self.organization.id,
            canonical = connetto_core::bots::canonical_code(code),
            admin = self.admin,
        )
    }

    /// How many codes the app holds.
    ///
    /// # Panics
    ///
    /// When the query fails.
    pub async fn codes(&self, pool: &Pool<AsyncPgConnection>) -> i64 {
        rows::<Count>(
            pool,
            &format!(
                "SELECT count(*) AS count FROM public.app_registration_codes \
                 WHERE app_namespace_id = '{}' AND app_id = '{}'",
                self.app.namespace_id, self.app.id
            ),
        )
        .await[0]
            .count
    }

    /// The app's key, `None` before its first registration.
    ///
    /// # Panics
    ///
    /// When the query fails or the app is gone.
    pub async fn public_key(&self, pool: &Pool<AsyncPgConnection>) -> Option<Vec<u8>> {
        rows::<Key>(
            pool,
            &format!(
                "SELECT public_key FROM public.apps WHERE namespace_id = '{}' AND id = '{}'",
                self.app.namespace_id, self.app.id
            ),
        )
        .await
        .pop()
        .expect("the app row")
        .public_key
    }

    /// The app's published list versions, ascending.
    ///
    /// # Panics
    ///
    /// When the query fails.
    pub async fn versions(&self, pool: &Pool<AsyncPgConnection>) -> Vec<i64> {
        rows::<Version>(
            pool,
            &format!(
                "SELECT version FROM public.app_list_versions \
                 WHERE app_namespace_id = '{}' AND app_id = '{}' ORDER BY version",
                self.app.namespace_id, self.app.id
            ),
        )
        .await
        .into_iter()
        .map(|row| row.version)
        .collect()
    }

    /// The entries of list `version`, by table and verb.
    ///
    /// # Panics
    ///
    /// When the query fails.
    pub async fn list(&self, pool: &Pool<AsyncPgConnection>, version: i64) -> Vec<StoredEntry> {
        rows::<Entry>(
            pool,
            &format!(
                "SELECT table_name, verb::TEXT AS verb, optional FROM public.app_list_entries \
                 WHERE app_namespace_id = '{}' AND app_id = '{}' AND version = {version} \
                 ORDER BY table_name, verb::TEXT",
                self.app.namespace_id, self.app.id
            ),
        )
        .await
        .into_iter()
        .map(|row| (row.table_name, row.verb, row.optional))
        .collect()
    }

    /// The account events recorded about the app, oldest first.
    ///
    /// # Panics
    ///
    /// When the query fails.
    pub async fn events(&self, pool: &Pool<AsyncPgConnection>) -> Vec<String> {
        rows::<Operation>(
            pool,
            &format!(
                "SELECT operation::TEXT AS operation FROM public.account_events \
                 WHERE app_namespace_id = '{}' AND app_id = '{}' ORDER BY id",
                self.app.namespace_id, self.app.id
            ),
        )
        .await
        .into_iter()
        .map(|row| row.operation)
        .collect()
    }

    /// Block the app indefinitely.
    ///
    /// # Panics
    ///
    /// When the statement fails.
    pub async fn block(&self, pool: &Pool<AsyncPgConnection>) {
        batch(
            pool,
            &format!(
                "INSERT INTO public.app_blocks (app_namespace_id, app_id) VALUES ('{}', '{}')",
                self.app.namespace_id, self.app.id
            ),
        )
        .await;
    }

    /// Block the admin in the organization, which then issues no code core
    /// redeems.
    ///
    /// # Panics
    ///
    /// When the statement fails.
    pub async fn block_admin(&self, pool: &Pool<AsyncPgConnection>) {
        batch(
            pool,
            &format!(
                "INSERT INTO public.user_blocks (organization_namespace_id, organization_id, user_id) \
                 VALUES ('{}', '{}', '{}')",
                self.organization.namespace_id, self.organization.id, self.admin
            ),
        )
        .await;
    }

    /// Delete the app, which cascades to its codes.
    ///
    /// # Panics
    ///
    /// When the statement fails.
    pub async fn delete(&self, pool: &Pool<AsyncPgConnection>) {
        batch(
            pool,
            &format!(
                "DELETE FROM public.apps WHERE namespace_id = '{}' AND id = '{}'",
                self.app.namespace_id, self.app.id
            ),
        )
        .await;
    }

    /// The ids of the app's installations, ascending.
    ///
    /// # Panics
    ///
    /// When the query fails.
    pub async fn installations(&self, pool: &Pool<AsyncPgConnection>) -> Vec<rosetta_uuid::Uuid> {
        rows::<Installed>(
            pool,
            &format!(
                "SELECT id FROM public.app_installations \
                 WHERE app_namespace_id = '{}' AND app_id = '{}' ORDER BY id",
                self.app.namespace_id, self.app.id
            ),
        )
        .await
        .into_iter()
        .map(|row| row.id)
        .collect()
    }

    /// The optional tables `installation` accepted, ascending.
    ///
    /// # Panics
    ///
    /// When the query fails.
    pub async fn optional_tables(
        &self,
        pool: &Pool<AsyncPgConnection>,
        installation: NamespacedId,
    ) -> Vec<String> {
        rows::<Accepted>(
            pool,
            &format!(
                "SELECT table_name FROM public.installation_optional_tables \
                 WHERE installation_namespace_id = '{}' AND installation_id = '{}' ORDER BY table_name",
                installation.namespace_id, installation.id
            ),
        )
        .await
        .into_iter()
        .map(|row| row.table_name)
        .collect()
    }

    /// Install the app in its organization as `installation`, in the
    /// admin's namespace, accepting list `accepted_version` and the
    /// optional tables `optional`.
    ///
    /// # Panics
    ///
    /// When a statement fails.
    pub async fn install(
        &self,
        pool: &Pool<AsyncPgConnection>,
        installation: rosetta_uuid::Uuid,
        accepted_version: i64,
        optional: &[&str],
    ) -> NamespacedId {
        let accepted = optional
            .iter()
            .map(|table| {
                format!(
                    "; INSERT INTO public.installation_optional_tables \
                     (installation_namespace_id, installation_id, organization_namespace_id, organization_id, table_name) \
                     VALUES ('{namespace}', '{installation}', '{namespace}', '{organization}', '{table}')",
                    namespace = self.namespace,
                    organization = self.organization.id,
                )
            })
            .collect::<Vec<_>>()
            .concat();
        let sql = format!(
            "INSERT INTO public.app_installations \
             (namespace_id, id, app_namespace_id, app_id, organization_namespace_id, organization_id, accepted_version) \
             VALUES ('{namespace}', '{installation}', '{namespace}', '{app}', '{namespace}', '{organization}', \
             {accepted_version}){accepted}",
            namespace = self.namespace,
            app = self.app.id,
            organization = self.organization.id,
        );
        batch(pool, &sql).await;
        NamespacedId {
            namespace_id: self.namespace,
            id: installation,
        }
    }
}
