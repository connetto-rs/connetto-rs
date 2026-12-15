//! connetto-schema's core and connetto layer, which every fixture cluster
//! holds before a fixture adds its own tables.

use std::path::Path;

use diesel::QueryDsl as _;
use diesel_async::pooled_connection::bb8::Pool;
use diesel_async::{AsyncPgConnection, RunQueryDsl as _, SimpleAsyncConnection as _};

use crate::pg_roles;

/// A file of the locked connetto-schema checkout.
fn read(path: &Path) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("reading connetto-schema's {}: {err}", path.display()))
}

/// Core and layer in `tests/run.sh`'s order, the cluster roles, the core
/// slices, the layer roles and the layer slices, leaving out the `CREATE
/// ROLE` of every role `held` names, since roles outlive a cluster's
/// databases.
///
/// # Panics
/// Panics when the embedded core or layer schema is unavailable.
#[must_use]
pub fn sql(held: &[String]) -> String {
    let roles = |document: String| {
        document
            .lines()
            .filter(|line| {
                line.strip_prefix("CREATE ROLE ")
                    .and_then(|rest| rest.split([' ', ';']).next())
                    .is_none_or(|name| !held.iter().any(|role| role == name))
            })
            .fold(String::with_capacity(document.len()), |mut out, line| {
                out.push_str(line);
                out.push('\n');
                out
            })
    };
    let mut sql = roles(connetto_schema_source::bootstrap().expect("connetto-schema's roles"));
    sql.push_str(&connetto_schema_source::slices().expect("connetto-schema's core slices"));
    sql.push('\n');
    sql.push_str(&roles(
        connetto_schema_source::layer_bootstrap().expect("connetto-schema's layer roles"),
    ));
    sql.push_str(&connetto_schema_source::layer_slices().expect("connetto-schema's layer slices"));
    sql
}

/// Apply [`sql`] to the database `pool` reaches unless it holds the layer
/// already, as a superuser.
///
/// # Panics
///
/// When the database cannot be read or a statement fails, both setup
/// failures.
pub async fn provision(pool: &Pool<AsyncPgConnection>) {
    let mut conn = pool.get().await.expect("admin connection");
    let present = diesel::select(diesel::dsl::sql::<diesel::sql_types::Bool>(
        "to_regclass('public.connetto_writers') IS NOT NULL",
    ))
    .get_result::<bool>(&mut *conn)
    .await
    .expect("look for the connetto layer");
    if present {
        return;
    }
    let held = pg_roles::table
        .select(pg_roles::rolname)
        .load::<String>(&mut *conn)
        .await
        .expect("read the cluster's roles");
    conn.batch_execute(&sql(&held))
        .await
        .unwrap_or_else(|err| panic!("applying connetto-schema's core and layer: {err}"));
}

/// SQL inserting core's `users` row for `user`, owning `namespace`, as the
/// identity service writes it at sign-in. Core's trigger creates the
/// namespace.
#[must_use]
pub fn user(user: &str, namespace: &str) -> String {
    format!("INSERT INTO public.users (id, owned_namespace_id) VALUES ('{user}', '{namespace}')")
}

/// A core organization a fixture seeds as the superuser, created in its
/// founder's namespace with its teams beside it. Core's triggers complete
/// every row the way its own flows would.
#[derive(Debug, Clone, Copy)]
pub struct Organization<'a> {
    /// The namespace the organization and its teams are created in.
    pub namespace: &'a str,
    /// The organization's id within [`Self::namespace`].
    pub id: &'a str,
}

impl Organization<'_> {
    /// SQL founding the organization by `founder`, an existing user owning
    /// [`Self::namespace`]: the organization, its resource and the founder's
    /// active membership, which core completes with the founding admin
    /// grant. One batch, since core checks the admin at commit.
    #[must_use]
    pub fn founded_by(&self, founder: &str) -> String {
        let Self { namespace, id } = self;
        format!(
            "INSERT INTO public.organizations (namespace_id, id, created_by_id) \
             VALUES ('{namespace}', '{id}', '{founder}'); \
             INSERT INTO public.resources (namespace_id, id, kind, organization_namespace_id, organization_id) \
             VALUES ('{namespace}', '{id}', 'organization', '{namespace}', '{id}'); \
             INSERT INTO public.memberships (organization_namespace_id, organization_id, user_id, state) \
             VALUES ('{namespace}', '{id}', '{founder}', 'active')"
        )
    }

    /// SQL making `user`, an existing user, an active member.
    #[must_use]
    pub fn member(&self, user: &str) -> String {
        let Self { namespace, id } = self;
        format!(
            "INSERT INTO public.memberships (organization_namespace_id, organization_id, user_id, state) \
             VALUES ('{namespace}', '{id}', '{user}', 'active')"
        )
    }

    /// SQL creating the top-level team `team` in [`Self::namespace`].
    #[must_use]
    pub fn team(&self, team: &str) -> String {
        let Self { namespace, id } = self;
        format!(
            "INSERT INTO public.teams (namespace_id, id, organization_namespace_id, organization_id) \
             VALUES ('{namespace}', '{team}', '{namespace}', '{id}')"
        )
    }

    /// SQL adding `user`, a member, to `team` with the `member` team role.
    #[must_use]
    pub fn team_member(&self, team: &str, user: &str) -> String {
        let Self { namespace, id } = self;
        format!(
            "INSERT INTO public.team_members \
             (team_namespace_id, team_id, organization_namespace_id, organization_id, user_id, team_role) \
             VALUES ('{namespace}', '{team}', '{namespace}', '{id}', '{user}', 'member')"
        )
    }
}

/// `privileged/install.sql` for the publication `publication` and the schema
/// major `major`, its `psql` variables substituted, run in one transaction.
///
/// # Panics
///
/// When the file holds `psql` syntax beyond its two variables and
/// `ON_ERROR_STOP`, which the substitution would pass on unread.
#[must_use]
pub fn install(publication: &str, major: u32) -> String {
    let text = read(&connetto_schema_source::root().join("layers/connetto/privileged/install.sql"));
    let mut sql = String::with_capacity(text.len() + 16);
    sql.push_str("BEGIN;\n");
    for line in text.lines() {
        if line.starts_with('\\') {
            assert_eq!(
                line, "\\set ON_ERROR_STOP 1",
                "install.sql holds a psql command the harness does not run"
            );
            continue;
        }
        sql.push_str(
            &line
                .replace(":\"publication\"", &format!("\"{publication}\""))
                .replace(":'major'", &format!("'{major}'")),
        );
        sql.push('\n');
    }
    assert!(
        !sql.contains(":\"") && !sql.contains(":'"),
        "install.sql holds a psql variable the harness does not substitute"
    );
    sql.push_str("COMMIT;\n");
    sql
}
