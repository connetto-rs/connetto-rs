//! connetto-schema's core and connetto layer, which every fixture cluster
//! holds before a fixture adds its own tables.

use diesel::QueryDsl as _;
use diesel_async::pooled_connection::bb8::Pool;
use diesel_async::{AsyncPgConnection, RunQueryDsl as _, SimpleAsyncConnection as _};

use crate::pg_roles;

/// A document of the locked connetto-schema checkout, as the build script
/// embedded it.
macro_rules! document {
    ($name:literal) => {
        include_str!(concat!(env!("OUT_DIR"), "/", $name))
    };
}

/// Core and layer in `tests/run.sh`'s order, the cluster roles, the core
/// slices, the layer roles and the layer slices, leaving out the `CREATE
/// ROLE` of every role `held` names, since roles outlive a cluster's
/// databases.
#[must_use]
pub fn sql(held: &[String]) -> String {
    let roles = |document: &str| {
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
    let mut sql = roles(document!("core_roles.sql"));
    sql.push_str(document!("core_slices.sql"));
    sql.push('\n');
    sql.push_str(&roles(document!("layer_roles.sql")));
    sql.push_str(document!("layer_slices.sql"));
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

    /// SQL creating the project at `team`'s own key, which the team writes
    /// its photos into.
    #[must_use]
    pub fn team_project(&self, team: &str) -> String {
        let Self { namespace, id } = self;
        format!(
            "INSERT INTO public.resources (namespace_id, id, kind, organization_namespace_id, organization_id, \
             parent_namespace_id, parent_id, parent_kind) \
             VALUES ('{namespace}', '{team}', 'project', '{namespace}', '{id}', '{namespace}', '{id}', 'organization'); \
             INSERT INTO public.grants (resource_namespace_id, resource_id, resource_kind, organization_namespace_id, \
             organization_id, grantee_namespace_id, grantee_id, grantee_kind, role) \
             VALUES ('{namespace}', '{team}', 'project', '{namespace}', '{id}', '{namespace}', '{team}', 'team', 'writer')"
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

/// Run `privileged/install.sql` for the publication `publication` and the
/// schema major `major` in one transaction, as a superuser.
///
/// # Panics
///
/// When a statement fails or the script holds `psql` syntax this runner does
/// not run.
pub async fn install(pool: &Pool<AsyncPgConnection>, publication: &str, major: u32) {
    run_script(
        pool,
        "install.sql",
        &[("publication", publication), ("major", &major.to_string())],
    )
    .await;
}

/// Run `privileged/add-major.sql`, creating the partitions of schema major
/// `major`, in one transaction, as a superuser.
///
/// # Panics
///
/// When a statement fails.
pub async fn add_major(pool: &Pool<AsyncPgConnection>, major: u32) {
    run_script(pool, "add-major.sql", &[("major", &major.to_string())]).await;
}

/// Run `privileged/drop-major.sql`, dropping the partitions of schema major
/// `major` it finds, in one transaction, as a superuser.
///
/// # Panics
///
/// When a statement fails.
pub async fn drop_major(pool: &Pool<AsyncPgConnection>, major: u32) {
    run_script(pool, "drop-major.sql", &[("major", &major.to_string())]).await;
}

/// The embedded privileged script at `path`, relative to `privileged/`.
fn privileged(path: &str) -> &'static str {
    match path {
        "install.sql" => document!("privileged/install.sql"),
        "add-major.sql" => document!("privileged/add-major.sql"),
        "drop-major.sql" => document!("privileged/drop-major.sql"),
        other => panic!("privileged/{other} is not embedded"),
    }
}

/// The lines of the privileged script `path`, each `\ir` replaced by the
/// lines of the script it names relative to the including script.
fn expanded(path: &str, lines: &mut Vec<&'static str>) {
    let directory = std::path::Path::new(path)
        .parent()
        .unwrap_or_else(|| std::path::Path::new(""));
    for line in privileged(path).lines() {
        if let Some(included) = line.strip_prefix("\\ir ") {
            let included = directory.join(included.trim());
            expanded(
                included
                    .to_str()
                    .unwrap_or_else(|| panic!("include {} is no UTF-8 path", included.display())),
                lines,
            );
        } else {
            lines.push(line);
        }
    }
}

/// Whether `value` is a `psql` boolean that reads true.
fn psql_true(value: &str) -> bool {
    let value = value.trim().to_ascii_lowercase();
    match value.as_str() {
        "t" | "true" | "y" | "yes" | "on" | "1" => true,
        "f" | "false" | "n" | "no" | "off" | "0" => false,
        other => panic!("{other} is no psql boolean"),
    }
}

/// `text` with each `:name`, `:'name'` and `:"name"` of a set variable
/// substituted as `psql` does outside quoted strings.
fn interpolated(text: &str, variables: &std::collections::BTreeMap<String, String>) -> String {
    let characters: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut quoted = false;
    let mut index = 0;
    while index < characters.len() {
        let character = characters[index];
        if character == '\'' {
            quoted = !quoted;
        }
        let colon = character == ':'
            && !quoted
            && characters.get(index + 1) != Some(&':')
            && (index == 0 || characters[index - 1] != ':');
        if colon {
            let quote = characters
                .get(index + 1)
                .copied()
                .filter(|next| *next == '\'' || *next == '"');
            let start = index + 1 + usize::from(quote.is_some());
            let mut end = start;
            while characters
                .get(end)
                .is_some_and(|next| next.is_ascii_alphanumeric() || *next == '_')
            {
                end += 1;
            }
            let name: String = characters[start..end].iter().collect();
            let closed = quote.is_none_or(|quote| characters.get(end) == Some(&quote));
            if end > start && closed {
                if let Some(value) = variables.get(&name) {
                    match quote {
                        Some('\'') => {
                            out.push('\'');
                            out.push_str(&value.replace('\'', "''"));
                            out.push('\'');
                        }
                        Some(_) => {
                            out.push('"');
                            out.push_str(&value.replace('"', "\"\""));
                            out.push('"');
                        }
                        None => out.push_str(value),
                    }
                    index = end + usize::from(quote.is_some());
                    continue;
                }
                assert!(
                    quote.is_none(),
                    "the script reads the unset psql variable {name}"
                );
            }
        }
        out.push(character);
        index += 1;
    }
    out
}

/// Run the privileged script `path` in one transaction with `variables` set,
/// following `\ir`, `\set`, `\gset`, `\if`, `\elif`, `\else` and `\endif` as
/// `psql` does.
///
/// # Panics
///
/// When a statement fails or the script holds another `psql` command.
async fn run_script(pool: &Pool<AsyncPgConnection>, path: &str, variables: &[(&str, &str)]) {
    let mut lines = Vec::new();
    expanded(path, &mut lines);
    let mut variables: std::collections::BTreeMap<String, String> = variables
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    let mut conn = pool.get().await.expect("admin connection");
    conn.batch_execute("BEGIN").await.expect("begin the script");
    // Each open `\if` as whether its branch runs and whether one already ran.
    let mut branches: Vec<(bool, bool)> = Vec::new();
    let mut pending = String::new();
    for line in lines {
        let active = branches.iter().all(|(running, _)| *running);
        let Some(command) = line.strip_prefix('\\') else {
            if !active {
                continue;
            }
            if let Some(query) = line.strip_suffix(" \\gset") {
                assert!(
                    pending.trim().is_empty(),
                    "privileged/{path} sets variables from a query spanning lines"
                );
                // The scripts read one boolean, `SELECT <expression> AS <variable>`.
                let (expression, variable) = query
                    .strip_prefix("SELECT ")
                    .and_then(|selected| selected.rsplit_once(" AS "))
                    .unwrap_or_else(|| panic!("privileged/{path} sets variables from {query}"));
                let value = diesel::select(diesel::dsl::sql::<diesel::sql_types::Bool>(
                    &interpolated(expression, &variables),
                ))
                .get_result::<bool>(&mut *conn)
                .await
                .unwrap_or_else(|err| panic!("privileged/{path}: {query}: {err}"));
                variables.insert(
                    variable.trim().to_owned(),
                    if value { "t" } else { "f" }.to_owned(),
                );
                continue;
            }
            pending.push_str(&interpolated(line, &variables));
            pending.push('\n');
            continue;
        };
        let (name, argument) = command.split_once(' ').unwrap_or((command, ""));
        match name {
            "if" => {
                let taken = active && psql_true(&interpolated(argument, &variables));
                branches.push((taken, taken));
                continue;
            }
            "elif" | "else" => {
                let enclosing = branches.len().saturating_sub(1);
                let parent = branches[..enclosing].iter().all(|(running, _)| *running);
                let (running, ran) = branches.last_mut().expect("\\elif or \\else inside \\if");
                let holds = name == "else" || psql_true(&interpolated(argument, &variables));
                *running = parent && !*ran && holds;
                *ran |= *running;
                continue;
            }
            "endif" => {
                branches.pop().expect("\\endif closes an \\if");
                continue;
            }
            _ => {}
        }
        if !active {
            continue;
        }
        if !pending.trim().is_empty() {
            conn.batch_execute(&pending)
                .await
                .unwrap_or_else(|err| panic!("privileged/{path}: {pending}: {err}"));
        }
        pending.clear();
        match name {
            "set" if argument == "ON_ERROR_STOP 1" => {}
            "set" => {
                let (variable, value) = argument.split_once(' ').unwrap_or((argument, ""));
                let value: String = value
                    .split_whitespace()
                    .map(|token| interpolated(token, &variables))
                    .collect();
                variables.insert(variable.to_owned(), value);
            }
            other => panic!("privileged/{path} runs the psql command \\{other}"),
        }
    }
    assert!(branches.is_empty(), "privileged/{path} leaves an \\if open");
    if !pending.trim().is_empty() {
        conn.batch_execute(&pending)
            .await
            .unwrap_or_else(|err| panic!("privileged/{path}: {pending}: {err}"));
    }
    conn.batch_execute("COMMIT")
        .await
        .expect("commit the script");
}
