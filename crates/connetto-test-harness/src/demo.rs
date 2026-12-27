//! What the device proofs read from the demo's Postgres.

use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use diesel::{ExpressionMethods as _, QueryDsl as _};
use diesel_async::{RunQueryDsl as _, SimpleAsyncConnection as _};
use tokio::time::{Instant, sleep};

use crate::{ids::user, pool_for, standard_schema};

diesel::table! {
    /// The demo's orders, as far as the proofs count them.
    orders (id) {
        /// Key.
        id -> diesel::sql_types::Uuid,
        /// Ordered amount.
        quantity -> diesel::sql_types::BigInt,
        /// Account owning the row.
        owner_id -> rosetta_uuid::sql_types::Uuid,
        /// Creation time.
        created_at -> diesel::sql_types::Timestamptz,
    }
}

diesel::table! {
    /// Core's team membership, as far as the R77 walk seeds and reads it.
    team_members (organization_namespace_id, organization_id, team_namespace_id, team_id, user_id) {
        /// Namespace of the team.
        team_namespace_id -> rosetta_uuid::sql_types::Uuid,
        /// The team within its namespace.
        team_id -> rosetta_uuid::sql_types::Uuid,
        /// Namespace of the organization.
        organization_namespace_id -> rosetta_uuid::sql_types::Uuid,
        /// The organization within its namespace.
        organization_id -> rosetta_uuid::sql_types::Uuid,
        /// The member.
        user_id -> rosetta_uuid::sql_types::Uuid,
    }
}

/// How many orders Postgres holds.
///
/// # Errors
///
/// When Postgres cannot be reached or counted.
pub async fn order_count(pg_url: &str) -> Result<i64> {
    let pool = pool_for(pg_url).await;
    let mut conn = pool.get().await.context("a Postgres connection")?;
    orders::table
        .count()
        .get_result(&mut conn)
        .await
        .context("counting orders")
}

/// Wait up to a minute for Postgres to hold `expected` orders.
///
/// # Errors
///
/// When the count differs after a minute, naming it.
pub async fn wait_for_count(pg_url: &str, expected: i64) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let count = order_count(pg_url).await?;
        if count == expected {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!("Postgres holds {count} orders, expected {expected}");
        }
        sleep(Duration::from_millis(500)).await;
    }
}

/// Remove one account from the team, the operator's removal the R77 phase
/// makes while the phones stand offline, so the account's note is refused
/// when the server comes back.
///
/// # Errors
///
/// When Postgres cannot be reached or the row cannot be removed.
pub async fn remove_team_member(
    pg_url: &str,
    team: &str,
    member: &rosetta_uuid::Uuid,
) -> Result<()> {
    let pool = pool_for(pg_url).await;
    let mut conn = pool.get().await.context("a Postgres connection")?;
    diesel::delete(team_members::table)
        .filter(team_members::team_namespace_id.eq(user("demo-organization-namespace")))
        .filter(team_members::team_id.eq(user(team)))
        .filter(team_members::user_id.eq(member))
        .execute(&mut conn)
        .await
        .context("removing the account from the team")?;
    Ok(())
}

/// Seed a named demo team and its active organization members.
///
/// # Errors
///
/// When Postgres cannot be reached or the team or membership rows cannot be
/// inserted.
pub async fn seed_team_members(
    pg_url: &str,
    team: &str,
    members: &[rosetta_uuid::Uuid],
) -> Result<()> {
    let pool = pool_for(pg_url).await;
    let mut connection = pool.get().await.context("a Postgres connection")?;
    let namespace = user("demo-organization-namespace").to_string();
    let organization_id = user("demo-organization").to_string();
    let founder = user("demo-organization-founder").to_string();
    let team_id = user(team).to_string();
    let organization = standard_schema::Organization {
        namespace: &namespace,
        id: &organization_id,
    };
    let once = |statement: String| {
        format!(
            "{} ON CONFLICT DO NOTHING;\n",
            statement.replace(';', " ON CONFLICT DO NOTHING;")
        )
    };
    let mut sql = String::from("BEGIN;\n");
    sql.push_str(&once(standard_schema::user(&founder, &namespace)));
    sql.push_str(&once(organization.founded_by(&founder)));
    sql.push_str(&once(organization.team(&team_id)));
    sql.push_str(&once(organization.team_project(&team_id)));
    sql.push_str(&once(format!(
        "INSERT INTO team_names (team_namespace_id, team_id, name) \
         VALUES ('{namespace}', '{team_id}', '{}')",
        team.replace('\'', "''")
    )));
    for member in members {
        let member = member.to_string();
        let owned_namespace = user(&format!("namespace:{member}")).to_string();
        sql.push_str(&once(standard_schema::user(&member, &owned_namespace)));
        sql.push_str(&once(organization.member(&member)));
        sql.push_str(&once(organization.team_member(&team_id, &member)));
    }
    sql.push_str("COMMIT;\n");
    connection
        .batch_execute(&sql)
        .await
        .context("seeding the team and its members")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use diesel::{ExpressionMethods as _, QueryDsl as _};
    use diesel_async::RunQueryDsl as _;

    use super::{remove_team_member, seed_team_members, team_members};
    use crate::Fixture;
    use crate::ids::user;
    use crate::stack::DEMO_DEPLOYMENT;

    /// The members the demo's Postgres holds for `team`, sorted.
    async fn members_of(fixture: &Fixture, team: &str) -> Vec<rosetta_uuid::Uuid> {
        let mut conn = fixture.admin().get().await.expect("an admin connection");
        team_members::table
            .filter(team_members::team_namespace_id.eq(user("demo-organization-namespace")))
            .filter(team_members::team_id.eq(user(team)))
            .select(team_members::user_id)
            .order(team_members::user_id)
            .load(&mut conn)
            .await
            .expect("the team's membership rows")
    }

    /// The users named by `names`, in the order [`members_of`] reads them.
    fn sorted(names: &[&str]) -> Vec<rosetta_uuid::Uuid> {
        let mut users: Vec<_> = names.iter().map(|name| user(name)).collect();
        users.sort_unstable();
        users
    }

    /// A rerun seeds no duplicate, and a removal takes only the named
    /// account off only the named team.
    #[tokio::test]
    async fn a_team_seeds_once_and_loses_only_the_removed_member() {
        let fixture = Fixture::acquire().await;
        fixture.setup(&[DEMO_DEPLOYMENT.schema]).await;
        let url = fixture.admin_url();

        let everyone = [user("alice"), user("bob"), user("carol")];
        seed_team_members(url, "r77", &everyone)
            .await
            .expect("the first seed");
        seed_team_members(url, "r77", &everyone)
            .await
            .expect("a rerun over the same rows");
        seed_team_members(url, "other", &[user("bob")])
            .await
            .expect("another team");
        assert_eq!(
            members_of(&fixture, "r77").await,
            sorted(&["alice", "bob", "carol"])
        );

        remove_team_member(url, "r77", &user("bob"))
            .await
            .expect("the removal");
        assert_eq!(
            members_of(&fixture, "r77").await,
            sorted(&["alice", "carol"])
        );
        assert_eq!(
            members_of(&fixture, "other").await,
            [user("bob")],
            "bob stays a member of every team the removal does not name"
        );
    }
}
