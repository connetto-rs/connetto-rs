//! The standalone demo, a replica booted from a snapshot with no server and
//! a scripted teammate answering the visitor in the worker (R121).

use core::time::Duration;

use connetto_client::{ClientBuilder, ClientError, Colleague, Snapshot};
use connetto_schema::authz_grantee_kind::GranteeKind;
use connetto_schema::authz_membership_state::MembershipState;
use connetto_schema::authz_resource_kind::ResourceKind;
use connetto_schema::authz_role::Role;
use connetto_schema::{grants, memberships, organizations, resources, teams, user_grants, users};
use connetto_web::builder::WebClientBuilder;
use connetto_web::{BrowserSocket, ChangeAuthor, ChangeStreamError, StandaloneWorker, workers};
use diesel::prelude::*;
use wasm_bindgen::JsValue;

use crate::{TeamIdentity, orders, profiles, team_members, team_names, team_notes};

/// The OPFS prefix the standalone replica lives under.
pub const DB_PREFIX: &str = "connetto-standalone-demo";
/// The leader lock every window of the standalone demo races.
pub const LEADER_LOCK: &str = "connetto-standalone-demo-leader";
/// The name the visitor is shown as.
pub const VISITOR: &str = "visitor";
/// The name the scripted teammate is shown as.
pub const TEAMMATE: &str = "teammate";
/// The team the visitor and the teammate share.
pub const TEAM: &str = "demo-team";

/// The identity the visitor acts as.
#[must_use]
pub fn visitor_id() -> rosetta_uuid::Uuid {
    0xfddf_1044_afcf_5a33_bafb_caf8_e835_ffc6_u128
        .to_be_bytes()
        .into()
}

/// The identity the scripted teammate writes as.
#[must_use]
pub fn teammate_id() -> rosetta_uuid::Uuid {
    0xba04_31ee_8ca5_54bf_bafd_60c8_3955_0181_u128
        .to_be_bytes()
        .into()
}

/// The name `author` is shown as, its id when it is neither demo identity.
#[must_use]
pub fn author_name(author: &rosetta_uuid::Uuid) -> String {
    if *author == visitor_id() {
        VISITOR.to_owned()
    } else if *author == teammate_id() {
        TEAMMATE.to_owned()
    } else {
        author.to_string()
    }
}

/// How long the teammate takes to answer a new order.
const TEAMMATE_DELAY: Duration = Duration::from_secs(1);

fn identity(name: &str) -> rosetta_uuid::Uuid {
    uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, name.as_bytes()).into()
}

/// The standalone team's composite identity.
#[must_use]
pub fn team_identity() -> TeamIdentity {
    TeamIdentity {
        namespace_id: identity("demo-organization-namespace"),
        id: identity(TEAM),
    }
}

/// The snapshot the demo boots from, two orders of the visitor, the team
/// holding the visitor and the teammate, and the teammate's welcome note. The
/// accounts and the team are written as the tables' owner, since the
/// deployment grants no caller a write to their names.
///
/// # Errors
///
/// [`ClientError`] when a seed write is refused or the rows cannot be captured.
pub fn snapshot() -> Result<Snapshot, ClientError> {
    let visitor = visitor_id();
    let teammate = teammate_id();
    ClientBuilder::new(crate::demo_schema(), || {
        BrowserSocket::connect(crate::DEMO_WS_URL)
    })
    .build_snapshot(&visitor, |connection| {
        let team = team_identity();
        let founder = identity("demo-organization-founder");
        let organization = identity("demo-organization");
        connection.write_as_owner(|connection| {
            for (account, namespace, name) in [
                (founder, team.namespace_id, "demo-organization-founder"),
                (visitor, identity(&format!("namespace:{visitor}")), VISITOR),
                (
                    teammate,
                    identity(&format!("namespace:{teammate}")),
                    TEAMMATE,
                ),
            ] {
                diesel::insert_into(users::table)
                    .values((
                        users::id.eq(account),
                        users::owned_namespace_id.eq(namespace),
                    ))
                    .execute(connection)?;
                diesel::insert_into(profiles::table)
                    .values((profiles::user_id.eq(account), profiles::login_name.eq(name)))
                    .execute(connection)?;
            }
            diesel::insert_into(organizations::table)
                .values((
                    organizations::namespace_id.eq(team.namespace_id),
                    organizations::id.eq(organization),
                    organizations::created_by_id.eq(founder),
                ))
                .execute(connection)?;
            diesel::insert_into(resources::table)
                .values((
                    resources::namespace_id.eq(team.namespace_id),
                    resources::id.eq(organization),
                    resources::kind.eq(ResourceKind::Organization),
                    resources::organization_namespace_id.eq(team.namespace_id),
                    resources::organization_id.eq(organization),
                ))
                .execute(connection)?;
            for account in [founder, visitor, teammate] {
                diesel::insert_into(memberships::table)
                    .values((
                        memberships::organization_namespace_id.eq(team.namespace_id),
                        memberships::organization_id.eq(organization),
                        memberships::user_id.eq(account),
                        memberships::state.eq(MembershipState::Active),
                    ))
                    .execute(connection)?;
            }
            for account in [visitor, teammate] {
                let namespace = identity(&format!("namespace:{account}"));
                diesel::insert_into(resources::table)
                    .values((
                        resources::namespace_id.eq(namespace),
                        resources::id.eq(account),
                        resources::kind.eq(ResourceKind::Project),
                        resources::organization_namespace_id.eq(team.namespace_id),
                        resources::organization_id.eq(organization),
                        resources::parent_namespace_id.eq(team.namespace_id),
                        resources::parent_id.eq(organization),
                        resources::parent_kind.eq(ResourceKind::Organization),
                    ))
                    .execute(connection)?;
                diesel::insert_into(user_grants::table)
                    .values((
                        user_grants::resource_namespace_id.eq(namespace),
                        user_grants::resource_id.eq(account),
                        user_grants::resource_kind.eq(ResourceKind::Project),
                        user_grants::organization_namespace_id.eq(team.namespace_id),
                        user_grants::organization_id.eq(organization),
                        user_grants::user_id.eq(account),
                        user_grants::role.eq(Role::Admin),
                    ))
                    .execute(connection)?;
            }
            diesel::insert_into(teams::table)
                .values((
                    teams::namespace_id.eq(team.namespace_id),
                    teams::id.eq(team.id),
                    teams::organization_namespace_id.eq(team.namespace_id),
                    teams::organization_id.eq(organization),
                ))
                .execute(connection)?;
            diesel::insert_into(resources::table)
                .values((
                    resources::namespace_id.eq(team.namespace_id),
                    resources::id.eq(team.id),
                    resources::kind.eq(ResourceKind::Project),
                    resources::organization_namespace_id.eq(team.namespace_id),
                    resources::organization_id.eq(organization),
                    resources::parent_namespace_id.eq(team.namespace_id),
                    resources::parent_id.eq(organization),
                    resources::parent_kind.eq(ResourceKind::Organization),
                ))
                .execute(connection)?;
            diesel::insert_into(grants::table)
                .values((
                    grants::resource_namespace_id.eq(team.namespace_id),
                    grants::resource_id.eq(team.id),
                    grants::resource_kind.eq(ResourceKind::Project),
                    grants::organization_namespace_id.eq(team.namespace_id),
                    grants::organization_id.eq(organization),
                    grants::grantee_namespace_id.eq(team.namespace_id),
                    grants::grantee_id.eq(team.id),
                    grants::grantee_kind.eq(GranteeKind::Team),
                    grants::role.eq(Role::Writer),
                ))
                .execute(connection)?;
            diesel::insert_into(team_names::table)
                .values((
                    team_names::team_namespace_id.eq(team.namespace_id),
                    team_names::team_id.eq(team.id),
                    team_names::name.eq(TEAM),
                ))
                .execute(connection)?;
            for account in [visitor, teammate] {
                diesel::insert_into(team_members::table)
                    .values((
                        team_members::team_namespace_id.eq(team.namespace_id),
                        team_members::team_id.eq(team.id),
                        team_members::organization_namespace_id.eq(team.namespace_id),
                        team_members::organization_id.eq(organization),
                        team_members::user_id.eq(account),
                        team_members::team_role.eq("member"),
                    ))
                    .execute(connection)?;
            }
            Ok(())
        })?;
        connection.write_as(&Colleague::person(&teammate), |connection| {
            post_note(connection, "Welcome. Add an order and I will take a look.")
        })?;
        connection.write_as(&Colleague::person(&visitor), |connection| {
            for quantity in [2, 5] {
                diesel::insert_into(orders::table)
                    .values((orders::owner_id.eq(visitor), orders::quantity.eq(quantity)))
                    .execute(connection)?;
            }
            Ok(())
        })?;
        Ok(())
    })
}

/// Boot the standalone worker from [`snapshot`] and start the teammate.
///
/// # Errors
///
/// A string describing the snapshot, storage or replica failure.
pub async fn boot_worker() -> Result<(), JsValue> {
    let snapshot = snapshot().map_err(|error| JsValue::from_str(&error.to_string()))?;
    let session = WebClientBuilder::new(crate::DEMO_WS_URL, crate::demo_schema())
        .standalone(snapshot, DB_PREFIX)
        .boot()
        .await
        .map_err(JsValue::from)?;
    wasm_bindgen_futures::spawn_local(answer_the_visitor(session.worker));
    Ok(())
}

/// The teammate, posting a note about each order the visitor adds.
async fn answer_the_visitor(worker: StandaloneWorker) {
    let mut changes = worker.changes();
    let mut known = match count_orders(&worker).await {
        Ok(known) => known,
        Err(error) => {
            tracing::error!(%error, "the teammate cannot read the orders");
            return;
        }
    };
    loop {
        let change = match changes.next().await {
            Ok(change) => change,
            Err(ChangeStreamError::Missed(missed)) => {
                tracing::warn!(missed, "the teammate missed changes");
                continue;
            }
            Err(ChangeStreamError::Ended) => return,
        };
        if !change.tables.iter().any(|table| table == "orders") {
            continue;
        }
        let visitor = change.author == ChangeAuthor::Visitor;
        if visitor {
            workers::sleep(TEAMMATE_DELAY).await;
        }
        let answered = worker
            .write_as(Colleague::person(&teammate_id()), move |connection| {
                let (count, newest) = orders_now(connection)?;
                if visitor && count > known {
                    let body = format!("Saw the new order of {}.", newest.unwrap_or_default());
                    post_note(connection, &body)?;
                }
                Ok(count)
            })
            .await;
        match answered {
            Ok(count) => known = count,
            Err(error) => tracing::warn!(%error, "the teammate's answer failed"),
        }
    }
}

/// The number of orders, read as the teammate.
async fn count_orders(worker: &StandaloneWorker) -> Result<i64, connetto_web::ColleagueRefused> {
    worker
        .write_as(Colleague::person(&teammate_id()), |connection| {
            orders_now(connection).map(|(count, _)| count)
        })
        .await
}

/// The order count and the newest order's quantity.
fn orders_now(connection: &mut SqliteConnection) -> QueryResult<(i64, Option<i64>)> {
    let count = orders::table.count().get_result(connection)?;
    let newest = orders::table
        .order((orders::created_at.desc(), orders::id.desc()))
        .select(orders::quantity)
        .first(connection)
        .optional()?;
    Ok((count, newest))
}

/// Post `body` to the team as the teammate.
fn post_note(connection: &mut SqliteConnection, body: &str) -> QueryResult<()> {
    let team = team_identity();
    diesel::insert_into(team_notes::table)
        .values((
            team_notes::team_namespace_id.eq(team.namespace_id),
            team_notes::team_id.eq(team.id),
            team_notes::author_id.eq(teammate_id()),
            team_notes::body.eq(body),
        ))
        .execute(connection)
        .map(drop)
}
