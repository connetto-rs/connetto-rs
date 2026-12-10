//! The standalone demo, a replica booted from a snapshot with no server and
//! a scripted teammate answering the visitor in the worker (R121).

use core::time::Duration;

use connetto_client::{ClientBuilder, ClientError, Colleague, Snapshot};
use connetto_web::builder::WebClientBuilder;
use connetto_web::{BrowserSocket, ChangeAuthor, ChangeStreamError, StandaloneWorker, workers};
use diesel::prelude::*;
use wasm_bindgen::JsValue;

use crate::{orders, team_members, team_notes};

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

diesel::table! {
    /// The team rows, which only a server or a colleague writes.
    teams (id) {
        /// The team's name.
        id -> diesel::sql_types::Text,
    }
}

/// The snapshot the demo boots from, two orders of the visitor, the team
/// holding the visitor and the teammate, and the teammate's welcome note.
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
        connection.write_as(&Colleague::person(&teammate), |connection| {
            diesel::insert_into(teams::table)
                .values(teams::id.eq(TEAM))
                .execute(connection)?;
            diesel::insert_into(team_members::table)
                .values(&vec![
                    (
                        team_members::team_id.eq(TEAM),
                        team_members::member_id.eq(visitor),
                    ),
                    (
                        team_members::team_id.eq(TEAM),
                        team_members::member_id.eq(teammate),
                    ),
                ])
                .execute(connection)?;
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
    diesel::insert_into(team_notes::table)
        .values((
            team_notes::team_id.eq(TEAM),
            team_notes::author_id.eq(teammate_id()),
            team_notes::body.eq(body),
        ))
        .execute(connection)
        .map(drop)
}
