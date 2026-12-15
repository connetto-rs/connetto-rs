//! The cluster a deployment's database belongs to, recorded so a restore into another cluster is seen (R70).
//!
//! A restore rewinds this row with everything else, so the recorded identifier
//! is the one the backup was taken under, and a database answering another one
//! was restored into a fresh cluster.

use diesel::prelude::*;

use crate::session::{SlotResume, StreamCheck};
use connetto_schema_sync::connetto_epoch;
use diesel_async::pooled_connection::bb8::Pool;
use diesel_async::{AsyncConnection as _, AsyncPgConnection, RunQueryDsl};

/// The table recording the cluster, connetto-schema's layer table the server's preflight requires.
pub const EPOCH_TABLE: &str = "connetto_epoch";

/// The published singleton marking changes to live authorization rules, connetto-schema's layer table.
pub const POLICY_CHANGES_TABLE: &str = "connetto_policy_changes";

/// The recorded cluster against the one the database reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Epoch {
    /// Nothing was recorded, so this is the deployment's first boot.
    First,
    /// The database reports the recorded cluster.
    Same,
    /// The database reports another cluster than the recorded one.
    Changed {
        /// The identifier the row held.
        recorded: u64,
    },
}

/// A failure while reading or recording the cluster.
#[derive(Debug, thiserror::Error)]
pub enum EpochError {
    /// The connection pool could not hand out a connection.
    #[error("epoch pool error: {0}")]
    Pool(String),
    /// The read or the write failed.
    #[error(transparent)]
    Query(#[from] diesel::result::Error),
    /// The row holds something that is not a system identifier.
    #[error("connetto_epoch holds {0:?}, which is not a system identifier")]
    Malformed(String),
}

/// Compare `system` with the recorded cluster, writing nothing.
///
/// The caller records the cluster with [`record`] only once whatever the comparison asks for has held, so a failure leaves the old identifier for the next try to meet.
///
/// # Errors
///
/// [`EpochError`] when the pool or the read fails, or the row is malformed.
pub async fn compare(pool: &Pool<AsyncPgConnection>, system: u64) -> Result<Epoch, EpochError> {
    match recorded(pool).await? {
        None => Ok(Epoch::First),
        Some(recorded) if recorded == system.to_string() => Ok(Epoch::Same),
        Some(recorded) => recorded
            .parse()
            .map(|recorded| Epoch::Changed { recorded })
            .map_err(|_| EpochError::Malformed(recorded)),
    }
}

/// The recorded cluster's system identifier in decimal, `None` before the
/// first boot recorded one.
///
/// # Errors
///
/// [`EpochError`] when the pool or the read fails.
pub async fn recorded(pool: &Pool<AsyncPgConnection>) -> Result<Option<String>, EpochError> {
    let mut conn = pool
        .get()
        .await
        .map_err(|err| EpochError::Pool(err.to_string()))?;
    conn.transaction::<_, diesel::result::Error, _>(async |conn| {
        crate::capability::act_as(conn, crate::capability::ServiceRole::Sync).await?;
        connetto_epoch::table
            .select(connetto_epoch::system_identifier)
            .first(conn)
            .await
            .optional()
    })
    .await
    .map_err(EpochError::Query)
}

/// Record `system` as the cluster the deployment serves from.
///
/// # Errors
///
/// [`EpochError`] when the pool or the write fails.
pub async fn record(pool: &Pool<AsyncPgConnection>, system: u64) -> Result<(), EpochError> {
    let mut conn = pool
        .get()
        .await
        .map_err(|err| EpochError::Pool(err.to_string()))?;
    let current = system.to_string();
    conn.transaction::<_, diesel::result::Error, _>(async |conn| {
        crate::capability::act_as(conn, crate::capability::ServiceRole::Sync).await?;
        diesel::insert_into(connetto_epoch::table)
            .values(connetto_epoch::system_identifier.eq(&current))
            .on_conflict(connetto_epoch::singleton)
            .do_update()
            .set(connetto_epoch::system_identifier.eq(&current))
            .execute(conn)
            .await
    })
    .await
    .map(drop)
    .map_err(EpochError::Query)
}

/// Why every login session is revoked, since a restore rewound the session store with the rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Revocation {
    /// The database belongs to another cluster than the recorded one (decisions 5 and 18).
    #[error("the database belongs to cluster {current}, not {recorded}")]
    AnotherCluster {
        /// The identifier the row held.
        recorded: u64,
        /// The identifier the database reports.
        current: u64,
    },
    /// The slot resumed past the reconnect log, at boot or on a reconnect of the feed (R70 decision 10, R122 decision 3).
    #[error("the replication slot resumes at {boundary}, past the reconnect log")]
    SlotPastTheLog {
        /// Where the slot resumed.
        boundary: u64,
    },
}

/// Whether what settling the feed found revokes every session, and why.
#[must_use]
pub const fn revocation(settled: Epoch, check: StreamCheck) -> Option<Revocation> {
    match (settled, check.resume) {
        (Epoch::Changed { recorded }, _) => Some(Revocation::AnotherCluster {
            recorded,
            current: check.system,
        }),
        (_, SlotResume::Past(boundary)) => Some(Revocation::SlotPastTheLog { boundary }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{Epoch, Revocation, revocation};
    use crate::session::{SlotResume, StreamCheck};

    const fn check(resume: SlotResume) -> StreamCheck {
        StreamCheck { system: 9, resume }
    }

    /// Each boot and feed-connect row of the plan's R70 and R122 tables that touches login sessions.
    #[test]
    fn a_restore_or_a_slot_past_the_log_revokes_sessions_and_a_failover_or_an_empty_log_does_not() {
        let another = Some(Revocation::AnotherCluster {
            recorded: 7,
            current: 9,
        });
        let changed = Epoch::Changed { recorded: 7 };
        for resume in [
            SlotResume::Within,
            SlotResume::Unrecorded(5),
            SlotResume::Past(5),
        ] {
            assert_eq!(revocation(changed, check(resume)), another);
        }
        for settled in [Epoch::Same, Epoch::First] {
            assert_eq!(revocation(settled, check(SlotResume::Within)), None);
            assert_eq!(
                revocation(settled, check(SlotResume::Unrecorded(5))),
                None,
                "an empty log is a first boot as often as a restore"
            );
            assert_eq!(
                revocation(settled, check(SlotResume::Past(5))),
                Some(Revocation::SlotPastTheLog { boundary: 5 })
            );
        }
    }
}
