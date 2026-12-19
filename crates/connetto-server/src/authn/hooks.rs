//! The application's code inside connetto's auth transactions.
//!
//! [`AuthHooks`] has one method per auth event. A transactional method runs on
//! the owner connection inside the transaction that records its event, and its
//! error rolls the event back. [`AuthHooks::committed`] runs after the commit
//! and cannot fail the event. See `docs/architecture/11-authentication.md`.

use core::pin::Pin;
use std::time::SystemTime;

use connetto_core::SessionId;
use connetto_core::device_cert::KeyId;
use diesel_async::AsyncPgConnection;

use crate::authn::identity::{VerifiedClaims, deterministic_uuid};
use crate::authn::schema::SessionRecord;
use crate::capability::{ServiceRole, act_as, bind_caller_id, reset_role};
use crate::schema::ConnettoSchema;

/// The answer of one transactional hook.
pub type HookFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, HookError>> + Send + 'a>>;

/// Why a hook refused its event, which rolls the event back.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HookError {
    /// The application refuses the event. A refused login answers with this
    /// text.
    #[error("refused: {0}")]
    Refused(String),
    /// The application's own write failed.
    #[error("hook backend error: {0}")]
    Backend(String),
}

/// What a sign-in wrote, handed to [`AuthHooks::signed_in`] before it commits.
#[derive(Debug)]
pub struct SignedIn<'a> {
    /// The user id [`AuthHooks::user_for`] answered.
    pub user_id: &'a rosetta_uuid::Uuid,
    /// The claims the provider verified.
    pub claims: &'a VerifiedClaims,
    /// The session row the sign-in inserted.
    pub session: &'a SessionRecord,
}

/// A device key the account never had, enrolled during a session, handed to
/// [`AuthHooks::device_enrolled`] before it commits.
#[derive(Debug)]
pub struct DeviceEnrolled<'a> {
    /// The session the key enrolled during.
    pub session: &'a SessionRecord,
    /// The enrolled key.
    pub key: KeyId,
}

/// An enrolled device key revoked, handed to [`AuthHooks::device_revoked`]
/// before it commits.
#[derive(Debug)]
pub struct DeviceRevoked<'a> {
    /// The account the key was enrolled under.
    pub user_id: &'a rosetta_uuid::Uuid,
    /// The revoked key.
    pub key: KeyId,
}

/// Live sessions of one account ended together, handed to
/// [`AuthHooks::sessions_ended`] before it commits.
#[derive(Debug)]
pub struct SessionsEnded<'a> {
    /// The account the sessions belong to.
    pub user_id: &'a rosetta_uuid::Uuid,
    /// The sessions that were live and are now ended.
    pub sessions: &'a [SessionId],
    /// Why they ended.
    pub cause: EndCause,
}

/// Why sessions ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EndCause {
    /// The session's holder logged out.
    LoggedOut,
    /// The deployment revoked it, or the device enrolled during it was
    /// revoked.
    Revoked,
    /// A refresh token rotated away was presented again, which reads as theft.
    TokenReplayed,
    /// The person ended this one session of theirs.
    EndedByOwner,
    /// The person signed out everywhere else.
    EndedOthers,
    /// The person signed out everywhere.
    EndedAll,
    /// The account is banned.
    Banned,
    /// The person is erased.
    Erased,
    /// The server found the database restored or replaced at boot.
    DatabaseRestored,
}

/// An event whose transaction committed, handed to [`AuthHooks::committed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommittedNotice {
    /// A sign-in created a session.
    SignedIn {
        /// The user id [`AuthHooks::user_for`] answered.
        user_id: rosetta_uuid::Uuid,
        /// The claims the provider verified.
        claims: VerifiedClaims,
        /// The session the sign-in created.
        session: SessionRecord,
    },
    /// A device key the account never had enrolled was enrolled during a
    /// session. A renewal of a known key tells nothing.
    DeviceEnrolled {
        /// The session the key enrolled during.
        session: SessionRecord,
        /// The enrolled key.
        key: KeyId,
        /// When the enrolment was issued.
        at: SystemTime,
    },
    /// An enrolled device key was revoked.
    DeviceRevoked {
        /// The account the key was enrolled under.
        user_id: rosetta_uuid::Uuid,
        /// The revoked key.
        key: KeyId,
    },
    /// Live sessions of one account ended.
    SessionsEnded {
        /// The account the sessions belong to.
        user_id: rosetta_uuid::Uuid,
        /// The sessions that ended.
        sessions: Vec<SessionId>,
        /// Why they ended.
        cause: EndCause,
    },
    /// A person was erased, every session and device key of theirs revoked.
    PersonErased {
        /// The erased person.
        person: rosetta_uuid::Uuid,
    },
}

/// The application's subscription to connetto's auth events. A method left at
/// its default subscribes to nothing.
pub trait AuthHooks<D: ConnettoSchema>: Send + Sync + 'static {
    /// Map a verified login to its user id, first in the login transaction,
    /// where an application registers or links its user. Core's `users` row
    /// for the answered id must exist before the session is created, which
    /// [`provision_user`] inserts.
    fn user_for<'a>(
        &'a self,
        transaction: &'a mut AsyncPgConnection,
        claims: &'a VerifiedClaims,
    ) -> HookFuture<'a, rosetta_uuid::Uuid>;

    /// The sign-in's session row and retained provider token are written and
    /// not yet committed.
    fn signed_in<'a>(
        &'a self,
        _transaction: &'a mut AsyncPgConnection,
        _signed_in: &'a SignedIn<'a>,
    ) -> HookFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    /// A key the account never had enrolled is enrolled, its rows written
    /// and not yet committed.
    fn device_enrolled<'a>(
        &'a self,
        _transaction: &'a mut AsyncPgConnection,
        _enrolled: &'a DeviceEnrolled<'a>,
    ) -> HookFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    /// An enrolled key is revoked and not yet committed.
    fn device_revoked<'a>(
        &'a self,
        _transaction: &'a mut AsyncPgConnection,
        _revoked: &'a DeviceRevoked<'a>,
    ) -> HookFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    /// Live sessions of one account are ended and not yet committed.
    fn sessions_ended<'a>(
        &'a self,
        _transaction: &'a mut AsyncPgConnection,
        _ended: &'a SessionsEnded<'a>,
    ) -> HookFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    /// A person is erased, every session and device key of theirs revoked
    /// in this transaction, where the application deletes its own rows.
    fn person_erased<'a>(
        &'a self,
        _transaction: &'a mut AsyncPgConnection,
        _person: &'a rosetta_uuid::Uuid,
    ) -> HookFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    /// An event's transaction committed. Runs synchronously and cannot fail
    /// the event, so mail or a call to a service belongs on a spawned task.
    fn committed(&self, _notice: CommittedNotice) {}
}

/// Maps each login to a deterministic v5 UUID over `(issuer, subject)` and
/// provisions core's `users` row for it through [`provision_user`].
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultAuthHooks;

impl<D: ConnettoSchema> AuthHooks<D> for DefaultAuthHooks {
    fn user_for<'a>(
        &'a self,
        transaction: &'a mut AsyncPgConnection,
        claims: &'a VerifiedClaims,
    ) -> HookFuture<'a, rosetta_uuid::Uuid> {
        let user_id = deterministic_uuid(&claims.issuer, &claims.subject);
        Box::pin(async move {
            provision_user(transaction, &user_id).await?;
            Ok(user_id)
        })
    }
}

/// Insert core's `users` row for `user_id` unless it exists, as
/// `identity_writer` bound to that id, the one subject core lets it provision.
/// The transaction then continues as its login with no caller bound.
///
/// # Errors
///
/// [`HookError::Backend`] when the login cannot act as `identity_writer` or
/// the insert fails.
pub async fn provision_user(
    transaction: &mut AsyncPgConnection,
    user_id: &rosetta_uuid::Uuid,
) -> Result<(), HookError> {
    use connetto_schema::users;
    use diesel::ExpressionMethods as _;
    use diesel_async::RunQueryDsl as _;

    let provisioned: diesel::QueryResult<()> = async {
        bind_caller_id(transaction, Some(user_id)).await?;
        act_as(transaction, ServiceRole::IdentityWriter).await?;
        diesel::insert_into(users::table)
            .values(users::id.eq(user_id))
            .on_conflict(users::id)
            .do_nothing()
            .execute(transaction)
            .await?;
        reset_role(transaction).await?;
        bind_caller_id(transaction, None).await
    }
    .await;
    provisioned
        .map_err(|error| HookError::Backend(format!("provisioning the account failed ({error})")))
}
