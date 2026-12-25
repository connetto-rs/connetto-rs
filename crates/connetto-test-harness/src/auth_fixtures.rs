use std::sync::Arc;

use connetto_schema::users;
use connetto_server::{
    AuthHooks, CommittedNotice, ConnettoSchema, DeviceEnrolled, DeviceRevoked, HookError,
    HookFuture, SessionsEnded, SignedIn, VerifiedClaims,
};
use diesel::ExpressionMethods as _;
use diesel_async::{AsyncPgConnection, RunQueryDsl as _};

/// Provision the core identity returned by a fixture's login hook.
///
/// # Errors
///
/// Returns the database error when the user cannot be inserted.
pub async fn ensure_core_user(
    connection: &mut AsyncPgConnection,
    user: &rosetta_uuid::Uuid,
) -> Result<(), diesel::result::Error> {
    diesel::insert_into(users::table)
        .values(users::id.eq(user))
        .on_conflict(users::id)
        .do_nothing()
        .execute(connection)
        .await?;
    Ok(())
}

/// Provision fixture identities in the login transaction.
pub struct FixtureAuthHooks<Schema: ConnettoSchema> {
    inner: Arc<dyn AuthHooks<Schema>>,
}

impl<Schema: ConnettoSchema> FixtureAuthHooks<Schema> {
    /// Wrap a fixture's application hooks.
    #[must_use]
    pub fn new(inner: Arc<dyn AuthHooks<Schema>>) -> Self {
        Self { inner }
    }
}

impl<Schema: ConnettoSchema> AuthHooks<Schema> for FixtureAuthHooks<Schema> {
    fn user_for<'a>(
        &'a self,
        transaction: &'a mut AsyncPgConnection,
        claims: &'a VerifiedClaims,
    ) -> HookFuture<'a, rosetta_uuid::Uuid> {
        Box::pin(async move {
            let user = self.inner.user_for(transaction, claims).await?;
            ensure_core_user(transaction, &user)
                .await
                .map_err(|error| HookError::Backend(error.to_string()))?;
            Ok(user)
        })
    }

    fn signed_in<'a>(
        &'a self,
        transaction: &'a mut AsyncPgConnection,
        signed_in: &'a SignedIn<'a>,
    ) -> HookFuture<'a, ()> {
        self.inner.signed_in(transaction, signed_in)
    }

    fn device_enrolled<'a>(
        &'a self,
        transaction: &'a mut AsyncPgConnection,
        enrolled: &'a DeviceEnrolled<'a>,
    ) -> HookFuture<'a, ()> {
        self.inner.device_enrolled(transaction, enrolled)
    }

    fn device_revoked<'a>(
        &'a self,
        transaction: &'a mut AsyncPgConnection,
        revoked: &'a DeviceRevoked<'a>,
    ) -> HookFuture<'a, ()> {
        self.inner.device_revoked(transaction, revoked)
    }

    fn sessions_ended<'a>(
        &'a self,
        transaction: &'a mut AsyncPgConnection,
        ended: &'a SessionsEnded<'a>,
    ) -> HookFuture<'a, ()> {
        self.inner.sessions_ended(transaction, ended)
    }

    fn person_erased<'a>(
        &'a self,
        transaction: &'a mut AsyncPgConnection,
        person: &'a rosetta_uuid::Uuid,
    ) -> HookFuture<'a, ()> {
        self.inner.person_erased(transaction, person)
    }

    fn committed(&self, notice: CommittedNotice) {
        self.inner.committed(notice);
    }
}
