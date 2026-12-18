//! Account and profile rows written inside each sign-in transaction.

use connetto_schema::users;
use connetto_server::{
    AuthHooks, ConnettoSchema, HookError, HookFuture, VerifiedClaims, deterministic_uuid,
};
use diesel::ExpressionMethods as _;
use diesel_async::{AsyncPgConnection, RunQueryDsl as _};

diesel::table! {
    /// Login names registered by the demo.
    profiles (user_id) {
        /// The core account identity.
        user_id -> rosetta_uuid::sql_types::Uuid,
        /// The subject the account signed in as.
        login_name -> Text,
    }
}

/// Registers the core account and its demo profile in the login transaction.
#[derive(Debug, Clone, Copy, Default)]
pub struct DemoHooks;

impl<D: ConnettoSchema> AuthHooks<D> for DemoHooks {
    fn user_for<'a>(
        &'a self,
        transaction: &'a mut AsyncPgConnection,
        claims: &'a VerifiedClaims,
    ) -> HookFuture<'a, rosetta_uuid::Uuid> {
        Box::pin(async move {
            let user_id = deterministic_uuid(&claims.issuer, &claims.subject);
            // Namespace UUIDs are stable across sign-ins and disjoint from account ids.
            let namespace = rosetta_uuid::Uuid::from(uuid::Uuid::new_v5(
                &uuid::Uuid::NAMESPACE_OID,
                format!("namespace:{user_id}").as_bytes(),
            ));
            diesel::insert_into(users::table)
                .values((
                    users::id.eq(&user_id),
                    users::owned_namespace_id.eq(namespace),
                ))
                .on_conflict(users::id)
                .do_nothing()
                .execute(transaction)
                .await
                .map_err(|error| {
                    HookError::Backend(format!("Registering account failed ({error})"))
                })?;
            diesel::insert_into(profiles::table)
                .values((
                    profiles::user_id.eq(&user_id),
                    profiles::login_name.eq(&claims.subject),
                ))
                .on_conflict(profiles::user_id)
                .do_nothing()
                .execute(transaction)
                .await
                .map_err(|error| {
                    HookError::Backend(format!("Registering profile failed ({error})"))
                })?;
            Ok(user_id)
        })
    }
}
