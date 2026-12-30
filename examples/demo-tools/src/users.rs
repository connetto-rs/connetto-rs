//! Account and profile rows written inside each sign-in transaction.

use connetto_schema::authz_resource_kind::ResourceKind;
use connetto_schema::authz_role::Role;
use connetto_schema::{resources, user_grants, users};
use connetto_server::{
    AuthHooks, ConnettoSchema, HookError, HookFuture, VerifiedClaims, deterministic_uuid,
    provision_user,
};
use diesel::{ExpressionMethods as _, QueryDsl as _};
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

/// Provisions the core account as [`connetto_server::DefaultAuthHooks`] does
/// and registers its demo profile in the login transaction.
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
            provision_user(transaction, &user_id).await?;
            let namespace: rosetta_uuid::Uuid = users::table
                .find(&user_id)
                .select(users::owned_namespace_id)
                .get_result(transaction)
                .await
                .map_err(|error| {
                    HookError::Backend(format!("Reading the account namespace failed ({error})"))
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
            let organization_namespace = rosetta_uuid::Uuid::from(uuid::Uuid::from_u128(
                0xd9ae_5e24_28b3_5372_b814_8350_bea1_672a,
            ));
            let organization = rosetta_uuid::Uuid::from(uuid::Uuid::from_u128(
                0x74fa_3db2_989c_5af1_a656_246b_f15c_e94b,
            ));
            diesel::insert_into(resources::table)
                .values((
                    resources::namespace_id.eq(namespace),
                    resources::id.eq(user_id),
                    resources::kind.eq(ResourceKind::Project),
                    resources::organization_namespace_id.eq(organization_namespace),
                    resources::organization_id.eq(organization),
                    resources::parent_namespace_id.eq(organization_namespace),
                    resources::parent_id.eq(organization),
                    resources::parent_kind.eq(ResourceKind::Organization),
                ))
                .on_conflict((resources::namespace_id, resources::id))
                .do_nothing()
                .execute(transaction)
                .await
                .map_err(|error| {
                    HookError::Backend(format!("Registering photo project failed ({error})"))
                })?;
            diesel::insert_into(user_grants::table)
                .values((
                    user_grants::resource_namespace_id.eq(namespace),
                    user_grants::resource_id.eq(user_id),
                    user_grants::resource_kind.eq(ResourceKind::Project),
                    user_grants::organization_namespace_id.eq(organization_namespace),
                    user_grants::organization_id.eq(organization),
                    user_grants::user_id.eq(user_id),
                    user_grants::role.eq(Role::Admin),
                ))
                .on_conflict_do_nothing()
                .execute(transaction)
                .await
                .map_err(|error| {
                    HookError::Backend(format!("Granting photo project failed ({error})"))
                })?;
            Ok(user_id)
        })
    }
}
