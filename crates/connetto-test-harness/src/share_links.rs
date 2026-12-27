//! Core resources and share links for integration fixtures.

use connetto_core::auth::ShareLinkKey;
use connetto_schema::authz_grantee_kind::GranteeKind;
use connetto_schema::authz_membership_state::MembershipState;
use connetto_schema::authz_resource_kind::ResourceKind;
use connetto_schema::authz_role::Role;
use connetto_schema::{grants, memberships, organizations, resources, share_links, users};
use diesel::{ExpressionMethods as _, QueryDsl as _};
use diesel_async::pooled_connection::bb8::Pool;
use diesel_async::{AsyncConnection as _, AsyncPgConnection, RunQueryDsl as _};
use rosetta_utc::TimestampUTC;
use rosetta_uuid::Uuid;

/// The core organization and project containing a fixture's shared resources.
#[derive(Clone, Copy, Debug)]
pub struct ShareFixture {
    /// Namespace owning the fixture rows.
    pub namespace_id: Uuid,
    /// Organization containing the fixture project.
    pub organization_id: Uuid,
    /// Project containing the shared resources.
    pub project_id: Uuid,
    /// User owning the fixture namespace.
    pub owner: Uuid,
}

impl ShareFixture {
    /// Names the fixture organization owned by `owner`.
    ///
    /// # Panics
    ///
    /// Invalid fixture UUID constants
    #[must_use]
    pub fn new(owner: Uuid) -> Self {
        Self {
            namespace_id: "a18f0000-0000-4000-8000-000000000000"
                .parse()
                .expect("namespace"),
            organization_id: "a18f0000-0000-4000-8000-000000000010"
                .parse()
                .expect("organization"),
            project_id: "a18f0000-0000-4000-8000-000000000020"
                .parse()
                .expect("project"),
            owner,
        }
    }

    /// Seeds the owner, organization and project in one transaction.
    ///
    /// # Panics
    ///
    /// Database failures
    pub async fn seed(&self, pool: &Pool<AsyncPgConnection>) {
        let fixture = *self;
        let mut connection = pool.get().await.expect("fixture connection");
        connection
            .transaction::<_, diesel::result::Error, _>(async |connection| {
                diesel::insert_into(users::table)
                    .values((
                        users::id.eq(fixture.owner),
                        users::owned_namespace_id.eq(fixture.namespace_id),
                    ))
                    .on_conflict_do_nothing()
                    .execute(&mut **connection)
                    .await?;
                diesel::insert_into(organizations::table)
                    .values((
                        organizations::namespace_id.eq(fixture.namespace_id),
                        organizations::id.eq(fixture.organization_id),
                        organizations::created_by_id.eq(fixture.owner),
                    ))
                    .on_conflict_do_nothing()
                    .execute(&mut **connection)
                    .await?;
                diesel::insert_into(resources::table)
                    .values((
                        resources::namespace_id.eq(fixture.namespace_id),
                        resources::id.eq(fixture.organization_id),
                        resources::kind.eq(ResourceKind::Organization),
                        resources::organization_namespace_id.eq(fixture.namespace_id),
                        resources::organization_id.eq(fixture.organization_id),
                    ))
                    .on_conflict_do_nothing()
                    .execute(&mut **connection)
                    .await?;
                diesel::insert_into(memberships::table)
                    .values((
                        memberships::organization_namespace_id.eq(fixture.namespace_id),
                        memberships::organization_id.eq(fixture.organization_id),
                        memberships::user_id.eq(fixture.owner),
                        memberships::state.eq(MembershipState::Active),
                    ))
                    .on_conflict_do_nothing()
                    .execute(&mut **connection)
                    .await?;
                diesel::insert_into(resources::table)
                    .values((
                        resources::namespace_id.eq(fixture.namespace_id),
                        resources::id.eq(fixture.project_id),
                        resources::kind.eq(ResourceKind::Project),
                        resources::organization_namespace_id.eq(fixture.namespace_id),
                        resources::organization_id.eq(fixture.organization_id),
                        resources::parent_namespace_id.eq(fixture.namespace_id),
                        resources::parent_id.eq(fixture.organization_id),
                        resources::parent_kind.eq(ResourceKind::Organization),
                    ))
                    .on_conflict_do_nothing()
                    .execute(&mut **connection)
                    .await?;
                Ok(())
            })
            .await
            .expect("seed share fixture");
    }

    /// Inserts an ownable resource beneath the fixture project.
    ///
    /// # Panics
    ///
    /// Database failures
    pub async fn resource(&self, pool: &Pool<AsyncPgConnection>, identifier: Uuid) {
        let mut connection = pool.get().await.expect("fixture connection");
        diesel::insert_into(resources::table)
            .values((
                resources::namespace_id.eq(self.namespace_id),
                resources::id.eq(identifier),
                resources::kind.eq(ResourceKind::Ownable),
                resources::organization_namespace_id.eq(self.namespace_id),
                resources::organization_id.eq(self.organization_id),
                resources::parent_namespace_id.eq(self.namespace_id),
                resources::parent_id.eq(self.project_id),
                resources::parent_kind.eq(ResourceKind::Project),
                resources::created_by_id.eq(self.owner),
            ))
            .on_conflict_do_nothing()
            .execute(&mut *connection)
            .await
            .expect("insert shared resource");
    }

    /// Inserts a share link created by the fixture owner.
    ///
    /// # Panics
    ///
    /// Database failures
    pub async fn link(&self, pool: &Pool<AsyncPgConnection>, link: ShareLinkKey) {
        let mut connection = pool.get().await.expect("fixture connection");
        diesel::insert_into(share_links::table)
            .values((
                share_links::namespace_id.eq(link.namespace_id),
                share_links::id.eq(link.id),
                share_links::organization_namespace_id.eq(self.namespace_id),
                share_links::organization_id.eq(self.organization_id),
                share_links::created_by_id.eq(self.owner),
            ))
            .on_conflict_do_nothing()
            .execute(&mut *connection)
            .await
            .expect("insert share link");
    }

    /// Grants a link access to a fixture resource.
    ///
    /// # Panics
    ///
    /// Database failures
    pub async fn grant(
        &self,
        pool: &Pool<AsyncPgConnection>,
        resource: Uuid,
        link: ShareLinkKey,
        role: Role,
    ) {
        let mut connection = pool.get().await.expect("fixture connection");
        let kind = if resource == self.project_id {
            ResourceKind::Project
        } else {
            ResourceKind::Ownable
        };
        diesel::insert_into(grants::table)
            .values((
                grants::resource_namespace_id.eq(self.namespace_id),
                grants::resource_id.eq(resource),
                grants::resource_kind.eq(kind),
                grants::organization_namespace_id.eq(self.namespace_id),
                grants::organization_id.eq(self.organization_id),
                grants::grantee_namespace_id.eq(link.namespace_id),
                grants::grantee_id.eq(link.id),
                grants::grantee_kind.eq(GranteeKind::Link),
                grants::role.eq(role),
            ))
            .on_conflict_do_nothing()
            .execute(&mut *connection)
            .await
            .expect("grant shared resource");
    }
}

/// Revokes a link while retaining its row.
///
/// # Panics
///
/// Database failures
pub async fn revoke(pool: &Pool<AsyncPgConnection>, link: ShareLinkKey) {
    let mut connection = pool.get().await.expect("fixture connection");
    diesel::update(share_links::table.find((link.namespace_id, link.id)))
        .set(share_links::revoked_at.eq(TimestampUTC::default()))
        .execute(&mut *connection)
        .await
        .expect("revoke share link");
}

/// Deletes a link and its grants.
///
/// # Panics
///
/// Database failures
pub async fn delete(pool: &Pool<AsyncPgConnection>, link: ShareLinkKey) {
    let mut connection = pool.get().await.expect("fixture connection");
    diesel::delete(share_links::table.find((link.namespace_id, link.id)))
        .execute(&mut *connection)
        .await
        .expect("delete share link");
}

/// Sets the link's expiry deadline.
///
/// # Panics
///
/// Database failures
pub async fn expires_at(
    pool: &Pool<AsyncPgConnection>,
    link: ShareLinkKey,
    deadline: Option<TimestampUTC>,
) {
    let mut connection = pool.get().await.expect("fixture connection");
    diesel::update(share_links::table.find((link.namespace_id, link.id)))
        .set(share_links::expires_at.eq(deadline))
        .execute(&mut *connection)
        .await
        .expect("set share link expiry");
}

/// Removes every resource grant held by a link.
///
/// # Panics
///
/// Database failures
pub async fn revoke_grants(pool: &Pool<AsyncPgConnection>, link: ShareLinkKey) {
    let mut connection = pool.get().await.expect("fixture connection");
    diesel::delete(
        grants::table
            .filter(grants::grantee_namespace_id.eq(link.namespace_id))
            .filter(grants::grantee_id.eq(link.id)),
    )
    .execute(&mut *connection)
    .await
    .expect("delete link grants");
}
