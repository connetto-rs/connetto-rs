//! Build-time schema pipeline for the shared demo support crate.
//!
//! The crate shares the deployment's synced schema, policies and roles and
//! the demos' local tier, so its `client` feature runs the schema step over
//! those four, with the public `products` catalogue in the device's shared store
//! (R11). A build without that feature holds no schema. The tier history in
//! `tier_history` is written by `demo-schema export-tier --schema
//! examples/deployment/schema.sql --tier examples/demo-support/frontend.sql
//! --dir examples/demo-support/tier_history`.

fn main() {
    #[cfg(feature = "client")]
    {
        connetto_translate::emit::<String>(
            [
                std::path::Path::new("../deployment/schema.sql"),
                std::path::Path::new("../deployment/policies.sql"),
                std::path::Path::new("../deployment/roles.sql"),
            ],
            connetto_schema::SQL,
            "connetto_reader",
            connetto_translate::KindRoles::defaults(),
            connetto_translate::UnsetSettings::ALWAYS_BOUND,
            &connetto_translate::Acknowledgements::new()
                .with_core()
                .with(
                    connetto_translate::WarningPlace::table("team_notes"),
                    "team notes belong to signed-in team members, an anonymous caller reads none",
                ),
            Some(&connetto_translate::TierSource::new(
                "frontend.sql",
                "tier_history",
            )),
            &["products"],
        )
        .expect("translate the demo schema");
    }
}
