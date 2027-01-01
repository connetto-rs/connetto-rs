//! The bot registry (R91) on connetto-schema's core tables, the codes that
//! register an app's key and list, the list versions and the installations
//! that serve organizations.
//!
//! The deployment names the calls through the [`ConnettoBotSchema`] member
//! of its [`ConnettoSchema`](crate::schema::ConnettoSchema), [`CoreBots`] by
//! default. [`pg_bot_registry`] runs the registration over it on the owner
//! pool.

pub mod schema;

pub use schema::{
    ConnettoBotSchema, CoreBots, Installation, InstalledApp, KeyRegistration, ListEntry, ListRow,
    PgBotRegistry, Registered, RegistryError, Statement, Verb, pg_bot_registry,
};
