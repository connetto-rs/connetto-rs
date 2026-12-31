//! Binding the policy functions to another identity for one guarded scope.

use diesel::SqliteConnection;

use crate::ClientError;

/// The values the policy functions answer with before the bind, restored on
/// the guard's drop.
struct RestoreValues {
    caller: Option<(String, Option<rosetta_uuid::Uuid>)>,
    subjects: Option<(String, Option<String>)>,
    verified_email: Option<String>,
}

/// Binds the policy functions to one author for the life of the guard and
/// restores the receiver's own values on drop (R77 decision 4), the
/// `adopt_relay_identity` mechanism with an RAII restore. The author's
/// `NULL` subjects make every share-key arm deny, as its `NULL` verified email
/// makes every email arm deny, the receiver's restored bot list the
/// wildcard the open registered, and its restored app pairs the `NULL` a
/// replica acting through no app answers.
pub(crate) struct AuthorBinding<'s> {
    pub(crate) db: &'s mut SqliteConnection,
    restore: RestoreValues,
}

impl<'s> AuthorBinding<'s> {
    /// Bind the caller, app pair and bot-list functions to the author's
    /// `account`, `acting_app` and `bot_list`, an absent one answering
    /// `NULL`, and the subjects and verified email functions to `NULL`, the
    /// receiver's own `caller`, `subjects` and `verified_email` values
    /// restored when the guard drops.
    pub(crate) fn new(
        db: &'s mut SqliteConnection,
        account: Option<&rosetta_uuid::Uuid>,
        acting_app: Option<&connetto_core::auth::ActingApp>,
        bot_list: Option<&str>,
        caller: Option<&(String, Option<rosetta_uuid::Uuid>)>,
        subjects: Option<&(String, Option<String>)>,
        verified_email: Option<&str>,
    ) -> Result<Self, ClientError> {
        let restore = RestoreValues {
            caller: caller.cloned(),
            subjects: subjects.cloned(),
            verified_email: verified_email.map(str::to_owned),
        };
        if let Some((function, _)) = caller {
            crate::register_caller(db, function, account.copied())?;
        }
        if let Some((function, _)) = subjects {
            crate::register_link_ids(db, function, None)?;
        }
        crate::register_bot_list(db, bot_list.map(str::to_owned))?;
        crate::register_acting_app(db, acting_app)?;
        crate::register_verified_email(db, None)?;
        Ok(Self { db, restore })
    }
}

impl Drop for AuthorBinding<'_> {
    fn drop(&mut self) {
        let RestoreValues {
            caller,
            subjects,
            verified_email,
        } = &self.restore;
        let restored: Result<(), ClientError> = (|| {
            if let Some((function, identity)) = caller {
                crate::register_caller(self.db, function, *identity)?;
            }
            if let Some((function, rendered)) = subjects {
                crate::register_link_ids(self.db, function, rendered.clone())?;
            }
            crate::register_bot_list(self.db, Some(connetto_core::BOT_LIST_WILDCARD.to_owned()))?;
            crate::register_acting_app(self.db, None)?;
            crate::register_verified_email(self.db, verified_email.clone())?;
            Ok(())
        })();
        if let Err(err) = restored {
            tracing::warn!(%err, "restoring the receiver's policy functions");
        }
    }
}
