//! Caller bindings for content tickets.

use std::borrow::Cow;

use connetto_core::auth::{
    ActingApp, ContentCaller, DEFAULT_LINK_IDS_SETTING, DEFAULT_USER_SETTING, KindRoles,
    NamespacedId, UnsetSettings,
};
use diesel_async::{AsyncPgConnection, RunQueryDsl};

use crate::error::ServerError;
use crate::functions;
use crate::ticket::TicketPayload;

/// The caller settings and roles used for content authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerSettings {
    /// The setting the identity is bound to.
    pub user: String,
    /// Which of the two the deployment's policies may find unset, as the
    /// server's schema declares it.
    pub unset: UnsetSettings,
    /// The role each kind of caller acts as while the deployment's
    /// visibility function answers it, so the policies written for that kind
    /// apply. `None` answers every caller as the reader role itself, for a
    /// deployment without kind roles.
    pub kind_roles: Option<KindRoles>,
}

impl Default for CallerSettings {
    fn default() -> Self {
        Self {
            user: DEFAULT_USER_SETTING.to_owned(),
            unset: UnsetSettings::ALWAYS_BOUND,
            kind_roles: None,
        }
    }
}

/// Bind every caller value of `caller` for the rest of the transaction.
///
/// A value the caller does not hold takes `''` when the deployment declared it
/// may be unset, and the absent marker otherwise, which no row can carry, so
/// a comparison against it is false. Leaving it unbound instead would read as
/// `''` to the next caller on a pooled connection, because Postgres keeps the
/// placeholder for the life of the session once anything has bound it. The
/// bot list is always held, the wildcard for a caller holding no login, the
/// verified email binds `''` for a caller whose ticket carries none, and the
/// installation and app pairs bind as [`ActingApp::bindings`] renders them.
pub(crate) async fn bind_caller(
    conn: &mut AsyncPgConnection,
    settings: &CallerSettings,
    caller: &ContentCaller,
) -> Result<(), diesel::result::Error> {
    let link_ids = caller
        .link_ids()
        .unwrap_or_else(|| settings.unset.absent_link_ids().to_owned());
    let user = caller
        .identity()
        .map_or_else(String::new, ToString::to_string);
    let [
        (installation_namespace_setting, _),
        (installation_setting, _),
        (app_namespace_setting, _),
        (app_setting, _),
    ] = connetto_core::ACTING_APP_SETTINGS;
    let [installation_namespace, installation, app_namespace, app] =
        ActingApp::bindings(caller.acting_app());
    diesel::select((
        functions::set_config(&settings.user, user, true),
        functions::set_config(DEFAULT_LINK_IDS_SETTING, link_ids.as_str(), true),
        functions::set_config(connetto_core::BOT_LIST_SETTING, caller.bot_list(), true),
        functions::set_config(
            connetto_core::VERIFIED_EMAIL_SETTING,
            caller.verified_email_binding(),
            true,
        ),
        functions::set_config(
            installation_namespace_setting,
            installation_namespace.as_str(),
            true,
        ),
        functions::set_config(installation_setting, installation.as_str(), true),
        functions::set_config(app_namespace_setting, app_namespace.as_str(), true),
        functions::set_config(app_setting, app.as_str(), true),
    ))
    .get_result::<(
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
    )>(conn)
    .await
    .map(drop)
}

/// The attribution of an app caller, the pair it owns rows under as
/// [`ActingApp::storage_key`] names it, spelled as a share link is.
fn app_attribution(pair: NamespacedId) -> String {
    serde_json::to_string(&pair).expect("a pair serializes")
}

/// The files among `file_ids` the deployment's `connetto_visible_files` lets
/// the bound caller see, asked as the caller's kind role and answered back
/// under the reader role, which connetto's own file tables are granted to.
/// Runs inside the transaction [`bind_caller`] bound.
pub(crate) async fn visible_files(
    conn: &mut AsyncPgConnection,
    settings: &CallerSettings,
    caller: &ContentCaller,
    file_ids: Vec<Vec<u8>>,
) -> Result<Vec<Vec<u8>>, diesel::result::Error> {
    let Some(kind_roles) = &settings.kind_roles else {
        return diesel::select(functions::connetto_visible_files(file_ids))
            .get_result(conn)
            .await;
    };
    diesel::select(functions::set_config(
        "role",
        kind_roles.role(caller.kind()),
        true,
    ))
    .execute(conn)
    .await?;
    let visible = diesel::select(functions::connetto_visible_files(file_ids))
        .get_result(conn)
        .await?;
    diesel::select(functions::set_config("role", "none", true))
        .execute(conn)
        .await?;
    Ok(visible)
}

/// Identifies the caller's manifest ownership.
///
/// # Errors
///
/// Returns `ServerError::NotFound` when the caller holds neither an identity nor a link.
pub(crate) fn manifest_key(
    _settings: &CallerSettings,
    caller: &ContentCaller,
) -> Result<String, ServerError> {
    caller.storage_key().ok_or(ServerError::NotFound)
}

/// The key a write ticket's upload is recorded and metered under: the
/// owner's for a carried upload (R79 decision 17), else the caller's own as
/// [`manifest_key`] renders it.
///
/// # Errors
///
/// As [`manifest_key`] for an upload the caller makes for itself.
pub(crate) fn upload_key(
    settings: &CallerSettings,
    ticket: &TicketPayload,
) -> Result<String, ServerError> {
    ticket.carry.as_ref().map_or_else(
        || manifest_key(settings, &ticket.caller),
        |carry| Ok(carry.storage_key()),
    )
}

/// Everyone the setter is told a write ticket's commit belongs to: the owner
/// of a carried upload, else the caller as [`attributions`] names it.
///
/// # Errors
///
/// As [`attributions`] for an upload the caller makes for itself.
pub(crate) fn upload_attributions(
    ticket: &TicketPayload,
) -> Result<Vec<Cow<'_, str>>, ServerError> {
    match &ticket.carry {
        Some(carry) => Ok(vec![Cow::Owned(carry.owner.to_string())]),
        None => attributions(&ticket.caller),
    }
}

/// Encodes the setter's caller as identity text or one serialized link per attribution.
///
/// # Errors
///
/// [`ServerError::NotFound`] when the ticket's caller holds no identity, no
/// acting app and no link.
///
/// # Panics
///
/// Panics if serialization of a share link fails.
pub(crate) fn attributions(caller: &ContentCaller) -> Result<Vec<Cow<'_, str>>, ServerError> {
    let attributions = match (caller.identity(), caller.acting_app()) {
        (Some(identity), _) => vec![Cow::Owned(identity.to_string())],
        (None, Some(acting_app)) => vec![Cow::Owned(app_attribution(
            acting_app
                .installation()
                .unwrap_or_else(|| acting_app.app()),
        ))],
        (None, None) => caller
            .links()
            .iter()
            .map(|link| Cow::Owned(serde_json::to_string(link).expect("share links serialize")))
            .collect::<Vec<_>>(),
    };
    if attributions.is_empty() {
        return Err(ServerError::NotFound);
    }
    Ok(attributions)
}

/// Recovers the attributions encoded in a manifest key.
///
/// # Panics
///
/// Panics when a stored link key contains invalid link data.
pub(crate) fn attributions_of_key<'k>(
    _settings: &CallerSettings,
    key: &'k str,
) -> Vec<Cow<'k, str>> {
    if let Some(identity) = key.strip_prefix("user:") {
        return vec![Cow::Borrowed(identity)];
    }
    if let Some(pair) = key
        .strip_prefix("installation:")
        .or_else(|| key.strip_prefix("app:"))
    {
        let (namespace_id, id) = pair
            .split_once('/')
            .expect("a stored pair names its namespace");
        return vec![Cow::Owned(app_attribution(NamespacedId {
            namespace_id: namespace_id.parse().expect("a stored namespace is a uuid"),
            id: id.parse().expect("a stored id is a uuid"),
        }))];
    }
    key.strip_prefix("keys:")
        .map(|keys| {
            serde_json::from_str::<Vec<connetto_core::auth::ShareLinkKey>>(keys)
                .expect("stored share links are valid")
                .into_iter()
                .map(|link| {
                    Cow::Owned(serde_json::to_string(&link).expect("share links serialize"))
                })
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(name: &str) -> rosetta_uuid::Uuid {
        uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, name.as_bytes()).into()
    }

    fn round_trip(caller: &ContentCaller) -> Vec<String> {
        let settings = CallerSettings::default();
        let key = manifest_key(&settings, caller).expect("a caller with a half owns a key");
        attributions_of_key(&settings, &key)
            .into_iter()
            .map(Cow::into_owned)
            .collect()
    }

    fn owned(caller: &ContentCaller) -> Vec<String> {
        attributions(caller)
            .expect("a caller with a half is attributed")
            .into_iter()
            .map(std::borrow::Cow::into_owned)
            .collect()
    }

    #[test]
    fn every_caller_shape_round_trips_to_its_attributions() {
        for caller in [
            ContentCaller::new(
                Some(user("alice")),
                Some(connetto_core::SessionId::from_token_hash("alice")),
                None,
                connetto_core::BOT_LIST_WILDCARD.to_owned(),
            ),
            ContentCaller::new(
                None,
                None,
                [connetto_core::auth::ShareLinkKey {
                    namespace_id: user("namespace"),
                    id: user("first"),
                }],
                connetto_core::BOT_LIST_WILDCARD.to_owned(),
            ),
            ContentCaller::new(
                None,
                None,
                [
                    connetto_core::auth::ShareLinkKey {
                        namespace_id: user("namespace"),
                        id: user("first"),
                    },
                    connetto_core::auth::ShareLinkKey {
                        namespace_id: user("namespace"),
                        id: user("second"),
                    },
                ],
                connetto_core::BOT_LIST_WILDCARD.to_owned(),
            ),
            ContentCaller::new(None, None, None, String::new()).with_acting_app(Some(
                ActingApp::new(
                    NamespacedId {
                        namespace_id: user("namespace"),
                        id: user("app"),
                    },
                    None,
                ),
            )),
            ContentCaller::new(None, None, None, "t:read".to_owned()).with_acting_app(Some(
                ActingApp::new(
                    NamespacedId {
                        namespace_id: user("namespace"),
                        id: user("app"),
                    },
                    Some(NamespacedId {
                        namespace_id: user("namespace"),
                        id: user("installation"),
                    }),
                ),
            )),
        ] {
            assert_eq!(round_trip(&caller), owned(&caller), "{caller:?}");
        }
    }

    #[test]
    fn a_key_of_neither_shape_names_nobody() {
        assert_eq!(
            attributions_of_key(&CallerSettings::default(), "alice"),
            Vec::<Cow<'_, str>>::new()
        );
    }
}
