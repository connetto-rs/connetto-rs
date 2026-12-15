use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::spawn_local;
use web_sys::{BroadcastChannel, MessageEvent};

/// Configuration bundle for the logout request handler.
#[derive(Clone)]
pub struct LogoutConfig {
    /// The origin the token and refresh endpoints live under.
    pub auth_base_url: String,
    /// The origin the login navigation goes to, when it differs from the auth origin.
    pub login_base_url: Option<String>,
    /// The provider name the login names.
    pub provider: String,
    /// The app page the login redirect returns to.
    pub redirect_uri: String,
    /// Name of the authentication database.
    pub auth_db_name: String,
    /// Name of the replica database.
    pub replica_db_name: String,
    /// Prefix used to derive stored accounts' replica names.
    pub replica_db_prefix: String,
    /// The worker's unlocked key store.
    pub key_store: std::rc::Rc<crate::auth::IdbKeyStore>,
    /// Content-file wipe namespace, if any.
    pub content_namespace: Option<String>,
    /// Seed used to derive each stored account's content namespace.
    pub content_namespace_seed: Option<String>,
    /// Authenticated account identifier, if any.
    pub account: Option<String>,
}

/// Serve [`crate::auth::LOGOUT_CHANNEL`] for this worker's life.
///
/// A [`crate::builder::WebClientBuilder`] boot calls this itself. Call it directly when assembling a worker by hand.
///
/// # Errors
///
/// [`super::archive_channel::ChannelError::ChannelOpen`] when the channel cannot be opened.
pub fn serve_logout_requests(
    config: LogoutConfig,
    hub: crate::relay::RelayHub,
) -> Result<(), super::archive_channel::ChannelError> {
    let channel = BroadcastChannel::new(crate::auth::LOGOUT_CHANNEL).map_err(|err| {
        super::archive_channel::ChannelError::ChannelOpen {
            operation: "logout channel",
            detail: format!("{err:?}"),
        }
    })?;
    let listener = {
        let requests = std::rc::Rc::new(tokio::sync::Mutex::new(()));
        let channel = channel.clone();
        Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
            let Some(text) = event.data().as_string() else {
                return;
            };
            let Ok(request) = serde_json::from_str::<crate::auth::LogoutMessage>(&text) else {
                return;
            };
            let channel = channel.clone();
            let hub = hub.clone();
            let config = config.clone();
            let requests = std::rc::Rc::clone(&requests);
            spawn_local(async move {
                let _request = requests.lock().await;
                if let Some(reply) = serve_logout(&request, &hub, &config).await {
                    post_logout_reply(&channel, &reply);
                }
            });
        })
    };
    channel.set_onmessage(Some(listener.as_ref().unchecked_ref()));
    listener.forget();
    Ok(())
}

async fn ask_unsynced(hub: &crate::relay::RelayHub) -> Option<crate::auth::PendingWork> {
    match hub.unsynced().await {
        Ok(pending) => Some(pending),
        Err(err) => {
            tracing::error!(error = %err, "db worker: the hub cannot report unsynced work");
            None
        }
    }
}

fn file_id_from_hex(text: &str) -> Option<connetto_file_client::FileId> {
    if text.len() != 64 {
        return None;
    }
    let mut bytes = [0u8; 32];
    for (byte, pair) in bytes.iter_mut().zip(text.as_bytes().chunks(2)) {
        let digits = core::str::from_utf8(pair).ok()?;
        *byte = u8::from_str_radix(digits, 16).ok()?;
    }
    Some(connetto_file_client::FileId::from_bytes(bytes))
}

async fn handle_forget_retired(
    files: &[String],
    hub: &crate::relay::RelayHub,
) -> Option<crate::auth::LogoutMessage> {
    use crate::auth::LogoutMessage;
    let Some(retired) = files
        .iter()
        .map(|file| file_id_from_hex(file))
        .collect::<Option<Vec<_>>>()
    else {
        return Some(LogoutMessage::ForgetFailed {
            files: files.to_vec(),
            detail: "a file identity was not readable".to_owned(),
        });
    };
    match hub.forget_retired_content(retired).await {
        Ok(()) => Some(LogoutMessage::Forgot {
            files: files.to_vec(),
        }),
        Err(err) => Some(LogoutMessage::ForgetFailed {
            files: files.to_vec(),
            detail: err.to_string(),
        }),
    }
}

async fn handle_refused_content(
    hub: &crate::relay::RelayHub,
) -> Option<crate::auth::LogoutMessage> {
    use crate::auth::LogoutMessage;
    use core::fmt::Write;
    match hub.refused_content().await {
        Ok(refusals) => {
            let files = refusals
                .into_iter()
                .map(|(file_id, detail)| {
                    let mut hex = String::with_capacity(64);
                    for b in file_id.as_bytes() {
                        write!(hex, "{b:02x}").expect("writing to a String cannot fail");
                    }
                    (hex, detail)
                })
                .collect();
            Some(LogoutMessage::RefusedFiles { files })
        }
        Err(err) => {
            tracing::error!(error = %err, "db worker: the hub cannot list refused content");
            None
        }
    }
}

async fn handle_retry_refused(
    file_id: &str,
    hub: &crate::relay::RelayHub,
) -> Option<crate::auth::LogoutMessage> {
    use crate::auth::LogoutMessage;
    let Some(fid) = file_id_from_hex(file_id) else {
        return Some(LogoutMessage::RetryRefusalFailed {
            file_id: file_id.to_owned(),
            detail: "the file identity was not readable".to_owned(),
        });
    };
    match hub.retry_refused(fid).await {
        Ok(()) => Some(LogoutMessage::RefusalCleared {
            file_id: file_id.to_owned(),
        }),
        Err(err) => Some(LogoutMessage::RetryRefusalFailed {
            file_id: file_id.to_owned(),
            detail: err.to_string(),
        }),
    }
}

async fn guard_replica_deletion(
    replica_db_name: &str,
    content_namespace: Option<&str>,
    hub: &crate::relay::RelayHub,
    force: bool,
) -> Result<(), Option<crate::auth::LogoutMessage>> {
    let Some(pending) = ask_unsynced(hub).await else {
        return Err(None);
    };
    // Refused before anything changes, so a kept replica keeps its share of
    // the shared store too.
    if !pending.is_empty() && !force {
        return Err(Some(crate::auth::LogoutMessage::Refused { pending }));
    }
    // Out of the shared store while the worker still holds it attached,
    // undoing the shared writes this delete discards (R11 decision 7). A
    // failure leaves the departure owed to the next boot's worker.
    let shared = match hub.leave_shared_store(!pending.unsynced.is_empty()).await {
        Ok(connetto_client::SharedDeparture::LastOut) => crate::storage::SharedWipe::LastOut,
        Ok(
            connetto_client::SharedDeparture::Kept | connetto_client::SharedDeparture::NotShared,
        ) => crate::storage::SharedWipe::Kept,
        Err(err) => {
            tracing::warn!(error = %err, "db worker: leaving the shared store failed, the next boot retries");
            crate::storage::SharedWipe::Depart
        }
    };
    let wipe =
        crate::storage::PendingWipe::new(replica_db_name, content_namespace.map(ToOwned::to_owned))
            .with_shared(shared);
    crate::storage::mark_wipe_pending(&wipe, &pending, force)
        .await
        .map_err(|err| match err {
            crate::storage::WipeError::Unsynced(pending) => {
                Some(crate::auth::LogoutMessage::Refused { pending })
            }
            other => {
                tracing::error!(error = %other, "db worker: marking the replica for deletion failed");
                None
            }
        })
}

fn post_logout_reply(channel: &BroadcastChannel, reply: &crate::auth::LogoutMessage) {
    match serde_json::to_string(reply) {
        Ok(encoded) => {
            let _ = channel.post_message(&JsValue::from_str(&encoded));
        }
        Err(err) => {
            tracing::error!(error = %err, "db worker: encoding a logout reply failed");
        }
    }
}

/// Handle one logout-channel request, returning the reply or `None` for non-request traffic.
async fn serve_logout(
    request: &crate::auth::LogoutMessage,
    hub: &crate::relay::RelayHub,
    config: &LogoutConfig,
) -> Option<crate::auth::LogoutMessage> {
    use crate::auth::LogoutMessage;
    let (delete, force) = match request {
        LogoutMessage::Unsynced => {
            let pending = ask_unsynced(hub).await?;
            return Some(LogoutMessage::Pending { pending });
        }
        LogoutMessage::Logout { delete, force } => (*delete, *force),
        LogoutMessage::ForgetStored { account, force } => {
            let account = account.clone();
            return Some(match forget_stored(&account, *force, hub, config).await {
                Ok(failed) => LogoutMessage::StoredDone { account, failed },
                Err(refusal) => LogoutMessage::StoredRefused { account, refusal },
            });
        }
        LogoutMessage::ForgetRetired { files } => {
            return handle_forget_retired(files, hub).await;
        }
        LogoutMessage::RefusedContent => {
            return handle_refused_content(hub).await;
        }
        LogoutMessage::RetryRefused { file_id } => {
            return handle_retry_refused(file_id, hub).await;
        }
        LogoutMessage::Pending { .. }
        | LogoutMessage::StoredRefused { .. }
        | LogoutMessage::StoredDone { .. }
        | LogoutMessage::Done { .. }
        | LogoutMessage::Refused { .. }
        | LogoutMessage::Forgot { .. }
        | LogoutMessage::ForgetFailed { .. }
        | LogoutMessage::RefusedFiles { .. }
        | LogoutMessage::RefusalCleared { .. }
        | LogoutMessage::RetryRefusalFailed { .. } => {
            return None;
        }
    };
    // Guard before revoke: a refused delete must leave the session intact.
    if delete
        && let Err(reply) = guard_replica_deletion(
            &config.replica_db_name,
            config.content_namespace.as_deref(),
            hub,
            force,
        )
        .await
    {
        return reply;
    }
    match logout_locally(
        &config.auth_base_url,
        config.login_base_url.as_deref(),
        &config.provider,
        &config.redirect_uri,
        &config.auth_db_name,
        config.account.as_deref(),
    )
    .await
    {
        Ok(()) => {}
        Err(err) => tracing::warn!(
            error = %err,
            "db worker: the session revoke failed, local state cleared anyway"
        ),
    }
    Some(LogoutMessage::Done { deleted: delete })
}

/// Revoke the session and drop the account from the index.
///
/// No key store is involved: the credential this revokes is the `HttpOnly`
/// cookie the browser carries, and the index beside it is plain.
async fn logout_locally(
    auth_base_url: &str,
    login_base_url: Option<&str>,
    provider: &str,
    redirect_uri: &str,
    auth_db_name: &str,
    account: Option<&str>,
) -> Result<(), crate::auth::AuthError> {
    let storage = crate::storage::ReplicaStorage::install().await?;
    let handle = crate::workers::session::AccountStoreHandle {
        db_name: auth_db_name,
        storage: &storage,
    };
    let store = crate::workers::session::open_account_store(&handle)?;
    let auth = connetto_client::Auth::new(auth_base_url, provider)
        .with_login_origin(login_base_url.map(str::to_owned));
    crate::auth::BrowserAuthenticator::new(&auth, redirect_uri, account.map(ToOwned::to_owned))
        .logout(&store)
        .await
}

/// Read a closed replica without attaching the live shared store.
async fn stored_work(
    storage: &crate::storage::ReplicaStorage,
    keys: &crate::auth::IdbKeyStore,
    name: &str,
) -> Result<(crate::auth::PendingWork, Vec<Vec<u8>>), crate::auth::AuthError> {
    use connetto_core::traits::ReplicaKeyStore;
    use diesel::Connection;

    if !storage.exists(name) {
        return Ok((crate::auth::PendingWork::default(), Vec::new()));
    }
    let key = keys
        .load(name)
        .await?
        .ok_or_else(|| crate::auth::AuthError::Store("replica key is missing".to_owned()))?;
    let mut connection = diesel::SqliteConnection::establish(&storage.db_url(name))
        .map_err(|error| crate::auth::AuthError::Store(error.to_string()))?;
    connetto_client::cipher::unlock(&mut connection, &key)
        .map_err(|error| crate::auth::AuthError::Store(error.to_string()))?;
    let work = connetto_client::stored_replica_work(&mut connection)
        .map_err(|error| crate::auth::AuthError::Store(error.to_string()))?;
    let files = (connetto_file_client::content_hooks().unsynced)(&mut connection)
        .map_err(|error| crate::auth::AuthError::Store(error.to_string()))?;
    let mut pending = crate::auth::PendingWork {
        unsynced: work.unsynced,
        ..crate::auth::PendingWork::default()
    };
    for file in files {
        if file.major.is_some() {
            pending.held_files += 1;
        } else {
            pending.content_files += 1;
        }
    }
    Ok((pending, work.changesets))
}

/// Depart a stored account before destroying any of its recoverable state.
async fn forget_stored(
    account: &str,
    force: bool,
    hub: &crate::relay::RelayHub,
    config: &LogoutConfig,
) -> Result<Vec<crate::auth::StoredForgetFailure>, crate::auth::StoredForgetRefusal> {
    use crate::auth::{AccountStore, StoredForgetFailure, StoredForgetRefusal};
    use crate::storage::{PendingWipe, WipeProgress};

    if config.account.as_deref() == Some(account) {
        return Err(StoredForgetRefusal::LiveAccount);
    }
    let unreadable =
        |error: crate::auth::AuthError| StoredForgetRefusal::Unreadable(error.to_string());
    let storage = crate::storage::ReplicaStorage::install()
        .await
        .map_err(unreadable)?;
    storage.reserve(2).await.map_err(unreadable)?;
    {
        let accounts =
            AccountStore::open(&storage.db_url(&config.auth_db_name)).map_err(unreadable)?;
        if !accounts
            .accounts()
            .map_err(unreadable)?
            .iter()
            .any(|stored| stored == account)
        {
            return Err(StoredForgetRefusal::UnknownAccount);
        }
    }
    let identity = connetto_client::decode_identity(account)
        .map_err(|error| StoredForgetRefusal::Unreadable(error.to_string()))?;
    let name = connetto_client::replica_db_name(&config.replica_db_prefix, &identity)
        .map_err(|error| StoredForgetRefusal::Unreadable(error.to_string()))?;
    let keys = config.key_store.as_ref();
    let (pending, changesets) = match stored_work(&storage, keys, &name).await {
        Ok(work) => work,
        Err(error) if !force => return Err(unreadable(error)),
        Err(_) => (crate::auth::PendingWork::default(), Vec::new()),
    };
    if !pending.is_empty() && !force {
        return Err(StoredForgetRefusal::Pending(pending));
    }
    hub.forget_shared_identity(name.clone(), changesets)
        .await
        .map_err(|error| StoredForgetRefusal::Shared(error.to_string()))?;
    let mut failed = Vec::new();
    let mut index_cleared = true;
    if let Err(error) = logout_locally(
        &config.auth_base_url,
        config.login_base_url.as_deref(),
        &config.provider,
        &config.redirect_uri,
        &config.auth_db_name,
        Some(account),
    )
    .await
    {
        index_cleared = !matches!(error, crate::auth::AuthError::Store(_));
        failed.push(if index_cleared {
            StoredForgetFailure::Revoke(error.to_string())
        } else {
            StoredForgetFailure::Storage(error.to_string())
        });
    }
    let namespace = config
        .content_namespace_seed
        .as_deref()
        .map(|seed| super::helpers::content_store_namespace(seed, &name));
    let wipe = PendingWipe::new(&name, namespace).with_account(account);
    if let Err(error) = crate::storage::mark_wipe_pending(&wipe, &pending, force).await {
        failed.push(StoredForgetFailure::Storage(error.to_string()));
        return Ok(failed);
    }
    let result = match crate::storage::wipe_replica(
        &storage,
        keys,
        &name,
        wipe.content_namespace.as_deref(),
        &pending,
        force,
    )
    .await
    {
        Ok(_) if !index_cleared => return Ok(failed),
        Ok(WipeProgress::Complete) => crate::storage::acknowledge_pending_wipe(&wipe).await,
        Ok(WipeProgress::ContentPending) => {
            failed.push(StoredForgetFailure::Storage(
                "content deletion remains pending".to_owned(),
            ));
            crate::storage::defer_pending_content_wipe(&wipe).await
        }
        Err(error) => {
            failed.push(StoredForgetFailure::Storage(error.to_string()));
            return Ok(failed);
        }
    };
    if let Err(error) = result {
        failed.push(StoredForgetFailure::Storage(error.to_string()));
    }
    Ok(failed)
}
