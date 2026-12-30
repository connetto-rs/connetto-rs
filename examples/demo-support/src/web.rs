//! The browser pieces every browser demo carries identically.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Duration, SystemTime};

use connetto_client::{
    AccountChoice, Auth, ExportScope, NoGate, SyncTuning, reconnect::ReconnectPolicy,
    teardown::expiry_warning,
};
use connetto_core::Custody;
use connetto_web::auth::{AuthError, LogoutOutcome, PendingWork};
use connetto_web::builder::WebClientBuilder;
use connetto_web::{LOGIN_CHANNEL, workers};
use wasm_bindgen::JsCast;
use wasm_bindgen::JsValue;
use wasm_bindgen::closure::Closure;
use web_sys::{BroadcastChannel, MessageEvent};

/// The OPFS file holding the worker's durable synced replica, the base name the worker appends the identity hash to.
pub const DB_NAME: &str = "connetto-relay.sqlite";
/// The OPFS file holding the worker-only refresh token.
pub const AUTH_DB: &str = "connetto-auth.sqlite";
/// The shared leader lock every window of this app races.
pub const LEADER_LOCK: &str = "connetto-demo-leader";
/// The channel the page uses to answer the worker's provider query at each boot.
pub const DEMO_PROVIDER_CHANNEL: &str = "connetto-demo-provider";
/// The OIDC provider the dev stack registers, the fallback a silent page answers with.
pub const AUTH_PROVIDER: &str = "dev_idp";
/// The file name the export download is offered under.
pub const EXPORT_FILE_NAME: &str = "connetto-local-data.zip";
/// The `localStorage` key holding the account the last successful sign-in used.
pub const STORED_ACCOUNT_KEY: &str = "connetto-demo-last-account";
/// The channel the worker uses to broadcast the booted session to every page.
pub const UID_CHANNEL: &str = "connetto-demo-uid";

/// The one build the worker boots from and every window attaches through.
pub fn demo_builder() -> WebClientBuilder {
    WebClientBuilder::new(crate::DEMO_WS_URL, crate::demo_schema())
        .with_tuning(SyncTuning::default().with_trim_threshold(5))
        .with_reconnect(
            ReconnectPolicy::new()
                .with_initial_backoff(Duration::from_millis(100))
                .with_max_backoff(Duration::from_secs(2)),
        )
        .with_upstream("db-upstream", crate::DEMO_QUERY)
        .with_upstream("db-photo-users", "SELECT * FROM users")
        .with_upstream("db-photo-resources", "SELECT * FROM resources")
        .with_upstream("db-photo-user-grants", "SELECT * FROM user_grants")
        .with_upstream("db-photos-upstream", crate::PHOTO_QUERY)
        .with_upstream("db-products-upstream", crate::PRODUCT_QUERY)
        .with_content_namespace("connetto-photo-content")
        .with_content_heal_lost(
            "SELECT content_id FROM photos WHERE content_state = 'lost'",
            "content_id",
        )
        .with_content_heal_lost(
            "SELECT thumb_id FROM photos WHERE thumb_state = 'lost'",
            "thumb_id",
        )
}

/// Ask the page which OIDC provider to use for this boot, falling back to [`AUTH_PROVIDER`] after 200 ms of silence.
pub async fn ask_provider() -> String {
    let Ok(ch) = BroadcastChannel::new(DEMO_PROVIDER_CHANNEL) else {
        return AUTH_PROVIDER.to_owned();
    };
    let received: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));
    let received_clone = Rc::clone(&received);
    let on_msg = Closure::<dyn FnMut(MessageEvent)>::new(move |e: MessageEvent| {
        if let Some(text) = e.data().as_string()
            && text != "provider?"
        {
            *received_clone.borrow_mut() = Some(text);
        }
    });
    ch.set_onmessage(Some(on_msg.as_ref().unchecked_ref()));
    let _ = ch.post_message(&JsValue::from_str("provider?"));
    for _ in 0..8 {
        workers::sleep(Duration::from_millis(25)).await;
        if received.borrow().is_some() {
            break;
        }
    }
    ch.set_onmessage(None);
    ch.close();
    drop(on_msg);
    received
        .borrow()
        .clone()
        .unwrap_or_else(|| AUTH_PROVIDER.to_owned())
}

/// The page side of the provider handshake, answering the worker's `provider?` on each boot.
pub struct ProviderListener {
    channel: BroadcastChannel,
    on_message: Closure<dyn FnMut(MessageEvent)>,
}

impl ProviderListener {
    /// Listen on the provider channel and answer with the dev provider.
    #[must_use]
    #[expect(
        clippy::new_without_default,
        reason = "constructing it arms the channel listener"
    )]
    pub fn new() -> Self {
        let channel = BroadcastChannel::new(DEMO_PROVIDER_CHANNEL).expect("provider channel");
        let reply = channel.clone();
        let on_message = Closure::<dyn FnMut(MessageEvent)>::new(move |e: MessageEvent| {
            if e.data().as_string().as_deref() == Some("provider?") {
                let _ = reply.post_message(&JsValue::from_str(AUTH_PROVIDER));
            }
        });
        channel.set_onmessage(Some(on_message.as_ref().unchecked_ref()));
        Self {
            channel,
            on_message,
        }
    }

    /// Stop answering and close the channel.
    pub fn close(self) {
        self.channel.set_onmessage(None);
        self.channel.close();
        drop(self.on_message);
    }
}

/// The page side of the login channel, handing the worker's parked login URL to a callback.
pub struct LoginUrlListener {
    channel: BroadcastChannel,
    on_message: Closure<dyn FnMut(MessageEvent)>,
}

impl LoginUrlListener {
    /// Listen on the login channel and call `on_url` with the URL a login request carries.
    #[must_use]
    pub fn new<F>(on_url: F) -> Self
    where
        F: FnMut(String) + 'static,
    {
        let channel = BroadcastChannel::new(LOGIN_CHANNEL).expect("login channel");
        let on_url = RefCell::new(on_url);
        let on_message = Closure::<dyn FnMut(MessageEvent)>::new(move |e: MessageEvent| {
            let Some(text) = e.data().as_string() else {
                return;
            };
            let Ok(obj) = js_sys::JSON::parse(&text) else {
                return;
            };
            let Some(kind) = js_sys::Reflect::get(&obj, &JsValue::from_str("kind"))
                .ok()
                .and_then(|v| v.as_string())
            else {
                return;
            };
            if kind != "request" {
                return;
            }
            let Some(url) = js_sys::Reflect::get(&obj, &JsValue::from_str("url"))
                .ok()
                .and_then(|v| v.as_string())
            else {
                return;
            };
            on_url.borrow_mut()(url);
        });
        channel.set_onmessage(Some(on_message.as_ref().unchecked_ref()));
        Self {
            channel,
            on_message,
        }
    }

    /// Stop listening and close the channel.
    pub fn close(self) {
        self.channel.set_onmessage(None);
        self.channel.close();
        drop(self.on_message);
    }
}

/// What a page posts on [`UID_CHANNEL`] to ask for the booted session, so a
/// window opened after the boot learns it as well.
pub const SESSION_ASK: &str = "session?";

/// The booted session's uid, account key and deadline as one JS object.
fn session_object(
    identity: Option<rosetta_uuid::Uuid>,
    account: Option<&str>,
    session_expires_at: Option<u64>,
) -> js_sys::Object {
    let obj = js_sys::Object::new();
    if let Some(uid) = identity {
        let uid = JsValue::from_str(&uid.to_string());
        let _ = js_sys::Reflect::set(&obj, &JsValue::from_str("uid"), &uid);
    }
    if let Some(acc) = account {
        let _ = js_sys::Reflect::set(&obj, &JsValue::from_str("account"), &JsValue::from_str(acc));
    }
    if let Some(secs) = session_expires_at {
        // Unix seconds fit f64 exactly, 2^53 is far above any plausible deadline.
        debug_assert!(
            secs <= (1u64 << 53),
            "session_expires_at exceeds f64 exact range"
        );
        let _ = js_sys::Reflect::set(
            &obj,
            &JsValue::from_str("session_expires_at"),
            &JsValue::from_f64(secs as f64),
        );
    }
    obj
}

/// The worker's channel and handler answering [`SESSION_ASK`].
type SessionAnswer = (BroadcastChannel, Closure<dyn FnMut(MessageEvent)>);

thread_local! {
    /// The worker's answer to the pages' session asks, armed once its boot lands.
    static SESSION_ANSWER: RefCell<Option<SessionAnswer>> = const { RefCell::new(None) };
}

/// The worker side of the boot-session broadcast. It posts the booted
/// session's uid, account key and deadline to every page in one JS object,
/// and answers every later [`SESSION_ASK`] with the same object for the rest
/// of the worker's life.
pub fn broadcast_boot_session(
    identity: Option<rosetta_uuid::Uuid>,
    account: Option<&str>,
    session_expires_at: Option<u64>,
) {
    let Ok(channel) = BroadcastChannel::new(UID_CHANNEL) else {
        return;
    };
    let session = session_object(identity, account, session_expires_at);
    let _ = channel.post_message(&session);
    let answer = channel.clone();
    let on_message = Closure::<dyn FnMut(MessageEvent)>::new(move |e: MessageEvent| {
        if e.data().as_string().as_deref() == Some(SESSION_ASK) {
            let _ = answer.post_message(&session);
        }
    });
    channel.set_onmessage(Some(on_message.as_ref().unchecked_ref()));
    SESSION_ANSWER.with(|cell| {
        if let Some((previous, _)) = cell.borrow_mut().replace((channel, on_message)) {
            previous.close();
        }
    });
}

/// A JS number as the whole seconds it names, `0` when it cannot round-trip
/// safely, so a malformed broadcast cannot forge a far-future deadline.
fn f64_to_u64(v: f64) -> u64 {
    // `u64::MAX as f64` rounds up to 2^64, so a value at or above it would
    // saturate on `as u64` and must be rejected.
    const MAX: f64 = u64::MAX as f64;
    if v.is_finite() && (0.0..MAX).contains(&v) {
        v as u64 // deliberate truncation, fractional part dropped
    } else {
        0
    }
}

/// The page side of the boot-session broadcast, passing the worker's uid,
/// account key and deadline to a callback.
pub struct BootSessionListener {
    channel: BroadcastChannel,
    on_message: Closure<dyn FnMut(MessageEvent)>,
}

impl BootSessionListener {
    /// Listen on the boot channel and call `on_session` with the broadcast's
    /// uid, account key and deadline, each `None` when absent, then ask a
    /// worker that already booted to post its session again.
    #[must_use]
    pub fn new<F>(on_session: F) -> Self
    where
        F: FnMut(Option<String>, Option<String>, Option<u64>) + 'static,
    {
        let channel = BroadcastChannel::new(UID_CHANNEL).expect("boot session channel");
        let on_session = RefCell::new(on_session);
        let on_message = Closure::<dyn FnMut(MessageEvent)>::new(move |e: MessageEvent| {
            let data = e.data();
            // Another page's ask arrives here too, and carries no session.
            if !data.is_object() {
                return;
            }
            let uid = js_sys::Reflect::get(&data, &JsValue::from_str("uid"))
                .ok()
                .and_then(|v| v.as_string());
            let account = js_sys::Reflect::get(&data, &JsValue::from_str("account"))
                .ok()
                .and_then(|v| v.as_string());
            let expires_at = js_sys::Reflect::get(&data, &JsValue::from_str("session_expires_at"))
                .ok()
                .and_then(|v| v.as_f64())
                .map(f64_to_u64);
            on_session.borrow_mut()(uid, account, expires_at);
        });
        channel.set_onmessage(Some(on_message.as_ref().unchecked_ref()));
        let _ = channel.post_message(&JsValue::from_str(SESSION_ASK));
        Self {
            channel,
            on_message,
        }
    }

    /// Stop listening and close the channel.
    pub fn close(self) {
        self.channel.set_onmessage(None);
        self.channel.close();
        drop(self.on_message);
    }
}

/// The answer the user gives a parked account picker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountAnswer {
    /// Sign in as the named stored account.
    Stored(String),
    /// Start a fresh interactive login.
    New,
}

/// The account-choice policy every browser demo runs. A single stored
/// account signs in directly, and several park until the user answers,
/// polling the answer source every 50 ms.
pub async fn choose_account(
    accounts: &[String],
    offer: impl Fn(),
    mut answer: impl FnMut() -> Option<AccountAnswer>,
) -> AccountChoice {
    if accounts.len() <= 1 {
        return AccountChoice::LastUsed;
    }
    offer();
    loop {
        if let Some(choice) = answer() {
            return match choice {
                AccountAnswer::Stored(key) => AccountChoice::Account(key),
                AccountAnswer::New => AccountChoice::New,
            };
        }
        workers::sleep(Duration::from_millis(50)).await;
    }
}

/// How far ahead of the session deadline the expiry warning starts.
const EXPIRY_LEAD: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// Ask the worker for the expiry warning line for the session that lapses at
/// `secs` unix seconds, the browser wording, `None` to clear the warning.
pub async fn expiry_warn_for_session(secs: u64) -> Option<String> {
    let Ok(pending) = connetto_web::auth::request_unsynced().await else {
        return None;
    };
    let now_f64 = js_sys::Date::now();
    // `Date::now()` is always finite and non-negative, milliseconds since the epoch.
    debug_assert!(
        now_f64.is_finite() && now_f64 >= 0.0,
        "Date::now() must be finite"
    );
    let now = SystemTime::UNIX_EPOCH + Duration::from_millis(f64_to_u64(now_f64));
    let expires = SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
    let warning = expiry_warning(
        now,
        expires,
        EXPIRY_LEAD,
        pending.unsynced,
        pending.content_files,
    );
    warning
        .as_ref()
        .map(|warn| crate::expiry_warn_line(warn, now))
}

/// The account the last successful sign-in on this origin used, read before the worker re-acquires the session.
#[must_use]
pub fn read_stored_account() -> Option<String> {
    let storage = web_sys::window()?.local_storage().ok().flatten()?;
    storage.get_item(STORED_ACCOUNT_KEY).ok().flatten()
}

/// Remember the account a successful sign-in used, so a reload knows a restore is under way.
pub fn save_stored_account(account: &str) {
    if let Some(window) = web_sys::window()
        && let Some(storage) = window.local_storage().ok().flatten()
    {
        let _ = storage.set_item(STORED_ACCOUNT_KEY, account);
    }
}

/// Drop the remembered account on logout, so the next load shows the sign-in screen.
pub fn clear_stored_account() {
    if let Some(window) = web_sys::window()
        && let Some(storage) = window.local_storage().ok().flatten()
    {
        let _ = storage.remove_item(STORED_ACCOUNT_KEY);
    }
}

/// The `localStorage` entry the login names of this origin's stored accounts
/// live in.
pub const STORED_NAMES_KEY: &str = "connetto-demo-stored-names";

/// The login names this origin keeps for its stored accounts, empty when
/// none were kept or the entry does not decode.
#[must_use]
pub fn read_stored_names() -> crate::view::StoredNames {
    web_sys::window()
        .and_then(|window| window.local_storage().ok().flatten())
        .and_then(|storage| storage.get_item(STORED_NAMES_KEY).ok().flatten())
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

/// Keep `names` for the next load.
pub fn save_stored_names(names: &crate::view::StoredNames) {
    if let Some(window) = web_sys::window()
        && let Some(storage) = window.local_storage().ok().flatten()
        && let Ok(text) = serde_json::to_string(names)
    {
        let _ = storage.set_item(STORED_NAMES_KEY, &text);
    }
}

/// Reload the page after logout, dropping the remembered account first.
pub fn reload_page() {
    clear_stored_account();
    let _ = js_sys::eval("location.reload()");
}

/// The origin of the worker's own URL, the page origin because the worker script is served from the same host.
#[must_use]
pub fn worker_origin() -> String {
    js_sys::eval("self.location.origin")
        .ok()
        .and_then(|v| v.as_string())
        .unwrap_or_default()
}

/// The served URL of this page's wasm-bindgen glue module, recovered from the
/// wasm fetch the page already performed. Under trunk the wasm resource entry
/// names the glue by suffix swap.
///
/// # Panics
///
/// When the page loaded no `_bg.wasm` resource, which a trunk build always does.
#[must_use]
pub fn served_glue_url() -> String {
    let found = js_sys::eval(
        r#"performance.getEntriesByType("resource").map((e) => e.name).find((n) => n.endsWith("_bg.wasm"))"#,
    )
    .ok()
    .and_then(|value| value.as_string())
    .expect("a loaded wasm resource entry");
    let base = found.strip_suffix("_bg.wasm").expect("wasm suffix");
    format!("{base}.js")
}

/// Offer `blob` to the user as a file download named `name`, through a synthetic anchor at an object URL.
///
/// # Errors
///
/// A `JsValue` when the object URL, the document, or the anchor cannot be made.
pub fn download_blob(name: &str, blob: &web_sys::Blob) -> Result<(), JsValue> {
    let url = web_sys::Url::create_object_url_with_blob(blob)?;
    let document = web_sys::window()
        .and_then(|window| window.document())
        .ok_or_else(|| JsValue::from_str("no document"))?;
    let anchor: web_sys::HtmlAnchorElement = document.create_element("a")?.dyn_into()?;
    anchor.set_href(&url);
    anchor.set_download(name);
    anchor.click();
    web_sys::Url::revoke_object_url(&url)
}

/// The worker's refusal of an export request, one line the pane shows.
#[derive(Debug, thiserror::Error)]
#[error("export failed: {0}")]
pub struct ExportRefusal(pub connetto_web::ExportRefused);

/// The export success line for the download delivery.
#[must_use]
pub fn export_offered_line(bytes: f64) -> String {
    format!("{bytes} bytes offered as {EXPORT_FILE_NAME}")
}

/// The export success line for the save-picker delivery.
#[must_use]
pub fn export_saved_line(bytes: f64) -> String {
    format!("{bytes} bytes saved as {EXPORT_FILE_NAME}")
}

/// The export failure line when the download delivery itself is refused.
#[must_use]
pub fn download_refused_line(err: &JsValue) -> String {
    format!("download refused: {err:?}")
}

/// The export archive from the worker, before any delivery.
pub async fn export_archive() -> Result<web_sys::Blob, ExportRefusal> {
    workers::request_export(ExportScope::Everything)
        .await
        .map_err(ExportRefusal)
}

/// Export this device's local data through the worker and offer the archive as a download, answering with the line the pane shows.
pub async fn export_data() -> String {
    match export_archive().await {
        Ok(blob) => {
            let size = blob.size();
            match download_blob(EXPORT_FILE_NAME, &blob) {
                Ok(()) => export_offered_line(size),
                Err(err) => download_refused_line(&err),
            }
        }
        Err(refusal) => refusal.to_string(),
    }
}

/// Restore one archive through the worker, keeping the file's version of every clash, and answer with the line the pane shows.
pub async fn import_data(blob: &web_sys::Blob) -> String {
    match workers::request_import(blob.clone()).await {
        Ok((outcome, clashes)) => {
            let mut msg = format!(
                "{} row(s) restored, {} kept, {} write(s) restored",
                outcome.rows_restored, outcome.rows_kept, outcome.writes_restored
            );
            if clashes > 0 {
                msg.push_str(&format!(" ({clashes} clash(es) resolved to file)"));
            }
            msg
        }
        Err(err) => format!("refused: {err}"),
    }
}

/// The header's gate line for the custody standing and the worker's reported unlock state.
#[must_use]
pub fn gate_text(custody: Custody, state: &'static str) -> &'static str {
    match custody {
        Custody::Verified => state,
        Custody::Unverified(_) | Custody::Ephemeral => {
            "none, local data opens without user verification"
        }
    }
}

/// The header's custody line for the standing, naming the at-rest policy and the reason it stands as it does in this browser.
#[must_use]
pub fn custody_text(custody: Custody) -> &'static str {
    match custody {
        Custody::Verified => "released only after user verification",
        Custody::Unverified(NoGate::Offerable) => {
            "stored without user verification, a passkey can be set up"
        }
        Custody::Unverified(NoGate::Declined) => {
            "stored without user verification, the passkey was declined"
        }
        Custody::Unverified(NoGate::Unsupported) => {
            "stored without user verification, the browser refused a passkey for this address"
        }
        Custody::Ephemeral => "no durable key, nothing is kept",
    }
}

/// The outcome line when the gate enrolment cannot run in this window.
pub const ENROL_WRONG_WINDOW: &str =
    "the passkey gate can only be set up in the window that owns the database";

/// The outcome line when the gate enrolment ceremony fails.
#[must_use]
pub fn enrolment_failed(err: impl core::fmt::Display) -> String {
    format!("enrolment failed: {err}")
}

/// What a delete-and-log-out request ended in before any reload.
pub enum DeleteOutcome {
    /// Local work is still unsent, so the account bar asks for the go ahead.
    Confirm(PendingWork),
    /// The worker refused the delete while work was still pending.
    Refused(PendingWork),
    /// The worker deleted and the page reloaded.
    Reloaded,
}

/// Log out keeping the local data, reloading the page when the worker agrees.
///
/// # Errors
///
/// The worker's [`AuthError`] when the request fails.
pub async fn logout_keep() -> Result<(), AuthError> {
    match connetto_web::auth::request_logout(false, false).await {
        Ok(_) => {
            reload_page();
            Ok(())
        }
        Err(err) => Err(err),
    }
}

/// Delete the local data and log out.
///
/// # Errors
///
/// The worker's [`AuthError`] when the request fails.
pub async fn logout_delete() -> Result<DeleteOutcome, AuthError> {
    match connetto_web::auth::request_unsynced().await {
        Ok(pending) if pending.is_empty() => {
            match connetto_web::auth::request_logout(true, false).await {
                Ok(LogoutOutcome::Refused { pending }) => Ok(DeleteOutcome::Refused(pending)),
                Ok(_) => {
                    forget_live_stored_name();
                    reload_page();
                    Ok(DeleteOutcome::Reloaded)
                }
                Err(err) => Err(err),
            }
        }
        Ok(pending) => Ok(DeleteOutcome::Confirm(pending)),
        Err(err) => Err(err),
    }
}

/// The confirmed or forced delete, discarding the unsent work and reloading.
///
/// # Errors
///
/// The worker's [`AuthError`] when the request fails.
pub async fn logout_delete_confirmed() -> Result<(), AuthError> {
    match connetto_web::auth::request_logout(true, true).await {
        Ok(_) => {
            forget_live_stored_name();
            reload_page();
            Ok(())
        }
        Err(err) => Err(err),
    }
}

/// Delete a stored account and remove its saved name when teardown starts.
pub async fn forget_stored_account(account: &str, force: bool) -> crate::view::StoredDeleteOutcome {
    let outcome = crate::view::StoredDeleteOutcome::from(
        connetto_web::auth::request_forget_stored(account, force).await,
    );
    if matches!(outcome, crate::view::StoredDeleteOutcome::Done(_)) {
        forget_stored_name(account);
    }
    outcome
}

/// Drop the live account's stored name.
fn forget_live_stored_name() {
    if let Some(account) = read_stored_account() {
        forget_stored_name(&account);
    }
}

/// Drop an account's login name from this origin's stored names.
pub fn forget_stored_name(account: &str) {
    let mut names = read_stored_names();
    if names.forget(&crate::account_label(account)) {
        save_stored_names(&names);
    }
}

/// Boot the demo's DB tier in a worker context, the test workers' entry, each test naming its own OPFS files.
///
/// # Errors
///
/// A `JsValue` naming the VFS, upstream connect, or subscribe failure.
pub async fn boot_with(db_prefix: &'static str, auth_db: &'static str) -> Result<(), JsValue> {
    connetto_web::logging::init_console();
    WebClientBuilder::new(crate::DEMO_WS_URL, crate::demo_schema())
        .with_upstream("db-upstream", crate::DEMO_QUERY)
        .with_upstream("db-photo-users", "SELECT * FROM users")
        .with_upstream("db-photo-resources", "SELECT * FROM resources")
        .with_upstream("db-photo-user-grants", "SELECT * FROM user_grants")
        .with_upstream("db-photos-upstream", crate::PHOTO_QUERY)
        .with_upstream("db-products-upstream", crate::PRODUCT_QUERY)
        .with_content_namespace("connetto-photo-content")
        .with_content_heal_lost(
            "SELECT content_id FROM photos WHERE content_state = 'lost'",
            "content_id",
        )
        .with_content_heal_lost(
            "SELECT thumb_id FROM photos WHERE thumb_state = 'lost'",
            "thumb_id",
        )
        .signed_in(Auth::new(crate::AUTH_BASE, AUTH_PROVIDER))
        .with_redirect_uri(crate::auth_landing())
        .with_auth_db_name(auth_db)
        .durable(db_prefix)
        .with_gate(connetto_client::Gate::off())
        .boot()
        .await
        .map(drop)
        .map_err(JsValue::from)
}

/// Stages a thumbnail before its full photo and the row naming both.
///
/// # Errors
///
/// Returns the blob read or staging error if either file cannot be stored.
pub async fn stage_photo(
    content: &connetto_web::TabContent<BroadcastChannel>,
    client: &connetto_client::ConnettoClient<connetto_web::MessageTransport<BroadcastChannel>>,
    blob: &web_sys::Blob,
    mime: connetto_file_core::MimeClass,
    identity: &rosetta_uuid::Uuid,
    team: Option<&crate::TeamIdentity>,
) -> Result<
    (
        connetto_file_core::FileId,
        (rosetta_uuid::Uuid, rosetta_uuid::Uuid),
    ),
    connetto_web::TabStageError<diesel::result::Error>,
> {
    let buffer = wasm_bindgen_futures::JsFuture::from(blob.array_buffer())
        .await
        .map_err(|error| connetto_web::TabStageError::Read(format!("{error:?}")))?;
    let bytes = js_sys::Uint8Array::new(&buffer).to_vec();
    let thumb_id = if let Some(thumbnail) = crate::make_photo_thumbnail(&bytes) {
        let parts = js_sys::Array::of1(&js_sys::Uint8Array::from(thumbnail.as_slice()));
        let thumbnail = web_sys::Blob::new_with_u8_array_sequence(&parts)
            .map_err(|error| connetto_web::TabStageError::Read(format!("{error:?}")))?;
        Some(
            content
                .stage(
                    &thumbnail,
                    connetto_file_core::MimeClass::Jpeg,
                    client,
                    |_, _| Ok(()),
                )
                .await?
                .0,
        )
    } else {
        None
    };
    content
        .stage(blob, mime, client, |conn, file_id| {
            crate::stage_photo_row(conn, file_id, identity, thumb_id, team)
        })
        .await
}
