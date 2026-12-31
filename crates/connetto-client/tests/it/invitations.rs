//! The login's verified email on the replica, which a translated policy reads
//! through `current_verified_email` as the server reads `app.verified_email`.

use core::time::Duration;

use connetto_client::{
    ClientBuilder, ConnettoConnection, DataDir, HeldCredential, MemoryRefreshStore, SyncSchema,
};
use connetto_core::messages::ControlMessage;
use connetto_core::schema::SchemaBundle;
use connetto_core::traits::{IncomingFrame, Transport};
use connetto_core::{LoopbackTransport, MAJOR_DIRECTIVE};
use diesel::connection::SimpleConnection;
use diesel::prelude::*;
use diesel::sql_types::{Nullable, Text};
use tempfile::{TempDir, tempdir};

const DDL: &str = "CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, body TEXT)";

fn schema() -> SyncSchema {
    SyncSchema::new(
        SchemaBundle::new(
            format!("{MAJOR_DIRECTIVE} 1\n-- {DDL}"),
            "",
            connetto_core::ReplicaCopy::new(
                DDL,
                Vec::<(String, String)>::new(),
                Vec::<String>::new(),
            ),
            None::<&str>,
        )
        .expect("the source declares its major"),
    )
}

/// The invitee's credential, naming `email` when its login kept one.
fn invitee(email: Option<&str>) -> HeldCredential {
    super::support::held("invitee").with_verified_email(email.map(str::to_owned))
}

/// Open the replica in `dir` with no server.
async fn open(dir: &TempDir, credential: HeldCredential) -> ConnettoConnection<LoopbackTransport> {
    let store = super::support::key_store(&credential).await;
    ClientBuilder::new(
        schema(),
        super::support::NeverDial::<LoopbackTransport>::default(),
    )
    .signed_in(credential)
    .durable(
        DataDir::new(dir.path().to_path_buf()),
        store,
        MemoryRefreshStore::default(),
    )
    .open_driven()
    .await
    .expect("open with no server")
}

fn answered_email<T>(conn: &mut ConnettoConnection<T>) -> Option<String>
where
    T: Transport,
    T::Error: core::fmt::Display,
{
    diesel::select(diesel::dsl::sql::<Nullable<Text>>(&format!(
        "{}()",
        connetto_core::VERIFIED_EMAIL_FUNCTION
    )))
    .get_result(conn.conn())
    .expect("the replica answers the email function")
}

/// A replica reopened offline, by a launch that refreshed nothing and so
/// names no email, answers the email its last login kept, and a later login
/// naming another replaces it.
#[tokio::test]
async fn a_restart_offline_keeps_the_email() {
    let dir = tempdir().expect("temp dir");
    {
        let mut conn = open(&dir, invitee(None)).await;
        assert_eq!(answered_email(&mut conn), None, "no login named one yet");
    }
    {
        let mut conn = open(&dir, invitee(Some("b@example.com"))).await;
        assert_eq!(answered_email(&mut conn).as_deref(), Some("b@example.com"));
    }
    {
        let mut conn = open(&dir, invitee(None)).await;
        assert_eq!(answered_email(&mut conn).as_deref(), Some("b@example.com"));
    }
    let mut conn = open(&dir, invitee(Some("c@example.com"))).await;
    assert_eq!(answered_email(&mut conn).as_deref(), Some("c@example.com"));
}

/// A relay tab's mirror answers the email its worker's replica answers, from
/// the identity the worker states.
#[tokio::test]
async fn a_tab_mirror_answers_the_worker_email() {
    let dir = tempdir().expect("temp dir");
    let identity = open(&dir, invitee(Some("b@example.com")))
        .await
        .relay_identity()
        .expect("the worker states its identity");
    let (client, script, _pump) = super::support::relay_tab().await;
    script.say(IncomingFrame::Control(ControlMessage::TabIdentity(
        identity,
    )));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let email = client
            .with_conn(answered_email)
            .await
            .expect("the tab is open");
        if email.as_deref() == Some("b@example.com") {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the mirror answered {email:?}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// A peer author is judged with no email, so a row only the receiver's email
/// opens stays closed to it, and the receiver reads as itself after.
#[cfg(feature = "peer")]
#[tokio::test]
async fn a_peer_author_binds_no_email() {
    const SCHEMA: &str = "-- connetto:major 1\n \
                          CREATE TABLE invites (id INTEGER PRIMARY KEY, email TEXT NOT NULL, \
                          content_id BYTEA NOT NULL); \
                          ALTER TABLE invites ENABLE ROW LEVEL SECURITY;";
    const POLICIES: &str = "CREATE POLICY invites_read ON invites FOR SELECT \
                            USING (email = current_setting('app.verified_email', true)); \
                            CREATE POLICY invites_write ON invites FOR INSERT WITH CHECK (true);";
    fn visible<T>(conn: &mut ConnettoConnection<T>) -> i64
    where
        T: Transport,
        T::Error: core::fmt::Display,
    {
        diesel::select(diesel::dsl::sql::<diesel::sql_types::BigInt>(
            "(SELECT count(*) FROM invites)",
        ))
        .get_result(conn.conn())
        .expect("read the invitations")
    }
    let (mut conn, _script) =
        super::peer_support::receiver_with_email(SCHEMA, POLICIES, "b@example.com").await;
    conn.conn()
        .batch_execute("INSERT INTO invites VALUES (1, 'b@example.com', X'01')")
        .expect("insert the invitation");
    assert_eq!(visible(&mut conn), 1, "the receiver's email opens its row");
    let anna = super::peer_support::author("anna-key", "anna", Some("*"));
    assert!(
        !conn
            .peer_may_read(&anna, "invites", "content_id", &[1])
            .expect("judge anna"),
        "the receiver's email opened the row to a peer author"
    );
    assert_eq!(visible(&mut conn), 1, "the receiver reads as itself again");
}

/// A replica file whose `_connetto_meta` predates the email column gains it
/// at open and keeps the email the opening login names.
#[tokio::test]
async fn a_replica_file_from_before_the_slice_opens() {
    let dir = tempdir().expect("temp dir");
    {
        let mut conn = open(&dir, invitee(None)).await;
        conn.conn()
            .batch_execute("ALTER TABLE _connetto_meta DROP COLUMN verified_email")
            .expect("drop the column a file from before the slice lacks");
    }
    let mut conn = open(&dir, invitee(Some("b@example.com"))).await;
    let columns: i64 = diesel::select(diesel::dsl::sql::<diesel::sql_types::BigInt>(
        "(SELECT count(*) FROM pragma_table_info('_connetto_meta') WHERE name = 'verified_email')",
    ))
    .get_result(conn.conn())
    .expect("read the meta columns");
    assert_eq!(columns, 1);
    assert_eq!(answered_email(&mut conn).as_deref(), Some("b@example.com"));
}
