//! The login's verified email on the replica, which a translated policy reads
//! through `current_verified_email` as the server reads `app.verified_email`.

use core::time::Duration;

use connetto_client::{
    ClientBuilder, ConnettoConnection, DataDir, Grant, HeldCredential, Lifetime,
    MemoryRefreshStore, SyncSchema,
};
use connetto_core::messages::ControlMessage;
use connetto_core::schema::SchemaBundle;
use connetto_core::traits::{IncomingFrame, Transport};
use connetto_core::{LoopbackTransport, MAJOR_DIRECTIVE};
use connetto_test_harness::Fixture;
use connetto_test_harness::invitations::{InvitationServer, Invitations, Invited, reads};
use connetto_test_harness::server_fixture::PG_SERIAL;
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
    open_over(schema(), dir, credential).await
}

/// Open the replica of `schema` in `dir` with no server.
async fn open_over(
    schema: SyncSchema,
    dir: &TempDir,
    credential: HeldCredential,
) -> ConnettoConnection<LoopbackTransport> {
    let store = super::support::key_store(&credential).await;
    ClientBuilder::new(
        schema,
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

/// The invitee `b` of an organization that `a` founded and invited `b` to
/// from `a`'s own client, `b`'s replica in `dir` holding the invitation
/// its live subscription delivered, closed again.
async fn invited_replica(
    server: &InvitationServer,
    dir: &TempDir,
) -> (Invited, rosetta_uuid::Uuid) {
    let mut admin = server.organizer(server.sign_in("a").await).await;
    let invitee = server.sign_in("b").await;
    let organization = admin.found().await;
    let pending = admin.invite(organization, "b@example.test").await;
    admin.close().await;
    let invitee_id = invitee.user_id;
    let device = server.connect_durable(invitee, dir.path()).await;
    let mut invitations = device.follow(Invitations, Lifetime::Kept).await;
    reads(
        &mut invitations,
        &[(pending.id, "b@example.test".to_owned(), None)],
    )
    .await;
    drop(invitations);
    device.close().await;
    (pending, invitee_id)
}

/// The credential of a launch that refreshed nothing, naming `email` only
/// when a new login verified one.
fn offline(user: &rosetta_uuid::Uuid, email: Option<&str>) -> HeldCredential {
    HeldCredential::new(Grant::new("offline"), user)
        .expect("a held credential serializes its id")
        .with_verified_email(email.map(str::to_owned))
}

/// The invitee's replica, offline after receiving the invitation, admits the
/// membership naming it through the translated `memberships_insert` reading
/// the email its login kept, and records it for upload.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_replica_admits_the_acceptance_offline() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let server = InvitationServer::start(&fixture).await;
    let dir = tempdir().expect("temp dir");
    let (pending, invitee) = invited_replica(&server, &dir).await;
    let schema = server.schema().clone();
    server.stop().await;

    let mut conn = open_over(schema, &dir, offline(&invitee, None)).await;
    assert_eq!(answered_email(&mut conn).as_deref(), Some("b@example.test"));
    conn.write(|connection| pending.accept(connection, &invitee))
        .expect("the replica admits the acceptance");
    let held: i64 = connetto_schema::memberships::table
        .filter(connetto_schema::memberships::invitation_id.eq(pending.id))
        .count()
        .get_result(conn.conn())
        .expect("read the memberships");
    assert_eq!(held, 1, "the replica holds the acceptance");
}

/// The same replica under a login verifying another email refuses the
/// membership offline, since no pending invitation names that email.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_replica_refuses_another_email_offline() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let server = InvitationServer::start(&fixture).await;
    let dir = tempdir().expect("temp dir");
    let (pending, invitee) = invited_replica(&server, &dir).await;
    let schema = server.schema().clone();
    server.stop().await;

    let mut conn = open_over(schema, &dir, offline(&invitee, Some("c@example.test"))).await;
    let refused = conn
        .write(|connection| pending.accept(connection, &invitee))
        .expect_err("another email accepts no invitation");
    assert!(
        refused.to_string().contains("row-level security policy"),
        "{refused}"
    );
    assert!(conn.unsynced().is_empty(), "nothing waits for upload");
}

/// The acceptance written offline uploads once the invitee is back, the
/// server's trigger marks the invitation accepted, and the mark reaches the
/// invitee's replica.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_server_marks_the_invitation_accepted_on_the_replica() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let server = InvitationServer::start(&fixture).await;
    let dir = tempdir().expect("temp dir");
    let (pending, invitee) = invited_replica(&server, &dir).await;
    {
        let mut conn = open_over(server.schema().clone(), &dir, offline(&invitee, None)).await;
        conn.write(|connection| pending.accept(connection, &invitee))
            .expect("the replica admits the acceptance");
    }

    let mut device = server
        .connect_durable(server.sign_in("b").await, dir.path())
        .await;
    let settled = device.settled().await;
    assert!(settled.is_none(), "{settled:?}");
    let mut invitations = device.follow(Invitations, Lifetime::Kept).await;
    reads(
        &mut invitations,
        &[(pending.id, "b@example.test".to_owned(), Some(invitee))],
    )
    .await;
    drop(invitations);
    device.close().await;
    server.stop().await;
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
