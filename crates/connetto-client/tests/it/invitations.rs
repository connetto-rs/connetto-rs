//! The login's verified email on the replica, which a translated policy reads
//! through `current_verified_email` as the server reads `app.verified_email`.

use connetto_client::{
    ClientBuilder, ConnettoConnection, DataDir, HeldCredential, MemoryRefreshStore, SyncSchema,
};
use connetto_core::schema::SchemaBundle;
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

fn answered_email(conn: &mut ConnettoConnection<LoopbackTransport>) -> Option<String> {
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
