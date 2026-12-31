//! Account and device-wide cache upgrades preserve durable work.

use connetto_client::{
    ClientBuilder, ClientError, ConnettoConnection, DataDir, MemoryRefreshStore, SyncSchema,
};
use connetto_core::Major;
use connetto_core::schema::{SchemaBundle, SharedLayout};
use connetto_core::test_support::FakeTransport;
use connetto_core::traits::ReplicaKeyStore;
use diesel::connection::SimpleConnection;
use diesel::prelude::*;

use super::support::{NeverDial, SharedKeys, held};

type Client = ConnettoConnection<FakeTransport>;

const NOTES: &str = "CREATE TABLE notes (id INTEGER PRIMARY KEY, label TEXT NOT NULL);";
const WORDS: &str =
    "CREATE TABLE connetto_shared.vocabulary_store (id INTEGER PRIMARY KEY, label TEXT NOT NULL);";
const READER: &str =
    "CREATE TEMP VIEW vocabulary AS SELECT * FROM connetto_shared.vocabulary_store;";

fn schema(major: u32) -> SyncSchema {
    SyncSchema::new(
        SchemaBundle::new(format!("{} {major}\n{NOTES}", connetto_core::MAJOR_DIRECTIVE), "", connetto_core::ReplicaCopy::new(format!(
            "{NOTES} CREATE TABLE vocabulary_store (id INTEGER PRIMARY KEY, label TEXT NOT NULL); CREATE VIEW vocabulary AS SELECT * FROM vocabulary_store;"
        ), [("vocabulary", "vocabulary_store")], ["vocabulary"]).with_shared_tables(["vocabulary"]).with_shared_layout(SharedLayout::new(
            format!("{NOTES} {WORDS} {READER}"),
            format!("{NOTES} {READER}"),
            format!("{WORDS} {READER}"),
            READER,
        )), None::<&str>).unwrap(),
    )
}

async fn open(
    directory: &std::path::Path,
    keys: &SharedKeys,
    owner: &str,
    schema: SyncSchema,
) -> Result<Client, ClientError> {
    ClientBuilder::new(schema, NeverDial::<FakeTransport>::default())
        .signed_in(held(owner))
        .durable(
            DataDir::new(directory),
            keys.clone(),
            MemoryRefreshStore::default(),
        )
        .open_driven()
        .await
}

#[derive(Clone, Copy, Debug)]
enum State {
    Fresh,
    Unrecorded,
    Current,
    Behind,
    HashMismatch,
    Newer,
    Missing,
}

impl State {
    fn refuses(self) -> bool {
        matches!(self, Self::HashMismatch | Self::Newer | Self::Missing)
    }
}

const STATES: [State; 7] = [
    State::Fresh,
    State::Unrecorded,
    State::Current,
    State::Behind,
    State::HashMismatch,
    State::Newer,
    State::Missing,
];

fn set_state(db: &mut SqliteConnection, store: &str, state: State, old_hash: &[u8]) {
    match state {
        State::Fresh => db.batch_execute(
            "DROP TABLE connetto_shared.vocabulary_store; DROP TABLE connetto_shared._connetto_build; \
             DROP TABLE connetto_shared._connetto_identity; \
             DROP TABLE connetto_shared._connetto_shared_holding; \
             PRAGMA connetto_shared.user_version = 0",
        ).unwrap(),
        State::Unrecorded => db.batch_execute(&format!(
            "DROP TABLE {store}._connetto_build; PRAGMA {store}.user_version = 0",
        )).unwrap(),
        State::Current => {},
        State::Behind => {
            diesel::sql_query(format!("UPDATE {store}._connetto_build SET version = ?"))
                .bind::<diesel::sql_types::Binary, _>(old_hash)
                .execute(db).unwrap();
            db.batch_execute(&format!("PRAGMA {store}.user_version = 1")).unwrap();
            if store == "main" {
                db.batch_execute("UPDATE _connetto_pending SET major = 1").unwrap();
            }
        },
        State::HashMismatch => db.batch_execute(&format!(
            "UPDATE {store}._connetto_build SET version = X'01'",
        )).unwrap(),
        State::Newer => db.batch_execute(&format!("PRAGMA {store}.user_version = 3")).unwrap(),
        State::Missing => db.batch_execute(&format!("DROP TABLE {store}._connetto_build")).unwrap(),
    }
}

#[derive(QueryableByName)]
struct TextRow {
    #[diesel(sql_type = diesel::sql_types::Text)]
    text: String,
}

fn texts(db: &mut SqliteConnection, sql: impl Into<String>) -> Vec<String> {
    diesel::sql_query(sql)
        .load::<TextRow>(db)
        .unwrap()
        .into_iter()
        .map(|row| row.text)
        .collect()
}

#[derive(QueryableByName)]
struct Number {
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    value: i64,
}

fn number(db: &mut SqliteConnection, sql: impl Into<String>) -> i64 {
    diesel::sql_query(sql)
        .get_result::<Number>(db)
        .unwrap()
        .value
}

fn count(db: &mut SqliteConnection, table: &str) -> i64 {
    number(db, format!("SELECT COUNT(*) AS value FROM {table}"))
}

/// Whether the replica holds a cursor to resume from, as 1 or 0.
fn resume(db: &mut SqliteConnection) -> i64 {
    number(
        db,
        "SELECT COUNT(*) AS value FROM _connetto_meta WHERE cursor <> X''",
    )
}

#[derive(QueryableByName, Debug, PartialEq, Eq)]
struct Pending {
    #[diesel(sql_type = diesel::sql_types::Text)]
    writer: String,
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    seq: i64,
    #[diesel(sql_type = diesel::sql_types::Binary)]
    changeset: Vec<u8>,
    #[diesel(sql_type = diesel::sql_types::Binary)]
    entry_hash: Vec<u8>,
    #[diesel(sql_type = diesel::sql_types::Nullable<diesel::sql_types::BigInt>)]
    major: Option<i64>,
}

fn pending(db: &mut SqliteConnection) -> Vec<Pending> {
    diesel::sql_query(
        "SELECT writer, seq, changeset, entry_hash, major FROM _connetto_pending ORDER BY position",
    )
    .load(db)
    .unwrap()
}

/// `queued` as an upgrade stores an older major's writes, named as the wire
/// names the split shared table.
fn wire_form(queued: &[Pending]) -> Vec<Pending> {
    let (physical, wire) = (b"vocabulary_store\0", b"vocabulary\0");
    queued
        .iter()
        .map(|write| {
            let mut changeset = Vec::with_capacity(write.changeset.len());
            let mut rest = write.changeset.as_slice();
            while let Some(at) = rest.windows(physical.len()).position(|w| w == physical) {
                changeset.extend_from_slice(&rest[..at]);
                changeset.extend_from_slice(wire);
                rest = &rest[at + physical.len()..];
            }
            changeset.extend_from_slice(rest);
            Pending {
                writer: write.writer.clone(),
                seq: write.seq,
                changeset,
                entry_hash: write.entry_hash.clone(),
                major: write.major,
            }
        })
        .collect()
}

fn has_table(db: &mut SqliteConnection, store: &str, table: &str) -> bool {
    number(
        db,
        format!(
            "SELECT COUNT(*) AS value FROM {store}.sqlite_master WHERE type = 'table' AND name = '{table}'",
        ),
    ) != 0
}

fn snapshot(db: &mut SqliteConnection, store: &str) -> Vec<String> {
    #[derive(QueryableByName)]
    struct Version {
        #[diesel(sql_type = diesel::sql_types::Integer)]
        user_version: i32,
    }
    let mut rows = texts(
        db,
        format!(
            "SELECT type || ' ' || name || ' ' || COALESCE(sql, '') AS text FROM {store}.sqlite_master ORDER BY type, name",
        ),
    );
    let major = diesel::sql_query(format!("PRAGMA {store}.user_version"))
        .get_result::<Version>(db)
        .unwrap()
        .user_version;
    rows.push(format!("major {major}"));
    for (table, projection) in [
        ("notes", "id || ' ' || label"),
        ("vocabulary_store", "id || ' ' || label"),
        ("_connetto_build", "hex(version)"),
        (
            "_connetto_meta",
            "hex(cursor) || ' ' || COALESCE(hex(cursor_subjects), '')",
        ),
        ("_connetto_shared_generation", "hex(generation)"),
        (
            "_connetto_writers",
            "id || ' ' || next_seq || ' ' || hex(head)",
        ),
        (
            "_connetto_pending",
            "writer || ' ' || seq || ' ' || hex(changeset) || ' ' || hex(entry_hash) || ' ' || major",
        ),
    ] {
        if has_table(db, store, table) {
            let mut data = texts(
                db,
                format!("SELECT {projection} AS text FROM {store}.{table}"),
            );
            data.sort_unstable();
            rows.push(format!("{table} {data:?}"));
        }
    }
    if store == "connetto_shared" && has_table(db, store, "_connetto_build") {
        rows.extend(texts(
            db,
            "SELECT hex(generation) AS text FROM connetto_shared._connetto_build",
        ));
    }
    rows
}

async fn raw(
    directory: &std::path::Path,
    keys: &SharedKeys,
    owner: &str,
    shared: bool,
) -> SqliteConnection {
    let credential = held(owner);
    let name = credential.replica_name();
    let key = keys.load(name).await.unwrap().unwrap();
    let mut db = SqliteConnection::establish(directory.join(name).to_str().unwrap()).unwrap();
    connetto_client::cipher::unlock(&mut db, &key).unwrap();
    if shared {
        let name = connetto_client::shared_store_name(connetto_client::REPLICA_PREFIX);
        let key = keys.load(&name).await.unwrap().unwrap();
        connetto_client::harden::attach_keyed_in_window(
            &mut db,
            directory.join(&name).to_str().unwrap(),
            "connetto_shared",
            connetto_client::harden::AttachPermits::Write,
            &key,
        )
        .unwrap();
    }
    db
}

/// Both stores' contents before an open, for a refusal to leave untouched.
struct Before {
    main: Option<Vec<String>>,
    shared: Option<Vec<String>>,
}

/// Assert `error` names the record `refusal` broke and both stores kept `before`.
async fn assert_refused_unchanged(
    directory: &std::path::Path,
    keys: &SharedKeys,
    refusal: State,
    error: ClientError,
    before: Before,
    label: &str,
) {
    assert!(
        matches!(
            (refusal, error),
            (
                State::HashMismatch,
                ClientError::ReplicaSchemaChanged { .. }
            ) | (State::Newer, ClientError::ReplicaNewer { .. })
                | (State::Missing, ClientError::ReplicaRecordMissing { .. })
        ),
        "wrong refusal for {label}"
    );
    let mut db = raw(directory, keys, "account", before.shared.is_some()).await;
    match before.main {
        Some(main) => assert_eq!(snapshot(&mut db, "main"), main, "{label}"),
        None => assert_eq!(snapshot(&mut db, "main"), ["major 0"]),
    }
    if let Some(shared) = before.shared {
        assert_eq!(snapshot(&mut db, "connetto_shared"), shared, "{label}");
    }
}

/// Open `owner` at `built`, queue one private write, then add a cached word
/// and a resume cursor behind the client's back, returning the raw files.
async fn seed(
    directory: &std::path::Path,
    keys: &SharedKeys,
    owner: &str,
    built: SyncSchema,
    shared: bool,
) -> SqliteConnection {
    let mut client = open(directory, keys, owner, built).await.unwrap();
    client
        .conn()
        .batch_execute("INSERT INTO notes VALUES (1, 'private')")
        .unwrap();
    client.push().await.unwrap().unwrap();
    drop(client);
    let words = if shared {
        "connetto_shared.vocabulary_store"
    } else {
        "vocabulary_store"
    };
    let mut db = raw(directory, keys, owner, shared).await;
    db.batch_execute(&format!("INSERT INTO {words} VALUES (1, 'cached')"))
        .unwrap();
    db.batch_execute("INSERT INTO _connetto_meta (id, cursor) VALUES (1, X'0102')")
        .unwrap();
    db
}

#[tokio::test]
async fn every_account_and_shared_record_combination_preserves_work_or_refuses_without_mutation() {
    let current = schema(2);
    let previous = schema(1);
    for account in STATES {
        for shared in std::iter::once(None).chain(STATES.into_iter().map(Some)) {
            let directory = tempfile::tempdir().unwrap();
            let keys = SharedKeys::default();
            let built = current.clone().with_shared_store(shared.is_some());
            let owner = if matches!(account, State::Fresh) {
                "seed"
            } else {
                "account"
            };
            let mut db = seed(
                directory.path(),
                &keys,
                owner,
                built.clone(),
                shared.is_some(),
            )
            .await;
            if !matches!(account, State::Fresh) {
                set_state(&mut db, "main", account, previous.version().hash());
            }
            if let Some(state) = shared {
                set_state(&mut db, "connetto_shared", state, previous.version().hash());
            }
            let before_main = (!matches!(account, State::Fresh)).then(|| snapshot(&mut db, "main"));
            let before_shared = shared.map(|_| snapshot(&mut db, "connetto_shared"));
            let before_pending = pending(&mut db);
            let before_writers = texts(
                &mut db,
                "SELECT id || ' ' || next_seq || ' ' || hex(head) AS text FROM _connetto_writers ORDER BY id",
            );
            drop(db);
            let refused = if account.refuses() {
                Some(account)
            } else {
                shared.filter(|state| state.refuses())
            };
            let result = open(directory.path(), &keys, "account", built).await;
            let label = format!("account {account:?}, shared {shared:?}");
            if let Some(refusal) = refused {
                let Err(error) = result else {
                    panic!("opened refused {label}");
                };
                let before = Before {
                    main: before_main,
                    shared: before_shared,
                };
                assert_refused_unchanged(directory.path(), &keys, refusal, error, before, &label)
                    .await;
                continue;
            }
            let mut client = result.unwrap_or_else(|error| panic!("{label}: {error}"));
            let fresh_main = matches!(account, State::Fresh | State::Behind);
            let fresh_shared = matches!(shared, Some(State::Fresh | State::Behind));
            assert_eq!(
                count(client.conn(), "notes"),
                i64::from(!fresh_main),
                "{label}"
            );
            let kept_words = if shared.is_some() {
                !fresh_shared
            } else {
                !fresh_main
            };
            assert_eq!(
                count(client.conn(), "vocabulary"),
                i64::from(kept_words),
                "{label}"
            );
            if matches!(account, State::Fresh) {
                assert_eq!(client.unsynced(), [] as [connetto_client::UnsyncedWrite; 0]);
            } else {
                assert_eq!(pending(client.conn()), before_pending, "{label}");
                assert_eq!(
                    texts(
                        client.conn(),
                        "SELECT id || ' ' || next_seq || ' ' || hex(head) AS text FROM _connetto_writers ORDER BY id"
                    ),
                    before_writers
                );
            }
            let resume_kept = !fresh_main
                && !matches!(
                    shared,
                    Some(State::Fresh | State::Unrecorded | State::Behind)
                );
            assert_eq!(resume(client.conn()), i64::from(resume_kept), "{label}");
        }
    }
}

#[tokio::test]
async fn another_accounts_upgrade_preserves_queued_writes_and_rebuilds_the_shared_cache_once() {
    let directory = tempfile::tempdir().unwrap();
    let keys = SharedKeys::default();
    let mut alice = open(directory.path(), &keys, "alice", schema(1))
        .await
        .unwrap();
    alice.conn().batch_execute("INSERT INTO notes VALUES (1, 'alice pending'); INSERT INTO connetto_shared.vocabulary_store VALUES (1, 'old cache')").unwrap();
    let first_seq = alice.push().await.unwrap().unwrap();
    let queued = pending(alice.conn());
    drop(alice);
    let mut bob = open(directory.path(), &keys, "bob", schema(1))
        .await
        .unwrap();
    bob.conn()
        .batch_execute("INSERT INTO notes VALUES (2, 'bob pending')")
        .unwrap();
    bob.push().await.unwrap().unwrap();
    let bob_queued = pending(bob.conn());
    drop(bob);
    let mut bob = open(directory.path(), &keys, "bob", schema(2))
        .await
        .unwrap();
    assert_eq!(pending(bob.conn()), bob_queued);
    assert_eq!(count(bob.conn(), "vocabulary"), 0);
    bob.conn()
        .batch_execute("INSERT INTO connetto_shared.vocabulary_store VALUES (2, 'new cache')")
        .unwrap();
    let generation = texts(
        bob.conn(),
        "SELECT hex(generation) AS text FROM connetto_shared._connetto_build",
    );
    drop(bob);
    {
        let mut raw_alice = raw(directory.path(), &keys, "alice", false).await;
        assert_eq!(pending(&mut raw_alice), queued);
    }
    let mut alice = open(directory.path(), &keys, "alice", schema(2))
        .await
        .unwrap();
    assert_eq!(pending(alice.conn()), wire_form(&queued));
    assert_eq!(
        texts(
            alice.conn(),
            "SELECT label AS text FROM vocabulary ORDER BY id"
        ),
        ["new cache"]
    );
    assert_eq!(
        texts(
            alice.conn(),
            "SELECT hex(generation) AS text FROM connetto_shared._connetto_build"
        ),
        generation
    );
    alice
        .conn()
        .batch_execute("INSERT INTO notes VALUES (3, 'next major')")
        .unwrap();
    let next_seq = alice.push().await.unwrap().unwrap();
    assert_eq!(next_seq, first_seq + 1);
    assert_eq!(
        pending(alice.conn())
            .iter()
            .map(|entry| entry.major)
            .collect::<Vec<_>>(),
        [Some(1), Some(2)]
    );
}

#[tokio::test]
async fn replacing_a_current_major_cache_invalidates_resume_but_keeps_private_work_and_declarations()
 {
    let directory = tempfile::tempdir().unwrap();
    let keys = SharedKeys::default();
    let mut client = open(directory.path(), &keys, "alice", schema(2))
        .await
        .unwrap();
    client
        .conn()
        .batch_execute("INSERT INTO notes VALUES (1, 'pending')")
        .unwrap();
    client.push().await.unwrap().unwrap();
    client
        .conn()
        .batch_execute(
            "INSERT INTO _connetto_meta (id, cursor, verified_email) \
             VALUES (1, X'0102', 'alice@example.com')",
        )
        .unwrap();
    let queued = pending(client.conn());
    let original_generation = texts(
        client.conn(),
        "SELECT hex(generation) AS text FROM connetto_shared._connetto_build",
    );
    let (live_client, pump) = connetto_client::ConnettoClient::with_pump(client);
    let declaration = live_client
        .live(Vocabulary, connetto_client::Lifetime::Kept)
        .await
        .unwrap();
    drop(declaration);
    drop(live_client);
    drop(pump);
    let mut client = open(directory.path(), &keys, "alice", schema(2))
        .await
        .unwrap();
    assert_eq!(resume(client.conn()), 1);
    assert_eq!(
        texts(
            client.conn(),
            "SELECT hex(generation) AS text FROM connetto_shared._connetto_build"
        ),
        original_generation
    );
    drop(client);
    let mut db = raw(directory.path(), &keys, "alice", true).await;
    set_state(&mut db, "connetto_shared", State::Fresh, &[]);
    drop(db);
    let mut client = open(directory.path(), &keys, "alice", schema(2))
        .await
        .unwrap();
    assert_eq!(resume(client.conn()), 0);
    assert_eq!(
        texts(
            client.conn(),
            "SELECT verified_email AS text FROM _connetto_meta"
        ),
        ["alice@example.com"],
        "the login's email outlives the resume state"
    );
    assert_eq!(count(client.conn(), "notes"), 1);
    assert_eq!(pending(client.conn()), queued);
    assert_eq!(
        client.declarations().unwrap(),
        [("vocabulary".to_owned(), "null".to_owned())]
    );
    assert_ne!(
        texts(
            client.conn(),
            "SELECT hex(generation) AS text FROM connetto_shared._connetto_build"
        ),
        original_generation
    );
    let (client, _pump) = connetto_client::ConnettoClient::with_pump(client);
    client.release(&Vocabulary).await.unwrap();
    assert_eq!(client.declarations().await.unwrap(), []);
}

#[tokio::test]
async fn a_failed_layout_rolls_back_both_records_and_both_files_data() {
    let directory = tempfile::tempdir().unwrap();
    let keys = SharedKeys::default();
    let mut client = open(directory.path(), &keys, "alice", schema(1))
        .await
        .unwrap();
    client.conn().batch_execute("INSERT INTO notes VALUES (1, 'pending'); INSERT INTO connetto_shared.vocabulary_store VALUES (1, 'cached')").unwrap();
    client.push().await.unwrap().unwrap();
    let before_main = snapshot(client.conn(), "main");
    let before_shared = snapshot(client.conn(), "connetto_shared");
    drop(client);
    let broken = SyncSchema::new(
        SchemaBundle::new(
            "-- connetto:major 2",
            "",
            connetto_core::ReplicaCopy::new(
                NOTES,
                Vec::<(String, String)>::new(),
                Vec::<String>::new(),
            )
            .with_shared_tables(["vocabulary"])
            .with_shared_layout(SharedLayout::new(
                "SELECT missing_layout_function()",
                "",
                "",
                "",
            )),
            None::<&str>,
        )
        .unwrap(),
    );
    assert!(matches!(
        open(directory.path(), &keys, "alice", broken).await,
        Err(ClientError::Db(_))
    ));
    let mut db = raw(directory.path(), &keys, "alice", true).await;
    assert_eq!(snapshot(&mut db, "main"), before_main);
    assert_eq!(snapshot(&mut db, "connetto_shared"), before_shared);
}

#[tokio::test]
async fn a_pre_major_queue_is_adopted_without_losing_its_bytes_or_writer_frontier() {
    let directory = tempfile::tempdir().unwrap();
    let keys = SharedKeys::default();
    let mut client = open(directory.path(), &keys, "alice", schema(1))
        .await
        .unwrap();
    client
        .conn()
        .batch_execute(
            "INSERT INTO notes VALUES (1, 'legacy pending'); \
         INSERT INTO connetto_shared.vocabulary_store VALUES (1, 'legacy cache')",
        )
        .unwrap();
    let first_seq = client.push().await.unwrap().unwrap();
    let mut original = pending(client.conn());
    original[0].major = None;
    client
        .conn()
        .batch_execute(
            "PRAGMA main.user_version = 0; \
         DROP TABLE _connetto_build; \
         DROP TABLE _connetto_build_renames; \
         DROP TABLE _connetto_shared_generation; \
         ALTER TABLE _connetto_pending DROP COLUMN major; \
         PRAGMA connetto_shared.user_version = 0; \
         DROP TABLE connetto_shared._connetto_build",
        )
        .unwrap();
    drop(client);
    let mut client = open(directory.path(), &keys, "alice", schema(1))
        .await
        .unwrap();
    assert_eq!(pending(client.conn()), original);
    assert_eq!(
        texts(client.conn(), "SELECT label AS text FROM notes"),
        ["legacy pending"]
    );
    assert_eq!(
        texts(client.conn(), "SELECT label AS text FROM vocabulary"),
        ["legacy cache"]
    );
    client
        .conn()
        .batch_execute("INSERT INTO notes VALUES (2, 'new pending')")
        .unwrap();
    assert_eq!(client.push().await.unwrap().unwrap(), first_seq + 1);
    assert_eq!(
        pending(client.conn())
            .iter()
            .map(|entry| entry.major)
            .collect::<Vec<_>>(),
        [None, Some(1)],
    );
}

/// The `main` DDL and queue, for a refusal the standard snapshot cannot
/// take, because the queue no longer holds a column it projects.
fn main_dump(db: &mut SqliteConnection) -> Vec<String> {
    let mut rows = texts(
        db,
        "SELECT type || ' ' || name || ' ' || COALESCE(sql, '') AS text FROM main.sqlite_master ORDER BY type, name",
    );
    rows.extend(texts(
        db,
        "SELECT writer || ' ' || seq AS text FROM _connetto_pending ORDER BY position",
    ));
    rows.extend(texts(db, "SELECT label AS text FROM notes"));
    rows
}

/// A replica that records the previous build and holds one write queued
/// under it, so an open at the current one rebuilds it in place.
async fn behind(directory: &std::path::Path, keys: &SharedKeys) -> SqliteConnection {
    let mut db = seed(directory, keys, "account", schema(2), true).await;
    set_state(&mut db, "main", State::Behind, schema(1).version().hash());
    db
}

/// A stamped replica with its record erased, so a reopen restamps it.
async fn unrecorded(directory: &std::path::Path, keys: &SharedKeys) -> SqliteConnection {
    let mut db = seed(directory, keys, "account", schema(2), true).await;
    db.batch_execute("PRAGMA main.user_version = 0").unwrap();
    db
}

/// A rebuild that cannot read the queue's capture major is refused, and the
/// file stands as it was.
#[tokio::test]
async fn a_rebuild_that_cannot_read_the_queue_capture_major_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let keys = SharedKeys::default();
    let mut db = behind(directory.path(), &keys).await;
    db.batch_execute("ALTER TABLE _connetto_pending DROP COLUMN major")
        .unwrap();
    let before = main_dump(&mut db);
    drop(db);
    let Err(error) = open(directory.path(), &keys, "account", schema(2)).await else {
        panic!("opened a replica whose queue lost its capture major");
    };
    assert!(
        matches!(error, ClientError::Db(_)),
        "wrong refusal: {error:?}"
    );
    let mut db = raw(directory.path(), &keys, "account", true).await;
    assert_eq!(
        main_dump(&mut db),
        before,
        "the refusal left the file untouched"
    );
}

/// A queued write that no longer parses is refused by the rebuild, and both
/// files stand as they were.
#[tokio::test]
async fn a_rebuild_that_cannot_parse_a_queued_write_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let keys = SharedKeys::default();
    let mut db = behind(directory.path(), &keys).await;
    db.batch_execute("UPDATE _connetto_pending SET changeset = X'FF00FF'")
        .unwrap();
    let before_main = snapshot(&mut db, "main");
    let before_shared = snapshot(&mut db, "connetto_shared");
    drop(db);
    let Err(error) = open(directory.path(), &keys, "account", schema(2)).await else {
        panic!("opened a replica whose queued write no longer parses");
    };
    assert!(
        matches!(error, ClientError::Apply(_)),
        "wrong refusal: {error:?}"
    );
    let mut db = raw(directory.path(), &keys, "account", true).await;
    assert_eq!(
        snapshot(&mut db, "main"),
        before_main,
        "the refusal left main untouched"
    );
    assert_eq!(
        snapshot(&mut db, "connetto_shared"),
        before_shared,
        "the refusal left the shared cache untouched"
    );
}

/// A rename record of the wrong shape is refused by the rebuild.
#[tokio::test]
async fn a_rebuild_that_cannot_read_the_rename_record_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let keys = SharedKeys::default();
    let mut db = behind(directory.path(), &keys).await;
    db.batch_execute(
        "DROP TABLE _connetto_build_renames; CREATE TABLE _connetto_build_renames (a INTEGER); INSERT INTO _connetto_build_renames VALUES (1)",
    ).unwrap();
    let before_main = snapshot(&mut db, "main");
    let before_shared = snapshot(&mut db, "connetto_shared");
    drop(db);
    let Err(error) = open(directory.path(), &keys, "account", schema(2)).await else {
        panic!("opened a replica whose rename record lost its columns");
    };
    assert!(
        matches!(error, ClientError::Db(_)),
        "wrong refusal: {error:?}"
    );
    let mut db = raw(directory.path(), &keys, "account", true).await;
    assert_eq!(
        snapshot(&mut db, "main"),
        before_main,
        "the refusal left main untouched"
    );
    assert_eq!(
        snapshot(&mut db, "connetto_shared"),
        before_shared,
        "the refusal left the shared cache untouched"
    );
}

/// A queue that lost its changesets is refused by the rebuild.
#[tokio::test]
async fn a_rebuild_that_cannot_read_the_queued_changesets_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let keys = SharedKeys::default();
    let mut db = behind(directory.path(), &keys).await;
    db.batch_execute("ALTER TABLE _connetto_pending DROP COLUMN changeset")
        .unwrap();
    let before = main_dump(&mut db);
    drop(db);
    let Err(error) = open(directory.path(), &keys, "account", schema(2)).await else {
        panic!("opened a replica whose queue lost its changesets");
    };
    assert!(
        matches!(error, ClientError::Db(_)),
        "wrong refusal: {error:?}"
    );
    let mut db = raw(directory.path(), &keys, "account", true).await;
    assert_eq!(
        main_dump(&mut db),
        before,
        "the refusal left the file untouched"
    );
}

/// A held write the rebuild cannot rewrite is refused, and the write stands
/// as it was captured.
#[tokio::test]
async fn a_rebuild_that_cannot_rewrite_a_held_write_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let keys = SharedKeys::default();
    let mut db = behind(directory.path(), &keys).await;
    db.batch_execute(
        "CREATE TRIGGER block_rebuild_update BEFORE UPDATE ON _connetto_pending BEGIN SELECT RAISE(ABORT, 'the held write stays as captured'); END;",
    ).unwrap();
    let before_main = snapshot(&mut db, "main");
    let before_shared = snapshot(&mut db, "connetto_shared");
    drop(db);
    let Err(error) = open(directory.path(), &keys, "account", schema(2)).await else {
        panic!("opened a replica whose held write cannot be rewritten");
    };
    assert!(
        matches!(error, ClientError::Db(_)),
        "wrong refusal: {error:?}"
    );
    let mut db = raw(directory.path(), &keys, "account", true).await;
    assert_eq!(
        snapshot(&mut db, "main"),
        before_main,
        "the held write stands as captured"
    );
    assert_eq!(
        snapshot(&mut db, "connetto_shared"),
        before_shared,
        "the refusal left the shared cache untouched"
    );
}

/// A rebuild that cannot record its held batch is refused.
#[tokio::test]
async fn a_rebuild_that_cannot_record_its_held_batch_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let keys = SharedKeys::default();
    let mut db = behind(directory.path(), &keys).await;
    db.batch_execute(
        "CREATE TABLE _connetto_held_batch (major INTEGER PRIMARY KEY, version BLOB NOT NULL); CREATE TRIGGER block_held_batch BEFORE INSERT ON _connetto_held_batch BEGIN SELECT RAISE(ABORT, 'the held batch cannot be recorded'); END;",
    ).unwrap();
    let before_main = snapshot(&mut db, "main");
    let before_shared = snapshot(&mut db, "connetto_shared");
    drop(db);
    let Err(error) = open(directory.path(), &keys, "account", schema(2)).await else {
        panic!("opened a replica whose held batch cannot be recorded");
    };
    assert!(
        matches!(error, ClientError::Db(_)),
        "wrong refusal: {error:?}"
    );
    let mut db = raw(directory.path(), &keys, "account", true).await;
    assert_eq!(
        snapshot(&mut db, "main"),
        before_main,
        "the refusal left main untouched"
    );
    assert_eq!(
        snapshot(&mut db, "connetto_shared"),
        before_shared,
        "the refusal left the shared cache untouched"
    );
}

/// A rebuild that cannot create its held batch is refused.
#[tokio::test]
async fn a_rebuild_that_cannot_create_its_held_batch_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let keys = SharedKeys::default();
    let mut db = behind(directory.path(), &keys).await;
    db.batch_execute(
        "CREATE TABLE _main_hold (a INTEGER PRIMARY KEY); CREATE INDEX _connetto_held_batch ON _main_hold(a)",
    ).unwrap();
    let before_main = snapshot(&mut db, "main");
    let before_shared = snapshot(&mut db, "connetto_shared");
    drop(db);
    let Err(error) = open(directory.path(), &keys, "account", schema(2)).await else {
        panic!("opened a replica whose held batch cannot be created");
    };
    assert!(
        matches!(error, ClientError::Db(_)),
        "wrong refusal: {error:?}"
    );
    let mut db = raw(directory.path(), &keys, "account", true).await;
    assert_eq!(
        snapshot(&mut db, "main"),
        before_main,
        "the refusal left main untouched"
    );
    assert_eq!(
        snapshot(&mut db, "connetto_shared"),
        before_shared,
        "the refusal left the shared cache untouched"
    );
}

/// A replica that cannot create its build record is refused by the restamp.
#[tokio::test]
async fn a_replica_that_cannot_create_its_build_record_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let keys = SharedKeys::default();
    let mut db = unrecorded(directory.path(), &keys).await;
    db.batch_execute(
        "DROP TABLE _connetto_build; CREATE TABLE _main_hold (a INTEGER PRIMARY KEY); CREATE INDEX _connetto_build ON _main_hold(a)",
    ).unwrap();
    let before_main = snapshot(&mut db, "main");
    let before_shared = snapshot(&mut db, "connetto_shared");
    drop(db);
    let Err(error) = open(directory.path(), &keys, "account", schema(2)).await else {
        panic!("opened a replica whose build record cannot be created");
    };
    assert!(
        matches!(error, ClientError::Db(_)),
        "wrong refusal: {error:?}"
    );
    let mut db = raw(directory.path(), &keys, "account", true).await;
    assert_eq!(
        snapshot(&mut db, "main"),
        before_main,
        "the refusal left main untouched"
    );
    assert_eq!(
        snapshot(&mut db, "connetto_shared"),
        before_shared,
        "the refusal left the shared cache untouched"
    );
}

/// A replica whose build record cannot be stamped is refused by the restamp.
#[tokio::test]
async fn a_replica_that_cannot_stamp_its_build_record_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let keys = SharedKeys::default();
    let mut db = unrecorded(directory.path(), &keys).await;
    db.batch_execute(
        "DELETE FROM _connetto_build WHERE id = 1; CREATE TRIGGER block_build_stamp BEFORE INSERT ON _connetto_build BEGIN SELECT RAISE(ABORT, 'the build record cannot be stamped'); END;",
    ).unwrap();
    let before_main = snapshot(&mut db, "main");
    let before_shared = snapshot(&mut db, "connetto_shared");
    drop(db);
    let Err(error) = open(directory.path(), &keys, "account", schema(2)).await else {
        panic!("opened a replica whose build record cannot be stamped");
    };
    assert!(
        matches!(error, ClientError::Db(_)),
        "wrong refusal: {error:?}"
    );
    let mut db = raw(directory.path(), &keys, "account", true).await;
    assert_eq!(
        snapshot(&mut db, "main"),
        before_main,
        "the refusal left main untouched"
    );
    assert_eq!(
        snapshot(&mut db, "connetto_shared"),
        before_shared,
        "the refusal left the shared cache untouched"
    );
}

/// A replica whose rename record cannot be cleared is refused by the
/// restamp.
#[tokio::test]
async fn a_replica_that_cannot_clear_its_rename_record_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let keys = SharedKeys::default();
    let mut db = unrecorded(directory.path(), &keys).await;
    db.batch_execute(
        "CREATE TRIGGER block_rename_clear BEFORE DELETE ON _connetto_build_renames BEGIN SELECT RAISE(ABORT, 'the rename record cannot be cleared'); END;",
    ).unwrap();
    let before_main = snapshot(&mut db, "main");
    let before_shared = snapshot(&mut db, "connetto_shared");
    drop(db);
    let Err(error) = open(directory.path(), &keys, "account", schema(2)).await else {
        panic!("opened a replica whose rename record cannot be cleared");
    };
    assert!(
        matches!(error, ClientError::Db(_)),
        "wrong refusal: {error:?}"
    );
    let mut db = raw(directory.path(), &keys, "account", true).await;
    assert_eq!(
        snapshot(&mut db, "main"),
        before_main,
        "the refusal left main untouched"
    );
    assert_eq!(
        snapshot(&mut db, "connetto_shared"),
        before_shared,
        "the refusal left the shared cache untouched"
    );
}

/// A replica whose rename record cannot be written is refused by the
/// restamp.
#[tokio::test]
async fn a_replica_that_cannot_write_its_rename_record_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let keys = SharedKeys::default();
    let mut db = unrecorded(directory.path(), &keys).await;
    db.batch_execute(
        "CREATE TRIGGER block_rename_stamp BEFORE INSERT ON _connetto_build_renames BEGIN SELECT RAISE(ABORT, 'the rename record cannot be written'); END;",
    ).unwrap();
    let before_main = snapshot(&mut db, "main");
    let before_shared = snapshot(&mut db, "connetto_shared");
    drop(db);
    let Err(error) = open(directory.path(), &keys, "account", schema(2)).await else {
        panic!("opened a replica whose rename record cannot be written");
    };
    assert!(
        matches!(error, ClientError::Db(_)),
        "wrong refusal: {error:?}"
    );
    let mut db = raw(directory.path(), &keys, "account", true).await;
    assert_eq!(
        snapshot(&mut db, "main"),
        before_main,
        "the refusal left main untouched"
    );
    assert_eq!(
        snapshot(&mut db, "connetto_shared"),
        before_shared,
        "the refusal left the shared cache untouched"
    );
}

/// A shared cache that records a major and no build row beside it is
/// refused by name.
#[tokio::test]
async fn a_shared_record_missing_its_build_row_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let keys = SharedKeys::default();
    let mut db = seed(directory.path(), &keys, "account", schema(2), true).await;
    db.batch_execute(
        "DELETE FROM connetto_shared._connetto_build WHERE id = 1; PRAGMA connetto_shared.user_version = 2",
    ).unwrap();
    let before_shared = snapshot(&mut db, "connetto_shared");
    drop(db);
    let Err(error) = open(directory.path(), &keys, "account", schema(2)).await else {
        panic!("opened a shared cache recording a major without its build row");
    };
    let ClientError::ReplicaRecordMissing { recorded } = error else {
        panic!("wrong refusal: {error:?}");
    };
    assert_eq!(recorded, Major::new(2).unwrap());
    let mut db = raw(directory.path(), &keys, "account", true).await;
    assert_eq!(
        snapshot(&mut db, "connetto_shared"),
        before_shared,
        "the refusal left the shared cache untouched"
    );
}

/// A shared cache whose build record carries no hash or generation is
/// refused by name.
#[tokio::test]
async fn a_shared_record_with_null_build_fields_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let keys = SharedKeys::default();
    let mut db = seed(directory.path(), &keys, "account", schema(2), true).await;
    db.batch_execute(
        "DROP TABLE connetto_shared._connetto_build; CREATE TABLE connetto_shared._connetto_build (id INTEGER PRIMARY KEY CHECK (id = 1), version BLOB, generation BLOB); INSERT INTO connetto_shared._connetto_build VALUES (1, NULL, NULL); PRAGMA connetto_shared.user_version = 2",
    ).unwrap();
    let before_shared = snapshot(&mut db, "connetto_shared");
    drop(db);
    let Err(error) = open(directory.path(), &keys, "account", schema(2)).await else {
        panic!("opened a shared cache whose build record carries no fields");
    };
    let ClientError::ReplicaRecordMissing { recorded } = error else {
        panic!("wrong refusal: {error:?}");
    };
    assert_eq!(recorded, Major::new(2).unwrap());
    let mut db = raw(directory.path(), &keys, "account", true).await;
    assert_eq!(
        snapshot(&mut db, "connetto_shared"),
        before_shared,
        "the refusal left the shared cache untouched"
    );
}

/// A shared cache that cannot create its build record is refused by the
/// restamp.
#[tokio::test]
async fn a_shared_cache_that_cannot_create_its_build_record_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let keys = SharedKeys::default();
    let mut db = seed(directory.path(), &keys, "account", schema(2), true).await;
    db.batch_execute(
        "CREATE TABLE connetto_shared._shared_hold (a INTEGER PRIMARY KEY); DROP TABLE connetto_shared._connetto_build; CREATE INDEX connetto_shared._connetto_build ON _shared_hold(a); PRAGMA connetto_shared.user_version = 0",
    ).unwrap();
    let before_main = snapshot(&mut db, "main");
    let before_shared = snapshot(&mut db, "connetto_shared");
    drop(db);
    let Err(error) = open(directory.path(), &keys, "account", schema(2)).await else {
        panic!("opened a shared cache whose build record cannot be created");
    };
    assert!(
        matches!(error, ClientError::Db(_)),
        "wrong refusal: {error:?}"
    );
    let mut db = raw(directory.path(), &keys, "account", true).await;
    assert_eq!(
        snapshot(&mut db, "main"),
        before_main,
        "the refusal left main untouched"
    );
    assert_eq!(
        snapshot(&mut db, "connetto_shared"),
        before_shared,
        "the refusal left the shared cache untouched"
    );
}

/// A shared cache whose build record cannot be stamped is refused by the
/// restamp.
#[tokio::test]
async fn a_shared_cache_that_cannot_stamp_its_build_record_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let keys = SharedKeys::default();
    let mut db = seed(directory.path(), &keys, "account", schema(2), true).await;
    db.batch_execute(
        "DELETE FROM connetto_shared._connetto_build WHERE id = 1; DROP TABLE connetto_shared._connetto_build; CREATE TABLE connetto_shared._connetto_build (id INTEGER PRIMARY KEY CHECK (id = 2), version BLOB NOT NULL, generation BLOB NOT NULL); PRAGMA connetto_shared.user_version = 0",
    ).unwrap();
    let before_main = snapshot(&mut db, "main");
    let before_shared = snapshot(&mut db, "connetto_shared");
    drop(db);
    let Err(error) = open(directory.path(), &keys, "account", schema(2)).await else {
        panic!("opened a shared cache whose build record cannot be stamped");
    };
    assert!(
        matches!(error, ClientError::Db(_)),
        "wrong refusal: {error:?}"
    );
    let mut db = raw(directory.path(), &keys, "account", true).await;
    assert_eq!(
        snapshot(&mut db, "main"),
        before_main,
        "the refusal left main untouched"
    );
    assert_eq!(
        snapshot(&mut db, "connetto_shared"),
        before_shared,
        "the shared build record stands as it was"
    );
}

/// A replica that cannot create its generation record is refused by the
/// reopen.
#[tokio::test]
async fn a_replica_that_cannot_create_its_generation_record_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let keys = SharedKeys::default();
    let mut db = seed(directory.path(), &keys, "account", schema(2), true).await;
    db.batch_execute(
        "DROP TABLE _connetto_shared_generation; CREATE TABLE _main_hold (a INTEGER PRIMARY KEY); CREATE INDEX _connetto_shared_generation ON _main_hold(a); PRAGMA connetto_shared.user_version = 0",
    ).unwrap();
    let before_main = snapshot(&mut db, "main");
    let before_shared = snapshot(&mut db, "connetto_shared");
    drop(db);
    let Err(error) = open(directory.path(), &keys, "account", schema(2)).await else {
        panic!("opened a replica whose generation record cannot be created");
    };
    assert!(
        matches!(error, ClientError::Db(_)),
        "wrong refusal: {error:?}"
    );
    let mut db = raw(directory.path(), &keys, "account", true).await;
    assert_eq!(
        snapshot(&mut db, "main"),
        before_main,
        "the refusal left main untouched"
    );
    assert_eq!(
        snapshot(&mut db, "connetto_shared"),
        before_shared,
        "the refusal left the shared cache untouched"
    );
}

/// A generation record of the wrong shape is refused by the reopen.
#[tokio::test]
async fn a_replica_that_cannot_read_its_generation_record_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let keys = SharedKeys::default();
    let mut db = seed(directory.path(), &keys, "account", schema(2), true).await;
    db.batch_execute(
        "DROP TABLE _connetto_shared_generation; CREATE TABLE _connetto_shared_generation (id INTEGER PRIMARY KEY CHECK (id = 1), other BLOB); INSERT INTO _connetto_shared_generation VALUES (1, X'00')",
    ).unwrap();
    let before_main = main_dump(&mut db);
    let before_shared = snapshot(&mut db, "connetto_shared");
    drop(db);
    let Err(error) = open(directory.path(), &keys, "account", schema(2)).await else {
        panic!("opened a replica whose generation record lost its column");
    };
    assert!(
        matches!(error, ClientError::Db(_)),
        "wrong refusal: {error:?}"
    );
    let mut db = raw(directory.path(), &keys, "account", true).await;
    assert_eq!(
        main_dump(&mut db),
        before_main,
        "the refusal left main untouched"
    );
    assert_eq!(
        snapshot(&mut db, "connetto_shared"),
        before_shared,
        "the refusal left the shared cache untouched"
    );
}

/// A replica whose resume state cannot be cleared is refused by the reopen.
#[tokio::test]
async fn a_replica_that_cannot_clear_its_resume_state_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let keys = SharedKeys::default();
    let mut db = seed(directory.path(), &keys, "account", schema(2), true).await;
    db.batch_execute(
        "CREATE TRIGGER block_resume_clear BEFORE UPDATE ON _connetto_meta BEGIN SELECT RAISE(ABORT, 'the resume state cannot be cleared'); END; DELETE FROM _connetto_shared_generation WHERE id = 1",
    ).unwrap();
    let before_main = snapshot(&mut db, "main");
    let before_shared = snapshot(&mut db, "connetto_shared");
    drop(db);
    let Err(error) = open(directory.path(), &keys, "account", schema(2)).await else {
        panic!("opened a replica whose resume state cannot be cleared");
    };
    assert!(
        matches!(error, ClientError::Db(_)),
        "wrong refusal: {error:?}"
    );
    let mut db = raw(directory.path(), &keys, "account", true).await;
    assert_eq!(
        snapshot(&mut db, "main"),
        before_main,
        "the refusal left main untouched"
    );
    assert_eq!(
        snapshot(&mut db, "connetto_shared"),
        before_shared,
        "the refusal left the shared cache untouched"
    );
}

/// A replica whose generation record cannot be written is refused by the
/// reopen.
#[tokio::test]
async fn a_replica_that_cannot_write_its_generation_record_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let keys = SharedKeys::default();
    let mut db = seed(directory.path(), &keys, "account", schema(2), true).await;
    db.batch_execute(
        "DELETE FROM _connetto_shared_generation WHERE id = 1; CREATE TRIGGER block_generation_stamp BEFORE INSERT ON _connetto_shared_generation BEGIN SELECT RAISE(ABORT, 'the generation record cannot be written'); END;",
    ).unwrap();
    let before_main = snapshot(&mut db, "main");
    let before_shared = snapshot(&mut db, "connetto_shared");
    drop(db);
    let Err(error) = open(directory.path(), &keys, "account", schema(2)).await else {
        panic!("opened a replica whose generation record cannot be written");
    };
    assert!(
        matches!(error, ClientError::Db(_)),
        "wrong refusal: {error:?}"
    );
    let mut db = raw(directory.path(), &keys, "account", true).await;
    assert_eq!(
        snapshot(&mut db, "main"),
        before_main,
        "the refusal left main untouched"
    );
    assert_eq!(
        snapshot(&mut db, "connetto_shared"),
        before_shared,
        "the refusal left the shared cache untouched"
    );
}

diesel::table! {
    vocabulary (id) {
        id -> BigInt,
        label -> Text,
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Vocabulary;

impl connetto_client::LiveSpec for Vocabulary {
    const NAME: &'static str = "vocabulary";
    type Row = (i64, String);
    type Handle = connetto_client::LiveQuery<(i64, String)>;

    fn query<T>(
        &self,
    ) -> impl connetto_client::Watchable<T, Self::Row, Handle = Self::Handle> + use<T>
    where
        T: connetto_core::traits::Transport + connetto_core::traits::MaybeSend + 'static,
        T::Error: core::fmt::Display,
    {
        vocabulary::table
    }
}
