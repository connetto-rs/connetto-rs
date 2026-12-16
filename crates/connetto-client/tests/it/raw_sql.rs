//! A live query written in SQL, the escape hatch for a query Diesel's DSL
//! cannot express yet, followed as a keyed descriptor.

use connetto_client::{
    ClientBuilder, ConnettoClient, DataDir, KeyedSpec, LiveQuery, LiveSpec, MemoryRefreshStore,
    RawSql, Watchable, follow,
};
use connetto_core::traits::{MaybeSend, Transport};
use diesel::prelude::*;
use diesel::sql_types::Integer;
use diesel::sqlite::Sqlite;
use tempfile::{TempDir, tempdir};
use tokio::sync::mpsc;

use super::support::{NeverDial, Script};

const DDL: &str = "CREATE TABLE slots (id INTEGER PRIMARY KEY, template_namespace INTEGER NOT \
                   NULL, template_id INTEGER NOT NULL, label TEXT NOT NULL)";

/// The bound on every wait, which only detects a hang.
const BOUND: core::time::Duration = core::time::Duration::from_secs(5);

diesel::table! {
    /// The slots of each template, keyed by the template's two-column key.
    slots (id) {
        /// Slot identifier, the primary key
        id -> Integer,
        /// First column of the template key
        template_namespace -> Integer,
        /// Second column of the template key
        template_id -> Integer,
        /// Slot label
        label -> Text,
    }
}

#[derive(QueryableByName, Debug, PartialEq, Clone, serde::Serialize, serde::Deserialize)]
#[diesel(table_name = slots)]
#[diesel(check_for_backend(Sqlite))]
struct Slot {
    id: i32,
    template_namespace: i32,
    template_id: i32,
    label: String,
}

fn slot(id: i32, template: (i32, i32), label: &str) -> Slot {
    Slot {
        id,
        template_namespace: template.0,
        template_id: template.1,
        label: label.to_owned(),
    }
}

/// The slots of every template in a key list the client holds.
#[derive(serde::Serialize, serde::Deserialize)]
struct TemplateSlots {
    templates: Vec<(i32, i32)>,
}

impl LiveSpec for TemplateSlots {
    const NAME: &'static str = "template_slots";
    type Row = Slot;
    type Handle = LiveQuery<Slot>;

    fn query<T>(&self) -> impl Watchable<T, Slot, Handle = LiveQuery<Slot>> + use<T>
    where
        T: Transport + MaybeSend + 'static,
        T::Error: core::fmt::Display,
    {
        // Diesel cannot write a row-value IN over a list of tuples on SQLite yet.
        let tuples = vec!["(?, ?)"; self.templates.len()].join(", ");
        let mut query = diesel::sql_query(format!(
            "SELECT id, template_namespace, template_id, label FROM slots \
             WHERE (template_namespace, template_id) IN ({tuples}) ORDER BY id"
        ))
        .into_boxed_clone::<Sqlite>();
        for &(namespace, id) in &self.templates {
            query = query.bind::<Integer, _>(namespace).bind::<Integer, _>(id);
        }
        RawSql::new(query)
    }
}

impl KeyedSpec for TemplateSlots {
    type Key = i32;

    fn key(row: &Slot) -> i32 {
        row.id
    }
}

/// A running client that never reaches a server, with its pump spawned.
async fn offline_client(dir: &TempDir) -> ConnettoClient<Script> {
    let credential = super::support::held("tester");
    let store = super::support::key_store(&credential).await;
    let conn = ClientBuilder::new(super::support::bundle(DDL), NeverDial::<Script>::default())
        .signed_in(credential)
        .durable(
            DataDir::new(dir.path().to_path_buf()),
            store,
            MemoryRefreshStore::default(),
        )
        .open_driven()
        .await
        .expect("open with no server");
    let (client, pump) = ConnettoClient::with_pump(conn);
    tokio::spawn(pump);
    client
}

async fn insert(client: &ConnettoClient<Script>, row: Slot) {
    let values = (
        slots::id.eq(row.id),
        slots::template_namespace.eq(row.template_namespace),
        slots::template_id.eq(row.template_id),
        slots::label.eq(row.label),
    );
    client
        .with_conn(move |conn| {
            diesel::insert_into(slots::table)
                .values(values)
                .execute(conn.conn())
        })
        .await
        .expect("gate not locked")
        .expect("insert");
}

async fn next_snapshot(snapshots: &mut mpsc::UnboundedReceiver<Vec<Slot>>) -> Vec<Slot> {
    tokio::time::timeout(BOUND, snapshots.recv())
        .await
        .expect("a snapshot within the bound")
        .expect("the loop holds the sender")
}

/// The descriptor follows the rows whose key pair is listed, and a row whose
/// columns each appear in the list while its pair does not stays out.
#[tokio::test]
async fn raw_sql_descriptor_follows_only_its_listed_keys() {
    let dir = tempdir().expect("temp dir");
    let client = offline_client(&dir).await;
    let (snapshot_sender, mut snapshots) = mpsc::unbounded_channel();
    let following = tokio::spawn(follow(
        client.clone(),
        TemplateSlots {
            templates: vec![(1, 1), (2, 2)],
        },
        connetto_client::Lifetime::Element,
        move |rows, _retirement| {
            snapshot_sender
                .send(rows)
                .expect("the test holds the receiver");
        },
        |failure| panic!("the feed ended: {failure:?}"),
    ));

    assert_eq!(next_snapshot(&mut snapshots).await, Vec::new());
    insert(&client, slot(1, (1, 1), "first")).await;
    assert_eq!(
        next_snapshot(&mut snapshots).await,
        vec![slot(1, (1, 1), "first")]
    );

    insert(&client, slot(2, (1, 2), "unlisted")).await;
    insert(&client, slot(3, (2, 2), "second")).await;
    assert_eq!(
        next_snapshot(&mut snapshots).await,
        vec![slot(1, (1, 1), "first"), slot(3, (2, 2), "second")]
    );
    following.abort();
}
