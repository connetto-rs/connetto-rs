//! Row changes and their commits, positioned as a pgoutput stream positions them.
//!
//! ```
//! use connetto_test_harness::change_feed::ChangeFeed;
//!
//! let mut feed = ChangeFeed::default();
//! let orders = feed.table("orders", &["id"]);
//! let (events, commit) = feed.commit([
//!     orders.insert(&[("id", "1"), ("status", "paid")]),
//!     orders.delete(&[("id", "2"), ("status", "void")]),
//! ]);
//! assert_eq!(events.len(), 2);
//! assert!(events.iter().all(|event| event.position().commit_lsn() == commit.position().commit_lsn()));
//! let later = feed.one(orders.update(&[("id", "1"), ("status", "paid")], &[("id", "1"), ("status", "sent")]));
//! assert!(later.position() > commit.position());
//! ```

use pg_walstream::{ChangeEvent, ColumnValue, Lsn, ReplicaIdentity, RowData};
use subql::{PgChangeEvent, PgCommit, PgCommitPosition, PgLsn, PgXid, SourceItem};

const FIRST_USER_OID: u32 = 16384;

/// A source item of [`ChangeFeed::items`], which carries no relations.
pub type FeedItem = SourceItem<PgChangeEvent, PgCommit, subql::PgRelation>;

/// Stamps each committed transaction with the next WAL positions and transaction id.
#[derive(Debug)]
pub struct ChangeFeed {
    lsn: u64,
    xid: u32,
    tables: u32,
    announced: Vec<u32>,
}

impl Default for ChangeFeed {
    fn default() -> Self {
        Self {
            lsn: 0,
            xid: 3,
            tables: 0,
            announced: Vec::new(),
        }
    }
}

/// A replicated table, keyed by its primary key columns.
#[derive(Clone, Debug)]
pub struct FeedTable {
    oid: u32,
    name: std::sync::Arc<str>,
    key: Vec<std::sync::Arc<str>>,
}

/// One row change, positioned when its transaction commits.
#[derive(Clone, Debug)]
pub struct Change {
    table: FeedTable,
    kind: ChangeKind,
}

#[derive(Clone, Debug)]
enum ChangeKind {
    Insert(RowData),
    Update(Box<(RowData, RowData)>),
    Delete(RowData),
}

impl ChangeFeed {
    /// A table of the feed whose primary key is `key`.
    pub fn table(&mut self, name: &str, key: &[&str]) -> FeedTable {
        let oid = FIRST_USER_OID + self.tables;
        self.tables += 1;
        FeedTable {
            oid,
            name: std::sync::Arc::from(name),
            key: key
                .iter()
                .map(|column| std::sync::Arc::from(*column))
                .collect(),
        }
    }

    /// Commit `changes` as one transaction, returning its row events in order and its commit.
    ///
    /// # Panics
    ///
    /// When the transaction's WAL span overflows `u64`.
    pub fn commit(
        &mut self,
        changes: impl IntoIterator<Item = Change>,
    ) -> (Vec<PgChangeEvent>, PgCommit) {
        let changes: Vec<Change> = changes.into_iter().collect();
        // A table's first change in the stream follows its Relation message, which takes a WAL record.
        let mut records = 0;
        for change in &changes {
            if !self.announced.contains(&change.table.oid) {
                self.announced.push(change.table.oid);
                records += 1;
            }
        }
        let rows = u64::try_from(changes.len()).expect("a change count fits in u64");
        let commit_lsn = self.lsn + records + rows + 2;
        let xid = self.xid;
        self.xid = self.xid.wrapping_add(1);
        let mut at = self.lsn + 1 + records;
        let events = changes
            .into_iter()
            .zip(1..)
            .map(|(change, ordinal)| {
                at += 1;
                PgChangeEvent::new(
                    change.into_event(Lsn::new(at)),
                    PgCommitPosition::new(PgLsn(commit_lsn), PgXid(xid), ordinal),
                )
            })
            .collect();
        self.lsn = commit_lsn;
        let commit = PgCommit::new(
            PgCommitPosition::at_commit(PgLsn(commit_lsn), PgXid(xid)),
            PgLsn(commit_lsn + 1),
        );
        (events, commit)
    }

    /// [`ChangeFeed::commit`] as the source items a stream yields, its events then its commit.
    pub fn items(&mut self, changes: impl IntoIterator<Item = Change>) -> Vec<FeedItem> {
        let (events, commit) = self.commit(changes);
        events
            .into_iter()
            .map(SourceItem::Event)
            .chain([SourceItem::Commit(commit)])
            .collect()
    }

    /// The row event of `change` committed alone.
    ///
    /// # Panics
    ///
    /// When the transaction's WAL span overflows `u64`.
    pub fn one(&mut self, change: Change) -> PgChangeEvent {
        let (events, _) = self.commit([change]);
        events
            .into_iter()
            .next()
            .expect("one change commits one event")
    }
}

impl FeedTable {
    /// An insert of `row`.
    #[must_use]
    pub fn insert(&self, row: &[(&str, &str)]) -> Change {
        self.change(ChangeKind::Insert(cells(row)))
    }

    /// An update of the full row `old` to `new`, as `REPLICA IDENTITY FULL` sends it.
    #[must_use]
    pub fn update(&self, old: &[(&str, &str)], new: &[(&str, &str)]) -> Change {
        self.change(ChangeKind::Update(Box::new((cells(old), cells(new)))))
    }

    /// A delete of the full row `old`, as `REPLICA IDENTITY FULL` sends it.
    #[must_use]
    pub fn delete(&self, old: &[(&str, &str)]) -> Change {
        self.change(ChangeKind::Delete(cells(old)))
    }

    fn change(&self, kind: ChangeKind) -> Change {
        Change {
            table: self.clone(),
            kind,
        }
    }
}

impl Change {
    /// The change with SQL `NULL` in `column` of each row image it carries.
    #[must_use]
    pub fn null(mut self, column: &str) -> Self {
        match &mut self.kind {
            ChangeKind::Insert(row) | ChangeKind::Delete(row) => {
                row.push(std::sync::Arc::from(column), ColumnValue::Null);
            }
            ChangeKind::Update(rows) => {
                rows.0.push(std::sync::Arc::from(column), ColumnValue::Null);
                rows.1.push(std::sync::Arc::from(column), ColumnValue::Null);
            }
        }
        self
    }

    fn into_event(self, lsn: Lsn) -> ChangeEvent {
        let FeedTable { oid, name, key } = self.table;
        match self.kind {
            ChangeKind::Insert(row) => ChangeEvent::insert("public", name, oid, row, lsn),
            ChangeKind::Update(rows) => {
                let (old, new) = *rows;
                ChangeEvent::update(
                    "public",
                    name,
                    oid,
                    Some(old),
                    new,
                    ReplicaIdentity::Full,
                    key,
                    lsn,
                )
            }
            ChangeKind::Delete(old) => {
                ChangeEvent::delete("public", name, oid, old, ReplicaIdentity::Full, key, lsn)
            }
        }
    }
}

fn cells(row: &[(&str, &str)]) -> RowData {
    let mut data = RowData::with_capacity(row.len());
    for (column, value) in row {
        data.push(std::sync::Arc::from(*column), ColumnValue::text(value));
    }
    data
}
