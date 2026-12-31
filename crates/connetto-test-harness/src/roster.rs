//! Explicit caller and row grants for integration fixtures.

use core::convert::Infallible;
use core::future::ready;
use std::sync::Arc;

use connetto_core::auth::{
    DEFAULT_LINK_IDS_SETTING, DEFAULT_USER_SETTING, Principal, ShareLinkKey,
};
use connetto_server::Watcher;
use sql_traits::prelude::DatabaseLike;
use subql::backend::{Pg18, Value};
use subql::rlsish::Request;
use subql::visibility::{PolicyReach, RowView, RowWrite, Verdict, VisibilityPolicy};
use subql::{ColumnId, PgDieselDatabase, TableId};

/// Every table identity in the served catalog.
#[must_use]
pub fn served_tables(catalog: &PgDieselDatabase) -> Arc<[TableId]> {
    catalog
        .tables()
        .zip(0..)
        .map(|(_, identity)| identity)
        .collect()
}

/// The primary key every fixture withholds from its own caller.
///
/// A fixture seeds a row with this key and asserts it never arrives. The value
/// is arbitrary and only has to miss every key the fixtures already use.
pub const WITHHELD_ID: i64 = 4242;

/// A policy told which callers it grants and which rows it withholds.
///
/// Named fixture identities resolve through [`crate::ids::user`].
///
/// A withheld key is refused to every caller, granted or not, on both the read
/// and the write question. That is what a fixture asserts on: the row exists,
/// the caller is granted everything else, and the row still must not arrive.
///
/// The write question is answered from the same two rules rather than passing,
/// because a stand-in that allowed every write would be the thing this type
/// replaced, wearing one fewer name.
// No `Default`: "grants nobody" has exactly one spelling, `granting_nobody`,
// so a fixture cannot arrive at it by accident.
#[derive(Debug, Clone)]
pub struct RosterAuth {
    links: Vec<ShareLinkKey>,
    identities: Vec<rosetta_uuid::Uuid>,
    /// Whether the caller carrying neither an identity nor a share key is
    /// granted.
    unnamed: bool,
    /// Primary keys refused to everybody.
    withheld: Vec<i64>,
    /// A value at `column` at or above `threshold` is refused to everybody.
    ceiling: Option<(u16, i64)>,
    tables: Arc<[TableId]>,
}

impl RosterAuth {
    /// Grant one caller on the served tables.
    pub fn granting(name: impl Into<String>, tables: impl Into<Arc<[TableId]>>) -> Self {
        Self::granting_nobody(tables).and(name)
    }

    /// Grant nobody on the served tables.
    #[must_use]
    pub fn granting_nobody(tables: impl Into<Arc<[TableId]>>) -> Self {
        Self {
            links: Vec::new(),
            identities: Vec::new(),
            unnamed: false,
            withheld: Vec::new(),
            ceiling: None,
            tables: tables.into(),
        }
    }

    /// Grant one more caller.
    #[must_use]
    pub fn and(mut self, name: impl Into<String>) -> Self {
        let name = name.into();
        if let Ok(link) = serde_json::from_str::<ShareLinkKey>(&name) {
            self.links.push(link);
        } else {
            self.identities
                .push(name.parse().unwrap_or_else(|_| crate::ids::user(&name)));
        }
        self
    }

    /// Grant the caller that presents neither an identity nor a share key.
    ///
    /// One named entry and not a way back to granting everybody: a caller
    /// holding a name this roster does not list is still refused. It exists
    /// because connetto serves an unidentified caller on purpose, and a test
    /// proving the database refuses such a caller's write needs the write to
    /// reach the database.
    #[must_use]
    pub fn and_the_unnamed_caller(mut self) -> Self {
        self.unnamed = true;
        self
    }

    /// Withhold one primary key from everybody.
    #[must_use]
    pub fn withholding(mut self, key: i64) -> Self {
        self.withheld.push(key);
        self
    }

    /// Refuse every row whose value at `column` reaches `threshold`, so a
    /// fixture can cross one row past a policy ceiling.
    #[must_use]
    pub fn ceiling(mut self, column: u16, threshold: i64) -> Self {
        self.ceiling = Some((column, threshold));
        self
    }

    /// Whether the roster names this caller.
    fn grants(&self, caller: &Principal) -> bool {
        if let Some(identity) = caller.identity()
            && self.identities.contains(&identity.user_id)
        {
            return true;
        }
        if caller
            .capabilities()
            .iter()
            .any(|subject| self.links.contains(subject.key()))
        {
            return true;
        }
        self.unnamed && caller.identity().is_none() && caller.capabilities().is_empty()
    }

    /// Whether this row is one of the withheld ones.
    ///
    /// The key is read straight off the row view, the way the row-level-security
    /// policy reads it. A row whose first column is not an integer is not
    /// withheld, so a fixture over a table with a binary or text key cannot
    /// withhold anything and must not claim that. A ceiling refuses by value,
    /// so it withholds only a row whose column holds an integer.
    fn withholds<R>(&self, row: &R) -> bool
    where
        R: RowView<Version = Pg18> + ?Sized,
    {
        if matches!(row.value_at(0), Ok(Value::Int(key)) if self.withheld.contains(&key)) {
            return true;
        }
        self.ceiling.is_some_and(|(column, threshold)| {
            matches!(row.value_at(column), Ok(Value::Int(value)) if value >= threshold)
        })
    }
}

impl VisibilityPolicy for RosterAuth {
    type Watcher = Watcher;
    type Error = Infallible;
    type Version = Pg18;

    fn may_see<R>(
        &self,
        row: &R,
        watchers: &[Self::Watcher],
        verdicts: &mut [Verdict],
    ) -> impl Future<Output = Result<(), Infallible>> + Send
    where
        R: RowView<Version = Pg18> + Sync + ?Sized,
    {
        if !self.withholds(row) {
            for (watcher, verdict) in watchers.iter().zip(verdicts.iter_mut()) {
                if self.grants(&watcher.principal) {
                    *verdict = Verdict::Allow;
                }
            }
        }
        ready(Ok(()))
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn may_write<R>(
        &self,
        write: RowWrite<'_, R>,
        watcher: &Self::Watcher,
    ) -> Result<Verdict, Infallible>
    where
        R: RowView<Version = Pg18> + Sync + ?Sized,
    {
        let touches_withheld = match write {
            RowWrite::Insert { new, .. } => self.withholds(new),
            RowWrite::Update { old, new, .. } => self.withholds(old) || self.withholds(new),
            RowWrite::UpdateUsing { old, .. } | RowWrite::Delete { old, .. } => self.withholds(old),
            // The question learned a verb this does not know, so it refuses
            // rather than guessing which version it should have looked at.
            _ => true,
        };
        Ok(if touches_withheld || !self.grants(&watcher.principal) {
            Verdict::Deny
        } else {
            Verdict::Allow
        })
    }
}

impl PolicyReach for RosterAuth {
    fn reaching(&self, _table: TableId) -> Arc<[TableId]> {
        Arc::from([])
    }

    fn read_by(&self, _table: TableId) -> Arc<[TableId]> {
        Arc::from([])
    }

    fn concerned<R>(
        &self,
        _previous: Option<&R>,
        _resulting: Option<&R>,
        _reached: TableId,
        _watchers: &[Self::Watcher],
        _concerned: &mut [bool],
    ) -> Result<(), Infallible>
    where
        R: RowView<Version = Pg18> + ?Sized,
    {
        Ok(())
    }

    fn policy_columns(&self, table: TableId, _request: &Request) -> Option<Arc<[ColumnId]>> {
        Some(if self.tables.contains(&table) {
            match self.ceiling {
                Some((column, _)) if column != 0 => Arc::from([0, column]),
                _ => Arc::from([0]),
            }
        } else {
            Arc::from([])
        })
    }

    fn depending(&self, setting: &str, watcher: &Self::Watcher) -> Arc<[TableId]> {
        let subjects_reach = setting.eq_ignore_ascii_case(DEFAULT_LINK_IDS_SETTING)
            && !watcher
                .principal
                .identity()
                .is_some_and(|identity| self.identities.contains(&identity.user_id));
        if setting.eq_ignore_ascii_case(DEFAULT_USER_SETTING) || subjects_reach {
            Arc::clone(&self.tables)
        } else {
            Arc::from([])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{RosterAuth, WITHHELD_ID};
    use connetto_core::SessionId;
    use connetto_core::auth::{
        AuthContext, CapabilitySubject, Principal, Subject, VerifiedSession,
    };
    use connetto_server::{Watcher, WatcherContext};
    use std::sync::Arc;
    use subql::backend::{Pg18, Postgres, Value};
    use subql::visibility::{RowView, RowWrite, Verdict, VisibilityPolicy};
    use subql::{ColumnId, TableId, ValueError};

    /// One row of one table, carrying an integer key and nothing else.
    struct Row(i64);

    impl RowView for Row {
        type Version = Pg18;

        fn table_id(&self) -> TableId {
            0
        }

        fn value_at(&self, col: ColumnId) -> Result<Value<Postgres>, ValueError> {
            if col == 0 {
                Ok(Value::Int(self.0))
            } else {
                Ok(Value::Missing)
            }
        }

        fn list_at(
            &self,
            _column: ColumnId,
        ) -> Result<subql::backend::ArrayCell<Pg18>, ValueError> {
            Ok(subql::backend::ArrayCell::Missing)
        }
    }

    fn signed_in(user: &str) -> Watcher {
        let mut principal = Principal::unidentified(SessionId::from_token_hash(user));
        principal
            .accept(Subject::Identity(VerifiedSession {
                context: Some(AuthContext::new(crate::ids::user(user))),
                acting_app: None,
                session_id: SessionId::from_token_hash(user),
                bot_list: None,
                verified_email: None,
            }))
            .expect("one identity");
        WatcherContext::default().watcher(Arc::new(principal))
    }

    fn holding_a_key(key: &str) -> Watcher {
        let mut principal = Principal::unidentified(SessionId::from_token_hash(key));
        principal
            .accept(Subject::Capability(CapabilitySubject::new(
                connetto_core::test_support::share_link(key),
            )))
            .expect("a capability");
        WatcherContext::default().watcher(Arc::new(principal))
    }

    fn nobody() -> Watcher {
        WatcherContext::default().watcher(Arc::new(Principal::unidentified(
            SessionId::from_token_hash("nobody"),
        )))
    }

    async fn verdicts(auth: &RosterAuth, key: i64, watchers: &[Watcher]) -> Vec<Verdict> {
        let mut answers = vec![Verdict::Deny; watchers.len()];
        auth.may_see(&Row(key), watchers, &mut answers)
            .await
            .expect("infallible");
        answers
    }

    #[tokio::test]
    async fn a_caller_the_roster_does_not_name_is_refused() {
        let auth = RosterAuth::granting(crate::ids::user("alice").to_string(), [0]);
        let watchers = vec![signed_in("alice"), signed_in("mallory")];
        assert_eq!(
            verdicts(&auth, 1, &watchers).await,
            vec![Verdict::Allow, Verdict::Deny],
            "the roster names alice and nobody else"
        );
    }

    #[tokio::test]
    async fn a_roster_granting_nobody_refuses_every_caller() {
        let auth = RosterAuth::granting_nobody([0]);
        let watchers = vec![signed_in("alice"), holding_a_key("abc"), nobody()];
        assert_eq!(
            verdicts(&auth, 1, &watchers).await,
            vec![Verdict::Deny; 3],
            "an empty roster grants nothing to anybody"
        );
    }

    #[tokio::test]
    async fn a_share_key_is_named_by_its_namespace_and_id() {
        let auth = RosterAuth::granting(
            serde_json::to_string(&connetto_core::test_support::share_link("abc"))
                .expect("share link grant"),
            [0],
        );
        assert_eq!(
            verdicts(&auth, 1, &[holding_a_key("abc")]).await,
            vec![Verdict::Allow]
        );
        assert_eq!(
            verdicts(&auth, 1, &[holding_a_key("def")]).await,
            vec![Verdict::Deny],
            "another key is another subject"
        );
    }

    #[tokio::test]
    async fn the_unnamed_caller_is_refused_unless_the_roster_admits_it() {
        let refusing = RosterAuth::granting(crate::ids::user("alice").to_string(), [0]);
        assert_eq!(
            verdicts(&refusing, 1, &[nobody()]).await,
            vec![Verdict::Deny]
        );

        let admitting = RosterAuth::granting(crate::ids::user("alice").to_string(), [0])
            .and_the_unnamed_caller();
        assert_eq!(
            verdicts(&admitting, 1, &[nobody()]).await,
            vec![Verdict::Allow]
        );
        assert_eq!(
            verdicts(&admitting, 1, &[signed_in("mallory")]).await,
            vec![Verdict::Deny],
            "admitting the unnamed caller is not admitting a named one"
        );
    }

    #[tokio::test]
    async fn the_withheld_row_is_refused_to_a_granted_caller() {
        let auth = RosterAuth::granting(crate::ids::user("alice").to_string(), [0])
            .withholding(WITHHELD_ID);
        let watchers = vec![signed_in("alice")];
        assert_eq!(verdicts(&auth, 1, &watchers).await, vec![Verdict::Allow]);
        assert_eq!(
            verdicts(&auth, WITHHELD_ID, &watchers).await,
            vec![Verdict::Deny],
            "the withheld row is refused to the caller the roster grants"
        );
    }

    #[tokio::test]
    async fn the_write_question_follows_the_same_two_rules() {
        let auth = RosterAuth::granting(crate::ids::user("alice").to_string(), [0])
            .withholding(WITHHELD_ID);
        let alice = signed_in("alice");
        let mallory = signed_in("mallory");

        let own = Row(1);
        let withheld = Row(WITHHELD_ID);
        assert_eq!(
            auth.may_write(
                RowWrite::Insert {
                    new: &own,
                    assigned: &[0]
                },
                &alice
            )
            .await
            .expect("infallible"),
            Verdict::Allow
        );
        assert_eq!(
            auth.may_write(
                RowWrite::Insert {
                    new: &own,
                    assigned: &[0]
                },
                &mallory
            )
            .await
            .expect("infallible"),
            Verdict::Deny,
            "a caller the roster does not name writes nothing"
        );
        assert_eq!(
            auth.may_write(
                RowWrite::Delete {
                    old: &withheld,
                    read: &[0]
                },
                &alice
            )
            .await
            .expect("infallible"),
            Verdict::Deny,
            "the withheld row cannot be written either"
        );
        assert_eq!(
            auth.may_write(
                RowWrite::Update {
                    old: &own,
                    new: &withheld,
                    assigned: &[0],
                    read: &[0],
                },
                &alice,
            )
            .await
            .expect("infallible"),
            Verdict::Deny,
            "an update is judged on both versions"
        );
    }
}
