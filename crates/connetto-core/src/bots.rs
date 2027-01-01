//! A bot's registration code and the list a bot session carries, the registry
//! itself being connetto-schema core's tables.

/// The code's canonical form: uppercase, group separators and whitespace
/// removed. The client and the server both hash this one form, so a code
/// typed in lowercase or without dashes settles, and a character outside the
/// base32 alphabet changes the form and is refused like a wrong code.
#[must_use]
pub fn canonical_code(code: &str) -> String {
    code.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// One of the four verbs a bot list entry declares.
///
/// Named once here rather than per side, so the entries a session carries
/// and the rows core's registry stores name the same verb, and a spelling
/// outside the four, core's `propose` included, parses to `None` on both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verb {
    /// The `read` verb, `FOR SELECT`.
    Read,
    /// The `insert` verb, `FOR INSERT`.
    Insert,
    /// The `update` verb, `FOR UPDATE`.
    Update,
    /// The `delete` verb, `FOR DELETE`.
    Delete,
}

impl Verb {
    /// The column's spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Verb::Read => "read",
            Verb::Insert => "insert",
            Verb::Update => "update",
            Verb::Delete => "delete",
        }
    }

    /// The verb a wire or column spelling names, or `None` for a spelling
    /// outside the four.
    #[must_use]
    pub fn parse(spelled: &str) -> Option<Self> {
        match spelled {
            "read" => Some(Self::Read),
            "insert" => Some(Self::Insert),
            "update" => Some(Self::Update),
            "delete" => Some(Self::Delete),
            _ => None,
        }
    }
}

/// The effective list a bot session carries, the entries its connection
/// binds into [`crate::schema::BOT_LIST_SETTING`] and its replica's
/// [`crate::schema::BOT_LIST_FUNCTION`] answers.
///
/// Held as entries rather than as the joined text, so a list a login
/// resolved travels typed and is rendered only where a setting binds it.
///
/// A list holds only what connetto-schema's core admits, a table name
/// matching `^[a-z_][a-z0-9_]*$` of at most 63 characters and an `update` or
/// `delete` only beside a `read` of the same table, since PostgreSQL reads
/// the row a keyed `UPDATE` or `DELETE` acts on through the table's `SELECT`
/// policies. An `insert` alone is admitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BotList {
    entries: Vec<(String, Verb)>,
}

/// Why a list was refused at declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BotListRefusal {
    /// The table name is no lowercase identifier of at most 63 characters.
    TableName(String),
    /// An `update` or `delete` entry names a table the list does not read.
    WriteWithoutRead {
        /// The table written.
        table: String,
        /// The verb that writes it.
        verb: Verb,
    },
}

impl core::fmt::Display for BotListRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TableName(table) => {
                write!(f, "the table name {table:?} is no lowercase identifier")
            }
            Self::WriteWithoutRead { table, verb } => {
                write!(f, "{table}:{} needs {table}:read", verb.as_str())
            }
        }
    }
}

impl std::error::Error for BotListRefusal {}

/// Whether `table` is a name connetto-schema's core stores in a list.
fn is_list_table_name(table: &str) -> bool {
    let mut characters = table.bytes();
    table.len() <= 63
        && characters
            .next()
            .is_some_and(|first| first.is_ascii_lowercase() || first == b'_')
        && characters.all(|rest| rest.is_ascii_lowercase() || rest.is_ascii_digit() || rest == b'_')
}

impl BotList {
    /// A list from its entries, each a table and the verb it declares.
    ///
    /// # Errors
    ///
    /// Returns a [`BotListRefusal`] for a table name outside core's pattern or
    /// an `update` or `delete` entry without a `read` entry on its table.
    pub fn new(entries: impl IntoIterator<Item = (String, Verb)>) -> Result<Self, BotListRefusal> {
        let entries: Vec<(String, Verb)> = entries.into_iter().collect();
        for (table, verb) in &entries {
            if !is_list_table_name(table) {
                return Err(BotListRefusal::TableName(table.clone()));
            }
            if matches!(verb, Verb::Update | Verb::Delete)
                && !entries.contains(&(table.clone(), Verb::Read))
            {
                return Err(BotListRefusal::WriteWithoutRead {
                    table: table.clone(),
                    verb: *verb,
                });
            }
        }
        Ok(Self { entries })
    }

    /// The list declaring nothing, which sees and writes nothing.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// The entries, in the list's order.
    #[must_use]
    pub fn entries(&self) -> &[(String, Verb)] {
        &self.entries
    }

    /// Whether the list declares nothing, which sees and writes nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The text form the session setting carries, the entries' `table:verb`
    /// spellings joined by [`crate::schema::BOT_LIST_SEPARATOR`], the one
    /// renderer of it.
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = String::new();
        for (table, verb) in &self.entries {
            if !text.is_empty() {
                text.push(crate::schema::BOT_LIST_SEPARATOR);
            }
            text.push_str(table);
            text.push(':');
            text.push_str(verb.as_str());
        }
        text
    }

    /// The list [`Self::text`] rendered as `text`, `None` when an entry is
    /// no `table:verb` pair naming a table and one of the four verbs, or when
    /// [`Self::new`] refuses the entries.
    #[must_use]
    pub fn from_text(text: &str) -> Option<Self> {
        if text.is_empty() {
            return Some(Self::empty());
        }
        text.split(crate::schema::BOT_LIST_SEPARATOR)
            .map(|entry| {
                let (table, verb) = entry.rsplit_once(':')?;
                Some((table.to_owned(), Verb::parse(verb)?))
            })
            .collect::<Option<Vec<_>>>()
            .and_then(|entries| Self::new(entries).ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The canonical form is case-insensitive to the operator and to the
    /// group separators and whitespace, and a character outside the base32
    /// alphabet survives the form rather than being dropped, so it changes
    /// the hash and reads as a wrong code.
    #[test]
    fn the_canonical_form_folds_case_separators_and_keeps_foreign_characters() {
        for typed in [
            "K7Q2-9XAB-CDEF",
            "k7q2-9xab-cdef",
            "K7Q29XABCDEF",
            "k7q2 9xab cdef",
        ] {
            assert_eq!(
                canonical_code(typed),
                "K7Q29XABCDEF",
                "{typed} reads as the one canonical form"
            );
        }
        // A digit outside the base32 alphabet is kept, so the form differs
        // from the code it was typed from and the lookup misses.
        assert_eq!(canonical_code("k7q2-9xa0b"), "K7Q29XA0B");
    }

    /// The four spellings parse, and a spelling outside the four does not.
    #[test]
    fn the_four_verbs_parse_and_a_foreign_spelling_does_not() {
        assert_eq!(Verb::parse("read"), Some(Verb::Read));
        assert_eq!(Verb::parse("insert"), Some(Verb::Insert));
        assert_eq!(Verb::parse("update"), Some(Verb::Update));
        assert_eq!(Verb::parse("delete"), Some(Verb::Delete));
        assert_eq!(Verb::parse("drop"), None);
        assert_eq!(Verb::parse("*"), None);
        assert_eq!(
            [Verb::Read, Verb::Insert, Verb::Update, Verb::Delete,]
                .iter()
                .map(|verb| verb.as_str())
                .collect::<Vec<_>>(),
            ["read", "insert", "update", "delete"]
        );
    }

    /// The list's text is its entries' `table:verb` spellings joined by the
    /// separator, in the list's order, and an empty list renders to nothing.
    #[test]
    fn the_list_renders_its_entries_in_order() {
        let list = BotList::new([
            ("orders".to_owned(), Verb::Read),
            ("orders".to_owned(), Verb::Insert),
            ("invoices".to_owned(), Verb::Read),
        ])
        .unwrap();
        assert_eq!(list.text(), "orders:read,orders:insert,invoices:read");
        assert_eq!(
            list.entries(),
            &[
                ("orders".to_owned(), Verb::Read),
                ("orders".to_owned(), Verb::Insert),
                ("invoices".to_owned(), Verb::Read),
            ]
        );
        assert!(!list.is_empty());
        let empty = BotList::empty();
        assert!(empty.is_empty());
        assert_eq!(empty.text(), "");
    }

    /// A list's text parses back to the same entries, an empty text to the
    /// empty list, and a text with an entry that is no `table:verb` pair of
    /// a known verb to nothing, the wildcard included.
    #[test]
    fn the_text_parses_back_to_its_list() {
        let list = BotList::new([
            ("orders".to_owned(), Verb::Read),
            ("invoices".to_owned(), Verb::Read),
            ("invoices".to_owned(), Verb::Delete),
        ])
        .unwrap();
        assert_eq!(BotList::from_text(&list.text()), Some(list));
        assert_eq!(BotList::from_text(""), Some(BotList::empty()));
        for foreign in [
            crate::BOT_LIST_WILDCARD,
            "orders",
            "orders:drop",
            "orders:read,",
            ":read",
            "orders:delete",
        ] {
            assert_eq!(BotList::from_text(foreign), None, "{foreign:?}");
        }
    }

    /// An `update` or a `delete` without a `read` of its table is refused,
    /// whichever order the entries come in, and with the read it is admitted.
    #[test]
    fn a_list_with_an_update_or_delete_without_read_is_refused() {
        for verb in [Verb::Update, Verb::Delete] {
            assert_eq!(
                BotList::new([
                    ("invoices".to_owned(), Verb::Read),
                    ("orders".to_owned(), verb)
                ]),
                Err(BotListRefusal::WriteWithoutRead {
                    table: "orders".to_owned(),
                    verb,
                }),
            );
            assert!(
                BotList::new([
                    ("orders".to_owned(), verb),
                    ("orders".to_owned(), Verb::Read)
                ])
                .is_ok()
            );
        }
    }

    /// A table name with an uppercase letter, a leading digit, a character
    /// outside the identifier, no character at all, or 64 characters is
    /// refused, and 63 characters are admitted.
    #[test]
    fn a_list_naming_a_table_outside_the_pattern_is_refused() {
        for table in ["Orders", "1orders", "order-lines", "", &"a".repeat(64)] {
            assert_eq!(
                BotList::new([(table.to_owned(), Verb::Read)]),
                Err(BotListRefusal::TableName(table.to_owned())),
                "{table:?}"
            );
        }
        assert!(BotList::new([("_a9".repeat(21), Verb::Read)]).is_ok());
    }

    /// An `insert` with no `read` is the append-only shape core admits.
    #[test]
    fn an_insert_only_list_is_admitted() {
        let list = BotList::new([("drop_box".to_owned(), Verb::Insert)]).unwrap();
        assert_eq!(list.text(), "drop_box:insert");
    }
}
