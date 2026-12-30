//! The acknowledgements a deployment gives for the translation warnings that
//! refuse its build otherwise, like `#[expect]` for a lint.

use pg2sqlite::warnings::{DeclaredObject, DowngradeLocation, TranslationWarning};

/// Where pg2sqlite places a warning, each name the last identifier as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WarningPlace {
    /// A column of a table.
    Column {
        /// The table declaring the column.
        table: String,
        /// The column.
        column: String,
    },
    /// An index on a table.
    Index {
        /// The indexed table.
        table: String,
        /// The index.
        index: String,
    },
    /// A table, holding what its declaration or a write into it casts.
    Table(String),
    /// A view, holding what its query or a write into it casts.
    View(String),
    /// A row level security policy, holding what the functions it calls cast.
    Policy {
        /// The table the policy is declared on.
        table: String,
        /// The policy.
        policy: String,
    },
    /// A trigger, holding what the function it executes casts.
    Trigger {
        /// The table or view the trigger fires on.
        table: String,
        /// The trigger.
        trigger: String,
    },
    /// A function a client may call, holding what its body and the functions
    /// it calls cast.
    Function(String),
}

impl WarningPlace {
    /// `column` of `table`.
    pub fn column(table: impl Into<String>, column: impl Into<String>) -> Self {
        Self::Column {
            table: table.into(),
            column: column.into(),
        }
    }

    /// `index` on `table`.
    pub fn index(table: impl Into<String>, index: impl Into<String>) -> Self {
        Self::Index {
            table: table.into(),
            index: index.into(),
        }
    }

    /// The table `name`.
    pub fn table(name: impl Into<String>) -> Self {
        Self::Table(name.into())
    }

    /// The view `name`.
    pub fn view(name: impl Into<String>) -> Self {
        Self::View(name.into())
    }

    /// `policy` on `table`.
    pub fn policy(table: impl Into<String>, policy: impl Into<String>) -> Self {
        Self::Policy {
            table: table.into(),
            policy: policy.into(),
        }
    }

    /// `trigger` on `table`.
    pub fn trigger(table: impl Into<String>, trigger: impl Into<String>) -> Self {
        Self::Trigger {
            table: table.into(),
            trigger: trigger.into(),
        }
    }

    /// The function `name`.
    pub fn function(name: impl Into<String>) -> Self {
        Self::Function(name.into())
    }
}

impl From<&DeclaredObject> for WarningPlace {
    fn from(object: &DeclaredObject) -> Self {
        match object {
            DeclaredObject::Table { name } => Self::table(name),
            DeclaredObject::View { name } => Self::view(name),
            DeclaredObject::Index { table, name } => Self::index(table, name),
            DeclaredObject::Policy { table, name } => Self::policy(table, name),
            DeclaredObject::Trigger { table, name } => Self::trigger(table, name),
            DeclaredObject::Function { name } => Self::function(name),
        }
    }
}

impl std::fmt::Display for WarningPlace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Column { table, column } => write!(f, "column {table}.{column}"),
            Self::Index { table, index } => write!(f, "index {index} on {table}"),
            Self::Table(name) => write!(f, "table {name}"),
            Self::View(name) => write!(f, "view {name}"),
            Self::Policy { table, policy } => write!(f, "policy {policy} on {table}"),
            Self::Trigger { table, trigger } => write!(f, "trigger {trigger} on {table}"),
            Self::Function(name) => write!(f, "function {name}"),
        }
    }
}

/// What a warning does to the build.
enum Verdict {
    /// Printed and logged, never refused.
    Shown,
    /// Refused unless acknowledged at the place, `None` when it has none.
    Refuses(Option<WarningPlace>),
}

/// The verdict on `warning`, a kind connetto has not classified refusing.
fn verdict(warning: &TranslationWarning) -> Verdict {
    match warning {
        TranslationWarning::LossyDrop { .. }
        | TranslationWarning::LeftToServer { .. }
        | TranslationWarning::HiddenReferencedRows { .. }
        | TranslationWarning::ReadsLeftToServer { .. } => Verdict::Shown,
        // The replica's foreign keys are omitted, so the keys a script holds
        // are pg2sqlite's own helper tables, and the client runs the script's
        // setup, `PRAGMA foreign_keys = ON` among it, on every connection it
        // opens.
        TranslationWarning::LossyDowngrade {
            construct,
            location: DowngradeLocation::Script,
            ..
        } if construct == "FOREIGN KEY" => Verdict::Shown,
        // The replica index keys the same columns and reads the included ones from the table.
        TranslationWarning::LossyDowngrade { construct, .. } if construct == "index INCLUDE" => {
            Verdict::Shown
        }
        // Every table under a policy is held as a view, and no translation can count its writes.
        TranslationWarning::LossyDowngrade { construct, .. }
            if construct == "affected row count" =>
        {
            Verdict::Shown
        }
        TranslationWarning::LossyDowngrade { location, .. } => Verdict::Refuses(match location {
            DowngradeLocation::Column { table, column } => {
                Some(WarningPlace::column(table, column))
            }
            DowngradeLocation::Object(object)
            | DowngradeLocation::Expression {
                object: Some(object),
                ..
            } => Some(object.into()),
            DowngradeLocation::Expression { object: None, .. } | DowngradeLocation::Script => None,
        }),
        TranslationWarning::RlsDeniesEveryRow { table } => {
            Verdict::Refuses(Some(WarningPlace::table(table)))
        }
        _ => Verdict::Refuses(None),
    }
}

/// The warnings a deployment accepts, each by its place with a reason.
#[derive(Debug, Clone, Default)]
pub struct Acknowledgements {
    /// Each place with the reason it is accepted, in the order given.
    entries: Vec<(WarningPlace, String)>,
}

impl Acknowledgements {
    /// None, so every refusing warning refuses the build.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Accept every refusing warning at `place`, for `reason`.
    #[must_use]
    pub fn with(mut self, place: WarningPlace, reason: impl Into<String>) -> Self {
        self.entries.push((place, reason.into()));
        self
    }

    /// The same acknowledgements plus those of connetto-schema's core, for a
    /// deployment translated over it with [`crate::Documents::with_core`].
    /// A replica writes no audit or account event, the server numbers each
    /// one and the replica reads the row images as JSON text. The replica
    /// folds the ASCII letters of an invitation's address only.
    #[must_use]
    pub fn with_core(self) -> Self {
        const NUMBERED: &str = "the server numbers every event and the replica inserts none";
        const IMAGE: &str = "the replica reads the row image as JSON text and compares none";
        const ROW: &str = "both sides are built from the row by the same functions, so an unchanged row gives equal text";
        const ADDRESS: &str =
            "an address holding another letter unfolded matches no invitation on the replica";
        ["audit_events", "platform_audit_events", "account_events"]
            .into_iter()
            .fold(self, |acknowledged, table| {
                acknowledged.with(WarningPlace::column(table, "id"), NUMBERED)
            })
            .with(WarningPlace::column("audit_events", "old_row"), IMAGE)
            .with(WarningPlace::column("audit_events", "new_row"), IMAGE)
            .with(
                WarningPlace::column("platform_audit_events", "old_row"),
                IMAGE,
            )
            .with(
                WarningPlace::column("platform_audit_events", "new_row"),
                IMAGE,
            )
            .with(WarningPlace::trigger("grants", "grants_update_audit"), ROW)
            .with(
                WarningPlace::trigger("user_grants", "user_grants_update_audit"),
                ROW,
            )
            .with(
                WarningPlace::table("invitations"),
                "the server refuses an address holding another letter unfolded",
            )
            .with(
                WarningPlace::policy("invitations", "invitations_select"),
                ADDRESS,
            )
            .with(
                WarningPlace::policy("organizations", "organizations_select"),
                ADDRESS,
            )
            .with(
                WarningPlace::policy("memberships", "memberships_insert"),
                ADDRESS,
            )
    }

    /// The reason accepting `warning`, `None` when it is shown only or no
    /// acknowledgement names its place.
    pub(crate) fn reason_for(&self, warning: &TranslationWarning) -> Option<&str> {
        let Verdict::Refuses(Some(place)) = verdict(warning) else {
            return None;
        };
        self.reason_at(&place)
    }

    /// The reason the deployment gives for a warning at `place`.
    fn reason_at(&self, place: &WarningPlace) -> Option<&str> {
        self.entries
            .iter()
            .find(|(acknowledged, _)| acknowledged == place)
            .map(|(_, reason)| reason.as_str())
    }

    /// Refuse `warnings` when one of them refuses without an acknowledgement,
    /// or when an acknowledgement matches none of them.
    ///
    /// # Errors
    ///
    /// [`Unacknowledged`] naming both.
    pub(crate) fn check(&self, warnings: &[TranslationWarning]) -> Result<(), Unacknowledged> {
        let places: Vec<(&TranslationWarning, Option<WarningPlace>)> = warnings
            .iter()
            .filter_map(|warning| match verdict(warning) {
                Verdict::Shown => None,
                Verdict::Refuses(place) => Some((warning, place)),
            })
            .collect();
        let unacknowledged: Vec<TranslationWarning> = places
            .iter()
            .filter(|(_, place)| {
                place
                    .as_ref()
                    .is_none_or(|place| self.reason_at(place).is_none())
            })
            .map(|(warning, _)| (*warning).clone())
            .collect();
        let unfulfilled: Vec<WarningPlace> = self
            .entries
            .iter()
            .filter(|(acknowledged, _)| {
                !places
                    .iter()
                    .any(|(_, place)| place.as_ref() == Some(acknowledged))
            })
            .map(|(acknowledged, _)| acknowledged.clone())
            .collect();
        if unacknowledged.is_empty() && unfulfilled.is_empty() {
            Ok(())
        } else {
            Err(Unacknowledged {
                unacknowledged,
                unfulfilled,
            })
        }
    }
}

/// The warnings a build refuses and the acknowledgements matching none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unacknowledged {
    /// Each refusing warning no acknowledgement names, in translation order.
    pub unacknowledged: Vec<TranslationWarning>,
    /// Each acknowledgement whose place holds no refusing warning.
    pub unfulfilled: Vec<WarningPlace>,
}

impl std::fmt::Display for Unacknowledged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the build refuses")?;
        for warning in &self.unacknowledged {
            match verdict(warning) {
                Verdict::Refuses(Some(place)) => {
                    write!(f, "\n- {warning}, unless {place} is acknowledged")?;
                }
                Verdict::Refuses(None) | Verdict::Shown => {
                    write!(f, "\n- {warning}, which has no place to acknowledge")?;
                }
            }
        }
        for place in &self.unfulfilled {
            write!(
                f,
                "\n- the acknowledgement of {place}, which no warning holds"
            )?;
        }
        Ok(())
    }
}

impl std::error::Error for Unacknowledged {}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `CHAR(2)` column downgraded on `notes.code`.
    fn column_downgrade() -> TranslationWarning {
        TranslationWarning::LossyDowngrade {
            construct: "CHAR".to_owned(),
            from: "CHAR(2)".to_owned(),
            to: "TEXT".to_owned(),
            location: DowngradeLocation::Column {
                table: "notes".to_owned(),
                column: "code".to_owned(),
            },
            reason: "no longer blank padded".to_owned(),
        }
    }

    #[test]
    fn the_script_foreign_key_downgrade_is_shown_only() {
        let warning = TranslationWarning::LossyDowngrade {
            construct: "FOREIGN KEY".to_owned(),
            from: "always enforced".to_owned(),
            to: "enforced under PRAGMA foreign_keys".to_owned(),
            location: DowngradeLocation::Script,
            reason: "connection state".to_owned(),
        };
        let none = Acknowledgements::new();
        none.check(std::slice::from_ref(&warning))
            .expect("shown, never refused");
        assert_eq!(none.reason_for(&warning), None);
    }

    #[test]
    fn the_uncounted_writes_of_a_table_held_as_a_view_are_shown_only() {
        let warning = TranslationWarning::LossyDowngrade {
            construct: "affected row count".to_owned(),
            from: "the rows written".to_owned(),
            to: "zero".to_owned(),
            location: DowngradeLocation::Object(DeclaredObject::Table {
                name: "notes".to_owned(),
            }),
            reason: "the replica holds the table as a view".to_owned(),
        };
        let none = Acknowledgements::new();
        none.check(std::slice::from_ref(&warning))
            .expect("shown, never refused");
        assert_eq!(none.reason_for(&warning), None);
    }

    #[test]
    fn an_index_include_downgrade_is_shown_only() {
        let warning = TranslationWarning::LossyDowngrade {
            construct: "index INCLUDE".to_owned(),
            from: "covering index".to_owned(),
            to: "ordinary index".to_owned(),
            location: DowngradeLocation::Object(DeclaredObject::Index {
                table: "notes".to_owned(),
                name: "notes_created".to_owned(),
            }),
            reason: "included columns are read from the table".to_owned(),
        };
        let acknowledgements = Acknowledgements::new();
        acknowledgements
            .check(std::slice::from_ref(&warning))
            .expect("shown, never refused");
        assert!(matches!(verdict(&warning), Verdict::Shown));
        assert_eq!(acknowledgements.reason_for(&warning), None);
    }

    /// A text-to-timestamp cast held by `object`, `None` for a top-level query.
    fn cast_in(object: Option<DeclaredObject>) -> TranslationWarning {
        TranslationWarning::LossyDowngrade {
            construct: "CAST".to_owned(),
            from: "PostgreSQL date and time input".to_owned(),
            to: "SQLite's date functions".to_owned(),
            location: DowngradeLocation::Expression {
                object,
                text: "CAST(title AS TIMESTAMP)".to_owned(),
            },
            reason: "read as ISO 8601".to_owned(),
        }
    }

    #[test]
    fn an_unacknowledged_downgrade_refuses_the_build() {
        let refused = Acknowledgements::new()
            .check(&[column_downgrade()])
            .expect_err("nothing acknowledges the column");
        assert_eq!(refused.unacknowledged, [column_downgrade()]);
        assert_eq!(refused.unfulfilled, []);
    }

    #[test]
    fn an_acknowledgement_at_the_place_admits_the_warning_with_its_reason() {
        let acknowledged = Acknowledgements::new().with(
            WarningPlace::column("notes", "code"),
            "codes are always two letters",
        );
        acknowledged
            .check(&[column_downgrade()])
            .expect("the column is acknowledged");
        assert_eq!(
            acknowledged.reason_for(&column_downgrade()),
            Some("codes are always two letters")
        );
    }

    #[test]
    fn an_acknowledgement_at_another_place_refuses_both() {
        let refused = Acknowledgements::new()
            .with(WarningPlace::column("notes", "created"), "unused")
            .check(&[column_downgrade()])
            .expect_err("the acknowledgement names another column");
        assert_eq!(refused.unacknowledged, [column_downgrade()]);
        assert_eq!(
            refused.unfulfilled,
            [WarningPlace::column("notes", "created")]
        );
    }

    #[test]
    fn a_cast_counts_as_the_object_holding_it() {
        let in_policy = cast_in(Some(DeclaredObject::Policy {
            table: "notes".to_owned(),
            name: "notes_p".to_owned(),
        }));
        let in_write = cast_in(Some(DeclaredObject::Table {
            name: "log".to_owned(),
        }));
        Acknowledgements::new()
            .with(
                WarningPlace::policy("notes", "notes_p"),
                "policy reads ISO text",
            )
            .with(WarningPlace::table("log"), "the backfill writes ISO text")
            .check(&[in_policy.clone(), in_policy, in_write])
            .expect("one acknowledgement covers every cast at its place");
    }

    #[test]
    fn a_cast_with_no_place_refuses_whatever_is_acknowledged() {
        let refused = Acknowledgements::new()
            .with(WarningPlace::table("notes"), "unused")
            .check(&[cast_in(None)])
            .expect_err("a top-level query has no place");
        assert_eq!(refused.unacknowledged, [cast_in(None)]);
        assert!(refused.to_string().contains("no place to acknowledge"));
    }

    #[test]
    fn what_the_replica_leaves_to_the_server_never_refuses() {
        let left = TranslationWarning::LeftToServer {
            construct: "TRIGGER".to_owned(),
            name: "audit".to_owned(),
            table: "notes".to_owned(),
            reason: "the server writes the audit row".to_owned(),
        };
        Acknowledgements::new()
            .check(std::slice::from_ref(&left))
            .expect("shown only");
        let refused = Acknowledgements::new()
            .with(WarningPlace::trigger("notes", "audit"), "unused")
            .check(&[left])
            .expect_err("a shown warning fulfils no acknowledgement");
        assert_eq!(
            refused.unfulfilled,
            [WarningPlace::trigger("notes", "audit")]
        );
    }

    #[test]
    fn a_denying_table_refuses_at_its_place() {
        let warnings = [TranslationWarning::RlsDeniesEveryRow {
            table: "drafts".to_owned(),
        }];
        Acknowledgements::new()
            .check(&warnings)
            .expect_err("refuses unacknowledged");
        Acknowledgements::new()
            .with(WarningPlace::table("drafts"), "drafts stay on the server")
            .check(&warnings)
            .expect("acknowledged");
    }

    #[test]
    fn object_acknowledgements_identify_the_refused_place_and_the_stale_place() {
        for (object, place, description) in [
            (
                DeclaredObject::View {
                    name: "recent_notes".to_owned(),
                },
                WarningPlace::view("recent_notes"),
                "view recent_notes",
            ),
            (
                DeclaredObject::Index {
                    table: "notes".to_owned(),
                    name: "notes_created".to_owned(),
                },
                WarningPlace::index("notes", "notes_created"),
                "index notes_created on notes",
            ),
            (
                DeclaredObject::Policy {
                    table: "notes".to_owned(),
                    name: "notes_read".to_owned(),
                },
                WarningPlace::policy("notes", "notes_read"),
                "policy notes_read on notes",
            ),
            (
                DeclaredObject::Trigger {
                    table: "notes".to_owned(),
                    name: "notes_audit".to_owned(),
                },
                WarningPlace::trigger("notes", "notes_audit"),
                "trigger notes_audit on notes",
            ),
            (
                DeclaredObject::Function {
                    name: "recent_notes".to_owned(),
                },
                WarningPlace::function("recent_notes"),
                "function recent_notes",
            ),
        ] {
            let expression = cast_in(Some(object.clone()));
            let mut declaration = expression.clone();
            let TranslationWarning::LossyDowngrade { location, .. } = &mut declaration else {
                panic!("downgrade fixture");
            };
            *location = DowngradeLocation::Object(object);
            for warning in [expression, declaration] {
                let refused = Acknowledgements::new()
                    .check(std::slice::from_ref(&warning))
                    .expect_err("unacknowledged object");
                assert_eq!(refused.unacknowledged, std::slice::from_ref(&warning));
                assert!(
                    refused
                        .to_string()
                        .contains(&format!("unless {description} is acknowledged"))
                );
                let acknowledged =
                    Acknowledgements::new().with(place.clone(), "timestamps are ISO text");
                acknowledged
                    .check(std::slice::from_ref(&warning))
                    .expect("matching object");
                assert_eq!(
                    acknowledged.reason_for(&warning),
                    Some("timestamps are ISO text")
                );
                let stale = acknowledged.check(&[]).expect_err("warning disappeared");
                assert_eq!(stale.unacknowledged, [] as [TranslationWarning; 0]);
                assert_eq!(stale.unfulfilled, std::slice::from_ref(&place));
                assert!(stale.to_string().contains(&format!(
                    "the acknowledgement of {description}, which no warning holds"
                )));
            }
        }
    }

    #[test]
    fn a_script_downgrade_has_no_acknowledgeable_place() {
        let mut warning = column_downgrade();
        let TranslationWarning::LossyDowngrade { location, .. } = &mut warning else {
            panic!("downgrade fixture");
        };
        *location = DowngradeLocation::Script;
        let acknowledged =
            Acknowledgements::new().with(WarningPlace::column("notes", "code"), "two-letter codes");
        let refused = acknowledged
            .check(std::slice::from_ref(&warning))
            .expect_err("script has no place");
        assert_eq!(acknowledged.reason_for(&warning), None);
        assert_eq!(refused.unacknowledged, [warning]);
        assert_eq!(refused.unfulfilled, [WarningPlace::column("notes", "code")]);
        let diagnostic = refused.to_string();
        assert!(diagnostic.contains("no place to acknowledge"));
        assert!(diagnostic.contains("the acknowledgement of column notes.code"));
    }
}
