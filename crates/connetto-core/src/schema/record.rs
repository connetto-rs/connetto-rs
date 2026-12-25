//! The form a [`SchemaBundle`] is serialized in, which holds each distinct
//! copy once and passes back through the bundle's constructors when read.

use std::borrow::Cow;
use std::sync::Arc;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use super::{MajorError, ReplicaCopy, SchemaBundle, TierHistory, TierHistoryError};
use crate::auth::{CallerKind, KindRoles, UnsetSettings};

/// The contents a bundle is built from. Its version and its major follow from
/// them, so neither is written.
#[derive(Serialize, Deserialize)]
struct BundleRecord<'a> {
    schema_source: Cow<'a, str>,
    policies_source: Cow<'a, str>,
    local_tier_ddl: Option<Cow<'a, str>>,
    local_tier_before_commit: Cow<'a, str>,
    /// The distinct copies, in the order the kinds first hold them.
    copies: Vec<Cow<'a, ReplicaCopy>>,
    /// The index in `copies` each kind holds, in [`CallerKind::ALL`] order.
    held: [usize; 5],
    tier_history: Cow<'a, TierHistory>,
    subjects_may_be_unset: bool,
    /// The role each kind acts as, in [`CallerKind::ALL`] order.
    kind_roles: Option<[Cow<'a, str>; 5]>,
}

/// Why a record holds no bundle.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
enum RecordError {
    /// The schema source declares no usable major.
    #[error(transparent)]
    Major(#[from] MajorError),
    /// The tier history does not reach the bundle's major.
    #[error(transparent)]
    TierHistory(#[from] TierHistoryError),
    /// A kind holds a copy the record does not list.
    #[error("the {kind} kind holds copy {index}, the bundle lists {listed}")]
    MissingCopy {
        /// The kind.
        kind: CallerKind,
        /// The index it holds.
        index: usize,
        /// How many copies the record lists.
        listed: usize,
    },
}

impl<'a> From<&'a SchemaBundle> for BundleRecord<'a> {
    fn from(bundle: &'a SchemaBundle) -> Self {
        let mut copies: Vec<&Arc<ReplicaCopy>> = Vec::with_capacity(bundle.copies.len());
        let held = bundle.copies.each_ref().map(|copy| {
            copies
                .iter()
                .position(|listed| *listed == copy)
                .unwrap_or_else(|| {
                    copies.push(copy);
                    copies.len() - 1
                })
        });
        Self {
            schema_source: Cow::Borrowed(&bundle.schema_source),
            policies_source: Cow::Borrowed(&bundle.policies_source),
            local_tier_ddl: bundle.local_tier_ddl.as_deref().map(Cow::Borrowed),
            local_tier_before_commit: Cow::Borrowed(&bundle.local_tier_before_commit),
            copies: copies
                .into_iter()
                .map(|copy| Cow::Borrowed(&**copy))
                .collect(),
            held,
            tier_history: Cow::Borrowed(&bundle.tier_history),
            subjects_may_be_unset: bundle.unset_settings.subjects_may_be_unset(),
            kind_roles: bundle
                .kind_roles
                .as_ref()
                .map(|roles| CallerKind::ALL.map(|kind| Cow::Borrowed(roles.role(kind)))),
        }
    }
}

impl TryFrom<BundleRecord<'_>> for SchemaBundle {
    type Error = RecordError;

    fn try_from(record: BundleRecord<'_>) -> Result<Self, RecordError> {
        let copies: Vec<Arc<ReplicaCopy>> = record
            .copies
            .into_iter()
            .map(|copy| Arc::new(copy.into_owned()))
            .collect();
        let copy = |kind: CallerKind| {
            let index = record.held[kind.index()];
            copies.get(index).cloned().ok_or(RecordError::MissingCopy {
                kind,
                index,
                listed: copies.len(),
            })
        };
        let mut bundle = Self::new(
            record.schema_source,
            record.policies_source,
            copy(CallerKind::ALL[0])?,
            record.local_tier_ddl,
        )?
        .with_local_tier_before_commit(record.local_tier_before_commit)
        .with_unset_settings(if record.subjects_may_be_unset {
            UnsetSettings::ALWAYS_BOUND.with_subjects()
        } else {
            UnsetSettings::ALWAYS_BOUND
        })
        .with_tier_history(record.tier_history.into_owned())?;
        for kind in CallerKind::ALL.into_iter().skip(1) {
            bundle = bundle.with_copy(kind, copy(kind)?);
        }
        if let Some(roles) = record.kind_roles {
            bundle = bundle.with_kind_roles(
                CallerKind::ALL
                    .into_iter()
                    .zip(roles)
                    .fold(KindRoles::default(), |roles, (kind, role)| {
                        roles.with_role(kind, role)
                    }),
            );
        }
        Ok(bundle)
    }
}

impl Serialize for SchemaBundle {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        BundleRecord::from(self).serialize(serializer)
    }
}

/// Refuses what [`SchemaBundle::new`] and
/// [`SchemaBundle::with_tier_history`] refuse.
impl<'de> Deserialize<'de> for SchemaBundle {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        BundleRecord::deserialize(deserializer)?
            .try_into()
            .map_err(de::Error::custom)
    }
}

/// [`HelperFunction`](super::HelperFunction) as a copy writes it, since
/// pg2sqlite's runtime has no serde.
pub(super) mod helper_functions {
    use pg2sqlite_runtime::HelperFunction;
    use serde::{Deserialize, Deserializer, Serializer};

    /// The name, the parameters, the columns and the body.
    type Owned = (String, Vec<String>, Vec<String>, String);

    pub fn serialize<S: Serializer>(
        functions: &[HelperFunction<String>],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(functions.iter().map(|function| {
            let HelperFunction {
                name,
                parameters,
                columns,
                body,
            } = function;
            (name, parameters, columns, body)
        }))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<HelperFunction<String>>, D::Error> {
        let functions = Vec::<Owned>::deserialize(deserializer)?;
        Ok(functions
            .into_iter()
            .map(|(name, parameters, columns, body)| HelperFunction {
                name,
                parameters,
                columns,
                body,
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{HelperFunction, Major, SharedLayout, SharedOverlay, TierBoundary};

    fn major(value: u32) -> Major {
        Major::new(value).expect("a test major is from 1 up")
    }

    /// A copy whose every field differs from its default.
    fn full_copy(ddl: &str) -> ReplicaCopy {
        ReplicaCopy::new(ddl, [("orders", "orders_rls")], ["orders"])
            .with_tables(["orders"])
            .with_shared_tables(["words"])
            .with_shared_layout(
                SharedLayout::new("both", "main", "shared", "reopen")
                    .with_overlays([SharedOverlay::new("words", "words_s", "words_o", "words_w")])
                    .with_helper_tables([("connetto_shared".to_owned(), "helper".to_owned())]),
            )
            .with_connection_ddl("CREATE TEMP TABLE t (a INT);")
            .with_before_commit("SELECT 1;")
            .with_helper_functions([HelperFunction {
                name: "is_public".to_owned(),
                parameters: vec!["p_id".to_owned()],
                columns: vec!["value".to_owned()],
                body: "SELECT ?1".to_owned(),
            }])
            .with_helper_tables([("main".to_owned(), "helper".to_owned())])
            .with_function_args(12)
    }

    /// A major 2 bundle whose every field differs from its default.
    fn full_bundle() -> SchemaBundle {
        SchemaBundle::new(
            "-- connetto:major 2\nCREATE TABLE orders (id INT);",
            "CREATE POLICY p ON orders USING (true);",
            full_copy("anon"),
            Some("CREATE TABLE notes (id INTEGER);"),
        )
        .expect("the source declares major 2")
        .with_copy(CallerKind::Authenticated, full_copy("authenticated"))
        .with_local_tier_before_commit("SELECT 2;")
        .with_unset_settings(UnsetSettings::ALWAYS_BOUND.with_subjects())
        .with_kind_roles(KindRoles::default().with_role(CallerKind::Bot, "robot"))
        .with_tier_history(TierHistory::new(
            major(1),
            Some(major(2)),
            vec![TierBoundary::new(major(1), "ALTER TABLE a ADD b;")],
        ))
        .expect("the history reaches major 2")
    }

    fn read(record: &BundleRecord<'_>) -> Result<SchemaBundle, rmp_serde::decode::Error> {
        rmp_serde::from_slice(&rmp_serde::to_vec(record).expect("a record is written"))
    }

    #[test]
    fn a_read_bundle_holds_what_the_written_one_held() {
        let written = full_bundle();
        let bytes = rmp_serde::to_vec(&written).expect("the bundle is written");
        let read: SchemaBundle = rmp_serde::from_slice(&bytes).expect("the bundle is read");
        for kind in CallerKind::ALL {
            assert_eq!(read.copy(kind), written.copy(kind), "{kind}");
        }
        assert_eq!(read.version(), written.version());
        assert_eq!(read.major(), written.major());
        assert_eq!(read.schema_source(), written.schema_source());
        assert_eq!(read.policies_source(), written.policies_source());
        assert_eq!(read.local_tier_ddl(), written.local_tier_ddl());
        assert_eq!(
            read.local_tier_before_commit(),
            written.local_tier_before_commit()
        );
        assert_eq!(read.tier_history(), written.tier_history());
        assert_eq!(read.unset_settings(), written.unset_settings());
        assert_eq!(
            read.kind_roles().map(|roles| roles.role(CallerKind::Bot)),
            Some("robot")
        );
        assert_eq!(read.kind_roles(), written.kind_roles());
    }

    #[test]
    fn a_bundle_naming_no_roles_is_read_naming_none() {
        let written = SchemaBundle::new("-- connetto:major 1", "", full_copy("anon"), None::<&str>)
            .expect("the source declares major 1");
        let bytes = rmp_serde::to_vec(&written).expect("the bundle is written");
        let read: SchemaBundle = rmp_serde::from_slice(&bytes).expect("the bundle is read");
        assert_eq!(read.kind_roles(), None);
    }

    #[test]
    fn a_bundle_cut_anywhere_is_refused() {
        let mut bytes = rmp_serde::to_vec(&full_bundle()).expect("the bundle is written");
        while bytes.pop().is_some() {
            assert!(
                rmp_serde::from_slice::<SchemaBundle>(&bytes).is_err(),
                "cut to {} bytes",
                bytes.len()
            );
        }
    }

    #[test]
    fn kinds_holding_equal_copies_share_one_when_read() {
        let bundle = full_bundle().with_copy(CallerKind::Bot, full_copy("anon"));
        let record = BundleRecord::from(&bundle);
        assert_eq!(record.copies.len(), 2, "anon and authenticated differ");
        let read = read(&record).expect("the bundle is read");
        assert!(Arc::ptr_eq(
            &read.shared_copy(CallerKind::Anon),
            &read.shared_copy(CallerKind::Bot)
        ));
    }

    #[test]
    fn a_record_the_constructors_refuse_is_refused() {
        let bundle = full_bundle();

        let mut record = BundleRecord::from(&bundle);
        record.schema_source = Cow::Borrowed("CREATE TABLE orders (id INT);");
        assert_eq!(
            SchemaBundle::try_from(record).err(),
            Some(RecordError::Major(MajorError::Missing))
        );

        let mut record = BundleRecord::from(&bundle);
        record.tier_history = Cow::Owned(TierHistory::new(major(1), None, Vec::new()));
        assert_eq!(
            SchemaBundle::try_from(record).err(),
            Some(RecordError::TierHistory(TierHistoryError::Short {
                reached: 1,
                build: major(2)
            }))
        );

        for kind in [CallerKind::Anon, CallerKind::Delegated] {
            let mut record = BundleRecord::from(&bundle);
            record.held[kind.index()] = 2;
            let refusal = read(&record).expect_err("no copy has index 2").to_string();
            assert!(
                refusal.contains(&format!("the {kind} kind holds copy 2, the bundle lists 2")),
                "{refusal}"
            );
        }
    }
}
