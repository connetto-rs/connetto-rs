//! The form a [`SchemaBundle`] is serialized in, which passes back through
//! the bundle's constructors when read.

use std::borrow::Cow;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use super::{DeferredChecks, MajorError, ReplicaCopy, SchemaBundle, TierHistory, TierHistoryError};
use crate::auth::{CallerKind, KindRoles, UnsetSettings};

/// The contents a bundle is built from. Its version and its major follow from
/// them, so neither is written.
#[derive(Serialize, Deserialize)]
struct BundleRecord<'a> {
    schema_source: Cow<'a, str>,
    policies_source: Cow<'a, str>,
    local_tier_ddl: Option<Cow<'a, str>>,
    local_tier_deferred_checks: Option<Cow<'a, DeferredChecks>>,
    replica: Cow<'a, ReplicaCopy>,
    tier_history: Cow<'a, TierHistory>,
    link_ids_may_be_unset: bool,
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
}

impl<'a> From<&'a SchemaBundle> for BundleRecord<'a> {
    fn from(bundle: &'a SchemaBundle) -> Self {
        Self {
            schema_source: Cow::Borrowed(&bundle.schema_source),
            policies_source: Cow::Borrowed(&bundle.policies_source),
            local_tier_ddl: bundle.local_tier_ddl.as_deref().map(Cow::Borrowed),
            local_tier_deferred_checks: bundle
                .local_tier_deferred_checks
                .as_ref()
                .map(Cow::Borrowed),
            replica: Cow::Borrowed(&bundle.replica),
            tier_history: Cow::Borrowed(&bundle.tier_history),
            link_ids_may_be_unset: bundle.unset_settings.link_ids_may_be_unset(),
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
        let mut bundle = Self::new(
            record.schema_source,
            record.policies_source,
            record.replica.into_owned(),
            record.local_tier_ddl,
        )?
        .with_local_tier_deferred_checks(record.local_tier_deferred_checks.map(Cow::into_owned))
        .with_unset_settings(if record.link_ids_may_be_unset {
            UnsetSettings::ALWAYS_BOUND.with_link_ids()
        } else {
            UnsetSettings::ALWAYS_BOUND
        })
        .with_tier_history(record.tier_history.into_owned())?;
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
            .with_markers(["marker".to_owned()])
            .with_shared_tables(["words"])
            .with_shared_layout(
                SharedLayout::new("both", "main", "shared", "reopen")
                    .with_overlays([SharedOverlay::new("words", "words_s", "words_o", "words_w")])
                    .with_helper_tables([("connetto_shared".to_owned(), "helper".to_owned())]),
            )
            .with_connection_ddl("CREATE TEMP TABLE t (a INT);")
            .with_deferred_checks(Some(DeferredChecks::new("SELECT 1", "SELECT 2;")))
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
        .with_local_tier_deferred_checks(Some(DeferredChecks::new("SELECT 3", "SELECT 4;")))
        .with_unset_settings(UnsetSettings::ALWAYS_BOUND.with_link_ids())
        .with_kind_roles(KindRoles::default().with_role(CallerKind::Bot, "robot"))
        .with_tier_history(TierHistory::new(
            major(1),
            Some(major(2)),
            vec![TierBoundary::new(major(1), "ALTER TABLE a ADD b;")],
        ))
        .expect("the history reaches major 2")
    }

    #[test]
    fn a_read_bundle_holds_what_the_written_one_held() {
        let written = full_bundle();
        let bytes = rmp_serde::to_vec(&written).expect("the bundle is written");
        let read: SchemaBundle = rmp_serde::from_slice(&bytes).expect("the bundle is read");
        assert_eq!(read.replica(), written.replica());
        assert_eq!(read.version(), written.version());
        assert_eq!(read.major(), written.major());
        assert_eq!(read.schema_source(), written.schema_source());
        assert_eq!(read.policies_source(), written.policies_source());
        assert_eq!(read.local_tier_ddl(), written.local_tier_ddl());
        assert_eq!(
            read.local_tier_deferred_checks(),
            written.local_tier_deferred_checks()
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
    }
}
