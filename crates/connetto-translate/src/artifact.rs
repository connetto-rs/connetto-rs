//! What one translation step produces for the app build and the server build.

use std::collections::BTreeMap;
use std::io::{Read, Write};

use connetto_core::auth::UnsetSettings;
use connetto_core::{KindRoles, Major, SchemaBundle, SchemaVersion};
#[cfg(feature = "postgres")]
use pg_diesel::{
    PgDieselDatabase,
    database::{PgCatalogRows, PgDatabaseBuildError},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use thiserror::Error;

/// Raised whenever the bytes [`Artifact::to_bytes`] writes change shape.
const FORMAT_VERSION: u32 = 2;

/// Why the bytes of an artifact cannot be written or read.
#[derive(Debug, Error)]
pub enum ArtifactError {
    /// The bytes end before the format version.
    #[error("the artifact ends before its format version")]
    Truncated,
    /// Another version of connetto-translate wrote the bytes.
    #[error(
        "the artifact has format version {found}, this build reads version {FORMAT_VERSION}, so run the translation step again with it"
    )]
    Format {
        /// The version the bytes carry.
        found: u32,
    },
    /// The step made the artifact from other sources than this build.
    #[error(
        "the artifact has key {found} and this build reads key {expected}, so take the artifact made from this build's own sources"
    )]
    Key {
        /// The key the bytes carry.
        found: String,
        /// The key this build computed.
        expected: String,
    },
    /// A part cannot be compressed or decompressed.
    #[error("an lz4 frame of the artifact: {0}")]
    Frame(#[from] std::io::Error),
    /// A part does not encode, or does not decode into what it holds.
    #[error("the artifact's contents: {0}")]
    Contents(#[from] postcard::Error),
    /// The catalog rows do not assemble into a catalog.
    #[cfg(feature = "postgres")]
    #[error("the artifact's catalog: {0}")]
    Catalog(#[from] Box<PgDatabaseBuildError>),
}

/// An extension the translation server had installed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledExtension {
    /// The extension's name.
    pub name: String,
    /// The version `pg_extension` records for it.
    pub version: String,
}

/// Everything but the catalog rows, which a client build reads alone.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Contents {
    pub(crate) bundle: SchemaBundle,
    /// The server's `server_version_num`.
    pub(crate) server_version: u32,
    pub(crate) extensions: Vec<InstalledExtension>,
    pub(crate) reader_role: String,
    #[serde(with = "kind_roles")]
    pub(crate) kind_roles: KindRoles,
    pub(crate) schemas: Vec<String>,
    pub(crate) schema_sql: String,
    pub(crate) cap_policies: String,
    pub(crate) tier_exports: BTreeMap<Major, String>,
}

/// [`KindRoles`] as its role names, in [`CallerKind::ALL`] order.
mod kind_roles {
    use connetto_core::{CallerKind, KindRoles};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(roles: &KindRoles, serializer: S) -> Result<S::Ok, S::Error> {
        CallerKind::ALL
            .map(|kind| roles.role(kind))
            .serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<KindRoles, D::Error> {
        Ok(CallerKind::ALL
            .into_iter()
            .zip(<[String; 5]>::deserialize(deserializer)?)
            .fold(KindRoles::default(), |roles, (kind, role)| {
                roles.with_role(kind, role)
            }))
    }
}

/// What one translation step produces from a deployment's documents and a
/// PostgreSQL server, read by both the app build and the server build.
#[derive(Debug, Clone)]
pub struct Artifact {
    contents: Contents,
    /// The catalog rows, encoded.
    catalog: Vec<u8>,
}

impl Artifact {
    /// The artifact holding `contents` and `catalog`, the [`encode`]d catalog
    /// rows.
    #[cfg(feature = "postgres")]
    pub(crate) const fn new(contents: Contents, catalog: Vec<u8>) -> Self {
        Self { contents, catalog }
    }

    /// The bytes [`from_bytes`](Self::from_bytes) reads under `key`, which
    /// names the sources the step made the artifact from.
    #[must_use]
    #[expect(
        clippy::missing_panics_doc,
        reason = "A string and two byte slices encode into memory whatever they hold."
    )]
    pub fn to_bytes(&self, key: &str) -> Vec<u8> {
        let contents = encode(&self.contents);
        postcard::to_extend(
            &(key, self.catalog.as_slice(), contents.as_slice()),
            FORMAT_VERSION.to_le_bytes().to_vec(),
        )
        .expect("byte slices encode")
    }

    /// The artifact `bytes` hold, when `key` names the sources they were made
    /// from. The catalog rows stay encoded until `catalog` reads them.
    ///
    /// # Errors
    ///
    /// [`ArtifactError::Format`] when another format version wrote `bytes`,
    /// [`ArtifactError::Key`] when they carry another key, compared before
    /// anything else is decoded, and [`ArtifactError::Truncated`],
    /// [`ArtifactError::Frame`] and [`ArtifactError::Contents`] when they hold
    /// no artifact.
    pub fn from_bytes(bytes: &[u8], key: &str) -> Result<Self, ArtifactError> {
        let (version, parts) = bytes.split_first_chunk().ok_or(ArtifactError::Truncated)?;
        let found = u32::from_le_bytes(*version);
        if found != FORMAT_VERSION {
            return Err(ArtifactError::Format { found });
        }
        let (found, parts) = postcard::take_from_bytes::<&str>(parts)?;
        if found != key {
            return Err(ArtifactError::Key {
                found: found.to_owned(),
                expected: key.to_owned(),
            });
        }
        let (catalog, contents): (&[u8], &[u8]) = postcard::from_bytes(parts)?;
        Ok(Self {
            contents: decode(contents)?,
            catalog: catalog.to_vec(),
        })
    }

    /// The bundle both ends hold.
    #[must_use]
    pub const fn bundle(&self) -> &SchemaBundle {
        &self.contents.bundle
    }

    /// The schema version both ends present at handshake.
    #[must_use]
    pub fn version(&self) -> SchemaVersion {
        self.contents.bundle.version()
    }

    /// The application schema major.
    #[must_use]
    pub const fn major(&self) -> Major {
        self.contents.bundle.major()
    }

    /// The `server_version_num` of the PostgreSQL server the step ran on.
    #[must_use]
    pub const fn server_version(&self) -> u32 {
        self.contents.server_version
    }

    /// The extensions of the database the catalog was read from, by name.
    #[must_use]
    pub fn extensions(&self) -> &[InstalledExtension] {
        &self.contents.extensions
    }

    /// The role the connetto server logs in as.
    #[must_use]
    pub fn reader_role(&self) -> &str {
        &self.contents.reader_role
    }

    /// The role each kind of caller acts as.
    #[must_use]
    pub const fn kind_roles(&self) -> &KindRoles {
        &self.contents.kind_roles
    }

    /// Which caller settings a request may leave unset.
    #[must_use]
    pub const fn unset_settings(&self) -> UnsetSettings {
        self.contents.bundle.unset_settings()
    }

    /// The PostgreSQL schemas the catalog was read from.
    #[must_use]
    pub fn schemas(&self) -> &[String] {
        &self.contents.schemas
    }

    /// The schema document the deployment applies, with the registry tables
    /// connetto appends.
    #[must_use]
    pub fn schema_sql(&self) -> &str {
        &self.contents.schema_sql
    }

    /// The bot cap the deployment applies beside its schema and policies.
    #[must_use]
    pub fn cap_policies(&self) -> &str {
        &self.contents.cap_policies
    }

    /// The local tier's export of every major its history holds, empty for a
    /// build without a tier.
    #[must_use]
    pub const fn tier_exports(&self) -> &BTreeMap<Major, String> {
        &self.contents.tier_exports
    }

    /// The catalog the step read after applying the server's SQL.
    ///
    /// # Errors
    ///
    /// [`ArtifactError::Catalog`] when the rows do not assemble, which rows
    /// written by another `pg_diesel` format reach, and
    /// [`ArtifactError::Frame`] and [`ArtifactError::Contents`] when they do
    /// not decode.
    #[cfg(feature = "postgres")]
    pub fn catalog(&self) -> Result<PgDieselDatabase, ArtifactError> {
        decode::<PgCatalogRows>(&self.catalog).and_then(|rows| {
            PgDieselDatabase::try_from(rows)
                .map_err(Box::new)
                .map_err(ArtifactError::Catalog)
        })
    }
}

/// `value` as `postcard` in an `lz4` frame.
///
/// # Panics
///
/// When `T` serializes a sequence without its length, which nothing in an
/// artifact does.
pub(crate) fn encode<T: Serialize>(value: &T) -> Vec<u8> {
    let encoded = postcard::to_stdvec(value).expect("every sequence carries its length");
    let mut frame = lz4::EncoderBuilder::new()
        .level(4)
        .build(Vec::new())
        .expect("a frame opens in memory");
    frame.write_all(&encoded).expect("memory takes the frame");
    let (bytes, finished) = frame.finish();
    finished.expect("memory takes the frame's end");
    bytes
}

/// The value [`encode`] wrote into `frame`.
fn decode<T: DeserializeOwned>(frame: &[u8]) -> Result<T, ArtifactError> {
    let mut encoded = Vec::new();
    lz4::Decoder::new(frame).and_then(|mut frame| frame.read_to_end(&mut encoded))?;
    postcard::from_bytes(&encoded).map_err(ArtifactError::Contents)
}

#[cfg(test)]
mod tests {
    use super::*;
    use connetto_core::{CallerKind, ReplicaCopy};

    const KEY: &str = "schema-translator-pg18-digest";

    fn artifact() -> Artifact {
        let major = Major::new(1).expect("1 is a major");
        let copy = ReplicaCopy::new("CREATE TABLE t (a);", [("t", "t_rls")], ["t"]);
        Artifact {
            contents: Contents {
                bundle: SchemaBundle::new("-- connetto:major 1", "", copy, None::<&str>)
                    .expect("the source declares its major"),
                server_version: 180_003,
                extensions: vec![InstalledExtension {
                    name: "plpgsql".to_owned(),
                    version: "1.0".to_owned(),
                }],
                reader_role: "app_reader".to_owned(),
                kind_roles: KindRoles::default().with_role(CallerKind::Bot, "robot"),
                schemas: vec!["public".to_owned()],
                schema_sql: "CREATE TABLE t (a INT);".to_owned(),
                cap_policies: "CREATE POLICY c ON t USING (true)".to_owned(),
                tier_exports: BTreeMap::from([(major, "CREATE TABLE n (a);".to_owned())]),
            },
            catalog: vec![1, 2, 3],
        }
    }

    #[test]
    fn a_read_artifact_holds_what_the_written_one_held() {
        let written = artifact();
        let read = Artifact::from_bytes(&written.to_bytes(KEY), KEY).expect("the artifact is read");
        assert_eq!(read.version(), written.version());
        assert_eq!(read.major(), written.major());
        assert_eq!(read.server_version(), 180_003);
        assert_eq!(read.extensions(), written.extensions());
        assert_eq!(read.reader_role(), "app_reader");
        assert_eq!(read.kind_roles(), written.kind_roles());
        assert_eq!(read.unset_settings(), written.unset_settings());
        assert_eq!(read.schemas(), ["public"]);
        assert_eq!(read.schema_sql(), written.schema_sql());
        assert_eq!(read.cap_policies(), written.cap_policies());
        assert_eq!(read.tier_exports(), written.tier_exports());
        assert_eq!(read.catalog, written.catalog);
    }

    #[test]
    fn an_artifact_of_another_format_is_refused_by_its_version() {
        let mut bytes = artifact().to_bytes(KEY);
        bytes[..4].copy_from_slice(&(FORMAT_VERSION + 1).to_le_bytes());
        // Nothing past the version is read, whatever another format holds there.
        bytes.truncate(6);
        assert!(matches!(
            Artifact::from_bytes(&bytes, KEY),
            Err(ArtifactError::Format { found }) if found == FORMAT_VERSION + 1
        ));
    }

    #[test]
    fn an_artifact_of_other_sources_is_refused_by_its_key() {
        let mut bytes = artifact().to_bytes("other");
        // Nothing past the key is read, whatever other sources made of it.
        bytes.truncate(4 + 1 + "other".len());
        let refused = Artifact::from_bytes(&bytes, KEY).expect_err("another key");
        assert!(matches!(
            &refused,
            ArtifactError::Key { found, expected } if found == "other" && expected == KEY
        ));
    }

    #[test]
    fn a_cut_artifact_is_refused() {
        let bytes = artifact().to_bytes(KEY);
        assert!(matches!(
            Artifact::from_bytes(&bytes[..3], KEY),
            Err(ArtifactError::Truncated)
        ));
        assert!(matches!(
            Artifact::from_bytes(&bytes[..bytes.len() - 1], KEY),
            Err(ArtifactError::Contents(_))
        ));
    }

    #[test]
    fn a_damaged_part_is_refused() {
        let with_contents = |contents: &[u8]| {
            postcard::to_extend(
                &(KEY, &[][..] as &[u8], contents),
                FORMAT_VERSION.to_le_bytes().to_vec(),
            )
            .expect("byte slices encode")
        };
        assert!(matches!(
            Artifact::from_bytes(&with_contents(&[7; 32]), KEY),
            Err(ArtifactError::Frame(_))
        ));
        assert!(matches!(
            Artifact::from_bytes(&with_contents(&encode(&"no contents")), KEY),
            Err(ArtifactError::Contents(_))
        ));
    }

    #[test]
    fn a_build_includes_the_bundle_and_the_cap_of_its_artifact() {
        let dir = tempfile::tempdir().expect("a scratch directory");
        let path = dir.path().join("demo.artifact");
        assert!(matches!(
            crate::emit_artifact_to(&path, KEY, dir.path()),
            Err(crate::SchemaError::ReadArtifact { path: missing, .. }) if missing == path
        ));
        std::fs::write(&path, artifact().to_bytes(KEY)).expect("the artifact writes");
        assert!(matches!(
            crate::emit_artifact_to(&path, "other", dir.path()),
            Err(crate::SchemaError::Artifact(ArtifactError::Key { .. }))
        ));
        crate::emit_artifact_to(&path, KEY, dir.path()).expect("emits");
        let written = |name| std::fs::read_to_string(dir.path().join(name)).expect("the file");
        assert_eq!(
            written("connetto-cap-policies.sql"),
            artifact().cap_policies()
        );
        assert!(written("connetto-translate.rs").contains("CREATE TABLE t (a);"));
    }

    #[cfg(feature = "postgres")]
    #[test]
    fn a_damaged_catalog_is_refused_when_it_is_read() {
        let mut artifact = artifact();
        artifact.catalog = vec![7; 32];
        assert!(matches!(artifact.catalog(), Err(ArtifactError::Frame(_))));
        artifact.catalog = encode(&"no rows");
        assert!(matches!(
            artifact.catalog(),
            Err(ArtifactError::Contents(_))
        ));
    }
}
