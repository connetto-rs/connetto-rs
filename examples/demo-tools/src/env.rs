//! The settings every demo process reads from its environment.

use connetto_translate::Artifact;

/// The value of `key`, or `default` when it is unset or not UTF-8.
#[must_use]
pub fn var_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_owned())
}

/// Why [`read_artifact`] found no artifact.
#[derive(Debug, thiserror::Error)]
pub enum ArtifactFileError {
    /// The variable is unset.
    #[error("set {ARTIFACT_VAR} to the file the translation step wrote")]
    Unset,
    /// The file could not be read.
    #[error("reading {path}, which {ARTIFACT_VAR} names")]
    Read {
        /// The path that could not be read.
        path: String,
        /// The underlying failure.
        #[source]
        source: std::io::Error,
    },
    /// The file holds no artifact made from this build's sources.
    #[error("decoding {path}, which {ARTIFACT_VAR} names")]
    Decode {
        /// The path of the file.
        path: String,
        /// The underlying failure.
        #[source]
        source: connetto_translate::ArtifactError,
    },
}

/// The variable naming the file the translation step wrote.
pub const ARTIFACT_VAR: &str = "CONNETTO_ARTIFACT_FILE";

/// The artifact in the file [`ARTIFACT_VAR`] names.
///
/// # Errors
///
/// [`ArtifactFileError`] when the variable is unset, or when its file cannot
/// be read or holds no artifact.
pub fn read_artifact() -> Result<Artifact, ArtifactFileError> {
    let path = std::env::var(ARTIFACT_VAR).map_err(|_| ArtifactFileError::Unset)?;
    match std::fs::read(&path) {
        Ok(bytes) => Artifact::from_bytes(&bytes, connetto_demo_deployment::ARTIFACT_KEY)
            .map_err(|source| ArtifactFileError::Decode { path, source }),
        Err(source) => Err(ArtifactFileError::Read { path, source }),
    }
}
