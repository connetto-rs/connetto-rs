//! The key of a translation artifact, naming everything the translation step
//! made it from.
//!
//! The step, the server and every client build of one checkout compute the
//! same key, so an artifact made from other sources is refused by name.

use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};
use thiserror::Error;

/// The PostgreSQL major the translation step runs on.
pub const POSTGRES_MAJOR: u32 = 18;

/// The variable [`emit`] sets for the crate it builds.
pub const KEY_VAR: &str = "CONNETTO_ARTIFACT_KEY";

/// The locked packages that change an artifact beside the schema and
/// `pg2sqlite`, which the key names by themselves.
const DIGESTED: [&str; 5] = [
    "connetto-core",
    "connetto-translate",
    "pg_diesel",
    "sql-traits",
    "sqlparser",
];

/// Why a key cannot be computed.
#[derive(Debug, Error)]
pub enum KeyError {
    /// The lock file or an input cannot be read.
    #[error("reading {path}: {source}", path = .path.display())]
    Read {
        /// The path that was not read.
        path: PathBuf,
        /// Why it was not read.
        source: std::io::Error,
    },
    /// The lock file is not TOML.
    #[error("the lock file does not parse: {0}")]
    Lock(#[from] toml::de::Error),
    /// The lock file holds no such package.
    #[error("the lock file holds no package {0}")]
    Package(&'static str),
}

/// The key of the artifact made from the workspace at `root`, whose step reads
/// `inputs`, files and directories named from `root`.
///
/// It reads as the `connetto-schema` revision, the `pg2sqlite` revision, the
/// PostgreSQL major and a digest of the inputs and the other revisions. A
/// package of the workspace itself has no revision, so its sources belong
/// among the inputs.
///
/// # Errors
///
/// [`KeyError`] when the lock file or an input cannot be read, or the lock
/// file misses a package the key names.
pub fn artifact_key(root: &Path, inputs: &[&str]) -> Result<String, KeyError> {
    let lock: toml::Table = String::from_utf8_lossy(&read(&root.join("Cargo.lock"))?).parse()?;
    let schema = revision(&lock, "connetto-schema")?;
    let translator = revision(&lock, "pg2sqlite")?;

    let mut digest = Sha256::new();
    for package in DIGESTED {
        absorb(&mut digest, package.as_bytes());
        absorb(&mut digest, revision(&lock, package)?.as_bytes());
    }
    let mut files = Vec::new();
    for input in inputs {
        collect(root, input, &mut files)?;
    }
    files.sort_unstable();
    files.dedup();
    for file in &files {
        absorb(&mut digest, file.as_bytes());
        let mut content = read(&root.join(file))?;
        // A Windows checkout ends its lines with a carriage return.
        content.retain(|byte| *byte != b'\r');
        absorb(&mut digest, &content);
    }
    let digest = digest
        .finalize()
        .iter()
        .take(8)
        .fold(0_u64, |head, byte| head << 8 | u64::from(*byte));
    Ok(format!(
        "{}-{}-pg{POSTGRES_MAJOR}-{digest:016x}",
        short(&schema),
        short(&translator)
    ))
}

/// Set [`KEY_VAR`] to [`artifact_key`] for the crate whose build script calls
/// this, and run the script again when the lock file or an input changes.
///
/// # Errors
///
/// As [`artifact_key`].
pub fn emit(root: &Path, inputs: &[&str]) -> Result<(), KeyError> {
    for watched in inputs.iter().chain(&["Cargo.lock"]) {
        println!("cargo::rerun-if-changed={}", root.join(watched).display());
    }
    println!("cargo::rustc-env={KEY_VAR}={}", artifact_key(root, inputs)?);
    Ok(())
}

/// The bytes of `path`.
fn read(path: &Path) -> Result<Vec<u8>, KeyError> {
    std::fs::read(path).map_err(|source| KeyError::Read {
        path: path.to_path_buf(),
        source,
    })
}

/// Add `field` behind its length, so two fields never read as another two.
fn absorb(digest: &mut Sha256, field: &[u8]) {
    digest.update((field.len() as u64).to_le_bytes());
    digest.update(field);
}

/// Name every file at or below `input` from `root`, with `/` between parts.
fn collect(root: &Path, input: &str, files: &mut Vec<String>) -> Result<(), KeyError> {
    let path = root.join(input);
    let failed = |source| KeyError::Read {
        path: path.clone(),
        source,
    };
    if !std::fs::metadata(&path).map_err(failed)?.is_dir() {
        files.push(input.to_owned());
        return Ok(());
    }
    for entry in std::fs::read_dir(&path).map_err(failed)? {
        let name = entry.map_err(failed)?.file_name();
        collect(root, &format!("{input}/{}", name.to_string_lossy()), files)?;
    }
    Ok(())
}

/// Every revision `lock` resolves `name` to. The commit of a git package, the
/// version of a registry package, and `path` for one of the workspace.
fn revision(lock: &toml::Table, name: &'static str) -> Result<String, KeyError> {
    let revisions: Vec<&str> = lock
        .get("package")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .filter(|package| package.get("name").and_then(toml::Value::as_str) == Some(name))
        .map(|package| {
            let field = |key| package.get(key).and_then(toml::Value::as_str);
            match field("source") {
                None => "path",
                Some(source) => source
                    .rsplit_once('#')
                    .map_or_else(|| field("version").unwrap_or(source), |(_, commit)| commit),
            }
        })
        .collect();
    if revisions.is_empty() {
        return Err(KeyError::Package(name));
    }
    Ok(revisions.join("+"))
}

/// The first twelve characters of a revision, enough to find its commit.
fn short(revision: &str) -> &str {
    revision.get(..12).unwrap_or(revision)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A git package of the lock file at `commit`.
    fn package(name: &str, commit: &str) -> String {
        format!(
            "[[package]]\nname = \"{name}\"\nversion = \"0.1.0\"\nsource = \"git+https://example.org/{name}?branch=main#{commit}\"\n"
        )
    }

    /// A workspace with every package the key names and two inputs.
    fn workspace() -> tempfile::TempDir {
        let root = tempfile::tempdir().expect("a scratch directory");
        let mut lock = package("connetto-schema", "aaaaaaaaaaaaaaaa")
            + &package("pg2sqlite", "bbbbbbbbbbbbbbbb")
            + &package("pg_diesel", "cccccccccccccccc")
            + &package("sql-traits", "dddddddddddddddd");
        lock.push_str("[[package]]\nname = \"connetto-core\"\nversion = \"0.0.0\"\n");
        lock.push_str("[[package]]\nname = \"connetto-translate\"\nversion = \"0.0.0\"\n");
        lock.push_str("[[package]]\nname = \"sqlparser\"\nversion = \"0.64.0\"\nsource = \"registry+https://example.org/index\"\n");
        write(root.path(), "Cargo.lock", &lock);
        write(root.path(), "schema.sql", "CREATE TABLE t (a INT);\n");
        write(root.path(), "history/1.sql", "CREATE TABLE n (a);\n");
        root
    }

    fn write(root: &Path, name: &str, content: &str) {
        let path = root.join(name);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("the directory");
        std::fs::write(path, content).expect("the file writes");
    }

    fn key(root: &Path) -> String {
        artifact_key(root, &["schema.sql", "history"]).expect("the key is computed")
    }

    #[test]
    fn a_key_names_the_schema_the_translator_and_the_major() {
        let root = workspace();
        let key = key(root.path());
        let digest = key
            .strip_prefix("aaaaaaaaaaaa-bbbbbbbbbbbb-pg18-")
            .unwrap_or_else(|| panic!("the three parts lead the key: {key}"));
        assert_eq!(digest.len(), 16);
    }

    #[test]
    fn two_checkouts_of_the_same_sources_share_a_key() {
        let (first, second) = (workspace(), workspace());
        write(second.path(), "schema.sql", "CREATE TABLE t (a INT);\r\n");
        assert_eq!(key(first.path()), key(second.path()));
    }

    #[test]
    fn every_input_and_every_named_revision_changes_the_key() {
        let root = workspace();
        let before = key(root.path());
        let lock = std::fs::read_to_string(root.path().join("Cargo.lock")).expect("the lock");
        for (was, moved) in [
            ("aaaaaaaaaaaaaaaa", "eeeeeeeeeeeeeeee"),
            ("bbbbbbbbbbbbbbbb", "eeeeeeeeeeeeeeee"),
            ("cccccccccccccccc", "eeeeeeeeeeeeeeee"),
            ("dddddddddddddddd", "eeeeeeeeeeeeeeee"),
            ("0.64.0", "0.65.0"),
        ] {
            write(root.path(), "Cargo.lock", &lock.replace(was, moved));
            assert_ne!(key(root.path()), before, "{was} moved");
        }
        write(root.path(), "Cargo.lock", &lock);
        assert_eq!(key(root.path()), before);

        write(root.path(), "history/2.sql", "");
        let with_file = key(root.path());
        assert_ne!(with_file, before);
        write(root.path(), "schema.sql", "CREATE TABLE t (b INT);\n");
        assert_ne!(key(root.path()), with_file);
    }

    #[test]
    fn a_missing_input_or_package_is_named() {
        let root = workspace();
        let missing = artifact_key(root.path(), &["absent.sql"]).expect_err("no such file");
        assert!(missing.to_string().contains("absent.sql"), "{missing}");
        write(
            root.path(),
            "Cargo.lock",
            &package("connetto-schema", "aaaa"),
        );
        assert!(matches!(
            artifact_key(root.path(), &[]),
            Err(KeyError::Package("pg2sqlite"))
        ));
        write(root.path(), "Cargo.lock", "not a lock file");
        assert!(matches!(
            artifact_key(root.path(), &[]),
            Err(KeyError::Lock(_))
        ));
    }

    #[test]
    fn a_build_missing_an_input_or_its_lock_file_fails_naming_it() {
        let root = workspace();
        assert!(matches!(
            emit(root.path(), &["schema.sql", "absent.sql"]),
            Err(KeyError::Read { path, .. }) if path == root.path().join("absent.sql")
        ));
        let lock = root.path().join("Cargo.lock");
        std::fs::remove_file(&lock).expect("the lock file goes");
        assert!(matches!(
            emit(root.path(), &["schema.sql"]),
            Err(KeyError::Read { path, .. }) if path == lock
        ));
    }
}
