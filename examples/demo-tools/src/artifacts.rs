//! Fetching the artifacts CI publishes for the demo deployment.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use connetto_demo_deployment::{ARTIFACT_KEY, CLIENT_BUILDS};
use connetto_translate::Artifact;

/// Where the assets of the prerelease holding every published artifact are
/// downloaded from.
pub const RELEASE_URL: &str =
    "https://github.com/connetto-rs/connetto-rs/releases/download/demo-artifacts";

/// Download the artifact of every client build from `release` into
/// `directory`, returning the files written.
///
/// Only artifacts of [`ARTIFACT_KEY`] are taken, and nothing is written unless
/// all of them are.
///
/// # Errors
///
/// When `release` has no artifact of the key, cannot be reached, or serves
/// one this build refuses, and when a file cannot be written.
pub async fn fetch(release: &str, directory: &Path) -> Result<Vec<PathBuf>> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .build()?;
    let mut fetched = Vec::with_capacity(CLIENT_BUILDS.len());
    for build in CLIENT_BUILDS {
        let name = build.name;
        let url = format!("{release}/{name}-{ARTIFACT_KEY}.artifact");
        let response = client
            .get(&url)
            .send()
            .await
            .with_context(|| format!("downloading {url}"))?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            bail!(
                "no {name} artifact is published for key {ARTIFACT_KEY}, so write it with \
                 `demo-schema artifacts`"
            );
        }
        let bytes = response
            .error_for_status()?
            .bytes()
            .await
            .with_context(|| format!("downloading {url}"))?;
        Artifact::from_bytes(&bytes, ARTIFACT_KEY).with_context(|| format!("decoding {url}"))?;
        fetched.push((directory.join(format!("{name}.artifact")), bytes));
    }
    std::fs::create_dir_all(directory)
        .with_context(|| format!("creating {}", directory.display()))?;
    fetched
        .into_iter()
        .map(|(path, bytes)| {
            std::fs::write(&path, &bytes).with_context(|| format!("writing {}", path.display()))?;
            Ok(path)
        })
        .collect()
}
