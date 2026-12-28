//! The build host that runs the demos' translation step and keeps their tier
//! exports.
//!
//! `demo-schema artifacts` runs the translation step for the demo deployment
//! on a PostgreSQL 18 cluster of the test pool and writes one artifact per
//! client build into `examples/deployment/artifacts`, which the demo server
//! and those builds read. The builds over the deployment differ in their local
//! tier and in the tables their devices share, so they present one schema
//! version. A build with a fixture is translated from its own documents.
//!
//! `demo-schema fetch` downloads the artifacts CI published for the sources
//! this program was built from.
//!
//! `demo-schema export-tier` translates the local tier exactly the way
//! the build translates it and writes the export for the schema source's
//! major into the history directory, so a build that runs over the same
//! sources finds its current export already there. `--check` writes nothing
//! and fails when the current export is missing or differs, which is the
//! CI gate that keeps a history fresh.

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context as _, Result};
use connetto_demo_deployment::{ARTIFACT_KEY, CLIENT_BUILDS, ClientBuild, READER_ROLE};
use connetto_demo_tools::artifacts;
use connetto_server::served::DEFAULT_SCHEMAS;
use connetto_test_harness::stack::{DEMO_DEPLOYMENT, repo_path};
use connetto_test_harness::{ConnettoDefaults, OWNER, run_step};
use connetto_translate::{Acknowledgements, Documents, ServerStep, TierSource};

const USAGE: &str = "demo-schema artifacts\ndemo-schema fetch\ndemo-schema export-tier --schema <schema.sql> --tier <tier.sql> --dir <tier_history> [--check]";

/// The directory the artifacts are read from.
fn artifact_directory() -> Result<PathBuf> {
    repo_path(&["examples", "deployment", "artifacts"])
}

/// Run the translation step for every client build and write its artifact,
/// beside the key CI publishes them under.
fn write_artifacts() -> Result<()> {
    let documents = Documents::new(
        DEMO_DEPLOYMENT.schema,
        DEMO_DEPLOYMENT.policies,
        DEMO_DEPLOYMENT.roles,
        DEMO_DEPLOYMENT.reader_role,
    )
    .with_core(connetto_schema::SQL);
    let catalog = connetto_server::schema::catalog::<ConnettoDefaults>(documents)?;
    let acknowledged = Acknowledgements::new().with_core();
    let directory = artifact_directory()?;
    std::fs::create_dir_all(&directory)
        .with_context(|| format!("creating {}", directory.display()))?;
    for ClientBuild {
        name,
        shared,
        fixture,
    } in CLIENT_BUILDS
    {
        let translated = if let Some(fixture) = fixture {
            let documents =
                Documents::new(fixture.schema, fixture.policies, fixture.roles, READER_ROLE);
            let catalog = connetto_server::schema::catalog::<ConnettoDefaults>(documents)?;
            run_step(
                ServerStep::new(documents, &catalog, OWNER, &DEFAULT_SCHEMAS).with_shared(shared),
            )
        } else {
            let tier = TierSource::new(
                repo_path(&["examples", name, "frontend.sql"])?,
                repo_path(&["examples", name, "tier_history"])?,
            );
            run_step(
                ServerStep::new(documents, &catalog, OWNER, &DEFAULT_SCHEMAS)
                    .with_shared(shared)
                    .with_tier(&tier)
                    .with_acknowledgements(&acknowledged),
            )
        };
        let report = translated.with_context(|| format!("translating the documents of {name}"))?;
        for warning in &report.warnings {
            eprintln!("{warning}");
        }
        let path = directory.join(format!("{name}.artifact"));
        std::fs::write(&path, report.artifact.to_bytes(ARTIFACT_KEY))
            .with_context(|| format!("writing {}", path.display()))?;
        println!(
            "wrote {}, schema version {}",
            path.display(),
            report.artifact.version()
        );
    }
    let path = directory.join("key");
    std::fs::write(&path, ARTIFACT_KEY).with_context(|| format!("writing {}", path.display()))
}

/// Download the published artifacts of this build's key.
fn fetch_artifacts() -> Result<()> {
    let directory = artifact_directory()?;
    let written = tokio::runtime::Runtime::new()?
        .block_on(artifacts::fetch(artifacts::RELEASE_URL, &directory))?;
    for path in written {
        println!("fetched {}", path.display());
    }
    Ok(())
}

/// The exit code of `outcome`, its failure printed.
fn exit_code(outcome: Result<()>) -> ExitCode {
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("demo-schema: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    match args.first().map(String::as_str) {
        None => {
            eprintln!("{USAGE}");
            ExitCode::FAILURE
        }
        Some("artifacts") => exit_code(write_artifacts()),
        Some("fetch") => exit_code(fetch_artifacts()),
        Some("export-tier") => export_tier(&args[1..]),
        Some(command) => {
            eprintln!("unknown command {command:?}\n{USAGE}");
            ExitCode::FAILURE
        }
    }
}

/// Write or check the export `args` name.
fn export_tier(args: &[String]) -> ExitCode {
    let mut schema = None;
    let mut tier = None;
    let mut dir = None;
    let mut check = false;
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--schema" => schema = rest.next().map(PathBuf::from),
            "--tier" => tier = rest.next().map(PathBuf::from),
            "--dir" => dir = rest.next().map(PathBuf::from),
            "--check" => check = true,
            other => {
                eprintln!("unknown argument {other:?}\n{USAGE}");
                return ExitCode::FAILURE;
            }
        }
    }
    let (Some(schema), Some(tier), Some(dir)) = (schema, tier, dir) else {
        eprintln!("{USAGE}");
        return ExitCode::FAILURE;
    };
    match connetto_translate::export_tier(&schema, &tier, &dir, check) {
        Ok(outcome) => {
            if !check {
                println!("wrote {}", outcome.path.display());
            }
        }
        Err(err) => {
            eprintln!("demo-schema: {err}");
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}
