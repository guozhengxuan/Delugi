//! Deterministic step-schedule replay CLI for Commit Moonshot (`commit-moonshot/candidate-results-v1`).
//!
//! Usage:
//!   `moonshot-replay --vectors <VECTORS.json> [--output <CANDIDATE_REPORT.json>]`

use delugi_moonshot::replay::{run_vectors_replay, VectorsDocument};
use std::{fs, path::PathBuf};

fn run_cli() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let mut vectors_path: Option<PathBuf> = None;
    let mut output_path: Option<PathBuf> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--vectors" => {
                vectors_path = Some(PathBuf::from(args.next().ok_or("missing --vectors path")?));
            }
            "--output" => {
                output_path = Some(PathBuf::from(args.next().ok_or("missing --output path")?));
            }
            "--help" | "-h" => {
                println!("moonshot-replay --vectors VECTORS.json [--output CANDIDATE_REPORT.json]");
                return Ok(());
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }

    let vpath = vectors_path.ok_or("--vectors is required")?;
    let doc: VectorsDocument = serde_json::from_slice(
        &fs::read(&vpath).map_err(|e| format!("read {}: {e}", vpath.display()))?,
    )
    .map_err(|e| e.to_string())?;
    let report = run_vectors_replay(&doc)?;
    let rendered = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    if let Some(out) = output_path {
        fs::write(&out, format!("{rendered}\n")).map_err(|e| e.to_string())?;
    } else {
        println!("{rendered}");
    }
    Ok(())
}

fn main() {
    if let Err(err) = run_cli() {
        eprintln!("{err}");
        std::process::exit(1);
    }
}
