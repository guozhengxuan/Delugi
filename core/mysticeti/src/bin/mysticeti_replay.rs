//! Independent replay CLI for Mysticeti-C (`96fd8315`):
//!   1. `mysticeti-replay --oracle-inputs <INPUTS.json> [--output <RESULTS.json>]`
//!   2. `mysticeti-replay --wal <WAL_FILE> --committee <COMMITTEE.yaml> [--boundary <BYTES>]`

use delugi_mysticeti::{
    dag_replay::{run_oracle_inputs, OracleInputsDoc},
    wal_replay::{replay_wal_file, DEFAULT_WAL_MAP_SIZE},
};
use mysticeti_core::{committee::Committee, config::ImportExport, types::AuthorityIndex};
use std::{fs, path::PathBuf};

fn run_cli() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let mut oracle_inputs: Option<PathBuf> = None;
    let mut wal_path: Option<PathBuf> = None;
    let mut committee_path: Option<PathBuf> = None;
    let mut boundary: Option<u64> = None;
    let mut output_path: Option<PathBuf> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--oracle-inputs" => {
                oracle_inputs = Some(PathBuf::from(
                    args.next().ok_or("missing --oracle-inputs path")?,
                ));
            }
            "--wal" => {
                wal_path = Some(PathBuf::from(args.next().ok_or("missing --wal path")?));
            }
            "--committee" => {
                committee_path = Some(PathBuf::from(
                    args.next().ok_or("missing --committee path")?,
                ));
            }
            "--boundary" => {
                boundary = Some(
                    args.next()
                        .ok_or("missing --boundary value")?
                        .parse::<u64>()
                        .map_err(|e| e.to_string())?,
                );
            }
            "--output" => {
                output_path = Some(PathBuf::from(args.next().ok_or("missing --output path")?));
            }
            "--help" | "-h" => {
                println!(
                    "mysticeti-replay --oracle-inputs INPUTS.json [--output RESULTS.json]\n\
                     mysticeti-replay --wal WAL_PATH --committee COMMITTEE.yaml [--boundary BYTES] [--output REPORT.json]"
                );
                return Ok(());
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }

    let rendered = if let Some(in_path) = oracle_inputs {
        let doc: OracleInputsDoc = serde_json::from_slice(
            &fs::read(&in_path).map_err(|e| format!("read {}: {e}", in_path.display()))?,
        )
        .map_err(|e| e.to_string())?;
        let res = run_oracle_inputs(&doc)?;
        serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
    } else if let Some(wpath) = wal_path {
        let cpath = committee_path.ok_or("--committee is required with --wal")?;
        let committee = Committee::load(&cpath).map_err(|e| format!("load committee: {e}"))?;
        let mut pks = Vec::with_capacity(committee.len());
        for i in 0..committee.len() {
            let pk = committee
                .get_public_key(i as AuthorityIndex)
                .ok_or("missing public key")?;
            pks.push(pk.to_bytes());
        }
        let report = replay_wal_file(&wpath, &pks, boundary, DEFAULT_WAL_MAP_SIZE)?;
        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
    } else {
        return Err("pass either --oracle-inputs or --wal".into());
    };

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
