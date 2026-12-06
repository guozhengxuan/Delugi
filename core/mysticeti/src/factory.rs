//! `core_api::ProtocolFactory` implementation for Mysticeti-C (`mysticeti-c`).

use crate::process::{self, MysticetiConfig, SignedReplicaLedger};
use core_api::ProtocolFactory;
use std::path::Path;

pub struct MysticetiFactory;
pub struct MysticetiAliasFactory;

fn parse_config(bytes: &[u8]) -> Result<MysticetiConfig, String> {
    serde_json::from_slice(bytes).map_err(|e| format!("invalid Mysticeti-C config JSON: {e}"))
}

impl ProtocolFactory for MysticetiFactory {
    fn name(&self) -> &'static str {
        "mysticeti-c"
    }

    fn run(&self, configuration: &[u8], id: u32) -> Result<(), String> {
        process::run(parse_config(configuration)?, id)
    }

    fn generate_keys(&self, directory: &Path, nodes: usize) -> Result<String, String> {
        Ok(process::keygen(directory, nodes)?.to_string())
    }

    fn verify_archive(&self, configuration: &[u8], path: &Path) -> Result<String, String> {
        let config = parse_config(configuration)?;
        let digest = crate::wal_replay::sha2_or_blake::sha256_hex(configuration);
        Ok(process::verify_workload_archive_with_config_digest(&config, path, &digest)?.to_string())
    }

    fn verify_ledger(&self, configuration: &[u8], path: &Path) -> Result<String, String> {
        let cfg = parse_config(configuration)?;
        let raw = std::fs::read(path).map_err(|e| e.to_string())?;
        if raw.len() > 1024 * 1024 * 1024 {
            return Err("offline ledger exceeds 1 GiB verifier envelope".into());
        }
        let ledger: SignedReplicaLedger =
            serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
        Ok(process::verify_workload_ledger(&cfg, &ledger)?.to_string())
    }
}

impl ProtocolFactory for MysticetiAliasFactory {
    fn name(&self) -> &'static str {
        "mysticeti"
    }

    fn run(&self, configuration: &[u8], id: u32) -> Result<(), String> {
        MysticetiFactory.run(configuration, id)
    }

    fn generate_keys(&self, directory: &Path, nodes: usize) -> Result<String, String> {
        MysticetiFactory.generate_keys(directory, nodes)
    }

    fn verify_archive(&self, configuration: &[u8], path: &Path) -> Result<String, String> {
        MysticetiFactory.verify_archive(configuration, path)
    }

    fn verify_ledger(&self, configuration: &[u8], path: &Path) -> Result<String, String> {
        MysticetiFactory.verify_ledger(configuration, path)
    }
}
