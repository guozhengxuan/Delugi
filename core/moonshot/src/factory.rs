//! `core_api::ProtocolFactory` registration for Commit Moonshot (`commit-moonshot`).

use crate::process;
use core_api::ProtocolFactory;
use std::path::Path;

pub struct MoonshotFactory;
pub struct MoonshotAliasFactory;

impl ProtocolFactory for MoonshotFactory {
    fn name(&self) -> &'static str {
        "commit-moonshot"
    }

    fn run(&self, configuration: &[u8], id: u32) -> Result<(), String> {
        process::run(configuration, id)
    }

    fn generate_keys(&self, directory: &Path, nodes: usize) -> Result<String, String> {
        Ok(process::keygen(directory, nodes)?.to_string())
    }

    fn verify_archive(&self, configuration: &[u8], path: &Path) -> Result<String, String> {
        Ok(process::verify_workload_archive(configuration, path)?.to_string())
    }

    fn verify_ledger(&self, configuration: &[u8], path: &Path) -> Result<String, String> {
        Ok(process::verify_workload_ledger(configuration, path)?.to_string())
    }
}

impl ProtocolFactory for MoonshotAliasFactory {
    fn name(&self) -> &'static str {
        "moonshot"
    }

    fn run(&self, configuration: &[u8], id: u32) -> Result<(), String> {
        MoonshotFactory.run(configuration, id)
    }

    fn generate_keys(&self, directory: &Path, nodes: usize) -> Result<String, String> {
        MoonshotFactory.generate_keys(directory, nodes)
    }

    fn verify_archive(&self, configuration: &[u8], path: &Path) -> Result<String, String> {
        MoonshotFactory.verify_archive(configuration, path)
    }

    fn verify_ledger(&self, configuration: &[u8], path: &Path) -> Result<String, String> {
        MoonshotFactory.verify_ledger(configuration, path)
    }
}
