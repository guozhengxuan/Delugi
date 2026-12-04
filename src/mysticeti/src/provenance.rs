//! Pinned provenance constants for Mysticeti-C (`96fd83154bb5e168def9a81ee8f3e90e94e46a2e`).
use serde::{Deserialize, Serialize};

pub const UPSTREAM_REPO: &str = "https://github.com/asonnino/mysticeti.git";
pub const UPSTREAM_BRANCH: &str = "paper";
pub const UPSTREAM_COMMIT: &str = "96fd83154bb5e168def9a81ee8f3e90e94e46a2e";
pub const VARIANT_NAME: &str = "Mysticeti-C";
pub const PROTOCOL_NAME: &str = "mysticeti-c";
pub const PROVENANCE_JSON: &str = include_str!("../PROVENANCE.json");

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProvenanceReceipt {
    pub repository: String,
    pub branch: String,
    pub source_commit: String,
    pub variant: String,
    pub consensus_only: bool,
}

impl Default for ProvenanceReceipt {
    fn default() -> Self {
        Self {
            repository: UPSTREAM_REPO.to_owned(),
            branch: UPSTREAM_BRANCH.to_owned(),
            source_commit: UPSTREAM_COMMIT.to_owned(),
            variant: VARIANT_NAME.to_owned(),
            consensus_only: true,
        }
    }
}
