//! Pinned paper provenance constants for Commit Moonshot (DSN 2024).
use serde::{Deserialize, Serialize};

pub const PROTOCOL_NAME: &str = "commit-moonshot";
pub const PAPER_DOI: &str = "10.1109/DSN58291.2024.00052";
pub const PAPER_ARXIV: &str = "2401.01791v2";
pub const PAPER_PDF_SHA256: &str =
    "40c25d4f716344dd0a2d49a13d4443785437b101f0c49f79a88e6cc1c51ef1a3";
pub const PROVENANCE_JSON: &str = include_str!("../PROVENANCE.json");

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MoonshotProvenance {
    pub protocol: String,
    pub implementation_class: String,
    pub doi: String,
    pub arxiv: String,
    pub paper_pdf_sha256: String,
}

impl Default for MoonshotProvenance {
    fn default() -> Self {
        Self {
            protocol: PROTOCOL_NAME.to_owned(),
            implementation_class: "paper_derived_rust_reconstruction".to_owned(),
            doi: PAPER_DOI.to_owned(),
            arxiv: PAPER_ARXIV.to_owned(),
            paper_pdf_sha256: PAPER_PDF_SHA256.to_owned(),
        }
    }
}
