//! Paper-derived Commit Moonshot (Doidge et al., DSN 2024) package for Delugi.

pub mod consensus;
pub mod dissemination;
pub mod factory;
pub mod process;
pub mod provenance;
pub mod replay;
// Use the per-engine collector, including when several replicas share a process.
#[path = "../../../shared/metrics/src/role_timing.rs"]
mod role_timing;
pub mod transport;
pub mod types;

pub use factory::{MoonshotAliasFactory, MoonshotFactory};
