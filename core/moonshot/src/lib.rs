//! Paper-derived Commit Moonshot (Doidge et al., DSN 2024) package for Delugi.

pub mod consensus;
pub mod factory;
pub mod process;
pub mod provenance;
pub mod replay;
pub mod transport;
pub mod types;

pub use factory::{MoonshotAliasFactory, MoonshotFactory};
