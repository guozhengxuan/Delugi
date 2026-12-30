// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

pub mod block_handler;
pub mod block_manager;
pub mod block_store;
pub mod committee;
pub mod config;
pub mod consensus;
pub mod core;
pub mod core_thread;
pub mod crypto;
pub mod data;
pub mod epoch_close;
pub mod finalization_interpreter;
#[cfg(test)]
#[cfg(feature = "simulator")]
mod future_simulator;
#[allow(dead_code)] // todo - delete if unused after a while
mod lock;
pub mod log;
pub mod metrics;
pub mod net_sync;
pub mod network;
// Reuse the std-only logical schedule without altering either native dependency graph.
// Local v2 and authenticated finite v3 trials are separate, opt-in profiles.
#[doc(hidden)]
#[path = "../../../../../shared/network/src/omission.rs"]
pub mod publication_observer;

pub(crate) fn local_publications() -> bool {
    publication_observer::publications_enabled() && !publication_observer::benchmark_enabled()
}

pub mod prometheus;
mod range_map;
pub mod runtime;
mod serde;
#[cfg(test)]
#[cfg(feature = "simulator")]
mod simulated_network;
#[cfg(test)]
mod simulator;
#[cfg(feature = "simulator")]
mod simulator_tracing;
mod stat;
pub mod state;
pub mod syncer;
pub mod synchronizer;
#[cfg(test)]
mod test_util;
pub mod threshold_clock;
pub mod transactions_generator;
pub mod types;
pub mod validator;
pub mod wal;
