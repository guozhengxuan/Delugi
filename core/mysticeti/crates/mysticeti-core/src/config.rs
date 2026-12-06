// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::{
    fs,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};

use serde::{de::DeserializeOwned, Deserialize, Serialize};

use crate::{
    crypto::{dummy_signer, Signer},
    types::{AuthorityIndex, PublicKey, RoundNumber},
};

pub trait ImportExport: Serialize + DeserializeOwned {
    fn load<P: AsRef<Path>>(path: P) -> Result<Self, io::Error> {
        let content = fs::read_to_string(&path)?;
        let object =
            serde_yaml::from_str(&content).map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        Ok(object)
    }

    fn print<P: AsRef<Path>>(&self, path: P) -> Result<(), io::Error> {
        let content =
            serde_yaml::to_string(self).expect("Failed to serialize object to YAML string");
        fs::write(&path, content)
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PortMode {
    /// Upstream Mysticeti paper artifact mode: outgoing source port = 10 * listen_port (requires listen_port <= 6553).
    NativePort10x,
    /// Arbitrary TCP ports (1..=65535) with ed25519-consensus-signed peer-ID handshake.
    ExplicitSigned,
}

impl Default for PortMode {
    fn default() -> Self {
        Self::NativePort10x
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct NodeParameters {
    #[serde(default = "node_defaults::default_wave_length")]
    pub wave_length: RoundNumber,
    #[serde(default = "node_defaults::default_preserve_upstream_fixed_wave_length")]
    pub preserve_upstream_fixed_wave_length: bool,
    #[serde(default = "node_defaults::default_leader_timeout")]
    pub leader_timeout: Duration,
    #[serde(default = "node_defaults::default_max_block_size")]
    pub max_block_size: usize,
    #[serde(default = "node_defaults::default_rounds_in_epoch")]
    pub rounds_in_epoch: RoundNumber,
    #[serde(default = "node_defaults::default_shutdown_grace_period")]
    pub shutdown_grace_period: Duration,
    #[serde(default = "node_defaults::default_number_of_leaders")]
    pub number_of_leaders: usize,
    #[serde(default = "node_defaults::default_enable_pipelining")]
    pub enable_pipelining: bool,
    #[serde(default = "node_defaults::default_consensus_only")]
    pub consensus_only: bool,
    #[serde(default = "node_defaults::default_enable_synchronizer")]
    pub enable_synchronizer: bool,
    #[serde(default)]
    pub port_mode: PortMode,
    #[serde(default = "node_defaults::default_enable_metrics_server")]
    pub enable_metrics_server: bool,
    #[serde(default = "node_defaults::default_wal_fsync")]
    pub wal_fsync: bool,
    #[serde(default = "node_defaults::default_max_network_frame_bytes")]
    pub max_network_frame_bytes: u32,
    #[serde(default = "node_defaults::default_connection_channel_capacity")]
    pub connection_channel_capacity: usize,
    #[serde(default = "node_defaults::default_max_block_requests_per_message")]
    pub max_block_requests_per_message: usize,
    #[serde(default = "node_defaults::default_retain_below_commit_rounds")]
    pub retain_below_commit_rounds: RoundNumber,
    #[serde(default = "node_defaults::default_cleanup_interval")]
    pub cleanup_interval: Duration,
    #[serde(default = "node_defaults::default_ping_interval")]
    pub ping_interval: Duration,
    #[serde(default = "node_defaults::default_reconnect_delay_min")]
    pub reconnect_delay_min: Duration,
    #[serde(default = "node_defaults::default_reconnect_delay_max")]
    pub reconnect_delay_max: Duration,
}

pub mod node_defaults {
    pub fn default_wave_length() -> super::RoundNumber {
        3
    }

    pub fn default_preserve_upstream_fixed_wave_length() -> bool {
        true
    }

    pub fn default_leader_timeout() -> std::time::Duration {
        // Preserve the runtime timeout used before this configuration was wired in.
        std::time::Duration::from_secs(1)
    }

    pub fn default_max_block_size() -> usize {
        4 * 1024 * 1024
    }

    pub fn default_rounds_in_epoch() -> super::RoundNumber {
        super::RoundNumber::MAX
    }

    pub fn default_shutdown_grace_period() -> std::time::Duration {
        std::time::Duration::from_secs(2)
    }

    pub fn default_number_of_leaders() -> usize {
        2
    }

    pub fn default_enable_pipelining() -> bool {
        true
    }

    pub fn default_consensus_only() -> bool {
        true
    }

    pub fn default_enable_synchronizer() -> bool {
        false
    }

    pub fn default_enable_metrics_server() -> bool {
        true
    }

    pub fn default_wal_fsync() -> bool {
        false
    }

    pub fn default_max_network_frame_bytes() -> u32 {
        16 * 1024 * 1024
    }

    pub fn default_connection_channel_capacity() -> usize {
        16
    }

    pub fn default_max_block_requests_per_message() -> usize {
        10
    }

    pub fn default_retain_below_commit_rounds() -> super::RoundNumber {
        100
    }

    pub fn default_cleanup_interval() -> std::time::Duration {
        std::time::Duration::from_secs(10)
    }

    pub fn default_ping_interval() -> std::time::Duration {
        std::time::Duration::from_secs(30)
    }

    pub fn default_reconnect_delay_min() -> std::time::Duration {
        std::time::Duration::from_secs(1)
    }

    pub fn default_reconnect_delay_max() -> std::time::Duration {
        std::time::Duration::from_secs(5)
    }
}

impl Default for NodeParameters {
    fn default() -> Self {
        Self {
            wave_length: node_defaults::default_wave_length(),
            preserve_upstream_fixed_wave_length:
                node_defaults::default_preserve_upstream_fixed_wave_length(),
            leader_timeout: node_defaults::default_leader_timeout(),
            max_block_size: node_defaults::default_max_block_size(),
            rounds_in_epoch: node_defaults::default_rounds_in_epoch(),
            shutdown_grace_period: node_defaults::default_shutdown_grace_period(),
            number_of_leaders: node_defaults::default_number_of_leaders(),
            enable_pipelining: node_defaults::default_enable_pipelining(),
            consensus_only: node_defaults::default_consensus_only(),
            enable_synchronizer: node_defaults::default_enable_synchronizer(),
            port_mode: PortMode::default(),
            enable_metrics_server: node_defaults::default_enable_metrics_server(),
            wal_fsync: node_defaults::default_wal_fsync(),
            max_network_frame_bytes: node_defaults::default_max_network_frame_bytes(),
            connection_channel_capacity: node_defaults::default_connection_channel_capacity(),
            max_block_requests_per_message:
                node_defaults::default_max_block_requests_per_message(),
            retain_below_commit_rounds: node_defaults::default_retain_below_commit_rounds(),
            cleanup_interval: node_defaults::default_cleanup_interval(),
            ping_interval: node_defaults::default_ping_interval(),
            reconnect_delay_min: node_defaults::default_reconnect_delay_min(),
            reconnect_delay_max: node_defaults::default_reconnect_delay_max(),
        }
    }
}

impl ImportExport for NodeParameters {}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct NodeIdentifier {
    pub public_key: PublicKey,
    pub network_address: SocketAddr,
    pub metrics_address: SocketAddr,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct NodePublicConfig {
    pub identifiers: Vec<NodeIdentifier>,
    pub parameters: NodeParameters,
}

impl NodePublicConfig {
    pub const DEFAULT_FILENAME: &'static str = "public-config.yaml";
    pub const PORT_OFFSET_FOR_TESTS: u16 = 1500;

    pub fn new_for_tests(committee_size: usize) -> Self {
        let keys = Signer::new_for_test(committee_size);
        let ips = vec![IpAddr::V4(Ipv4Addr::LOCALHOST); committee_size];
        let benchmark_port_offset = ips.len() as u16;
        let mut identifiers = Vec::new();
        for (i, (ip, key)) in ips.into_iter().zip(keys.into_iter()).enumerate() {
            let public_key = key.public_key();
            let network_port = Self::PORT_OFFSET_FOR_TESTS + i as u16;
            let metrics_port = benchmark_port_offset + network_port;
            let network_address = SocketAddr::new(ip, network_port);
            let metrics_address = SocketAddr::new(ip, metrics_port);
            identifiers.push(NodeIdentifier {
                public_key,
                network_address,
                metrics_address,
            });
        }

        Self {
            identifiers,
            parameters: NodeParameters::default(),
        }
    }

    pub fn new_for_benchmarks(ips: Vec<IpAddr>, node_parameters: Option<NodeParameters>) -> Self {
        let default_with_ips = Self::new_for_tests(ips.len()).with_ips(ips);
        Self {
            identifiers: default_with_ips.identifiers,
            parameters: node_parameters.unwrap_or_default(),
        }
    }

    pub fn with_ips(mut self, ips: Vec<IpAddr>) -> Self {
        for (id, ip) in self.identifiers.iter_mut().zip(ips) {
            id.network_address.set_ip(ip);
            id.metrics_address.set_ip(ip);
        }
        self
    }

    pub fn with_port_offset(mut self, port_offset: u16) -> Self {
        for id in self.identifiers.iter_mut() {
            id.network_address
                .set_port(id.network_address.port() + port_offset);
            id.metrics_address
                .set_port(id.metrics_address.port() + port_offset);
        }
        self
    }

    /// Return all network addresses (including our own) in the order of the authority index.
    pub fn all_network_addresses(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.identifiers.iter().map(|id| id.network_address)
    }

    /// Return all metric addresses (including our own) in the order of the authority index.
    pub fn all_metric_addresses(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.identifiers.iter().map(|id| id.metrics_address)
    }

    pub fn network_address(&self, authority: AuthorityIndex) -> Option<SocketAddr> {
        self.identifiers
            .get(authority as usize)
            .map(|id| id.network_address)
    }

    pub fn metrics_address(&self, authority: AuthorityIndex) -> Option<SocketAddr> {
        self.identifiers
            .get(authority as usize)
            .map(|id| id.metrics_address)
    }
}

impl ImportExport for NodePublicConfig {}

#[derive(Serialize, Deserialize)]
pub struct NodePrivateConfig {
    authority: AuthorityIndex,
    pub keypair: Signer,
    pub storage_path: PathBuf,
}

impl NodePrivateConfig {
    pub fn new(authority: AuthorityIndex, keypair: Signer, storage_path: PathBuf) -> Self {
        Self {
            authority,
            keypair,
            storage_path,
        }
    }

    pub fn authority(&self) -> AuthorityIndex {
        self.authority
    }

    pub fn new_for_tests(index: AuthorityIndex) -> Self {
        Self {
            authority: index,
            keypair: dummy_signer(),
            storage_path: PathBuf::from("storage"),
        }
    }

    pub fn new_for_benchmarks(working_dir: &Path, committee_size: usize) -> Vec<Self> {
        Signer::new_for_test(committee_size)
            .into_iter()
            .enumerate()
            .map(|(i, keypair)| {
                let authority = i as AuthorityIndex;
                let path = working_dir.join(NodePrivateConfig::default_storage_path(authority));
                Self {
                    authority,
                    keypair,
                    storage_path: path,
                }
            })
            .collect()
    }

    pub fn default_filename(authority: AuthorityIndex) -> PathBuf {
        format!("private-config-{authority}.yaml").into()
    }

    pub fn default_storage_path(authority: AuthorityIndex) -> PathBuf {
        format!("storage-{authority}").into()
    }

    pub fn certified_transactions_log(&self) -> PathBuf {
        self.storage_path.join("certified.txt")
    }

    pub fn committed_transactions_log(&self) -> PathBuf {
        self.storage_path.join("committed.txt")
    }

    pub fn wal(&self) -> PathBuf {
        self.storage_path.join("wal")
    }
}

impl ImportExport for NodePrivateConfig {}

#[derive(Serialize, Deserialize, Clone)]
pub struct ClientParameters {
    /// The number of transactions to send to the network per second.
    #[serde(default = "client_defaults::default_load")]
    pub load: usize,
    /// The size of transactions to send to the network in bytes.
    #[serde(default = "client_defaults::default_transaction_size")]
    pub transaction_size: usize,
    /// The initial delay before starting to send transactions.
    #[serde(default = "client_defaults::default_initial_delay")]
    pub initial_delay: Duration,
    /// Adjustable batch emission interval (default 100ms matching TARGET_BLOCK_INTERVAL).
    #[serde(default = "client_defaults::default_batch_interval")]
    pub batch_interval: Duration,
    /// Optional finite transaction cap per origin.
    #[serde(default)]
    pub max_transactions: Option<u64>,
    /// Emit deterministic DLGCOH01 verifiable application payloads instead of synthetic zero-filled payloads.
    #[serde(default)]
    pub dlgcoh01_workload: bool,
    /// Explicit useful bytes when dlgcoh01_workload is enabled (defaults to transaction_size - 40).
    #[serde(default)]
    pub useful_bytes: Option<usize>,
}

mod client_defaults {
    use super::Duration;

    pub fn default_load() -> usize {
        10
    }

    pub fn default_transaction_size() -> usize {
        512
    }

    pub fn default_initial_delay() -> Duration {
        Duration::from_secs(30)
    }

    pub fn default_batch_interval() -> Duration {
        Duration::from_millis(100)
    }
}

impl Default for ClientParameters {
    fn default() -> Self {
        Self {
            load: client_defaults::default_load(),
            transaction_size: client_defaults::default_transaction_size(),
            initial_delay: client_defaults::default_initial_delay(),
            batch_interval: client_defaults::default_batch_interval(),
            max_transactions: None,
            dlgcoh01_workload: false,
            useful_bytes: None,
        }
    }
}

impl ImportExport for ClientParameters {}
