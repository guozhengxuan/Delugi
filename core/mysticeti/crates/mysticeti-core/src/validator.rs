// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};

use ::prometheus::Registry;
use eyre::{eyre, Context, Result};

use crate::{
    block_handler::{RealBlockHandler, TestCommitHandler},
    block_store::BlockStore,
    committee::Committee,
    config::{ClientParameters, NodePrivateConfig, NodePublicConfig},
    core::{Core, CoreOptions},
    log::TransactionLog,
    metrics::Metrics,
    net_sync::NetworkSyncer,
    network::Network,
    prometheus,
    runtime::{JoinError, JoinHandle},
    syncer::{CommitObserver, Syncer},
    transactions_generator::TransactionGenerator,
    types::AuthorityIndex,
    wal::{self, walf},
};

pub struct Validator {
    network_synchronizer: NetworkSyncer<RealBlockHandler, TestCommitHandler<TransactionLog>>,
    metrics_handle: Option<JoinHandle<Result<(), hyper::Error>>>,
    metrics: Arc<Metrics>,
}

pub struct CustomValidator<C: CommitObserver> {
    network_synchronizer: NetworkSyncer<RealBlockHandler, C>,
    metrics_handle: Option<JoinHandle<Result<(), hyper::Error>>>,
    metrics: Arc<Metrics>,
}

// Preserve the existing bind policy outside publication trials. In a trial,
// RPC counters are sampled locally, and a loopback fixture must stay local.
fn listener_addresses(
    mut network: SocketAddr,
    mut metrics: SocketAddr,
    publications: bool,
) -> (SocketAddr, SocketAddr) {
    if !publications || !network.ip().is_loopback() {
        network.set_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    }
    metrics.set_ip(IpAddr::V4(if publications {
        Ipv4Addr::LOCALHOST
    } else {
        Ipv4Addr::UNSPECIFIED
    }));
    (network, metrics)
}

#[test]
fn publication_listeners_preserve_loopback_and_keep_wan_metrics_local() {
    let local = SocketAddr::from(([127, 0, 0, 1], 1500));
    let wan = SocketAddr::from(([192, 0, 2, 1], 1500));
    let metrics = SocketAddr::from(([192, 0, 2, 1], 1550));
    let control = SocketAddr::from(([127, 0, 0, 1], 1550));
    let wildcard = SocketAddr::from(([0, 0, 0, 0], 1500));
    assert_eq!(listener_addresses(local, control, true), (local, control));
    assert_eq!(listener_addresses(wan, metrics, true), (wildcard, control));
    assert_eq!(listener_addresses(local, control, false),
               (wildcard, SocketAddr::from(([0, 0, 0, 0], 1550))));
}

fn payload_budget(public: &NodePublicConfig, client: &ClientParameters) -> Result<usize> {
    let frame =
        (public.parameters.max_network_frame_bytes.max(1024) as usize).min(wal::MAX_ENTRY_SIZE / 2);
    // Leave room for signed metadata and references. Core checks the exact
    // size again before publishing, including the bincode frame envelope.
    let budget = frame - (frame / 2).min(64 * 1024);
    let payload = if client.dlgcoh01_workload {
        client
            .useful_bytes
            .unwrap_or_else(|| client.transaction_size.saturating_sub(40).max(1))
            .saturating_add(40)
    } else {
        client.transaction_size
    };
    if client.load > 0 && client.max_transactions != Some(0) && payload.saturating_add(12) > budget
    {
        return Err(eyre!("Mysticeti frame cannot hold one encoded transaction"));
    }
    Ok(budget)
}

impl<C: CommitObserver + 'static> CustomValidator<C> {
    pub async fn start_with_observer<F>(
        authority: AuthorityIndex,
        committee: Arc<Committee>,
        public_config: NodePublicConfig,
        private_config: NodePrivateConfig,
        client_parameters: ClientParameters,
        prebuilt_metrics: Option<Arc<Metrics>>,
        prebuilt_network: Option<Network>,
        make_observer: F,
    ) -> Result<Self>
    where
        F: FnOnce(
            Arc<Committee>,
            Arc<
                parking_lot::Mutex<
                    std::collections::HashMap<
                        crate::types::TransactionLocator,
                        crate::runtime::TimeInstant,
                    >,
                >,
            >,
            Arc<Metrics>,
        ) -> C,
    {
        let budget = payload_budget(&public_config, &client_parameters)?;
        let network_address = public_config
            .network_address(authority)
            .ok_or(eyre!("No network address for authority {authority}"))
            .wrap_err("Unknown authority")?;
        let metrics_address = public_config
            .metrics_address(authority)
            .ok_or(eyre!("No metrics address for authority {authority}"))
            .wrap_err("Unknown authority")?;
        let (binding_network_address, binding_metrics_address) = listener_addresses(
            network_address,
            metrics_address,
            crate::publication_observer::publications_enabled(),
        );

        let registry = Registry::new();
        let metrics = if let Some(m) = prebuilt_metrics {
            m
        } else {
            let (m, reporter) = Metrics::new(&registry, Some(&committee));
            reporter.start();
            m
        };

        let metrics_handle = if public_config.parameters.enable_metrics_server
            && binding_metrics_address.port() != 0
            && prebuilt_network.is_none()
        {
            Some(prometheus::start_prometheus_server(
                binding_metrics_address,
                &registry,
            ))
        } else {
            None
        };

        let wal_file =
            wal::open_file_for_wal(private_config.wal()).expect("Failed to open wal file");
        let (wal_writer, wal_reader) = walf(wal_file).expect("Failed to open wal");
        let recovered = BlockStore::open(
            authority,
            Arc::new(wal_reader),
            &wal_writer,
            metrics.clone(),
            &committee,
        );

        let (block_handler, block_sender) = RealBlockHandler::new(
            committee.clone(),
            authority,
            &private_config.certified_transactions_log(),
            recovered.block_store.clone(),
            metrics.clone(),
            public_config.parameters.consensus_only,
            budget,
        );

        TransactionGenerator::start(
            block_sender,
            authority,
            client_parameters,
            public_config.clone(),
            metrics.clone(),
        );
        let commit_handler = make_observer(
            committee.clone(),
            block_handler.transaction_time.clone(),
            metrics.clone(),
        );
        let auth_signer = Arc::new(private_config.keypair.clone_signer());
        let core = Core::open(
            block_handler,
            authority,
            committee.clone(),
            private_config,
            &public_config,
            metrics.clone(),
            recovered,
            wal_writer,
            CoreOptions::with_fsync(public_config.parameters.wal_fsync),
        );
        let network = if let Some(net) = prebuilt_network {
            net
        } else {
            Network::load_with_auth(
                &public_config,
                Some(committee.clone()),
                Some(auth_signer),
                authority,
                binding_network_address,
                metrics.clone(),
            )
            .await
        };
        let network_synchronizer = NetworkSyncer::start(
            network,
            core,
            public_config.parameters.wave_length,
            commit_handler,
            public_config.parameters.shutdown_grace_period,
            metrics.clone(),
            &public_config,
        );

        Ok(Self {
            network_synchronizer,
            metrics_handle,
            metrics,
        })
    }

    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.metrics
    }

    pub async fn stop(self) -> Syncer<RealBlockHandler, Arc<tokio::sync::Notify>, C> {
        if let Some(h) = self.metrics_handle {
            h.abort();
        }
        self.network_synchronizer.shutdown().await
    }
}

impl Validator {
    pub async fn start(
        authority: AuthorityIndex,
        committee: Arc<Committee>,
        public_config: NodePublicConfig,
        private_config: NodePrivateConfig,
        client_parameters: ClientParameters,
    ) -> Result<Self> {
        let budget = payload_budget(&public_config, &client_parameters)?;
        let network_address = public_config
            .network_address(authority)
            .ok_or(eyre!("No network address for authority {authority}"))
            .wrap_err("Unknown authority")?;
        let metrics_address = public_config
            .metrics_address(authority)
            .ok_or(eyre!("No metrics address for authority {authority}"))
            .wrap_err("Unknown authority")?;
        let (binding_network_address, binding_metrics_address) = listener_addresses(
            network_address,
            metrics_address,
            crate::publication_observer::publications_enabled(),
        );

        // Boot the prometheus server.
        let registry = Registry::new();
        let (metrics, reporter) = Metrics::new(&registry, Some(&committee));
        reporter.start();

        let metrics_handle = if public_config.parameters.enable_metrics_server
            && binding_metrics_address.port() != 0
        {
            Some(prometheus::start_prometheus_server(
                binding_metrics_address,
                &registry,
            ))
        } else {
            None
        };

        // Open the block store.
        let wal_file =
            wal::open_file_for_wal(private_config.wal()).expect("Failed to open wal file");
        let (wal_writer, wal_reader) = walf(wal_file).expect("Failed to open wal");
        let recovered = BlockStore::open(
            authority,
            Arc::new(wal_reader),
            &wal_writer,
            metrics.clone(),
            &committee,
        );

        // Boot the validator node.
        let (block_handler, block_sender) = RealBlockHandler::new(
            committee.clone(),
            authority,
            &private_config.certified_transactions_log(),
            recovered.block_store.clone(),
            metrics.clone(),
            public_config.parameters.consensus_only,
            budget,
        );

        TransactionGenerator::start(
            block_sender,
            authority,
            client_parameters,
            public_config.clone(),
            metrics.clone(),
        );
        let committed_transaction_log =
            TransactionLog::start(private_config.committed_transactions_log())
                .expect("Failed to open committed transaction log for write");
        let commit_handler = TestCommitHandler::new_with_handler(
            committee.clone(),
            block_handler.transaction_time.clone(),
            metrics.clone(),
            committed_transaction_log,
            public_config.parameters.consensus_only,
        );
        let auth_signer = Arc::new(private_config.keypair.clone_signer());
        let core = Core::open(
            block_handler,
            authority,
            committee.clone(),
            private_config,
            &public_config,
            metrics.clone(),
            recovered,
            wal_writer,
            CoreOptions::with_fsync(public_config.parameters.wal_fsync),
        );
        let network = Network::load_with_auth(
            &public_config,
            Some(committee.clone()),
            Some(auth_signer),
            authority,
            binding_network_address,
            metrics.clone(),
        )
        .await;
        let network_synchronizer = NetworkSyncer::start(
            network,
            core,
            public_config.parameters.wave_length,
            commit_handler,
            public_config.parameters.shutdown_grace_period,
            metrics.clone(),
            &public_config,
        );

        tracing::info!("Validator {authority} listening on {network_address}");
        tracing::info!("Validator {authority} exposing metrics on {binding_metrics_address}");

        Ok(Self {
            network_synchronizer,
            metrics_handle,
            metrics,
        })
    }

    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.metrics
    }

    pub async fn await_completion(
        self,
    ) -> (
        Result<(), JoinError>,
        Option<Result<Result<(), hyper::Error>, JoinError>>,
    ) {
        let net_res = self.network_synchronizer.await_completion().await;
        let met_res = match self.metrics_handle {
            Some(h) => Some(h.await),
            None => None,
        };
        (net_res, met_res)
    }

    pub async fn stop(self) {
        if let Some(h) = self.metrics_handle {
            h.abort();
        }
        self.network_synchronizer.shutdown().await;
    }
}

#[cfg(test)]
mod smoke_tests {
    use std::{collections::VecDeque, fs, net::SocketAddr, time::Duration};

    use tempdir::TempDir;
    use tokio::time;

    use super::Validator;
    use crate::{
        committee::Committee,
        config::{self, ClientParameters, NodePrivateConfig, NodePublicConfig},
        prometheus,
        types::AuthorityIndex,
    };

    /// Check whether the validator specified by its metrics address has committed at least once.
    async fn check_commit(address: &SocketAddr) -> Result<bool, reqwest::Error> {
        let route = prometheus::METRICS_ROUTE;
        // Never forward a test validator's loopback metrics to a system proxy.
        let res = reqwest::Client::builder().no_proxy().build()?
            .get(format!("http://{address}{route}")).send().await?.error_for_status()?;
        let text = res.text().await?;
        Ok(text.lines().any(|line| {
            line.starts_with("committed_leaders_total{")
                && (line.contains("commit_type=\"direct-commit\"")
                    || line.contains("commit_type=\"indirect-commit\""))
                && line.split_whitespace().nth(1)
                    .and_then(|count| count.parse::<u64>().ok()).is_some_and(|n| n > 0)
        }))
    }

    /// Await for all the validators specified by their metrics addresses to commit.
    async fn await_for_commits(addresses: Vec<SocketAddr>) {
        let mut queue = VecDeque::from(addresses);
        while let Some(address) = queue.pop_front() {
            time::sleep(Duration::from_millis(100)).await;
            match check_commit(&address).await {
                Ok(commits) if commits => (),
                _ => queue.push_back(address),
            }
        }
    }

    /// Ensure that a committee of honest validators commits.
    #[tokio::test]
    async fn validator_commit() {
        let committee_size = 4;
        let committee = Committee::new_for_benchmarks(committee_size);
        let public_config = NodePublicConfig::new_for_tests(committee_size).with_port_offset(0);
        let client_parameters = ClientParameters::default();

        let mut handles = Vec::new();
        let dir = TempDir::new("validator_commit").unwrap();
        let private_configs = NodePrivateConfig::new_for_benchmarks(dir.as_ref(), committee_size);
        private_configs.iter().for_each(|private_config| {
            fs::create_dir_all(&private_config.storage_path).unwrap();
        });

        for (i, private_config) in private_configs.into_iter().enumerate() {
            let authority = i as AuthorityIndex;

            let validator = Validator::start(
                authority,
                committee.clone(),
                public_config.clone(),
                private_config,
                client_parameters.clone(),
            )
            .await
            .unwrap();
            handles.push(validator.await_completion());
        }

        let addresses = public_config
            .all_metric_addresses()
            .map(|address| address.to_owned())
            .collect();
        let timeout = config::node_defaults::default_leader_timeout() * 5;

        tokio::select! {
            _ = await_for_commits(addresses) => (),
            _ = time::sleep(timeout) => panic!("Failed to gather commits within a few timeouts"),
        }
    }

    /// Ensure validators can sync missing blocks
    #[tokio::test]
    async fn validator_sync() {
        let committee_size = 4;
        let committee = Committee::new_for_benchmarks(committee_size);
        let public_config = NodePublicConfig::new_for_tests(committee_size).with_port_offset(100);
        let client_parameters = ClientParameters::default();

        let mut handles = Vec::new();
        let dir = TempDir::new("validator_sync").unwrap();
        let private_configs = NodePrivateConfig::new_for_benchmarks(dir.as_ref(), committee_size);
        private_configs.iter().for_each(|private_config| {
            fs::create_dir_all(&private_config.storage_path).unwrap();
        });

        // Boot all validators but one.
        for (i, private_config) in private_configs.into_iter().enumerate() {
            if i == 0 {
                continue;
            }
            let authority = i as AuthorityIndex;
            let validator = Validator::start(
                authority,
                committee.clone(),
                public_config.clone(),
                private_config,
                client_parameters.clone(),
            )
            .await
            .unwrap();
            handles.push(validator.await_completion());
        }

        // Boot the last validator after they others commit.
        let addresses = public_config
            .all_metric_addresses()
            .skip(1)
            .map(|address| address.to_owned())
            .collect();
        let timeout = config::node_defaults::default_leader_timeout() * 5;
        tokio::select! {
            _ = await_for_commits(addresses) => (),
            _ = time::sleep(timeout) => panic!("Failed to gather commits within a few timeouts"),
        }

        // Boot the last validator.
        let authority = 0;
        let private_config =
            NodePrivateConfig::new_for_benchmarks(dir.as_ref(), committee_size).remove(authority);
        let validator = Validator::start(
            authority as AuthorityIndex,
            committee.clone(),
            public_config.clone(),
            private_config,
            client_parameters,
        )
        .await
        .unwrap();
        handles.push(validator.await_completion());

        // Ensure the last validator commits.
        let address = public_config
            .all_metric_addresses()
            .next()
            .map(|address| address.to_owned())
            .unwrap();
        let timeout = config::node_defaults::default_leader_timeout() * 5;
        tokio::select! {
            _ = await_for_commits(vec![address]) => (),
            _ = time::sleep(timeout) => panic!("Failed to gather commits within a few timeouts"),
        }
    }

    // Ensure that honest validators commit despite the presence of a crash fault.
    #[tokio::test]
    async fn validator_crash_faults() {
        let committee_size = 4;
        let committee = Committee::new_for_benchmarks(committee_size);
        let public_config = NodePublicConfig::new_for_tests(committee_size).with_port_offset(200);
        let client_parameters = ClientParameters::default();

        let mut handles = Vec::new();
        let dir = TempDir::new("validator_crash_faults").unwrap();
        let private_configs = NodePrivateConfig::new_for_benchmarks(dir.as_ref(), committee_size);
        private_configs.iter().for_each(|private_config| {
            fs::create_dir_all(&private_config.storage_path).unwrap();
        });

        for (i, private_config) in private_configs.into_iter().enumerate() {
            if i == 0 {
                continue;
            }

            let authority = i as AuthorityIndex;
            let validator = Validator::start(
                authority,
                committee.clone(),
                public_config.clone(),
                private_config,
                client_parameters.clone(),
            )
            .await
            .unwrap();
            handles.push(validator.await_completion());
        }

        let addresses = public_config
            .all_metric_addresses()
            .skip(1)
            .map(|address| address.to_owned())
            .collect();
        let timeout = config::node_defaults::default_leader_timeout() * 15;

        tokio::select! {
            _ = await_for_commits(addresses) => (),
            _ = time::sleep(timeout) => panic!("Failed to gather commits within a few timeouts"),
        }
    }
}
