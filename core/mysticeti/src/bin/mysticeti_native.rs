// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::{
    fs,
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    sync::Arc,
};

use clap::{command, Parser};
use eyre::{eyre, Context, Result};
use mysticeti_core::{
    committee::Committee,
    config::{ClientParameters, ImportExport, NodeParameters, NodePrivateConfig, NodePublicConfig},
    publication_observer,
    types::AuthorityIndex,
    validator::Validator,
};
use tracing_subscriber::{filter::LevelFilter, fmt, EnvFilter};

#[derive(Parser)]
#[command(author, version, about, long_about = None)]
struct Args {
    #[clap(subcommand)]
    operation: Operation,
}

#[derive(Parser)]
enum Operation {
    /// Generate a committee file, parameters files and the private config files of all validators
    /// from a list of initial peers. This is only suitable for benchmarks as it exposes all keys.
    BenchmarkGenesis {
        /// The list of ip addresses of the all validators.
        #[clap(long, value_name = "ADDR", value_delimiter = ' ', num_args(4..))]
        ips: Vec<IpAddr>,
        /// The working directory where the files will be generated.
        #[clap(long, value_name = "FILE", default_value = "genesis")]
        working_directory: PathBuf,
        /// Path to the file holding the node parameters. If not provided, default parameters are used.
        #[clap(long, value_name = "FILE")]
        node_parameters_path: Option<PathBuf>,
    },
    /// Run a validator node.
    Run {
        /// The authority index of this node.
        #[clap(long, value_name = "INT")]
        authority: AuthorityIndex,
        /// Path to the file holding the public committee information.
        #[clap(long, value_name = "FILE")]
        committee_path: String,
        /// Path to the file holding the public validator configurations (such as network addresses).
        #[clap(long, value_name = "FILE")]
        public_config_path: String,
        /// Path to the file holding the private validator configurations (including keys).
        #[clap(long, value_name = "FILE")]
        private_config_path: String,
        /// Path to the file holding the client parameters (for benchmarks).
        #[clap(long, value_name = "FILE")]
        client_parameters_path: String,
    },
    /// Deploy a local validator for test. Dryrun mode uses default keys and committee configurations.
    DryRun {
        /// The authority index of this node.
        #[clap(long, value_name = "INT")]
        authority: AuthorityIndex,
        /// The number of authorities in the committee.
        #[clap(long, value_name = "INT")]
        committee_size: usize,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    // Nice colored error messages.
    color_eyre::install()?;
    let filter = EnvFilter::builder()
        .with_default_directive(LevelFilter::INFO.into())
        .from_env_lossy();
    fmt().with_env_filter(filter).init();

    // Parse the command line arguments.
    match Args::parse().operation {
        Operation::BenchmarkGenesis {
            ips,
            working_directory,
            node_parameters_path,
        } => benchmark_genesis(ips, working_directory, node_parameters_path)?,
        Operation::Run {
            authority,
            committee_path,
            public_config_path,
            private_config_path,
            client_parameters_path,
        } => {
            run(
                authority,
                committee_path,
                public_config_path,
                private_config_path,
                client_parameters_path,
            )
            .await?
        }
        Operation::DryRun {
            authority,
            committee_size,
        } => dryrun(authority, committee_size).await?,
    }

    Ok(())
}

fn benchmark_genesis(
    ips: Vec<IpAddr>,
    working_directory: PathBuf,
    node_parameters_path: Option<PathBuf>,
) -> Result<()> {
    tracing::info!("Generating benchmark genesis files");
    fs::create_dir_all(&working_directory).wrap_err(format!(
        "Failed to create directory '{}'",
        working_directory.display()
    ))?;

    // Generate the committee file.
    let committee_size = ips.len();
    let mut committee_path = working_directory.clone();
    committee_path.push(Committee::DEFAULT_FILENAME);
    Committee::new_for_benchmarks(committee_size)
        .print(&committee_path)
        .wrap_err("Failed to print committee file")?;
    tracing::info!("Generated committee file: {}", committee_path.display());

    // Generate the public node config file.
    let node_parameters = match node_parameters_path {
        Some(path) => NodeParameters::load(&path).wrap_err(format!(
            "Failed to load parameters file '{}'",
            path.display()
        ))?,
        None => NodeParameters::default(),
    };

    let node_public_config = NodePublicConfig::new_for_benchmarks(ips, Some(node_parameters));
    let mut node_public_config_path = working_directory.clone();
    node_public_config_path.push(NodePublicConfig::DEFAULT_FILENAME);
    node_public_config
        .print(&node_public_config_path)
        .wrap_err("Failed to print parameters file")?;
    tracing::info!(
        "Generated public node config file: {}",
        node_public_config_path.display()
    );

    // Generate the private node config files.
    let node_private_configs =
        NodePrivateConfig::new_for_benchmarks(&working_directory, committee_size);
    for (i, private_config) in node_private_configs.into_iter().enumerate() {
        fs::create_dir_all(&private_config.storage_path)
            .expect("Failed to create storage directory");
        let path = working_directory.join(NodePrivateConfig::default_filename(i as AuthorityIndex));
        private_config
            .print(&path)
            .wrap_err("Failed to print private config file")?;
        tracing::info!("Generated private config file: {}", path.display());
    }

    Ok(())
}

/// Publication-v3 is restricted to the finite, authenticated native validator
/// launched by the benchmark controller. Validate before creating any ledgers
/// or starting the asynchronous cohort generator.
fn publication_window(
    authority: AuthorityIndex,
    committee: &Committee,
    public: &NodePublicConfig,
    private: &NodePrivateConfig,
    client: &ClientParameters,
    get: impl Fn(&str) -> Option<String>,
) -> Result<u64> {
    use mysticeti_core::config::PortMode;
    let members = committee.len();
    if !(4..=50).contains(&members)
        || !committee.known_authority(authority)
        || public.parameters.port_mode != PortMode::ExplicitSigned
        || !public.parameters.consensus_only
        || private.authority() != authority
        || committee.get_public_key(authority) != Some(&private.keypair.public_key())
        || public.identifiers.len() != members
        || public.identifiers.iter().enumerate().any(|(id, peer)| {
            committee.get_public_key(id as AuthorityIndex) != Some(&peer.public_key)
        })
    {
        return Err(eyre!("publication trials require a signed 4..50 validator Mysticeti-C committee with matching keys"));
    }
    let compact = match get("BENCHMARK_POPULATION_PROFILE").as_deref() {
        Some("compact-n10-n50-v1") => true,
        Some("legacy") | None => false,
        _ => return Err(eyre!("unsupported publication trial population")),
    };
    let required = |name: &str| {
        get(name)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| eyre!("missing publication setting {name}"))
    };
    let number = |name: &str| {
        required(name)?
            .parse::<u64>()
            .wrap_err_with(|| format!("invalid {name}"))
    };
    for field in [
        "BENCHMARK_COHORT_PATH",
        "BENCHMARK_COHORT_START",
        "BENCHMARK_RECEIPT_DIR",
        "BENCHMARK_RECEIPT_REQUEST",
    ] {
        required(field)?;
    }
    let warmup = number("BENCHMARK_WARMUP_US")?;
    let duration = number("BENCHMARK_DURATION_US")?;
    let end = warmup
        .checked_add(duration)
        .ok_or_else(|| eyre!("publication window overflow"))?;
    let counts = required("BENCHMARK_RECEIPT_COUNTS")?
        .split(',')
        .map(str::parse::<u64>)
        .collect::<Result<Vec<_>, _>>()?;
    if duration == 0
        || end > 60_000_000
        || number("BENCHMARK_DRAIN_US")? > 15_000_000
        || number("BENCHMARK_INGRESS_US")? == 0
        || get("BENCHMARK_FAULT_CONTROL").is_some()
        || !matches!(
            required("BENCHMARK_COHORT_OBSERVER")?.as_str(),
            "full" | "compact"
        )
        || client.load == 0
        || client.max_transactions == Some(0)
        || counts.len() != members
        || counts.iter().any(|&x| x > 5_000_000)
        || number("BENCHMARK_RECEIPT_ORIGIN")? != authority
        || client.transaction_size.checked_sub(40)
            != Some(number("BENCHMARK_RECEIPT_USEFUL_BYTES")? as usize)
        || (!compact && members > 31)
    {
        return Err(eyre!(
            "publication trials require a finite native workload and receipt"
        ));
    }
    if compact {
        let origins = required("BENCHMARK_HONEST_ORIGINS")?
            .split(',')
            .map(str::parse::<usize>)
            .collect::<Result<Vec<_>, _>>()?;
        if warmup != 0
            || number("BENCHMARK_MEMBER_COUNT")? != members as u64
            || !(1..=500_000).contains(&number("BENCHMARK_GLOBAL_RATE")?)
            || !origins.into_iter().eq(0..members)
        {
            return Err(eyre!("invalid compact publication population"));
        }
    }
    Ok(end)
}

/// Boot a single validator node.
async fn run(
    authority: AuthorityIndex,
    committee_path: String,
    public_config_path: String,
    private_config_path: String,
    client_parameters_path: String,
) -> Result<()> {
    tracing::info!("Starting validator {authority}");

    let committee = Committee::load(&committee_path)
        .wrap_err(format!("Failed to load committee file '{committee_path}'"))?;
    let public_config = NodePublicConfig::load(&public_config_path).wrap_err(format!(
        "Failed to load parameters file '{public_config_path}'"
    ))?;
    let private_config = NodePrivateConfig::load(&private_config_path).wrap_err(format!(
        "Failed to load private configuration file '{private_config_path}'"
    ))?;
    let client_parameters = ClientParameters::load(&client_parameters_path).wrap_err(format!(
        "Failed to load client parameters file '{client_parameters_path}'"
    ))?;

    let committee = Arc::new(committee);
    if publication_observer::benchmark_requested() {
        let end = publication_window(
            authority,
            &committee,
            &public_config,
            &private_config,
            &client_parameters,
            |name| std::env::var(name).ok(),
        )?;
        publication_observer::init_benchmark(authority as usize, committee.len(), false)
            .map_err(|error| eyre!(error))?;
        publication_observer::validate_window(0, end).map_err(|error| eyre!(error))?;
    } else if std::env::var("BENCHMARK_POPULATION_PROFILE").as_deref()
        == Ok("local-figure4-publications-v2")
    {
        let local = authority < 20
            && committee.len() == 20
            && public_config.all_network_addresses().count() == 20
            && public_config
                .all_network_addresses()
                .chain(public_config.all_metric_addresses())
                .all(|addr| addr.ip().is_loopback());
        if !local {
            return Err(eyre!("publication trials require 20 local validators"));
        }
        publication_observer::init(authority as usize, local).map_err(|error| eyre!(error))?;
        if !publication_observer::publications_enabled() {
            return Err(eyre!("missing local publication schedule"));
        }
    }

    // Boot the validator node.
    let validator = Validator::start(
        authority,
        committee,
        public_config.clone(),
        private_config,
        client_parameters,
    )
    .await?;
    let (network_result, _metrics_result) = validator.await_completion().await;
    network_result.expect("Validator crashed");
    Ok(())
}

async fn dryrun(authority: AuthorityIndex, committee_size: usize) -> Result<()> {
    tracing::warn!(
        "Starting validator {authority} in dryrun mode (committee size: {committee_size})"
    );
    let ips = vec![IpAddr::V4(Ipv4Addr::LOCALHOST); committee_size];
    let committee = Committee::new_for_benchmarks(committee_size);
    let client_parameters = ClientParameters::default();
    let node_parameters = NodeParameters::default();
    let public_config = NodePublicConfig::new_for_benchmarks(ips, Some(node_parameters));

    let working_dir = PathBuf::from(format!("dryrun-validator-{authority}"));
    let mut all_private_config =
        NodePrivateConfig::new_for_benchmarks(&working_dir, committee_size);
    let private_config = all_private_config.remove(authority as usize);
    match fs::remove_dir_all(&working_dir) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e).wrap_err(format!(
                "Failed to remove directory '{}'",
                working_dir.display()
            ))
        }
    }
    match fs::create_dir_all(&private_config.storage_path) {
        Ok(_) => {}
        Err(e) => {
            return Err(e).wrap_err(format!(
                "Failed to create directory '{}'",
                working_dir.display()
            ))
        }
    }

    let validator = Validator::start(
        authority,
        committee,
        public_config,
        private_config,
        client_parameters,
    )
    .await?;
    let (network_result, _metrics_result) = validator.await_completion().await;
    network_result.expect("Validator crashed");

    Ok(())
}

#[cfg(test)]
mod publication_tests {
    use super::*;
    use mysticeti_core::config::PortMode;
    use std::{collections::HashMap, path::Path};

    #[test]
    fn publication_signed_genesis_checks_authority_and_finite_settings() {
        for n in [4, 50] {
            let id = (n - 1) as AuthorityIndex;
            let mut public = NodePublicConfig::new_for_tests(n);
            public.parameters.consensus_only = true;
            public.parameters.port_mode = PortMode::ExplicitSigned;
            let committee = Committee::new_for_benchmarks(n);
            let private = NodePrivateConfig::new_for_benchmarks(Path::new("genesis"), n);
            let client = ClientParameters {
                load: 10,
                transaction_size: 302,
                ..Default::default()
            };
            let mut env = HashMap::from([
                ("BENCHMARK_COHORT_PATH", "cohort.jsonl".into()),
                ("BENCHMARK_COHORT_START", "arrivals.start".into()),
                ("BENCHMARK_COHORT_OBSERVER", "full".into()),
                ("BENCHMARK_RECEIPT_DIR", "observer".into()),
                ("BENCHMARK_RECEIPT_REQUEST", "receipt-request".into()),
                ("BENCHMARK_RECEIPT_COUNTS", vec!["200"; n].join(",")),
                ("BENCHMARK_RECEIPT_ORIGIN", id.to_string()),
                ("BENCHMARK_RECEIPT_USEFUL_BYTES", "262".into()),
                ("BENCHMARK_WARMUP_US", "0".into()),
                ("BENCHMARK_DURATION_US", "20000000".into()),
                ("BENCHMARK_DRAIN_US", "5000000".into()),
                ("BENCHMARK_INGRESS_US", "10000".into()),
            ]);
            if n == 50 {
                env.insert("BENCHMARK_POPULATION_PROFILE", "compact-n10-n50-v1".into());
                env.insert("BENCHMARK_MEMBER_COUNT", n.to_string());
                env.insert("BENCHMARK_GLOBAL_RATE", "500".into());
                env.insert(
                    "BENCHMARK_HONEST_ORIGINS",
                    (0..n).map(|i| i.to_string()).collect::<Vec<_>>().join(","),
                );
            }
            let check =
                |cfg: &NodePublicConfig, key: &NodePrivateConfig, vars: &HashMap<&str, String>| {
                    publication_window(id, &committee, cfg, key, &client, |name| {
                        vars.get(name).cloned()
                    })
                };
            let mine = &private[n - 1];
            assert_eq!(public.network_address(id).unwrap().port(), 1500 + id as u16);
            assert_eq!(
                public.metrics_address(id).unwrap().port(),
                1500 + n as u16 + id as u16
            );
            assert_eq!(check(&public, mine, &env).unwrap(), 20_000_000);
            env.insert("BENCHMARK_COHORT_OBSERVER", "compact".into());
            assert_eq!(check(&public, mine, &env).unwrap(), 20_000_000);
            assert!(check(&public, &private[0], &env).is_err());
            let mut unsigned = public.clone();
            unsigned.parameters.port_mode = PortMode::NativePort10x;
            assert!(check(&unsigned, mine, &env).is_err());
            let mut wrong_key = public.clone();
            wrong_key.identifiers.swap(0, 1);
            assert!(check(&wrong_key, mine, &env).is_err());
            for (name, bad) in [
                ("BENCHMARK_DURATION_US", "0"),
                ("BENCHMARK_DURATION_US", "60000001"),
                ("BENCHMARK_WARMUP_US", "18446744073709551615"),
                ("BENCHMARK_DRAIN_US", "15000001"),
                ("BENCHMARK_RECEIPT_REQUEST", ""),
                ("BENCHMARK_RECEIPT_ORIGIN", "0"),
                ("BENCHMARK_FAULT_CONTROL", "other-injector"),
                (
                    "BENCHMARK_POPULATION_PROFILE",
                    "local-figure4-publications-v2",
                ),
            ] {
                let mut invalid = env.clone();
                invalid.insert(name, bad.into());
                assert!(check(&public, mine, &invalid).is_err(), "{name}");
            }
            if n == 4 {
                env.insert("BENCHMARK_DURATION_US", "18000000".into());
                env.insert("BENCHMARK_WARMUP_US", "2000000".into());
                assert_eq!(check(&public, mine, &env).unwrap(), 20_000_000);
            }
        }
    }
}
