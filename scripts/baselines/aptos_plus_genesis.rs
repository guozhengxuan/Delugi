//! Local configuration utility built against the same pinned Aptos workspace as the node.
use anyhow::{ensure, Context, Result};
use aptos_genesis::builder::Builder;
use aptos_types::{
    on_chain_config::{OnChainConfig, OnChainConsensusConfig},
    state_store::state_key::StateKey,
    transaction::{Transaction, WriteSetPayload},
};
use std::{env, fs, num::NonZeroUsize, path::Path};

fn inspect(path: &Path) -> Result<()> {
    let genesis: Transaction = bcs::from_bytes(&fs::read(path)?)?;
    let Transaction::GenesisTransaction(WriteSetPayload::Direct(change)) = genesis else {
        anyhow::bail!("expected a direct genesis transaction");
    };
    let key = StateKey::on_chain_config::<OnChainConsensusConfig>()?;
    let bytes = change.write_set().get(&key).context("consensus config absent")?
        .bytes().context("consensus config deleted")?;
    let config = OnChainConsensusConfig::deserialize_into_config(bytes)?;
    ensure!(config.quorum_store_enabled() && config.order_vote_enabled(),
            "genesis must enable both quorum store and Jolteon* order votes");
    println!("verified genesis quorum store and order votes");
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.as_slice() {
        [action, blob] if action == "inspect" => inspect(Path::new(blob)),
        [action, name, count] if action == "create" => {
            let count: NonZeroUsize = count.parse()?;
            ensure!(count.get() >= 4 && count.get() <= 10, "local pilot supports 4 to 10 nodes");
            ensure!(env::var("RAPTR_LOCAL_BASE_PORT").is_ok(), "validator port base required");
            let directory = Path::new(name);
            fs::create_dir(directory)?;
            Builder::new(directory, aptos_cached_packages::head_release_bundle().clone())?
                .with_num_validators(count)
                .with_randomize_first_validator_ports(true)
                .with_init_config(Some(std::sync::Arc::new(|_, config, _| {
                    config.execution.concurrency_level = 1;
                })))
                .build(rand::rngs::OsRng)?;
            inspect(&directory.join("0/genesis.blob"))
        }
        _ => anyhow::bail!("expected inspect GENESIS_BLOB or create NEW_DIRECTORY N"),
    }
}
