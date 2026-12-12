//! Explicitly separate from --verify-workload-archive, which fully replays
//! transactions and checks replica prefixes.
use anyhow::{ensure, Result};
use std::{env, fs, path::Path};

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    ensure!(
        args.len() == 4 && args[0] == "--config" && args[2] == "--verify-local-figure4-archive",
        "usage: raptr-local-figure4-verify --config FILE --verify-local-figure4-archive INDEX"
    );
    let summary = raptr_shared_node::verify::verify_local_figure4_archive(
        &fs::read(&args[1])?,
        Path::new(&args[3]),
    )?;
    println!("{summary}");
    Ok(())
}
