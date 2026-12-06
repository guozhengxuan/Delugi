// Built as a module of the pinned native crate, without cfg(test). This retains
// native block hashing, signing, checking, DAG admission and leader decisions.
use crate::{
    block_handler::TestBlockHandler,
    block_store::BlockStore,
    committee::Committee,
    config::{NodePrivateConfig, NodePublicConfig},
    core::{Core, CoreOptions},
    data::Data,
    metrics::Metrics,
    types::{BlockReference, StatementBlock},
    wal::walf,
};
use prometheus::Registry;
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs::File,
    io::Write,
    sync::Arc,
};

const N: usize = 16;
const ROUNDS: u64 = 24;
const STEP: u64 = 10; // milliseconds per modelled one-way transmission

fn run(loss: bool, out: &mut File) {
    let committee = Committee::new_for_benchmarks(N);
    let public = NodePublicConfig::new_for_tests(N);
    assert_eq!(public.parameters.number_of_leaders, 2);
    assert!(public.parameters.enable_pipelining);
    let private = NodePrivateConfig::new_for_benchmarks(std::path::Path::new("."), N);
    let mut nodes: Vec<_> = private
        .into_iter()
        .enumerate()
        .map(|(i, key)| {
            let metrics = Metrics::new(&Registry::new(), Some(&committee)).0;
            let (writer, reader) = walf(tempfile::tempfile().unwrap()).unwrap();
            let state = BlockStore::open(
                i as u64,
                Arc::new(reader),
                &writer,
                metrics.clone(),
                &committee,
            );
            let handler = TestBlockHandler::new(
                i as u64 * 1_000_000,
                committee.clone(),
                i as u64,
                metrics.clone(),
            );
            Core::open(
                handler,
                i as u64,
                committee.clone(),
                key,
                &public,
                metrics,
                state,
                writer,
                CoreOptions::test(),
            ) // test option disables WAL fsync only
        })
        .collect();
    let peers: HashSet<_> = (0..N as u64).collect();
    let mut packets = BTreeMap::<(u64, usize), Vec<Data<StatementBlock>>>::new();
    let mut requested = BTreeSet::<(usize, BlockReference)>::new();
    let mut born = BTreeMap::<BlockReference, u64>::new();
    let mut emitted_at = [0; N];
    let mut commits = vec![Vec::new(); N];
    let mut eligible = 0;
    let mut omitted = 0;
    let mut pending_arrivals = 0;
    for tick in 0..120 {
        let now = tick * STEP;
        for i in 0..N {
            if let Some(batch) = packets.remove(&(now, i)) {
                let incoming: Vec<_> = batch.iter().map(|b| *b.reference()).collect();
                for block in &batch {
                    block.verify(&committee).unwrap();
                }
                nodes[i].add_blocks(batch);
                pending_arrivals += incoming
                    .iter()
                    .filter(|r| !nodes[i].block_store().block_exists(**r))
                    .count();
            }
            // A blocked dependency triggers one round trip to its author in the
            // harness. The native block manager supplies the actual missing IDs.
            let missing: Vec<_> = nodes[i]
                .block_manager()
                .missing_blocks()
                .iter()
                .flatten()
                .copied()
                .collect();
            for reference in missing {
                if requested.insert((i, reference)) {
                    let original = nodes[reference.authority as usize]
                        .block_store()
                        .get_block(reference)
                        .unwrap();
                    packets
                        .entry((now + 2 * STEP, i))
                        .or_default()
                        .push(original);
                }
            }
        }
        for i in 0..N {
            // Native readiness plus a 5-delay wake, matching the Delugi bound.
            if tick != 0 && now < emitted_at[i] + 5 * STEP && !nodes[i].ready_new_block(3, &peers) {
                continue;
            }
            if let Some(block) = nodes[i].try_new_block() {
                emitted_at[i] = now;
                born.insert(*block.reference(), now);
                for dest in 0..N {
                    if dest == i {
                        continue;
                    }
                    if i == 0 && block.round() <= ROUNDS {
                        eligible += 1;
                        let rank = (dest - 1) as u64; // sender 0 excluded
                        let number = (block.round() - 1) * (N as u64 - 1) + rank;
                        if (number % 64 == 23) && loss {
                            writeln!(out, "drop,{loss},{},{dest}", block.round()).unwrap();
                            omitted += 1;
                            continue;
                        }
                    }
                    packets
                        .entry((now + STEP, dest))
                        .or_default()
                        .push(block.clone());
                }
                for leader in nodes[i].try_commit() {
                    if leader.round() <= ROUNDS {
                        let r = *leader.reference();
                        commits[i].push(r);
                        writeln!(
                            out,
                            "commit,{loss},{i},{},{},{},{}",
                            r.round, r.authority, born[&r], now
                        )
                        .unwrap();
                    }
                }
            }
        }
        if commits.iter().all(|c| c.len() == (2 * ROUNDS) as usize) {
            break;
        }
    }
    assert_eq!(commits[0].len(), (2 * ROUNDS) as usize);
    assert!(commits.iter().all(|c| c == &commits[0]));
    assert_eq!(eligible, N.saturating_sub(1) * ROUNDS as usize);
    assert_eq!(omitted, if loss { 6 } else { 0 });
    writeln!(
        out,
        "total,{loss},{eligible},{omitted},{},{pending_arrivals}",
        requested.len()
    )
    .unwrap();
}

pub fn experiment() {
    let mut out = File::create(std::env::args().nth(1).unwrap()).unwrap();
    run(false, &mut out);
    run(true, &mut out);
}
