// Independent reference observer. Compile in the pinned mysticeti-core crate without cfg(test).
use crate::{
    block_store::{BlockStore, BlockWriter},
    committee::Committee,
    consensus::{
        base_committer::{BaseCommitter, BaseCommitterOptions},
        linearizer::Linearizer,
        universal_committer::UniversalCommitterBuilder,
        LeaderStatus,
    },
    crypto::Signer,
    data::Data,
    metrics::Metrics,
    types::{BaseStatement, BlockReference, StatementBlock, Transaction},
    wal::walf,
};
use std::{collections::HashSet, sync::Arc};

fn key(x: &BlockReference) -> String {
    format!("{}:{}", x.round, x.authority)
}
fn status(x: &LeaderStatus) -> &'static str {
    match x {
        LeaderStatus::Commit(_) => "commit",
        LeaderStatus::Skip(..) => "skip",
        LeaderStatus::Undecided(..) => "undecided",
    }
}
fn write_block(block: &Data<StatementBlock>) {
    println!("input {} {} {}",key(block.reference()), hex::encode(block.digest().as_ref()),hex::encode(block.serialized_bytes().as_ref()));
}
pub fn run(case: &str) {
    assert!(["healthy", "absent", "indirect-skip", "indirect-commit"].contains(&case));
    let committee = Committee::new_for_benchmarks(4);
    let signers = Signer::new_for_test(4);
    let metrics = Metrics::new(&prometheus::Registry::new(), None).0;
    let (mut writer, reader) = walf(tempfile::tempfile().unwrap()).unwrap();
    let store = BlockStore::open(0, Arc::new(reader), &writer, metrics.clone(), &committee).block_store;
    let committer = UniversalCommitterBuilder::new(committee.clone(), store.clone(), metrics)
        .with_wave_length(3).with_number_of_leaders(2).with_pipeline(true).build();
    let mut linearizer = Linearizer::new();
    let mut last_decided = *StatementBlock::new_genesis(0).reference();
    let mut previous = Vec::new();
    let mut materialized = HashSet::new();
    for authority in 0..4 {
        let g = StatementBlock::new_genesis(authority);
        previous.push(*g.reference());
        write_block(&g);
        (&mut writer, &store).insert_block(g);
    }
    for round in 1..=9 {
        let mut layer = Vec::new();
        for author in 0..4 {
            if case == "absent" && round == 4 && author == 0 { continue; }
            let mut parents = previous.clone();
            // Voting round: an exact split for the target leader 0 at round 4; no quorum of blame or votes.
            if case == "indirect-skip" && round == 5 && author >= 2 {
                parents.retain(|p|p.authority != 0);
            }
            // Only authors 0,1,2 vote for the round-1 leader 1. Only authors 0,1 certify it.
            if case == "indirect-commit" && round == 2 && author == 3 {
                parents.retain(|p|p.authority != 1);
            }
            if case == "indirect-commit" && round == 3 {
                let selected = if author < 2 { [0,1,2] } else { [3,0,1] };
                parents=selected.iter().map(|a|*previous.iter().find(|p|p.authority==*a).unwrap()).collect();
            }
            let statements: Vec<_> = (0..2).map(|idx| BaseStatement::Share(Transaction::new(format!("r{round:02}a{author}i{idx}").into_bytes()))).collect();
            let time=(round * 4 + author) as u128;
            let block=Data::new(StatementBlock::new_with_signer(author, round, parents.clone(), statements.clone(), time, false, &signers[author as usize]));
            block.verify(&committee).unwrap();
            if round==1 && author==0 {
                let wrong=StatementBlock::new_with_signer(author,round,parents,statements,time,false,&signers[1]);
                assert!(wrong.verify(&committee).is_err());
                println!("invalid-signature {}",hex::encode(bincode::serialize(&wrong).unwrap()));
            }
            write_block(&block);
            layer.push(*block.reference());
            (&mut writer,&store).insert_block(block);
        }
        previous=layer;
        let decided=committer.try_commit(last_decided);
        println!("height {round}");
        for d in &decided {
            let offset=(d.authority()+4-d.round()%4)%4;
            assert!(offset<2);
            let base=BaseCommitter::new(committee.clone(),store.clone()).with_options(BaseCommitterOptions {wave_length:3,round_offset:d.round()%3,leader_offset:offset});
            let direct=base.try_direct_decide(d.authority(),d.round());
            let path=if direct.is_decided() {assert_eq!(status(d),status(&direct)); "direct"} else { "indirect" };
            println!("decision {round} {}:{} {} {path}",d.round(),d.authority(),status(d));
            last_decided=BlockReference{authority:d.authority(),round:d.round(),..Default::default()};
        }
        let commits=decided.into_iter().filter_map(|d|d.into_decided_block()).collect();
        for dag in linearizer.handle_commit(&store,commits) {
            let mut keys=vec![];
            let mut transactions=vec![];
            for block in dag.blocks {
                keys.push(key(block.reference()));
                for (_,tx) in block.shared_transactions() {
                    let id=std::str::from_utf8(tx.data()).unwrap().to_owned();
                    assert!(materialized.insert(id.clone()));
                    transactions.push(id);
                }
            }
            println!("delivery {round} {} {} {}",key(&dag.anchor),keys.join(","),transactions.join(","));
        }
        assert!(committer.try_commit(last_decided).is_empty(),"duplicate decisions on re-poll");
    }
}
