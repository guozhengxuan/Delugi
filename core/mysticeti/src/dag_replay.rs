//! Deterministic input-driven native DAG consensus & WAL replay for Mysticeti-C (`96fd8315`).
//!
//! Feeds raw signed `StatementBlock` inputs through the real `PublicKey::verify_block`,
//! `WalWriter`, `BlockStore`, `UniversalCommitter`, and `Linearizer`, persists `CommitData`
//! to the native WAL, independently cross-checks the binary WAL via `wal_replay`, and emits
//! the exact acceptance report schema (`schema: 1`, `source_commit`, `cases`).

use crate::{
    provenance::UPSTREAM_COMMIT,
    wal_replay::{decode_and_verify_block, replay_wal_file, DEFAULT_WAL_MAP_SIZE},
};
use minibytes::Bytes;
use mysticeti_core::{
    block_store::{BlockStore, BlockWriter, CommitData, WAL_ENTRY_COMMIT},
    committee::{Authority, Committee},
    consensus::{
        base_committer::{BaseCommitter, BaseCommitterOptions},
        linearizer::Linearizer,
        universal_committer::UniversalCommitterBuilder,
        LeaderStatus,
    },
    crypto::Signer,
    data::Data,
    metrics::Metrics,
    types::{AuthorityIndex, BlockReference, RoundNumber, Stake, StatementBlock},
    wal::walf,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    sync::Arc,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OracleBlockInput {
    pub slot: String,
    pub digest: String,
    pub block_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OracleCaseInput {
    pub blocks: Vec<OracleBlockInput>,
    pub cutoff_heights: Vec<RoundNumber>,
    pub wrong_signer_block_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OracleInputsDoc {
    pub schema: u32,
    pub source_commit: String,
    pub committee_size: usize,
    pub stake: Vec<Stake>,
    pub wave_length: RoundNumber,
    pub leaders_per_round: usize,
    pub pipeline: bool,
    pub cases: BTreeMap<String, OracleCaseInput>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryRow {
    pub height: RoundNumber,
    pub anchor: String,
    pub blocks: Vec<String>,
    pub transactions: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleCaseResult {
    pub decisions: Vec<(RoundNumber, String, String, String)>,
    pub deliveries: Vec<DeliveryRow>,
    pub wrong_signer_rejected: bool,
    pub repoll_empty_at_all_cutoffs: bool,
    pub verified_non_genesis_inputs: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleResultsDoc {
    pub schema: u32,
    pub source_commit: String,
    pub cases: BTreeMap<String, OracleCaseResult>,
}

fn slot_key(r: &BlockReference) -> String {
    format!("{}:{}", r.round, r.authority)
}

fn status_str(s: &LeaderStatus) -> &'static str {
    match s {
        LeaderStatus::Commit(_) => "commit",
        LeaderStatus::Skip(..) => "skip",
        LeaderStatus::Undecided(..) => "undecided",
    }
}

pub fn build_benchmark_committee_with_stakes(
    committee_size: usize,
    stakes: &[Stake],
) -> Result<(Arc<Committee>, Vec<[u8; 32]>), String> {
    if committee_size == 0 || stakes.len() != committee_size {
        return Err("committee_size and stake vector length mismatch".into());
    }
    let signers = Signer::new_for_test(committee_size);
    let mut pubkeys = Vec::with_capacity(committee_size);
    let mut authorities = Vec::with_capacity(committee_size);
    for (signer, &stake) in signers.into_iter().zip(stakes.iter()) {
        if stake == 0 {
            return Err("authority stake must be positive".into());
        }
        let pk = signer.public_key();
        pubkeys.push(pk.to_bytes());
        authorities.push(Authority::new(stake, pk));
    }
    Ok((Committee::new(authorities), pubkeys))
}

pub fn run_oracle_inputs(doc: &OracleInputsDoc) -> Result<OracleResultsDoc, String> {
    if doc.schema != 1 {
        return Err(format!("unsupported oracle input schema {}", doc.schema));
    }
    if doc.source_commit != UPSTREAM_COMMIT {
        return Err(format!(
            "source_commit mismatch: expected {UPSTREAM_COMMIT}, got {}",
            doc.source_commit
        ));
    }
    let (committee, pubkeys) =
        build_benchmark_committee_with_stakes(doc.committee_size, &doc.stake)?;
    let n = doc.committee_size as u64;

    let mut results = BTreeMap::new();
    for (case_name, case_input) in &doc.cases {
        // 1. Verify wrong-signer negative control is rejected by BOTH native Core verifier AND independent WAL decoder.
        let wrong_raw = hex::decode(&case_input.wrong_signer_block_hex)
            .map_err(|e| format!("{case_name}: invalid wrong_signer_block_hex: {e}"))?;
        let wrong_data = Data::<StatementBlock>::from_bytes(Bytes::from(wrong_raw.clone()))
            .map_err(|e| format!("{case_name}: failed to deserialize wrong_signer block: {e}"))?;
        let core_rejects = wrong_data.verify(&committee).is_err();
        let wal_rejects = decode_and_verify_block(&wrong_raw, &pubkeys).is_err();
        let wrong_signer_rejected = core_rejects && wal_rejects;

        // 2. Open real native WAL + BlockStore + UniversalCommitter + Linearizer.
        let wal_tmp = tempfile::NamedTempFile::new().map_err(|e| e.to_string())?;
        let wal_file = wal_tmp.reopen().map_err(|e| e.to_string())?;
        let (mut wal_writer, wal_reader) = walf(wal_file).map_err(|e| e.to_string())?;
        let metrics = Metrics::new(&prometheus::Registry::new(), None).0;
        let store = BlockStore::open(
            0,
            Arc::new(wal_reader),
            &wal_writer,
            metrics.clone(),
            &committee,
        )
        .block_store;
        let committer =
            UniversalCommitterBuilder::new(committee.clone(), store.clone(), metrics)
                .with_wave_length(doc.wave_length)
                .with_number_of_leaders(doc.leaders_per_round)
                .with_pipeline(doc.pipeline)
                .build();
        let mut linearizer = Linearizer::new();
        let mut last_decided = *StatementBlock::new_genesis(0).reference();

        // Parse blocks in exact input order.
        let mut parsed_blocks = Vec::with_capacity(case_input.blocks.len());
        for entry in &case_input.blocks {
            let raw = hex::decode(&entry.block_hex)
                .map_err(|e| format!("{case_name}/{}: bad hex: {e}", entry.slot))?;
            let block = Data::<StatementBlock>::from_bytes(Bytes::from(raw))
                .map_err(|e| format!("{case_name}/{}: deserialize failed: {e}", entry.slot))?;
            if slot_key(block.reference()) != entry.slot {
                return Err(format!(
                    "{case_name}: slot mismatch {} != {}",
                    slot_key(block.reference()),
                    entry.slot
                ));
            }
            if hex::encode(block.digest().as_ref()) != entry.digest {
                return Err(format!(
                    "{case_name}/{}: block digest mismatch against input record",
                    entry.slot
                ));
            }
            parsed_blocks.push(block);
        }

        let mut cursor = 0usize;
        // Insert round 0 genesis blocks first.
        while cursor < parsed_blocks.len() && parsed_blocks[cursor].round() == 0 {
            let g = parsed_blocks[cursor].clone();
            if g.author() >= n as AuthorityIndex {
                return Err(format!("{case_name}: genesis author out of bounds"));
            }
            (&mut wal_writer, &store).insert_block(g);
            cursor += 1;
        }

        let mut verified_non_genesis_inputs = 0usize;
        let mut decisions = Vec::new();
        let mut deliveries = Vec::new();
        let mut materialized_txs = HashSet::new();
        let mut all_delivered_txs = Vec::new();
        let mut all_delivered_anchors = Vec::new();
        let mut repoll_empty_at_all_cutoffs = true;

        for &height in &case_input.cutoff_heights {
            while cursor < parsed_blocks.len() && parsed_blocks[cursor].round() <= height {
                let blk = parsed_blocks[cursor].clone();
                blk.verify(&committee).map_err(|e| {
                    format!(
                        "{case_name}/{}: block verification failed: {e:?}",
                        slot_key(blk.reference())
                    )
                })?;
                verified_non_genesis_inputs += 1;
                (&mut wal_writer, &store).insert_block(blk);
                cursor += 1;
            }

            let decided = committer.try_commit(last_decided);
            for d in &decided {
                let leader_offset = (d.authority() + n - (d.round() % n)) % n;
                if leader_offset >= doc.leaders_per_round as u64 {
                    return Err(format!(
                        "{case_name}: invalid leader_offset {leader_offset} at {}:{}",
                        d.round(),
                        d.authority()
                    ));
                }
                let base = BaseCommitter::new(committee.clone(), store.clone()).with_options(
                    BaseCommitterOptions {
                        wave_length: doc.wave_length,
                        round_offset: d.round() % doc.wave_length,
                        leader_offset,
                    },
                );
                let direct = base.try_direct_decide(d.authority(), d.round());
                let route = if direct.is_decided() {
                    if status_str(&direct) != status_str(d) {
                        return Err(format!("{case_name}: direct vs universal outcome mismatch"));
                    }
                    "direct"
                } else {
                    "indirect"
                };
                decisions.push((
                    height,
                    format!("{}:{}", d.round(), d.authority()),
                    status_str(d).to_owned(),
                    route.to_owned(),
                ));
                last_decided = BlockReference {
                    authority: d.authority(),
                    round: d.round(),
                    ..Default::default()
                };
            }

            let committed_leaders: Vec<_> = decided
                .into_iter()
                .filter_map(|d| d.into_decided_block())
                .collect();
            let subdags = linearizer.handle_commit(&store, committed_leaders);
            if !subdags.is_empty() {
                let commit_data: Vec<CommitData> = subdags.iter().map(CommitData::from).collect();
                let empty_state = Bytes::default();
                let raw_commits = bincode::serialize(&(&commit_data, &empty_state))
                    .map_err(|e| e.to_string())?;
                wal_writer
                    .write(WAL_ENTRY_COMMIT, &raw_commits)
                    .map_err(|e| e.to_string())?;
            }
            for dag in subdags {
                let anchor = slot_key(&dag.anchor);
                all_delivered_anchors.push(anchor.clone());
                let mut blk_keys = Vec::with_capacity(dag.blocks.len());
                let mut txs = Vec::new();
                for block in dag.blocks {
                    blk_keys.push(slot_key(block.reference()));
                    for (_, tx) in block.shared_transactions() {
                        let s = std::str::from_utf8(tx.data())
                            .map_err(|e| format!("{case_name}: non-utf8 fixture tx: {e}"))?
                            .to_owned();
                        if !materialized_txs.insert(s.clone()) {
                            return Err(format!("{case_name}: duplicate materialized tx {s}"));
                        }
                        all_delivered_txs.push(s.clone());
                        txs.push(s);
                    }
                }
                deliveries.push(DeliveryRow {
                    height,
                    anchor,
                    blocks: blk_keys,
                    transactions: txs,
                });
            }

            if !committer.try_commit(last_decided).is_empty() {
                repoll_empty_at_all_cutoffs = false;
            }
        }

        wal_writer.sync().map_err(|e| e.to_string())?;
        // Independently replay the written binary WAL to guarantee byte-for-byte WAL/linearizer fidelity!
        let wal_report = replay_wal_file(wal_tmp.path(), &pubkeys, None, DEFAULT_WAL_MAP_SIZE)?;
        if wal_report.committed_anchors != all_delivered_anchors
            || wal_report.raw_utf8_transactions != all_delivered_txs
        {
            return Err(format!(
                "{case_name}: independent binary WAL replay diverged from linearizer deliveries"
            ));
        }

        results.insert(
            case_name.clone(),
            OracleCaseResult {
                decisions,
                deliveries,
                wrong_signer_rejected,
                repoll_empty_at_all_cutoffs,
                verified_non_genesis_inputs,
            },
        );
    }

    Ok(OracleResultsDoc {
        schema: 1,
        source_commit: UPSTREAM_COMMIT.to_owned(),
        cases: results,
    })
}
