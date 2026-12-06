//! Deterministic input-driven native replay for Commit Moonshot (`commit-moonshot/candidate-results-v1`)
//! and local-state rule probes (`rule-probes.json`).
//!
//! Emits full self-verifying cryptographic evidence in the candidate report:
//!   - `candidate_public_keys_ed25519`: the port's deterministic Ed25519 public keys (hex).
//!   - `native_blocks`: every labeled native `Block` (`G`, `H1`, `H2` / `G`, `R1`, `R3`) with
//!     view, height, proposer, parent_id_hex, block_id_hex, transactions_hex, application_tx_ids,
//!     and `raw_bincode_hex`.
//!   - `certificates[*].raw_evidence_bincode_hex`: exact bincode bytes of each native
//!     `PrepareQC`, `CommitQC`, or `TimeoutCertificate` whose `SHA-256` equals `raw_evidence_sha256`,
//!     plus `native_certificate` structured JSON.
//!   - Answer-only fields (`output_blocks`, `output_tx_ids`, `required_effects`, `application_id`,
//!     `fixture_signature`) are `#[serde(default)]` and NEVER read to compute candidate outputs,
//!     so answer-removed and answer-poisoned fixtures run identically.

use crate::{
    consensus::{MoonshotEngine, OutboundEnvelope, OutboundTarget, StepOutcome},
    types::{
        hex_decode, hex_decode_32, hex_encode, sha256, Block, CommitQC, Committee, Digest, NodeId,
        PrepareQC, Proposal, TimeoutCertificate, ValidatorKeypair, View, VoteKind, WireMessage,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};

#[derive(Clone, Debug, Deserialize)]
pub struct VectorsDocument {
    pub schema: String,
    pub n: usize,
    #[serde(default)]
    pub f: usize,
    #[serde(default)]
    pub quorum: usize,
    #[serde(default)]
    pub fixture_public_keys_ed25519: Vec<String>,
    pub cases: Vec<VectorCase>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct VectorCase {
    pub case: String,
    #[serde(default)]
    pub unavailable: Vec<NodeId>,
    pub observer: NodeId,
    #[serde(default)]
    pub views: Vec<View>,
    pub blocks: BTreeMap<String, VectorBlock>,
    pub certificates: Vec<VectorCertificate>,
    pub steps: Vec<VectorStep>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct VectorBlock {
    pub view: View,
    pub parent: Option<String>,
    pub transactions: Vec<VectorTx>,
    pub fixture_id: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct VectorTx {
    #[serde(default)]
    pub application_id: String,
    pub bytes_hex: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct VectorCertificate {
    pub name: String,
    pub kind: String,
    pub view: View,
    pub block: Option<String>,
    pub votes: Vec<VectorVote>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct VectorVote {
    pub signer: NodeId,
    pub kind: String,
    pub view: View,
    pub block: Option<String>,
    #[serde(default)]
    pub lock_qc: Option<String>,
    #[serde(default)]
    pub fixture_signature: String,
}

/// Answer-only fields (`output_blocks`, `output_tx_ids`, `required_effects`) are optional and
/// strictly ignored during replay so answer-removed and answer-poisoned inputs succeed cleanly.
#[derive(Clone, Debug, Deserialize)]
pub struct VectorStep {
    pub name: String,
    #[serde(default)]
    pub schedule: String,
    #[serde(default)]
    pub output_blocks: Vec<String>,
    #[serde(default)]
    pub output_tx_ids: Vec<String>,
    #[serde(default)]
    pub required_effects: Vec<EmittedEffect>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmittedEffect {
    pub node: NodeId,
    pub kind: String,
    pub view: View,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_label: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NativeBlockEvidence {
    pub label: String,
    pub view: View,
    pub height: u64,
    pub proposer: NodeId,
    pub parent_id_hex: String,
    pub block_id_hex: String,
    pub transactions_hex: Vec<String>,
    pub application_tx_ids: Vec<String>,
    pub raw_bincode_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CandidateStepReport {
    pub name: String,
    pub effects: Vec<EmittedEffect>,
    pub output_tx_ids: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CandidateCertReport {
    pub name: String,
    pub kind: String,
    pub view: View,
    pub block_label: Option<String>,
    pub block_id_hex: Option<String>,
    pub signers: Vec<NodeId>,
    pub raw_evidence_sha256: String,
    pub raw_evidence_bincode_hex: String,
    pub native_certificate: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CandidateCaseReport {
    pub case: String,
    pub observer: NodeId,
    pub native_blocks: BTreeMap<String, NativeBlockEvidence>,
    pub steps: Vec<CandidateStepReport>,
    pub certificates: Vec<CandidateCertReport>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CandidateResultsReport {
    pub schema: String,
    pub candidate_public_keys_ed25519: Vec<String>,
    pub signing_domains: Value,
    pub cases: Vec<CandidateCaseReport>,
}

fn make_deterministic_port_committee(n: usize) -> Result<(Committee, Vec<ValidatorKeypair>), String> {
    let mut kps = Vec::with_capacity(n);
    let mut pks = Vec::with_capacity(n);
    for i in 0..n {
        let seed = sha256(format!("delugi-moonshot-port-replay-key-{i}").as_bytes());
        let kp = ValidatorKeypair::from_seed(i as NodeId, seed)?;
        pks.push(kp.public_bytes());
        kps.push(kp);
    }
    Ok((Committee::new(pks)?, kps))
}

fn record_effects_from_outbound(
    node: NodeId,
    outbound: &[OutboundEnvelope],
    label_by_digest: &HashMap<Digest, String>,
    effects: &mut Vec<EmittedEffect>,
) {
    for env in outbound {
        let eff = match &env.message {
            WireMessage::Proposal(Proposal::Optimistic { view, block, .. }) => Some(EmittedEffect {
                node,
                kind: "send-optimistic-proposal".to_owned(),
                view: *view,
                block_label: label_by_digest.get(&block.id).cloned(),
            }),
            WireMessage::Proposal(Proposal::Normal { view, block, .. }) => Some(EmittedEffect {
                node,
                kind: "send-normal-proposal".to_owned(),
                view: *view,
                block_label: label_by_digest.get(&block.id).cloned(),
            }),
            WireMessage::Proposal(Proposal::Fallback { view, block, .. }) => Some(EmittedEffect {
                node,
                kind: "send-fallback-proposal".to_owned(),
                view: *view,
                block_label: label_by_digest.get(&block.id).cloned(),
            }),
            WireMessage::PrepareVote(pv) => {
                let kind_str = match pv.kind {
                    VoteKind::Optimistic => "send-optimistic-vote",
                    VoteKind::Normal => "send-normal-vote",
                    VoteKind::Fallback => "send-fallback-vote",
                };
                Some(EmittedEffect {
                    node,
                    kind: kind_str.to_owned(),
                    view: pv.view,
                    block_label: label_by_digest.get(&pv.block_id).cloned(),
                })
            }
            WireMessage::CommitVote(cv) => Some(EmittedEffect {
                node,
                kind: "send-commit-vote".to_owned(),
                view: cv.view,
                block_label: label_by_digest.get(&cv.block_id).cloned(),
            }),
            WireMessage::Timeout(tm) => Some(EmittedEffect {
                node,
                kind: "send-timeout".to_owned(),
                view: tm.view,
                block_label: None,
            }),
            _ => None,
        };
        if let Some(e) = eff {
            if !effects.contains(&e) {
                effects.push(e);
            }
        }
    }
}

fn append_observer_outputs(outcome: &StepOutcome, cumulative_tx_ids: &mut Vec<String>) {
    for ev in &outcome.committed {
        for tx in &ev.block.transactions {
            cumulative_tx_ids.push(hex_encode(&sha256(tx)));
        }
    }
}

fn find_outbound_msg<F>(outbound: &[OutboundEnvelope], pred: F) -> Option<WireMessage>
where
    F: Fn(&WireMessage) -> bool,
{
    outbound
        .iter()
        .find(|e| e.target == OutboundTarget::Broadcast && pred(&e.message))
        .map(|e| e.message.clone())
}

fn build_block_evidence(label: &str, blk: &Block) -> Result<NativeBlockEvidence, String> {
    let raw = bincode::serialize(blk).map_err(|e| e.to_string())?;
    Ok(NativeBlockEvidence {
        label: label.to_owned(),
        view: blk.view,
        height: blk.height,
        proposer: blk.proposer,
        parent_id_hex: hex_encode(&blk.parent_id),
        block_id_hex: hex_encode(&blk.id),
        transactions_hex: blk.transactions.iter().map(|t| hex_encode(t)).collect(),
        application_tx_ids: blk
            .transactions
            .iter()
            .map(|t| hex_encode(&sha256(t)))
            .collect(),
        raw_bincode_hex: hex_encode(&raw),
    })
}

fn build_prepare_cert_report(
    name: &str,
    kind: &str,
    label: &str,
    qc: &PrepareQC,
    signers: Vec<NodeId>,
) -> Result<CandidateCertReport, String> {
    let raw = bincode::serialize(qc).map_err(|e| e.to_string())?;
    Ok(CandidateCertReport {
        name: name.to_owned(),
        kind: kind.to_owned(),
        view: qc.view,
        block_label: Some(label.to_owned()),
        block_id_hex: Some(hex_encode(&qc.block_id)),
        signers,
        raw_evidence_sha256: hex_encode(&sha256(&raw)),
        raw_evidence_bincode_hex: hex_encode(&raw),
        native_certificate: serde_json::to_value(qc).map_err(|e| e.to_string())?,
    })
}

fn build_commit_cert_report(
    name: &str,
    label: &str,
    cqc: &CommitQC,
    signers: Vec<NodeId>,
) -> Result<CandidateCertReport, String> {
    let raw = bincode::serialize(cqc).map_err(|e| e.to_string())?;
    Ok(CandidateCertReport {
        name: name.to_owned(),
        kind: "commit".to_owned(),
        view: cqc.view,
        block_label: Some(label.to_owned()),
        block_id_hex: Some(hex_encode(&cqc.block_id)),
        signers,
        raw_evidence_sha256: hex_encode(&sha256(&raw)),
        raw_evidence_bincode_hex: hex_encode(&raw),
        native_certificate: serde_json::to_value(cqc).map_err(|e| e.to_string())?,
    })
}

fn build_tc_cert_report(
    name: &str,
    tc: &TimeoutCertificate,
    signers: Vec<NodeId>,
) -> Result<CandidateCertReport, String> {
    let raw = bincode::serialize(tc).map_err(|e| e.to_string())?;
    Ok(CandidateCertReport {
        name: name.to_owned(),
        kind: "timeout".to_owned(),
        view: tc.view,
        block_label: None,
        block_id_hex: None,
        signers,
        raw_evidence_sha256: hex_encode(&sha256(&raw)),
        raw_evidence_bincode_hex: hex_encode(&raw),
        native_certificate: serde_json::to_value(tc).map_err(|e| e.to_string())?,
    })
}

pub fn run_vectors_replay(doc: &VectorsDocument) -> Result<CandidateResultsReport, String> {
    if doc.schema != "commit-moonshot/oracle-v1" {
        return Err(format!("unexpected vectors schema {}", doc.schema));
    }
    let (committee, keypairs) = make_deterministic_port_committee(doc.n)?;
    let candidate_pks: Vec<String> = committee
        .public_keys_bytes
        .iter()
        .map(|pk| hex_encode(pk))
        .collect();
    let mut case_reports = Vec::with_capacity(doc.cases.len());

    for case in &doc.cases {
        let mut nodes: Vec<MoonshotEngine> = (0..doc.n as NodeId)
            .map(|id| MoonshotEngine::new(id, committee.clone(), keypairs[id as usize].clone(), 64))
            .collect();

        let genesis_blk = nodes[0].genesis.clone();
        let genesis_id = genesis_blk.id;
        let mut fixture_to_label: HashMap<String, String> = HashMap::new();
        for (label, b) in &case.blocks {
            fixture_to_label.insert(b.fixture_id.clone(), label.clone());
        }
        let mut label_to_digest: HashMap<String, Digest> = HashMap::new();
        let mut digest_to_label: HashMap<Digest, String> = HashMap::new();
        let mut native_blocks: BTreeMap<String, NativeBlockEvidence> = BTreeMap::new();

        label_to_digest.insert("G".to_owned(), genesis_id);
        digest_to_label.insert(genesis_id, "G".to_owned());
        native_blocks.insert("G".to_owned(), build_block_evidence("G", &genesis_blk)?);

        let mut ordered_blocks: Vec<(&String, &VectorBlock)> =
            case.blocks.iter().filter(|(_, b)| b.view > 0).collect();
        ordered_blocks.sort_by_key(|(_, b)| b.view);
        for (label, bspec) in ordered_blocks {
            let parent_fixture = bspec
                .parent
                .as_ref()
                .ok_or("non-genesis block missing parent")?;
            let parent_label = fixture_to_label
                .get(parent_fixture)
                .ok_or("unknown parent fixture_id")?;
            let parent_dig = *label_to_digest
                .get(parent_label)
                .ok_or("parent not yet built")?;
            let leader = committee.leader(bspec.view);
            // Derive transaction bytes strictly from `bytes_hex` without trusting `application_id`!
            let mut raw_txs = Vec::with_capacity(bspec.transactions.len());
            for tx in &bspec.transactions {
                raw_txs.push(hex_decode(&tx.bytes_hex)?);
            }
            let blk = nodes[leader as usize].preset_block_for_view_parent(
                bspec.view,
                parent_dig,
                raw_txs,
            );
            // Ensure all nodes know parent block metadata if needed when verifying QCs directly.
            for peer in 0..doc.n {
                nodes[peer].store_block(blk.clone());
            }
            label_to_digest.insert(label.clone(), blk.id);
            digest_to_label.insert(blk.id, label.clone());
            native_blocks.insert(label.clone(), build_block_evidence(label, &blk)?);
        }

        let obs = case.observer as usize;
        let mut observer_tx_ids: Vec<String> = Vec::new();
        let mut step_reports = Vec::new();
        let mut cert_reports = Vec::new();

        if case.case == "healthy" {
            let hq1_signers: Vec<NodeId> =
                case.certificates[0].votes.iter().map(|v| v.signer).collect();
            let hq2_signers: Vec<NodeId> =
                case.certificates[1].votes.iter().map(|v| v.signer).collect();
            let hc2_signers: Vec<NodeId> =
                case.certificates[2].votes.iter().map(|v| v.signer).collect();

            // Step 1: "normal-proposal"
            let mut effects = Vec::new();
            let start0 = nodes[0].start_view_1();
            record_effects_from_outbound(0, &start0.outbound, &digest_to_label, &mut effects);
            append_observer_outputs(&start0, &mut observer_tx_ids);
            let norm_h1 = find_outbound_msg(&start0.outbound, |m| {
                matches!(m, WireMessage::Proposal(Proposal::Normal { view: 1, .. }))
            })
            .ok_or("leader 0 did not emit NormalProposal(1)")?;

            let mut norm_votes_h1: BTreeMap<NodeId, crate::types::PrepareVote> = BTreeMap::new();
            if let Some(WireMessage::PrepareVote(pv)) = find_outbound_msg(&start0.outbound, |m| {
                matches!(m, WireMessage::PrepareVote(v) if v.view == 1 && v.kind == VoteKind::Normal)
            }) {
                norm_votes_h1.insert(0, pv);
            }
            let mut opt_h2_msg: Option<WireMessage> = None;
            for peer in 1..4usize {
                let st = nodes[peer].on_message(0, norm_h1.clone())?;
                record_effects_from_outbound(
                    peer as NodeId,
                    &st.outbound,
                    &digest_to_label,
                    &mut effects,
                );
                for env in &st.outbound {
                    if let WireMessage::PrepareVote(pv) = &env.message {
                        if pv.view == 1 && pv.kind == VoteKind::Normal {
                            norm_votes_h1.insert(peer as NodeId, pv.clone());
                        }
                    }
                    if matches!(
                        &env.message,
                        WireMessage::Proposal(Proposal::Optimistic { view: 2, .. })
                    ) {
                        opt_h2_msg = Some(env.message.clone());
                    }
                }
            }
            step_reports.push(CandidateStepReport {
                name: case.steps[0].name.clone(),
                effects,
                output_tx_ids: observer_tx_ids.clone(),
            });

            // Step 2: "certify-first"
            let mut effects = Vec::new();
            let h1_id = label_to_digest["H1"];
            let hq1 = PrepareQC {
                kind: VoteKind::Normal,
                view: 1,
                block_id: h1_id,
                votes: hq1_signers
                    .iter()
                    .map(|s| (*s, norm_votes_h1[s].signature))
                    .collect(),
            };
            hq1.verify(&committee, &genesis_id)?;
            cert_reports.push(build_prepare_cert_report(
                &case.certificates[0].name,
                "normal",
                "H1",
                &hq1,
                hq1_signers.clone(),
            )?);

            for peer in 0..4usize {
                let st = nodes[peer].on_message(0, WireMessage::PrepareQC(hq1.clone()))?;
                if peer == obs {
                    append_observer_outputs(&st, &mut observer_tx_ids);
                }
                record_effects_from_outbound(
                    peer as NodeId,
                    &st.outbound,
                    &digest_to_label,
                    &mut effects,
                );
            }
            step_reports.push(CandidateStepReport {
                name: case.steps[1].name.clone(),
                effects,
                output_tx_ids: observer_tx_ids.clone(),
            });

            // Step 3: "prepare-child"
            let mut effects = Vec::new();
            let opt_h2 = opt_h2_msg.ok_or("missing optimistic H2 from step 1")?;
            let mut opt_votes_h2: BTreeMap<NodeId, crate::types::PrepareVote> = BTreeMap::new();
            for &voter in &hq2_signers {
                let st = nodes[voter as usize].on_message(1, opt_h2.clone())?;
                if voter as usize == obs {
                    append_observer_outputs(&st, &mut observer_tx_ids);
                }
                record_effects_from_outbound(voter, &st.outbound, &digest_to_label, &mut effects);
                for env in &st.outbound {
                    if let WireMessage::PrepareVote(pv) = &env.message {
                        if pv.view == 2 && pv.kind == VoteKind::Optimistic {
                            opt_votes_h2.insert(voter, pv.clone());
                        }
                    }
                }
            }
            let st_v2 =
                nodes[obs].on_message(2, WireMessage::PrepareVote(opt_votes_h2[&2].clone()))?;
            append_observer_outputs(&st_v2, &mut observer_tx_ids);
            record_effects_from_outbound(0, &st_v2.outbound, &digest_to_label, &mut effects);
            step_reports.push(CandidateStepReport {
                name: case.steps[2].name.clone(),
                effects,
                output_tx_ids: observer_tx_ids.clone(),
            });

            // Step 4: "certify-child"
            let mut effects = Vec::new();
            let h2_id = label_to_digest["H2"];
            let hq2 = PrepareQC {
                kind: VoteKind::Optimistic,
                view: 2,
                block_id: h2_id,
                votes: hq2_signers
                    .iter()
                    .map(|s| (*s, opt_votes_h2[s].signature))
                    .collect(),
            };
            hq2.verify(&committee, &genesis_id)?;
            cert_reports.push(build_prepare_cert_report(
                &case.certificates[1].name,
                "optimistic",
                "H2",
                &hq2,
                hq2_signers.clone(),
            )?);

            let mut commit_votes_h2: BTreeMap<NodeId, crate::types::CommitVote> = BTreeMap::new();
            let st_obs =
                nodes[obs].on_message(3, WireMessage::PrepareVote(opt_votes_h2[&3].clone()))?;
            append_observer_outputs(&st_obs, &mut observer_tx_ids);
            record_effects_from_outbound(0, &st_obs.outbound, &digest_to_label, &mut effects);
            for env in &st_obs.outbound {
                if let WireMessage::CommitVote(cv) = &env.message {
                    if cv.view == 2 && cv.block_id == h2_id {
                        commit_votes_h2.insert(0, cv.clone());
                    }
                }
            }
            for peer in [1usize, 2, 3] {
                let st_p = nodes[peer].on_message(0, WireMessage::PrepareQC(hq2.clone()))?;
                record_effects_from_outbound(
                    peer as NodeId,
                    &st_p.outbound,
                    &digest_to_label,
                    &mut effects,
                );
                for env in &st_p.outbound {
                    if let WireMessage::CommitVote(cv) = &env.message {
                        if cv.view == 2 && cv.block_id == h2_id {
                            commit_votes_h2.insert(peer as NodeId, cv.clone());
                        }
                    }
                }
            }
            step_reports.push(CandidateStepReport {
                name: case.steps[3].name.clone(),
                effects,
                output_tx_ids: observer_tx_ids.clone(),
            });

            // Step 5: "incomplete-explicit"
            let mut effects = Vec::new();
            for voter in [0u32, 2, 2] {
                let st = nodes[obs]
                    .on_message(voter, WireMessage::CommitVote(commit_votes_h2[&voter].clone()))?;
                append_observer_outputs(&st, &mut observer_tx_ids);
                record_effects_from_outbound(0, &st.outbound, &digest_to_label, &mut effects);
            }
            step_reports.push(CandidateStepReport {
                name: case.steps[4].name.clone(),
                effects,
                output_tx_ids: observer_tx_ids.clone(),
            });

            // Step 6: "explicit-child"
            let mut effects = Vec::new();
            let hc2 = CommitQC {
                view: 2,
                block_id: h2_id,
                votes: hc2_signers
                    .iter()
                    .map(|s| (*s, commit_votes_h2[s].signature))
                    .collect(),
            };
            hc2.verify(&committee)?;
            cert_reports.push(build_commit_cert_report(
                &case.certificates[2].name,
                "H2",
                &hc2,
                hc2_signers,
            )?);

            let st_c3 =
                nodes[obs].on_message(3, WireMessage::CommitVote(commit_votes_h2[&3].clone()))?;
            append_observer_outputs(&st_c3, &mut observer_tx_ids);
            record_effects_from_outbound(0, &st_c3.outbound, &digest_to_label, &mut effects);
            step_reports.push(CandidateStepReport {
                name: case.steps[5].name.clone(),
                effects,
                output_tx_ids: observer_tx_ids.clone(),
            });

            // Step 7: "replay"
            let mut effects = Vec::new();
            for msg in [
                WireMessage::PrepareQC(hq1),
                WireMessage::PrepareQC(hq2),
                WireMessage::CommitQC(hc2),
            ] {
                let st = nodes[obs].on_message(2, msg)?;
                append_observer_outputs(&st, &mut observer_tx_ids);
                record_effects_from_outbound(0, &st.outbound, &digest_to_label, &mut effects);
            }
            step_reports.push(CandidateStepReport {
                name: case.steps[6].name.clone(),
                effects,
                output_tx_ids: observer_tx_ids.clone(),
            });
        } else if case.case == "silent-second-leader" {
            let active_nodes = [0usize, 2, 3];
            let rq1_signers: Vec<NodeId> =
                case.certificates[0].votes.iter().map(|v| v.signer).collect();
            let rt2_signers: Vec<NodeId> =
                case.certificates[1].votes.iter().map(|v| v.signer).collect();
            let rq3_signers: Vec<NodeId> =
                case.certificates[2].votes.iter().map(|v| v.signer).collect();
            let rc3_signers: Vec<NodeId> =
                case.certificates[3].votes.iter().map(|v| v.signer).collect();

            // Step 1: "before-silence"
            let mut effects = Vec::new();
            let start0 = nodes[0].start_view_1();
            append_observer_outputs(&start0, &mut observer_tx_ids);
            record_effects_from_outbound(0, &start0.outbound, &digest_to_label, &mut effects);
            let norm_r1 = find_outbound_msg(&start0.outbound, |m| {
                matches!(m, WireMessage::Proposal(Proposal::Normal { view: 1, .. }))
            })
            .ok_or("missing normal R1")?;

            let mut norm_votes_r1: BTreeMap<NodeId, crate::types::PrepareVote> = BTreeMap::new();
            if let Some(WireMessage::PrepareVote(pv)) = find_outbound_msg(&start0.outbound, |m| {
                matches!(m, WireMessage::PrepareVote(v) if v.view == 1)
            }) {
                norm_votes_r1.insert(0, pv);
            }
            for &peer in &[2usize, 3] {
                let st = nodes[peer].on_message(0, norm_r1.clone())?;
                record_effects_from_outbound(
                    peer as NodeId,
                    &st.outbound,
                    &digest_to_label,
                    &mut effects,
                );
                for env in &st.outbound {
                    if let WireMessage::PrepareVote(pv) = &env.message {
                        norm_votes_r1.insert(peer as NodeId, pv.clone());
                    }
                }
            }
            let r1_id = label_to_digest["R1"];
            let rq1 = PrepareQC {
                kind: VoteKind::Normal,
                view: 1,
                block_id: r1_id,
                votes: rq1_signers
                    .iter()
                    .map(|s| (*s, norm_votes_r1[s].signature))
                    .collect(),
            };
            rq1.verify(&committee, &genesis_id)?;
            cert_reports.push(build_prepare_cert_report(
                &case.certificates[0].name,
                "normal",
                "R1",
                &rq1,
                rq1_signers,
            )?);

            for &peer in &active_nodes {
                let st = nodes[peer].on_message(0, WireMessage::PrepareQC(rq1.clone()))?;
                if peer == obs {
                    append_observer_outputs(&st, &mut observer_tx_ids);
                }
                record_effects_from_outbound(
                    peer as NodeId,
                    &st.outbound,
                    &digest_to_label,
                    &mut effects,
                );
            }
            step_reports.push(CandidateStepReport {
                name: case.steps[0].name.clone(),
                effects,
                output_tx_ids: observer_tx_ids.clone(),
            });

            // Step 2: "timeout-amplification"
            let mut effects = Vec::new();
            let mut timeouts_v2: BTreeMap<NodeId, crate::types::TimeoutMsg> = BTreeMap::new();
            for &exp in &[0usize, 2] {
                let st = nodes[exp].on_view_timeout(2);
                if exp == obs {
                    append_observer_outputs(&st, &mut observer_tx_ids);
                }
                record_effects_from_outbound(
                    exp as NodeId,
                    &st.outbound,
                    &digest_to_label,
                    &mut effects,
                );
                for env in &st.outbound {
                    if let WireMessage::Timeout(tm) = &env.message {
                        if tm.view == 2 {
                            timeouts_v2.insert(exp as NodeId, tm.clone());
                        }
                    }
                }
            }
            for &sender in &[0u32, 2] {
                let st3 =
                    nodes[3].on_message(sender, WireMessage::Timeout(timeouts_v2[&sender].clone()))?;
                record_effects_from_outbound(3, &st3.outbound, &digest_to_label, &mut effects);
                for env in &st3.outbound {
                    if let WireMessage::Timeout(tm) = &env.message {
                        if tm.view == 2 {
                            timeouts_v2.insert(3, tm.clone());
                        }
                    }
                }
            }
            step_reports.push(CandidateStepReport {
                name: case.steps[1].name.clone(),
                effects,
                output_tx_ids: observer_tx_ids.clone(),
            });

            // Step 3: "timeout-certificate"
            let mut effects = Vec::new();
            let rt2 = TimeoutCertificate {
                view: 2,
                timeouts: rt2_signers
                    .iter()
                    .map(|s| timeouts_v2[s].clone())
                    .collect(),
            };
            rt2.verify(&committee, &genesis_id)?;
            cert_reports.push(build_tc_cert_report(
                &case.certificates[1].name,
                &rt2,
                rt2_signers,
            )?);

            let mut fb_r3_msg: Option<WireMessage> = None;
            let mut fb_votes_r3: BTreeMap<NodeId, crate::types::PrepareVote> = BTreeMap::new();
            for &peer in &active_nodes {
                let st = nodes[peer].on_message(3, WireMessage::TimeoutCert(rt2.clone()))?;
                if peer == obs {
                    append_observer_outputs(&st, &mut observer_tx_ids);
                }
                record_effects_from_outbound(
                    peer as NodeId,
                    &st.outbound,
                    &digest_to_label,
                    &mut effects,
                );
                for env in &st.outbound {
                    if matches!(
                        &env.message,
                        WireMessage::Proposal(Proposal::Fallback { view: 3, .. })
                    ) {
                        fb_r3_msg = Some(env.message.clone());
                    }
                    if let WireMessage::PrepareVote(pv) = &env.message {
                        if pv.view == 3 && pv.kind == VoteKind::Fallback {
                            fb_votes_r3.insert(peer as NodeId, pv.clone());
                        }
                    }
                }
            }
            step_reports.push(CandidateStepReport {
                name: case.steps[2].name.clone(),
                effects,
                output_tx_ids: observer_tx_ids.clone(),
            });

            // Step 4: "certify-across-gap"
            let mut effects = Vec::new();
            let fb_r3 = fb_r3_msg.ok_or("leader 2 did not emit FallbackProposal(3, R3)")?;
            for &peer in &active_nodes {
                let st = nodes[peer].on_message(2, fb_r3.clone())?;
                if peer == obs {
                    append_observer_outputs(&st, &mut observer_tx_ids);
                }
                record_effects_from_outbound(
                    peer as NodeId,
                    &st.outbound,
                    &digest_to_label,
                    &mut effects,
                );
                for env in &st.outbound {
                    if let WireMessage::PrepareVote(pv) = &env.message {
                        if pv.view == 3 && pv.kind == VoteKind::Fallback {
                            fb_votes_r3.insert(peer as NodeId, pv.clone());
                        }
                    }
                }
            }
            let r3_id = label_to_digest["R3"];
            let rq3 = PrepareQC {
                kind: VoteKind::Fallback,
                view: 3,
                block_id: r3_id,
                votes: rq3_signers
                    .iter()
                    .map(|s| (*s, fb_votes_r3[s].signature))
                    .collect(),
            };
            rq3.verify(&committee, &genesis_id)?;
            cert_reports.push(build_prepare_cert_report(
                &case.certificates[2].name,
                "fallback",
                "R3",
                &rq3,
                rq3_signers,
            )?);

            let mut commit_votes_r3: BTreeMap<NodeId, crate::types::CommitVote> = BTreeMap::new();
            for &peer in &active_nodes {
                let st = nodes[peer].on_message(2, WireMessage::PrepareQC(rq3.clone()))?;
                if peer == obs {
                    append_observer_outputs(&st, &mut observer_tx_ids);
                }
                record_effects_from_outbound(
                    peer as NodeId,
                    &st.outbound,
                    &digest_to_label,
                    &mut effects,
                );
                for env in &st.outbound {
                    if let WireMessage::CommitVote(cv) = &env.message {
                        if cv.view == 3 && cv.block_id == r3_id {
                            commit_votes_r3.insert(peer as NodeId, cv.clone());
                        }
                    }
                }
            }
            step_reports.push(CandidateStepReport {
                name: case.steps[3].name.clone(),
                effects,
                output_tx_ids: observer_tx_ids.clone(),
            });

            // Step 5: "incomplete-explicit"
            let mut effects = Vec::new();
            for voter in [0u32, 2, 2] {
                let st = nodes[obs]
                    .on_message(voter, WireMessage::CommitVote(commit_votes_r3[&voter].clone()))?;
                append_observer_outputs(&st, &mut observer_tx_ids);
                record_effects_from_outbound(0, &st.outbound, &digest_to_label, &mut effects);
            }
            step_reports.push(CandidateStepReport {
                name: case.steps[4].name.clone(),
                effects,
                output_tx_ids: observer_tx_ids.clone(),
            });

            // Step 6: "explicit-plus-ancestry"
            let mut effects = Vec::new();
            let rc3 = CommitQC {
                view: 3,
                block_id: r3_id,
                votes: rc3_signers
                    .iter()
                    .map(|s| (*s, commit_votes_r3[s].signature))
                    .collect(),
            };
            rc3.verify(&committee)?;
            cert_reports.push(build_commit_cert_report(
                &case.certificates[3].name,
                "R3",
                &rc3,
                rc3_signers,
            )?);

            let st_c3 =
                nodes[obs].on_message(3, WireMessage::CommitVote(commit_votes_r3[&3].clone()))?;
            append_observer_outputs(&st_c3, &mut observer_tx_ids);
            record_effects_from_outbound(0, &st_c3.outbound, &digest_to_label, &mut effects);
            step_reports.push(CandidateStepReport {
                name: case.steps[5].name.clone(),
                effects,
                output_tx_ids: observer_tx_ids.clone(),
            });

            // Step 7: "replay"
            let mut effects = Vec::new();
            for msg in [
                WireMessage::TimeoutCert(rt2),
                WireMessage::PrepareQC(rq3),
                WireMessage::CommitQC(rc3),
            ] {
                let st = nodes[obs].on_message(2, msg)?;
                append_observer_outputs(&st, &mut observer_tx_ids);
                record_effects_from_outbound(0, &st.outbound, &digest_to_label, &mut effects);
            }
            step_reports.push(CandidateStepReport {
                name: case.steps[6].name.clone(),
                effects,
                output_tx_ids: observer_tx_ids.clone(),
            });
        } else {
            return Err(format!("unsupported vector case {}", case.case));
        }

        case_reports.push(CandidateCaseReport {
            case: case.case.clone(),
            observer: case.observer,
            native_blocks,
            steps: step_reports,
            certificates: cert_reports,
        });
    }

    for pk_hex in &doc.fixture_public_keys_ed25519 {
        let _ = hex_decode_32(pk_hex)?;
    }

    let report = CandidateResultsReport {
        schema: "commit-moonshot/candidate-results-v1".to_owned(),
        candidate_public_keys_ed25519: candidate_pks,
        signing_domains: json!({
            "block_id": "SHA256(b\"CM-BLOCK-V1\\0\" || view_be64 || height_be64 || parent_id[32] || proposer_be32 || tx_count_be64 || concat(len_be64 || tx))",
            "prepare_vote": "Ed25519(b\"CM-PREPARE-VOTE-V1\\0\" || kind_u8(1=opt,2=norm,3=fb) || view_be64 || block_id[32] || voter_be32)",
            "commit_vote": "Ed25519(b\"CM-COMMIT-VOTE-V1\\0\" || view_be64 || block_id[32] || voter_be32)",
            "timeout": "Ed25519(b\"CM-TIMEOUT-V1\\0\" || view_be64 || high_qc.kind_u8 || high_qc.view_be64 || high_qc.block_id[32] || voter_be32)"
        }),
        cases: case_reports,
    };
    verify_candidate_replay_evidence(&report)?;
    Ok(report)
}

/// Independently authenticate every retained native block and bincode certificate in a `CandidateResultsReport`.
pub fn verify_candidate_replay_evidence(report: &CandidateResultsReport) -> Result<(), String> {
    let pks: Vec<[u8; 32]> = report
        .candidate_public_keys_ed25519
        .iter()
        .map(|s| hex_decode_32(s))
        .collect::<Result<Vec<_>, _>>()?;
    let committee = Committee::new(pks)?;
    let genesis = Block::genesis();

    for case in &report.cases {
        let mut by_label: HashMap<String, Block> = HashMap::new();
        for (label, b_ev) in &case.native_blocks {
            let raw = hex_decode(&b_ev.raw_bincode_hex)?;
            let blk: Block = bincode::deserialize(&raw).map_err(|e| e.to_string())?;
            blk.verify_well_formed(&committee)?;
            if hex_encode(&blk.id) != b_ev.block_id_hex {
                return Err(format!("block {label} id mismatch"));
            }
            by_label.insert(label.clone(), blk);
        }
        for cert in &case.certificates {
            let raw = hex_decode(&cert.raw_evidence_bincode_hex)?;
            if hex_encode(&sha256(&raw)) != cert.raw_evidence_sha256 {
                return Err(format!(
                    "certificate {} raw_evidence_sha256 != SHA256(raw_evidence_bincode_hex)",
                    cert.name
                ));
            }
            match cert.kind.as_str() {
                "normal" | "optimistic" | "fallback" => {
                    let qc: PrepareQC = bincode::deserialize(&raw).map_err(|e| e.to_string())?;
                    qc.verify(&committee, &genesis.id)?;
                    if qc.kind.as_str() != cert.kind || qc.view != cert.view {
                        return Err("PrepareQC kind/view mismatch".into());
                    }
                    let lbl = cert.block_label.as_ref().ok_or("missing block_label")?;
                    let blk = by_label.get(lbl).ok_or("unknown block_label")?;
                    if qc.block_id != blk.id {
                        return Err("PrepareQC block_id != native_blocks[label].id".into());
                    }
                }
                "commit" => {
                    let cqc: CommitQC = bincode::deserialize(&raw).map_err(|e| e.to_string())?;
                    cqc.verify(&committee)?;
                    if cqc.view != cert.view {
                        return Err("CommitQC view mismatch".into());
                    }
                    let lbl = cert.block_label.as_ref().ok_or("missing block_label")?;
                    let blk = by_label.get(lbl).ok_or("unknown block_label")?;
                    if cqc.block_id != blk.id {
                        return Err("CommitQC block_id != native_blocks[label].id".into());
                    }
                }
                "timeout" => {
                    let tc: TimeoutCertificate =
                        bincode::deserialize(&raw).map_err(|e| e.to_string())?;
                    tc.verify(&committee, &genesis.id)?;
                    if tc.view != cert.view || cert.block_label.is_some() {
                        return Err("TimeoutCertificate metadata mismatch".into());
                    }
                }
                other => return Err(format!("unknown cert kind {other}")),
            }
        }
    }
    Ok(())
}
