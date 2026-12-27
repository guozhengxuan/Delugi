//! Comprehensive unit, local-state rule probe (`rule-probes.json`), live 4-node healthy &
//! silent-first-leader (`L(1) = 0` omitted) cluster, ancestor-block repair, and negative-control
//! test suite for `delugi-moonshot` (DSN 2024 Commit Moonshot).

use core_api::ProtocolFactory;
use delugi_moonshot::{
    consensus::{CommitProof, MoonshotEngine, ProposalBudget, StepOutcome},
    process::{
        keygen, monotonic_us, run, run_in_memory_cluster, verify_workload_archive,
        verify_workload_ledger, ArchiveVerifyIndex, ArmFile, CommittedEvidenceRecord,
        FinalReceiptBody, IngressRow, MoonshotConfig, MoonshotNodeEntry, OutputRow,
        ProofClassCounts, RetainedEvidenceArchive, SignedFinalReceipt,
    },
    provenance::MoonshotProvenance,
    transport::{MoonshotChannel, MoonshotWireAuth},
    types::{
        hex_decode_32, hex_encode, sha256, Block, CommitVote, Committee, NodeId, PrepareQC,
        PrepareVote, Proposal, TimeoutCertificate, TimeoutMsg, ValidatorKeypair, VoteKind,
        WireMessage,
    },
    MoonshotAliasFactory, MoonshotFactory,
};
use shared_network::{Transport, TransportConfig, TransportSettings};
use std::{
    fs,
    net::{SocketAddr, TcpListener},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "delugi-moonshot-test-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn test_committee(n: usize) -> (Committee, Vec<ValidatorKeypair>) {
    let mut kps = Vec::with_capacity(n);
    let mut pks = Vec::with_capacity(n);
    for i in 0..n {
        let seed = sha256(format!("moonshot-suite-key-{i}").as_bytes());
        let kp = ValidatorKeypair::from_seed(i as NodeId, seed).unwrap();
        pks.push(kp.public_bytes());
        kps.push(kp);
    }
    (Committee::new(pks).unwrap(), kps)
}

fn make_qc(
    kind: VoteKind,
    view: u64,
    block_id: [u8; 32],
    signers: &[NodeId],
    kps: &[ValidatorKeypair],
) -> PrepareQC {
    let votes = signers
        .iter()
        .map(|&s| {
            let pv = PrepareVote::new_signed(kind, view, block_id, &kps[s as usize]);
            (s, pv.signature)
        })
        .collect();
    PrepareQC {
        kind,
        view,
        block_id,
        votes,
    }
}

fn proposed_block(step: StepOutcome) -> Block {
    step.outbound
        .into_iter()
        .find_map(|e| match e.message {
            WireMessage::Proposal(p) => Some(p.block().clone()),
            _ => None,
        })
        .expect("leader should send a proposal")
}

#[test]
fn serialized_limit_uses_real_entry_lengths_and_preserves_fifo() {
    let (committee, keys) = test_committee(4);
    let budget = ProposalBudget::SerializedBytes(20);
    let mut node = MoonshotEngine::with_budget(0, committee, keys[0].clone(), budget);
    assert!(!node.enqueue_transaction(vec![0; 13])); // 21 bytes, even alone
    assert!(node.enqueue_transaction(vec![1; 2]));   // costs 10
    assert!(node.enqueue_transaction(vec![2; 3]));   // costs 11
    assert!(node.enqueue_transaction(vec![3; 1]));   // costs 9
    let first = proposed_block(node.start_view_1());
    // The smaller third item could fit but cannot overtake the second.
    assert_eq!(first.transactions, [vec![1; 2]]);
    let fourth = Block::new(4, 2, first.id, 3, vec![]);
    node.store_block(fourth.clone());
    let qc = make_qc(VoteKind::Normal, 4, fourth.id, &[1, 2, 3], &keys);
    let fifth = proposed_block(node.on_message(3, WireMessage::PrepareQC(qc)).unwrap());
    assert_eq!(fifth.transactions, [vec![2; 3], vec![3; 1]]);
    let bytes = bincode::serialize(&fifth.transactions).unwrap().len();
    assert_eq!(bytes - 8, 20); // outer vector count is part of the header
    assert!(budget.fits(&fifth.transactions));
    assert!(!ProposalBudget::SerializedBytes(19).fits(&fifth.transactions));
}

#[test]
fn fallback_requires_an_earlier_lock_even_with_valid_signatures() {
    let (committee, keys) = test_committee(4);
    let genesis = Block::genesis().id;
    let parent = Block::new(1, 1, genesis, 0, vec![]);
    let qc = make_qc(VoteKind::Normal, 1, parent.id, &[0, 1, 2], &keys);
    let tc = TimeoutCertificate {
        view: 2,
        timeouts: keys.iter().map(|k| TimeoutMsg::new_signed(2, qc.clone(), k)).collect(),
    };
    let block = Block::new(3, 2, parent.id, 2, vec![]);
    for view in [3, 4] {
        let late = make_qc(VoteKind::Normal, view, parent.id, &[0, 1, 2], &keys);
        let p = Proposal::new_fallback(3, block.clone(), late, tc.clone(), &keys[2]);
        assert!(p.verify(&committee, &genesis).unwrap_err().contains("precede"));
    }
}

#[test]
fn full_fallback_certificates_fit_the_reserved_wire_envelope() {
    for (n, reserve) in [(4, 2316), (50, 200852)] {
        let (committee, keys) = test_committee(n);
        let voters: Vec<_> = (0..n as NodeId).collect();
        let parent = Block::new(1, 1, Block::genesis().id, 0, vec![]);
        let qc = make_qc(VoteKind::Normal, 1, parent.id, &voters, &keys);
        let tc = TimeoutCertificate {
            view: 2,
            timeouts: keys.iter().map(|k| TimeoutMsg::new_signed(2, qc.clone(), k)).collect(),
        };
        let block = Block::new(3, 2, parent.id, 2, vec![vec![7; 77]]);
        let fallback = Proposal::new_fallback(3, block, qc, tc, &keys[2]);
        fallback.verify(&committee, &Block::genesis().id).unwrap();
        let wire = bincode::serialize(&WireMessage::Proposal(fallback)).unwrap();
        assert_eq!(wire.len(), reserve + 85);
        let mut cfg: MoonshotConfig = serde_json::from_value(serde_json::json!({
            "nodes": voters.iter().map(|id| serde_json::json!({
                "id": id, "address": "127.0.0.1:8000", "public_key": "",
                "key_path": "", "ingress_path": "", "observer_dir": ""
            })).collect::<Vec<_>>(),
            "run_id": "budget", "arm_path": "arm.json", "active": voters, "useful_bytes": 25
        })).unwrap();
        assert_eq!(cfg.proposal_budget().unwrap(), ProposalBudget::SerializedBytes(1024 * 1024));
        cfg.max_block_bytes = Some(84);
        assert!(cfg.proposal_budget().is_err());
        cfg.max_block_bytes = Some(cfg.max_wire_bytes - reserve);
        assert!(cfg.proposal_budget().is_ok());
        cfg.max_block_bytes = Some(cfg.max_wire_bytes - reserve + 1);
        assert!(cfg.proposal_budget().is_err());
        cfg.max_block_bytes = Some(85);
        cfg.max_block_txs = Some(1);
        assert!(cfg.proposal_budget().is_err());
    }
}

#[test]
fn replacement_excludes_requests_already_in_its_new_parent() {
    let (committee, keys) = test_committee(4);
    let mut node = MoonshotEngine::new(1, committee, keys[1].clone(), 2);
    node.enqueue_transaction(vec![1]);
    node.enqueue_transaction(vec![2]);
    let x = Block::new(1, 1, node.genesis.id, 0, vec![]);
    let p = Proposal::new_normal(1, x, node.lock_qc.clone(), &keys[0]);
    let draft = proposed_block(node.on_message(0, WireMessage::Proposal(p)).unwrap());
    assert_eq!(draft.transactions, [vec![1], vec![2]]);

    // A different parent certifies after a fresh request has arrived.
    node.enqueue_transaction(vec![3]);
    let y = Block::new(1, 1, node.genesis.id, 0, vec![vec![1]]);
    let qc = make_qc(VoteKind::Normal, 1, y.id, &[0, 2, 3], &keys);
    node.store_block(y.clone());
    let replacement = proposed_block(node.on_message(2, WireMessage::PrepareQC(qc)).unwrap());
    assert_eq!(replacement.view, draft.view);
    assert_eq!(replacement.parent_id, y.id);
    assert_eq!(replacement.transactions, [vec![2]]);
}

#[test]
fn view_jump_retries_only_requests_missing_from_the_new_branch() {
    let (committee, keys) = test_committee(4);
    let mut node = MoonshotEngine::new(0, committee, keys[0].clone(), 2);
    for tx in [1, 1, 2, 3] {
        node.enqueue_transaction(vec![tx]);
    }
    let first = proposed_block(node.start_view_1());
    assert_eq!(first.transactions, [vec![1], vec![2]]);

    // View 1 never certified. View 4 extends a different, uncommitted
    // branch which already includes request 2 in its grandparent.
    let b2 = Block::new(2, 1, node.genesis.id, 1, vec![vec![2]]);
    let b3 = Block::new(3, 2, b2.id, 2, vec![]);
    let b4 = Block::new(4, 3, b3.id, 3, vec![]);
    for block in [b2, b3, b4.clone()] {
        node.store_block(block);
    }
    let qc4 = make_qc(VoteKind::Normal, 4, b4.id, &[1, 2, 3], &keys);
    let fifth = proposed_block(node.on_message(3, WireMessage::PrepareQC(qc4)).unwrap());
    assert_eq!(fifth.view, 5);
    assert_eq!(fifth.transactions, [vec![1], vec![3]]);

    // A chained commit retires request 2 but not the uncommitted child.
    let qc5 = make_qc(VoteKind::Normal, 5, fifth.id, &[0, 1, 2], &keys);
    let step = node.on_message(1, WireMessage::PrepareQC(qc5)).unwrap();
    assert_eq!(step.committed.len(), 3);
    for tx in [2, 3, 4] {
        node.enqueue_transaction(vec![tx]);
    }
    let b8 = Block::new(8, 5, fifth.id, 3, vec![]);
    let qc8 = make_qc(VoteKind::Fallback, 8, b8.id, &[1, 2, 3], &keys);
    node.store_block(b8);
    let ninth = proposed_block(node.on_message(3, WireMessage::PrepareQC(qc8)).unwrap());
    assert_eq!(ninth.transactions, [vec![4]]);
}

#[test]
fn dsn_figure_3_and_4_four_local_state_rule_probes_hold() {
    let (committee, kps) = test_committee(4);
    let genesis = Block::genesis();
    let blk_a = Block::new(1, 1, genesis.id, 0, vec![b"tx-a".to_vec()]);
    let blk_b = Block::new(2, 2, blk_a.id, 1, vec![b"tx-b".to_vec()]);
    let qc1_a = make_qc(VoteKind::Normal, 1, blk_a.id, &[0, 1, 2], &kps);
    let qc2_b = make_qc(VoteKind::Optimistic, 2, blk_b.id, &[0, 2, 3], &kps);

    // Probe 1: view 1, no timeout sent -> receive QC2(B), then QC1(A), then QC1(A) again.
    // Expect commit votes: [B], then [A] (via Indirect Pre-commit!), then [].
    let mut n0 = MoonshotEngine::new(0, committee.clone(), kps[0].clone(), 64);
    n0.store_block(blk_a.clone());
    n0.store_block(blk_b.clone());

    let s1 = n0
        .on_message(1, WireMessage::PrepareQC(qc2_b.clone()))
        .unwrap();
    let cv1: Vec<_> = s1
        .outbound
        .iter()
        .filter_map(|e| match &e.message {
            WireMessage::CommitVote(cv) => Some(cv.block_id),
            _ => None,
        })
        .collect();
    assert_eq!(cv1, vec![blk_b.id]);
    assert_eq!(n0.current_view, 3);

    let s2 = n0
        .on_message(1, WireMessage::PrepareQC(qc1_a.clone()))
        .unwrap();
    let cv2: Vec<_> = s2
        .outbound
        .iter()
        .filter_map(|e| match &e.message {
            WireMessage::CommitVote(cv) => Some(cv.block_id),
            _ => None,
        })
        .collect();
    assert_eq!(cv2, vec![blk_a.id]);

    let s3 = n0
        .on_message(1, WireMessage::PrepareQC(qc1_a.clone()))
        .unwrap();
    let cv3: Vec<_> = s3
        .outbound
        .iter()
        .filter_map(|e| match &e.message {
            WireMessage::CommitVote(cv) => Some(cv.block_id),
            _ => None,
        })
        .collect();
    assert!(cv3.is_empty());

    // Probe 2: view 1, already sent timeout for view 1 (`timeout_view == 1`) -> receive QC2(B), then QC1(A).
    // Expect commit votes: [B], then [] (`timeout_view == 1` is NOT `< 1`, so ancestry cannot authorize A!).
    let mut n0_t1 = MoonshotEngine::new(0, committee.clone(), kps[0].clone(), 64);
    n0_t1.store_block(blk_a.clone());
    n0_t1.store_block(blk_b.clone());
    let _ = n0_t1.on_view_timeout(1);
    assert_eq!(n0_t1.timeout_view, 1);

    let p2_s1 = n0_t1
        .on_message(1, WireMessage::PrepareQC(qc2_b))
        .unwrap();
    let p2_cv1: Vec<_> = p2_s1
        .outbound
        .iter()
        .filter_map(|e| match &e.message {
            WireMessage::CommitVote(cv) => Some(cv.block_id),
            _ => None,
        })
        .collect();
    assert_eq!(p2_cv1, vec![blk_b.id]);

    let p2_s2 = n0_t1
        .on_message(1, WireMessage::PrepareQC(qc1_a.clone()))
        .unwrap();
    let p2_cv2: Vec<_> = p2_s2
        .outbound
        .iter()
        .filter_map(|e| match &e.message {
            WireMessage::CommitVote(cv) => Some(cv.block_id),
            _ => None,
        })
        .collect();
    assert!(p2_cv2.is_empty());

    // Probe 3: view 2 via QC1(A), lock QC1(A), timeout_view 0 -> receive optimistic B, normal B, normal B repeated.
    // Expect prepare votes: [Optimistic(B)], [Normal(B)], [].
    let mut n0_v2 = MoonshotEngine::new(0, committee.clone(), kps[0].clone(), 64);
    n0_v2.store_block(blk_a.clone());
    let _ = n0_v2
        .on_message(0, WireMessage::PrepareQC(qc1_a.clone()))
        .unwrap();
    assert_eq!(n0_v2.current_view, 2);

    let opt_b = Proposal::new_optimistic(2, blk_b.clone(), &kps[1]);
    let norm_b = Proposal::new_normal(2, blk_b.clone(), qc1_a.clone(), &kps[1]);

    let r1 = n0_v2
        .on_message(1, WireMessage::Proposal(opt_b))
        .unwrap();
    let pv1: Vec<_> = r1
        .outbound
        .iter()
        .filter_map(|e| match &e.message {
            WireMessage::PrepareVote(pv) => Some((pv.kind, pv.block_id)),
            _ => None,
        })
        .collect();
    assert_eq!(pv1, vec![(VoteKind::Optimistic, blk_b.id)]);

    let r2 = n0_v2
        .on_message(1, WireMessage::Proposal(norm_b.clone()))
        .unwrap();
    let pv2: Vec<_> = r2
        .outbound
        .iter()
        .filter_map(|e| match &e.message {
            WireMessage::PrepareVote(pv) => Some((pv.kind, pv.block_id)),
            _ => None,
        })
        .collect();
    assert_eq!(pv2, vec![(VoteKind::Normal, blk_b.id)]);

    let r3 = n0_v2
        .on_message(1, WireMessage::Proposal(norm_b))
        .unwrap();
    let pv3: Vec<_> = r3
        .outbound
        .iter()
        .filter_map(|e| match &e.message {
            WireMessage::PrepareVote(pv) => Some((pv.kind, pv.block_id)),
            _ => None,
        })
        .collect();
    assert!(pv3.is_empty());

    // Probe 4: view 3 via TC2 containing QC1(A) -> fallback proposal extending genesis with rank-0 genesis QC MUST be rejected!
    let mut n0_v3 = MoonshotEngine::new(0, committee.clone(), kps[0].clone(), 64);
    n0_v3.store_block(blk_a.clone());
    let t0 = TimeoutMsg::new_signed(2, qc1_a.clone(), &kps[0]);
    let t2 = TimeoutMsg::new_signed(2, PrepareQC::genesis(genesis.id), &kps[2]);
    let t3 = TimeoutMsg::new_signed(2, PrepareQC::genesis(genesis.id), &kps[3]);
    let tc2 = TimeoutCertificate {
        view: 2,
        timeouts: vec![t0, t2, t3],
    };
    let _ = n0_v3
        .on_message(2, WireMessage::TimeoutCert(tc2.clone()))
        .unwrap();
    assert_eq!(n0_v3.current_view, 3);

    let bad_fb_blk = Block::new(3, 1, genesis.id, 2, vec![]);
    let bad_fb_prop = Proposal::new_fallback(
        3,
        bad_fb_blk,
        PrepareQC::genesis(genesis.id),
        tc2,
        &kps[2],
    );
    // Rejected by `Proposal::verify` because `lock_qc.view (0) < tc.highest_qc().view (1)`!
    assert!(n0_v3
        .on_message(2, WireMessage::Proposal(bad_fb_prop))
        .is_err());
}

#[test]
fn proposal_timing_is_per_engine_and_counts_actual_checks_including_retries() {
    let (committee, keys) = test_committee(4);
    let mut leader = MoonshotEngine::new(0, committee.clone(), keys[0].clone(), 64);
    let mut voter = MoonshotEngine::new(3, committee, keys[3].clone(), 64);
    leader.trace_origin_stages(monotonic_us);
    voter.trace_origin_stages(monotonic_us);
    let parent = proposed_block(leader.start_view_1());
    assert_eq!(leader.role_timing()["proposal_verify_self"][0], 1);
    assert!(voter.role_timing().is_empty());

    let child = Block::new(2, 2, parent.id, 1, vec![]);
    let proposal = Proposal::new_optimistic(2, child, &keys[1]);
    let mut invalid = proposal.clone();
    if let Proposal::Optimistic { signature, .. } = &mut invalid {
        signature.0[0] ^= 1;
    }
    assert!(voter.on_message(1, WireMessage::Proposal(invalid)).is_err());
    assert_eq!(voter.role_timing()["proposal_verify_rejected"][0], 1);
    assert!(!voter.role_timing().contains_key("proposal_verify"));
    voter.on_message(1, WireMessage::Proposal(proposal)).unwrap();
    assert_eq!(voter.role_timing()["proposal_verify"][0], 1);
    voter.on_message(0, WireMessage::BlockData(parent)).unwrap();
    let times = voter.role_timing();
    assert_eq!(times["proposal_verify"][0], 2);
    assert_eq!(times["proposal_verify_rejected"][0], 1);
    assert_eq!(times.len(), 2);
    assert_eq!(leader.role_timing().len(), 1);
}

#[test]
fn missing_parent_block_triggers_fetch_repair_and_commits_in_order() {
    let (committee, kps) = test_committee(4);
    let genesis = Block::genesis();
    let blk_1 = Block::new(1, 1, genesis.id, 0, vec![b"ancestor-tx".to_vec()]);
    let blk_2 = Block::new(2, 2, blk_1.id, 1, vec![b"child-tx".to_vec()]);

    let mut observer = MoonshotEngine::new(3, committee.clone(), kps[3].clone(), 64);
    // Node 3 has `blk_2` and receives `CommitQC(2, blk_2)` while `blk_1` is missing locally!
    observer.store_block(blk_2.clone());
    let cqc2 = delugi_moonshot::types::CommitQC {
        view: 2,
        block_id: blk_2.id,
        votes: [0u32, 1, 2]
            .iter()
            .map(|&s| {
                let cv = CommitVote::new_signed(2, blk_2.id, &kps[s as usize]);
                (s, cv.signature)
            })
            .collect(),
    };
    let step_missing = observer
        .on_message(1, WireMessage::CommitQC(cqc2))
        .expect("missing ancestor buffered");
    assert!(
        step_missing.committed.is_empty(),
        "must not release child before missing parent"
    );
    assert!(step_missing
        .outbound
        .iter()
        .any(|e| e.message == WireMessage::FetchBlock(blk_1.id)));

    // Supply missing `BlockData(blk_1)` -> commits `blk_1` strictly BEFORE `blk_2`!
    let step_repaired = observer
        .on_message(1, WireMessage::BlockData(blk_1.clone()))
        .expect("repaired ancestor releases chain");
    let committed_ids: Vec<_> = step_repaired.committed.iter().map(|c| c.block.id).collect();
    assert_eq!(committed_ids, vec![blk_1.id, blk_2.id]);
}

#[test]
fn live_four_node_healthy_and_silent_first_leader_clusters_verify_end_to_end() {
    for (case_name, active_nodes) in [("healthy", vec![0, 1, 2, 3]), ("silent-l1", vec![1, 2, 3])]
    {
        let tmp = TempDirGuard::new(case_name);
        let kg = keygen(tmp.path(), 4).unwrap();
        let pks: Vec<String> = serde_json::from_value(kg["public_keys"].clone()).unwrap();

        let run_id = if case_name == "healthy" {
            "aa".repeat(32)
        } else {
            "bb".repeat(32)
        };
        let mut nodes = Vec::with_capacity(4);
        for i in 0..4u32 {
            let ingress_path = tmp.path().join(format!("ingress-{i}.jsonl"));
            let mut lines = String::new();
            if active_nodes.contains(&i) {
                for seq in 0..6u64 {
                    let mut payload = b"DLG-MS1\0".to_vec();
                    payload.extend_from_slice(&[0x55; 44]);
                    payload.extend_from_slice(format!("{case_name}-{i}-{seq:02}").as_bytes());
                    let rid = hex_encode(&sha256(&payload));
                    let row = IngressRow {
                        origin: i,
                        sequence: seq,
                        // The extra request is due at the first instant of drain.
                        offset_us: if seq == 5 { 400_000 } else { seq * 20_000 },
                        request_id: rid,
                        payload_hex: hex_encode(&payload),
                    };
                    lines.push_str(&serde_json::to_string(&row).unwrap());
                    lines.push('\n');
                }
            }
            fs::write(&ingress_path, lines.as_bytes()).unwrap();
            let in_sha = hex_encode(&sha256(lines.as_bytes()));
            nodes.push(MoonshotNodeEntry {
                id: i,
                address: format!("127.0.0.1:{}", 21000 + i).parse().unwrap(),
                public_key: pks[i as usize].clone(),
                key_path: tmp.path().join(format!("node-{i}.json")),
                ingress_path,
                ingress_sha256: in_sha,
                observer_dir: tmp.path().join(format!("observer-{i}")),
            });
        }

        let arm_path = tmp.path().join("arm.json");
        let now = monotonic_us();
        let arm = ArmFile {
            run_id: run_id.clone(),
            epoch_us: now + 30_000,
            measurement_end_us: now + 430_000,
            freeze_us: now + 750_000,
        };
        let arm_bytes = serde_json::to_vec_pretty(&arm).unwrap();
        fs::write(&arm_path, &arm_bytes).unwrap();
        let arm_sha = hex_encode(&sha256(&arm_bytes));

        let cfg = MoonshotConfig {
            schema: "commit-moonshot-local-v1".to_owned(),
            protocol: "commit-moonshot".to_owned(),
            run_id: run_id.clone(),
            nodes,
            active: active_nodes.clone(),
            arm_path,
            delta_ms: 40,
            view_timeout_multiplier: 3,
            max_block_txs: Some(16),
            dissemination: Default::default(),
            #[cfg(feature = "simpleit-lanes")]
            lanes: None,
            forward_interval_ms: None,
            max_block_bytes: None,
            useful_bytes: 32,
            duration_us: 400_000,
            drain_us: 320_000,
            total_rate: 100,
            transport: TransportConfig::default(),
            max_wire_bytes: 4 * 1024 * 1024,
        };
        let cfg_bytes = serde_json::to_vec_pretty(&cfg).unwrap();
        let cfg_path = tmp.path().join("config.json");
        fs::write(&cfg_path, &cfg_bytes).unwrap();
        let cfg_sha = hex_encode(&sha256(&cfg_bytes));

        let receipts = run_in_memory_cluster(&cfg_bytes).expect("cluster succeeds");
        let expected_reqs = (active_nodes.len() * 5) as u64;
        for &aid in &active_nodes {
            let r = &receipts[aid as usize];
            let measurements = r.body.measurements.as_ref().unwrap();
            let times = measurements.role_timing.as_ref().unwrap();
            assert!(times["proposal_verify"][0] > 0);
            assert!(!times.contains_key("proposal_verify_rejected"));
            let admitted = &measurements.admitted_us;
            assert_eq!(admitted.len(), 5);
            for (seq, at) in admitted.iter().enumerate() {
                assert!(*at >= arm.epoch_us + seq as u64 * 20_000 && *at < arm.measurement_end_us);
            }
            let member = &cfg.nodes[aid as usize];
            let ingress = fs::read_to_string(&member.ingress_path).unwrap();
            let mut own: std::collections::HashMap<_, _> = ingress.lines()
                .zip(admitted)
                .map(|(row, at)| (serde_json::from_str::<IngressRow>(row).unwrap().request_id, *at))
                .collect();
            let output = fs::read_to_string(member.observer_dir.join("output.jsonl")).unwrap();
            for line in output.lines() {
                let row: OutputRow = serde_json::from_str(line).unwrap();
                for rid in row.request_ids {
                    if let Some(admission) = own.remove(&rid) {
                        let proposal = row.proposal_us.unwrap();
                        let commit = row.commit_us.unwrap();
                        let selection = row.selection.unwrap();
                        assert!(admission <= selection.start_us && selection.start_us <= proposal);
                        assert!(proposal <= commit && commit <= row.observed_us);
                    } else {
                        assert!(row.selection.is_none());
                        assert_eq!((row.proposal_us, row.commit_us), (None, None));
                    }
                }
            }
            assert!(own.is_empty());
            assert!(
                r.body.unique_requests == expected_reqs,
                "{case_name}: active node {aid} committed {} != {expected_reqs} requests",
                r.body.unique_requests
            );
            if case_name == "silent-l1" {
                assert!(
                    !r.body.timeout_certificates.is_empty(),
                    "silent L(1)=0 trial must record view-1 TimeoutCertificate"
                );
            }
        }
        if case_name == "silent-l1" {
            assert_eq!(receipts[0].body.blocks, 0);
            assert_eq!(receipts[0].body.unique_requests, 0);
            assert!(receipts[0].body.measurements.as_ref().unwrap().role_timing.is_none());
        }

        let archive = ArchiveVerifyIndex {
            schema: "commit-moonshot-archive-v1".to_owned(),
            run_id: run_id.clone(),
            config_sha256: cfg_sha,
            arm_sha256: arm_sha,
            observers: vec![0, 1, 2, 3],
        };
        let archive_path = tmp.path().join("archive.json");
        fs::write(&archive_path, serde_json::to_vec_pretty(&archive).unwrap()).unwrap();

        let summary = verify_workload_archive(&cfg_bytes, &archive_path).expect("archive verifies");
        assert_eq!(summary["run_id"], run_id);

        // Also test via `common_node::execute` CLI contract!
        common_node::execute(
            [
                "--protocol",
                "commit-moonshot",
                "--config",
                cfg_path.to_str().unwrap(),
                "--verify-workload-archive",
                archive_path.to_str().unwrap(),
            ]
            .into_iter()
            .map(str::to_owned),
            "commit-moonshot",
            &[&MoonshotFactory, &MoonshotAliasFactory],
        )
        .expect("common_node CLI verify_archive succeeds");

        // The signed receipt authenticates role timings, including the distribution.
        let path = cfg.nodes[1].observer_dir.join("final.json");
        let mut tampered = receipts[1].clone();
        let measurements = tampered.body.measurements.as_mut().unwrap();
        let times = measurements.role_timing.as_mut().unwrap();
        times.get_mut("proposal_verify").unwrap()[1] += 1;
        fs::write(path, serde_json::to_vec_pretty(&tampered).unwrap()).unwrap();
        assert!(verify_workload_archive(&cfg_bytes, &archive_path).is_err());
    }
}

#[test]
#[ignore = "opt-in 50-validator qualification, run with --release --ignored"]
fn fifty_validator_in_memory_workers_and_signed_public_replay() {
    assert!(
        !cfg!(debug_assertions),
        "run this qualification with --release"
    );
    const N: usize = 50;
    const USEFUL: usize = 256;
    let tmp = TempDirGuard::new("fifty-workers");
    let keys = keygen(tmp.path(), N).unwrap();
    let run = [0x5a; 32];
    let mut nodes = Vec::with_capacity(N);
    let mut request_ids = Vec::with_capacity(N);
    for i in 0..N {
        let id = i as NodeId;
        // Match run_moonshot_local.scheduled_request with one request per origin.
        let mut payload = b"DLG-MS01".to_vec();
        payload.extend_from_slice(&run);
        payload.extend_from_slice(&id.to_le_bytes());
        payload.extend_from_slice(&0u64.to_le_bytes());
        let seed = sha256(&payload);
        payload.extend(seed.iter().copied().cycle().take(USEFUL));
        assert_eq!(payload.len(), 52 + USEFUL);
        let row = IngressRow {
            origin: id,
            sequence: 0,
            offset_us: i as u64 * 20_000,
            request_id: hex_encode(&sha256(&payload)),
            payload_hex: hex_encode(&payload),
        };
        let mut bytes = serde_json::to_vec(&row).unwrap();
        bytes.push(b'\n');
        request_ids.push(row.request_id);
        let ingress_path = tmp.path().join(format!("ingress-{i}.jsonl"));
        fs::write(&ingress_path, &bytes).unwrap();
        nodes.push(MoonshotNodeEntry {
            id,
            address: ([127, 0, 0, 1], 21000 + i as u16).into(),
            public_key: keys["public_keys"][i].as_str().unwrap().to_owned(),
            key_path: tmp.path().join(format!("node-{i}.json")),
            ingress_path,
            ingress_sha256: hex_encode(&sha256(&bytes)),
            observer_dir: tmp.path().join(format!("observer-{i}")),
        });
    }
    let cfg = MoonshotConfig {
        schema: "commit-moonshot-local-v1".to_owned(),
        protocol: "commit-moonshot".to_owned(),
        run_id: hex_encode(&run),
        nodes,
        active: (0..N as NodeId).collect(),
        arm_path: tmp.path().join("arm.json"),
        delta_ms: 1000,
        view_timeout_multiplier: 3,
        max_block_txs: None,
        dissemination: Default::default(),
        #[cfg(feature = "simpleit-lanes")]
        lanes: None,
        forward_interval_ms: None,
        max_block_bytes: Some(1024 * 1024),
        useful_bytes: USEFUL,
        duration_us: 1_000_000,
        drain_us: 6_000_000,
        total_rate: N as u64,
        transport: TransportConfig::default(),
        max_wire_bytes: 4 * 1024 * 1024,
    };
    let config = serde_json::to_vec(&cfg).unwrap();
    let epoch_us = monotonic_us() + 500_000;
    let arm = ArmFile {
        run_id: cfg.run_id.clone(),
        epoch_us,
        measurement_end_us: epoch_us + cfg.duration_us,
        freeze_us: epoch_us + cfg.duration_us + cfg.drain_us,
    };
    let arm_bytes = serde_json::to_vec(&arm).unwrap();
    fs::write(&cfg.arm_path, &arm_bytes).unwrap();
    let receipts = run_in_memory_cluster(&config).expect("authenticated 50-worker mesh");
    assert_eq!(receipts.len(), N);

    // The replay must work from public evidence after private keys are removed.
    for node in &cfg.nodes {
        fs::remove_file(&node.key_path).unwrap();
    }
    let index = ArchiveVerifyIndex {
        schema: "commit-moonshot-archive-v1".to_owned(),
        run_id: cfg.run_id.clone(),
        config_sha256: hex_encode(&sha256(&config)),
        arm_sha256: hex_encode(&sha256(&arm_bytes)),
        observers: cfg.active.clone(),
    };
    let path = tmp.path().join("archive.json");
    fs::write(&path, serde_json::to_vec(&index).unwrap()).unwrap();
    let summary = verify_workload_archive(&config, &path).expect("signed common-prefix replay");
    assert_eq!(summary["verified_observers"], serde_json::json!(cfg.active));
    let mut minimum = N as u64;
    let mut maximum = 0;
    for node in &cfg.nodes {
        let obs = &summary["observers"][node.id.to_string()];
        assert_eq!(obs["active"], true);
        assert_eq!(obs["verified_proof_summaries"], true);
        let count = obs["unique_requests"].as_u64().unwrap();
        assert!(count > 0, "observer {} has no committed requests", node.id);
        let output = fs::read_to_string(node.observer_dir.join("output.jsonl")).unwrap();
        let ids: Vec<_> = output
            .lines()
            .flat_map(|line| serde_json::from_str::<OutputRow>(line).unwrap().request_ids)
            .collect();
        assert_eq!(ids.len() as u64, count);
        assert_eq!(ids[0], request_ids[0]);
        assert!(ids.iter().all(|id| request_ids.contains(id)));
        minimum = minimum.min(count);
        maximum = maximum.max(count);
    }
    eprintln!("Verified {N} signed observers, {minimum}..={maximum} committed requests each");
}

#[test]
fn committee_and_keygen_allow_only_paper_sizes_and_fifty() {
    let tmp = TempDirGuard::new("sizes");
    let (committee, _) = test_committee(52);
    for n in [0, 1, 3, 5, 8, 48, 51] {
        assert!(MoonshotFactory.generate_keys(tmp.path(), n).is_err());
        assert!(Committee::new(committee.public_keys_bytes[..n].to_vec()).is_err());
    }
    for n in [4, 7, 10, 49, 50] {
        let raw = MoonshotFactory
            .generate_keys(&tmp.path().join(n.to_string()), n)
            .unwrap();
        let keys: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let public = keys["public_keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|pk| hex_decode_32(pk.as_str().unwrap()).unwrap())
            .collect();
        let c = Committee::new(public).unwrap();
        assert_eq!(c.n, n);
        assert_eq!(c.f, (n - 1) / 3);
        assert_eq!(c.quorum, if n == 50 { 34 } else { 2 * c.f + 1 });
        assert_eq!(c.amplification, c.f + 1);
        assert_eq!(c.leader(n as u64), (n - 1) as NodeId);
        assert_eq!(c.leader(n as u64 + 1), 0);
    }
}

#[test]
fn fifty_validators_require_34_distinct_prepare_and_commit_votes() {
    let (committee, keys) = test_committee(50);
    let mut node = MoonshotEngine::new(49, committee.clone(), keys[49].clone(), 1);
    let block = Block::new(1, 1, node.genesis.id, 0, vec![vec![1]]);
    node.store_block(block.clone());

    let prepare = |i: usize| {
        WireMessage::PrepareVote(PrepareVote::new_signed(
            VoteKind::Normal,
            1,
            block.id,
            &keys[i],
        ))
    };
    for i in 0..33 {
        node.on_message(i as NodeId, prepare(i)).unwrap();
    }
    node.on_message(0, prepare(0)).unwrap();
    assert!(node.retained_prepare_qcs().is_empty());
    assert_eq!(node.current_view, 1);
    node.on_message(33, prepare(33)).unwrap();
    assert_eq!(node.current_view, 2);
    assert_eq!(node.lock_qc.votes.len(), 34);
    node.lock_qc.verify(&committee, &node.genesis.id).unwrap();

    // The prepare QC also causes validator 49 to cast its own commit vote.
    let commit = |i: usize| WireMessage::CommitVote(CommitVote::new_signed(1, block.id, &keys[i]));
    for i in 0..32 {
        let step = node.on_message(i as NodeId, commit(i)).unwrap();
        assert!(step.committed.is_empty());
    }
    assert!(node.on_message(0, commit(0)).unwrap().committed.is_empty());
    assert!(node.retained_commit_qcs().is_empty());
    let step = node.on_message(32, commit(32)).unwrap();
    assert_eq!(step.committed.len(), 1);
    assert_eq!(step.committed[0].block, block);
    let mut qc = node.retained_commit_qcs().pop().unwrap();
    assert_eq!(qc.votes.len(), 34);
    qc.verify(&committee).unwrap();
    qc.votes.pop();
    assert!(qc.verify(&committee).is_err());
    qc.votes.push(qc.votes[0]);
    assert!(qc.verify(&committee).is_err());

    // Verification uses the same strong threshold for all three prepare kinds.
    let voters: Vec<NodeId> = (0..34).collect();
    let child = Block::new(2, 2, block.id, 1, vec![]);
    for kind in [VoteKind::Normal, VoteKind::Optimistic, VoteKind::Fallback] {
        let mut qc = make_qc(kind, 2, child.id, &voters, &keys);
        qc.verify(&committee, &node.genesis.id).unwrap();
        qc.votes.pop();
        assert!(qc.verify(&committee, &node.genesis.id).is_err());
        qc.votes.push(qc.votes[0]);
        assert!(qc.verify(&committee, &node.genesis.id).is_err());
    }
}

#[test]
fn fifty_validators_amplify_at_17_timeouts_and_advance_at_34() {
    let (committee, keys) = test_committee(50);
    let mut node = MoonshotEngine::new(49, committee.clone(), keys[49].clone(), 1);
    let genesis = node.lock_qc.clone();
    let timeout =
        |i: usize| WireMessage::Timeout(TimeoutMsg::new_signed(1, genesis.clone(), &keys[i]));
    for i in 0..16 {
        let step = node.on_message(i as NodeId, timeout(i)).unwrap();
        assert!(step.outbound.is_empty());
    }
    assert!(node.on_message(0, timeout(0)).unwrap().outbound.is_empty());
    assert_eq!(node.timeout_view, 0);
    let step = node.on_message(16, timeout(16)).unwrap();
    assert_eq!(node.timeout_view, 1);
    assert!(step.outbound.iter().any(|msg| matches!(
        &msg.message, WireMessage::Timeout(t) if t.voter == 49 && t.view == 1
    )));

    // 32 external senders plus the locally amplified timeout still fall short.
    for i in 17..32 {
        node.on_message(i as NodeId, timeout(i)).unwrap();
    }
    assert_eq!(node.current_view, 1);
    assert!(node.retained_tcs().is_empty());
    let step = node.on_message(32, timeout(32)).unwrap();
    assert_eq!(node.current_view, 2);
    assert_eq!(step.reset_view_timer_for, Some(2));
    let mut tc = node.retained_tcs().pop().unwrap();
    assert_eq!(tc.timeouts.len(), 34);
    tc.verify(&committee, &node.genesis.id).unwrap();
    tc.timeouts.pop();
    assert!(tc.verify(&committee, &node.genesis.id).is_err());
    tc.timeouts.push(tc.timeouts[0].clone());
    assert!(tc.verify(&committee, &node.genesis.id).is_err());
}

#[test]
fn negative_controls_reject_mixed_or_forged_certificates() {
    let (committee, kps) = test_committee(4);
    let genesis = Block::genesis();
    let blk = Block::new(1, 1, genesis.id, 0, vec![]);

    // Mixing optimistic signature into normal PrepareQC MUST fail verification!
    let v0_norm = PrepareVote::new_signed(VoteKind::Normal, 1, blk.id, &kps[0]);
    let v1_norm = PrepareVote::new_signed(VoteKind::Normal, 1, blk.id, &kps[1]);
    let v2_opt = PrepareVote::new_signed(VoteKind::Optimistic, 1, blk.id, &kps[2]);
    let mixed_qc = PrepareQC {
        kind: VoteKind::Normal,
        view: 1,
        block_id: blk.id,
        votes: vec![
            (0, v0_norm.signature),
            (1, v1_norm.signature),
            (2, v2_opt.signature),
        ],
    };
    assert!(mixed_qc.verify(&committee, &genesis.id).is_err());

    // Duplicate signer in PrepareQC MUST fail!
    let dup_qc = PrepareQC {
        kind: VoteKind::Normal,
        view: 1,
        block_id: blk.id,
        votes: vec![
            (0, v0_norm.signature),
            (0, v0_norm.signature),
            (1, v1_norm.signature),
        ],
    };
    assert!(dup_qc.verify(&committee, &genesis.id).is_err());
}

fn reserve_loopback_ports(count: usize) -> Vec<SocketAddr> {
    let listeners: Vec<TcpListener> = (0..count)
        .map(|_| TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port"))
        .collect();
    let addrs: Vec<SocketAddr> = listeners
        .iter()
        .map(|l| l.local_addr().expect("local_addr"))
        .collect();
    drop(listeners);
    addrs
}

#[test]
fn real_tcp_transport_frames_acks_and_clusters_healthy_and_silent_l1() {
    // 1. Direct 2-peer `shared_network::Transport` frame + ACK little-endian wire check.
    let (committee4, kps4) = test_committee(4);
    let comm_arc = Arc::new(committee4);
    let addrs4 = reserve_loopback_ports(4);
    let mut settings = TransportSettings::default();
    settings.reconnect_delay = Duration::from_millis(10);
    settings.connect_timeout = Duration::from_millis(250);
    settings.io_timeout = Duration::from_millis(100);

    let auth0 = MoonshotWireAuth::new(comm_arc.clone(), kps4[0].clone(), 1024 * 1024);
    let auth1 = MoonshotWireAuth::new(comm_arc, kps4[1].clone(), 1024 * 1024);
    let mut net0 = Transport::bind_at(0, auth0, addrs4.clone(), addrs4[0], settings.clone())
        .expect("bind Transport 0");
    let address1 = addrs4[1];
    let mut net1 =
        Transport::bind_at(1, auth1, addrs4, address1, settings).expect("bind Transport 1");

    let sample_payload = b"moonshot-real-tcp-frame-payload".to_vec();
    net0.send_or_defer(1, MoonshotChannel::ConsensusControl, sample_payload.clone())
        .expect("send_or_defer over real TCP");
    let received = net1
        .recv_timeout(Duration::from_secs(3))
        .expect("receive authenticated frame over real TCP");
    assert_eq!(received.from, 0);
    assert_eq!(received.layer, MoonshotChannel::ConsensusControl);
    assert_eq!(received.payload, sample_payload);

    // Wait briefly for the signed little-endian ACK to retire on `net0`.
    let ack_deadline = Instant::now() + Duration::from_secs(2);
    let mut acked = false;
    while Instant::now() < ack_deadline {
        let snap = net0.snapshot();
        let peer1 = &snap.peers[&1];
        if peer1
            .layers
            .get(&MoonshotChannel::ConsensusControl)
            .map_or(0, |l| l.acknowledged_frames)
            >= 1
            && peer1.ack_failures == 0
        {
            acked = true;
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(acked, "signed ACK with little-endian outer length must retire cleanly");
    net0.shutdown();
    net1.shutdown();

    // 2. Full 4-replica `process::run` over real `shared_network::Transport` TCP for BOTH
    //    `healthy` ([0,1,2,3]) and `silent-l1` ([1,2,3] with L(1)=0 absent from startup).
    for (case_name, active_nodes) in [
        ("tcp-healthy", vec![0u32, 1, 2, 3]),
        ("tcp-silent-l1", vec![1u32, 2, 3]),
    ] {
        let tmp = TempDirGuard::new(case_name);
        let kg = keygen(tmp.path(), 4).unwrap();
        let pks: Vec<String> = serde_json::from_value(kg["public_keys"].clone()).unwrap();
        let ports = reserve_loopback_ports(4);
        let run_id = if case_name == "tcp-healthy" {
            "cc".repeat(32)
        } else {
            "dd".repeat(32)
        };

        let mut nodes = Vec::with_capacity(4);
        for i in 0..4u32 {
            let ingress_path = tmp.path().join(format!("ingress-{i}.jsonl"));
            let mut lines = String::new();
            if active_nodes.contains(&i) {
                for seq in 0..4u64 {
                    let mut payload = b"DLG-TCP\0".to_vec();
                    payload.extend_from_slice(&[0x33; 44]);
                    payload.extend_from_slice(format!("{case_name}-{i}-{seq:02}").as_bytes());
                    let rid = hex_encode(&sha256(&payload));
                    let row = IngressRow {
                        origin: i,
                        sequence: seq,
                        offset_us: seq * 15_000,
                        request_id: rid,
                        payload_hex: hex_encode(&payload),
                    };
                    lines.push_str(&serde_json::to_string(&row).unwrap());
                    lines.push('\n');
                }
            }
            fs::write(&ingress_path, lines.as_bytes()).unwrap();
            let in_sha = hex_encode(&sha256(lines.as_bytes()));
            nodes.push(MoonshotNodeEntry {
                id: i,
                address: ports[i as usize],
                public_key: pks[i as usize].clone(),
                key_path: tmp.path().join(format!("node-{i}.json")),
                ingress_path,
                ingress_sha256: in_sha,
                observer_dir: tmp.path().join(format!("observer-{i}")),
            });
        }

        let arm_path = tmp.path().join("arm.json");
        let now = monotonic_us();
        let arm = ArmFile {
            run_id: run_id.clone(),
            epoch_us: now + 60_000,
            measurement_end_us: now + 560_000,
            freeze_us: now + 950_000,
        };
        let arm_bytes = serde_json::to_vec_pretty(&arm).unwrap();
        fs::write(&arm_path, &arm_bytes).unwrap();
        let arm_sha = hex_encode(&sha256(&arm_bytes));

        let cfg = MoonshotConfig {
            schema: "commit-moonshot-local-v1".to_owned(),
            protocol: "commit-moonshot".to_owned(),
            run_id: run_id.clone(),
            nodes,
            active: active_nodes.clone(),
            arm_path,
            delta_ms: 45,
            view_timeout_multiplier: 3,
            max_block_txs: None,
            dissemination: Default::default(),
            #[cfg(feature = "simpleit-lanes")]
            lanes: None,
            forward_interval_ms: None,
            max_block_bytes: Some(1024 * 1024),
            useful_bytes: 32,
            duration_us: 500_000,
            drain_us: 390_000,
            total_rate: 100,
            transport: TransportConfig::default(),
            max_wire_bytes: 4 * 1024 * 1024,
        };
        let cfg_bytes = serde_json::to_vec_pretty(&cfg).unwrap();
        let cfg_sha = hex_encode(&sha256(&cfg_bytes));

        // Spawn real `process::run` TCP threads for every active validator (plus inactive 0 to emit empty receipt).
        let mut handles = Vec::new();
        for id in 0..4u32 {
            let cb = cfg_bytes.clone();
            handles.push(thread::spawn(move || run(&cb, id)));
        }
        for h in handles {
            h.join().expect("TCP replica thread panicked").expect("TCP replica succeeded");
        }

        let archive = ArchiveVerifyIndex {
            schema: "commit-moonshot-archive-v1".to_owned(),
            run_id: run_id.clone(),
            config_sha256: cfg_sha,
            arm_sha256: arm_sha,
            observers: vec![0, 1, 2, 3],
        };
        let archive_path = tmp.path().join("archive.json");
        fs::write(&archive_path, serde_json::to_vec_pretty(&archive).unwrap()).unwrap();

        let summary =
            verify_workload_archive(&cfg_bytes, &archive_path).expect("real TCP archive verifies");
        let expected_reqs = (active_nodes.len() * 4) as u64;
        for &aid in &active_nodes {
            let obs = &summary["observers"][aid.to_string()];
            assert_eq!(obs["admitted"], 4);
            let signed: SignedFinalReceipt = serde_json::from_slice(
                &fs::read(cfg.nodes[aid as usize].observer_dir.join("final.json")).unwrap(),
            ).unwrap();
            let traffic = &signed.body.measurements.unwrap().traffic_windows;
            assert_eq!(traffic["before"].target_us, arm.epoch_us);
            assert_eq!(traffic["after"].target_us, arm.measurement_end_us);
            assert_eq!(traffic["after_shutdown"].target_us, arm.freeze_us);
            assert!(traffic["after"].counters.peers.values().any(|p| p.ack_bytes_written > 0));
            assert!(
                obs["blocks"].as_u64().unwrap() > 0,
                "{case_name}: active node {aid} committed 0 blocks over TCP"
            );
            assert!(
                obs["unique_requests"].as_u64().unwrap() >= expected_reqs,
                "{case_name}: active node {aid} committed {} < {expected_reqs} requests over TCP",
                obs["unique_requests"]
            );
            if case_name == "tcp-silent-l1" {
                assert!(
                    !obs["timeout_certificates"].as_array().unwrap().is_empty(),
                    "tcp-silent-l1 must record view-1 TimeoutCertificate on node {aid}"
                );
            }
        }
    }
}

#[test]
fn archive_verifier_rejects_valid_adjacent_qcs_for_unrelated_blocks_and_tampered_proofs() {
    let tmp = TempDirGuard::new("unrelated-qcs");
    let kg = keygen(tmp.path(), 4).unwrap();
    let pks_hex: Vec<String> = serde_json::from_value(kg["public_keys"].clone()).unwrap();
    let mut kps = Vec::with_capacity(4);
    for i in 0..4u32 {
        let doc: serde_json::Value =
            serde_json::from_slice(&fs::read(tmp.path().join(format!("node-{i}.json"))).unwrap())
                .unwrap();
        let seed = hex_decode_32(doc["secret_key"].as_str().unwrap()).unwrap();
        kps.push(ValidatorKeypair::from_seed(i, seed).unwrap());
    }

    let run_id = "ee".repeat(32);
    let mut nodes = Vec::with_capacity(4);
    for i in 0..4u32 {
        let ingress_path = tmp.path().join(format!("ingress-{i}.jsonl"));
        fs::write(&ingress_path, b"").unwrap();
        nodes.push(MoonshotNodeEntry {
            id: i,
            address: format!("127.0.0.1:{}", 23000 + i).parse().unwrap(),
            public_key: pks_hex[i as usize].clone(),
            key_path: tmp.path().join(format!("node-{i}.json")),
            ingress_path,
            ingress_sha256: hex_encode(&sha256(b"")),
            observer_dir: tmp.path().join(format!("observer-{i}")),
        });
    }
    let arm_path = tmp.path().join("arm.json");
    let arm = ArmFile {
        run_id: run_id.clone(),
        epoch_us: 100,
        measurement_end_us: 200,
        freeze_us: 300,
    };
    let arm_bytes = serde_json::to_vec_pretty(&arm).unwrap();
    fs::write(&arm_path, &arm_bytes).unwrap();
    let arm_sha = hex_encode(&sha256(&arm_bytes));

    let cfg = MoonshotConfig {
        schema: "commit-moonshot-local-v1".to_owned(),
        protocol: "commit-moonshot".to_owned(),
        run_id: run_id.clone(),
        nodes,
        active: vec![0, 1, 2, 3],
        arm_path,
        delta_ms: 50,
        view_timeout_multiplier: 3,
        max_block_txs: Some(16),
        dissemination: Default::default(),
        #[cfg(feature = "simpleit-lanes")]
        lanes: None,
        forward_interval_ms: None,
        max_block_bytes: None,
        useful_bytes: 32,
        duration_us: 100_000,
        drain_us: 100_000,
        total_rate: 10,
        transport: TransportConfig::default(),
        max_wire_bytes: 1024 * 1024,
    };
    let cfg_bytes = serde_json::to_vec_pretty(&cfg).unwrap();
    let cfg_sha = hex_encode(&sha256(&cfg_bytes));

    let genesis = Block::genesis();
    let tx1 = b"tx-parent-b1".to_vec();
    let b1 = Block::new(1, 1, genesis.id, 0, vec![tx1.clone()]);
    let qc1 = make_qc(VoteKind::Normal, 1, b1.id, &[0, 1, 2], &kps);

    // Helper to write a fully signed observer-0 archive (`output.jsonl`, `evidence.json`, `final.json`)
    // so only the semantic proof condition is under test.
    let write_signed_observer0 = |committed_blocks: Vec<(Block, CommitProof)>| -> PathBuf {
        let obs_dir = tmp.path().join("observer-0");
        fs::create_dir_all(&obs_dir).unwrap();
        let mut out_lines = Vec::new();
        let mut ev_records = Vec::new();
        let mut uniq = std::collections::HashSet::new();
        for (ord, (blk, proof)) in committed_blocks.into_iter().enumerate() {
            let rids: Vec<String> = blk
                .transactions
                .iter()
                .map(|t| {
                    let h = hex_encode(&sha256(t));
                    uniq.insert(h.clone());
                    h
                })
                .collect();
            let row = OutputRow {
                run_id: run_id.clone(),
                ordinal: ord as u64,
                view: blk.view,
                block_id: hex_encode(&blk.id),
                request_ids: rids,
                observed_us: 150 + ord as u64,
                selection: None,
                proposal_us: None,
                validated_proposal_us: None,
                commit_us: None,
            };
            out_lines.push(serde_json::to_string(&row).unwrap());
            let raw_blk = bincode::serialize(&blk).unwrap();
            let raw_prf = proof.encode_bincode().unwrap();
            assert_eq!(CommitProof::decode_bincode(&raw_prf).unwrap(), proof);
            let mut extended = raw_prf.clone();
            extended.push(0);
            assert!(CommitProof::decode_bincode(&extended).is_err());
            ev_records.push(CommittedEvidenceRecord {
                ordinal: ord as u64,
                block_id: hex_encode(&blk.id),
                block: blk,
                raw_block_bincode_hex: hex_encode(&raw_blk),
                proof,
                raw_proof_bincode_hex: hex_encode(&raw_prf),
            });
        }
        let out_str = if out_lines.is_empty() {
            String::new()
        } else {
            format!("{}\n", out_lines.join("\n"))
        };
        let out_path = obs_dir.join("output.jsonl");
        fs::write(&out_path, out_str.as_bytes()).unwrap();

        let ev_doc = RetainedEvidenceArchive {
            schema: "commit-moonshot-evidence-v1".to_owned(),
            run_id: run_id.clone(),
            observer: 0,
            committee_public_keys: pks_hex.clone(),
            genesis_id: hex_encode(&genesis.id),
            committed_blocks: ev_records.clone(),
            retained_prepare_qcs: Vec::new(),
            retained_commit_qcs: Vec::new(),
            retained_timeout_certificates: Vec::new(),
        };
        let ev_path = obs_dir.join("evidence.json");
        let ev_bytes = serde_json::to_vec_pretty(&ev_doc).unwrap();
        fs::write(&ev_path, &ev_bytes).unwrap();

        let body = FinalReceiptBody {
            schema: "commit-moonshot-final-v1".to_owned(),
            provenance: MoonshotProvenance::default(),
            run_id: run_id.clone(),
            observer: 0,
            active: true,
            public_key: pks_hex[0].clone(),
            config_sha256: cfg_sha.clone(),
            arm_sha256: arm_sha.clone(),
            output_sha256: hex_encode(&sha256(out_str.as_bytes())),
            evidence_sha256: hex_encode(&sha256(&ev_bytes)),
            blocks: ev_records.len() as u64,
            unique_requests: uniq.len() as u64,
            proof_counts: ProofClassCounts {
                chained: ev_records.len() as u64,
                ..Default::default()
            },
            timeout_certificates: Vec::new(),
            finalized_us: 250,
            #[cfg(feature = "simpleit-lanes")]
            lane_metrics: None,
            measurements: None,
        };
        let canonical = serde_json::to_vec(&body).unwrap();
        let digest = sha256(&canonical);
        let sig = kps[0].sign(&digest);
        let signed = SignedFinalReceipt {
            body,
            body_sha256: hex_encode(&digest),
            signature_hex: hex_encode(&sig.0),
        };
        let final_path = obs_dir.join("final.json");
        fs::write(&final_path, serde_json::to_vec_pretty(&signed).unwrap()).unwrap();
        final_path
    };

    let archive_path = tmp.path().join("archive.json");
    let archive_idx = ArchiveVerifyIndex {
        schema: "commit-moonshot-archive-v1".to_owned(),
        run_id: run_id.clone(),
        config_sha256: cfg_sha.clone(),
        arm_sha256: arm_sha.clone(),
        observers: vec![0],
    };
    fs::write(&archive_path, serde_json::to_vec_pretty(&archive_idx).unwrap()).unwrap();

    // Positive sanity check first: valid B2 directly extending B1 at height 2 with valid QC2 passes!
    let b2_valid_child = Block::new(2, 2, b1.id, 1, vec![b"tx-child".to_vec()]);
    let qc2_valid_child = make_qc(VoteKind::Optimistic, 2, b2_valid_child.id, &[0, 2, 3], &kps);
    let final_ok = write_signed_observer0(vec![(
        b1.clone(),
        CommitProof::Chained {
            parent_qc: qc1.clone(),
            child_block: b2_valid_child.clone(),
            child_qc: qc2_valid_child.clone(),
        },
    )]);
    verify_workload_ledger(&cfg_bytes, &final_ok).expect("genuine direct-child 2-QC proof passes");
    verify_workload_archive(&cfg_bytes, &archive_path)
        .expect("genuine direct-child 2-QC archive passes");

    // Negative 1 (core reviewer case): Valid adjacent QCs (view 1 and view 2) for UNRELATED blocks!
    // `b2_unrelated` is a completely valid view-2 block extending `genesis.id` (e.g. after view-1 TC),
    // NOT `b1.id`, and `qc2_unrelated` has 3 genuine Ed25519 signatures at view 2!
    let b2_unrelated = Block::new(2, 1, genesis.id, 1, vec![b"tx-unrelated".to_vec()]);
    let qc2_unrelated = make_qc(VoteKind::Fallback, 2, b2_unrelated.id, &[1, 2, 3], &kps);
    let final_unrelated = write_signed_observer0(vec![(
        b1.clone(),
        CommitProof::Chained {
            parent_qc: qc1.clone(),
            child_block: b2_unrelated.clone(),
            child_qc: qc2_unrelated.clone(),
        },
    )]);
    let err_ledger = verify_workload_ledger(&cfg_bytes, &final_unrelated)
        .expect_err("unrelated adjacent QCs MUST be rejected by ledger verifier");
    assert!(
        err_ledger.contains("does not directly extend"),
        "unexpected error: {err_ledger}"
    );
    let err_archive = verify_workload_archive(&cfg_bytes, &archive_path)
        .expect_err("unrelated adjacent QCs MUST be rejected by archive verifier");
    assert!(
        err_archive.contains("does not directly extend"),
        "unexpected error: {err_archive}"
    );

    // Negative 2: Forged child_block claiming `parent_id = b1.id` & `height = 2`, while keeping
    // `id = b2_unrelated.id` so `qc2_unrelated` still matches `child_block.id`.
    // Recomputed `child_block.compute_id()` catches the forgery!
    let mut forged_child = b2_unrelated;
    forged_child.parent_id = b1.id;
    forged_child.height = 2;
    let final_forged_id = write_signed_observer0(vec![(
        b1.clone(),
        CommitProof::Chained {
            parent_qc: qc1.clone(),
            child_block: forged_child,
            child_qc: qc2_unrelated,
        },
    )]);
    let err_forged = verify_workload_ledger(&cfg_bytes, &final_forged_id)
        .expect_err("forged child_block body must fail recomputed ID check");
    assert!(
        err_forged.contains("canonical SHA-256 preimage"),
        "unexpected error: {err_forged}"
    );

    // Negative 3: Validly hashed & quorum-certified child extending `b1.id`, but with wrong `height` (3 != 1 + 1)!
    let b2_bad_height = Block::new(2, 3, b1.id, 1, vec![]);
    let qc2_bad_height = make_qc(VoteKind::Normal, 2, b2_bad_height.id, &[0, 1, 2], &kps);
    let final_bad_height = write_signed_observer0(vec![(
        b1.clone(),
        CommitProof::Chained {
            parent_qc: qc1,
            child_block: b2_bad_height,
            child_qc: qc2_bad_height,
        },
    )]);
    let err_height = verify_workload_ledger(&cfg_bytes, &final_bad_height)
        .expect_err("non-height+1 child must fail verification");
    assert!(
        err_height.contains("height + 1"),
        "unexpected error: {err_height}"
    );
}
