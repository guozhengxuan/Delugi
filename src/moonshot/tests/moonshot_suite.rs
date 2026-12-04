//! Comprehensive unit, local-state rule probe (`rule-probes.json`), live 4-node healthy &
//! silent-first-leader (`L(1) = 0` omitted) cluster, ancestor-block repair, and negative-control
//! test suite for `delugi-moonshot` (DSN 2024 Commit Moonshot).

use core_api::ProtocolFactory;
use delugi_moonshot::{
    consensus::MoonshotEngine,
    process::{
        keygen, monotonic_us, run_in_memory_cluster, verify_workload_archive, ArchiveVerifyIndex,
        ArmFile, IngressRow, MoonshotConfig, MoonshotNodeEntry,
    },
    types::{
        hex_encode, sha256, Block, CommitVote, Committee, NodeId, PrepareQC, PrepareVote,
        Proposal, TimeoutCertificate, TimeoutMsg, ValidatorKeypair, VoteKind, WireMessage,
    },
    MoonshotAliasFactory, MoonshotFactory,
};
use shared_network::TransportConfig;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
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
                for seq in 0..5u64 {
                    let mut payload = b"DLG-MS1\0".to_vec();
                    payload.extend_from_slice(&[0x55; 44]);
                    payload.extend_from_slice(format!("{case_name}-{i}-{seq:02}").as_bytes());
                    let rid = hex_encode(&sha256(&payload));
                    let row = IngressRow {
                        origin: i,
                        sequence: seq,
                        offset_us: seq * 20_000,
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
            max_block_txs: 16,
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
            assert!(
                r.body.unique_requests >= expected_reqs,
                "{case_name}: active node {aid} committed {} < {expected_reqs} requests",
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
    }
}

#[test]
fn negative_controls_reject_non_3f_plus_1_and_mixed_or_forged_certificates() {
    let tmp = TempDirGuard::new("neg");
    // n=50 is not 3f+1 -> explicitly rejected!
    assert!(MoonshotFactory.generate_keys(tmp.path(), 50).is_err());
    assert!(MoonshotFactory.generate_keys(tmp.path(), 5).is_err());
    // n=4 and n=7 are 3f+1 -> accepted!
    assert!(MoonshotFactory.generate_keys(tmp.path(), 4).is_ok());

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
