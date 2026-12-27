//! End-to-end integration, WAL durability/reopen, common CLI lifecycle, and negative-control
//! tests for `delugi-mysticeti` (`Mysticeti-C` @ `96fd83154bb5e168def9a81ee8f3e90e94e46a2e`).

use core_api::ProtocolFactory;
use delugi_mysticeti::{
    process::{
        keygen, run_duplex_framed_cluster, verify_workload_archive, verify_workload_ledger,
        ArchiveIndex, MysticetiConfig, SignedReplicaLedger,
    },
    wal_replay::{decode_and_verify_block, replay_wal_file, DEFAULT_WAL_MAP_SIZE},
    MysticetiAliasFactory, MysticetiFactory,
};
use mysticeti_core::{
    block_store::BlockStore,
    committee::Committee,
    config::ImportExport,
    crypto::Signer,
    metrics::Metrics,
    types::{BaseStatement, StatementBlock, Transaction},
    wal::{open_file_for_wal, walf},
};
use std::{collections::BTreeMap, fs, sync::Arc, time::Duration};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn healthy_four_validator_duplex_cluster_commits_and_verifies_archive() {
    let tmp = tempfile::tempdir().unwrap();
    let kg = keygen(tmp.path(), 4).unwrap();
    assert_eq!(kg["nodes"], 4);

    let cfg_path = tmp.path().join("config.json");
    let mut cfg: MysticetiConfig =
        serde_json::from_slice(&fs::read(&cfg_path).unwrap()).unwrap();
    cfg.run_id = "11".repeat(32);
    cfg.parameters_override.leader_timeout_ms = Some(150);
    cfg.parameters_override.wal_fsync = Some(true);
    cfg.client_override.load = Some(80);
    cfg.client_override.batch_interval_ms = Some(25);
    cfg.client_override.max_transactions = Some(40);
    cfg.client_override.dlgcoh01_workload = Some(true);
    cfg.client_override.useful_bytes = Some(32);
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();

    let ledgers = run_duplex_framed_cluster(&cfg, Duration::from_millis(900))
        .await
        .expect("healthy duplex cluster run");
    assert_eq!(ledgers.len(), 4);

    for (idx, ledger) in ledgers.iter().enumerate() {
        assert!(
            !ledger.body.committed_anchors.is_empty(),
            "replica {idx} must commit anchors"
        );
        assert!(
            !ledger.body.outputs.is_empty(),
            "replica {idx} must materialize DLGCOH01 outputs"
        );
        assert!(
            ledger.body.tcp_written_bytes > 0 && ledger.body.tcp_read_bytes > 0,
            "MeteredStream must record wire bytes"
        );
        let v = verify_workload_ledger(&cfg, ledger).expect("ledger verifies");
        assert_eq!(v["status"], "verified");
    }

    let archive = ArchiveIndex {
        schema: "mysticeti-c-archive-v1".to_owned(),
        run_id: cfg.run_id.clone(),
        config_sha256: None,
        observers: vec![0, 1, 2, 3],
        ledger_paths: BTreeMap::new(),
    };
    let archive_path = tmp.path().join("archive.json");
    fs::write(&archive_path, serde_json::to_vec_pretty(&archive).unwrap()).unwrap();

    let summary = verify_workload_archive(&cfg, &archive_path).expect("archive verifies");
    assert_eq!(summary["status"], "verified");
    assert!(summary["common_batch_prefix_length"].as_u64().unwrap() > 0);
    assert!(summary["common_request_prefix_length"].as_u64().unwrap() > 0);

    let pristine = fs::read(&archive_path).unwrap();
    for bad_ids in [vec![0], vec![0, 1, 2, 2, 3], vec![0, 1, 2, 3, 4]] {
        let mut bad = archive.clone();
        bad.observers = bad_ids;
        fs::write(&archive_path, serde_json::to_vec(&bad).unwrap()).unwrap();
        assert!(verify_workload_archive(&cfg, &archive_path).is_err());
    }
    let mut bad = archive.clone();
    bad.ledger_paths.insert("3".into(), cfg.observer_dir_for(2).unwrap().join("ledger.json"));
    fs::write(&archive_path, serde_json::to_vec(&bad).unwrap()).unwrap();
    assert!(verify_workload_archive(&cfg, &archive_path).is_err());
    let mut bad = archive.clone();
    bad.config_sha256 = Some("00".repeat(32));
    fs::write(&archive_path, serde_json::to_vec(&bad).unwrap()).unwrap();
    assert!(MysticetiFactory.verify_archive(&fs::read(&cfg_path).unwrap(), &archive_path).is_err());
    let mut changed_cfg = cfg.clone();
    changed_cfg.drain_us += 1;
    assert!(verify_workload_ledger(&changed_cfg, &ledgers[0]).is_err());
    let public = cfg.public_config_path.as_ref().unwrap();
    let original = fs::read(public).unwrap();
    let mut modified = original.clone();
    modified.extend_from_slice(b"\n# different archived node parameters\n");
    fs::write(public, modified).unwrap();
    assert!(verify_workload_ledger(&cfg, &ledgers[0]).is_err());
    fs::write(public, original).unwrap();
    let journal = cfg.observer_dir_for(0).unwrap().join("output.jsonl");
    let rows = fs::read(&journal).unwrap();
    fs::write(&journal, b"truncated stream").unwrap();
    assert!(verify_workload_ledger(&cfg,&ledgers[0]).is_err());
    fs::write(&journal, rows).unwrap();
    fs::write(&archive_path, pristine).unwrap();

    // Exercise common_node::execute CLI contract (--verify-workload-archive & --verify-workload-ledger)
    common_node::execute(
        [
            "--protocol",
            "mysticeti-c",
            "--config",
            cfg_path.to_str().unwrap(),
            "--verify-workload-archive",
            archive_path.to_str().unwrap(),
        ]
        .into_iter()
        .map(str::to_owned),
        "mysticeti-c",
        &[&MysticetiFactory, &MysticetiAliasFactory],
    )
    .expect("common_node archive verification succeeds");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn silent_leader_cluster_progresses_and_reopens_persisted_wal() {
    let tmp = tempfile::tempdir().unwrap();
    keygen(tmp.path(), 4).unwrap();
    let cfg_path = tmp.path().join("config.json");
    let mut cfg: MysticetiConfig =
        serde_json::from_slice(&fs::read(&cfg_path).unwrap()).unwrap();
    cfg.run_id = "22".repeat(32);
    // Authority 0 is silent from startup; {1, 2, 3} form 2f+1 quorum!
    cfg.active = Some(vec![1, 2, 3]);
    cfg.parameters_override.leader_timeout_ms = Some(120);
    cfg.parameters_override.wal_fsync = Some(true);
    cfg.client_override.load = Some(60);
    cfg.client_override.batch_interval_ms = Some(25);
    cfg.client_override.max_transactions = Some(30);

    let ledgers = run_duplex_framed_cluster(&cfg, Duration::from_millis(1_100))
        .await
        .expect("silent-leader cluster run");
    assert!(ledgers[0].body.outputs.is_empty());
    for active_id in [1usize, 2, 3] {
        assert!(
            !ledgers[active_id].body.outputs.is_empty(),
            "active replica {active_id} must commit despite silent authority 0"
        );
    }

    let archive = ArchiveIndex {
        schema: "mysticeti-c-archive-v1".to_owned(),
        run_id: cfg.run_id.clone(),
        config_sha256: None,
        observers: vec![0, 1, 2, 3],
        ledger_paths: BTreeMap::new(),
    };
    let archive_path = tmp.path().join("archive-silent.json");
    fs::write(&archive_path, serde_json::to_vec_pretty(&archive).unwrap()).unwrap();
    let summary = verify_workload_archive(&cfg, &archive_path).expect("silent archive verifies");
    assert!(summary["common_request_prefix_length"].as_u64().unwrap() > 0);

    // Reopen replica 1's persisted WAL via BlockStore::open to verify crash/restart state recovery!
    let committee = Arc::new(Committee::load(cfg.committee_path.as_ref().unwrap()).unwrap());
    let wal_file = open_file_for_wal(&ledgers[1].body.wal_path).unwrap();
    let (wal_writer, wal_reader) = walf(wal_file).unwrap();
    let metrics = Metrics::new(&prometheus::Registry::new(), Some(&committee)).0;
    let recovered = BlockStore::open(1, Arc::new(wal_reader), &wal_writer, metrics, &committee);
    assert!(
        !recovered.committed_blocks.is_empty(),
        "reopened WAL must recover committed sub-DAG blocks"
    );
    assert!(recovered.last_committed_leader.is_some());
}

#[test]
fn negative_controls_reject_forged_signatures_corrupted_wal_and_non_mysticeti_c_mode() {
    let signers = Signer::new_for_test(4);
    let committee = Committee::new_for_benchmarks(4);
    let pubkeys: Vec<[u8; 32]> = (0..4)
        .map(|i| committee.get_public_key(i).unwrap().to_bytes())
        .collect();

    let g0 = *StatementBlock::new_genesis(0).reference();
    let g1 = *StatementBlock::new_genesis(1).reference();
    let g2 = *StatementBlock::new_genesis(2).reference();
    let valid_block = StatementBlock::new_with_signer(
        0,
        1,
        vec![g0, g1, g2],
        vec![BaseStatement::Share(Transaction::new(b"tx-valid".to_vec()))],
        42,
        false,
        &signers[0],
    );
    let valid_bytes = bincode::serialize(&valid_block).unwrap();
    assert!(decode_and_verify_block(&valid_bytes, &pubkeys).is_ok());

    // 1. Wrong signer (signed by authority 1 claiming authority 0)
    let forged_block = StatementBlock::new_with_signer(
        0,
        1,
        vec![g0, g1, g2],
        vec![BaseStatement::Share(Transaction::new(b"tx-forged".to_vec()))],
        42,
        false,
        &signers[1],
    );
    let forged_bytes = bincode::serialize(&forged_block).unwrap();
    assert!(forged_block.verify(&committee).is_err());
    assert!(decode_and_verify_block(&forged_bytes, &pubkeys).is_err());

    // 2. Tampered digest byte in serialized StatementBlock
    let mut bad_digest = valid_bytes.clone();
    bad_digest[24] ^= 0x80;
    assert!(decode_and_verify_block(&bad_digest, &pubkeys).is_err());

    // 3. Corrupted WAL CRC32 & truncated WAL boundary rejected
    let tmp = tempfile::tempdir().unwrap();
    let wal_path = tmp.path().join("test.wal");
    {
        let f = open_file_for_wal(&wal_path).unwrap();
        let (mut writer, _) = walf(f).unwrap();
        writer.write(1, &valid_bytes).unwrap();
        writer.sync().unwrap();
    }
    assert!(replay_wal_file(&wal_path, &pubkeys, None, DEFAULT_WAL_MAP_SIZE).is_ok());
    // Truncated boundary inside record
    assert!(replay_wal_file(&wal_path, &pubkeys, Some(20), DEFAULT_WAL_MAP_SIZE).is_err());
    // Flip 1 payload bit -> CRC mismatch
    let mut raw_wal = fs::read(&wal_path).unwrap();
    let last = raw_wal.len() - 1;
    raw_wal[last] ^= 0x01;
    let bad_wal_path = tmp.path().join("bad.wal");
    fs::write(&bad_wal_path, &raw_wal).unwrap();
    assert!(replay_wal_file(&bad_wal_path, &pubkeys, None, DEFAULT_WAL_MAP_SIZE).is_err());

    // 4. Mysticeti-F (consensus_only = false) rejected by Mysticeti-C config builder
    keygen(tmp.path(), 4).unwrap();
    let mut cfg: MysticetiConfig =
        serde_json::from_slice(&fs::read(tmp.path().join("config.json")).unwrap()).unwrap();
    assert!(!cfg.build_public_config().unwrap().parameters.enable_synchronizer);
    cfg.parameters_override.enable_synchronizer = Some(true);
    assert!(cfg.build_public_config().unwrap().parameters.enable_synchronizer);
    cfg.parameters_override.consensus_only = Some(false);
    assert!(cfg.build_public_config().is_err());

    // 5. Tampered replica ledger signature rejected by MysticetiFactory::verify_ledger
    let cfg_bytes = fs::read(tmp.path().join("config.json")).unwrap();
    let fake_ledger = SignedReplicaLedger {
        body: delugi_mysticeti::process::ReplicaLedgerBody {
            configuration_sha256: "00".repeat(32),
            schema: "mysticeti-c-ledger-v2".to_owned(),
            provenance: Default::default(),
            run_id: "00".repeat(32),
            replica: 0,
            public_key: hex::encode(pubkeys[0]),
            wal_path: wal_path.to_string_lossy().into_owned(),
            wal_bytes: 0,
            wal_sha256: "00".repeat(32),
            output_jsonl_sha256: "00".repeat(32),
            committed_anchors: vec![],
            batches: vec![],
            outputs: vec![],
            tcp_written_bytes: 0,
            tcp_read_bytes: 0,
        },
        body_sha256: "00".repeat(32),
        signature_hex: "00".repeat(64),
    };
    let fake_path = tmp.path().join("fake-ledger.json");
    fs::write(&fake_path, serde_json::to_vec(&fake_ledger).unwrap()).unwrap();
    assert!(MysticetiFactory
        .verify_ledger(&cfg_bytes, &fake_path)
        .is_err());
}

#[test]
fn evidence_sha256_matches_known_vectors_and_streamed_file_prefix() {
    use delugi_mysticeti::wal_replay::sha2_or_blake::{sha256_hex, sha256_reader};
    use std::io::Read;
    assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    let mut known = vec![b'a'; 1_000_000];
    known.extend_from_slice(b"suffix outside evidence boundary");
    let bounded = std::io::Cursor::new(known).take(1_000_000);
    assert_eq!(sha256_reader(bounded).unwrap(), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}

#[cfg(unix)]
#[test]
fn benchmark_process_requires_installed_regular_sibling() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;
    let tmp = tempfile::tempdir().unwrap();
    let (bin, other) = (tmp.path().join("bin"), tmp.path().join("other"));
    fs::create_dir(&bin).unwrap();
    fs::create_dir(&other).unwrap();
    let executable = bin.join("mysticeti-node");
    fs::hard_link(env!("CARGO_BIN_EXE_mysticeti-node"), &executable).unwrap();
    let unrelated = other.join("mysticeti-c-native");
    fs::write(&unrelated, b"#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&unrelated, fs::Permissions::from_mode(0o700)).unwrap();
    keygen(tmp.path(), 4).unwrap();
    let config_path = tmp.path().join("config.json");
    let mut config: MysticetiConfig = serde_json::from_slice(&fs::read(&config_path).unwrap()).unwrap();
    config.benchmark_process = true;
    fs::write(&config_path, serde_json::to_vec(&config).unwrap()).unwrap();
    let output = Command::new(executable).env("PATH", &other)
        .args(["--protocol","mysticeti-c","--config",config_path.to_str().unwrap(),"--id","0"])
        .output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("expected installed native sibling"));
}
