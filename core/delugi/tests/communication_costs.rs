//! Count production protocol messages and signed availability evidence by original opportunity.
use delugi_core::{
    availability::{AvailabilityConfig, AvailabilityProof},
    composed,
    end_to_end::{self, Config, Run},
    wire::{self, Committee},
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

// Strip only the vectors charged to x and pi, re-serialize complete native
// messages, and compare both the full sizes and the removed bytes to send rows.
fn check_ordering_attachments(run: &Run, round: u64, proposal: &wire::Proposal) {
    let n = run.nodes.len();
    let mut proposals = 0;
    let mut voters = BTreeSet::new();
    for frame in &run.messages {
        let msg = &frame["message"];
        let proposal_event = msg
            .get("Propose")
            .is_some_and(|p| p["header"]["body"]["round"] == round);
        let vote_event = msg
            .get("Vote")
            .is_some_and(|v| v["vote"]["body"]["round"] == round);
        if !proposal_event && !vote_event {
            continue;
        }
        let mut message: wire::Message = serde_json::from_value(msg.clone()).unwrap();
        let full = wire::encode(&message).unwrap().len();
        let (kind, expected_removed) = match &mut message {
            wire::Message::Propose(p) => {
                assert_eq!(p, proposal);
                proposals += 1;
                p.value.clear();
                p.witness.clear();
                ("PROPOSE", proposal.value.len() + proposal.witness.len())
            }
            // Exhaustive fields ensure a future change to the VOTE wire shape
            // also changes this cost witness. A header commits to pi by hash.
            wire::Message::Vote {
                vote,
                header,
                value,
            } => {
                assert!(voters.insert(vote.signer));
                assert_eq!(header.as_ref(), Some(&proposal.header));
                let attachment = value.as_mut().unwrap();
                assert_eq!(attachment, &proposal.value);
                attachment.clear();
                ("VOTE", proposal.value.len())
            }
            _ => unreachable!(),
        };
        assert_eq!(
            full - wire::encode(&message).unwrap().len(),
            expected_removed
        );
        let copies: Vec<_> = run
            .sends
            .iter()
            .filter(|s| {
                !s.injected_duplicate
                    && s.index == round
                    && s.kind == kind
                    && frame["from"] == s.from
            })
            .collect();
        assert_eq!(copies.len(), n - 1);
        for s in copies {
            assert_eq!(s.bytes, full);
            assert_eq!(s.x_bytes, proposal.value.len());
            assert_eq!(
                s.pi_bytes,
                if kind == "PROPOSE" {
                    proposal.witness.len()
                } else {
                    0
                }
            );
        }
    }
    assert_eq!(proposals, 1);
    assert_eq!(voters.len(), n);
}

fn opportunity(run: &Run, round: u64) -> Value {
    let cfg = &run.config;
    let n = cfg.nodes as usize;
    let leader = (round as usize - 1) % n;
    let live: Vec<_> = run
        .nodes
        .iter()
        .filter(|node| Some(node.id) != cfg.silent)
        .collect();
    let committee = Committee::new(
        [23; 32],
        (0..cfg.nodes)
            .map(|id| wire::fixture_key(id).public)
            .collect(),
    )
    .unwrap();
    let availability = AvailabilityConfig::new(committee.clone(), cfg.chunk_capacity).unwrap();
    let mut bytes_by_kind = BTreeMap::<&str, usize>::new();
    let mut descriptor_copies = 0;
    let mut witness_copies = 0;
    // Each row is one actual non-self recipient. HISTORY3(h) and CLOSED(h)
    // are already charged to opportunity h+3 in the composed simulator.
    for send in run
        .sends
        .iter()
        .filter(|s| s.index == round && !s.injected_duplicate)
    {
        if ["BATCH", "DATA", "FETCH"].contains(&send.kind.as_str()) {
            continue;
        }
        *bytes_by_kind.entry(&send.kind).or_default() += send.bytes;
        descriptor_copies += send.x_bytes;
        witness_copies += send.pi_bytes;
    }
    let mut reports = Vec::new();
    let mut remote_observers = BTreeSet::new();
    let mut descriptor = 0;
    let mut witness = 0;
    let mut pool = 0;
    let mut collection_wire = 0;
    for frame in &run.messages {
        let msg = &frame["message"];
        if msg
            .get("Report")
            .is_some_and(|r| r["base"]["opportunity"] == round)
        {
            let composed::Message::Report { base, request } =
                serde_json::from_value(msg.clone()).unwrap()
            else {
                unreachable!()
            };
            collection_wire += (n - 1)
                * wire::encode(&composed::Message::Report {
                    base: base.clone(),
                    request: request.clone(),
                })
                .unwrap()
                .len();
            availability.verify_report(&request, &base).unwrap();
            assert_eq!(request.signer as usize, leader);
            reports.push(base);
        } else if msg
            .get("Observation")
            .is_some_and(|o| o["body"]["opportunity"] == round)
        {
            let composed::Message::Observation(obs) = serde_json::from_value(msg.clone()).unwrap()
            else {
                unreachable!()
            };
            assert_eq!(frame["to"], leader);
            collection_wire += wire::encode(&composed::Message::Observation(obs.clone()))
                .unwrap()
                .len();
            assert_eq!(obs, run.nodes[obs.signer as usize].observations[&round]);
            assert!(remote_observers.insert(obs.signer));
        } else if msg
            .get("Propose")
            .is_some_and(|p| p["header"]["body"]["round"] == round)
        {
            let wire::Message::Propose(p) = serde_json::from_value(msg.clone()).unwrap() else {
                unreachable!()
            };
            committee
                .verify_proposal(&p, |r, x, pi| availability.q(r, x, pi))
                .unwrap();
            check_ordering_attachments(run, round, &p);
            let x = availability.decode_descriptor(&p.value).unwrap();
            assert!(x.targets.iter().all(|cp| cp.height == cfg.rounds));
            let proof: AvailabilityProof = committee.decode(&p.witness).unwrap();
            assert!(proof.sources.is_empty());
            let signers = proof
                .pool
                .iter()
                .map(|obs| obs.signer)
                .collect::<BTreeSet<_>>();
            assert_eq!(signers.len(), n - (n - 1) / 3);
            assert!(proof
                .pool
                .iter()
                .all(|o| o == &run.nodes[o.signer as usize].observations[&round]));
            (descriptor, witness, pool) = (p.value.len(), p.witness.len(), signers.len());
        }
    }
    let observes: Vec<_> = live
        .iter()
        .filter_map(|node| node.observations.get(&round))
        .collect();
    assert_eq!(
        reports.len(),
        usize::from(cfg.silent != Some(leader as u32))
    );
    if let Some(base) = reports.first() {
        assert_eq!(observes.len(), live.len());
        for o in &observes {
            availability.verify_observation(base, o).unwrap();
            assert!(o.signer as usize == leader || remote_observers.contains(&o.signer));
        }
        assert!(run.commits.contains_key(&(live[0].id, round)));
        assert_eq!(remote_observers.len() + 1, observes.len());
        assert_eq!(witness_copies, (n - 1) * witness);
        assert_eq!(descriptor_copies, (1 + live.len()) * (n - 1) * descriptor);
    } else {
        assert!(observes.is_empty() && remote_observers.is_empty() && witness == 0);
    }
    let output: Vec<_> = live[0]
        .materialized_batches
        .iter()
        .filter(|b| b.round == round)
        .collect();
    for node in &live {
        assert_eq!(node.materialized_batches, live[0].materialized_batches);
    }
    let raw_payload_bytes: usize = output.iter().map(|b| b.payload.len()).sum();
    let mut reqs = BTreeSet::new();
    let mut useful_bytes = 0;
    for b in &output {
        let txs: Vec<composed::Transaction> = wire::decode(&b.payload).unwrap();
        for tx in txs {
            assert!(reqs.insert(tx.id));
            useful_bytes += tx.bytes.len();
        }
    }
    let report_bytes = bytes_by_kind.get("REPORT").copied().unwrap_or_default();
    let obs_bytes = bytes_by_kind.get("OBS").copied().unwrap_or_default();
    assert_eq!(report_bytes + obs_bytes, collection_wire);
    let snapshots = run
        .trace
        .iter()
        .filter(|e| e["event"] == "observation_snapshot" && e["round"] == round)
        .count();
    assert_eq!(snapshots, observes.len());
    let metadata: usize = bytes_by_kind.values().sum();
    let batch_sends: Vec<_> = run
        .sends
        .iter()
        .filter(|s| s.kind == "BATCH" && !s.injected_duplicate)
        .collect();
    let broadcast_payload = batch_sends.iter().map(|s| s.payload_bytes).sum::<usize>();
    assert_eq!(
        batch_sends.len(),
        live.len() * (cfg.rounds as usize) * (n - 1)
    );
    if round == 1 && !reports.is_empty() {
        assert_eq!(output.len(), live.len() * cfg.rounds as usize);
        assert_eq!(broadcast_payload, raw_payload_bytes * (n - 1));
    }
    json!({"n":n,"producer_height":cfg.rounds,"opportunity":round,"silent":cfg.silent,
        "base_identity":reports.first().map(|b| b.identity),"report_signatures":reports.len(),"obs_signatures_including_self":observes.len(),
        "obs_remote_senders":remote_observers.len(),"frozen_pool":pool,
        "report_plus_obs_bytes":report_bytes+obs_bytes,"descriptor_bytes":descriptor,"witness_bytes":witness,
        "descriptor_copy_bytes":descriptor_copies,"witness_copy_bytes":witness_copies,
        "ordering_control_bytes":metadata-report_bytes-obs_bytes-descriptor_copies-witness_copies,
        "total_metadata_bytes":metadata,"wire_bytes_by_kind":bytes_by_kind,"output_batches":output.len(),
        "exact_output_payload_bytes":raw_payload_bytes,"unique_useful_output_bytes":useful_bytes,
        "workload_batch_payload_copy_bytes":broadcast_payload})
}

#[test]
fn signed_costs_per_opportunity() {
    let mut rows = Vec::new();
    for nodes in [4, 7] {
        for height in [1, 7, 31] {
            let run = end_to_end::run(Config {
                nodes,
                rounds: height,
                until: 140,
                transactions_per_batch: 1,
                transaction_bytes: 64,
                ..Config::default()
            })
            .unwrap();
            rows.push(opportunity(&run, 1));
            if height == 7 {
                rows.push(opportunity(&run, 6));
            }
        }
    }
    let failure = end_to_end::run(Config {
        rounds: 4,
        until: 800,
        silent: Some(0),
        transactions_per_batch: 1,
        transaction_bytes: 64,
        ..Config::default()
    })
    .unwrap();
    rows.push(opportunity(&failure, 1));
    if let Some(path) = std::env::var_os("DELUGI_COMMUNICATION_REPORT") {
        std::fs::write(path, serde_json::to_string_pretty(&rows).unwrap() + "\n").unwrap();
    }
}
