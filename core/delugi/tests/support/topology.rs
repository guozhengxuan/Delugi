//! Deterministic network order statistics at the actual frozen-pool boundary.
use super::*;
use std::collections::BTreeSet;

fn november_links() -> Links {
    let source: Value = serde_json::from_str(include_str!(
        "../../../../benchmarks/results/delta-wan-2026-11-18/network-matrix.json"
    ))
    .unwrap();
    let mut rtt_us = [[0; 4]; 4];
    for row in source["directed_rtt"].as_array().unwrap() {
        let i = row["from"].as_u64().unwrap() as usize;
        let j = row["to"].as_u64().unwrap() as usize;
        rtt_us[i][j] = (1000.0 * row["median_ms"].as_f64().unwrap()).round() as u64;
    }
    std::array::from_fn(|i| {
        std::array::from_fn(|j| {
            if i != j {
                assert!(rtt_us[i][j] > 0 && rtt_us[j][i] > 0);
            }
            (rtt_us[i][j] + rtt_us[j][i]) / 4
        })
    })
}

struct Sample {
    round: u64,
    leader: Id,
    batch: u64,
    report: u64,
    first: u64,
    second: u64,
    first_snapshot: u64,
    second_snapshot: u64,
    freeze: u64,
    proposal: u64,
    rank_first: u64,
    rank_second: u64,
}

fn summary(rows: &[&Sample]) -> Value {
    let ms = |f: fn(&Sample) -> i64| {
        rows.iter().map(|r| f(r)).sum::<i64>() as f64 / (1000.0 * rows.len() as f64)
    };
    json!({
        "batches": rows.len(),
        "distinct_first_including_proposals":rows.iter().map(|r|r.round).collect::<BTreeSet<_>>().len(),
        "report_already_in_flight_at_broadcast": rows.iter().filter(|r|r.report < r.batch).count(),
        "batch_to_productive_report_ms":ms(|r|r.report as i64-r.batch as i64),
        "report_to_first_remote_obs_ms":ms(|r|(r.first-r.report) as i64),
        "report_to_first_responder_snapshot_ms":ms(|r|(r.first_snapshot-r.report) as i64),
        "first_responder_snapshot_to_remote_obs_ms":ms(|r|(r.first-r.first_snapshot) as i64),
        "report_to_second_responder_snapshot_ms":ms(|r|(r.second_snapshot-r.report) as i64),
        "second_responder_snapshot_to_remote_obs_ms":ms(|r|(r.second-r.second_snapshot) as i64),
        "first_to_second_remote_obs_ms":ms(|r|(r.second-r.first) as i64),
        "second_remote_obs_to_freeze_ms":ms(|r|(r.freeze-r.second) as i64),
        "report_to_freeze_ms":ms(|r|(r.freeze-r.report) as i64),
        "freeze_to_proposal_ms":ms(|r|(r.proposal-r.freeze) as i64),
        "batch_to_first_proposal_ms":ms(|r|(r.proposal-r.batch) as i64),
        "predicted_first_remote_rtt_ms":ms(|r|r.rank_first as i64),
        "predicted_second_remote_rtt_ms":ms(|r|r.rank_second as i64)
    })
}

fn study(links: Links) -> Value {
    let mut h = Harness::new(links, 1350, 64);
    h.audit_eligibility = false; // Only the older eligibility diagnostic needs a scan of all prior batches.
    for id in 0..N {
        h.schedule(0, Event::Start(id));
    }
    for slot in 0..1000 {
        let id = (slot % 4) as Id;
        // Each origin visits all ten phases equally across its 250 batches.
        let phase = (7 * (slot / 4) + 3 * u64::from(id)) % 10;
        let at = 2_000_000 + slot * 10_000 + phase * 1000 + 500;
        h.schedule(at, Event::Produce(id, slot / 4 + 1, "phase_sweep".into()));
    }
    h.run(16_000_000);
    let mut rows = Vec::new();
    for b in &h.batches {
        assert!(h.execution.contains_key(&(b.origin, b.origin, b.height)));
        let p = h
            .proposals
            .iter()
            .filter(|p| p.descriptor.targets[b.origin as usize].height >= b.height)
            .min_by_key(|p| (p.at, p.round))
            .unwrap();
        let i = &h.inputs[&p.round];
        let remote = &h.remote_pool_arrivals[&p.round];
        assert_eq!(remote.len(), 2);
        assert_eq!(i.report_at, h.snapshot_at[&(p.leader, p.round)]);
        let actual: BTreeSet<_> = i.pool.iter().map(|o| o.signer).collect();
        assert_eq!(actual, BTreeSet::from([p.leader, remote[0].0, remote[1].0]));
        let mut rtts: Vec<_> = (0..N)
            .filter(|peer| *peer != p.leader)
            .map(|peer| {
                links[p.leader as usize][peer as usize] + links[peer as usize][p.leader as usize]
            })
            .collect();
        rtts.sort_unstable();
        assert_eq!(remote[0].1 - i.report_at, rtts[0]);
        assert_eq!(remote[1].1 - i.report_at, rtts[1]);
        for &(signer, arrival) in remote {
            let snapshot = h.snapshot_at[&(signer, p.round)];
            assert_eq!(
                snapshot - i.report_at,
                links[p.leader as usize][signer as usize]
            );
            assert_eq!(
                arrival - snapshot,
                links[signer as usize][p.leader as usize]
            );
        }
        // The leader's collect() installs the frozen pool on its third distinct
        // signature. The same virtual-time handler constructs the verified input.
        assert_eq!(remote[1].1, i.fixed_at);
        assert!(i.fixed_at <= p.at && b.at <= p.at);
        rows.push(Sample {
            round: p.round,
            leader: p.leader,
            batch: b.at,
            report: i.report_at,
            first: remote[0].1,
            second: remote[1].1,
            first_snapshot: h.snapshot_at[&(remote[0].0, p.round)],
            second_snapshot: h.snapshot_at[&(remote[1].0, p.round)],
            freeze: i.fixed_at,
            proposal: p.at,
            rank_first: rtts[0],
            rank_second: rtts[1],
        });
    }
    assert_eq!(rows.len(), 1000);
    let per_leader: Vec<_> = (0..N)
        .map(|id| {
            let group: Vec<_> = rows.iter().filter(|r| r.leader == id).collect();
            if group.is_empty() {
                json!({"leader":id, "batches":0})
            } else {
                json!({"leader":id, "summary":summary(&group)})
            }
        })
        .collect();
    json!({"one_way_us":links,"batch_weighted":summary(&rows.iter().collect::<Vec<_>>()),"by_first_including_leader":per_leader})
}

#[test]
#[ignore = "signed-core virtual-time topology study; choose a local DELUGI_TOPOLOGY_REPORT path"]
fn report_topology() {
    let links = november_links();
    let same =
        |delay| std::array::from_fn(|i| std::array::from_fn(|j| if i == j { 0 } else { delay }));
    let mean = (links.iter().flatten().sum::<u64>() + 6) / 12;
    let results = json!({
        "unit":"ms except for one_way_us matrices","nodes":4,"delta_bound_ms":1000,"committee_order":["Singapore","Frankfurt","London","Seoul"],
        "offered_batches_per_second":100,"transactions_per_batch":1,"batches":1000,"chunk_capacity":64,
        "nov18_symmetric_rtt_proxy":study(links),"uniform_mean_link":study(same(mean)), "uniform_10ms":study(same(10_000))
    });
    std::fs::write(
        std::env::var("DELUGI_TOPOLOGY_REPORT").unwrap(),
        serde_json::to_vec_pretty(&results).unwrap(),
    )
    .unwrap();
}
