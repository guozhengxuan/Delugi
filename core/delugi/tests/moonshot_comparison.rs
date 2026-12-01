//! Compare ordering with pre-ready fixed values on the same regional links as Commit Moonshot.
use delugi_core::replica::{Effect, OrderingSchedule, Replica};
use delugi_core::scanner::Status;
use delugi_core::wire::{self, Committee, Digest, Id, Message, ResourceProfile};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const N: Id = 16;
const ROUNDS: u64 = 16;
const FAULTY: [Id; 5] = [0, 3, 6, 9, 12];

fn links() -> [[u64; 4]; 4] {
    let rtts: Value = serde_json::from_str(include_str!(
        "../../../benchmarks/results/delta-wan-2026-11-18/network-matrix.json"
    ))
    .unwrap();
    let mut measured = [[0; 4]; 4];
    for row in rtts["directed_rtt"].as_array().unwrap() {
        measured[row["from"].as_u64().unwrap() as usize][row["to"].as_u64().unwrap() as usize] =
            (1000.0 * row["median_ms"].as_f64().unwrap()).round() as u64;
    }
    std::array::from_fn(|i| {
        std::array::from_fn(|j| {
            if i == j {
                return 1000;
            }
            assert!(measured[i][j] > 0 && measured[j][i] > 0);
            (measured[i][j] + measured[j][i]) / 4
        })
    })
}

fn valid(view: u64, value: &[u8], evidence: &[u8]) -> bool {
    evidence == b"ready"
        && ["value", "X", "Y"]
            .iter()
            .any(|tag| value == format!("{tag}-{view}").as_bytes())
}

fn study(faulty: &[Id]) -> Value {
    let network = links();
    let bound = 5 * *network.iter().flatten().max().unwrap();
    let honest: Vec<_> = (0..N).filter(|id| !faulty.contains(id)).collect();
    let committee = Committee::with_profile(
        [187; 32],
        (0..N).map(|id| wire::fixture_key(id).public).collect(),
        ResourceProfile::Complete32MibN31V1,
    )
    .unwrap();
    let mut replicas: Vec<_> = (0..N)
        .map(|id| {
            let inputs = (1..=ROUNDS)
                .filter(|r| (r - 1) % u64::from(N) == u64::from(id))
                .map(|r| (r, (format!("value-{r}").into_bytes(), b"ready".to_vec())))
                .collect();
            let mut replica = Replica::new(
                committee.clone(),
                id,
                wire::fixture_key(id),
                bound,
                inputs,
                valid,
            );
            replica
                .configure_ordering(OrderingSchedule::Canonical)
                .unwrap();
            replica
        })
        .collect();
    enum Event {
        Start,
        Wake,
        Receive(Vec<u8>),
    }
    let mut queue = BTreeMap::new();
    let mut serial = 0u64;
    for id in 0..N {
        queue.insert((0, serial), (id, Event::Start));
        serial += 1;
    }
    let mut first = BTreeMap::new();
    let mut commits = BTreeMap::new();
    let mut deliveries = BTreeMap::new();
    let mut votes: BTreeMap<(u64, Digest), BTreeSet<Id>> = BTreeMap::new();
    let mut branches = BTreeMap::new();
    while let Some(((at, _), (from, event))) = queue.pop_first() {
        assert!(
            at <= 120_000_000 && serial < 1_000_000,
            "missing progress at t={at}"
        );
        let node = &mut replicas[from as usize];
        let effects = match event {
            Event::Start => node.start(at),
            Event::Wake => node.tick(at),
            Event::Receive(bytes) => node.receive(at, committee.decode(&bytes).unwrap()),
        }
        .unwrap();
        for event in effects {
            match event {
                Effect::Wake { at } => {
                    queue.insert((at, serial), (from, Event::Wake));
                    serial += 1;
                }
                Effect::DirectCommit { round, digest } if honest.contains(&from) => {
                    assert!(commits.insert((round, from), (digest, at)).is_none());
                }
                Effect::Deliver(delivery) if honest.contains(&from) => {
                    assert!(deliveries.insert((delivery.round, from), at).is_none());
                }
                Effect::Send { to, message } => {
                    let is_faulty = faulty.contains(&from);
                    // Faulty nodes track incoming progress to construct authenticated
                    // proposals with real mature history. Only their equivocations leave.
                    if is_faulty && !matches!(message, Message::Propose(_)) {
                        continue;
                    }
                    let recipients = to.map_or_else(|| (0..N).collect(), |id| vec![id]);
                    let mut bytes = committee.encode(&message).unwrap();
                    let mut second = None;
                    if let Message::Propose(p) = &message {
                        let round = p.header.body.round;
                        assert_eq!(u64::from(from), (round - 1) % u64::from(N));
                        if is_faulty {
                            let fork = |tag| {
                                let mut p = p.clone();
                                p.value = format!("{tag}-{round}").into_bytes();
                                p.header.body.value_hash = wire::hash(&p.value);
                                p.header =
                                    wire::sign(&wire::fixture_key(from), from, p.header.body);
                                committee.verify_proposal(&p, valid).unwrap();
                                let id = wire::proposal_digest(&p.header.body);
                                (id, committee.encode(&Message::Propose(p)).unwrap())
                            };
                            let (x, encoded_x) = fork("X");
                            let (y, encoded_y) = fork("Y");
                            branches.insert(round, (x, y));
                            bytes = encoded_x;
                            second = Some(encoded_y);
                        } else {
                            committee.verify_proposal(p, valid).unwrap();
                            assert!(first
                                .insert(round, (wire::proposal_digest(&p.header.body), at))
                                .is_none());
                        }
                    } else if let Message::Vote { vote, .. } = &message {
                        committee.verify_statement(vote).unwrap();
                        assert_eq!(vote.signer, from);
                        votes
                            .entry((vote.body.round, vote.body.digest.unwrap()))
                            .or_default()
                            .insert(from);
                    }
                    let split_order: Vec<_> = (1..N)
                        .map(|i| (from + i) % N)
                        .filter(|id| honest.contains(id))
                        .collect();
                    for to in recipients {
                        if from == to || (is_faulty && faulty.contains(&to)) {
                            continue;
                        }
                        let body = if let Some(y) = &second {
                            if split_order[..5].contains(&to) {
                                &bytes
                            } else {
                                y
                            }
                        } else {
                            &bytes
                        };
                        let delay = network[(from % 4) as usize][(to % 4) as usize];
                        queue.insert((at + delay, serial), (to, Event::Receive(body.clone())));
                        serial += 1;
                    }
                }
                _ => {}
            }
        }
        if honest
            .iter()
            .all(|id| replicas[*id as usize].last_delivered() >= ROUNDS)
        {
            break;
        }
    }
    let mut rows = Vec::new();
    for round in 1..=ROUNDS {
        let leader = ((round - 1) % u64::from(N)) as Id;
        if faulty.contains(&leader) {
            let (x, y) = branches[&round];
            let get = |digest| votes.get(&(round, digest)).cloned().unwrap_or_default();
            assert_eq!((get(x).len(), get(y).len()), (5, 6));
            for id in &honest {
                assert_eq!(replicas[*id as usize].statuses()[&round], Status::Skip);
                assert!(!commits.contains_key(&(round, *id)));
            }
            rows.push(json!({"round":round,"leader":leader,"split_vote_counts":[get(x).len(),get(y).len()]}));
        } else {
            let (digest, proposed) = first[&round];
            let mut direct = Vec::new();
            let mut ordered = Vec::new();
            for id in &honest {
                let (actual, time) = commits[&(round, *id)];
                assert_eq!(actual, digest);
                direct.push(time);
                ordered.push(deliveries[&(round, *id)]);
            }
            rows.push(json!({"round":round,"leader":leader,"proposal":proposed,"direct":direct,"delivery":ordered}));
        }
    }
    for &id in &honest {
        assert_eq!(
            replicas[id as usize].deliveries(),
            replicas[honest[0] as usize].deliveries()
        );
    }
    json!({"n":N,"region_assignment":"validator_id % 4","unit":"microseconds","one_way":network,
           "delay_bound":bound,"faulty":faulty,"honest":honest,"rounds":rows})
}

#[test]
#[ignore = "signed 16-validator regional ordering replay"]
fn regional_prepared_proposal_survival() {
    let report = json!({"healthy":study(&[]),"five-split-leaders":study(&FAULTY)});
    if let Ok(path) = std::env::var("DELUGI_MOONSHOT_COMPARISON_REPORT") {
        std::fs::write(path, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
    }
}
