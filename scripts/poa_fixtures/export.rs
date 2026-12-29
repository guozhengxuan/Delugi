// Appended to a scratch copy of the signed pipeline harness at the pinned revision.
// Each profile runs in its own process with the original event tie-breaking order.
use std::{env, fs, path::PathBuf, sync::OnceLock};

struct Fixture {
    name: String,
    n: Id,
    network: String,
    rate: u64,
    historical: bool,
}

fn fixture() -> &'static Fixture {
    static SCENARIO: OnceLock<Fixture> = OnceLock::new();
    SCENARIO.get_or_init(|| Fixture {
        name: env::var("POA_NAME").unwrap(),
        n: env::var("POA_N").unwrap().parse().unwrap(),
        network: env::var("POA_NETWORK").unwrap(),
        rate: env::var("POA_RATE").unwrap().parse().unwrap(),
        historical: env::var("POA_SET").unwrap() == "historical",
    })
}

impl Fixture {
    fn instance(&self) -> Digest {
        if self.historical {
            [91; 32]
        } else {
            wire::hash(&("delugi/poa-holdout-v1", self.name.as_str()))
        }
    }

    fn delay(&self, from: Id, to: Id, default: u64) -> u64 {
        // One-way milliseconds from the pinned regional replay matrix. Holdout
        // uses striped placement and a fixed per-link offset to preserve FIFO.
        const LINKS: [[u64; 4]; 4] = [
            [1, 80, 91, 32],
            [80, 1, 7, 97],
            [91, 7, 1, 111],
            [32, 97, 111, 1],
        ];
        let old_region = |id| match id {
            0..=12 => 1,
            13..=25 => 2,
            26..=37 => 0,
            _ => 3,
        };
        match self.network.as_str() {
            "uniform" => default,
            "skew" => default + 5 * u64::from((to * 13 + from * 41) % 7),
            "regional" => LINKS[old_region(from)][old_region(to)],
            "near" => 8 + u64::from((from * 17 + to * 23 + 7) % 11),
            "striped" => {
                LINKS[from as usize % 4][to as usize % 4] + u64::from((from * 19 + to * 13 + 3) % 5)
            }
            _ => panic!("unknown schedule"),
        }
    }

    fn workload(&self, run: &mut Harness, rounds: u64) {
        if self.historical {
            if self.rate == 0 {
                run.workload(rounds + 2, DELTA);
            } else {
                let interval = 1000 * u64::from(self.n) / self.rate;
                for id in 0..self.n {
                    run.schedule(20, Event::Start(id));
                    let offset = u64::from(id) * interval / u64::from(self.n);
                    for height in 1..=5000 / interval {
                        run.schedule(offset + (height - 1) * interval, Event::Produce(id, height));
                    }
                }
            }
        } else {
            // Fixed global arrival rate even when n does not divide rate.
            // The initial 400 ms covers a full low-rate rotation plus one hop.
            let n = u64::from(self.n);
            for j in 0..5 * self.rate {
                run.schedule(
                    1 + j * 1000 / self.rate,
                    Event::Produce((j % n) as Id, 1 + j / n),
                );
            }
            for id in 0..self.n {
                run.schedule(400, Event::Start(id));
            }
        }
    }
}

#[test]
fn export_signed_proposals() {
    let case = fixture();
    let n = case.n;
    let rounds = 8;
    let mut run = Harness::with_members(n, rounds, OrderingSchedule::Recovery);
    case.workload(&mut run, rounds);
    run.advance_until(|h| {
        h.nodes
            .iter()
            .all(|node| node.ordering.last_delivered() >= rounds)
    });
    assert_eq!(run.rejected, 0);
    let out = PathBuf::from(env::var_os("POA_OUTPUT").unwrap());
    for r in 1..=rounds {
        let leader = ((r - 1) % u64::from(n)) as Id;
        let proposals = run.sends(leader, "PROPOSE", r);
        assert_eq!(proposals.len(), 1);
        assert!(proposals[0].to.is_none());
        let Packet::Ordering(msg @ Message::Propose(p)) = &proposals[0].packet else {
            unreachable!()
        };
        assert_eq!(p.header.body.round, r);
        let bytes = run.committee.encode(msg).unwrap();
        let decoded: Message = run.committee.decode(&bytes).unwrap();
        assert_eq!(&decoded, msg);
        assert_eq!(run.committee.encode(&decoded).unwrap(), bytes);
        run.committee
            .verify_proposal(p, |round, x, proof| run.availability.q(round, x, proof))
            .unwrap();
        let d = wire::proposal_digest(&p.header.body);
        for id in 0..n {
            assert_eq!(run.commits[&(id, r)].1, d);
            assert_eq!(run.sends(id, "VOTE", r).len(), 1);
            assert_eq!(run.sends(id, "CER", r).len(), 1);
        }
        let proof: AvailabilityProof = run.committee.decode(&p.witness).unwrap();
        assert_eq!(proof.pool.len(), (n - (n - 1) / 3) as usize);
        let diversity: usize = (0..n as usize)
            .map(|k| {
                proof
                    .pool
                    .iter()
                    .map(|obs| wire::encode(&obs.body.coordinates[k]).unwrap())
                    .collect::<BTreeSet<_>>()
                    .len()
            })
            .sum();
        fs::write(out.join(format!("r{r}.bin")), &bytes).unwrap();
        println!(
            "POA_ROW {}",
            serde_json::json!({
                "round":r, "bytes":bytes.len(), "proposal_ms":proposals[0].at,
                "m":proof.pool.len(), "U":diversity
            })
        );
    }
}
