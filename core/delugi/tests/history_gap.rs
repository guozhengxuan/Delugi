//! Reachable ordering traces with an increasing unresolved interval and three recovery leaders.
use delugi_core::history::{self, Entry, History};
use delugi_core::scanner::Status;
use delugi_core::simulation::{self, Config, DelayRule, Run};
use delugi_core::slot::Terminal;
use delugi_core::wire::{self, Committee, Message, Proposal};
use serde_json::json;

fn proposal(run: &Run, round: u64) -> &Proposal {
    run.messages
        .iter()
        .find_map(|sent| match &sent.message {
            Message::Propose(p) if p.header.body.round == round => Some(p),
            _ => None,
        })
        .unwrap()
}

#[test]
fn compact_evidence_covers_long_unresolved_gaps() {
    let committee = Committee::new(
        [2; 32],
        (0..4).map(|id| wire::fixture_key(id).public).collect(),
    )
    .unwrap();
    let mut previous_sizes = None;
    for gap in [1_u64, 8, 32, 52] {
        let horizon = 3 + gap;
        let round = horizon + 3;
        // Postpone network copies of full proposals in the gap. All other packets
        // arrive in five ticks. Local self-delivery and the real timers stay enabled.
        let schedule = Config {
            delta: 5,
            bound: 10,
            rounds: round,
            until: (gap + 8) * 25 + 80,
            delays: (4..=horizon)
                .map(|j| DelayRule {
                    from: None,
                    to: None,
                    kind: Some("PROPOSE".into()),
                    round: Some(j),
                    extra: 10000,
                })
                .collect(),
            ..Config::default()
        };
        let run = simulation::run(schedule.clone()).unwrap();
        let first_anchor_commit = (0..4)
            .map(|id| run.direct_commits[&(id, horizon + 1)])
            .min()
            .unwrap();
        let before = simulation::run(Config {
            until: first_anchor_commit - 1,
            ..schedule
        })
        .unwrap();
        for node in &before.nodes {
            assert!(node.current_round() >= horizon);
            assert_eq!(node.last_delivered(), 3);
            for j in 4..=horizon {
                assert_eq!(
                    node.statuses().get(&j).unwrap_or(&Status::Undecided),
                    &Status::Undecided
                );
            }
        }

        let p = proposal(&run, round);
        committee
            .verify_proposal(p, |r, x, pi| {
                let expected = simulation::input(r);
                x == expected.0 && pi == expected.1
            })
            .unwrap();
        let History::Evidence {
            reports,
            pivot,
            proof,
            previous,
        } = &p.history
        else {
            panic!("the recovery proposal requires complete authenticated history");
        };
        assert_eq!((*pivot, reports.len(), previous.len()), (3, 3, 2));
        let mut report_sizes = Vec::new();
        for header in reports {
            let signer = &run.nodes[header.signer as usize];
            let report = &signer.own_reports()[&horizon];
            assert_eq!(header, &report.header);
            if header.signer != p.header.signer {
                assert!(run.messages.iter().any(|sent| sent.from == header.signer
                    && sent.to == Some(p.header.signer)
                    && matches!(&sent.message, Message::History3(r) if r == report)));
            }
            assert_eq!(
                header
                    .body
                    .positives
                    .iter()
                    .map(|p| p.0)
                    .collect::<Vec<_>>(),
                [3, 2, 1]
            );
            history::verify_report(&committee, report).unwrap();
            report_sizes.push(
                wire::encode(&Message::History3(report.clone()))
                    .unwrap()
                    .len(),
            );
            for j in 4..=horizon {
                assert!(history::negative(&header.body, j));
                assert_eq!(signer.terminal(j), Terminal::NoCer);
            }
        }
        let retained: Vec<_> = proof
            .iter()
            .chain(previous.iter().filter_map(|(_, p)| p.as_ref()))
            .collect();
        assert_eq!(retained.len(), 3);
        for cert in &retained {
            history::verify_proof(&committee, cert).unwrap();
            let j = cert.cer.body.round;
            let digest = wire::proposal_digest(&proposal(&run, j).header.body);
            assert_eq!(cert.cer.body.digest, Some(digest));
            assert_eq!(p.header.body.entries.entry(j), Some(Entry::Cer(digest)));
            assert_eq!(cert.triggers.len(), 3);
            for trigger in &cert.triggers {
                assert!(run.messages.iter().any(
                    |sent| matches!(&sent.message, Message::Vote { vote, .. } if vote == trigger)
                ));
            }
        }
        for j in 4..=horizon {
            assert_eq!(p.header.body.entries.entry(j), Some(Entry::NoCer));
            for node in &run.nodes {
                assert_eq!(node.statuses().get(&j), Some(&Status::Skip));
            }
        }
        let expected: Vec<_> = (1..=3).chain(horizon + 1..=round).collect();
        for (id, node) in run.nodes.iter().enumerate() {
            assert_eq!(
                node.deliveries()
                    .iter()
                    .map(|d| d.round)
                    .collect::<Vec<_>>(),
                expected
            );
            assert!((horizon + 1..=round).all(|j| run.direct_commits.contains_key(&(id as u32, j))));
        }
        let complete = wire::encode(&Message::Propose(p.clone())).unwrap().len();
        let input = p.value.len() + p.witness.len();
        let compact = wire::encode(&p.history).unwrap().len();
        let signed_header = wire::encode(&p.header).unwrap().len();
        assert!(report_sizes.iter().all(|s| *s == report_sizes[0]));
        let sizes = (compact, complete - input, signed_header, report_sizes[0]);
        if let Some(first) = previous_sizes {
            assert_eq!(first, sizes, "encoded decision metadata grew with the gap");
        }
        previous_sizes = Some(sizes);
        let recovered_at = (0..4)
            .map(|id| run.direct_commits[&(id, round)])
            .max()
            .unwrap();
        let total_control: usize = run
            .sends
            .iter()
            .filter(|send| send.sent_at <= recovered_at)
            .map(|send| send.bytes - send.x_bytes - send.pi_bytes)
            .sum();
        println!(
            "{}",
            json!({
                "gap":gap,"horizon":horizon,"round":round,"pivot":pivot,"report_headers":reports.len(),
                "retained_cer_proofs":retained.len(),"triggers_in_each_retained_proof":3,
                "single_full_history3_message_bytes":sizes.3, "compact_history_attachment_bytes":compact,
                "signed_header_bytes":signed_header,"proposal_control_and_framing_bytes":complete-input,
                "proposal_x_plus_pi_bytes":input,"complete_propose_message_bytes":complete,
                "all_nonself_control_and_framing_bytes_from_start_to_recovery":total_control,
                "per_index_checks_per_replica":gap,"recovered_at_tick":recovered_at,
            })
        );
    }
}
