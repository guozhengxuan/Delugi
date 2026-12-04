//! Socket-free independent checkpoint probes of the paper-port engine.
use delugi_moonshot::consensus::{MoonshotEngine, StepOutcome};
use delugi_moonshot::types::{
    sha256, Block, Committee, PrepareQC, PrepareVote, Proposal, TimeoutCertificate, TimeoutMsg,
    ValidatorKeypair, VoteKind, WireMessage,
};

fn qc(k: VoteKind, b: &Block, keys: &[ValidatorKeypair]) -> PrepareQC {
    let votes = [0, 2, 3]
        .into_iter()
        .map(|i| {
            let signed = PrepareVote::new_signed(k, b.view, b.id, &keys[i]);
            (signed.voter, signed.signature)
        })
        .collect();
    PrepareQC {
        kind: k,
        view: b.view,
        block_id: b.id,
        votes,
    }
}
fn commit_targets(step: StepOutcome) -> Vec<[u8; 32]> {
    step.outbound
        .into_iter()
        .filter_map(|o| match o.message {
            WireMessage::CommitVote(v) => Some(v.block_id),
            _ => None,
        })
        .collect()
}
fn prep_kinds(step: StepOutcome) -> Vec<VoteKind> {
    step.outbound
        .into_iter()
        .filter_map(|o| match o.message {
            WireMessage::PrepareVote(v) => Some(v.kind),
            _ => None,
        })
        .collect()
}
fn main() {
    // Ephemeral test keys; only their signatures on synthetic fixtures are examined.
    let keys: Vec<_> = (0..4u32)
        .map(|i| {
            ValidatorKeypair::from_seed(i, sha256(format!("standalone-paper-rules-{i}").as_bytes()))
                .unwrap()
        })
        .collect();
    let committee = Committee::new(keys.iter().map(|k| k.public_bytes()).collect()).unwrap();
    let genesis = Block::genesis();
    let a = Block::new(1, 1, genesis.id, 0, vec![b"A".to_vec()]);
    let b = Block::new(2, 2, a.id, 1, vec![b"B".to_vec()]);
    let qa = qc(VoteKind::Normal, &a, &keys);
    let qb = qc(VoteKind::Optimistic, &b, &keys);
    for probe in 1..=4 {
        let mut node = MoonshotEngine::new(0, committee.clone(), keys[0].clone(), 32);
        node.store_block(a.clone());
        node.store_block(b.clone());
        match probe {
            1 | 2 => {
                if probe == 2 {
                    node.on_view_timeout(1);
                }
                assert_eq!(
                    commit_targets(
                        node.on_message(2, WireMessage::PrepareQC(qb.clone()))
                            .unwrap()
                    ),
                    vec![b.id]
                );
                let expected = if probe == 1 { vec![a.id] } else { vec![] };
                assert_eq!(
                    commit_targets(
                        node.on_message(2, WireMessage::PrepareQC(qa.clone()))
                            .unwrap()
                    ),
                    expected
                );
                assert!(commit_targets(
                    node.on_message(2, WireMessage::PrepareQC(qa.clone()))
                        .unwrap()
                )
                .is_empty());
            }
            3 => {
                node.on_message(2, WireMessage::PrepareQC(qa.clone()))
                    .unwrap();
                let opt = Proposal::new_optimistic(2, b.clone(), &keys[1]);
                let norm = Proposal::new_normal(2, b.clone(), qa.clone(), &keys[1]);
                assert_eq!(
                    prep_kinds(node.on_message(1, WireMessage::Proposal(opt)).unwrap()),
                    vec![VoteKind::Optimistic]
                );
                assert_eq!(
                    prep_kinds(
                        node.on_message(1, WireMessage::Proposal(norm.clone()))
                            .unwrap()
                    ),
                    vec![VoteKind::Normal]
                );
                assert!(
                    prep_kinds(node.on_message(1, WireMessage::Proposal(norm)).unwrap()).is_empty()
                );
            }
            4 => {
                node.on_message(2, WireMessage::PrepareQC(qa.clone()))
                    .unwrap();
                let gq = PrepareQC::genesis(genesis.id);
                let tc = TimeoutCertificate {
                    view: 2,
                    timeouts: vec![
                        TimeoutMsg::new_signed(2, qa.clone(), &keys[0]),
                        TimeoutMsg::new_signed(2, gq.clone(), &keys[2]),
                        TimeoutMsg::new_signed(2, qa.clone(), &keys[3]),
                    ],
                };
                node.on_message(2, WireMessage::TimeoutCert(tc.clone()))
                    .unwrap();
                let low = Block::new(3, 1, genesis.id, 2, vec![b"low rank".to_vec()]);
                let prop = Proposal::new_fallback(3, low, gq, tc, &keys[2]);
                assert!(node.on_message(2, WireMessage::Proposal(prop)).is_err());
            }
            _ => unreachable!(),
        }
        println!("paper-rule {probe} passed");
    }
}
