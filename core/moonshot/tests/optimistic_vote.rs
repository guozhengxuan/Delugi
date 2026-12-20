//! Signed message schedules for the Fig. 3 leader vote rules on QC entry.
use delugi_moonshot::{
    consensus::{MoonshotEngine, OutboundTarget, StepOutcome},
    types::{
        Block, Committee, Digest, PrepareQC, PrepareVote, Proposal, ValidatorKeypair, VoteKind,
        WireMessage,
    },
};

// Node 1 votes on the first proposal and drafts its own view-2 child before QC1.
fn next_leader() -> (MoonshotEngine, Vec<ValidatorKeypair>, Block) {
    let keys: Vec<_> = (0..4)
        .map(|id| ValidatorKeypair::from_seed(id, [id as u8; 32]).unwrap())
        .collect();
    let committee = Committee::new(keys.iter().map(|k| k.public_bytes()).collect()).unwrap();
    let mut leader = MoonshotEngine::new(1, committee, keys[1].clone(), 4);
    leader.enqueue_transaction(vec![1]);
    let parent = Block::new(1, 1, leader.genesis.id, 0, vec![]);
    let p = Proposal::new_normal(1, parent, leader.lock_qc.clone(), &keys[0]);
    let step = leader.on_message(0, WireMessage::Proposal(p)).unwrap();
    let draft = step
        .outbound
        .into_iter()
        .find_map(|e| match e.message {
            WireMessage::Proposal(Proposal::Optimistic { block, .. }) => Some(block),
            _ => None,
        })
        .unwrap();
    (leader, keys, draft)
}

fn certify_parent(
    leader: &mut MoonshotEngine,
    keys: &[ValidatorKeypair],
    id: Digest,
) -> StepOutcome {
    let votes = [0, 2, 3]
        .iter()
        .map(|&i| {
            let vote = PrepareVote::new_signed(VoteKind::Normal, 1, id, &keys[i]);
            (vote.voter, vote.signature)
        })
        .collect();
    let qc = PrepareQC {
        kind: VoteKind::Normal,
        view: 1,
        block_id: id,
        votes,
    };
    leader.on_message(2, WireMessage::PrepareQC(qc)).unwrap()
}

// The normal proposal must already be queued when the leader votes.
fn check_broadcasts(leader: &MoonshotEngine, step: &StepOutcome, expected: &[VoteKind]) -> Block {
    let mut normal = None;
    let mut kinds = Vec::new();
    for envelope in &step.outbound {
        match &envelope.message {
            WireMessage::Proposal(p @ Proposal::Normal { block, .. }) => {
                assert_eq!(envelope.target, OutboundTarget::Broadcast);
                p.verify(&leader.committee, &leader.genesis.id).unwrap();
                assert_eq!(block.view, 2);
                assert!(normal.replace(block).is_none());
            }
            WireMessage::PrepareVote(vote) => {
                assert_eq!(envelope.target, OutboundTarget::Broadcast);
                vote.verify(&leader.committee).unwrap();
                assert_eq!((vote.voter, vote.view), (leader.id, 2));
                assert_eq!(vote.block_id, normal.unwrap().id);
                kinds.push(vote.kind);
            }
            _ => {}
        }
    }
    assert_eq!(kinds, expected);
    normal.unwrap().clone()
}

#[test]
fn leader_votes_optimistically_then_normally_for_the_same_draft_only_once() {
    let (mut leader, keys, draft) = next_leader();
    let step = certify_parent(&mut leader, &keys, draft.parent_id);
    let block = check_broadcasts(&leader, &step, &[VoteKind::Optimistic, VoteKind::Normal]);
    assert_eq!(block, draft);
    assert_eq!(step.reset_view_timer_for, Some(2));
    let duplicate = certify_parent(&mut leader, &keys, draft.parent_id);
    assert!(duplicate.outbound.is_empty());
    assert_eq!(duplicate.reset_view_timer_for, None);
}

#[test]
fn leader_self_vote_can_complete_an_optimistic_quorum_during_entry() {
    let (mut leader, keys, draft) = next_leader();
    for i in [2, 3] {
        let vote = PrepareVote::new_signed(VoteKind::Optimistic, 2, draft.id, &keys[i]);
        leader
            .on_message(vote.voter, WireMessage::PrepareVote(vote))
            .unwrap();
    }
    assert_eq!(leader.current_view, 1);
    let step = certify_parent(&mut leader, &keys, draft.parent_id);
    assert_eq!(
        check_broadcasts(&leader, &step, &[VoteKind::Optimistic]),
        draft
    );
    let qc = step
        .outbound
        .iter()
        .find_map(|e| match &e.message {
            WireMessage::PrepareQC(qc) if qc.view == 2 => Some(qc),
            _ => None,
        })
        .unwrap();
    qc.verify(&leader.committee, &leader.genesis.id).unwrap();
    assert_eq!((qc.kind, qc.block_id), (VoteKind::Optimistic, draft.id));
    assert_eq!(qc.votes.len(), 3);
    assert!(qc.votes.iter().any(|(id, _)| *id == leader.id));
    assert_eq!(leader.current_view, 3);
    assert_eq!(step.reset_view_timer_for, Some(3));
}

#[test]
fn prior_timeout_prevents_the_optimistic_self_vote_only() {
    let (mut leader, keys, draft) = next_leader();
    leader.on_view_timeout(1);
    let step = certify_parent(&mut leader, &keys, draft.parent_id);
    assert_eq!(check_broadcasts(&leader, &step, &[VoteKind::Normal]), draft);
}

#[test]
fn a_replaced_parent_allows_only_a_normal_vote_on_the_new_block() {
    let (mut leader, keys, draft) = next_leader();
    let other = Block::new(1, 1, leader.genesis.id, 0, vec![vec![0]]);
    leader
        .on_message(0, WireMessage::BlockData(other.clone()))
        .unwrap();
    let step = certify_parent(&mut leader, &keys, other.id);
    let replacement = check_broadcasts(&leader, &step, &[VoteKind::Normal]);
    assert_ne!(replacement.id, draft.id);
    assert_eq!(replacement.parent_id, other.id);
    assert_eq!(replacement.transactions, draft.transactions);
}
