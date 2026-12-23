//! Exercise changed-parent proposals through signed messages and virtual time.
use delugi_moonshot::{
    consensus::{MoonshotEngine, OutboundTarget, ProposalBudget},
    types::{
        Block, Committee, NodeId, PrepareVote, Proposal, TimeoutMsg, ValidatorKeypair, View,
        VoteKind, WireMessage,
    },
};
use std::collections::BTreeMap;

enum Event {
    Deliver(NodeId, Box<WireMessage>),
    Expire(View),
}

#[test]
fn split_vote_preserves_the_optimistic_payload_in_fallback() {
    run_split(false);
}

#[test]
fn late_qc_preserves_both_fallback_and_normal_replacement_payloads() {
    run_split(true);
}

fn run_split(late_qc: bool) {
    for budget in [ProposalBudget::Transactions(1), ProposalBudget::SerializedBytes(10)] {
        run_split_with_budget(late_qc, budget);
    }
}

fn run_split_with_budget(late_qc: bool, budget: ProposalBudget) {
    thread_local! {
        static NOW: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }
    const HONEST: [NodeId; 3] = [1, 2, 3];
    let keys: Vec<_> = (0..4)
        .map(|id| ValidatorKeypair::from_seed(id, [id as u8; 32]).unwrap())
        .collect();
    let committee = Committee::new(keys.iter().map(|k| k.public_bytes()).collect()).unwrap();
    let mut nodes = BTreeMap::new();
    let mut events = BTreeMap::<u64, Vec<(NodeId, Event)>>::new();
    for id in HONEST {
        let mut node = MoonshotEngine::with_budget(id, committee.clone(), keys[id as usize].clone(), budget);
        node.trace_origin_stages(|| NOW.with(|t| t.get()));
        // Submit once. With a one-request block, the second request must wait a rotation.
        node.enqueue_transaction(vec![id as u8, 1]);
        node.enqueue_transaction(vec![id as u8, 2]);
        nodes.insert(id, node);
        events.entry(300).or_default().push((id, Event::Expire(1)));
        events.entry(700).or_default().push((id, Event::Expire(5)));
    }

    // Leader 0 splits the first vote 2:1 and stays silent in its next view.
    let parent = nodes[&1].lock_qc.clone();
    let x = Block::new(1, 1, parent.block_id, 0, vec![vec![0]]);
    let y = Block::new(1, 1, parent.block_id, 0, vec![vec![1]]);
    for id in HONEST {
        let block = if id == 3 { &y } else { &x };
        let proposal = Proposal::new_normal(1, block.clone(), parent.clone(), &keys[0]);
        events.entry(10).or_default().push((
            id,
            Event::Deliver(0, Box::new(WireMessage::Proposal(proposal))),
        ));
    }
    if late_qc {
        // Only node 2 gets the last vote before expiry. Its QC reaches node 1
        // after the timeout certificate, forcing a second parent change in view 3.
        let vote = PrepareVote::new_signed(VoteKind::Normal, 1, x.id, &keys[0]);
        let timeout = TimeoutMsg::new_signed(1, parent, &keys[0]);
        events.entry(299).or_default().push((
            2,
            Event::Deliver(0, Box::new(WireMessage::PrepareVote(vote))),
        ));
        events.entry(301).or_default().push((
            1,
            Event::Deliver(0, Box::new(WireMessage::Timeout(timeout))),
        ));
    }

    let mut drafts = BTreeMap::new();
    let mut first_signed = BTreeMap::new();
    let mut logs = BTreeMap::<NodeId, Vec<Block>>::new();
    while let Some((now, batch)) = events.pop_first() {
        assert!(now < 1000, "message loop did not settle");
        NOW.with(|t| t.set(now));
        for (id, event) in batch {
            let node = nodes.get_mut(&id).unwrap();
            let step = match event {
                Event::Deliver(from, message) => node.on_message(from, *message).unwrap(),
                Event::Expire(view) if node.current_view == view => node.on_view_timeout(view),
                Event::Expire(_) => continue,
            };
            for committed in step.committed {
                if committed.block.proposer == id {
                    assert_eq!(committed.proposal_us, Some(first_signed[&committed.block.id]));
                    let selection = committed.selection.unwrap();
                    assert_eq!(selection.start_us, first_signed[&committed.block.id]);
                    assert!(selection.pending >= committed.block.transactions.len());
                    assert_eq!(committed.commit_us, Some(now));
                } else {
                    assert!(committed.selection.is_none());
                    assert_eq!((committed.proposal_us, committed.commit_us), (None, None));
                }
                logs.entry(id).or_default().push(committed.block);
            }
            for envelope in step.outbound {
                if let WireMessage::Proposal(prop) = &envelope.message {
                    first_signed.entry(prop.block().id).or_insert(now);
                }
                if let WireMessage::Proposal(Proposal::Optimistic { block, .. }) = &envelope.message
                {
                    drafts.insert(block.view, block.clone());
                }
                let delay = if matches!(envelope.message, WireMessage::Timeout(_)) {
                    1
                } else {
                    10
                };
                for peer in HONEST {
                    if peer != id
                        && (envelope.target == OutboundTarget::Broadcast
                            || envelope.target == OutboundTarget::Peer(peer))
                    {
                        events
                            .entry(now + delay)
                            .or_default()
                            .push((peer, Event::Deliver(id, Box::new(envelope.message.clone()))));
                    }
                }
            }
        }
    }

    assert_eq!(drafts[&2].transactions, [vec![1, 1]]);
    assert_eq!(drafts[&3].transactions, [vec![2, 1]]);
    assert_ne!(drafts[&2].parent_id, logs[&1][0].parent_id);
    assert_eq!(drafts[&3].parent_id != logs[&1][1].parent_id, late_qc);
    for id in HONEST {
        let log = &logs[&id];
        assert_eq!(log, &logs[&1]);
        assert_eq!(
            log.iter().map(|b| b.view).collect::<Vec<_>>(),
            [2, 3, 4, 6, 7, 8]
        );
        for (block, origin) in log.iter().zip(HONEST.into_iter().cycle()) {
            let sequence = if block.view < 5 { 1 } else { 2 };
            assert_eq!(
                block.transactions,
                [vec![origin as u8, sequence]],
                "observer {id}, view {}",
                block.view
            );
        }
    }
}
