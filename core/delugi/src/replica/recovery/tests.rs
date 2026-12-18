//! Signed, single-replica schedules. All timestamps are milliseconds, Δ = 100.
use super::super::round_barrier_tests::{proposal, statement};
use super::*;

fn replica(size: Id, mode: OrderingSchedule) -> Replica {
    let keys = (0..size).map(|i| wire::fixture_key(i).public).collect();
    let mut c = if size == 50 {
        Committee::with_profile([58; 32], keys, wire::ResourceProfile::Complete64MibN50V1)
    } else {
        Committee::new([58; 32], keys)
    }
    .unwrap();
    c.bind_recovery(mode.recovery_tag().unwrap(), 100, 1);
    let id = size - 1;
    let mut n = Replica::new(
        c,
        id,
        wire::fixture_key(id),
        100,
        Inputs::new(),
        |_, _, _| true,
    );
    n.configure_ordering(mode).unwrap();
    n.start(0).unwrap();
    n
}

fn wave(n: &mut Replica, at: u64, q: u64, signers: &[Id]) {
    for &id in signers {
        let s = statement(n, id, Kind::Prog, q, None);
        n.receive(at, Message::Prog(s)).unwrap();
    }
}

fn vote(n: &Replica, id: Id, d: Digest) -> Message {
    Message::Vote {
        vote: statement(n, id, Kind::Vote, 1, Some(d)),
        header: None,
        value: None,
    }
}

fn noticed(effects: &[Effect], expected: &str, r: u64) -> bool {
    effects.iter().any(|e| {
        matches!(e,
        Effect::Notice { kind, round } if kind == expected && *round == r)
    })
}

#[test]
fn fifty_recovery_amplifies_at_seventeen_but_admits_and_commits_only_at_thirty_four() {
    let mut n = replica(50, OrderingSchedule::Recovery);
    let mut snapshot = json!({});
    n.record_recovery_committee(&mut snapshot);
    assert_eq!(
        snapshot["recovery_committee"],
        json!({"nodes":50, "faults":16, "quorum":34, "amplification":17})
    );
    wave(&mut n, 10, 2, &(0..16).collect::<Vec<_>>());
    assert!(!n.progress_sent.contains(&2));
    wave(&mut n, 10, 2, &[16]);
    assert!(n.progress_sent.contains(&2));
    wave(&mut n, 10, 2, &(17..32).collect::<Vec<_>>());
    assert_eq!(n.progress[&2].len(), 33); // Includes our echo.
    assert_eq!(n.current, 1);
    wave(&mut n, 10, 2, &[32]);
    assert_eq!(n.current, 3);
    assert_eq!(n.main_timers[&1].deadline, 510);

    let body = proposal(&n, 1, b"fifty");
    let d = wire::proposal_digest(&body.header.body);
    n.receive(20, Message::Propose(body)).unwrap();
    for id in 0..32 {
        n.receive(30, vote(&n, id, d)).unwrap();
    }
    assert_eq!(n.votes[&(1, d)].len(), 33);
    assert_eq!(n.terminal(1), Terminal::Open);
    n.receive(30, vote(&n, 32, d)).unwrap();
    assert_eq!(n.terminal(1), Terminal::Cer(d));
    let mut proof = n.own_reports()[&1].proofs[0].clone();
    history::verify_proof(&n.committee, &proof).unwrap();
    assert_eq!(proof.triggers.len(), 34);
    proof.triggers.pop();
    assert!(history::verify_proof(&n.committee, &proof).is_err());
    for id in 0..32 {
        let s = statement(&n, id, Kind::Cer, 1, Some(d));
        n.receive(40, Message::Cer(s)).unwrap();
    }
    assert_eq!(n.cers[&(1, d)].len(), 33);
    assert_eq!(n.committed(1), None);
    let last = statement(&n, 32, Kind::Cer, 1, Some(d));
    n.receive(40, Message::Cer(last)).unwrap();
    assert_eq!(n.committed(1), Some(d));
    assert_eq!(n.last_delivered(), 1);
}

#[test]
fn fifty_closures_arm_catchup_at_seventeen_and_release_cutoff_and_cursor_at_thirty_four() {
    let mut n = replica(50, OrderingSchedule::Recovery);
    wave(&mut n, 10, 4, &(0..33).collect::<Vec<_>>());
    assert_eq!(n.current, 5);
    for id in 0..34 {
        let s = statement(&n, id, Kind::ClosedNoVote, 1, None);
        n.receive(20, Message::Closed(s)).unwrap();
        assert_eq!(n.catchup_deadline(1), (id >= 16).then_some(320));
        if id < 33 {
            assert!(!n.progress_sent.contains(&5));
            assert_eq!(n.last_delivered(), 0);
        }
    }
    assert!(n.progress_sent.contains(&5));
    assert!(matches!(n.exclusion_proof(1), Some(Exclusion::Strict(p)) if p.len() == 34));
    assert_eq!(n.last_delivered(), 1);
    assert_eq!(n.statuses()[&1], Status::Undecided);
    n.tick(319).unwrap();
    assert_eq!(n.terminal(1), Terminal::Open);
    n.tick(320).unwrap();
    assert_eq!(n.terminal(1), Terminal::NoCer);
}

#[test]
fn fifty_mixed_exclusion_needs_thirty_two_non_supporters_after_removing_leader() {
    let mut n = replica(50, OrderingSchedule::Recovery);
    wave(&mut n, 10, 2, &(0..33).collect::<Vec<_>>());
    let a = proposal(&n, 1, b"A");
    let b = proposal(&n, 1, b"B");
    let da = wire::proposal_digest(&a.header.body);
    let db = wire::proposal_digest(&b.header.body);
    let dc = wire::proposal_digest(&proposal(&n, 1, b"C").header.body);
    n.receive(20, Message::Propose(a)).unwrap(); // local id 49 votes A
    n.receive(21, Message::Propose(b)).unwrap();
    assert_eq!(n.terminal(1), Terminal::NoCer);
    for id in 0..48 {
        let d = match id {
            1..=16 => da,
            17..=32 => db,
            _ => dc,
        };
        n.receive(22, vote(&n, id, d)).unwrap();
    }
    // The leader's vote cannot raise t-m. A:17, B:16, C:15 leave 31.
    assert_eq!(n.last_delivered(), 0);
    n.receive(23, vote(&n, 48, dc)).unwrap();
    let Some(Exclusion::Mixed { statements, .. }) = n.exclusion_proof(1) else {
        panic!("49 - 17 = 32 non-supporters exclude every 34-vote quorum");
    };
    assert_eq!(statements.len(), 49);
    assert!(statements.iter().all(|s| s.signer != 0));
    assert_eq!(n.last_delivered(), 1);
    assert_eq!(n.statuses()[&1], Status::Undecided);
}

#[test]
fn proposal_on_four_delta_boundary_defers_to_five_delta_main_timer() {
    for on_boundary in [false, true] {
        let mut n = replica(4, OrderingSchedule::Recovery);
        wave(&mut n, 10, 2, &[0, 1]); // leader progress rules out mute
        n.tick(409).unwrap();
        assert_eq!(n.terminal(1), Terminal::Open);
        if on_boundary {
            let p = proposal(&n, 1, b"just in time");
            n.receive(410, Message::Propose(p)).unwrap();
            n.tick(509).unwrap();
            assert_eq!(n.terminal(1), Terminal::Open);
            assert!(noticed(&n.tick(510).unwrap(), "main_timer_expiry", 1));
            assert_eq!(n.closed_sent[&1].body.kind, Kind::Closed);
        } else {
            assert!(noticed(&n.tick(410).unwrap(), "missing_proposal_expiry", 1));
            assert_eq!(n.closed_sent[&1].body.kind, Kind::ClosedNoVote);
        }
        assert_eq!(n.terminal(1), Terminal::NoCer);
        assert_eq!(n.last_delivered(), 0);
    }
}

#[test]
fn full_body_deadline_uses_both_clocks_and_same_step_cer_wins() {
    // e=10, a=50. Exercise both branches of max(p+2Δ,e+3Δ).
    for (p, due) in [(60, 310), (180, 380)] {
        for quorum_at_deadline in [false, true] {
            let mut n = replica(4, OrderingSchedule::Recovery);
            wave(&mut n, 10, 1, &[0, 1]);
            wave(&mut n, 50, 2, &[0, 1]);
            let body = proposal(&n, 1, b"complete");
            let d = wire::proposal_digest(&body.header.body);
            n.receive(p, Message::Propose(body)).unwrap();
            n.receive(due - 1, vote(&n, 1, d)).unwrap();
            assert_eq!(n.terminal(1), Terminal::Open);
            if quorum_at_deadline {
                let effects = n.receive(due, vote(&n, 2, d)).unwrap();
                assert_eq!(n.terminal(1), Terminal::Cer(d));
                assert!(!noticed(&effects, "no_cer", 1));
            } else {
                assert!(noticed(&n.tick(due).unwrap(), "full_body_expiry", 1));
                assert_eq!(n.terminal(1), Terminal::NoCer);
            }
            assert_eq!(n.closed_sent[&1].body.kind, Kind::Closed);
        }
    }
}

#[test]
fn independently_signed_header_survives_invalid_body_or_unrelated_vote() {
    for attached_to_vote in [false, true] {
        let mut n = replica(4, OrderingSchedule::Recovery);
        let mut p = proposal(&n, 1, b"leader value");
        let d = wire::proposal_digest(&p.header.body);
        let unrelated = [72; 32];
        let msg = if attached_to_vote {
            Message::Vote {
                vote: statement(&n, 1, Kind::Vote, 1, Some(unrelated)),
                header: Some(p.header),
                value: None,
            }
        } else {
            p.value.push(7);
            Message::Propose(p)
        };
        n.receive(25, msg.clone()).unwrap();
        wave(&mut n, 50, 2, &[0, 1]);
        n.receive(124, msg).unwrap(); // replay must not restart p+Δ
        assert!(n.headers.contains_key(&(1, d)));
        assert!(!n.headers.contains_key(&(1, unrelated)));
        assert_eq!(n.votes.contains_key(&(1, unrelated)), attached_to_vote);
        assert!(!n.has_complete_proposal(1));
        assert_eq!(n.slots[&1].voted(), None);
        assert_eq!(n.terminal(1), Terminal::Open);
        assert!(noticed(&n.tick(125).unwrap(), "missing_body_expiry", 1));
        assert_eq!(n.closed_sent[&1].body.kind, Kind::ClosedNoVote);
    }
}

#[test]
fn elapsed_header_deadline_fires_on_admission_even_after_a_jump() {
    let mut n = replica(4, OrderingSchedule::Recovery);
    let mut p = proposal(&n, 1, b"header before admission");
    p.witness.push(1);
    n.receive(10, Message::Propose(p)).unwrap();
    n.tick(120).unwrap();
    assert_eq!(n.terminal(1), Terminal::Open);
    wave(&mut n, 130, 3, &[0, 1]);
    assert_eq!(n.current, 4);
    assert_eq!(n.terminal(1), Terminal::NoCer);
    assert_eq!(n.closed_sent[&1].body.kind, Kind::ClosedNoVote);
}

#[test]
fn four_and_five_delta_clocks_do_not_require_prior_closed_quorum() {
    let mut n = replica(4, OrderingSchedule::Recovery);
    wave(&mut n, 10, 6, &[0, 1]); // admit through 7 without CLOSED(2)
    assert_eq!(n.current, 7);
    assert_eq!(n.main_timers[&5].deadline, 510);
    n.tick(409).unwrap();
    assert!(n.closed[&2].len() < n.quorum());
    assert!(!n.recovery.as_ref().unwrap().mute_deadlines.contains_key(&5));
    assert_eq!(n.terminal(5), Terminal::Open);
    assert!(noticed(&n.tick(410).unwrap(), "missing_proposal_expiry", 5));
    assert_eq!(n.terminal(5), Terminal::NoCer);
}

#[test]
fn jump_pins_mute_to_admitting_wave_and_rejects_backdated_leader_progress() {
    for timely in [false, true] {
        let mut n = replica(4, OrderingSchedule::Recovery);
        wave(&mut n, 10, 3, &[1, 2]); // jump from 1 to 4
        wave(&mut n, 20, 2, &[0]); // leader on the wrong wave
        n.tick(209).unwrap();
        assert_eq!(n.terminal(1), Terminal::Open);
        let leader = Message::Prog(statement(&n, 0, Kind::Prog, 3, None));
        assert!(n.receive(208, leader.clone()).is_err());
        assert!(!n.progress[&3].contains_key(&0));
        if timely {
            n.receive(210, leader).unwrap();
            assert_eq!(n.terminal(1), Terminal::Open);
            assert!(noticed(&n.tick(410).unwrap(), "missing_proposal_expiry", 1));
        } else {
            assert!(noticed(&n.tick(210).unwrap(), "mute_expiry", 1));
            n.receive(211, leader).unwrap();
        }
        assert_eq!(n.terminal(1), Terminal::NoCer);
    }
}

#[test]
fn expired_progress_prefix_waits_for_entire_horizon_without_rearming() {
    let mut n = replica(7, OrderingSchedule::Recovery);
    wave(&mut n, 10, 7, &[0, 1, 2]); // f+1, below admission quorum even after echo
    wave(&mut n, 20, 3, &[0, 1, 2, 3]);
    assert_eq!(n.current, 4);
    n.tick(110).unwrap(); // horizon 3 has expired, but requires admission to 5
    assert!((1..=3).all(|r| n.terminal(r) == Terminal::Open));
    wave(&mut n, 120, 4, &[0, 1, 2, 3]);
    assert_eq!(n.current, 5);
    assert!((1..=3).all(|r| n.terminal(r) == Terminal::NoCer));
    assert_eq!(n.terminal(4), Terminal::Open);
}

#[test]
fn closure_tags_share_one_signer_and_only_authenticated_promises_count() {
    let mut n = replica(4, OrderingSchedule::Recovery);
    let mut forged = statement(&n, 1, Kind::Closed, 1, None);
    forged.body.kind = Kind::ClosedNoVote;
    for s in [
        forged,
        statement(&n, 1, Kind::Prog, 1, None),
        statement(&n, 1, Kind::ClosedNoVote, 1, Some([4; 32])),
    ] {
        assert!(n.receive(1, Message::Closed(s)).is_err());
    }
    assert!(!n.closed.contains_key(&1));
    wave(&mut n, 10, 2, &[0, 1]);
    for (id, kind) in [
        (0, Kind::Closed),
        (0, Kind::ClosedNoVote),
        (0, Kind::Closed),
        (1, Kind::ClosedNoVote),
        (1, Kind::ClosedNoVote),
    ] {
        n.receive(20, Message::Closed(statement(&n, id, kind, 1, None)))
            .unwrap();
    }
    assert_eq!(n.closed[&1].len(), 2);
    assert_eq!(n.closed[&1][&0].body.kind, Kind::ClosedNoVote);
    assert_eq!(n.last_delivered(), 0);
    for kind in [Kind::Closed, Kind::ClosedNoVote] {
        n.receive(30, Message::Closed(statement(&n, 2, kind, 1, None)))
            .unwrap();
        assert_eq!(n.exclusion_proof(1).is_some(), kind == Kind::ClosedNoVote);
    }
    let Some(Exclusion::Strict(proof)) = n.exclusion_proof(1) else {
        panic!("three distinct promises must release round 1");
    };
    assert_eq!(
        proof.iter().map(|s| s.signer).collect::<Vec<_>>(),
        [0, 1, 2]
    );
    let mut timers = replica(4, OrderingSchedule::RecoveryTimers);
    let s = statement(&timers, 1, Kind::ClosedNoVote, 1, None);
    assert!(timers.receive(1, Message::Closed(s)).is_err());
}

#[test]
fn seven_nodes_allow_a_vote_only_mixed_proof_exactly_at_two_f_non_supporters() {
    let mut n = replica(7, OrderingSchedule::Recovery);
    wave(&mut n, 10, 2, &[0, 1, 2, 3]);
    let a = proposal(&n, 1, b"A");
    let b = proposal(&n, 1, b"B");
    let c = proposal(&n, 1, b"C");
    let da = wire::proposal_digest(&a.header.body);
    let db = wire::proposal_digest(&b.header.body);
    let dc = wire::proposal_digest(&c.header.body);
    n.receive(20, Message::Propose(a)).unwrap(); // local signer 6 votes A
    let effects = n.receive(21, Message::Propose(b)).unwrap();
    assert!(noticed(&effects, "equivocation_finish", 1));
    assert_eq!(n.closed_sent[&1].body.kind, Kind::Closed);
    // The equivocating leader contributes nothing, repeated votes count once.
    for (id, d) in [(0, dc), (1, da), (2, db), (3, db), (4, dc), (4, dc)] {
        n.receive(22, vote(&n, id, d)).unwrap();
        assert_eq!(n.last_delivered(), 0);
    }
    // A,A,B,B,C,C gives 6 - 2 = 4 = 2f without any NO-VOTE.
    n.receive(23, vote(&n, 5, dc)).unwrap();
    let Some(Exclusion::Mixed { statements, .. }) = n.exclusion_proof(1) else {
        panic!("vote split must release round 1");
    };
    assert_eq!(statements.len(), 6);
    assert!(statements
        .iter()
        .all(|s| s.signer != 0 && s.body.kind == Kind::Vote));
    assert_eq!(n.last_delivered(), 1);
    assert_eq!(n.statuses()[&1], Status::Undecided);
}
