//! Test-only replay of a completed ordering event log. Assumes the original
//! effects were drained. This does not exercise a production WAL or transport.
use delugi_core::{
    history::{Entries, History, Report, ReportHeader},
    replica::{Effect, Exclusion, OrderingSchedule, Replica},
    scanner::Status,
    simulation::input,
    slot::Terminal,
    wire::{
        self, fixture_key, proposal_digest, sign, Committee, Header, Kind, Message, Proposal,
        Statement,
    },
};
use serde::{Deserialize, Serialize};
use std::{fs, io::Write};

#[derive(Serialize, Deserialize)]
enum Event {
    Start,
    Input(u64, Vec<u8>, Vec<u8>),
    Receive(Box<Message>),
    Tick,
}

fn fresh() -> (Committee, Replica) {
    let mode = OrderingSchedule::Recovery;
    let mut c = Committee::new([37; 32], (0..4).map(|i| fixture_key(i).public).collect()).unwrap();
    c.bind_recovery(mode.recovery_tag().unwrap(), 100, 1);
    let mut node = Replica::new(
        c.clone(),
        3,
        fixture_key(3),
        100,
        Default::default(),
        |r, x, pi| {
            let (v, w) = input(r);
            x == v && pi == w
        },
    );
    node.configure_ordering(mode).unwrap();
    (c, node)
}

fn replay(node: &mut Replica, events: Vec<(u64, Event)>) -> Vec<u64> {
    let mut emitted = vec![];
    for (at, event) in events {
        let effects = match event {
            Event::Start => node.start(at),
            Event::Input(r, x, pi) => node.supply_input(at, r, x, pi),
            Event::Receive(m) => node.receive(at, *m),
            Event::Tick => node.tick(at),
        }
        .unwrap();
        // No historical sends or outputs are published to a live sink.
        for effect in effects {
            if let Effect::Deliver(d) = effect {
                emitted.push(d.round);
            }
        }
    }
    emitted
}

#[test]
fn replay_restores_promise_cursor_and_pending_attachment() {
    let (c, mut node) = fresh();
    let statement = |id, kind, round, digest| {
        sign(
            &fixture_key(id),
            id,
            Statement {
                context: c.context.clone(),
                kind,
                round,
                digest,
            },
        )
    };
    let proposal = |r: u64| {
        let leader = (r - 1) as u32; // only genesis-history rounds below
        let (value, witness) = input(r);
        let header = sign(
            &fixture_key(leader),
            leader,
            Header {
                context: c.context.clone(),
                round: r,
                value_hash: c.hash(&value),
                witness_hash: c.hash(&witness),
                history_hash: wire::empty_history_hash(),
                entries: Entries::empty(),
            },
        );
        Proposal {
            header,
            value,
            witness,
            history: History::Empty,
        }
    };
    let rx = |time, m| (time, Event::Receive(Box::new(m)));
    let cer = |id, r, d| Message::Cer(statement(id, Kind::Cer, r, Some(d)));
    let (x, pi) = input(4);
    let mut log = vec![(0, Event::Start), (1, Event::Input(4, x, pi))];
    for id in [1, 2] {
        log.push(rx(20, Message::Prog(statement(id, Kind::Prog, 3, None))));
    }
    let third = proposal(3);
    let third_digest = proposal_digest(&third.header.body);
    let second = proposal(2);
    let second_digest = proposal_digest(&second.header.body);
    log.push(rx(30, Message::Propose(second)));
    // The third commitment has no header yet. It must block even after the
    // cursor has passed the mute first round and emitted the second.
    for id in [1, 2] {
        log.push(rx(50, cer(id, 2, second_digest)));
    }
    for id in 0..3 {
        log.push(rx(60, cer(id, 3, third_digest)));
    }
    log.push((220, Event::Tick));
    for id in [1, 2] {
        let promise = statement(id, Kind::ClosedNoVote, 1, None);
        log.push(rx(230, Message::Closed(promise)));
    }
    let path = std::env::temp_dir().join(format!(
        "delugi-ordering-replay-{}-{}.bin",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mut file = fs::File::create_new(&path).unwrap();
    file.write_all(&wire::encode(&log).unwrap()).unwrap();
    file.sync_all().unwrap();
    drop(file);
    assert_eq!(replay(&mut node, log), [2]);
    let expected = node.snapshot();
    drop(node);

    let (again, mut node) = fresh();
    assert_eq!(again.context, c.context);
    let bytes = fs::read(&path).unwrap();
    fs::remove_file(path).unwrap();
    assert_eq!(replay(&mut node, wire::decode(&bytes).unwrap()), [2]);
    assert_eq!(node.snapshot(), expected);
    assert_eq!(node.terminal(1), Terminal::NoCer);
    assert_eq!(node.statuses()[&1], Status::Undecided);
    assert_eq!(node.last_delivered(), 2);
    assert_eq!(node.committed(3), Some(third_digest));
    let Some(Exclusion::Strict(promises)) = node.exclusion_proof(1) else {
        panic!("lost strict exclusion proof for round 1");
    };
    assert_eq!(promises.len(), 3);
    assert!(promises
        .iter()
        .any(|s| s.signer == 3 && s.body.kind == Kind::ClosedNoVote));
    let late = node.receive(231, Message::Propose(proposal(1))).unwrap();
    assert!(!late.iter().any(|e| matches!(
        e,
        Effect::Send {
            message: Message::Vote { .. },
            ..
        } | Effect::Deliver(_)
    )));

    // The original input still produces the round-four anchor. Its history
    // resolves the earlier cursor-only skip independently of the promise.
    let mut anchor = None;
    for id in [1, 2] {
        let report = Report {
            header: sign(
                &fixture_key(id),
                id,
                ReportHeader {
                    context: c.context.clone(),
                    horizon: 1,
                    positives: vec![],
                },
            ),
            proofs: vec![],
        };
        for effect in node.receive(240, Message::History3(report)).unwrap() {
            assert!(!matches!(effect, Effect::Deliver(_)));
            if let Effect::Send {
                message: Message::Propose(p),
                ..
            } = effect
            {
                assert_eq!(p.header.body.round, 4);
                anchor = Some(proposal_digest(&p.header.body));
            }
        }
    }
    let d = anchor.unwrap();
    for id in 0..3 {
        let effects = node.receive(260, cer(id, 4, d)).unwrap();
        assert!(!effects.iter().any(|e| matches!(e, Effect::Deliver(_))));
    }
    assert_eq!(node.statuses()[&1], Status::Skip);
    assert_eq!(node.last_delivered(), 2);
    let mut live = vec![];
    for t in [270, 271] {
        for effect in node.receive(t, Message::Propose(third.clone())).unwrap() {
            if let Effect::Deliver(d) = effect {
                live.push(d.round);
            }
        }
    }
    assert_eq!(live, [3, 4]);
    assert_eq!(
        node.deliveries()
            .iter()
            .map(|d| d.round)
            .collect::<Vec<_>>(),
        [2, 3, 4]
    );
}
