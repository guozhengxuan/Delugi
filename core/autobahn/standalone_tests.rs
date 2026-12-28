//! Exercise the deployed stand-alone consensus path. Both profiles must
//! authenticate the network messages before acting on a vote or request.
use super::*;
use futures::SinkExt;
use tokio::{net::TcpListener, time::timeout};
use tokio_util::codec::{Framed, LengthDelimitedCodec};

const BOUND: Duration = Duration::from_secs(3);

struct Fixture {
    committee: Committee,
    local: PublicKey,
    tx: Sender<PrimaryMessage>,
    rx: Receiver<PrimaryMessage>,
    output: Receiver<Header>,
    store: Store,
    path: std::path::PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

impl Fixture {
    async fn new(my_slot: u64, fast: bool) -> Self {
        let mut c = committee();
        let elector = LeaderElector::new(c.clone());
        let local = elector.get_leader(my_slot, 1);
        let peer = elector.get_leader(if my_slot == 1 { 2 } else { 1 }, 1);
        let (messages, rx) = channel(32);
        for (id, entry) in c.authorities.iter_mut() {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            entry.primary.primary_to_primary = listener.local_addr().unwrap();
            let watch = *id == peer;
            let messages = messages.clone();
            tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    let messages = messages.clone();
                    tokio::spawn(async move {
                        let mut wire = Framed::new(tcp, LengthDelimitedCodec::new());
                        while let Some(Ok(bytes)) = wire.next().await {
                            if wire.send(Bytes::from_static(b"Ack")).await.is_err() {
                                break;
                            }
                            if watch {
                                let msg = bincode::deserialize(&bytes).unwrap();
                                if messages.send(msg).await.is_err() {
                                    break;
                                }
                            }
                        }
                    });
                }
            });
        }
        let path = std::env::temp_dir().join(format!(
            "autobahn-consensus-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let store = Store::new(path.to_str().unwrap()).unwrap();
        let (tx, output) = scenario_fixture(c.clone(), store.clone(), local, fast);
        Self {
            committee: c,
            local,
            tx,
            rx,
            output,
            store,
            path,
        }
    }

    async fn send(&self, msg: PrimaryMessage) {
        timeout(BOUND, self.tx.send(msg)).await.unwrap().unwrap();
    }

    async fn receive(&mut self) -> PrimaryMessage {
        loop {
            let msg = self.rx.recv().await.unwrap();
            match &msg {
                PrimaryMessage::ConsensusRequest(r) => r.verify(&self.committee).unwrap(),
                PrimaryMessage::ConsensusVote(v) => v.verify(&self.committee).unwrap(),
                _ => continue, // Lane votes and repair messages use the same connection.
            }
            return msg;
        }
    }

    async fn request(&mut self) -> ConsensusMessage {
        let msg = timeout(BOUND, self.receive()).await.unwrap();
        let PrimaryMessage::ConsensusRequest(r) = msg else {
            std::panic!("expected signed request, got {:?}", msg);
        };
        assert_eq!(r.author, self.local);
        r.message
    }

    async fn first_prepare(&self, missing: Option<&Header>) -> Digest {
        let mut proposals = Header::genesis_proposals(&self.committee);
        if let Some(h) = missing {
            proposals.insert(
                h.author,
                Proposal {
                    height: h.height,
                    header_digest: h.digest(),
                },
            );
        }
        let message = ConsensusMessage::Prepare {
            slot: 1,
            view: 1,
            tc: None,
            qc_ticket: None,
            proposals,
        };
        let digest = message.digest();
        let leader = LeaderElector::new(self.committee.clone()).get_leader(1, 1);
        let (_, sk) = keys().into_iter().find(|(pk, _)| *pk == leader).unwrap();
        let req = ConsensusRequest::new(leader, message, &mut SignatureService::new(sk)).await;
        self.send(PrimaryMessage::ConsensusRequest(req)).await;
        digest
    }

    async fn advance_lanes(&self) {
        for h in headers().into_iter().filter(|h| h.author != self.local) {
            h.verify(&self.committee).unwrap();
            self.send(PrimaryMessage::Header(h, false)).await;
        }
    }

    async fn vote(&self, proposal: &ConsensusMessage, count: usize) {
        for (author, key) in keys()
            .into_iter()
            .filter(|(pk, _)| *pk != self.local)
            .take(count)
        {
            let digest = proposal.digest();
            let sig = Signature::new(&digest, &key);
            self.send(PrimaryMessage::ConsensusVote(ConsensusVote {
                author,
                slot: 1,
                digest,
                sig,
            }))
            .await;
        }
    }
}

pub(super) async fn process_prepare(missing: bool) {
    let mut f = Fixture::new(3, false).await;
    let h = headers().into_iter().find(|h| h.author != f.local).unwrap();
    let id = f.first_prepare(missing.then_some(&h)).await;
    if missing {
        assert!(timeout(Duration::from_millis(70), f.receive())
            .await
            .is_err());
        f.send(PrimaryMessage::Header(h.clone(), false)).await;
    }
    let msg = timeout(BOUND, f.receive()).await.unwrap();
    let PrimaryMessage::ConsensusVote(v) = msg else {
        std::panic!("expected prepare vote")
    };
    assert_eq!((v.author, v.slot, v.digest), (f.local, 1, id));
    if missing {
        let bytes = f.store.read(h.id.to_vec()).await.unwrap().unwrap();
        assert_eq!(bincode::deserialize::<Header>(&bytes).unwrap(), h);
    }
}

// Deliver a certified slot without a usable local PREPARE. With a missing
// header, PREPARE is awaiting sync. Otherwise CONFIRM arrives first.
async fn confirm_then_commit(f: &mut Fixture, missing: Option<&Header>) -> ConsensusRequest {
    let mut proposals = Header::genesis_proposals(&f.committee);
    if let Some(h) = missing {
        h.verify(&f.committee).unwrap();
        proposals.insert(
            h.author,
            Proposal {
                header_digest: h.digest(),
                height: h.height,
            },
        );
        f.first_prepare(Some(h)).await;
    }
    let certify = |id: Digest| {
        let votes = keys()
            .into_iter()
            .take(3)
            .map(|(pk, sk)| (pk, Signature::new(&id, &sk)))
            .collect();
        QC { id, votes }
    };
    let prepare = ConsensusMessage::Prepare {
        slot: 1,
        view: 1,
        proposals: proposals.clone(),
        tc: None,
        qc_ticket: None,
    };
    let confirm = ConsensusMessage::Confirm {
        slot: 1,
        view: 1,
        proposals: proposals.clone(),
        qc: certify(prepare.digest()),
    };
    let commit = ConsensusMessage::Commit {
        slot: 1,
        view: 1,
        proposals,
        qc: certify(confirm.digest()),
    };
    assert!(verify_confirm(&confirm, &f.committee));
    assert!(verify_commit(&commit, &f.committee));
    let leader = LeaderElector::new(f.committee.clone()).get_leader(1, 1);
    let (_, sk) = keys().into_iter().find(|(pk, _)| *pk == leader).unwrap();
    let mut signer = SignatureService::new(sk);
    let digest = confirm.digest();
    let request = ConsensusRequest::new(leader, confirm, &mut signer).await;
    f.send(PrimaryMessage::ConsensusRequest(request)).await;
    let vote = timeout(BOUND, f.receive()).await.unwrap();
    assert!(matches!(vote, PrimaryMessage::ConsensusVote(v) if v.digest == digest));
    if missing.is_none() {
        f.first_prepare(None).await;
    }
    let request = ConsensusRequest::new(leader, commit.clone(), &mut signer).await;
    f.send(PrimaryMessage::ConsensusRequest(request)).await;

    // The signed replay proves Core installed this decision. A late
    // PREPARE must not cause a second vote after the CONFIRM.
    let report = Timeout::new(1, 1, None, None, leader, signer).await;
    f.send(PrimaryMessage::Timeout(report)).await;
    let msg = timeout(BOUND, f.receive()).await.unwrap();
    let PrimaryMessage::ConsensusRequest(replay) = msg else {
        std::panic!("expected signed commit replay, got {:?}", msg)
    };
    assert!(verify_commit(&replay.message, &f.committee));
    assert_eq!(replay.message.cut(), commit.cut());
    replay
}

#[tokio::test]
async fn decided_predecessor_replays_do_not_duplicate_successor() {
    let mut f = Fixture::new(2, false).await;
    let replay = confirm_then_commit(&mut f, None).await;
    // Replay the exact signed COMMIT while coverage is pending.
    for _ in 0..3 {
        f.send(PrimaryMessage::ConsensusRequest(replay.clone()))
            .await;
    }
    f.advance_lanes().await;
    assert!(matches!(
        f.request().await,
        ConsensusMessage::Prepare {
            slot: 2,
            view: 1,
            ..
        }
    ));

    // Retransmit after proposal too. A signed reply to our subsequent
    // timeout is a processing barrier on the same peer connection.
    for _ in 0..3 {
        f.send(PrimaryMessage::ConsensusRequest(replay.clone()))
            .await;
    }
    let (_, sk) = keys()
        .into_iter()
        .find(|(pk, _)| *pk == replay.author)
        .unwrap();
    let report = Timeout::new(1, 1, None, None, replay.author, SignatureService::new(sk)).await;
    f.send(PrimaryMessage::Timeout(report)).await;
    let msg = timeout(BOUND, f.receive()).await.unwrap();
    assert!(matches!(
        msg,
        PrimaryMessage::ConsensusRequest(r)
            if r.author == replay.author && r.message.cut() == replay.message.cut()
                && verify_commit(&r.message, &f.committee)
    ));
    assert!(timeout(Duration::from_millis(70), f.receive())
        .await
        .is_err());
}

#[tokio::test]
async fn decided_predecessor_wakes_successor_after_confirm_overtakes_prepare() {
    let mut f = Fixture::new(2, false).await;
    confirm_then_commit(&mut f, None).await;
    let mut tips = headers().into_iter().filter(|h| h.author != f.local);
    for h in tips.by_ref().take(2) {
        f.send(PrimaryMessage::Header(h, false)).await;
    }
    // The predecessor proof cannot waive three-lane coverage.
    let last = tips.next().unwrap();
    assert!(timeout(Duration::from_millis(70), f.receive())
        .await
        .is_err());
    f.send(PrimaryMessage::Header(last, false)).await;
    assert!(matches!(
        f.request().await,
        ConsensusMessage::Prepare {
            slot: 2,
            view: 1,
            ..
        }
    ));
}

#[tokio::test]
async fn decided_predecessor_waits_for_missing_lane_before_successor() {
    let mut f = Fixture::new(2, false).await;
    let h = headers().into_iter().find(|h| h.author == f.local).unwrap();
    confirm_then_commit(&mut f, Some(&h)).await;
    f.advance_lanes().await;
    // Coverage is sufficient, but the committed tip has not been stored yet.
    assert!(timeout(Duration::from_millis(70), f.receive())
        .await
        .is_err());
    f.store
        .write(h.id.to_vec(), bincode::serialize(&h).unwrap())
        .await;
    assert!(matches!(
        f.request().await,
        ConsensusMessage::Prepare {
            slot: 2,
            view: 1,
            ..
        }
    ));
    assert!(timeout(Duration::from_millis(70), f.receive())
        .await
        .is_err());
}

#[tokio::test]
async fn pending_confirm_does_not_swallow_commit_for_same_cut() {
    let mut f = Fixture::new(3, false).await;
    let h = headers().into_iter().find(|h| h.author != f.local).unwrap();
    confirm_then_commit(&mut f, Some(&h)).await;
    f.send(PrimaryMessage::Header(h.clone(), false)).await;
    assert_eq!(
        timeout(BOUND, f.output.recv()).await.unwrap().unwrap().id,
        h.id
    );
}

pub(super) async fn pipelined() {
    let mut f = Fixture::new(2, false).await;
    let first = f.first_prepare(None).await;
    let msg = timeout(BOUND, f.receive()).await.unwrap();
    assert!(matches!(msg, PrimaryMessage::ConsensusVote(v) if v.digest == first));
    f.advance_lanes().await;
    assert!(matches!(
        f.request().await,
        ConsensusMessage::Prepare {
            slot: 2,
            view: 1,
            ..
        }
    ));
}

pub(super) async fn quorum(fast: bool, finish: bool) {
    let mut f = Fixture::new(1, fast).await;
    f.advance_lanes().await;
    let p = f.request().await;
    assert!(matches!(
        p,
        ConsensusMessage::Prepare {
            slot: 1,
            view: 1,
            ..
        }
    ));
    f.vote(&p, if fast { 3 } else { 2 }).await;
    if !fast {
        let c = f.request().await;
        assert!(verify_confirm(&c, &f.committee));
        assert!(
            matches!(&c, ConsensusMessage::Confirm { slot: 1, view: 1, qc, .. }
            if qc.id == p.digest() && qc.votes.len() == 3)
        );
        assert_eq!(p.cut(), c.cut());
        if !finish {
            return;
        }
        f.vote(&c, 2).await;
    }
    let commit = f.request().await;
    assert!(verify_commit(&commit, &f.committee));
    assert_eq!(p.cut(), commit.cut());
    assert!(
        matches!(&commit, ConsensusMessage::Commit { slot: 1, view: 1, qc, .. }
        if qc.is_fast_commit(&f.committee) == fast)
    );
    let mut authors = HashSet::new();
    for _ in 0..3 {
        let h = timeout(BOUND, f.output.recv()).await.unwrap().unwrap();
        assert!(authors.insert(h.author));
        assert_eq!(h.height, 1);
    }
}

#[tokio::test]
async fn unanimous_prepare_commits_without_confirm() {
    quorum(true, true).await;
}

#[tokio::test]
async fn initial_unsynced_header_requests_its_missing_worker_batch() {
    use crate::primary::PrimaryWorkerMessage;
    let mut c = committee();
    let local = LeaderElector::new(c.clone()).get_leader(3, 1);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    c.authorities
        .get_mut(&local)
        .unwrap()
        .workers
        .get_mut(&0)
        .unwrap()
        .primary_to_worker = listener.local_addr().unwrap();
    let h = headers().into_iter().find(|h| h.author != local).unwrap();
    let (_, sk) = keys().into_iter().find(|(pk, _)| *pk == h.author).unwrap();
    let missing = Digest([8; 32]);
    let mut h = h;
    h.payload.insert(missing.clone(), 0);
    h.id = h.digest();
    h.signature = Signature::new(&h.id, &sk);
    h.verify(&c).unwrap();
    let path = std::env::temp_dir().join(format!(
        "autobahn-pull-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let store = Store::new(path.to_str().unwrap()).unwrap();
    let (tx, _rx) = scenario_fixture(c, store, local, false);
    tx.send(PrimaryMessage::Header(h.clone(), false))
        .await
        .unwrap();
    let (tcp, _) = timeout(BOUND, listener.accept()).await.unwrap().unwrap();
    let mut wire = Framed::new(tcp, LengthDelimitedCodec::new());
    let bytes = timeout(BOUND, wire.next()).await.unwrap().unwrap().unwrap();
    let msg = bincode::deserialize::<PrimaryWorkerMessage>(&bytes).unwrap();
    assert!(
        matches!(msg, PrimaryWorkerMessage::Synchronize(digests, author)
        if digests == [missing] && author == h.author)
    );
    wire.send(Bytes::from_static(b"Ack")).await.unwrap();
    tx.send(PrimaryMessage::Header(h, true)).await.unwrap();
    assert!(timeout(Duration::from_millis(40), wire.next())
        .await
        .is_err());
    let _ = fs::remove_dir_all(path);
}
