// Shared by Autobahn and BLIP. Exercise the production Core, Store, TCP
// relay, Synchronizer and Committer with real Ed25519 signatures.
use super::*;
use crate::common::{committee, header, keys};
use futures::SinkExt;
use tokio::sync::oneshot;
use tokio::time::{timeout, Duration};
use tokio_util::codec::{Framed, LengthDelimitedCodec};

#[test]
fn quorum_collection_stops_at_the_selected_qc() {
    let c = committee();
    let digest = Digest([4; 32]);
    for (fast, wait) in [(false, false), (true, false), (true, true)] {
        let mut q = QCMaker::new();
        q.try_fast = fast;
        for (i, (author, sk)) in keys().into_iter().enumerate() {
            let before = q.votes.len();
            let (ready, proof) = q
                .append(author, (digest.clone(), Signature::new(&digest, &sk)), &c)
                .unwrap();
            if i < 2 {
                assert!(!ready && !q.sealed());
            } else if i == 2 {
                assert!(ready);
                assert_eq!(q.sealed(), !fast);
                assert_eq!(proof.is_some(), !fast);
                if wait {
                    assert_eq!(q.get_qc().unwrap().1.unwrap().votes.len(), 3);
                    assert!(q.sealed());
                }
            } else if fast && !wait {
                assert_eq!(proof.unwrap().votes.len(), 4);
            } else {
                assert!(!ready && proof.is_none());
                assert_eq!(q.votes.len(), before);
            }
        }
        assert!(q.sealed());
        assert!(q.get_qc().unwrap().1.is_none());
    }
}

#[test]
fn cleanup_keeps_earlier_holes_and_future_slots_in_every_pipeline() {
    let mut entries: HashMap<_, _> = (1..=9)
        .flat_map(|slot| [(slot, 1), (slot, 2)].map(|key| (key, ())))
        .collect();
    retire_slot_entries(&mut entries, 5);
    for slot in 1..=9 {
        for view in 1..=2 {
            assert_eq!(entries.contains_key(&(slot, view)), slot != 5);
        }
    }
}

#[test]
fn compacted_lane_vote_prefix_preserves_gaps_and_rejects_replays() {
    let mut votes = LaneVotes::default();
    let a = keys()[0].0;
    let b = keys()[1].0;
    for height in [3, 1, 4, 2] {
        assert!(votes.record(a, height));
        assert!(!votes.record(a, height));
    }
    assert_eq!(votes.0[&a].0, 4);
    assert!(votes.0[&a].1.is_empty());
    assert!(!votes.record(a, 3));
    assert!(votes.record(b, 3));
    assert_eq!(votes.0[&b].0, 0);
}

#[test]
fn acknowledged_handles_are_reclaimed_without_cancelling_pending_messages() {
    let (ack, done) = oneshot::channel();
    ack.send(Bytes::new()).unwrap();
    let (pending, waiting) = oneshot::channel();
    let mut handlers = HashMap::from([(1, vec![done, waiting]), (9, vec![oneshot::channel().1])]);
    reap_completed(&mut handlers);
    assert_eq!(handlers.len(), 1);
    assert_eq!(handlers[&1].len(), 1);
    pending.send(Bytes::new()).unwrap();
    reap_completed(&mut handlers);
    assert!(handlers.is_empty());
}

async fn commit(c: &Committee, slot: Slot, extra: Option<&Header>) -> ConsensusRequest {
    let mut proposals = Header::genesis_proposals(c);
    if let Some(h) = extra {
        proposals.insert(
            h.author,
            Proposal {
                height: h.height,
                header_digest: h.digest(),
            },
        );
    }
    let id = ConsensusMessage::Prepare {
        slot,
        view: 1,
        proposals: proposals.clone(),
        tc: None,
        qc_ticket: None,
    }
    .digest();
    let votes = keys()
        .into_iter()
        .map(|(pk, sk)| (pk, Signature::new(&id, &sk)))
        .collect();
    let message = ConsensusMessage::Commit {
        slot,
        view: 1,
        proposals,
        qc: QC { id, votes },
    };
    assert!(verify_commit(&message, c));
    let author = LeaderElector::new(c.clone()).get_leader(slot, 1);
    let (_, key) = keys().into_iter().find(|(pk, _)| *pk == author).unwrap();
    ConsensusRequest::new(author, message, &mut SignatureService::new(key)).await
}

#[tokio::test]
async fn signed_empty_cut_unblocks_buffered_output_and_answers_early_and_late_timeouts() {
    let mut c = committee();
    let (peer, sk) = keys().remove(0);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    c.authorities
        .get_mut(&peer)
        .unwrap()
        .primary
        .primary_to_primary = listener.local_addr().unwrap();
    let path = std::env::temp_dir().join(format!(
        "autobahn-recovery-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let mut store = Store::new(path.to_str().unwrap()).unwrap();
    let h = header();
    h.verify(&c).unwrap();
    store
        .write(h.digest().to_vec(), bincode::serialize(&h).unwrap())
        .await;
    let (tx, mut output) = core_tests::recovery_fixture(c.clone(), store);
    let signer = SignatureService::new(sk);
    let early = Timeout::new(1, 1, None, None, peer, signer.clone()).await;
    tx.send(PrimaryMessage::Timeout(early)).await.unwrap();
    let second = commit(&c, 2, Some(&h)).await;
    tx.send(PrimaryMessage::ConsensusRequest(second.clone()))
        .await
        .unwrap();
    let first = commit(&c, 1, None).await;
    tx.send(PrimaryMessage::ConsensusRequest(first.clone()))
        .await
        .unwrap();
    let bound = Duration::from_secs(3);
    assert_eq!(
        timeout(bound, output.recv()).await.unwrap().unwrap().id,
        h.id
    );
    let late = Timeout::new(2, 1, None, None, peer, signer.clone()).await;
    let mut forged = late.clone();
    forged.signature = Signature::default();
    tx.send(PrimaryMessage::Timeout(forged)).await.unwrap();
    tx.send(PrimaryMessage::Timeout(late)).await.unwrap();
    let (socket, _) = timeout(bound, listener.accept()).await.unwrap().unwrap();
    let mut stream = Framed::new(socket, LengthDelimitedCodec::new());
    for original in [first, second] {
        let frame = timeout(bound, stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let msg: PrimaryMessage = bincode::deserialize(&frame).unwrap();
        let PrimaryMessage::ConsensusRequest(relay) = msg else {
            std::panic!("wrong reply")
        };
        relay.verify(&c).unwrap();
        assert!(verify_commit(&relay.message, &c));
        assert_eq!(relay.author, original.author);
        assert_eq!(relay.message.cut(), original.message.cut());
        stream.send(Bytes::from_static(b"Ack")).await.unwrap();
    }
    assert!(timeout(Duration::from_millis(50), stream.next())
        .await
        .is_err());
    std::fs::remove_dir_all(path).unwrap();
}
