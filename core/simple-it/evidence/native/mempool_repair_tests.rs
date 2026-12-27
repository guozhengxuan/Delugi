use super::*;
use crate::header_waiter::WaiterMessage;
use crate::messages::Proposal;
use config::{Authority, ConsensusAddresses, PrimaryAddresses};
use tokio::sync::mpsc::channel;
use tokio::time::{timeout, Duration};

const RETRY: Duration = Duration::from_millis(30);

fn member(i: usize) -> PublicKey {
    PublicKey([i as u8 + 1; 32])
}

fn committee() -> Committee {
    let authorities = (0..50)
        .map(|i| {
            (
                member(i),
                Authority {
                    node_id: Some(i),
                    stake: 1,
                    consensus: ConsensusAddresses {
                        consensus_to_consensus: "127.0.0.1:19000".parse().unwrap(),
                    },
                    primary: PrimaryAddresses {
                        primary_to_primary: "127.0.0.1:19001".parse().unwrap(),
                        worker_to_primary: "127.0.0.1:19002".parse().unwrap(),
                    },
                    workers: Default::default(),
                },
            )
        })
        .collect();
    Committee::new(authorities, 16)
}

// This is the post-verification channel from Core, not a wire certificate.
fn certificate(h: &Header) -> Certificate {
    Certificate {
        origin: h.author,
        height: h.height,
        header_id: h.id.clone(),
        ..Default::default()
    }
}

fn cut(round: Slot, tips: &[&Header]) -> ConsensusMessage {
    ConsensusMessage::Commit {
        round,
        proposals: tips
            .iter()
            .map(|h| {
                (
                    h.author,
                    Proposal {
                        height: h.height,
                        header_digest: h.id.clone(),
                    },
                )
            })
            .collect(),
    }
}

async fn store_body(store: &mut Store, h: &Header) {
    store
        .write(h.id.to_vec(), bincode::serialize(h).unwrap())
        .await;
}

async fn requested(rx: &mut Receiver<WaiterMessage>) -> Digest {
    match rx.recv().await {
        Some(WaiterMessage::SyncHeader(digest)) => digest,
        _ => panic!("expected a missing committed header request"),
    }
}

async fn check_repair(path: &str) {
    let committee = committee();
    let mut store = Store::new(path).unwrap();
    let (tx_requests, mut requests) = channel(16);
    let (tx_waiter, _waiter) = channel(1);
    let synchronizer = Synchronizer::new(
        member(11),
        &committee,
        store.clone(),
        tx_requests,
        tx_waiter,
    );
    let (_mempool, rx_mempool) = channel(1);
    let (certs, rx_deliver) = channel(1);
    let (commits, rx_commit_message) = channel(1);
    let (tx_output, mut output) = channel(16);
    let mut committer = Committer {
        gc_depth: 50,
        rx_mempool,
        rx_deliver,
        rx_commit_message,
        tx_output,
        synchronizer,
        genesis: Certificate::genesis(&committee),
        repair_delay: RETRY,
    };

    // A correct tip digest cannot excuse a disconnected parent at the
    // boundary between two separately committed cuts.
    let detached = Header::new(member(32), 2, vec![vec![6]], Digest([42; 32])).await;
    store_body(&mut store, &detached).await;
    let mut state = State::new(committer.genesis.clone());
    state
        .last_executed
        .insert(detached.author, (1, Digest([21; 32])));
    state.dag.entry(2).or_default().insert(
        detached.author,
        (certificate(&detached).digest(), certificate(&detached)),
    );
    let proposals = match cut(2, &[&detached]) {
        ConsensusMessage::Commit { proposals, .. } => proposals,
        _ => unreachable!(),
    };
    assert!(committer
        .execute_commit_proposals(&mut state, 2, &proposals)
        .await
        .is_err());
    assert!(matches!(state.blocker, Some((2, _, "parent_mismatch"))));
    assert_eq!(state.last_executed[&detached.author].0, 1);
    assert!(output.is_empty());

    // Lane 24 is entirely absent. The other three bodies are already local.
    let a1 = Header::new(member(24), 1, vec![vec![1]], Digest::default()).await;
    let a2 = Header::new(member(24), 2, vec![vec![2]], a1.id.clone()).await;
    let b1 = Header::new(member(11), 1, vec![vec![3]], Digest::default()).await;
    let c1 = Header::new(member(12), 1, vec![vec![4]], Digest::default()).await;
    let d1 = Header::new(member(19), 1, vec![vec![5]], Digest::default()).await;
    for h in [&b1, &c1, &d1] {
        store_body(&mut store, h).await;
    }
    let first = cut(3, &[&a2, &b1]);
    let second = cut(4, &[&a2, &b1, &c1]);
    let third = cut(6, &[&a2, &b1, &c1, &d1]);
    let task = tokio::spawn(async move { committer.run().await });

    // A single-slot channel and reserve() give a dequeue barrier. Deliver
    // the missing tip's certificate last, after all three cuts are queued.
    for msg in [&first, &second, &third] {
        commits.send(msg.clone()).await.unwrap();
    }
    drop(commits.reserve().await.unwrap());
    for h in [&b1, &d1, &a2] {
        certs.send(certificate(h)).await.unwrap();
    }

    // Drop the first request. No more decisions or certificates arrive
    // until the timer has recovered the complete first cut from storage.
    assert_eq!(requested(&mut requests).await, a2.id);
    assert_eq!(requested(&mut requests).await, a2.id);
    assert!(output.is_empty(), "partial cut before the tip arrived");
    store_body(&mut store, &a2).await;
    loop {
        let id = requested(&mut requests).await;
        if id == a1.id {
            break;
        }
        assert_eq!(id, a2.id, "unexpected concurrent repair");
    }
    assert!(output.is_empty(), "partial cut before the parent arrived");
    store_body(&mut store, &a1).await;
    // Sorted by height and then authority, independent of HashMap order.
    for h in [&b1, &a1, &a2] {
        assert_eq!(output.recv().await.unwrap().id, h.id);
    }

    // Round 4 has every body but no matching certificate for lane 12.
    // Its successor must not bypass it, even when its new lane is ready.
    assert!(timeout(RETRY * 3, output.recv()).await.is_err());
    let mut wrong = certificate(&c1);
    wrong.header_id = Digest([99; 32]);
    certs.send(wrong).await.unwrap();
    drop(certs.reserve().await.unwrap());
    assert!(timeout(RETRY * 3, output.recv()).await.is_err());
    certs.send(certificate(&c1)).await.unwrap();
    for h in [&c1, &d1] {
        assert_eq!(output.recv().await.unwrap().id, h.id);
    }

    for msg in [first, second, third] {
        commits.send(msg).await.unwrap();
    }
    drop(commits.reserve().await.unwrap());
    assert!(
        timeout(RETRY * 3, output.recv()).await.is_err(),
        "duplicate expansion"
    );
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
}

#[test]
fn committed_cut_recovers_after_lost_request_without_new_consensus_traffic() {
    struct TestDir(std::path::PathBuf);
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let path = std::env::temp_dir().join(format!(
        "simpleit-cut-repair-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir(&path).unwrap();
    let dir = TestDir(path);
    // Drop the runtime and its RocksDB worker before removing the directory.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    runtime.block_on(async {
        timeout(
            Duration::from_secs(5),
            check_repair(dir.0.to_str().unwrap()),
        )
        .await
        .expect("committer stalled after losing a repair request");
    });
}

#[test]
fn repair_fanout_is_rate_limited_per_digest() {
    use crate::header_waiter::request_due;
    let mut sent = HashMap::new();
    let start = Instant::now();
    let delay = RETRY;
    let a = Digest([1; 32]);
    let b = Digest([2; 32]);
    assert!(request_due(&mut sent, a.clone(), start, delay));
    assert!(request_due(&mut sent, b.clone(), start, delay));
    assert!(!request_due(
        &mut sent,
        a.clone(),
        start + RETRY - Duration::from_millis(1),
        delay
    ));
    assert!(request_due(&mut sent, a.clone(), start + RETRY, delay));
    assert!(!request_due(&mut sent, a, start + RETRY, delay));
    assert!(request_due(&mut sent, b, start + RETRY * 2, delay));
}
