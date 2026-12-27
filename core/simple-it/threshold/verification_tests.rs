//! Real signed remote lane votes at one primary. Keep the process-wide BLS
//! context out of the ordinary signature-free unit tests.
use super::*;
use crate::mempool_eligibility::BatchVotes;
use config::{Authority, ConsensusAddresses, PrimaryAddresses};
use std::{os::unix::fs::DirBuilderExt, path::PathBuf, process::Command};

fn key(i: usize) -> PublicKey {
    PublicKey([i as u8 + 1; 32])
}

fn committee(n: usize) -> Committee {
    let mut authorities = std::collections::BTreeMap::new();
    for i in 0..n {
        authorities.insert(
            key(i),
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
        );
    }
    Committee::new(authorities, ((n - 1) / 3) as u32)
}

struct Fixture(PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

// A lane can wait much longer than max_header_delay for its parent. The
// deadline alone cannot advance the chain. A late parent still advances once.
#[tokio::test]
async fn delayed_parent() {
    use crate::{messages::Certificate, proposer::Proposer};
    use tokio::{
        sync::mpsc::channel,
        time::{timeout, Duration},
    };

    let (parents, rx) = channel(2);
    let (_worker, digests) = channel(1);
    let (tx, mut headers) = channel(2);
    Proposer::spawn(key(0), committee(5), 256, 5, rx, digests, tx, 256);
    let first = headers.recv().await.unwrap();
    assert_eq!(first.height, 1);
    parents.send(Certificate::default()).await.unwrap();
    assert!(timeout(Duration::from_millis(400), headers.recv())
        .await
        .is_err());
    parents
        .send(Certificate {
            height: first.height,
            header_id: first.id.clone(),
            origin: key(0),
            ..Default::default()
        })
        .await
        .unwrap();
    let second = timeout(Duration::from_secs(1), headers.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(second.height, 2);
    assert_eq!(second.parent, first.id);
    drop(parents);
    assert!(timeout(Duration::from_secs(1), headers.recv())
        .await
        .unwrap()
        .is_none());
}

fn exercise(n: usize, author: bool) {
    let path = env::temp_dir().join(format!("simpleit-votes-{:032x}", rand::random::<u128>()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let dir = Fixture(path);
    assert!(LaneVerifier::for_primary(&committee(n)).is_none());
    t::generate_simpleit(&dir.0, (0..n).map(|i| Member(key(i).0)).collect()).unwrap();
    // Each signer is isolated, then validator zero consumes their real wire votes.
    for i in (1..n).chain(std::iter::once(0)) {
        let output = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "auth::verification_tests::signed_lanes",
                "--nocapture",
            ])
            .env("SIMPLEIT_TEST_FIXTURE", &dir.0)
            .env("SIMPLEIT_TEST_N", n.to_string())
            .env("SIMPLEIT_TEST_ID", i.to_string())
            .env("SIMPLEIT_TEST_AUTHOR", if author { "1" } else { "0" })
            .env_remove("DELUGI_AUTOBAHN_THRESHOLD_METRICS")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        if i == 0 {
            let stdout = String::from_utf8(output.stdout).unwrap();
            let marker = if author {
                "author_replay "
            } else {
                "lane_replay "
            };
            assert!(stdout.contains(marker));
            print!("{}", stdout);
        }
    }
}

#[test]
#[ignore = "50-member release benchmark, run explicitly with --ignored --nocapture"]
fn signed_fan_in_50() {
    exercise(50, false);
}

#[test]
fn signed_author_collected_lanes_31() {
    exercise(31, true);
}

#[test]
fn signed_lanes() {
    let Some(dir) = env::var_os("SIMPLEIT_TEST_FIXTURE") else {
        return exercise(5, false);
    };
    let dir = PathBuf::from(dir);
    let n: usize = env::var("SIMPLEIT_TEST_N").unwrap().parse().unwrap();
    let me: usize = env::var("SIMPLEIT_TEST_ID").unwrap().parse().unwrap();
    let my_share = dir.join(format!("threshold-{}.json", hex::encode(key(me).0)));
    t::initialize_simpleit(
        &dir.join("threshold-public.json"),
        Some(&my_share),
        (0..n).map(|i| Member(key(i).0)).collect(),
        Some(Member(key(me).0)),
    )
    .unwrap();
    LANES_ONLY.set(true).unwrap();
    if env::var("SIMPLEIT_TEST_AUTHOR").as_deref() == Ok("1") {
        install_profile(true, true);
        return tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(author_lanes(&dir, n, me));
    }
    if me != 0 {
        let votes: Vec<_> = (0..n)
            .map(|i| {
                let id = Id([i as u8 + 1; 32]);
                Vote {
                    proof: Lane::new(key(i), 1, &id),
                    origin: key(i),
                    id,
                    author: key(me),
                    height: 1,
                }
            })
            .collect();
        fs::write(
            dir.join(me.to_string()),
            bincode::serialize(&votes).unwrap(),
        )
        .unwrap();
        return;
    }
    // Hold the blocking pool so the connection can be cancelled deterministically
    // after submitting work, before the worker can possibly finish.
    let committee = committee(n);
    let verifier = LaneVerifier::for_primary(&committee).unwrap();
    let limit = verifier.slots.available_permits();
    let votes: Vec<Vote> = bincode::deserialize(&fs::read(dir.join("1")).unwrap()).unwrap();
    tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .build()
        .unwrap()
        .block_on(async {
            let (release, gate) = std::sync::mpsc::channel();
            let (entered, started) = tokio::sync::oneshot::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                entered.send(()).unwrap();
                let _ = gate.recv();
            });
            started.await.unwrap();
            {
                let check = verifier.verify(votes[0].clone());
                tokio::pin!(check);
                assert!(futures::poll!(&mut check).is_pending());
            }
            assert_eq!(verifier.slots.available_permits(), limit - 1);
            release.send(()).unwrap();
            blocker.await.unwrap();
        });
    // Runtime shutdown waits for the detached blocking check.
    assert_eq!(verifier.slots.available_permits(), limit);
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
        .block_on(replay(&dir, n));
}

fn counters(dir: &Path) -> serde_json::Value {
    let path = dir.join("counts.json");
    t::write_metrics(&path).unwrap();
    serde_json::from_slice::<serde_json::Value>(&fs::read(path).unwrap()).unwrap()["phases"].take()
}

async fn author_lanes(dir: &Path, n: usize, me: usize) {
    use crate::messages::{Certificate as LaneCertificate, CutProposal, Header};

    let first = Header::new(key(0), 1, vec![vec![42]], Id::default()).await;
    let vote = Vote::new(&first, &key(me)).await;
    let bytes = bincode::serialize(&vote).unwrap();
    // A single strong share, with no weak share on the wire.
    let fields = (
        &vote.proof.1,
        &vote.id,
        vote.height,
        vote.origin,
        vote.author,
    );
    assert_eq!(bytes, bincode::serialize(&fields).unwrap());
    fs::write(dir.join(me.to_string()), bytes).unwrap();
    if me != 0 {
        return;
    }
    let c = committee(n);
    let q = c.quorum_threshold() as usize;
    assert_eq!((n, c.f_num, q), (31, 10, 21));
    first.verify(&c).unwrap();
    let read = |i: usize| -> Vote {
        bincode::deserialize(&fs::read(dir.join(i.to_string())).unwrap()).unwrap()
    };
    let mut lanes = BatchVotes::new(&c, 10);
    let mut bad = read(1);
    bad.verify(&c).unwrap();
    assert!(lanes.record(&bad, &c, key(1)).is_err(), "wrong collector");
    bad.author = key(2);
    assert!(bad.verify(&c).is_err(), "relabelled signer");
    let mut bad = read(1);
    bad.origin = key(2);
    assert!(bad.verify(&c).is_err(), "wrong lane");

    for i in 0..q - 1 {
        let v = read(i);
        v.verify(&c).unwrap();
        assert!(lanes.record(&v, &c, key(0)).unwrap().0.is_none());
    }
    assert!(
        lanes.record(&read(1), &c, key(0)).is_err(),
        "duplicate voter"
    );
    assert_eq!(lanes.current_cut()[&key(0)].height, 0);
    assert!(lanes.proofs().is_empty());
    let final_vote = read(q - 1);
    final_vote.verify(&c).unwrap();
    let cert = lanes.record(&final_vote, &c, key(0)).unwrap().0.unwrap();
    let cert: LaneCertificate = bincode::deserialize(&bincode::serialize(&cert).unwrap()).unwrap();
    assert_eq!(cert.header_id, first.id);
    cert.proof.lane(key(0), 1, &first.id, true).unwrap();
    assert!(lanes.remember_verified(&cert).unwrap());
    assert!(!lanes.remember_verified(&cert).unwrap());
    let mut conflict = cert.clone();
    conflict.header_id = Id([99; 32]);
    assert!(lanes.remember_verified(&conflict).is_err());
    let mut child = Header::new(key(0), 2, vec![], first.id.clone()).await;
    assert!(child.verify(&c).is_err(), "missing parent proof");
    assert!(BatchVotes::new(&c, 10).attach_parent(&mut child).is_err());
    let mut wrong_parent = Header::new(key(0), 2, vec![], Id([99; 32])).await;
    assert!(lanes.attach_parent(&mut wrong_parent).is_err());
    lanes.attach_parent(&mut child).unwrap();
    assert!(lanes.attach_parent(&mut child).is_err());
    let child: Header = bincode::deserialize(&bincode::serialize(&child).unwrap()).unwrap();
    child.verify(&c).unwrap();
    for (author, height, parent) in [
        (key(1), 2, first.id.clone()),
        (key(0), 3, first.id.clone()),
        (key(0), 2, conflict.header_id),
        (key(0), 1, Id::default()),
    ] {
        // Recompute the header ID so only the parent-proof check can fail.
        let mut forged = Header::new(author, height, vec![], parent).await;
        forged.parent_proof = child.parent_proof.clone();
        assert!(forged.verify(&c).is_err());
    }

    let cut = CutProposal {
        proposer: key(1),
        round: 1,
        tips: lanes.current_cut(),
        lane_proofs: lanes.proofs(),
        ..Default::default()
    };
    let cut: CutProposal = bincode::deserialize(&bincode::serialize(&cut).unwrap()).unwrap();
    let mut remote = BatchVotes::new(&c, 10);
    remote.check_cut(&cut.tips).unwrap();
    assert!(!remote.ready_or_defer(1, 1, &cut.id(), &cut.tips));
    // Malformed child witnesses must never enter a timeout-driven retry,
    // even if the parent is unknown. Deferred proofs do not advance a lane.
    let mut children = std::collections::HashMap::new();
    let mut child_cut = cut.clone();
    child_cut.round = 2;
    let mut invalid = child_cut.clone();
    invalid.lane_proofs.clear();
    assert!(remote.defer_child(&mut children, invalid).is_err());
    assert!(children.is_empty());
    remote.defer_child(&mut children, child_cut.clone()).unwrap();
    assert_eq!(remote.current_cut()[&key(0)].height, 0);
    let mut invalid = child_cut.clone();
    invalid.lane_proofs.insert(key(0), Certificate::default());
    assert!(remote.defer_child(&mut children, invalid).is_err());
    let waiting = &children[&child_cut.parent_cut];
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].id(), child_cut.id());
    let proofs = cut.verify_lane_proofs(|_, _, _| false).unwrap();
    assert_eq!(proofs.len(), 1);
    assert!(remote.remember_verified(&proofs[0]).unwrap());
    assert!(remote.ready_or_defer(1, 1, &cut.id(), &cut.tips));
    let verify =
        |p: &CutProposal| p.verify_lane_proofs(|k, tip, proof| remote.known(k, tip, proof));
    assert!(verify(&cut).unwrap().is_empty(), "cached identical proof");
    let mut bad = cut.clone();
    bad.lane_proofs.clear();
    assert!(verify(&bad).is_err());
    bad.lane_proofs.insert(key(0), Certificate::default());
    assert!(verify(&bad).is_err(), "cached tip with substituted proof");
    let mut bad = cut.clone();
    bad.lane_proofs.insert(key(1), cert.proof.clone());
    assert!(verify(&bad).is_err(), "extra proof on genesis lane");
    let mut bad = cut.clone();
    bad.tips.get_mut(&key(0)).unwrap().height += 1;
    assert!(verify(&bad).is_err(), "proof reused at a different height");
    let members: Vec<_> = (0..n).map(|i| hex::encode(key(i).0)).collect();
    verify_event(serde_json::json!({"event":"apply", "cuts":[cut]}), &members);

    let counts = counters(dir);
    assert_eq!(counts["prepare"]["sign"], 1);
    assert_eq!(counts["prepare"]["combine"], 1);
    assert!(counts["prepare"]["verify_share"].as_u64().unwrap() >= q as u64);
    assert!(counts["prepare"]["verify_certificate"].as_u64().unwrap() > 0);
    for phase in ["availability", "fast", "confirm"] {
        let mut values = counts[phase].as_object().unwrap().values();
        assert!(values.all(|v| v.as_u64() == Some(0)));
    }
    unsigned_ordering(&c, cut.id()).await;
    assert_eq!(counts, counters(dir), "ordering performed BLS work");
    println!("author_replay n={n} quorum={q}");
}

async fn unsigned_ordering(c: &Committee, id: Id) {
    use crate::messages::CutVote;

    let vote = CutVote {
        proof: Share::new(false, 1, &id),
        round: 1,
        cut_id: id.clone(),
        author: key(0),
    };
    vote.verify(c).unwrap();
    assert_eq!(
        bincode::serialize(&vote).unwrap(),
        bincode::serialize(&(1u64, &id, key(0))).unwrap()
    );
    let decide = Decide::new(id.clone(), 1, &key(0), &key(0)).await;
    decide.verify(c).unwrap();
    assert_eq!(
        bincode::serialize(&decide).unwrap(),
        bincode::serialize(&(&id, 1u64, key(0), key(0))).unwrap()
    );
    let mut cert = CutCertificate {
        round: 1,
        cut_id: id,
        votes: (0..c.quorum_threshold() as usize).map(key).collect(),
        ..Default::default()
    };
    cert.verify(c).unwrap();
    assert!(serde_json::to_value(&cert).unwrap()["proof"].is_null());
    cert.votes.pop();
    assert!(cert.verify(c).is_err());
    cert.votes.push(key(0));
    assert!(cert.verify(c).is_err());
}

async fn replay(dir: &Path, n: usize) {
    let c = committee(n);
    let verifier = LaneVerifier::for_primary(&c).unwrap();
    let limit = verifier.slots.available_permits();
    let expected = std::thread::available_parallelism()
        .map_or(1, |n| n.get().saturating_sub(1).clamp(1, 6));
    assert_eq!(limit, expected);
    let read = |i: usize| -> Vec<Vote> {
        bincode::deserialize(&fs::read(dir.join(i.to_string())).unwrap()).unwrap()
    };
    // All clones contend for the same permits. Cancelling a queued receive
    // must neither enter the verifier nor lose capacity.
    let held = verifier
        .slots
        .clone()
        .acquire_many_owned(limit as u32)
        .await
        .unwrap();
    {
        let other = verifier.clone();
        let check = other.verify(read(1).remove(0));
        tokio::pin!(check);
        assert!(futures::poll!(&mut check).is_pending());
    }
    drop(held);
    assert_eq!(verifier.slots.available_permits(), limit);
    let mut bad = read(1).remove(0);
    bad.proof.1 = read(2).remove(0).proof.1;
    assert!(verifier.verify(bad).await.unwrap().is_none());
    let mut checked = verifier.verify(read(1).remove(0)).await.unwrap().unwrap();
    checked.height += 1;
    assert!(
        checked.verify(&c).is_err(),
        "verification marker reused for a changed statement"
    );
    let mut passes = vec![(false, 0), (true, 0), (true, 0), (false, 0)];
    // Keep the 50-member burst replay, then pace one 49-vote wave per
    // hypothetical full header. 10,000 aggregate tx/s and 250 useful bytes
    // give 26.2 and 52.4 ms spacing at 64 and 128 KiB. These are input
    // schedules for decoded votes, not a change to the protocol's batching.
    if n == 50 {
        for kib in [64, 128, 128, 64] {
            let gap_us = (kib * 1024 / 250) * 1_000_000u64 / 10_000;
            passes.push((true, gap_us));
        }
    }
    for (parallel, gap_us) in passes {
        let streams: Vec<_> = (1..n).map(read).collect();
        let before = counters(dir);
        let (tx, mut rx) = tokio::sync::mpsc::channel(crate::primary::CHANNEL_CAPACITY);
        let mut batches = BatchVotes::new(&c, 10);
        let mut received = vec![0; n];
        let mut certificates = 0;
        let mut sojourn = Vec::with_capacity(n * (n - 1));
        let mut in_window = 0;
        let due = |i: usize| std::time::Duration::from_micros(gap_us * i as u64);
        let start = Instant::now();
        let send = async {
            let mut jobs = Vec::new();
            for stream in streams {
                let verifier = &verifier;
                let out = tx.clone();
                jobs.push(async move {
                    for (index, vote) in stream.into_iter().enumerate() {
                        if gap_us > 0 && start.elapsed() < due(index) {
                            tokio::time::sleep_until((start + due(index)).into()).await;
                        }
                        let v = if parallel {
                            verifier.verify(vote).await.unwrap().unwrap()
                        } else {
                            vote
                        };
                        out.send(v).await.unwrap();
                    }
                });
            }
            drop(tx);
            futures::future::join_all(jobs).await;
        };
        let collect = async {
            while let Some(v) = rx.recv().await {
                let next = &mut received[v.author.0[0] as usize - 1];
                assert_eq!(v.origin, key(*next));
                *next += 1;
                v.verify(&c).unwrap();
                let (cert, _) = batches.record(&v, &c, key(0)).unwrap();
                certificates += usize::from(cert.is_some());
                if gap_us > 0 {
                    let done = start.elapsed();
                    in_window += usize::from(done < due(n));
                    sojourn.push(done.checked_sub(due(*next - 1)).unwrap().as_micros());
                }
            }
        };
        tokio::join!(send, collect);
        let elapsed = start.elapsed();
        let after = counters(dir);
        assert!(received[1..].iter().all(|k| *k == n));
        assert_eq!(certificates, n);
        let cut = batches.current_cut();
        assert_eq!(cut.len(), n);
        for (i, tip) in cut.values().enumerate() {
            assert_eq!(tip.height, 1);
            assert_eq!(tip.header_digest, Id([i as u8 + 1; 32]));
        }
        let count = (n * (n - 1)) as u64;
        let separate = distinct_selection(n);
        assert_eq!(separate, n == 5);
        for (phase, shares, combines) in [
            ("availability", count, n as u64),
            ("fast", if separate { count } else { 0 }, if separate { n as u64 } else { 0 }),
            ("prepare", count, if separate { 1 } else { n as u64 }),
        ] {
            let delta =
                |op: &str| after[phase][op].as_u64().unwrap() - before[phase][op].as_u64().unwrap();
            assert_eq!(
                delta("verify_share"),
                shares,
                "missing or repeated {} pairing",
                phase
            );
            assert_eq!(delta("combine"), combines);
            assert_eq!(delta("verify_certificate"), combines);
        }
        assert_eq!(verifier.slots.available_permits(), limit);
        if gap_us == 0 {
            println!(
                "lane_replay n={} remote_votes={} workers={} elapsed_us={}",
                n,
                count,
                if parallel { limit } else { 0 },
                elapsed.as_micros()
            );
        } else {
            assert_eq!(sojourn.len(), count as usize);
            sojourn.sort_unstable();
            let percentile = |q: usize| sojourn[(sojourn.len() * q).div_ceil(100) - 1];
            println!(
                "lane_paced gap_us={} workers={} window_us={} remote_votes={} in_window={} elapsed_us={} p50_us={} p95_us={} p99_us={}",
                gap_us, limit, due(n).as_micros(), count, in_window, elapsed.as_micros(),
                percentile(50), percentile(95), percentile(99)
            );
        }
    }
}
