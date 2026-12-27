//! Admission for initial QS batches only. The upstream author awaits its
//! self-delivery, then submits a shared message to per-peer direct-send FIFOs.
//! Control, repair and accepted signed frames never enter these queues.
use super::{ByteAccounting, Channel, Sender};
use serde::Serialize;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

// Aptos a4c98047, config/src/config/network_config.rs NETWORK_CHANNEL_SIZE.
const FIFO_FRAMES: usize = 1024;

pub(super) struct Batch {
    pub bytes: Vec<u8>,
    pub accounting: ByteAccounting,
}

impl Batch {
    fn charge(&self) -> usize {
        self.bytes.capacity()
            + self.accounting.ranges.capacity() * std::mem::size_of::<super::ByteRange>()
    }

    fn admit(&self, sender: &Sender, target: usize) -> Result<bool, String> {
        sender
            .try_send_bulk(
                target as u32,
                Channel::QuorumStore,
                &self.bytes,
                &self.accounting,
            )
            .map(|receipt| receipt.is_some())
    }
}

#[derive(Default, Serialize)]
struct Queue {
    #[serde(skip)]
    fifo: VecDeque<Arc<Batch>>,
    waiting_bytes: usize,
    peak_bytes: usize,
    peak_frames: usize,
    deferred: u64,
    resumed: u64,
    refused: u64,
    refused_payload_bytes: u64,
}

impl Queue {
    fn push(&mut self, batch: &Arc<Batch>, limit: usize) {
        let charge = batch.charge();
        if self.fifo.len() == FIFO_FRAMES || charge > limit - self.waiting_bytes {
            // Upstream FIFO rejects newest before transport acceptance. Never
            // evict an earlier item, fabricate an ACK or allocate a sequence.
            self.refused += 1;
            self.refused_payload_bytes += batch.bytes.len() as u64;
            return;
        }
        self.fifo.push_back(batch.clone());
        self.waiting_bytes += charge;
        self.peak_bytes = self.peak_bytes.max(self.waiting_bytes);
        self.peak_frames = self.peak_frames.max(self.fifo.len());
        self.deferred += 1;
    }
}

pub(super) struct Admission {
    self_gate: tokio::sync::Mutex<()>,
    self_waits: std::sync::atomic::AtomicU64,
    peers: Vec<Mutex<Queue>>,
    limit: usize,
    ready: Notify,
}

impl Admission {
    pub fn new(peers: usize, limit: usize) -> Self {
        Self {
            self_gate: tokio::sync::Mutex::new(()),
            self_waits: Default::default(),
            peers: (0..peers).map(|_| Mutex::default()).collect(),
            limit,
            ready: Notify::new(),
        }
    }

    // Only called by a bounded, independent generator task. The dispatcher
    // remains free to verify and drop leases. Cancellation leaves no gap.
    pub async fn local(&self, sender: &Sender, target: usize, batch: &Batch) -> Result<(), String> {
        let _guard = self.self_gate.lock().await;
        if !batch.admit(sender, target)? {
            self.self_waits
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            loop {
                shared_runtime_async::time::sleep(Duration::from_millis(1)).await;
                if batch.admit(sender, target)? {
                    break;
                }
            }
        }
        Ok(())
    }

    pub fn remote(&self, sender: &Sender, target: usize, batch: &Arc<Batch>) -> Result<(), String> {
        let mut peer = self
            .peers
            .get(target)
            .ok_or("invalid QS peer")?
            .lock()
            .unwrap();
        let idle = peer.fifo.is_empty();
        if idle && batch.admit(sender, target)? {
            return Ok(());
        }
        peer.push(batch, self.limit);
        if idle && !peer.fifo.is_empty() {
            self.ready.notify_one();
        }
        Ok(())
    }

    // One task per node. At most one head per peer per pass. Never wait on a
    // slow destination while another destination has credit. No task per frame.
    pub async fn run(&self, sender: &Sender) -> Result<(), String> {
        loop {
            self.ready.notified().await;
            loop {
                let mut pending = false;
                let mut progress = false;
                for (target, peer) in self.peers.iter().enumerate() {
                    let mut q = peer.lock().unwrap();
                    if let Some(batch) = q.fifo.front() {
                        if batch.admit(sender, target)? {
                            q.waiting_bytes -= q.fifo.pop_front().unwrap().charge();
                            q.resumed += 1;
                            progress = true;
                        }
                        pending |= !q.fifo.is_empty();
                    }
                }
                if !pending {
                    break;
                }
                if progress {
                    tokio::task::yield_now().await;
                } else {
                    shared_runtime_async::time::sleep(Duration::from_millis(1)).await;
                }
            }
        }
    }

    pub fn snapshot(&self) -> serde_json::Value {
        let peers: Vec<_> = self
            .peers
            .iter()
            .map(|p| {
                let q = p.lock().unwrap();
                let mut row = serde_json::json!(&*q);
                row["waiting_frames"] = q.fifo.len().into();
                row
            })
            .collect();
        serde_json::json!({
            "per_peer_pending_bytes": self.limit,
            "per_peer_pending_frames": FIFO_FRAMES,
            "local_waits": self.self_waits.load(std::sync::atomic::Ordering::Relaxed),
            "peers": peers,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use raptr_shared_transport::{AsyncLimits, Service};
    use shared_network::{Transport, TransportSettings};
    use std::net::TcpListener;
    use tokio::time::timeout;

    fn batch(marker: u8, size: usize) -> Arc<Batch> {
        let mut bytes = vec![marker; size];
        bytes[..2].copy_from_slice(&[0, 0]);
        Arc::new(Batch {
            bytes,
            accounting: ByteAccounting::default(),
        })
    }

    #[test]
    fn newest_is_refused_at_either_limit_without_evicting_an_earlier_item() {
        for (count, limit) in [(FIFO_FRAMES, 1 << 20), (2, 63)] {
            let mut queue = Queue::default();
            for i in 0..count {
                queue.push(&batch(i as u8, 24), limit);
            }
            queue.push(&batch(99, 24), limit);
            assert_eq!(queue.refused, 1);
            assert_eq!(queue.refused_payload_bytes, 24);
            assert_eq!(queue.waiting_bytes, count * 24);
            assert_eq!(queue.peak_frames, count);
            assert_eq!(queue.fifo.len(), count);
            for (i, b) in queue.fifo.iter().enumerate() {
                assert_eq!(b.bytes[2], i as u8);
            }
        }
    }

    #[tokio::test]
    async fn local_retries_while_leased_preserves_control_credit_and_stops() {
        let listeners = [0, 1].map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
        let addresses = listeners.iter().map(|s| s.local_addr().unwrap()).collect();
        drop(listeners);
        let transport = Transport::bind(
            0,
            super::super::test_auth(0, 2, 128),
            addresses,
            TransportSettings::default(),
        )
        .unwrap();
        let limits = AsyncLimits {
            inbox_frames: 2,
            inbox_bytes: 256,
            ..AsyncLimits::default()
        };
        let (mut service, tx, mut rx) = Service::start(transport, 0, 128, limits).unwrap();
        let q = Admission::new(2, 256);
        let body = batch(1, 128);
        q.local(&tx, 0, &body).await.unwrap();
        let first = rx.recv().await.unwrap();
        let wait = q.local(&tx, 0, &body);
        tokio::pin!(wait);
        assert!(timeout(Duration::from_millis(15), &mut wait).await.is_err());
        tx.send(
            0,
            Channel::Consensus,
            vec![4; 128],
            ByteAccounting::default(),
        )
        .await
        .unwrap();
        let control = rx.recv().await.unwrap();
        assert_eq!(control.frame.sequence, 2);
        assert_eq!(tx.snapshot().leased_bytes, 256);
        drop((first, control));
        timeout(Duration::from_secs(1), &mut wait)
            .await
            .unwrap()
            .unwrap();
        let second = rx.recv().await.unwrap();
        assert_eq!(second.frame.sequence, 3);
        assert_eq!(second.frame.payload, body.bytes);
        assert_eq!(q.snapshot()["local_waits"], 1);
        // Cancellation and shutdown release the FIFO guard without consuming
        // sequence or byte credit for a message that never entered the inbox.
        assert!(timeout(Duration::from_millis(5), q.local(&tx, 0, &body))
            .await
            .is_err());
        let cancelled = q.local(&tx, 0, &body);
        tokio::pin!(cancelled);
        assert!(timeout(Duration::from_millis(5), &mut cancelled)
            .await
            .is_err());
        service.shutdown();
        assert!(timeout(Duration::from_secs(1), &mut cancelled)
            .await
            .unwrap()
            .is_err());
        drop(second);
        assert_eq!(tx.snapshot().leased_bytes, 0);
        assert_eq!(tx.snapshot().self_frames, 3);
    }

    #[tokio::test]
    async fn slow_peer_keeps_signed_fifo_and_other_peers_progress() {
        // The failed 31-node deployment allowed 128 MiB / 30 per peer.
        // Model one delayed receiver and one healthy receiver with that cap.
        const WIRE: usize = 1 << 20;
        const CAP: usize = (128 << 20) / 30;
        let [local, slow, fast] = [0, 1, 2].map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
        let addresses = [&local, &slow, &fast]
            .iter()
            .map(|s| s.local_addr().unwrap())
            .collect::<Vec<_>>();
        let open = |id| {
            let t = Transport::bind(
                id,
                super::super::test_auth(id, 3, WIRE),
                addresses.clone(),
                TransportSettings {
                    max_outstanding_bytes: CAP * 2,
                    ..TransportSettings::default()
                },
            )
            .unwrap();
            Service::start(t, id, WIRE, AsyncLimits::default()).unwrap()
        };
        drop((local, fast));
        let (mut service, tx, _input) = open(0);
        let (mut healthy, _, mut rx) = open(2);
        let q = Arc::new(Admission::new(3, CAP));
        let (task, sender) = (q.clone(), tx.clone());
        let pump = tokio::spawn(async move { task.run(&sender).await });
        for i in 0..50 {
            q.remote(&tx, 1, &batch(i, 100_000)).unwrap();
        }
        let snapshot = q.snapshot();
        assert!(snapshot["peers"][1]["waiting_frames"].as_u64().unwrap() > 0);
        assert_eq!(snapshot["peers"][1]["refused"], 0);
        // Control remains schedulable even to the slow peer.
        tx.send(
            1,
            Channel::Consensus,
            vec![7; WIRE],
            ByteAccounting::default(),
        )
        .await
        .unwrap();
        q.remote(&tx, 2, &batch(60, 100_000)).unwrap();
        let received = timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received.frame.payload[2], 60);
        drop(slow);
        let (mut delayed, _, mut slow_rx) = open(1);
        timeout(Duration::from_secs(10), async {
            let mut expected = 0;
            for _ in 0..51 {
                let item = slow_rx.recv().await.unwrap();
                if item.frame.layer == Channel::Consensus {
                    assert_eq!(item.frame.sequence, 1);
                } else {
                    assert_eq!(item.frame.payload[2], expected);
                    assert_eq!(item.frame.sequence, u64::from(expected) * 3 + 2);
                    expected += 1;
                }
            }
            assert_eq!(expected, 50);
        })
        .await
        .unwrap();
        let snapshot = q.snapshot();
        let delayed_queue = &snapshot["peers"][1];
        assert_eq!(delayed_queue["deferred"], delayed_queue["resumed"]);
        assert_eq!(delayed_queue["waiting_bytes"], 0);
        assert!(delayed_queue["peak_bytes"].as_u64().unwrap() <= CAP as u64);
        assert_eq!(tx.snapshot().transport.resource_exhaustions, 0);
        assert!(tx.snapshot().transport.peers[&1].maximum_retained_outbound_bytes <= CAP as u64);
        pump.abort();
        assert!(pump.await.unwrap_err().is_cancelled());
        service.shutdown();
        healthy.shutdown();
        delayed.shutdown();
    }
}
