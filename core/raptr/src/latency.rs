//! Optional, bounded, process-local latency observations.
//!
//! No clock domain or protocol metadata is inferred here. The replica installs
//! its monotonic clock before starting native actors. Disabled observation does
//! not evaluate the event closure. All identities are exact native identities;
//! availability may overlap proposal/consensus and is not a sequential barrier.
use crate::{BatchKey, Digest, SectionKind};
use std::collections::VecDeque;
use std::sync::{
    mpsc::{self, Receiver, SyncSender, TrySendError},
    Arc, Condvar, Mutex, OnceLock,
};
use std::time::Instant;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventKind {
    BatchBroadcast {
        batch: BatchKey,
    },
    BatchReceived {
        batch: BatchKey,
    },
    BatchQueued {
        batch: BatchKey,
        creation_wall_us: u64,
        observer_wall_us: u64,
    },
    ProofQueued {
        batch: BatchKey,
    },
    ProposalPullStarted {
        round: i64,
        minimum_batch_age_us: Option<u64>,
        excluded_authors: Vec<usize>,
    },
    RestrictedBroadcast {
        round: i64,
        batch: BatchKey,
        recipients: Vec<usize>,
    },
    ProposalPayloadSelected {
        round: i64,
        proof_count: usize,
        batches: Vec<BatchKey>,
        /// Exact per-subblock batch counts for the local publication trial.
        subblock_sizes: Option<Vec<usize>>,
    },
    ProposalEmitted {
        round: i64,
        digest: Digest,
    },
    Vote {
        kind: VoteKind,
        round: i64,
        digest: Digest,
        prefix: usize,
        peer: usize,
    },
    BatchStored {
        batch: BatchKey,
    },
    AvailabilityQuorum {
        batch: BatchKey,
    },
    ProposalValidated {
        round: i64,
        digest: Digest,
    },
    Committed {
        round: i64,
        digest: Digest,
        include_proofs: bool,
        from_prefix: usize,
        to_prefix: usize,
    },
    PayloadReady {
        round: i64,
        digest: Digest,
        section: SectionKind,
    },
    PrefixReleased {
        round: i64,
        digest: Digest,
        section: SectionKind,
    },
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VoteKind {
    QcSent,
    QcReceived,
    CcSent,
    CcReceived,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub at_us: u64,
    pub kind: EventKind,
}

/// Already queued events belong to the consumer. The final partial batch
/// travels with this snapshot so freeze never waits for a disk flush.
pub struct Snapshot {
    pub tail: Vec<Event>,
    pub event_count: u64,
    pub max_events: usize,
    pub backpressure_count: u64,
    pub backpressure_us: u64,
}

struct State {
    tx: Option<SyncSender<Vec<Event>>>,
    pending: Vec<Event>,
    heap_bytes: usize,
    count: u64,
    waits: u64,
    wait_us: u64,
    // FIFO tickets for full batches still owned by their calling threads.
    // No second worker or unbounded queue of detached batches.
    waiting: VecDeque<Instant>,
}

pub struct Recorder {
    clock: fn() -> u64,
    max_events: usize,
    width: usize,
    state: Mutex<State>,
    turn: Condvar,
}

static RECORDER: OnceLock<Arc<Recorder>> = OnceLock::new();

/// One native replica runs in each process. Reinstallation is rejected so
/// observations from distinct runs cannot silently share an archive.
pub fn install(
    max_events: usize,
    clock: fn() -> u64,
) -> Result<(Arc<Recorder>, Receiver<Vec<Event>>), &'static str> {
    if max_events == 0 {
        return Err("latency trace max_events must be positive");
    }
    let (recorder, rx) = Recorder::new(max_events, clock);
    let recorder = Arc::new(recorder);
    RECORDER
        .set(recorder.clone())
        .map_err(|_| "latency recorder already installed")?;
    Ok((recorder, rx))
}

pub fn enabled() -> bool {
    RECORDER.get().is_some()
}

pub fn record(make: impl FnOnce() -> EventKind) {
    if let Some(recorder) = RECORDER.get() {
        recorder.record(make);
    }
}

impl Recorder {
    fn new(max_events: usize, clock: fn() -> u64) -> (Self, Receiver<Vec<Event>>) {
        // Reserve a batch for each endpoint. A hint of one uses a rendezvous
        // channel. The spill worker owns serialization and all trace file I/O.
        let budget = max_events.min(8192);
        let width = (budget / 4).clamp(1, 1024);
        let (tx, rx) = mpsc::sync_channel((budget / width).saturating_sub(2));
        let recorder = Self {
            clock,
            max_events,
            width,
            state: Mutex::new(State {
                tx: Some(tx),
                pending: Vec::with_capacity(width),
                heap_bytes: 0,
                count: 0,
                waits: 0,
                wait_us: 0,
                waiting: VecDeque::new(),
            }),
            turn: Condvar::new(),
        };
        (recorder, rx)
    }

    fn record(&self, make: impl FnOnce() -> EventKind) {
        // Capture the boundary before observer lock contention or identity
        // construction. Events from concurrent workers need not be time-sorted.
        let at_us = (self.clock)();
        let mut state = self.state.lock().expect("latency recorder lock");
        if state.tx.is_none() {
            return;
        }
        let kind = make();
        // A selected proposal may own many batch identities. Flush early so
        // each queued vector also has a heap budget plus one native event.
        state.heap_bytes += match &kind {
            EventKind::ProposalPayloadSelected {
                batches,
                subblock_sizes,
                ..
            } => {
                batches.capacity() * std::mem::size_of::<BatchKey>()
                    + subblock_sizes.as_ref().map_or(0, Vec::capacity)
                        * std::mem::size_of::<usize>()
            }
            EventKind::ProposalPullStarted {
                excluded_authors, ..
            } => excluded_authors.capacity() * std::mem::size_of::<usize>(),
            EventKind::RestrictedBroadcast { recipients, .. } => {
                recipients.capacity() * std::mem::size_of::<usize>()
            }
            _ => 0,
        };
        state.pending.push(Event { at_us, kind });
        state.count += 1;
        if state.pending.len() == self.width || state.heap_bytes >= 1024 * 1024 {
            let batch = std::mem::replace(&mut state.pending, Vec::with_capacity(self.width));
            state.heap_bytes = 0;
            // Preserve the registration order even when an earlier producer
            // was descheduled before it could submit a full batch.
            let batch = if state.waiting.is_empty() {
                match state.tx.as_ref().unwrap().try_send(batch) {
                    Ok(()) => return,
                    Err(TrySendError::Disconnected(_)) => {
                        state.tx = None;
                        return;
                    }
                    Err(TrySendError::Full(batch)) => batch,
                }
            } else {
                batch
            };
            // The clone pins all pre-freeze work until the writer drains.
            // Neither the FIFO wait nor the channel wait holds the recorder
            // lock, so other actors can still record and freeze can cut off
            // observation immediately, even if storage is stalled.
            let tx = state.tx.as_ref().unwrap().clone();
            let ticket = state.waits;
            state.waits += 1;
            state.waiting.push_back(Instant::now());
            while state.waits - state.waiting.len() as u64 != ticket {
                state = self.turn.wait(state).expect("latency recorder lock");
            }
            drop(state);
            let sent = tx.send(batch).is_ok();
            let mut state = self.state.lock().expect("latency recorder lock");
            let start = state.waiting.pop_front().unwrap();
            state.wait_us += start.elapsed().as_micros() as u64;
            if !sent {
                // Sticky failure. The owner joins the writer for the I/O error
                // and must never publish a partial archive.
                state.tx = None;
            }
            self.turn.notify_all();
        }
    }

    /// Cut off all producers atomically, then let the writer drain off the
    /// protocol path. A disconnected consumer or repeated freeze is an error.
    pub fn freeze(&self) -> Result<Snapshot, &'static str> {
        let mut state = self.state.lock().expect("latency recorder lock");
        state
            .tx
            .take()
            .ok_or("latency writer disconnected or already frozen")?;
        // Sum producer wait intervals through freeze only. A queued producer
        // finishing later is still joined by the writer before signed export.
        let cutoff = Instant::now();
        let active_wait_us: u64 = state
            .waiting
            .iter()
            .map(|start| cutoff.duration_since(*start).as_micros() as u64)
            .sum();
        Ok(Snapshot {
            tail: std::mem::take(&mut state.pending),
            event_count: state.count,
            max_events: self.max_events,
            backpressure_count: state.waits,
            backpressure_us: state.wait_us + active_wait_us,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(round: i64) -> EventKind {
        EventKind::Committed {
            round,
            digest: [7; 32],
            include_proofs: false,
            from_prefix: 3,
            to_prefix: 5,
        }
    }

    #[test]
    fn tiny_budget_retains_every_slice_and_freezes_once() {
        let (recorder, rx) = Recorder::new(2, || 123);
        let consumer = std::thread::spawn(move || rx.into_iter().flatten().collect::<Vec<_>>());
        for round in 0..101 {
            recorder.record(|| event(round));
        }
        let snapshot = recorder.freeze().unwrap();
        recorder.record(|| panic!("frozen trace must not construct the event"));
        assert!(recorder.freeze().is_err());
        assert_eq!(snapshot.max_events, 2);
        assert_eq!(snapshot.event_count, 101);
        let mut events = consumer.join().unwrap();
        events.extend(snapshot.tail);
        assert_eq!(events.len(), 101);
        for (i, observed) in events.iter().enumerate() {
            assert_eq!(observed.at_us, 123);
            assert_eq!(observed.kind, event(i as i64));
        }
    }

    #[test]
    fn concurrent_producers_and_partial_final_batch() {
        let (recorder, rx) = Recorder::new(64, || 10);
        let consumer = std::thread::spawn(move || rx.into_iter().flatten().collect::<Vec<_>>());
        std::thread::scope(|scope| {
            for worker in 0..4 {
                let recorder = &recorder;
                scope.spawn(move || {
                    for i in 0..101 {
                        recorder.record(|| event(worker * 101 + i));
                    }
                });
            }
        });
        let snapshot = recorder.freeze().unwrap();
        assert_eq!(snapshot.event_count, 404);
        assert_eq!(snapshot.tail.len(), 4);
        let mut rounds = consumer
            .join()
            .unwrap()
            .into_iter()
            .chain(snapshot.tail)
            .map(|e| match e.kind {
                EventKind::Committed { round, .. } => round,
                _ => unreachable!(),
            })
            .collect::<Vec<_>>();
        rounds.sort_unstable();
        assert_eq!(rounds, (0..404).collect::<Vec<_>>());
    }

    #[test]
    fn stalled_writer_does_not_block_recording_the_tail_or_freeze() {
        use std::{thread, time::Duration};
        let (recorder, rx) = Recorder::new(8, || 10);
        let recorder = Arc::new(recorder);
        // Two batches of two exactly fill this channel. Leave the consumer
        // paused until after freeze and put two concurrent producers behind it.
        for round in 0..4 {
            recorder.record(|| event(round));
        }
        let mut producers = Vec::new();
        for i in 0..2 {
            let sender = recorder.clone();
            producers.push(thread::spawn(move || {
                sender.record(|| event(4 + 2 * i));
                sender.record(|| event(5 + 2 * i));
            }));
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if recorder
                    .state
                    .try_lock()
                    .is_ok_and(|s| s.waiting.len() == i as usize + 1)
                {
                    break;
                }
                assert!(Instant::now() < deadline, "writer held the recorder lock");
                thread::yield_now();
            }
        }
        recorder.record(|| event(8));
        let snapshot = recorder.freeze().unwrap();
        assert_eq!(snapshot.backpressure_count, 2);
        assert_eq!(snapshot.event_count, 9);
        assert_eq!(snapshot.tail.len(), 1);
        recorder.record(|| panic!("frozen recorder constructed a late event"));
        let events = rx
            .into_iter()
            .flatten()
            .chain(snapshot.tail)
            .map(|e| e.kind)
            .collect::<Vec<_>>();
        for producer in producers {
            producer.join().unwrap();
        }
        assert_eq!(events, (0..9).map(event).collect::<Vec<_>>());
    }

    #[test]
    fn writer_loss_prevents_an_apparently_complete_snapshot() {
        let (recorder, rx) = Recorder::new(1, || 10);
        drop(rx);
        recorder.record(|| event(1));
        recorder.record(|| panic!("failed writer must not construct the event"));
        assert!(recorder.freeze().is_err());
    }

    #[test]
    fn no_recorder_means_no_identity_construction() {
        assert!(!enabled());
        record(|| panic!("disabled trace must not construct the event"));
    }
}
