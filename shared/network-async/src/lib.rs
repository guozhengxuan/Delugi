//! Async mailbox facade over the same bounded TCP service used by synchronous
//! actors. Sending completes on enqueue/defer, never on a peer receipt. Protocol
//! codecs, verifiers, actor order, timers and channel dispatch remain with callers.
use shared_network::{
    Accounting, Authentication, Id, Received, SendReceipt, Transport, TransportSnapshot,
};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, Mutex,
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Notify, OwnedSemaphorePermit, Semaphore};

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub inbox_frames: usize,
    pub inbox_bytes: usize,
    pub poll_interval: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            inbox_frames: 4096,
            inbox_bytes: 32 * 1024 * 1024,
            poll_interval: Duration::from_millis(1),
        }
    }
}

/// The payload remains charged through decoding/verification until this object
/// is dropped. Keep it alive across any asynchronous verification operation.
#[derive(Debug)]
pub struct ReceivedBytes<C> {
    pub frame: Received<C>,
    _lease: OwnedSemaphorePermit,
}

struct Status {
    stopped: AtomicBool,
    error: Mutex<Option<String>>,
    changed: Notify,
    inbound_frames: AtomicU64,
    self_frames: AtomicU64,
    pending_bytes: AtomicU64,
    maximum_pending_bytes: AtomicU64,
    maximum_leased_bytes: AtomicU64,
}

impl Status {
    fn stop(&self, error: Option<String>) {
        if let Some(error) = error {
            let mut slot = self.error.lock().unwrap();
            if slot.is_none() {
                *slot = Some(error);
            }
        }
        self.stopped.store(true, Ordering::Release);
        self.changed.notify_waiters();
    }
    fn check(&self) -> Result<(), String> {
        if self.stopped.load(Ordering::Acquire) {
            Err(self
                .error
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| "transport stopped".into()))
        } else {
            Ok(())
        }
    }
}

#[derive(Default)]
struct Local {
    sequence: u64,
    bulk_enabled: bool,
}

struct Mailbox<C> {
    incoming: mpsc::Sender<ReceivedBytes<C>>,
    bytes: Arc<Semaphore>,
    // Split profiles keep loopback outside remote leases. Both paths still
    // enforce bounded byte and frame counts and serialize local sequence.
    local_bytes: Option<Arc<Semaphore>>,
    limit: usize,
    local_limit: usize,
}

impl<C> Mailbox<C> {
    fn loopback(&self) -> &Arc<Semaphore> {
        self.local_bytes.as_ref().unwrap_or(&self.bytes)
    }

    fn used(&self) -> usize {
        self.limit - self.bytes.available_permits() + self.local_limit
            - self
                .local_bytes
                .as_ref()
                .map_or(0, |b| b.available_permits())
    }
}

struct Inner<P: Authentication> {
    id: Id,
    max_message_bytes: usize,
    limits: Limits,
    transport: Mutex<Transport<P>>,
    mailboxes: Vec<Mailbox<P::Channel>>,
    local: Mutex<Local>,
    status: Arc<Status>,
}

pub struct Sender<P: Authentication> {
    inner: Arc<Inner<P>>,
}
impl<P: Authentication> Clone for Sender<P> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<P: Authentication> Sender<P> {
    /// An independent bulk producer may hold a bounded, caller-owned
    /// payload while waiting for admission. Never use this from the sole
    /// consumer of this mailbox. None means no send effect took place.
    pub fn try_send_bulk(
        &self,
        to: Id,
        channel: P::Channel,
        payload: &[u8],
        accounting: &P::Accounting,
    ) -> Result<Option<SendReceipt>, String>
    where
        P::Accounting: Clone,
    {
        self.inner.status.check()?;
        if to != self.inner.id {
            let mut transport = self
                .inner
                .transport
                .lock()
                .map_err(|_| "transport lock poisoned")?;
            if !transport.can_send_bulk(to, channel, payload)? {
                return Ok(None);
            }
            return transport
                .send_or_defer_accounted(to, channel, payload.to_vec(), accounting.clone())
                .map(Some);
        }
        if payload.len() > self.inner.max_message_bytes {
            return Err("self message exceeds declared bound".into());
        }
        let lane = self.inner.mailbox(channel, payload)?;
        // Preserve one frame for control on profiles sharing a mailbox.
        let mut local = self
            .inner
            .local
            .lock()
            .map_err(|_| "self sequence lock poisoned")?;
        local.bulk_enabled = true;
        if !self.inner.can_admit_data(lane, payload.len(), true, false) {
            return Ok(None);
        }
        let lease = match lane
            .loopback()
            .clone()
            .try_acquire_many_owned(payload.len() as u32)
        {
            Ok(lease) => lease,
            Err(tokio::sync::TryAcquireError::NoPermits) => return Ok(None),
            Err(_) => return Err("async transport mailbox closed".into()),
        };
        let permit = match lane.incoming.try_reserve() {
            Ok(permit) => permit,
            Err(mpsc::error::TrySendError::Full(_)) => return Ok(None),
            Err(_) => return Err("async transport mailbox closed".into()),
        };
        accounting.validate(channel, payload)?;
        let next = local
            .sequence
            .checked_add(1)
            .ok_or("self sequence exhausted")?;
        self.inner.record_leased();
        permit.send(ReceivedBytes {
            frame: Received {
                from: to,
                sequence: next,
                layer: channel,
                payload: payload.to_vec(),
                received_at: Instant::now(),
            },
            _lease: lease,
        });
        local.sequence = next;
        self.inner
            .status
            .self_frames
            .fetch_add(1, Ordering::Relaxed);
        Ok(Some(SendReceipt {
            sequence: next,
            deferred: false,
            dropped: false,
        }))
    }

    /// No socket write or ACK wait occurs in this future. On profiles with
    /// peer isolation, check receipt.dropped for explicit peer-local refusal.
    pub async fn send(
        &self,
        to: Id,
        channel: P::Channel,
        payload: Vec<u8>,
        accounting: P::Accounting,
    ) -> Result<SendReceipt, String> {
        self.inner.status.check()?;
        if to != self.inner.id {
            return self
                .inner
                .transport
                .lock()
                .map_err(|_| "transport lock poisoned")?
                .send_or_defer_accounted(to, channel, payload, accounting);
        }
        // Self-delivery is an ordered local effect. It incurs no network bytes.
        // Never await its queue from an actor that is also its sole consumer.
        accounting.validate(channel, &payload)?;
        if payload.len() > self.inner.max_message_bytes {
            return Err("self message exceeds declared bound".into());
        }
        let lane = self.inner.mailbox(channel, &payload)?;
        let mut local = self
            .inner
            .local
            .lock()
            .map_err(|_| "self sequence lock poisoned")?;
        let next = local
            .sequence
            .checked_add(1)
            .ok_or("self sequence exhausted")?;
        let lease = lane
            .loopback()
            .clone()
            .try_acquire_many_owned(payload.len() as u32)
            .map_err(|_| "async self-delivery byte envelope exhausted")?;
        self.inner.record_leased();
        let frame = Received {
            from: to,
            sequence: next,
            layer: channel,
            payload,
            received_at: Instant::now(),
        };
        lane.incoming
            .try_send(ReceivedBytes {
                frame,
                _lease: lease,
            })
            .map_err(|_| "async self-delivery frame envelope exhausted or closed")?;
        local.sequence = next;
        self.inner
            .status
            .self_frames
            .fetch_add(1, Ordering::Relaxed);
        Ok(SendReceipt {
            sequence: next,
            deferred: false,
            dropped: false,
        })
    }

    /// Advisory only. Normal send still enforces all hard limits.
    pub fn has_peer_headroom(&self, to: Id, frames: usize) -> Result<bool, String> {
        self.inner.status.check()?;
        self.inner
            .transport
            .lock()
            .map_err(|_| "transport lock poisoned")?
            .has_peer_headroom(to, frames)
    }

    /// Count distinct peers, even if several of a peer's routes are stalled.
    pub fn stalled_peers(&self) -> usize {
        self.inner.transport.lock().unwrap().stalled_peers()
    }

    pub fn snapshot(&self) -> Snapshot<P::Channel> {
        self.inner.snapshot()
    }
    pub fn check(&self) -> Result<(), String> {
        self.inner.status.check()
    }
    /// Expose terminal adapter failure to every clone and the receive future.
    pub fn fail(&self, reason: String) {
        self.inner.status.stop(Some(reason));
    }
}

impl<P: Authentication> Inner<P> {
    fn mailbox(&self, channel: P::Channel, payload: &[u8]) -> Result<&Mailbox<P::Channel>, String> {
        let lane = if self.mailboxes.len() == 1 {
            0
        } else {
            self.transport
                .lock()
                .map_err(|_| "transport lock poisoned")?
                .inbox_stream_for(channel, payload)
        };
        self.mailboxes
            .get(lane)
            .ok_or_else(|| "invalid loopback stream".into())
    }

    fn can_admit_data(
        &self,
        lane: &Mailbox<P::Channel>,
        len: usize,
        local: bool,
        reserve_local_batch: bool,
    ) -> bool {
        let (budget, limit) = if local && lane.local_bytes.is_some() {
            (lane.loopback(), lane.local_limit)
        } else {
            (&lane.bytes, lane.limit)
        };
        let extra = usize::from(reserve_local_batch);
        let reserve = if !local && lane.local_bytes.is_some() {
            // Local loopback credits are independent of this remote lease.
            0
        } else {
            self.max_message_bytes
                .saturating_mul(1 + extra)
                .min(limit / 2)
        };
        let needed = len.saturating_add(reserve).min(limit);
        budget.available_permits() >= needed
            && lane.incoming.capacity() > (self.limits.inbox_frames / 2).min(32 + extra)
    }

    fn leased_bytes(&self) -> usize {
        self.mailboxes.iter().map(Mailbox::used).sum()
    }

    fn record_leased(&self) {
        let used = self.leased_bytes();
        self.status
            .maximum_leased_bytes
            .fetch_max(used as u64, Ordering::Relaxed);
    }
    fn snapshot(&self) -> Snapshot<P::Channel> {
        Snapshot {
            transport: self.transport.lock().unwrap().snapshot(),
            inbox_frame_limit: self.limits.inbox_frames * self.mailboxes.len(),
            inbox_byte_limit: self.mailboxes.iter().map(|l| l.limit + l.local_limit).sum(),
            leased_bytes: self.leased_bytes(),
            maximum_leased_bytes: self.status.maximum_leased_bytes.load(Ordering::Relaxed),
            pending_bytes: self.status.pending_bytes.load(Ordering::Relaxed),
            maximum_pending_bytes: self.status.maximum_pending_bytes.load(Ordering::Relaxed),
            // One decoded frame per stream can be staged at the bridge.
            maximum_extra_pending_bytes: self.max_message_bytes * self.mailboxes.len(),
            inbound_frames: self.status.inbound_frames.load(Ordering::Relaxed),
            self_frames: self.status.self_frames.load(Ordering::Relaxed),
            terminal_error: self.status.error.lock().unwrap().clone(),
        }
    }
}

#[derive(Debug)]
pub struct Snapshot<C: Ord> {
    pub transport: TransportSnapshot<C>,
    pub inbox_frame_limit: usize,
    pub inbox_byte_limit: usize,
    pub leased_bytes: usize,
    pub maximum_leased_bytes: u64,
    pub pending_bytes: u64,
    pub maximum_pending_bytes: u64,
    pub maximum_extra_pending_bytes: usize,
    pub inbound_frames: u64,
    pub self_frames: u64,
    pub terminal_error: Option<String>,
}

pub struct Receiver<C> {
    incoming: mpsc::Receiver<ReceivedBytes<C>>,
    extra: [Option<mpsc::Receiver<ReceivedBytes<C>>>; 2],
    status: Arc<Status>,
}

impl<C> Receiver<C> {
    /// Move a data/repair stream into a separate dispatcher. Stream zero
    /// stays on the original receiver. Without a split, recv serves all lanes.
    pub fn take_stream(&mut self, stream: usize) -> Option<Self> {
        let incoming = self.extra.get_mut(stream.checked_sub(1)?)?.take()?;
        Some(Self {
            incoming,
            extra: [None, None],
            status: self.status.clone(),
        })
    }

    /// Cancellation safe: a cancelled wait leaves the message in the mailbox.
    pub async fn recv(&mut self) -> Result<ReceivedBytes<C>, String> {
        loop {
            let changed = self.status.changed.notified();
            self.status.check()?;
            let [one, two] = &mut self.extra;
            let item = tokio::select! {
                item = self.incoming.recv() => item,
                item = async { one.as_mut().unwrap().recv().await }, if one.is_some() => item,
                item = async { two.as_mut().unwrap().recv().await }, if two.is_some() => item,
                _ = changed => continue,
            };
            return item.ok_or_else(|| "async transport receive mailbox closed".into());
        }
    }
}

impl<C> Drop for Receiver<C> {
    fn drop(&mut self) {
        self.status.stop(None);
    }
}

/// Own this guard for the entire node lifetime. Shutdown stops the facade worker
/// before shutting down shared TCP, including all ACK readers and writers.
pub struct Service<P: Authentication> {
    inner: Arc<Inner<P>>,
    worker: Option<JoinHandle<()>>,
}

impl<P: Authentication> Service<P> {
    pub fn start(
        transport: Transport<P>,
        id: Id,
        max_message_bytes: usize,
        limits: Limits,
    ) -> Result<(Self, Sender<P>, Receiver<P::Channel>), String> {
        if transport.local_id() != id
            || transport.max_wire_bytes() != max_message_bytes
            || limits.inbox_frames == 0
            || limits.inbox_bytes < max_message_bytes
            || max_message_bytes == 0
            || limits.inbox_bytes > Semaphore::MAX_PERMITS
            || max_message_bytes > u32::MAX as usize
            || limits.poll_interval.is_zero()
            || limits.poll_interval > Duration::from_millis(100)
        {
            return Err("invalid async transport envelope".into());
        }
        let credits = transport.inbox_limits(limits.inbox_bytes)?;
        let local_limit = if credits.len() > 1 {
            limits.inbox_bytes
        } else {
            0
        };
        if limits.inbox_frames > Semaphore::MAX_PERMITS
            || credits.iter().any(|&limit| limit > Semaphore::MAX_PERMITS)
            || credits
                .iter()
                .try_fold(0usize, |sum, n| {
                    sum.checked_add(*n)?.checked_add(local_limit)
                })
                .is_none()
        {
            return Err("invalid async transport stream limits".into());
        }
        let (mailboxes, receivers): (Vec<_>, Vec<_>) = credits
            .into_iter()
            .map(|limit| {
                let (incoming, rx) = mpsc::channel(limits.inbox_frames);
                (
                    Mailbox {
                        incoming,
                        bytes: Arc::new(Semaphore::new(limit)),
                        local_bytes: (local_limit != 0)
                            .then(|| Arc::new(Semaphore::new(local_limit))),
                        limit,
                        local_limit,
                    },
                    rx,
                )
            })
            .unzip();
        let mut receivers = receivers.into_iter();
        let status = Arc::new(Status {
            stopped: AtomicBool::new(false),
            error: Mutex::new(None),
            changed: Notify::new(),
            inbound_frames: AtomicU64::new(0),
            self_frames: AtomicU64::new(0),
            pending_bytes: AtomicU64::new(0),
            maximum_pending_bytes: AtomicU64::new(0),
            maximum_leased_bytes: AtomicU64::new(0),
        });
        let inner = Arc::new(Inner {
            id,
            max_message_bytes,
            limits,
            transport: Mutex::new(transport),
            mailboxes,
            local: Mutex::default(),
            status: status.clone(),
        });
        let work = inner.clone();
        let worker = thread::Builder::new()
            .name("shared-network-async".into())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| pump(&work)));
                match result {
                    Ok(Ok(())) => work.status.stop(None),
                    Ok(Err(error)) => work.status.stop(Some(error)),
                    Err(_) => work
                        .status
                        .stop(Some("async transport worker panicked".into())),
                }
            })
            .map_err(|e| e.to_string())?;
        Ok((
            Self {
                inner: inner.clone(),
                worker: Some(worker),
            },
            Sender { inner },
            Receiver {
                incoming: receivers.next().unwrap(),
                extra: [receivers.next(), receivers.next()],
                status,
            },
        ))
    }

    pub fn shutdown(&mut self) {
        self.inner.status.stop(None);
        if let Some(worker) = self.worker.take() {
            worker.thread().unpark();
            let _ = worker.join();
        }
        self.inner.transport.lock().unwrap().shutdown();
    }
}

impl<P: Authentication> Drop for Service<P> {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn pump<P: Authentication>(inner: &Inner<P>) -> Result<(), String> {
    let mut pending: Vec<Option<Received<P::Channel>>> =
        (0..inner.mailboxes.len()).map(|_| None).collect();
    while !inner.status.stopped.load(Ordering::Acquire) {
        {
            let mut transport = inner
                .transport
                .lock()
                .map_err(|_| "transport lock poisoned")?;
            transport.retry_deferred()?;
            for (stream, slot) in pending.iter_mut().enumerate() {
                if slot.is_some() {
                    continue;
                }
                match transport.try_recv_stream(stream) {
                    Ok(frame) => {
                        if frame.payload.len() > inner.max_message_bytes {
                            return Err("received message exceeds async envelope".into());
                        }
                        let bytes = frame.payload.len() as u64;
                        let total = inner
                            .status
                            .pending_bytes
                            .fetch_add(bytes, Ordering::Relaxed)
                            + bytes;
                        inner
                            .status
                            .maximum_pending_bytes
                            .fetch_max(total, Ordering::Relaxed);
                        *slot = Some(frame);
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => {}
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        return Err("shared TCP inbox disconnected".into())
                    }
                }
            }
        }
        let mut progressed = false;
        {
            // Serialize reservations with loopback, never wait with a lock.
            // A full lane retains just its own frame and yields to all others.
            let local = inner
                .local
                .lock()
                .map_err(|_| "self sequence lock poisoned")?;
            for (lane, slot) in inner.mailboxes.iter().zip(&mut pending) {
                let Some(frame) = slot.as_ref() else { continue };
                let len = frame.payload.len();
                if !inner.can_admit_data(lane, len, false, local.bulk_enabled) {
                    continue;
                }
                let permit = match lane.incoming.try_reserve() {
                    Ok(permit) => permit,
                    Err(mpsc::error::TrySendError::Full(_)) => continue,
                    Err(_) => return Err("async transport mailbox closed".into()),
                };
                let lease = match lane.bytes.clone().try_acquire_many_owned(len as u32) {
                    Ok(lease) => lease,
                    Err(tokio::sync::TryAcquireError::NoPermits) => continue,
                    Err(_) => return Err("async transport mailbox closed".into()),
                };
                inner
                    .status
                    .pending_bytes
                    .fetch_sub(len as u64, Ordering::Relaxed);
                inner.record_leased();
                permit.send(ReceivedBytes {
                    frame: slot.take().unwrap(),
                    _lease: lease,
                });
                inner.status.inbound_frames.fetch_add(1, Ordering::Relaxed);
                progressed = true;
            }
        }
        if !progressed {
            thread::park_timeout(inner.limits.poll_interval);
        }
    }
    inner.status.pending_bytes.store(0, Ordering::Relaxed);
    Ok(())
}
