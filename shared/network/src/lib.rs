//! Bounded TCP mechanism extracted from the audited Delugi transport.
//! Authentication, wire encoding, channel identity and accounting interpretation
//! are supplied by the core. Scheduling, FIFO, replay and byte leases are shared.
pub mod omission;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
pub type Id = u32;

pub trait Channel: Copy + Default + std::fmt::Debug + Eq + Ord + Send + Sync + 'static {}
impl<T: Copy + Default + std::fmt::Debug + Eq + Ord + Send + Sync + 'static> Channel for T {}

/// Metadata is local service context. It is never serialized by this crate.
#[derive(Clone, Debug)]
pub struct FrameMeta<C> {
    pub from: Id,
    pub to: Id,
    pub sequence: u64,
    pub layer: C,
    pub payload_length: u32,
    pub payload_hash: [u8; 32],
}
pub struct EncodedFrame<C> {
    pub auth: FrameMeta<C>,
    /// Includes the existing four-byte length prefix.
    pub bytes: Vec<u8>,
    pub payload_offset: usize,
}

pub trait Accounting<C>: Default + Send + 'static {
    fn validate(&self, channel: C, payload: &[u8]) -> Result<(), String>;
    fn written(
        &self,
        payload_offset: usize,
        payload_len: usize,
        start: usize,
        count: usize,
    ) -> WrittenCategories;
}

/// The caller owns all authentication semantics and exact byte formats.
/// Implementations are trusted core adapters, not untrusted peer plugins.
pub trait Authentication: Clone + Send + Sync + 'static {
    type Channel: Channel;
    type Accounting: Accounting<Self::Channel>;
    fn valid_local_identity(&self, id: Id, members: usize) -> bool;
    /// Independent FIFO connections to each peer. The default is the original
    /// single FIFO across all layers. Both endpoints must bind the selected
    /// policy into their authenticated configuration.
    fn streams_per_peer(&self) -> usize {
        1
    }
    /// Serialize admission and replay per authenticated (sender, stream).
    /// Existing profiles retain the single receive lock unless they opt in.
    fn independent_inbox_routes(&self) -> bool {
        false
    }
    /// Select explicit peer-local refusals and bounded replays instead of
    /// terminal exhaustion. Only adapters with native repair opt in. Separate
    /// streams then get physically separate receive mailboxes and byte limits.
    fn isolate_peer_stalls(&self) -> bool {
        false
    }
    /// Derive a stream from authenticated contents only. Must be deterministic.
    fn stream_for(&self, _layer: Self::Channel, _payload: &[u8]) -> usize {
        0
    }
    fn max_wire_bytes(&self) -> usize;
    fn max_frame_body_bytes(&self) -> usize;
    /// Upper bound including the length prefix. A fixed-overhead profile
    /// can give asynchronous producers a tighter credit check for small frames.
    fn frame_bytes_bound(&self, _payload_bytes: usize) -> usize {
        self.max_frame_body_bytes() + 4
    }
    fn max_ack_bytes(&self) -> usize;
    fn profile_identifier(&self) -> String;
    fn written_category_boundary(&self) -> String;
    fn encode_frame(
        &self,
        from: Id,
        to: Id,
        sequence: u64,
        channel: Self::Channel,
        payload: Vec<u8>,
    ) -> Result<EncodedFrame<Self::Channel>, String>;
    fn decode_frame(
        &self,
        to: Id,
        bytes: &[u8],
    ) -> Result<(FrameMeta<Self::Channel>, Vec<u8>), String>;
    /// Return the exact framed ACK, including its existing length prefix.
    fn encode_ack(&self, id: Id, frame: &FrameMeta<Self::Channel>) -> Vec<u8>;
    fn verify_ack(&self, frame: &FrameMeta<Self::Channel>, bytes: &[u8]) -> Result<(), String>;
}

pub trait SettingsProvider {
    fn transport_settings(&self) -> TransportSettings;
}
/// Successful socket-write bytes, including partial attempts and exact replays.
/// Original batch payload excludes its signed header/vector framing. All FETCH,
/// DATA and DATA_PART protocol bytes are repair. Transport overhead includes
/// frame authentication, length prefixes, bundle framing and every ACK byte.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrittenCategories {
    pub payload_bytes: u64,
    pub evidence_control_bytes: u64,
    pub repair_bytes: u64,
    pub transport_overhead_bytes: u64,
    pub total_written_bytes: u64,
}

impl WrittenCategories {
    pub fn add(&mut self, other: Self) {
        self.payload_bytes += other.payload_bytes;
        self.evidence_control_bytes += other.evidence_control_bytes;
        self.repair_bytes += other.repair_bytes;
        self.transport_overhead_bytes += other.transport_overhead_bytes;
        self.total_written_bytes += other.total_written_bytes;
    }
}

#[derive(Clone, Debug)]
pub struct TransportSettings {
    /// Try one eager TCP connection per writer. No protocol frame is sent.
    pub preconnect: bool,
    pub inbox_capacity: usize,
    pub outbox_capacity: usize,
    /// Additional frames retained per peer when its writer mailbox is full.
    /// These share the aggregate and per-peer byte budgets with queued frames.
    pub max_deferred_frames_per_peer: usize,
    /// Unacknowledged frames retained by each writer, separate from its outbox.
    pub max_inflight_frames: usize,
    /// Encoded bytes in the window; one additional dequeued frame may be staged.
    pub max_inflight_bytes: usize,
    /// Aggregate bytes retained by all peer outboxes/windows, not per peer.
    pub max_outstanding_bytes: usize,
    /// Payload bytes accepted into the shared protocol mailbox.
    pub max_inbox_bytes: usize,
    /// Aggregate unauthenticated socket frame buffers across all readers.
    pub max_read_buffer_bytes: usize,
    /// Maximum wait for the oldest fully written frame's ACK; idle links do not expire.
    pub ack_timeout: Duration,
    pub connect_timeout: Duration,
    pub io_timeout: Duration,
    pub frame_read_timeout: Duration,
    pub reconnect_delay: Duration,
    pub max_reader_connections: usize,
}

/// JSON overrides for the shared transport. Durations are explicitly milliseconds.
/// Missing fields preserve the protocol's selected resource profile. Consensus
/// timers are separate and are never changed by these connection/I/O settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TransportConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preconnect: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inbox_capacity: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outbox_capacity: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_deferred_frames_per_peer: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_inflight_frames: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_inflight_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_outstanding_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_inbox_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_read_buffer_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_reader_connections: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ack_timeout_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connect_timeout_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub io_timeout_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame_read_timeout_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reconnect_delay_ms: Option<u64>,
}

impl TransportConfig {
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }

    pub fn apply(&self, mut base: TransportSettings) -> Result<TransportSettings, String> {
        if let Some(value) = self.preconnect {
            base.preconnect = value;
        }
        if let Some(value) = self.inbox_capacity {
            if value == 0 {
                return Err("transport.inbox_capacity must be positive".into());
            }
            base.inbox_capacity = value;
        }
        if let Some(value) = self.outbox_capacity {
            if value == 0 {
                return Err("transport.outbox_capacity must be positive".into());
            }
            base.outbox_capacity = value;
        }
        if let Some(value) = self.max_deferred_frames_per_peer {
            if value == 0 {
                return Err("transport.max_deferred_frames_per_peer must be positive".into());
            }
            base.max_deferred_frames_per_peer = value;
        }
        if let Some(value) = self.max_inflight_frames {
            if value == 0 {
                return Err("transport.max_inflight_frames must be positive".into());
            }
            base.max_inflight_frames = value;
        }
        if let Some(value) = self.max_inflight_bytes {
            if value == 0 {
                return Err("transport.max_inflight_bytes must be positive".into());
            }
            base.max_inflight_bytes = value;
        }
        if let Some(value) = self.max_outstanding_bytes {
            if value == 0 {
                return Err("transport.max_outstanding_bytes must be positive".into());
            }
            base.max_outstanding_bytes = value;
        }
        if let Some(value) = self.max_inbox_bytes {
            if value == 0 {
                return Err("transport.max_inbox_bytes must be positive".into());
            }
            base.max_inbox_bytes = value;
        }
        if let Some(value) = self.max_read_buffer_bytes {
            if value == 0 {
                return Err("transport.max_read_buffer_bytes must be positive".into());
            }
            base.max_read_buffer_bytes = value;
        }
        if let Some(value) = self.max_reader_connections {
            if value == 0 {
                return Err("transport.max_reader_connections must be positive".into());
            }
            base.max_reader_connections = value;
        }
        if let Some(value) = self.ack_timeout_ms {
            if value == 0 || value > 300_000 {
                return Err("transport.ack_timeout_ms must be in1..300000".into());
            }
            base.ack_timeout = Duration::from_millis(value);
        }
        if let Some(value) = self.connect_timeout_ms {
            if value == 0 || value > 300_000 {
                return Err("transport.connect_timeout_ms must be in1..300000".into());
            }
            base.connect_timeout = Duration::from_millis(value);
        }
        if let Some(value) = self.io_timeout_ms {
            if value == 0 || value > 300_000 {
                return Err("transport.io_timeout_ms must be in1..300000".into());
            }
            base.io_timeout = Duration::from_millis(value);
        }
        if let Some(value) = self.frame_read_timeout_ms {
            if value == 0 || value > 300_000 {
                return Err("transport.frame_read_timeout_ms must be in1..300000".into());
            }
            base.frame_read_timeout = Duration::from_millis(value);
        }
        if let Some(value) = self.reconnect_delay_ms {
            if value == 0 || value > 300_000 {
                return Err("transport.reconnect_delay_ms must be in1..300000".into());
            }
            base.reconnect_delay = Duration::from_millis(value);
        }
        Ok(base)
    }
}

impl Default for TransportSettings {
    fn default() -> Self {
        Self {
            preconnect: false,
            inbox_capacity: 4096,
            outbox_capacity: 4096,
            max_deferred_frames_per_peer: 4096,
            max_inflight_frames: 64,
            max_inflight_bytes: 8 * 1024 * 1024,
            max_outstanding_bytes: 128 * 1024 * 1024,
            max_inbox_bytes: 32 * 1024 * 1024,
            max_read_buffer_bytes: 32 * 1024 * 1024,
            ack_timeout: Duration::from_secs(2),
            connect_timeout: Duration::from_secs(5),
            io_timeout: Duration::from_millis(250),
            frame_read_timeout: Duration::from_secs(2),
            reconnect_delay: Duration::from_millis(20),
            max_reader_connections: 64,
        }
    }
}

impl TransportSettings {
    /// Compatibility name: this delegates to a generic settings provider.
    pub fn for_committee<P: SettingsProvider>(provider: &P) -> Self {
        provider.transport_settings()
    }
    /// Compatibility name: the core owns profile selection and values.
    pub fn for_profile<P: SettingsProvider>(provider: P) -> Self {
        provider.transport_settings()
    }
}

#[derive(Debug)]
pub struct Received<C> {
    pub from: Id,
    pub sequence: u64,
    pub layer: C,
    pub payload: Vec<u8>,
    /// Recorded when this authenticated frame first enters the local mailbox.
    pub received_at: Instant,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LayerCounters {
    /// Accepted into the bounded transport, including deferred FIFO entries.
    #[serde(default)]
    pub scheduled_frames: u64,
    #[serde(default)]
    pub scheduled_payload_bytes: u64,
    pub enqueued_frames: u64,
    pub enqueued_payload_bytes: u64,
    /// Includes framing/authentication and bytes from partial or repeated writes.
    pub data_bytes_written: u64,
    /// Actual portions of successful writes falling in the protocol payload.
    pub payload_bytes_written: u64,
    pub full_frames_written: u64,
    pub acknowledged_frames: u64,
    pub accepted_frames: u64,
    pub accepted_payload_bytes: u64,
}

/// Local transport diagnostics. None of these clocks enters a signed frame.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Backpressure {
    pub inbox_blocked_frames: u64,
    pub maximum_inbox_wait_us: u64,
    /// Includes peer admission and local ACK processing after a full write.
    pub maximum_ack_wait_us: u64,
}

/// Opt-in diagnostics. Dropped frames were refused *before* committing a
/// sequence. Already admitted frames retain their original bytes across resets.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct StreamIsolation {
    pub stalls: u64,
    pub resets: u64,
    pub ack_timeouts: u64,
    pub dropped_frames: u64,
    pub dropped_bytes: u64,
    pub stalled: bool,
    pub outstanding_bytes: u64,
    #[serde(skip)]
    reset: Arc<AtomicBool>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PeerIsolation {
    pub stalls: u64,
    pub dropped_frames: u64,
    pub dropped_bytes: u64,
    pub resets: u64,
    pub stalled: bool,
    pub by_stream: Vec<StreamIsolation>,
}

impl PeerIsolation {
    fn stall(&mut self, stream: usize, request_reset: bool) {
        let route = &mut self.by_stream[stream];
        if !route.stalled {
            route.stalls += 1;
            self.stalls += 1;
            route.stalled = true;
            self.stalled = true;
            if request_reset {
                route.reset.store(true, Ordering::Release);
            }
        }
    }

    fn refuse(&mut self, stream: usize, bytes: u64) {
        self.dropped_frames += 1;
        self.dropped_bytes += bytes;
        let route = &mut self.by_stream[stream];
        route.dropped_frames += 1;
        route.dropped_bytes += bytes;
        // A shared per-peer byte limit may block a previously idle stream.
        // Reset only the route retaining the most bytes. An idle route has
        // no outstanding ACK with which to signal recovery.
        if let Some((blocked, _)) = self
            .by_stream
            .iter()
            .enumerate()
            .filter(|(_, r)| r.outstanding_bytes != 0)
            .max_by_key(|(_, r)| r.outstanding_bytes)
        {
            self.stall(blocked, true);
        }
    }

    fn acknowledge(&mut self, stream: usize, bytes: u64, low_water: bool) {
        let route = &mut self.by_stream[stream];
        route.outstanding_bytes -= bytes;
        if route.stalled && (low_water || route.outstanding_bytes == 0) {
            route.stalled = false;
            route.reset.store(false, Ordering::Release);
            self.stalled = self.by_stream.iter().any(|s| s.stalled);
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct StreamInbox {
    pub bytes: u64,
    pub maximum_bytes: u64,
    pub limit_bytes: u64,
    pub pending_overflows: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PeerCounters<C: Ord> {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backpressure: Option<Backpressure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation: Option<PeerIsolation>,
    pub layers: BTreeMap<C, LayerCounters>,
    #[serde(default)]
    pub written_categories: WrittenCategories,
    pub outstanding_frames: u64,
    #[serde(default)]
    pub deferred_frames: u64,
    #[serde(default)]
    pub deferred_bytes: u64,
    #[serde(default)]
    pub maximum_deferred_frames: u64,
    #[serde(default)]
    pub maximum_deferred_bytes: u64,
    #[serde(default)]
    pub retained_outbound_bytes: u64,
    #[serde(default)]
    pub maximum_retained_outbound_bytes: u64,
    /// Retained window, including a frame currently being written or replayed.
    #[serde(default)]
    pub inflight_frames: u64,
    #[serde(default)]
    pub inflight_bytes: u64,
    #[serde(default)]
    pub maximum_inflight_frames: u64,
    #[serde(default)]
    pub maximum_inflight_bytes: u64,
    pub connection_attempts: u64,
    pub connection_failures: u64,
    pub established_connections: u64,
    pub retries: u64,
    pub write_failures: u64,
    /// Successfully written bytes in a frame whose write subsequently failed.
    pub partial_frame_bytes_written: u64,
    pub ack_failures: u64,
    pub ack_bytes_read: u64,
    pub ack_bytes_written: u64,
    pub duplicate_frames: u64,
    pub verified_data_bytes_read: u64,
    pub incoming_errors: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TransportSnapshot<C: Ord> {
    pub peers: BTreeMap<Id, PeerCounters<C>>,
    #[serde(default)]
    pub written_category_boundary: String,
    /// All data-stream bytes read, including malformed/unauthenticated frames.
    pub data_bytes_read: u64,
    pub rejected_frames: u64,
    pub rejected_connections: u64,
    pub accepted_connections: u64,
    pub queue_full_failures: u64,
    /// Mailbox saturation handled by retaining the exact frame for retry.
    #[serde(default)]
    pub deferred_accepts: u64,
    #[serde(default)]
    pub deferred_retry_blocked: u64,
    /// Terminal exhaustion of the declared byte/frame envelope, never a drop.
    #[serde(default)]
    pub resource_exhaustions: u64,
    #[serde(default)]
    pub inbox_payload_bytes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inbox_streams: Vec<StreamInbox>,
    #[serde(default)]
    pub maximum_inbox_payload_bytes: u64,
    #[serde(default)]
    pub retained_outbound_bytes: u64,
    #[serde(default)]
    pub maximum_retained_outbound_bytes: u64,
    #[serde(default)]
    pub read_buffer_bytes: u64,
    #[serde(default)]
    pub maximum_read_buffer_bytes: u64,
    #[serde(default)]
    pub resource_profile: String,
    #[serde(default)]
    pub limits: BTreeMap<String, u64>,
}

#[derive(Debug)]
struct ByteBudget {
    used: AtomicUsize,
    high_water: AtomicUsize,
    maximum: usize,
}

impl ByteBudget {
    fn new(maximum: usize) -> Arc<Self> {
        Arc::new(Self {
            used: AtomicUsize::new(0),
            high_water: AtomicUsize::new(0),
            maximum,
        })
    }

    fn reserve(self: &Arc<Self>, bytes: usize) -> Option<ByteReservation> {
        let previous = self
            .used
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(bytes)
                    .filter(|total| *total <= self.maximum)
            })
            .ok()?;
        self.high_water
            .fetch_max(previous + bytes, Ordering::Relaxed);
        Some(ByteReservation {
            budget: self.clone(),
            bytes,
        })
    }
}

#[derive(Debug)]
struct ByteReservation {
    budget: Arc<ByteBudget>,
    bytes: usize,
}

impl Drop for ByteReservation {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

struct QueuedFrame<P: Authentication> {
    stream: usize,
    auth: FrameMeta<P::Channel>,
    bytes: Vec<u8>,
    payload_offset: usize,
    accounting: P::Accounting,
    reservation: Option<ByteReservation>,
    peer_reservation: Option<ByteReservation>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SendReceipt {
    pub sequence: u64,
    /// False means successfully enqueued to the writer; true means retained
    /// in the bounded FIFO until a later retry_deferred call succeeds.
    pub deferred: bool,
    /// True only for an explicitly isolated peer. Sequence zero means the
    /// frame was never scheduled, signed sequence space has no gap.
    pub dropped: bool,
}

type Stats<C> = Arc<Mutex<TransportSnapshot<C>>>;

pub struct Transport<P: Authentication> {
    id: Id,
    policy: P,
    outgoing: BTreeMap<(Id, usize), SyncSender<QueuedFrame<P>>>,
    sequences: BTreeMap<(Id, usize), u64>,
    incoming: Vec<Receiver<Received<P::Channel>>>,
    recv_cursor: std::cell::Cell<usize>,
    stop: Arc<AtomicBool>,
    stats: Stats<P::Channel>,
    outbound_budget: Arc<ByteBudget>,
    peer_outbound_budgets: BTreeMap<Id, Arc<ByteBudget>>,
    deferred: BTreeMap<(Id, usize), VecDeque<QueuedFrame<P>>>,
    max_deferred_frames_per_peer: usize,
    retry_cursor: usize,
    read_budget: Arc<ByteBudget>,
    handles: Vec<JoinHandle<()>>,
}

fn inbox_limits(count: usize, base: usize) -> Result<Vec<usize>, String> {
    let mut limits = vec![base; count];
    if count > 1 {
        base.checked_mul(count + 2)
            .ok_or("stream inbox byte limit overflow")?;
        limits[1] = base * 3;
    }
    Ok(limits)
}

impl<P: Authentication> Transport<P> {
    /// Read-only facade identity; does not alter transport scheduling or wire data.
    pub fn local_id(&self) -> Id {
        self.id
    }
    pub fn max_wire_bytes(&self) -> usize {
        self.policy.max_wire_bytes()
    }

    /// Compute the same per-stream byte limits for the TCP inbox and
    /// asynchronous verification leases. The bulk route gets three units,
    /// each control route one. Default profiles still have a single envelope.
    pub fn inbox_limits(&self, base_bytes: usize) -> Result<Vec<usize>, String> {
        inbox_limits(self.incoming.len(), base_bytes)
    }

    pub fn inbox_stream_for(&self, layer: P::Channel, payload: &[u8]) -> usize {
        if self.incoming.len() == 1 {
            0
        } else {
            self.policy.stream_for(layer, payload)
        }
    }

    pub fn stalled_peers(&self) -> usize {
        self.stats
            .lock()
            .unwrap()
            .peers
            .values()
            .filter(|p| p.isolation.as_ref().is_some_and(|x| x.stalled))
            .count()
    }

    pub fn bind(
        id: Id,
        policy: P,
        addresses: Vec<SocketAddr>,
        settings: TransportSettings,
    ) -> Result<Self, String> {
        let bind_address = *addresses
            .get(id as usize)
            .ok_or("invalid local transport identity")?;
        Self::bind_at(id, policy, addresses, bind_address, settings)
    }

    /// Bind locally while peer destinations use their advertised addresses.
    pub fn bind_at(
        id: Id,
        policy: P,
        addresses: Vec<SocketAddr>,
        bind_address: SocketAddr,
        settings: TransportSettings,
    ) -> Result<Self, String> {
        if !policy.valid_local_identity(id, addresses.len()) {
            return Err("transport identity/address list does not match committee".into());
        }
        // Partition the per-peer windows. The peer and aggregate byte budgets,
        // read buffers, listener and inbox remain shared by all connections.
        let streams = policy.streams_per_peer();
        if streams == 0
            || streams > 3
            || settings.outbox_capacity < streams
            || settings.max_deferred_frames_per_peer < streams
            || settings.max_inflight_frames < streams
            || settings.max_inflight_bytes / streams < policy.max_frame_body_bytes() + 4
            || (streams > 1 && settings.max_reader_connections < (addresses.len() - 1) * streams)
        {
            return Err("invalid transport stream count or insufficient per-stream limits".into());
        }
        if settings.inbox_capacity == 0
            || settings.outbox_capacity == 0
            || settings.max_deferred_frames_per_peer == 0
            || settings.max_inflight_frames == 0
            || settings.max_inflight_bytes < policy.max_frame_body_bytes() + 4
            || settings.max_outstanding_bytes / (addresses.len() - 1).max(1)
                < policy.max_frame_body_bytes() + 4
            || settings.max_inbox_bytes < policy.max_wire_bytes()
            || settings.max_read_buffer_bytes < policy.max_frame_body_bytes()
            || settings.ack_timeout.is_zero()
            || settings.max_reader_connections == 0
            || settings.connect_timeout.is_zero()
            || settings.io_timeout.is_zero()
            || settings.frame_read_timeout.is_zero()
            || settings.reconnect_delay.is_zero()
        {
            return Err("transport bounds and timeouts must be positive".into());
        }
        let listener = TcpListener::bind(bind_address).map_err(|e| e.to_string())?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let isolated = policy.isolate_peer_stalls();
        let inboxes = if isolated { streams } else { 1 };
        let byte_limits = inbox_limits(inboxes, settings.max_inbox_bytes)?;
        let total_frames = settings
            .inbox_capacity
            .checked_mul(inboxes)
            .ok_or("stream inbox frame limit overflow")?;
        let (in_tx, incoming): (Vec<_>, Vec<_>) = (0..inboxes)
            .map(|_| mpsc::sync_channel(settings.inbox_capacity))
            .unzip();
        let in_tx = Arc::new(in_tx);
        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(Mutex::new(TransportSnapshot {
            peers: (0..addresses.len() as Id)
                .filter(|peer| *peer != id)
                .map(|peer| (peer, PeerCounters::default()))
                .collect(),
            written_category_boundary: policy.written_category_boundary(),
            resource_profile: policy.profile_identifier(),
            limits: [
                ("protocol_message_bytes", policy.max_wire_bytes() as u64),
                (
                    "frame_bytes_excluding_length_prefix",
                    policy.max_frame_body_bytes() as u64,
                ),
                ("inbox_frames", total_frames as u64),
                ("outbox_frames_per_peer", settings.outbox_capacity as u64),
                (
                    "deferred_frames_per_peer",
                    settings.max_deferred_frames_per_peer as u64,
                ),
                (
                    "retained_outbound_bytes_per_peer",
                    (settings.max_outstanding_bytes / (addresses.len() - 1).max(1)) as u64,
                ),
                (
                    "inflight_frames_per_peer",
                    settings.max_inflight_frames as u64,
                ),
                (
                    "inflight_bytes_per_peer",
                    settings.max_inflight_bytes as u64,
                ),
                (
                    "retained_outbound_bytes",
                    settings.max_outstanding_bytes as u64,
                ),
                (
                    "inbox_payload_bytes",
                    byte_limits.iter().sum::<usize>() as u64,
                ),
                ("read_buffer_bytes", settings.max_read_buffer_bytes as u64),
                ("reader_connections", settings.max_reader_connections as u64),
                (
                    "frame_read_timeout_ms",
                    settings.frame_read_timeout.as_millis() as u64,
                ),
                ("ack_timeout_ms", settings.ack_timeout.as_millis() as u64),
                (
                    "connect_timeout_ms",
                    settings.connect_timeout.as_millis() as u64,
                ),
                ("io_timeout_ms", settings.io_timeout.as_millis() as u64),
                (
                    "reconnect_delay_ms",
                    settings.reconnect_delay.as_millis() as u64,
                ),
            ]
            .into_iter()
            .map(|(name, value)| (name.to_string(), value))
            .collect(),
            ..TransportSnapshot::default()
        }));
        if isolated {
            let mut snapshot = stats.lock().unwrap();
            for peer in snapshot.peers.values_mut() {
                peer.isolation = Some(PeerIsolation {
                    by_stream: (0..streams).map(|_| StreamIsolation::default()).collect(),
                    ..Default::default()
                });
            }
            if inboxes > 1 {
                snapshot.limits.insert(
                    "inbox_frames_per_stream".into(),
                    settings.inbox_capacity as u64,
                );
                snapshot.limits.insert(
                    "pending_decode_bytes_per_stream".into(),
                    settings.max_read_buffer_bytes as u64,
                );
                snapshot.inbox_streams = byte_limits
                    .into_iter()
                    .map(|limit| StreamInbox {
                        limit_bytes: limit as u64,
                        ..Default::default()
                    })
                    .collect();
            }
        }
        if policy.independent_inbox_routes() || isolated {
            let mut snapshot = stats.lock().unwrap();
            for peer in snapshot.peers.values_mut() {
                peer.backpressure = Some(Backpressure::default());
            }
        }
        let outbound_budget = ByteBudget::new(settings.max_outstanding_bytes);
        let peer_outbound_budgets = (0..addresses.len() as Id)
            .filter(|peer| *peer != id)
            .map(|peer| {
                (
                    peer,
                    ByteBudget::new(settings.max_outstanding_bytes / (addresses.len() - 1).max(1)),
                )
            })
            .collect();
        let max_deferred_frames_per_peer = settings.max_deferred_frames_per_peer / streams;
        let mut writer_settings = settings.clone();
        writer_settings.outbox_capacity /= streams;
        writer_settings.max_inflight_frames /= streams;
        writer_settings.max_inflight_bytes /= streams;
        if streams > 1 {
            let mut s = stats.lock().unwrap();
            for (name, value) in [
                ("streams_per_peer", streams),
                ("outbox_frames_per_stream", writer_settings.outbox_capacity),
                ("deferred_frames_per_stream", max_deferred_frames_per_peer),
                (
                    "inflight_frames_per_stream",
                    writer_settings.max_inflight_frames,
                ),
                (
                    "inflight_bytes_per_stream",
                    writer_settings.max_inflight_bytes,
                ),
            ] {
                s.limits.insert(name.to_string(), value as u64);
            }
        }
        let read_budget = ByteBudget::new(settings.max_read_buffer_bytes);
        let mut outgoing = BTreeMap::new();
        let mut handles = Vec::new();
        for (peer, address) in addresses.into_iter().enumerate() {
            let peer = peer as Id;
            if peer == id {
                continue;
            }
            for stream in 0..streams {
                let (tx, rx) = mpsc::sync_channel(writer_settings.outbox_capacity);
                outgoing.insert((peer, stream), tx);
                let reset = stats.lock().unwrap().peers[&peer]
                    .isolation
                    .as_ref()
                    .map(|iso| iso.by_stream[stream].reset.clone());
                let args = (
                    policy.clone(),
                    writer_settings.clone(),
                    stop.clone(),
                    stats.clone(),
                );
                handles.push(thread::spawn(move || {
                    writer(peer, address, rx, args.0, args.1, args.2, args.3, reset)
                }));
            }
        }
        let args = (
            policy.clone(),
            settings,
            stop.clone(),
            stats.clone(),
            read_budget.clone(),
        );
        handles.push(thread::spawn(move || {
            accept_loop(id, listener, in_tx, args.0, args.1, args.2, args.3, args.4)
        }));
        Ok(Self {
            id,
            policy,
            outgoing,
            sequences: BTreeMap::new(),
            incoming,
            recv_cursor: std::cell::Cell::new(0),
            stop,
            stats,
            outbound_budget,
            peer_outbound_budgets,
            deferred: BTreeMap::new(),
            max_deferred_frames_per_peer,
            retry_cursor: 0,
            read_budget,
            handles,
        })
    }

    /// Advisory capacity for producers that can defer expensive work.
    /// Count complete framed messages, including signatures. For very small
    /// windows, always allow progress when no outstanding bytes remain.
    /// Does not reserve bytes or allocate a sequence number.
    pub fn has_peer_headroom(&self, to: Id, frames: usize) -> Result<bool, String> {
        let budget = self
            .peer_outbound_budgets
            .get(&to)
            .ok_or("invalid/self destination")?;
        let frame = self.policy.max_frame_body_bytes() + 4;
        let needed = frame.saturating_mul(frames).min(budget.maximum);
        Ok(budget.used.load(Ordering::Acquire) <= budget.maximum - needed)
    }

    /// Check under the same exclusive transport guard used to enqueue.
    /// Only reservations held by queued frames can retire concurrently.
    /// Do not sign, allocate a sequence or count a send while waiting.
    pub fn can_send_bulk(&self, to: Id, layer: P::Channel, payload: &[u8]) -> Result<bool, String> {
        let peer = self
            .peer_outbound_budgets
            .get(&to)
            .ok_or("invalid/self destination")?;
        if payload.len() > self.policy.max_wire_bytes() {
            return Err("message exceeds declared bound".into());
        }
        let route = (to, self.policy.stream_for(layer, payload));
        let bytes = self.policy.frame_bytes_bound(payload.len());
        if bytes > self.policy.max_frame_body_bytes() + 4 {
            return Err("invalid frame size bound".into());
        }
        // Leave one full frame for control/repair when the window allows.
        // Even a minimum window must make progress from empty.
        let reserve = self.policy.max_frame_body_bytes() + 4;
        let needed = bytes.saturating_add(reserve).min(peer.maximum);
        Ok(peer.used.load(Ordering::Acquire) <= peer.maximum - needed
            && self.outbound_budget.used.load(Ordering::Acquire)
                <= self.outbound_budget.maximum - bytes
            && self.deferred.get(&route).map_or(0, VecDeque::len)
                < self.max_deferred_frames_per_peer)
    }

    fn prepare(
        &self,
        to: Id,
        layer: P::Channel,
        payload: Vec<u8>,
        accounting: P::Accounting,
    ) -> Result<QueuedFrame<P>, String> {
        if self.stop.load(Ordering::Acquire) {
            return Err("transport is shut down".into());
        }
        let stream = self.policy.stream_for(layer, &payload);
        if !self.outgoing.contains_key(&(to, stream)) {
            return Err("invalid/self destination".into());
        }
        accounting.validate(layer, &payload)?;
        // Interleave disjoint signed sequence spaces, e.g. 1,4,7 and
        // 2,5,8. ACKs remain unambiguous even for identical payloads.
        let sequence = match self.sequences.get(&(to, stream)) {
            None => stream as u64 + 1,
            Some(last) => last
                .checked_add(self.policy.streams_per_peer() as u64)
                .ok_or("transport sequence exhausted")?,
        };
        let encoded = self
            .policy
            .encode_frame(self.id, to, sequence, layer, payload)?;
        Ok(QueuedFrame {
            stream,
            auth: encoded.auth,
            bytes: encoded.bytes,
            payload_offset: encoded.payload_offset,
            accounting,
            reservation: None,
            peer_reservation: None,
        })
    }

    /// Reserve per-peer bytes first. Those budgets sum to at most the
    /// aggregate cap. The reverse order could turn the last peer's refusal
    /// into a global exception when all other peers are already full.
    fn reserve(&self, frame: &mut QueuedFrame<P>, isolate: bool) -> Result<bool, String> {
        let to = frame.auth.to;
        let budget = &self.peer_outbound_budgets[&to];
        let Some(credit) = budget.reserve(frame.bytes.len()) else {
            if isolate {
                return Ok(false);
            }
            let mut stats = self.stats.lock().unwrap();
            stats.resource_exhaustions += 1;
            let counters = &stats.peers[&to];
            let reason = format!(
                "transport resource envelope exhausted: retained byte budget for peer {to}"
            );
            return Err(if let Some(pressure) = &counters.backpressure {
                format!(
                    "{reason} (layer={:?} stream={} frame_bytes={} limit={} sampled_retained={} peak_retained={} inflight_bytes={} outstanding_frames={} retries={} max_ack_wait_us={})",
                    frame.auth.layer, frame.stream, frame.bytes.len(), budget.maximum,
                    budget.used.load(Ordering::Acquire), budget.high_water.load(Ordering::Acquire),
                    counters.inflight_bytes, counters.outstanding_frames, counters.retries,
                    pressure.maximum_ack_wait_us,
                )
            } else {
                reason
            });
        };
        frame.peer_reservation = Some(credit);
        frame.reservation = Some(self.outbound_budget.reserve(frame.bytes.len()).ok_or_else(
            || {
                self.stats.lock().unwrap().resource_exhaustions += 1;
                "transport resource envelope exhausted: aggregate retained byte budget".to_string()
            },
        )?);
        Ok(true)
    }

    fn enqueue(&self, frame: QueuedFrame<P>) -> Result<(), TrySendError<QueuedFrame<P>>> {
        let to = frame.auth.to;
        let layer = frame.auth.layer;
        let payload_length = frame.auth.payload_length as u64;
        // Hold this lock over the enqueue so worker counters cannot precede
        // logical enqueue, including the outstanding decrement on fast peers.
        let mut stats = self.stats.lock().unwrap();
        let stream = frame.stream;
        let bytes = frame.bytes.len() as u64;
        match self.outgoing[&(to, stream)].try_send(frame) {
            Ok(()) => {
                let peer = stats.peers.get_mut(&to).unwrap();
                peer.outstanding_frames += 1;
                if let Some(iso) = &mut peer.isolation {
                    iso.by_stream[stream].outstanding_bytes += bytes;
                }
                let layer = peer.layers.entry(layer).or_default();
                layer.enqueued_frames += 1;
                layer.enqueued_payload_bytes += payload_length;
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    fn scheduled(&mut self, to: Id, layer: P::Channel, sequence: u64, payload_length: u64) {
        let stream = (sequence - 1) % self.policy.streams_per_peer() as u64;
        self.sequences.insert((to, stream as usize), sequence);
        let mut stats = self.stats.lock().unwrap();
        let layer = stats
            .peers
            .get_mut(&to)
            .unwrap()
            .layers
            .entry(layer)
            .or_default();
        layer.scheduled_frames += 1;
        layer.scheduled_payload_bytes += payload_length;
    }

    /// Immediate enqueue retained for callers that explicitly handle failure.
    /// The process runtime uses send_or_defer so mailbox saturation is retried.
    pub fn send(&mut self, to: Id, layer: P::Channel, payload: Vec<u8>) -> Result<u64, String> {
        if self
            .deferred
            .get(&(to, self.policy.stream_for(layer, &payload)))
            .is_some_and(|queue| !queue.is_empty())
        {
            return Err(format!("peer {to} has an earlier deferred FIFO entry"));
        }
        let mut frame = self.prepare(to, layer, payload, P::Accounting::default())?;
        self.reserve(&mut frame, false)?;
        let sequence = frame.auth.sequence;
        let payload_length = frame.auth.payload_length as u64;
        match self.enqueue(frame) {
            Ok(()) => {
                self.scheduled(to, layer, sequence, payload_length);
                Ok(sequence)
            }
            Err(TrySendError::Full(_frame)) => {
                self.stats.lock().unwrap().queue_full_failures += 1;
                Err(format!("bounded transport outbox for peer {to} is full"))
            }
            Err(TrySendError::Disconnected(_frame)) => Err(format!("writer for peer {to} stopped")),
        }
    }

    /// Own the exact signed frame until it is queued and acknowledged. A full
    /// writer mailbox is temporary backpressure, not a lost protocol effect.
    /// FIFO spans every layer assigned to a stream, including deferred entries.
    /// Exhaustion is terminal unless the policy explicitly permits peer-local
    /// failure and handles an unscheduled receipt via protocol recovery.
    pub fn send_or_defer(
        &mut self,
        to: Id,
        layer: P::Channel,
        payload: Vec<u8>,
    ) -> Result<SendReceipt, String> {
        self.send_or_defer_accounted(to, layer, payload, P::Accounting::default())
    }

    /// Accounting metadata follows the exact frame through deferral/replay and
    /// does not change serialized bytes, authenticated identity or sequencing.
    pub fn send_or_defer_accounted(
        &mut self,
        to: Id,
        layer: P::Channel,
        payload: Vec<u8>,
        accounting: P::Accounting,
    ) -> Result<SendReceipt, String> {
        let route = (to, self.policy.stream_for(layer, &payload));
        let backlog = self.deferred.get(&route).map_or(0, VecDeque::len);
        let mut frame = self.prepare(to, layer, payload, accounting)?;
        let isolate = self.policy.isolate_peer_stalls();
        if backlog >= self.max_deferred_frames_per_peer || !self.reserve(&mut frame, isolate)? {
            let mut stats = self.stats.lock().unwrap();
            if let Some(iso) = &mut stats.peers.get_mut(&to).unwrap().isolation {
                iso.refuse(route.1, frame.bytes.len() as u64);
                return Ok(SendReceipt {
                    sequence: 0,
                    deferred: false,
                    dropped: true,
                });
            }
            stats.resource_exhaustions += 1;
            return Err(format!(
                "transport resource envelope exhausted: deferred frame budget for peer {to}"
            ));
        }
        let sequence = frame.auth.sequence;
        let payload_length = frame.auth.payload_length as u64;
        let pending = if backlog > 0 {
            Some(frame)
        } else {
            match self.enqueue(frame) {
                Ok(()) => None,
                Err(TrySendError::Full(frame)) => Some(frame),
                Err(TrySendError::Disconnected(_frame)) => {
                    return Err(format!("writer for peer {to} stopped"))
                }
            }
        };
        let deferred = pending.is_some();
        if let Some(frame) = pending {
            let bytes = frame.bytes.len() as u64;
            self.deferred.entry(route).or_default().push_back(frame);
            let mut stats = self.stats.lock().unwrap();
            stats.deferred_accepts += 1;
            let peer = stats.peers.get_mut(&to).unwrap();
            peer.deferred_frames += 1;
            peer.deferred_bytes += bytes;
            peer.maximum_deferred_frames = peer.maximum_deferred_frames.max(peer.deferred_frames);
            peer.maximum_deferred_bytes = peer.maximum_deferred_bytes.max(peer.deferred_bytes);
        }
        self.scheduled(to, layer, sequence, payload_length);
        Ok(SendReceipt {
            sequence,
            deferred,
            dropped: false,
        })
    }

    /// One head per stream per call, with a rotating first stream. Never wait on a
    /// blocked peer and never rebuild/re-sign a retained frame. The event loop
    /// calls this before handling its next input, including during drain.
    pub fn retry_deferred(&mut self) -> Result<usize, String> {
        if self.stop.load(Ordering::Acquire) {
            return Err("transport is shut down".into());
        }
        let peers: Vec<_> = self.outgoing.keys().copied().collect();
        if peers.is_empty() {
            return Ok(0);
        }
        let first = self.retry_cursor % peers.len();
        self.retry_cursor = (first + 1) % peers.len();
        let mut enqueued = 0;
        for offset in 0..peers.len() {
            let route = peers[(first + offset) % peers.len()];
            let peer = route.0;
            let Some(frame) = self.deferred.get_mut(&route).and_then(VecDeque::pop_front) else {
                continue;
            };
            let bytes = frame.bytes.len() as u64;
            match self.enqueue(frame) {
                Ok(()) => {
                    enqueued += 1;
                    let mut stats = self.stats.lock().unwrap();
                    let counters = stats.peers.get_mut(&peer).unwrap();
                    counters.deferred_frames -= 1;
                    counters.deferred_bytes -= bytes;
                }
                Err(TrySendError::Full(frame)) => {
                    self.deferred.get_mut(&route).unwrap().push_front(frame);
                    self.stats.lock().unwrap().deferred_retry_blocked += 1;
                }
                Err(TrySendError::Disconnected(frame)) => {
                    self.deferred.get_mut(&route).unwrap().push_front(frame);
                    return Err(format!(
                        "writer for peer {peer} stopped with a retained frame"
                    ));
                }
            }
        }
        Ok(enqueued)
    }

    pub fn recv_timeout(
        &self,
        timeout: Duration,
    ) -> Result<Received<P::Channel>, RecvTimeoutError> {
        if self.incoming.len() == 1 {
            let item = self.incoming[0].recv_timeout(timeout)?;
            self.release_inbox(0, item.payload.len());
            return Ok(item);
        }
        let start = Instant::now();
        loop {
            match self.try_recv() {
                Ok(item) => return Ok(item),
                Err(mpsc::TryRecvError::Disconnected) => {
                    return Err(RecvTimeoutError::Disconnected)
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
            let remaining = timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                return Err(RecvTimeoutError::Timeout);
            }
            thread::sleep(remaining.min(Duration::from_millis(1)));
        }
    }

    fn release_inbox(&self, route: usize, len: usize) {
        let mut stats = self.stats.lock().unwrap();
        stats.inbox_payload_bytes -= len as u64;
        if let Some(lane) = stats.inbox_streams.get_mut(route) {
            lane.bytes -= len as u64;
        }
    }

    pub fn try_recv_stream(
        &self,
        stream: usize,
    ) -> Result<Received<P::Channel>, mpsc::TryRecvError> {
        let item = self
            .incoming
            .get(stream)
            .ok_or(mpsc::TryRecvError::Disconnected)?
            .try_recv()?;
        self.release_inbox(stream, item.payload.len());
        Ok(item)
    }

    pub fn try_recv(&self) -> Result<Received<P::Channel>, mpsc::TryRecvError> {
        if self.incoming.len() == 1 {
            return self.try_recv_stream(0);
        }
        let mut error = mpsc::TryRecvError::Disconnected;
        for offset in 0..self.incoming.len() {
            let stream = (self.recv_cursor.get() + offset) % self.incoming.len();
            match self.try_recv_stream(stream) {
                Ok(item) => {
                    self.recv_cursor.set((stream + 1) % self.incoming.len());
                    return Ok(item);
                }
                Err(mpsc::TryRecvError::Empty) => error = mpsc::TryRecvError::Empty,
                Err(mpsc::TryRecvError::Disconnected) => {}
            }
        }
        Err(error)
    }

    pub fn snapshot(&self) -> TransportSnapshot<P::Channel> {
        let mut snapshot = self.stats.lock().unwrap().clone();
        for (peer, budget) in &self.peer_outbound_budgets {
            let counters = snapshot.peers.get_mut(peer).unwrap();
            counters.retained_outbound_bytes = budget.used.load(Ordering::Acquire) as u64;
            counters.maximum_retained_outbound_bytes =
                budget.high_water.load(Ordering::Acquire) as u64;
        }
        snapshot.retained_outbound_bytes = self.outbound_budget.used.load(Ordering::Acquire) as u64;
        snapshot.maximum_retained_outbound_bytes =
            self.outbound_budget.high_water.load(Ordering::Acquire) as u64;
        snapshot.read_buffer_bytes = self.read_budget.used.load(Ordering::Acquire) as u64;
        snapshot.maximum_read_buffer_bytes =
            self.read_budget.high_water.load(Ordering::Acquire) as u64;
        snapshot
    }

    /// Stop accepting/retrying, interrupt bounded I/O waits, and join workers.
    /// Pending frames remain visible in the final outstanding-frame counters.
    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.outgoing.clear();
        self.deferred.clear();
        for handle in self.handles.drain(..) {
            let _ = handle.join();
        }
    }
}

impl<P: Authentication> Drop for Transport<P> {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn configure(stream: &TcpStream, timeout: Duration) -> io::Result<()> {
    // BSD/macOS accept inherits the listener's O_NONBLOCK flag. Our workers use
    // blocking I/O with timeouts; leaving it set would busy-spin on WouldBlock.
    stream.set_nonblocking(false)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))
}

fn stopped() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "transport shutdown")
}

fn write_counted(
    stream: &mut impl Write,
    bytes: &[u8],
    stop: &AtomicBool,
    mut on_write: impl FnMut(usize, usize),
) -> (usize, io::Result<()>) {
    let mut written = 0;
    while written < bytes.len() {
        if stop.load(Ordering::Acquire) {
            return (written, Err(stopped()));
        }
        match stream.write(&bytes[written..]) {
            Ok(0) => {
                return (
                    written,
                    Err(io::Error::new(io::ErrorKind::WriteZero, "TCP write zero")),
                )
            }
            Ok(n) => {
                on_write(written, n);
                written += n;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return (written, Err(e)),
        }
    }
    (written, Ok(()))
}

/// The initial prefix may idle indefinitely at the receiving end; after any
/// frame byte arrives a bounded total read deadline prevents stalled readers.
fn read_frame(
    stream: &mut TcpStream,
    maximum: usize,
    stop: &AtomicBool,
    allow_idle: bool,
    on_read: &mut impl FnMut(usize),
) -> io::Result<Vec<u8>> {
    read_frame_reserved(
        stream,
        maximum,
        stop,
        allow_idle,
        on_read,
        None,
        Duration::from_secs(2),
    )
    .map(|(bytes, _)| bytes)
}

fn read_frame_reserved(
    stream: &mut TcpStream,
    maximum: usize,
    stop: &AtomicBool,
    allow_idle: bool,
    on_read: &mut impl FnMut(usize),
    budget: Option<&Arc<ByteBudget>>,
    frame_timeout: Duration,
) -> io::Result<(Vec<u8>, Option<ByteReservation>)> {
    let mut prefix = [0u8; 4];
    let mut position = 0;
    let mut deadline = if allow_idle {
        None
    } else {
        Some(Instant::now() + frame_timeout)
    };
    while position < prefix.len() {
        if stop.load(Ordering::Acquire) {
            return Err(stopped());
        }
        if deadline.is_some_and(|at| Instant::now() >= at) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "frame deadline"));
        }
        match stream.read(&mut prefix[position..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    if position == 0 {
                        io::ErrorKind::ConnectionAborted
                    } else {
                        io::ErrorKind::UnexpectedEof
                    },
                    "TCP closed",
                ))
            }
            Ok(n) => {
                on_read(n);
                position += n;
                deadline.get_or_insert(Instant::now() + frame_timeout);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e),
        }
    }
    let length = u32::from_le_bytes(prefix) as usize;
    if length == 0 || length > maximum {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    // Reserve before allocation; blocked readers apply TCP backpressure without
    // consuming arbitrary declared lengths. Idle connections hold no byte lease.
    let reservation = if let Some(budget) = budget {
        loop {
            if stop.load(Ordering::Acquire) {
                return Err(stopped());
            }
            if let Some(reservation) = budget.reserve(length) {
                break Some(reservation);
            }
            pause(stop, Duration::from_millis(1));
        }
    } else {
        None
    };
    // Local backpressure is not a peer's stalled-body timeout.
    deadline = Some(Instant::now() + frame_timeout);
    let mut bytes = vec![0; length];
    let mut position = 0;
    while position < length {
        if stop.load(Ordering::Acquire) {
            return Err(stopped());
        }
        if deadline.is_some_and(|at| Instant::now() >= at) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "frame deadline"));
        }
        match stream.read(&mut bytes[position..]) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "TCP closed")),
            Ok(n) => {
                on_read(n);
                position += n;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e),
        }
    }
    Ok((bytes, reservation))
}

fn pause(stop: &AtomicBool, duration: Duration) {
    let deadline = Instant::now() + duration;
    while !stop.load(Ordering::Acquire) && Instant::now() < deadline {
        thread::sleep((deadline - Instant::now().min(deadline)).min(Duration::from_millis(5)));
    }
}

struct PendingFrame<P: Authentication> {
    frame: QueuedFrame<P>,
    attempted: bool,
    sent_at: Option<Instant>,
}

/// The reader belongs to exactly one connection. Closing it interrupts both I/O
/// and a full notification queue before joining, so no old ACK can affect replay.
struct WriterConnection {
    stream: TcpStream,
    acknowledgements: Receiver<io::Result<Vec<u8>>>,
    cancel: Arc<AtomicBool>,
    reader: Option<JoinHandle<()>>,
}

impl WriterConnection {
    fn open<C: Channel>(
        address: SocketAddr,
        peer: Id,
        settings: &TransportSettings,
        stats: Stats<C>,
        maximum_ack_bytes: usize,
    ) -> io::Result<Self> {
        let stream = TcpStream::connect_timeout(&address, settings.connect_timeout)?;
        configure(&stream, settings.io_timeout)?;
        let mut input = stream.try_clone()?;
        let cancel = Arc::new(AtomicBool::new(false));
        let reader_cancel = cancel.clone();
        let (tx, acknowledgements) = mpsc::sync_channel(settings.max_inflight_frames);
        let reader = thread::spawn(move || {
            while !reader_cancel.load(Ordering::Acquire) {
                // Idle sockets may remain open. The writer times out the oldest
                // outstanding frame, while read_frame bounds partial ACK reads.
                let mut result = read_frame(
                    &mut input,
                    maximum_ack_bytes,
                    &reader_cancel,
                    true,
                    &mut |n| {
                        stats
                            .lock()
                            .unwrap()
                            .peers
                            .get_mut(&peer)
                            .unwrap()
                            .ack_bytes_read += n as u64;
                    },
                );
                let failed = result.is_err();
                loop {
                    if reader_cancel.load(Ordering::Acquire) {
                        return;
                    }
                    match tx.try_send(result) {
                        Ok(()) => break,
                        Err(TrySendError::Full(value)) => {
                            result = value;
                            pause(&reader_cancel, Duration::from_millis(1));
                        }
                        Err(TrySendError::Disconnected(_)) => return,
                    }
                }
                if failed {
                    break;
                }
            }
        });
        Ok(Self {
            stream,
            acknowledgements,
            cancel,
            reader: Some(reader),
        })
    }
}

impl Drop for WriterConnection {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
        let _ = self.stream.shutdown(Shutdown::Both);
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

fn retire_ack<P: Authentication>(
    ack: io::Result<Vec<u8>>,
    pending: &mut VecDeque<PendingFrame<P>>,
    pending_bytes: &mut usize,
    policy: &P,
    peer: Id,
    stats: &Stats<P::Channel>,
) -> Result<(), ()> {
    let valid = ack.ok().is_some_and(|bytes| {
        pending.front().is_some_and(|entry| {
            entry.sent_at.is_some() && policy.verify_ack(&entry.frame.auth, &bytes).is_ok()
        })
    });
    if !valid {
        return Err(());
    }
    let entry = pending.pop_front().unwrap();
    *pending_bytes -= entry.frame.bytes.len();
    let mut stats = stats.lock().unwrap();
    let counters = stats.peers.get_mut(&peer).unwrap();
    if let Some(pressure) = counters.backpressure.as_mut() {
        let wait = entry.sent_at.unwrap().elapsed().as_micros() as u64;
        pressure.maximum_ack_wait_us = pressure.maximum_ack_wait_us.max(wait);
    }
    counters
        .layers
        .entry(entry.frame.auth.layer)
        .or_default()
        .acknowledged_frames += 1;
    if let Some(iso) = &mut counters.isolation {
        let credit = entry.frame.peer_reservation.as_ref().unwrap();
        let remaining = credit.budget.used.load(Ordering::Acquire) - credit.bytes;
        iso.acknowledge(
            entry.frame.stream,
            entry.frame.bytes.len() as u64,
            remaining <= credit.budget.maximum / 2,
        );
    }
    counters.outstanding_frames -= 1;
    counters.inflight_frames -= 1;
    counters.inflight_bytes -= entry.frame.bytes.len() as u64;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn writer<P: Authentication>(
    peer: Id,
    address: SocketAddr,
    rx: Receiver<QueuedFrame<P>>,
    policy: P,
    settings: TransportSettings,
    stop: Arc<AtomicBool>,
    stats: Stats<P::Channel>,
    reset: Option<Arc<AtomicBool>>,
) {
    let mut connection: Option<WriterConnection> = None;
    let mut eager = settings.preconnect;
    let mut pending = VecDeque::<PendingFrame<P>>::new();
    let mut pending_bytes = 0usize;
    // Dequeue at most one frame beyond the window to inspect its byte size.
    let mut staged: Option<QueuedFrame<P>> = None;
    let mut received_ack = None;
    while !stop.load(Ordering::Acquire) {
        let mut ack_failed = false;
        let mut timed_out = false;
        if let Some(active) = &connection {
            loop {
                let ack =
                    received_ack
                        .take()
                        .or_else(|| match active.acknowledgements.try_recv() {
                            Ok(ack) => Some(ack),
                            Err(mpsc::TryRecvError::Empty) => None,
                            Err(mpsc::TryRecvError::Disconnected) => Some(Err(io::Error::new(
                                io::ErrorKind::ConnectionAborted,
                                "ACK reader stopped",
                            ))),
                        });
                let Some(ack) = ack else { break };
                if retire_ack(ack, &mut pending, &mut pending_bytes, &policy, peer, &stats).is_err()
                {
                    ack_failed = true;
                    break;
                }
            }
            if pending
                .front()
                .and_then(|entry| entry.sent_at)
                .is_some_and(|at| at.elapsed() >= settings.ack_timeout)
            {
                timed_out = true;
                ack_failed = true;
            }
        }
        // Exactly one writer owns a stream. Close only this socket and
        // interrupt its ACK reader. Retain the ordered signed suffix, since
        // discarding previously issued sequence numbers would wedge replay.
        let requested = reset
            .as_ref()
            .is_some_and(|flag| flag.swap(false, Ordering::AcqRel));
        if ack_failed || (requested && connection.is_some()) {
            // An idle peer closing is normal and does not fail any frame's ACK.
            if let Some(entry) = pending.front() {
                let mut snapshot = stats.lock().unwrap();
                let peer = snapshot.peers.get_mut(&peer).unwrap();
                if ack_failed {
                    peer.ack_failures += 1;
                }
                if let Some(iso) = &mut peer.isolation {
                    let route = entry.frame.stream;
                    if timed_out {
                        iso.stall(route, false);
                        iso.by_stream[route].ack_timeouts += 1;
                    }
                    iso.resets += 1;
                    iso.by_stream[route].resets += 1;
                }
            }
            connection.take();
            for entry in &mut pending {
                entry.sent_at = None;
            }
            pause(&stop, settings.reconnect_delay);
            continue;
        }

        // Replay the retained suffix completely before admitting new frames.
        if connection.is_some() {
            if let Some(entry) = pending.iter_mut().find(|entry| entry.sent_at.is_none()) {
                if entry.attempted {
                    stats.lock().unwrap().peers.get_mut(&peer).unwrap().retries += 1;
                }
                entry.attempted = true;
                let (written, result) = write_counted(
                    &mut connection.as_mut().unwrap().stream,
                    &entry.frame.bytes,
                    &stop,
                    |offset, count| {
                        let mut stats = stats.lock().unwrap();
                        let counters = stats.peers.get_mut(&peer).unwrap();
                        counters
                            .written_categories
                            .add(entry.frame.accounting.written(
                                entry.frame.payload_offset,
                                entry.frame.auth.payload_length as usize,
                                offset,
                                count,
                            ));
                        let layer = counters.layers.entry(entry.frame.auth.layer).or_default();
                        layer.data_bytes_written += count as u64;
                        layer.payload_bytes_written += (offset + count)
                            .saturating_sub(entry.frame.payload_offset)
                            .saturating_sub(offset.saturating_sub(entry.frame.payload_offset))
                            as u64;
                    },
                );
                {
                    let mut stats = stats.lock().unwrap();
                    let counters = stats.peers.get_mut(&peer).unwrap();
                    let layer = counters.layers.entry(entry.frame.auth.layer).or_default();
                    if result.is_ok() {
                        layer.full_frames_written += 1;
                    } else {
                        counters.write_failures += 1;
                        counters.partial_frame_bytes_written += written as u64;
                        // A blocked socket can hit the write deadline first.
                        // The same ordered reconnect follows as for a lost ACK.
                        if !stop.load(Ordering::Acquire) {
                            if let Some(iso) = &mut counters.isolation {
                                iso.resets += 1;
                                iso.by_stream[entry.frame.stream].resets += 1;
                            }
                        }
                    }
                }
                if result.is_ok() {
                    entry.sent_at = Some(Instant::now());
                } else {
                    connection.take();
                    for entry in &mut pending {
                        entry.sent_at = None;
                    }
                    pause(&stop, settings.reconnect_delay);
                }
                continue;
            }
        }

        if staged.is_none() && pending.len() < settings.max_inflight_frames {
            // Fresh sends wake recv_timeout immediately. With traffic in flight,
            // an ACK waits at most 1ms here; a full window waits on ACKs directly.
            match rx.recv_timeout(if pending.is_empty() {
                Duration::from_millis(20)
            } else {
                Duration::from_millis(1)
            }) {
                Ok(frame) => staged = Some(frame),
                Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => {}
            }
        }
        if connection.is_none() && (eager || !pending.is_empty() || staged.is_some()) {
            // A late listener falls back to the normal bounded reconnect path.
            // In particular an idle faulty peer cannot create a retry loop.
            eager = false;
            stats
                .lock()
                .unwrap()
                .peers
                .get_mut(&peer)
                .unwrap()
                .connection_attempts += 1;
            match WriterConnection::open(
                address,
                peer,
                &settings,
                stats.clone(),
                policy.max_ack_bytes(),
            ) {
                Ok(active) => {
                    stats
                        .lock()
                        .unwrap()
                        .peers
                        .get_mut(&peer)
                        .unwrap()
                        .established_connections += 1;
                    connection = Some(active);
                }
                Err(_) => {
                    stats
                        .lock()
                        .unwrap()
                        .peers
                        .get_mut(&peer)
                        .unwrap()
                        .connection_failures += 1;
                    pause(&stop, settings.reconnect_delay);
                }
            }
            // In particular, reconnect must replay pending before staged.
            continue;
        }
        if connection.is_none() {
            continue;
        }
        if staged.as_ref().is_some_and(|frame| {
            pending.len() < settings.max_inflight_frames
                && frame.bytes.len() <= settings.max_inflight_bytes - pending_bytes
        }) {
            let frame = staged.take().unwrap();
            let size = frame.bytes.len();
            pending_bytes += size;
            pending.push_back(PendingFrame {
                frame,
                attempted: false,
                sent_at: None,
            });
            let mut stats = stats.lock().unwrap();
            let counters = stats.peers.get_mut(&peer).unwrap();
            counters.inflight_frames += 1;
            counters.inflight_bytes += size as u64;
            counters.maximum_inflight_frames = counters
                .maximum_inflight_frames
                .max(counters.inflight_frames);
            counters.maximum_inflight_bytes =
                counters.maximum_inflight_bytes.max(counters.inflight_bytes);
            continue;
        }
        if !pending.is_empty()
            && (staged.is_some() || pending.len() == settings.max_inflight_frames)
        {
            match connection
                .as_ref()
                .unwrap()
                .acknowledgements
                .recv_timeout(Duration::from_millis(20))
            {
                Ok(ack) => received_ack = Some(ack),
                Err(RecvTimeoutError::Disconnected) => {
                    received_ack = Some(Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "ACK reader stopped",
                    )));
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
        }
    }
    // Drop closes the socket and joins its ACK reader, including on shutdown.
}

// Reconnects can race on the same authenticated route. Keep its sequence lock
// through mailbox admission, but let other routes enqueue or acknowledge a
// replay while this one waits for capacity. Allocate only committee routes.
type Inboxes<C> = Arc<Vec<SyncSender<Received<C>>>>;
enum ReceiveOrder {
    Shared(Mutex<BTreeMap<(Id, usize), u64>>),
    Independent(BTreeMap<(Id, usize), Mutex<u64>>),
}

#[allow(clippy::too_many_arguments)]
fn accept_loop<P: Authentication>(
    id: Id,
    listener: TcpListener,
    inbox: Inboxes<P::Channel>,
    policy: P,
    settings: TransportSettings,
    stop: Arc<AtomicBool>,
    stats: Stats<P::Channel>,
    read_budget: Arc<ByteBudget>,
) {
    let active = Arc::new(AtomicUsize::new(0));
    let decoded = Arc::new(
        (0..inbox.len())
            .map(|_| ByteBudget::new(settings.max_read_buffer_bytes))
            .collect::<Vec<_>>(),
    );
    let received = Arc::new(
        if policy.independent_inbox_routes() || policy.isolate_peer_stalls() {
            let mut routes = BTreeMap::new();
            for &peer in stats.lock().unwrap().peers.keys() {
                for stream in 0..policy.streams_per_peer() {
                    routes.insert((peer, stream), Mutex::new(0));
                }
            }
            ReceiveOrder::Independent(routes)
        } else {
            ReceiveOrder::Shared(Mutex::new(BTreeMap::new()))
        },
    );
    let mut readers = Vec::<JoinHandle<()>>::new();
    while !stop.load(Ordering::Acquire) {
        // Reap finished connections so reconnects cannot grow the handle list.
        let mut index = 0;
        while index < readers.len() {
            if readers[index].is_finished() {
                let _ = readers.swap_remove(index).join();
            } else {
                index += 1;
            }
        }
        match listener.accept() {
            Ok((socket, _)) => {
                if active.load(Ordering::Acquire) >= settings.max_reader_connections
                    || configure(&socket, settings.io_timeout).is_err()
                {
                    stats.lock().unwrap().rejected_connections += 1;
                    continue;
                }
                stats.lock().unwrap().accepted_connections += 1;
                active.fetch_add(1, Ordering::AcqRel);
                let args = (
                    inbox.clone(),
                    policy.clone(),
                    stop.clone(),
                    stats.clone(),
                    received.clone(),
                    active.clone(),
                    read_budget.clone(),
                    settings.max_inbox_bytes,
                    settings.frame_read_timeout,
                    decoded.clone(),
                );
                readers.push(thread::spawn(move || {
                    reader(
                        id, socket, args.0, args.1, args.2, args.3, args.4, args.6, args.7, args.8,
                        args.9,
                    );
                    args.5.fetch_sub(1, Ordering::AcqRel);
                }));
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                pause(&stop, Duration::from_millis(1));
            }
            Err(_) => {
                stats.lock().unwrap().rejected_connections += 1;
                pause(&stop, Duration::from_millis(5));
            }
        }
    }
    for handle in readers {
        let _ = handle.join();
    }
}

#[allow(clippy::too_many_arguments)]
fn reader<P: Authentication>(
    id: Id,
    mut stream: TcpStream,
    inbox: Inboxes<P::Channel>,
    policy: P,
    stop: Arc<AtomicBool>,
    stats: Stats<P::Channel>,
    received: Arc<ReceiveOrder>,
    read_budget: Arc<ByteBudget>,
    max_inbox_bytes: usize,
    frame_timeout: Duration,
    decoded: Arc<Vec<Arc<ByteBudget>>>,
) {
    let mut known_peer = None;
    let mut known_stream = None;
    while !stop.load(Ordering::Acquire) {
        let (bytes, _reservation) = match read_frame_reserved(
            &mut stream,
            policy.max_frame_body_bytes(),
            &stop,
            true,
            &mut |n| {
                stats.lock().unwrap().data_bytes_read += n as u64;
            },
            Some(&read_budget),
            frame_timeout,
        ) {
            Ok(bytes) => bytes,
            Err(error) => {
                if !stop.load(Ordering::Acquire) && error.kind() != io::ErrorKind::ConnectionAborted
                {
                    let mut stats = stats.lock().unwrap();
                    stats.rejected_frames += 1;
                    if let Some(peer) = known_peer {
                        stats.peers.get_mut(&peer).unwrap().incoming_errors += 1;
                    }
                }
                break;
            }
        };
        let (auth, payload) = match policy.decode_frame(id, &bytes) {
            Ok(verified) => verified,
            Err(_) => {
                stats.lock().unwrap().rejected_frames += 1;
                break;
            }
        };
        let route = policy.stream_for(auth.layer, &payload);
        let stride = policy.streams_per_peer() as u64;
        if known_peer.is_some_and(|peer| peer != auth.from)
            || known_stream.is_some_and(|s| s != route)
            || route >= stride as usize
            || auth.sequence == 0
            || (auth.sequence - 1) % stride != route as u64
        {
            stats.lock().unwrap().rejected_frames += 1;
            break;
        }
        known_peer = Some(auth.from);
        known_stream = Some(route);
        stats
            .lock()
            .unwrap()
            .peers
            .get_mut(&auth.from)
            .unwrap()
            .verified_data_bytes_read += (bytes.len() + 4) as u64;
        let lane = if inbox.len() > 1 { route } else { 0 };
        // A full authenticated inbox must never pin a common raw socket
        // read lease while waiting for the route lock or queue admission.
        // Bound decoded waiters too. Refuse overflow without an ACK so the
        // sender can replay the exact signed frame after reconnect.
        let _decoded = if inbox.len() > 1 {
            let Some(permit) = decoded[lane].reserve(payload.len()) else {
                stats.lock().unwrap().inbox_streams[lane].pending_overflows += 1;
                return;
            };
            drop(bytes);
            drop(_reservation);
            Some(permit)
        } else {
            None
        };
        {
            let key = (auth.from, route);
            let (mut shared, mut single);
            let highest = match received.as_ref() {
                ReceiveOrder::Shared(all) => {
                    shared = all.lock().unwrap();
                    shared.entry(key).or_default()
                }
                ReceiveOrder::Independent(routes) => {
                    single = routes[&key].lock().unwrap();
                    &mut *single
                }
            };
            if auth.sequence <= *highest {
                stats
                    .lock()
                    .unwrap()
                    .peers
                    .get_mut(&auth.from)
                    .unwrap()
                    .duplicate_frames += 1;
            } else {
                // Replays on old/new sockets may overlap, but a gap must never
                // advance the high-water mark and discard an earlier frame.
                let next = if *highest == 0 {
                    Some(route as u64 + 1)
                } else {
                    highest.checked_add(stride)
                };
                if next != Some(auth.sequence) {
                    let mut stats = stats.lock().unwrap();
                    stats.rejected_frames += 1;
                    stats.peers.get_mut(&auth.from).unwrap().incoming_errors += 1;
                    return;
                }
                let mut incoming = Received {
                    from: auth.from,
                    sequence: auth.sequence,
                    layer: auth.layer,
                    payload,
                    received_at: Instant::now(),
                };
                let mut blocked_since: Option<Instant> = None;
                loop {
                    if stop.load(Ordering::Acquire) {
                        return;
                    }
                    incoming.received_at = Instant::now();
                    let mut counters = stats.lock().unwrap();
                    let payload_bytes = incoming.payload.len() as u64;
                    let full = if let Some(usage) = counters.inbox_streams.get(lane) {
                        payload_bytes > usage.limit_bytes - usage.bytes
                    } else {
                        payload_bytes > max_inbox_bytes as u64 - counters.inbox_payload_bytes
                    };
                    let enqueue = if full {
                        Err(TrySendError::Full(incoming))
                    } else {
                        inbox[lane].try_send(incoming)
                    };
                    match enqueue {
                        Ok(()) => {
                            if let Some(start) = blocked_since {
                                let peer = counters.peers.get_mut(&auth.from).unwrap();
                                if let Some(pressure) = peer.backpressure.as_mut() {
                                    pressure.maximum_inbox_wait_us = pressure
                                        .maximum_inbox_wait_us
                                        .max(start.elapsed().as_micros() as u64);
                                }
                            }
                            if let Some(usage) = counters.inbox_streams.get_mut(lane) {
                                usage.bytes += payload_bytes;
                                usage.maximum_bytes = usage.maximum_bytes.max(usage.bytes);
                            }
                            counters.inbox_payload_bytes += payload_bytes;
                            counters.maximum_inbox_payload_bytes = counters
                                .maximum_inbox_payload_bytes
                                .max(counters.inbox_payload_bytes);
                            break;
                        }
                        Err(TrySendError::Full(value)) => {
                            incoming = value;
                            if blocked_since.is_none() {
                                let peer = counters.peers.get_mut(&auth.from).unwrap();
                                if let Some(pressure) = peer.backpressure.as_mut() {
                                    pressure.inbox_blocked_frames += 1;
                                }
                                blocked_since = Some(incoming.received_at);
                            }
                            drop(counters);
                            pause(&stop, Duration::from_millis(1));
                        }
                        Err(TrySendError::Disconnected(_)) => return,
                    }
                }
                *highest = auth.sequence;
                let mut stats = stats.lock().unwrap();
                let layer = stats
                    .peers
                    .get_mut(&auth.from)
                    .unwrap()
                    .layers
                    .entry(auth.layer)
                    .or_default();
                layer.accepted_frames += 1;
                layer.accepted_payload_bytes += auth.payload_length as u64;
            }
        }
        let bytes = policy.encode_ack(id, &auth);
        let (_, result) = write_counted(&mut stream, &bytes, &stop, |_, count| {
            let mut stats = stats.lock().unwrap();
            let counters = stats.peers.get_mut(&auth.from).unwrap();
            counters.ack_bytes_written += count as u64;
            counters.written_categories.add(WrittenCategories {
                transport_overhead_bytes: count as u64,
                total_written_bytes: count as u64,
                ..WrittenCategories::default()
            });
        });
        if result.is_err() {
            break;
        }
    }
}

/// Low-level fixture helpers; these call the same production socket functions.
#[cfg(feature = "test-support")]
pub mod test_support {
    use super::*;
    pub fn configure(stream: &TcpStream, timeout: Duration) -> io::Result<()> {
        super::configure(stream, timeout)
    }
    pub fn read_frame(
        stream: &mut TcpStream,
        maximum: usize,
        stop: &AtomicBool,
        allow_idle: bool,
        on_read: &mut impl FnMut(usize),
    ) -> io::Result<Vec<u8>> {
        super::read_frame(stream, maximum, stop, allow_idle, on_read)
    }
    pub fn write_counted(
        stream: &mut impl Write,
        bytes: &[u8],
        stop: &AtomicBool,
        on_write: impl FnMut(usize, usize),
    ) -> (usize, io::Result<()>) {
        super::write_counted(stream, bytes, stop, on_write)
    }
}
#[cfg(test)]
mod tests;
