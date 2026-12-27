//! Per-primary backpressure for the two Autobahn profiles. Only CPU work
//! runs concurrently. Network messages leave the queue in arrival order.
//! The core rechecks all protocol state, including stale votes and timers.
use super::*;
use futures::stream::FuturesOrdered;
use std::sync::OnceLock;

type Pending = Pin<Box<dyn Future<Output = DagResult<PrimaryMessage>> + Send>>;

fn workers() -> usize {
    static LIMIT: OnceLock<usize> = OnceLock::new();
    *LIMIT.get_or_init(|| {
        if !crypto::threshold::compact() {
            return 0;
        }
        match std::env::var("DELUGI_AUTOBAHN_THRESHOLD_WORKERS") {
            Ok(value) => value
                .parse::<usize>()
                .ok()
                .filter(|&n| n <= 8)
                .expect("expected 0 (inline) or 1..8 Autobahn threshold workers"),
            Err(std::env::VarError::NotPresent) => std::thread::available_parallelism()
                .map_or(1, usize::from)
                .saturating_sub(1)
                .clamp(1, 7),
            Err(_) => std::panic!("invalid Autobahn threshold worker setting"),
        }
    })
}

// A single primary can have at most workers() inbound jobs and one
// interpolation in flight. Interpolation is awaited before publishing
// the corresponding certificate or advancing the lane.
pub(crate) async fn cpu<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    if workers() == 0 {
        return work();
    }
    tokio::task::spawn_blocking(work)
        .await
        .expect("Autobahn threshold worker failed")
}

pub(super) struct Ingress {
    committee: Arc<Committee>,
    pub(super) checks: FuturesOrdered<Pending>,
    limit: usize,
}

impl Ingress {
    pub(super) fn new(committee: &Committee) -> Self {
        let count = workers();
        log::info!("Autobahn BLS ingress workers = {}", count);
        Self {
            committee: Arc::new(committee.clone()),
            checks: FuturesOrdered::new(),
            limit: count.max(1),
        }
    }

    pub(super) fn has_capacity(&self) -> bool {
        self.checks.len() < self.limit
    }

    pub(super) fn enqueue(&mut self, core: &Core, msg: PrimaryMessage) {
        // Do not schedule pairings for an already closed cut or an old
        // lane vote. Shares accepted just before closure can finish later.
        let instance = match &msg {
            PrimaryMessage::ConsensusVote(v) => {
                let key = (v.slot, v.digest.clone());
                if core.qc_makers.get(&key).is_some_and(QCMaker::sealed) {
                    return;
                }
                core.consensus_instances
                    .get(&key)
                    .filter(|m| core.collecting(m))
                    .cloned()
            }
            PrimaryMessage::Vote(v)
                if v.consensus_votes.is_empty()
                    && (v.id != core.current_header.id || core.votes_aggregator.complete) =>
            {
                return
            }
            _ => None,
        };
        if workers() == 0 {
            self.checks.push_back(Box::pin(std::future::ready(Ok(msg))));
            return;
        }
        let committee = Arc::clone(&self.committee);
        let fast = core.use_fast_path;
        self.checks.push_back(Box::pin(cpu(move || {
            match &msg {
                PrimaryMessage::Header(h, _) => h.check_threshold_parent()?,
                PrimaryMessage::Certificate(c) => c.verify(&committee)?,
                PrimaryMessage::Vote(v) => v.check_availability_share()?,
                PrimaryMessage::ConsensusVote(v) => {
                    if let Some(cut) = instance {
                        cut.check_cut_share(&v.author, &v.sig, fast)?;
                    }
                }
                PrimaryMessage::ConsensusRequest(ConsensusRequest { message, .. })
                | PrimaryMessage::ConsensusMessage(message) => {
                    // PREPARE validation includes a conditional ticket check.
                    // Keep it in the existing proposal verification interval.
                    if !matches!(message, ConsensusMessage::Prepare { .. })
                        && !message.valid_proof(&committee)
                    {
                        return Err(DagError::InvalidQCTicket);
                    }
                }
                _ => {}
            }
            Ok(msg)
        })));
    }
}
