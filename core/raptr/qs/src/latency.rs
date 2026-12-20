//! Identity conversion is only evaluated when the node enables observations.
use aptos_consensus_types::proof_of_store::BatchInfo;
use raptr::latency::EventKind;
use std::{
    collections::BTreeMap,
    sync::{Mutex, OnceLock},
    time::Instant,
};

// QS and consensus dispatch run on the same node. Use one bounded recorder
// across the two crates, active only from arm through the observer freeze.
#[path = "../../../../shared/metrics/src/role_timing.rs"]
mod role_timing;

static ROLES: OnceLock<Mutex<Option<role_timing::Timings>>> = OnceLock::new();

pub fn start_roles() {
    assert!(ROLES.set(Mutex::new(Some(Default::default()))).is_ok());
}

pub fn freeze_roles() -> Option<BTreeMap<String, Vec<u64>>> {
    let timings = ROLES.get()?.lock().expect("role timing lock").take()?;
    Some(timings.snapshot())
}

pub fn role_start() -> Option<Instant> {
    ROLES.get().map(|_| Instant::now())
}

pub fn role_finish(start: Instant, label: &'static str) {
    // Freeze and other workers may contend on the diagnostic lock. Exclude
    // that time and discard late completions rather than changing the snapshot.
    let elapsed = start.elapsed();
    if let Some(roles) = ROLES.get() {
        if let Some(timings) = roles.lock().expect("role timing lock").as_mut() {
            timings.record(label, elapsed);
        }
    }
}

pub fn key(info: &BatchInfo) -> delugi_raptr_core::BatchKey {
    let id = info.batch_id();
    delugi_raptr_core::BatchKey {
        epoch: info.epoch(),
        author: info.author().into_bytes(),
        nonce: id.nonce,
        id: id.id,
        digest: *info.digest().as_ref(),
    }
}

pub(crate) fn batch_stored(info: &BatchInfo) {
    raptr::latency::record(|| EventKind::BatchStored { batch: key(info) });
}

pub(crate) fn availability_quorum(info: &BatchInfo) {
    raptr::latency::record(|| EventKind::AvailabilityQuorum { batch: key(info) });
}

pub(crate) fn batch_received(info: &BatchInfo) {
    raptr::latency::record(|| EventKind::BatchReceived { batch: key(info) });
}

pub(crate) fn batch_broadcast(info: &BatchInfo) {
    raptr::latency::record(|| EventKind::BatchBroadcast { batch: key(info) });
}

pub(crate) fn batch_queued(info: &BatchInfo, expiry_gap_us: u64) {
    raptr::latency::record(|| EventKind::BatchQueued {
        batch: key(info),
        creation_wall_us: info.expiration().saturating_sub(expiry_gap_us),
        observer_wall_us: aptos_infallible::duration_since_epoch().as_micros() as u64,
    });
}

pub(crate) fn proof_queued(info: &BatchInfo) {
    raptr::latency::record(|| EventKind::ProofQueued { batch: key(info) });
}
