//! Bounded wall-clock diagnostics for one traced replica. Measurements start at
//! arm and include drain. Time spent descheduled is part of each interval.
use serde::Serialize;
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

static ACTIVE: OnceLock<Mutex<Option<Profile>>> = OnceLock::new();

#[derive(Default, Serialize)]
struct Distribution {
    count: u64,
    sum_ns: u64,
    max_ns: u64,
    // Bin i is [2^(i-1), 2^i) microseconds, with zero in bin 0 and
    // overflow in the last bin. Sub-microsecond durations are floored.
    log2_us: [u64; 32],
}

impl Distribution {
    fn add(&mut self, duration: Duration) {
        let ns = duration.as_nanos().min(u64::MAX as u128) as u64;
        let bin = (u64::BITS - (ns / 1000).leading_zeros()) as usize;
        self.log2_us[bin.min(31)] += 1;
        self.count += 1;
        self.sum_ns = self.sum_ns.saturating_add(ns);
        self.max_ns = self.max_ns.max(ns);
    }
}

type Series = BTreeMap<&'static str, Distribution>;

#[derive(Default, Serialize)]
pub(crate) struct Profile {
    measurements: BTreeMap<&'static str, Series>,
    #[serde(skip)]
    qs: VecDeque<(Instant, Instant)>,
}

impl Profile {
    fn add(&mut self, kind: &'static str, stage: &'static str, duration: Duration) {
        self.measurements
            .entry(kind)
            .or_default()
            .entry(stage)
            .or_default()
            .add(duration);
    }

    // Intersect a particular consensus frame's wait with recent serial QS
    // service. This is a lower bound if more than 1024 intervals overlap.
    fn overlap(&self, received: Instant, start: Instant) -> Duration {
        self.qs
            .iter()
            .rev()
            .take_while(|(_, b)| *b > received)
            .map(|(a, b)| start.min(*b).saturating_duration_since(received.max(*a)))
            .sum()
    }
}

pub(crate) fn start() {
    assert!(ACTIVE.set(Mutex::new(Some(Profile::default()))).is_ok());
}

pub(crate) fn freeze() -> Option<Profile> {
    ACTIVE.get()?.lock().unwrap().take()
}

pub(crate) fn now() -> Option<Instant> {
    ACTIVE.get().map(|_| Instant::now())
}

pub(crate) struct Held(&'static str, Option<Instant>);

impl Drop for Held {
    fn drop(&mut self) {
        elapsed(self.0, "held", self.1);
    }
}

pub(crate) fn lock<'a, T>(
    mutex: &'a Mutex<T>,
    kind: &'static str,
) -> (std::sync::MutexGuard<'a, T>, Held) {
    let start = now();
    let guard = mutex.lock().unwrap();
    let acquired = now();
    elapsed(kind, "wait", start);
    (guard, Held(kind, acquired))
}

fn observe(record: impl FnOnce(&mut Profile)) {
    if let Some(active) = ACTIVE.get() {
        if let Some(profile) = active.lock().unwrap().as_mut() {
            record(profile);
        }
    }
}

pub(crate) fn elapsed(kind: &'static str, stage: &'static str, start: Option<Instant>) {
    if let Some(start) = start {
        let duration = start.elapsed();
        observe(|p| p.add(kind, stage, duration));
    }
}

pub(crate) fn dispatch(kind: &'static str, qs: bool, received: Instant, start: Option<Instant>) {
    if let Some(start) = start {
        let end = Instant::now();
        observe(|p| {
            p.add(kind, "queue", start.saturating_duration_since(received));
            p.add(kind, "service", end.duration_since(start));
            if qs {
                if p.qs.len() == 1024 {
                    p.qs.pop_front();
                }
                p.qs.push_back((start, end));
            } else {
                p.add(kind, "qs_overlap", p.overlap(received, start));
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clips_serial_service_to_queue_wait_and_omits_gaps() {
        let mut p = Profile::default();
        let base = Instant::now();
        let at = |n| base + Duration::from_micros(n);
        p.qs.extend([(at(1), at(5)), (at(8), at(13))]);
        assert_eq!(p.overlap(at(3), at(12)), Duration::from_micros(6));
        assert_eq!(p.overlap(at(13), at(17)), Duration::ZERO);
    }

    #[test]
    fn histogram_preserves_counts_and_submicrosecond_time() {
        let mut d = Distribution::default();
        for ns in [0, 999, 1000, 2000, 3000, 4000, 1 << 43] {
            d.add(Duration::from_nanos(ns));
        }
        assert_eq!(d.count, 7);
        assert_eq!(d.sum_ns, 10_999 + (1 << 43));
        assert_eq!(&d.log2_us[..4], &[2, 1, 2, 1]);
        assert_eq!(d.log2_us[31], 1);
    }
}
