//! One bounded role histogram per process, shared by native consensus, Quorum
//! Store and dispatch. Labels are fixed at compile time. Timing is inclusive
//! wall time, so nested series must not be summed.
use std::{
    collections::BTreeMap,
    sync::{Mutex, OnceLock},
    time::Instant,
};

#[path = "../../../shared/metrics/src/role_timing.rs"]
mod role_timing;

static ROLES: OnceLock<Mutex<Option<role_timing::Timings>>> = OnceLock::new();

pub fn start_roles() {
    assert!(ROLES.set(Mutex::new(Some(Default::default()))).is_ok());
}

pub fn freeze_roles() -> Option<BTreeMap<String, Vec<u64>>> {
    let timings = ROLES.get()?.lock().expect("role timing lock").take()?;
    Some(timings.snapshot())
}

#[inline]
pub fn role_start() -> Option<Instant> {
    ROLES.get().map(|_| Instant::now())
}

#[inline]
pub fn role_finish(start: Instant, label: &'static str) {
    // Exclude lock acquisition from the observed span. Frozen receipts must
    // remain immutable even when background jobs finish during shutdown.
    if let Some(roles) = ROLES.get() {
        let elapsed = start.elapsed();
        if let Some(timings) = roles.lock().expect("role timing lock").as_mut() {
            timings.record(label, elapsed);
        }
    }
}

#[inline]
pub fn operation<T, E>(
    accepted: &'static str,
    rejected: &'static str,
    work: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    let started = role_start();
    let result = work();
    if let Some(t) = started {
        role_finish(t, if result.is_ok() { accepted } else { rejected });
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn returns_original_result_and_freezes_once() {
        let call = |value: Result<u8, u8>| operation("ok", "bad", || value);
        assert_eq!(call(Ok(0)), Ok(0));
        assert!(freeze_roles().is_none());
        start_roles();
        assert_eq!(call(Ok(2)), Ok(2));
        assert_eq!(call(Err(3)), Err(3));
        let frozen = freeze_roles().unwrap();
        assert_eq!(call(Ok(4)), Ok(4));
        assert_eq!((frozen["ok"][0], frozen["bad"][0]), (1, 1));
        assert!(freeze_roles().is_none());
    }
}
