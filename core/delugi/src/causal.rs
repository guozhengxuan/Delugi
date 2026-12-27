//! Opt-in local causal diagnostics. This is never part of protocol state or wire.
//! Events use one process-local monotonic origin. Configured runs send full
//! pages to a background writer. The standalone environment dump remains capped.
mod spool;

use crate::wire::{Id, Message};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;

const MAX_EVENTS: usize = 100_000;
const DEFAULT_STRIDE: u64 = 64;
const DETAIL_WIDTH: u64 = 8;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub detail_stride: u64,
    /// In-memory buffering hint for configured runs, not a lifetime event limit.
    pub max_events: usize,
}
impl Settings {
    pub fn validate(&self) -> Result<(), String> {
        if self.detail_stride == 0 || self.max_events == 0 || self.max_events > 10_000_000 {
            return Err("trace requires positive stride and event cap in 1..=10000000".into());
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct Event {
    at_us: u64,
    event: &'static str,
    round: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    start_us: Option<u64>,
    detail: Value,
}

#[derive(Default)]
struct State {
    // Environment-triggered one-shot dumps retain their explicit limit.
    events: Vec<Event>,
    spool: Option<Box<spool::Spool>>,
    sending: Option<usize>,
    counts: BTreeMap<&'static str, u64>,
}

impl State {
    fn len(&self) -> usize {
        self.sending
            .unwrap_or_else(|| self.spool.as_ref().map_or(self.events.len(), |s| s.len()))
    }

    fn dropped(&self) -> u64 {
        // The outstanding producer owns one in-flight event until send
        // succeeds or the archive enters its sticky error state.
        self.counts.values().sum::<u64>() - self.len() as u64 - u64::from(self.sending.is_some())
    }
}

struct Shared {
    origin: Instant,
    wall_origin_us: u64,
    host_clock_anchor: HostClockAnchor,
    replica: Id,
    stride: u64,
    cap: usize,
    state: Mutex<State>,
    available: Condvar,
}

#[derive(Serialize)]
struct HostClockAnchor {
    before_us: u64,
    elapsed_us: u64,
    after_us: u64,
}

#[derive(Clone)]
pub(crate) struct Trace(Arc<Shared>);

impl Trace {
    pub(crate) fn configured(
        origin: Instant,
        wall_origin_us: u64,
        replica: Id,
        settings: &Settings,
        directory: Option<&std::path::Path>,
    ) -> Result<Self, String> {
        settings.validate()?;
        let trace = Self::new(
            origin,
            wall_origin_us,
            replica,
            settings.detail_stride,
            settings.max_events,
        )?;
        trace.0.state.lock().unwrap().spool =
            Some(Box::new(spool::Spool::new(settings.max_events, directory)?));
        Ok(trace)
    }

    fn producer(&self) -> std::sync::MutexGuard<'_, State> {
        self.0
            .available
            .wait_while(self.0.state.lock().unwrap(), |s| s.sending.is_some())
            .unwrap()
    }

    /// Closing starts the writer's final flush and fsync asynchronously.
    pub(crate) fn seal(&self) {
        if let Some(spool) = &mut self.producer().spool {
            spool.seal();
        }
    }

    /// Called only after protocol quiescence by the bounded control collector.
    pub(crate) fn page(&self, offset: usize, limit: usize) -> Result<Value, String> {
        if limit == 0 || limit > 1024 {
            return Err("trace page limit must be in 1..=1024".into());
        }
        let mut state = self.producer();
        if state.spool.as_ref().is_some_and(|s| s.finishing()) {
            return Ok(json!({"finishing":true}));
        }
        let total = state.len();
        if offset > total {
            return Err("trace offset exceeds events".into());
        }
        let end = offset.saturating_add(limit).min(total);
        let events = match &mut state.spool {
            Some(spool) => Value::Array(spool.read(offset, end)?),
            None => json!(&state.events[offset..end]),
        };
        let end = offset + events.as_array().unwrap().len();
        let mut page = json!({"schema":"delugi-causal-trace-v2","replica":self.0.replica,
            "clock":"microseconds from this replica's monotonic Runtime origin",
            "wall_origin_us":self.0.wall_origin_us,"host_clock_anchor":self.0.host_clock_anchor,"detail_stride":self.0.stride,
            "detail_width":DETAIL_WIDTH.min(self.0.stride),"max_events":self.0.cap,
            "dropped":state.dropped(),"counts":state.counts,"run_error":null,
            "offset":offset,"total":total,"spool":state.spool.as_ref().map(|s|s.stats()),
            "next_offset":if end<total{Some(end)}else{None}});
        page["events"] = events;
        Ok(page)
    }
    pub(crate) fn from_environment(
        origin: Instant,
        wall_origin_us: u64,
        replica: Id,
    ) -> Result<Option<(Self, PathBuf)>, String> {
        let Some(directory) = std::env::var_os("DELUGI_CAUSAL_TRACE_DIR") else {
            return Ok(None);
        };
        let directory = PathBuf::from(directory);
        if !directory.is_absolute() {
            return Err("DELUGI_CAUSAL_TRACE_DIR must be an absolute path".into());
        }
        let stride = std::env::var("DELUGI_CAUSAL_TRACE_STRIDE")
            .map(|s| {
                s.parse::<u64>()
                    .map_err(|_| "invalid causal trace stride".to_string())
            })
            .unwrap_or(Ok(DEFAULT_STRIDE))?;
        if stride == 0 {
            return Err("causal trace stride must be positive".into());
        }
        let cap = std::env::var("DELUGI_CAUSAL_TRACE_MAX_EVENTS")
            .map(|s| {
                s.parse::<usize>()
                    .map_err(|_| "invalid causal trace event cap".to_string())
            })
            .unwrap_or(Ok(MAX_EVENTS))?;
        if cap == 0 || cap > 10_000_000 {
            return Err("causal trace event cap must be in 1..=10000000".into());
        }
        fs::create_dir_all(&directory).map_err(|e| e.to_string())?;
        let path = directory.join(format!("replica-{replica}.json"));
        if path.exists() {
            return Err(format!(
                "causal trace output already exists: {}",
                path.display()
            ));
        }
        Ok(Some((
            Self::new(origin, wall_origin_us, replica, stride, cap)?,
            path,
        )))
    }

    fn new(
        origin: Instant,
        wall_origin_us: u64,
        replica: Id,
        stride: u64,
        cap: usize,
    ) -> Result<Self, String> {
        let before_us = shared_runtime::monotonic_us()?;
        let elapsed_us = origin.elapsed().as_micros() as u64;
        let after_us = shared_runtime::monotonic_us()?;
        Ok(Self(Arc::new(Shared {
            origin,
            wall_origin_us,
            host_clock_anchor: HostClockAnchor {
                before_us,
                elapsed_us,
                after_us,
            },
            replica,
            stride,
            cap,
            state: Mutex::new(State::default()),
            available: Condvar::new(),
        })))
    }

    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        Self::new(Instant::now(), 0, 0, DEFAULT_STRIDE, MAX_EVENTS).unwrap()
    }

    pub(crate) fn now_us(&self) -> u64 {
        self.0.origin.elapsed().as_micros() as u64
    }

    pub(crate) fn offset_us(&self, instant: Instant) -> Option<u64> {
        instant
            .checked_duration_since(self.0.origin)
            .map(|d| d.as_micros() as u64)
    }

    /// Eight contiguous rounds per bucket retain r-3 -> r links inside each
    /// sampled window. Readiness/outbox events are recorded for every round.
    pub(crate) fn sampled(&self, round: u64) -> bool {
        round % self.0.stride < DETAIL_WIDTH.min(self.0.stride)
    }

    pub(crate) fn mark(&self, event: &'static str, round: u64, detail: Value) {
        self.push(event, round, None, detail);
    }

    pub(crate) fn span(&self, event: &'static str, round: u64, start_us: u64, detail: Value) {
        self.push(event, round, Some(start_us), detail);
    }

    fn push(&self, event: &'static str, round: u64, start_us: Option<u64>, detail: Value) {
        let at_us = self.now_us();
        self.at(event, round, at_us, start_us, detail);
    }

    pub(crate) fn at(
        &self,
        event: &'static str,
        round: u64,
        at_us: u64,
        start_us: Option<u64>,
        detail: Value,
    ) {
        let mut state = self.producer();
        *state.counts.entry(event).or_default() += 1;
        let entry = Event {
            at_us,
            event,
            round,
            start_us,
            detail,
        };
        if let Some(mut spool) = state.spool.take() {
            // Move sole producer ownership out of the shared state. Neither
            // channel backpressure nor a writer failure can hold this mutex.
            state.sending = Some(spool.len());
            drop(state);
            spool.push(entry);
            let mut state = self.0.state.lock().unwrap();
            state.spool = Some(spool);
            state.sending = None;
            self.0.available.notify_all();
        } else if state.events.len() < self.0.cap {
            state.events.push(entry);
        }
    }

    pub(crate) fn summary(&self) -> Value {
        let state = self.0.state.lock().unwrap();
        json!({"events":state.len(),"dropped":state.dropped(),
            "spool":state.spool.as_ref().map(|s|s.stats()),
            "max_events":self.0.cap,"detail_stride":self.0.stride,
            "detail_width":DETAIL_WIDTH.min(self.0.stride),"counts":state.counts})
    }

    pub(crate) fn write(
        &self,
        path: &std::path::Path,
        outcome: &Result<(), String>,
    ) -> Result<(), String> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| e.to_string())?;
        let state = self.0.state.lock().unwrap();
        let document = json!({"schema":"delugi-causal-trace-v2","replica":self.0.replica,
            "clock":"microseconds from this replica's monotonic Runtime origin",
            "wall_origin_us":self.0.wall_origin_us,"host_clock_anchor":self.0.host_clock_anchor,"detail_stride":self.0.stride,
            "detail_width":DETAIL_WIDTH.min(self.0.stride),"max_events":self.0.cap,
            "dropped":state.dropped(),"counts":state.counts,"run_error":outcome.as_ref().err(),
            "notes":["Core readiness and critical outbox events cover every round; detailed spans/dispatch/send events cover eight contiguous rounds per stride bucket.",
                "For HISTORY3, round denotes its exact horizon h; next_proposal_round is h+3.",
                "Transport enqueue is not socket write or remote delivery. Receive mailbox timestamps follow frame authentication.",
                "Origins differ between replicas; use within-replica durations. wall_origin_us is an approximate wall-clock anchor, not clock synchronization.",
                "Trace is bounded and diagnostic-only; nonzero dropped makes the retained tail incomplete."],
            "events":state.events});
        let mut writer = BufWriter::new(file);
        serde_json::to_writer(&mut writer, &document).map_err(|e| e.to_string())?;
        writer.flush().map_err(|e| e.to_string())
    }
}

pub(crate) fn ordering_key(message: &Message) -> (&'static str, u64, Id) {
    match message {
        Message::Propose(p) => ("PROPOSE", p.header.body.round, p.header.signer),
        Message::Vote { vote, .. } => ("VOTE", vote.body.round, vote.signer),
        Message::Cer(s) => ("CER", s.body.round, s.signer),
        Message::Prog(s) => ("PROG", s.body.round, s.signer),
        Message::Closed(s) => ("CLOSED", s.body.round, s.signer),
        Message::History3(r) => ("HISTORY3", r.header.body.horizon, r.header.signer),
    }
}

pub(crate) fn dissemination_key(
    message: &crate::composed::Message,
) -> (&'static str, u64, Option<Id>) {
    use crate::composed::Message as M;
    match message {
        M::Observation(o) => ("OBS", o.body.round, Some(o.signer)),
        M::Batch(_) => ("BATCH", 0, None),
        M::GetDescriptor { round, .. } => ("GET_DESCRIPTOR", *round, None),
        M::Descriptor { header, .. } => ("DESCRIPTOR", header.body.round, Some(header.signer)),
        M::Fetch { .. } => ("FETCH", 0, None),
        M::Data(_) | M::DataPart(_) => ("DATA", 0, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recorder_is_bounded_and_samples_contiguous_dependency_windows() {
        let trace = Trace::new(Instant::now(), 0, 0, 32, 2).unwrap();
        for r in 32..40 {
            assert!(trace.sampled(r));
        }
        for r in 40..64 {
            assert!(!trace.sampled(r));
        }
        assert!(trace.sampled(64));
        for r in 1..=5 {
            trace.mark("input_fixed", r, json!({}));
        }
        let summary = trace.summary();
        assert_eq!(summary["events"], 2);
        assert_eq!(summary["dropped"], 3);
        assert_eq!(summary["counts"]["input_fixed"], 5);
        let state = trace.0.state.lock().unwrap();
        assert!(state.events.windows(2).all(|w| w[0].at_us <= w[1].at_us));
    }

    #[test]
    fn configured_trace_pages_survive_repeated_buffer_turnover() {
        let settings = Settings {
            detail_stride: 1,
            max_events: 2,
        };
        let trace = Trace::configured(Instant::now(), 123, 2, &settings, None).unwrap();
        for round in 1..=3 {
            trace.mark("classified", round, json!({}));
        }
        let first = trace.page(0, 1).unwrap();
        let second = trace.page(1, 1).unwrap();
        assert_eq!(first["total"], 3);
        assert_eq!(first["dropped"], 0);
        assert_eq!(first["next_offset"], 1);
        assert_eq!(second["events"][0]["round"], 2);
        assert_eq!(second["next_offset"], 2);
        assert_eq!(trace.page(2, 1).unwrap()["events"][0]["round"], 3);
        assert_eq!(trace.page(3, 1).unwrap()["next_offset"], Value::Null);
        assert!(trace.page(4, 1).is_err());
        assert!(trace.page(0, 1025).is_err());
        assert!(Settings {
            detail_stride: 0,
            max_events: 2
        }
        .validate()
        .is_err());
        assert!(Settings {
            detail_stride: 1,
            max_events: 10_000_001
        }
        .validate()
        .is_err());
    }

    #[test]
    fn configured_trace_reads_cross_page_ranges_and_final_partial_page() {
        let trace = Trace::configured(
            Instant::now(),
            0,
            0,
            &Settings {
                detail_stride: 1,
                max_events: 250_000,
            },
            None,
        )
        .unwrap();
        for i in 0..20_003 {
            trace.span("handler", i, i, json!({"id": i}));
        }
        let summary = trace.summary();
        assert_eq!(summary["events"], 20_003);
        assert_eq!(summary["dropped"], 0);
        assert!(trace.0.state.lock().unwrap().events.is_empty());
        for offset in [19_995, 1, 1023, 2048, 0, 20_003] {
            let page = trace.page(offset, 1024).unwrap();
            assert_eq!(page["total"], 20_003);
            let events = page["events"].as_array().unwrap();
            assert_eq!(events.len(), 1024.min(20_003 - offset));
            for (i, e) in events.iter().enumerate() {
                assert_eq!(e["start_us"], i + offset);
                assert_eq!(e["detail"]["id"], i + offset);
            }
        }
    }

    #[test]
    #[ignore = "large trace stress test"]
    fn configured_million_event_trace_has_no_lifetime_limit() {
        let trace = Trace::configured(
            Instant::now(),
            0,
            0,
            &Settings {
                detail_stride: 1,
                max_events: 250_000,
            },
            None,
        )
        .unwrap();
        const TOTAL: usize = 1_000_003;
        for i in 0..TOTAL {
            trace.mark("transport_enqueue", i as u64, json!({"kind":"BATCH"}));
        }
        for offset in (0..TOTAL).step_by(1024) {
            let page = trace.page(offset, 1024).unwrap();
            assert_eq!(page["total"], TOTAL);
            assert_eq!(page["dropped"], 0);
            let events = page["events"].as_array().unwrap();
            assert_eq!(events.len(), (TOTAL - offset).min(1024));
            for (i, e) in events.iter().enumerate() {
                assert_eq!(e["round"], i + offset);
                assert_eq!(e["detail"]["kind"], "BATCH");
            }
        }
        println!("{}", trace.summary());
    }

    #[test]
    fn shutdown_file_preserves_span_boundaries_errors_and_refuses_overwrite() {
        let trace = Trace::for_test();
        let start = trace.now_us();
        trace.span("handler", 64, start, json!({"kind":"HISTORY3"}));
        let path = std::env::temp_dir().join(format!(
            "delugi-causal-test-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        trace.write(&path, &Err("original failure".into())).unwrap();
        let decoded: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(decoded["schema"], "delugi-causal-trace-v2");
        assert_eq!(decoded["run_error"], "original failure");
        assert_eq!(decoded["events"][0]["start_us"], start);
        assert!(decoded["events"][0]["at_us"].as_u64().unwrap() >= start);
        assert!(trace.write(&path, &Ok(())).is_err());
        fs::remove_file(path).unwrap();
    }
}
