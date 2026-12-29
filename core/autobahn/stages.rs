//! Process-local timing only. No observations are sent to another validator.
//! A primary may accept several views before it receives a valid, potentially
//! delayed commit. Match the full slot/view/lane statement of that commit.
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant};

type Digest = [u8; 32];
type Times = (Option<u64>, u64);

#[derive(Default)]
struct Trace {
    batches: HashMap<Digest, u64>,
    proposals: HashMap<u64, HashMap<Digest, u64>>,
    decisions: HashMap<u64, Times>,
}

impl Trace {
    fn prepare(&mut self, slot: u64, cut: Digest, at: u64) {
        self.proposals
            .entry(slot)
            .or_default()
            .entry(cut)
            .or_insert(at);
    }

    fn commit(&mut self, slot: u64, cut: Digest, at: u64) {
        let proposal = self
            .proposals
            .remove(&slot)
            .and_then(|p| p.get(&cut).copied());
        self.decisions.entry(slot).or_insert((proposal, at));
    }
}

static TRACE: LazyLock<Mutex<Trace>> = LazyLock::new(Default::default);

// The network crate cannot depend on crypto. Let the primary register
// its snapshot callback on the existing 10 ms atomic IO publication path.
struct Roles {
    epoch_ns: u64,
    deadline_us: u64,
    snapshot: fn() -> String,
}
static ROLES: OnceLock<Roles> = OnceLock::new();

// The host may release the benchmark clock after all validators are listening.
// Only the existing 10 ms IO sampler touches the file. No consensus, crypto
// or network task waits on it. Until release, every observed timestamp is zero
// just as it is before a fixed launch epoch.
type Arm = fn(Instant, Instant);
struct RoleTimer {
    arm: Arm,
    snapshot: fn() -> String,
    deadline_us: u64,
}
struct DeferredClock {
    file: PathBuf,
    primary: bool,
    epoch: OnceLock<u64>,
}
static TIMER: OnceLock<RoleTimer> = OnceLock::new();
static CLOCK: LazyLock<Option<DeferredClock>> = LazyLock::new(|| {
    let file = std::env::var_os("BENCHMARK_EPOCH_FILE")?;
    assert!(std::env::var_os("BENCHMARK_EPOCH_NS").is_none());
    let primary = match std::env::var("BENCHMARK_EPOCH_ROLE").as_deref() {
        Ok("primary") => true,
        Ok("worker-0") => false,
        _ => panic!("unknown benchmark observer role"),
    };
    Some(DeferredClock {
        file: file.into(),
        primary,
        epoch: OnceLock::new(),
    })
});

pub(crate) fn epoch_ns() -> u64 {
    match CLOCK.as_ref() {
        Some(clock) => clock.epoch.get().copied().unwrap_or(u64::MAX),
        None => std::env::var("BENCHMARK_EPOCH_NS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0),
    }
}

impl DeferredClock {
    fn sample(&self) -> String {
        let ready = !self.primary || TIMER.get().is_some();
        if ready && self.epoch.get().is_none() {
            if let Some(epoch) = std::fs::read_to_string(&self.file)
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .filter(|epoch| *epoch > crate::observer::monotonic_ns())
            {
                if self.primary {
                    arm_roles(TIMER.get().unwrap(), epoch);
                }
                self.epoch.set(epoch).unwrap();
            }
        }
        format!(
            r#","observer_pid":{},"observer_ready":{},"observer_epoch_ns":{}"#,
            std::process::id(),
            ready,
            self.epoch.get().copied().unwrap_or(0)
        )
    }
}

pub fn observe_roles(arm: fn(Instant, Instant), snapshot: fn() -> String) {
    if !crate::observer::enabled() {
        return;
    }
    let parameter = |key| std::env::var(key).ok()?.parse::<u64>().ok();
    let (Some(duration_us), Some(drain_us)) = (
        parameter("BENCHMARK_DURATION_US"),
        parameter("BENCHMARK_DRAIN_US"),
    ) else {
        return;
    };
    let deadline_us = parameter("BENCHMARK_WARMUP_US").unwrap_or_default() + duration_us + drain_us;
    let timer = RoleTimer {
        arm,
        snapshot,
        deadline_us,
    };
    if CLOCK.is_some() {
        assert!(TIMER.set(timer).is_ok());
    } else if let Some(epoch) = parameter("BENCHMARK_EPOCH_NS") {
        arm_roles(&timer, epoch);
    }
}

fn arm_roles(timer: &RoleTimer, epoch_ns: u64) {
    let RoleTimer {
        arm,
        snapshot,
        deadline_us,
    } = *timer;
    let now = Instant::now();
    let clock = crate::observer::monotonic_ns();
    let at = |ns: u64| now + Duration::from_nanos(ns.saturating_sub(clock));
    arm(at(epoch_ns), at(epoch_ns + deadline_us * 1_000));
    assert!(ROLES
        .set(Roles {
            epoch_ns,
            deadline_us,
            snapshot
        })
        .is_ok());
}

pub(crate) fn roles_json() -> String {
    let mut row = CLOCK
        .as_ref()
        .map_or_else(String::new, DeferredClock::sample);
    if let Some(r) = ROLES.get() {
        row.push_str(&format!(
            r#","role_epoch_ns":{},"role_deadline_us":{},"role_timing":{}"#,
            r.epoch_ns,
            r.deadline_us,
            (r.snapshot)()
        ));
    }
    row
}

pub fn sealed(digest: Digest, at: u64) {
    TRACE.lock().unwrap().batches.entry(digest).or_insert(at);
}

pub fn take_seal(digest: &[u8]) -> Option<u64> {
    TRACE.lock().unwrap().batches.remove(digest)
}

pub fn prepared(slot: u64, cut: Digest, at: u64) {
    TRACE.lock().unwrap().prepare(slot, cut, at);
}

pub fn committed(slot: u64, cut: Digest, at: u64) {
    TRACE.lock().unwrap().commit(slot, cut, at);
}

pub fn take_slot(slot: u64) -> (Option<u64>, Option<u64>) {
    match TRACE.lock().unwrap().decisions.remove(&slot) {
        Some((proposal, commit)) => (proposal, Some(commit)),
        None => (None, None),
    }
}

pub fn json_us(at: Option<u64>) -> String {
    at.map_or_else(|| "null".into(), |time| time.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observer_epoch_is_latched_once() {
        // Each child gets the same fresh process-local observer as deployment.
        // Never mutate the test runner's shared environment or global clocks.
        let Ok(role) = std::env::var("AUTOBAHN_TEST_CLOCK") else {
            for role in ["primary", "worker-0", "fixed"] {
                let root =
                    std::env::temp_dir().join(format!("clock-{}-{role}", std::process::id()));
                std::fs::create_dir(&root).unwrap();
                let mut child = std::process::Command::new(std::env::current_exe().unwrap());
                child
                    .args(["--exact", "stages::tests::observer_epoch_is_latched_once"])
                    .env("AUTOBAHN_TEST_CLOCK", role)
                    .env("BENCHMARK_OBSERVER_DIR", &root)
                    .env("BENCHMARK_WARMUP_US", "100")
                    .env("BENCHMARK_DURATION_US", "1000")
                    .env("BENCHMARK_DRAIN_US", "500");
                if role == "fixed" {
                    child
                        .env_remove("BENCHMARK_EPOCH_FILE")
                        .env("BENCHMARK_EPOCH_NS", "1");
                } else {
                    child
                        .env_remove("BENCHMARK_EPOCH_NS")
                        .env("BENCHMARK_EPOCH_FILE", root.join("epoch"))
                        .env("BENCHMARK_EPOCH_ROLE", role);
                }
                let status = child.status().unwrap();
                std::fs::remove_dir_all(root).unwrap();
                assert!(status.success());
            }
            return;
        };
        let root = PathBuf::from(std::env::var_os("BENCHMARK_OBSERVER_DIR").unwrap());
        if role == "worker-0" {
            // The supervisor checks the ingress listener with an empty TCP
            // connection. Its EOF must start IO sampling before the first tx.
            use futures::StreamExt;
            use tokio_util::codec::{Framed, LengthDelimitedCodec};
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                    drop(std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap());
                    let (socket, _) = listener.accept().await.unwrap();
                    let mut framed = Framed::new(
                        crate::observer::CountedStream(socket),
                        LengthDelimitedCodec::new(),
                    );
                    assert!(framed.next().await.is_none());
                });
        } else {
            observe_roles(|from, until| assert!(from <= until), || "{}".to_owned());
        }
        let wait = |expected: &str| {
            for _ in 0..200 {
                let row = std::fs::read_to_string(root.join("io.json")).unwrap_or_default();
                if row.contains(expected) {
                    return row;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            panic!("no IO sample matching {}", expected);
        };
        if role == "fixed" {
            assert_eq!(epoch_ns(), 1);
            assert!(!wait(r#""role_epoch_ns":1"#).contains("observer_ready"));
            return;
        }
        assert!(wait(r#""observer_ready":true"#).contains(r#""observer_epoch_ns":0"#));
        assert_eq!(crate::observer::now_us(), 0);
        let path = root.join("epoch");
        std::fs::write(&path, "1").unwrap();
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(crate::observer::now_us(), 0);
        let epoch = crate::observer::monotonic_ns() + 1_000_000_000;
        std::fs::write(&path, epoch.to_string()).unwrap();
        let reply = wait(&format!(r#""observer_epoch_ns":{epoch}"#));
        assert_eq!(
            reply.contains(&format!(
                r#""role_epoch_ns":{epoch},"role_deadline_us":1600"#
            )),
            role == "primary"
        );
        std::fs::write(path, (epoch + 1).to_string()).unwrap();
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(epoch_ns(), epoch);
    }

    #[test]
    fn match_late_commit_and_reject_other_cuts() {
        let mut t = Trace::default();
        t.prepare(4, [1; 32], 100);
        t.prepare(4, [1; 32], 101);
        t.prepare(4, [2; 32], 200);
        t.prepare(5, [3; 32], 210);
        t.commit(5, [4; 32], 250);
        t.commit(4, [1; 32], 300);
        assert_eq!(t.decisions[&4], (Some(100), 300));
        assert_eq!(t.decisions[&5], (None, 250));
        assert!(t.proposals.is_empty());
    }

    #[test]
    fn observations_are_consumed_once() {
        sealed([5; 32], 100);
        assert_eq!(take_seal(&[6; 32]), None);
        assert_eq!(take_seal(&[5; 32]), Some(100));
        assert_eq!(take_seal(&[5; 32]), None);
        prepared(6, [3; 32], 200);
        committed(6, [3; 32], 300);
        assert_eq!(take_slot(6), (Some(200), Some(300)));
        assert_eq!(take_slot(6), (None, None));
    }
}
