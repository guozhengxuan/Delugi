//! Opt-in benchmark at the logical message boundary, before transport.
//! A single process owns one validator. Count remote recipient copies once,
//! v1 includes repairs. v2 is called only for initial payload publication;
//! transport retries and all other messages bypass its selector. v3 uses
//! the same selector in a separate, finite, authenticated benchmark launch.
use std::{
    env,
    fs::{self, OpenOptions},
    io::{BufWriter, Write},
    sync::{Mutex, OnceLock},
};

const DIR: &str = "DELUGI_LOCAL_OMISSION_DIR";
const BENCH_DIR: &str = "DELUGI_BENCH_PUBLICATION_DIR";
static RUN: OnceLock<Mutex<Run>> = OnceLock::new();

struct Plan {
    start_us: u64,
    end_us: u64,
    sender: usize,
    loss: bool,
    positions: Vec<u8>,
    publication: Option<(usize, u64)>, // early peer, fixed hold in us
    benchmark_members: Option<usize>,
}

impl Plan {
    fn parse(text: &str) -> Result<Self, String> {
        Self::parse_for(text, None)
    }

    fn parse_for(text: &str, worker: Option<(usize, usize, bool)>) -> Result<Self, String> {
        if worker.is_some() {
            let mut lines = text.lines();
            if lines.next().map(|l| l.split_whitespace().count()) != Some(8)
                || lines.next().is_none()
                || lines.next().is_some()
                || !text
                    .split_whitespace()
                    .skip(1)
                    .all(|word| word.bytes().all(|b| b.is_ascii_digit()))
            {
                return Err("expected publication-v3 header and one line of offsets".into());
            }
        }
        let mut it = text.split_whitespace();
        let publication_mode = match (it.next(), worker) {
            (Some("figure4-v1"), None) => false,
            (Some("publication-v2"), None) | (Some("publication-v3"), Some(_)) => true,
            _ => return Err("logical loss schedule incompatible with launch mode".into()),
        };
        let mut number = || {
            it.next()
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or("invalid logical loss schedule")
        };
        let start_us = number()?;
        let end_us = number()?;
        let sender = number()? as usize;
        let mode = number()?;
        let publication = if publication_mode {
            let leader = number()? as usize;
            let delay = number()?;
            let n = if let Some((id, members, allow_delay)) = worker {
                if number()? != members as u64
                    || id >= members
                    || !((4..=31).contains(&members) && (members - 1) % 3 == 0 || members == 50)
                    || (!allow_delay && delay != 0)
                {
                    return Err(
                        "publication schedule incompatible with native committee or mode".into(),
                    );
                }
                members
            } else {
                20
            };
            if leader >= n
                || sender >= n
                || leader == sender
                || delay > 10_000_000
                || (delay != 0 && mode != 0)
            {
                return Err("invalid publication schedule".into());
            }
            Some((leader, delay))
        } else {
            None
        };
        let mut positions = Vec::new();
        for v in it {
            positions.push(
                v.parse::<u8>()
                    .ok()
                    .filter(|&x| x < 100)
                    .ok_or("expected a message offset from 0 to 99")?,
            );
        }
        if start_us >= end_us
            || mode > 1
            || positions.is_empty()
            || (worker.is_some() && (start_us == 0 || positions.len() > 100_000))
        {
            return Err("invalid logical loss bounds".into());
        }
        Ok(Self {
            start_us,
            end_us,
            sender,
            loss: mode == 1,
            positions,
            publication,
            benchmark_members: worker.map(|(_, n, _)| n),
        })
    }

    fn validate_window(&self, start: u64, end: u64) -> Result<(), String> {
        let delay = self.publication.map_or(0, |(_, delay)| delay);
        if start > self.start_us
            || end > 60_000_000
            || self
                .end_us
                .checked_add(delay)
                .map_or(true, |deadline| deadline >= end)
        {
            return Err(
                "publication window and hold must finish within the finite 60s load".into(),
            );
        }
        Ok(())
    }

    fn select(&self, id: usize, peer: usize, us: u64, seq: usize) -> Option<bool> {
        if peer == id || !(self.start_us..self.end_us).contains(&us) {
            return None;
        }
        Some(self.loss && id == self.sender && seq % 100 == self.positions[seq / 100] as usize)
    }
}

struct Run {
    plan: Plan,
    id: usize,
    epoch: Option<u64>,
    next: usize,
    log: BufWriter<fs::File>,
    target: Option<String>,
    releases: Option<BufWriter<fs::File>>,
    window_validated: bool,
    invalid: bool,
}

/// When unset the injector is absent, with no new files or RNG.
pub fn init(id: usize, loopback_only: bool) -> Result<(), String> {
    let Some(dir) = env::var_os(DIR) else {
        return Ok(());
    };
    if !loopback_only || benchmark_requested() {
        return Err("logical omission is restricted to the localhost benchmark".into());
    }
    let dir = std::path::PathBuf::from(dir);
    let text = fs::read_to_string(dir.join("schedule.txt")).map_err(|e| e.to_string())?;
    let plan = Plan::parse(&text)?;
    open_ledgers(&dir, id, plan)
}

pub fn benchmark_requested() -> bool {
    env::var_os(BENCH_DIR).is_some()
}

/// Called by a benchmark entry point after native configuration and identity
/// checks. The authenticated launcher supplies one private directory per worker.
/// The schedule cannot select a different worker, legacy mode or committee.
pub fn init_benchmark(id: usize, members: usize, allow_delay: bool) -> Result<(), String> {
    let Some(dir) = env::var_os(BENCH_DIR) else {
        return Ok(());
    };
    let dir = std::path::PathBuf::from(dir);
    let schedule = dir.join("schedule.txt");
    if env::var_os(DIR).is_some()
        || !dir.is_absolute()
        || dir.is_symlink()
        || fs::read_dir(&dir).map_err(|e| e.to_string())?.count() != 1
    {
        return Err("expected a fresh absolute benchmark directory with only schedule.txt".into());
    }
    let meta = fs::symlink_metadata(&schedule).map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.len() > 1_048_576 {
        return Err("expected a regular, bounded publication schedule".into());
    }
    let text = fs::read_to_string(schedule).map_err(|e| e.to_string())?;
    let plan = Plan::parse_for(&text, Some((id, members, allow_delay)))?;
    open_ledgers(&dir, id, plan)
}

fn open_ledgers(dir: &std::path::Path, id: usize, plan: Plan) -> Result<(), String> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dir.join(format!("replica-{id}.csv")))
        .map_err(|e| e.to_string())?;
    let mut log = BufWriter::with_capacity(65536, file);
    let releases = if plan.publication.is_some() {
        writeln!(
            log,
            "elapsed_us,sequence,peer,kind,bytes,omitted,key,txs,delay_us,target"
        )
        .map_err(|e| e.to_string())?;
        log.flush().map_err(|e| e.to_string())?;
        let mut releases = BufWriter::new(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(dir.join(format!("release-{id}.csv")))
                .map_err(|e| e.to_string())?,
        );
        writeln!(releases, "elapsed_us,peer,key").map_err(|e| e.to_string())?;
        releases.flush().map_err(|e| e.to_string())?;
        Some(releases)
    } else {
        writeln!(log, "elapsed_us,sequence,peer,kind,bytes,omitted").map_err(|e| e.to_string())?;
        None
    };
    let window_validated = plan.benchmark_members.is_none();
    RUN.set(Mutex::new(Run {
        plan,
        id,
        epoch: None,
        next: 0,
        log,
        target: None,
        releases,
        window_validated,
        invalid: false,
    }))
    .map_err(|_| "omission profile already initialized".into())
}

pub fn benchmark_enabled() -> bool {
    RUN.get()
        .is_some_and(|run| run.lock().unwrap().plan.benchmark_members.is_some())
}

/// Bounds in microseconds relative to the load epoch, including warmup.
pub fn validate_window(start_us: u64, end_us: u64) -> Result<(), String> {
    if let Some(run) = RUN.get() {
        let mut run = run.lock().unwrap();
        if run.plan.benchmark_members.is_some() {
            run.plan.validate_window(start_us, end_us)?;
            run.window_validated = true;
        }
    }
    Ok(())
}

/// The same monotonic origin must be used by the node's measurement and send paths.
pub fn arm(epoch_us: u64) {
    if let Some(run) = RUN.get() {
        let mut run = run.lock().unwrap();
        assert!(run.window_validated, "unvalidated publication window");
        assert!(run.epoch.replace(epoch_us).is_none(), "loss clock rearmed");
    }
}

pub fn omit(now_us: u64, peer: usize, kind: &str, bytes: usize) -> bool {
    let Some(run) = RUN.get() else { return false };
    let mut run = run.lock().unwrap();
    if run.plan.publication.is_some() {
        return false;
    }
    let Some(us) = run.epoch.and_then(|e| now_us.checked_sub(e)) else {
        return false;
    };
    let seq = run.next;
    let Some(drop) = run.plan.select(run.id, peer, us, seq) else {
        return false;
    };
    run.next += 1;
    writeln!(
        run.log,
        "{us},{seq},{peer},{kind},{bytes},{}",
        u8::from(drop)
    )
    .expect("local omission log failed");
    drop
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Pass,
    Drop,
    Delay(u64),
}

pub fn publications_enabled() -> bool {
    RUN.get()
        .is_some_and(|run| run.lock().unwrap().plan.publication.is_some())
}

/// Call once per outbound remote recipient of an original native publication.
/// Pass one timestamp for the whole fan-out so it cannot straddle a boundary.
pub fn publication(
    now_us: u64,
    peer: usize,
    kind: &str,
    key: &str,
    bytes: usize,
    txs: usize,
) -> Action {
    let Some(run) = RUN.get() else {
        return Action::Pass;
    };
    let mut run = run.lock().unwrap();
    let Some((leader, delay)) = run.plan.publication else {
        return Action::Pass;
    };
    let Some(us) = run.epoch.and_then(|e| now_us.checked_sub(e)) else {
        return Action::Pass;
    };
    let seq = run.next;
    if let Some(members) = run.plan.benchmark_members {
        if (run.plan.start_us..run.plan.end_us).contains(&us)
            && peer != run.id
            && (peer >= members || seq / 100 >= run.plan.positions.len() || txs == 0 || bytes == 0)
        {
            // Never index a short schedule, wrap it, or turn it into a valid trial.
            run.invalid = true;
            return Action::Pass;
        }
    }
    let Some(drop) = run.plan.select(run.id, peer, us, seq) else {
        return Action::Pass;
    };
    assert!(matches!(kind, "BATCH" | "QS_BATCH" | "OWN_BLOCK"));
    let target =
        run.id == run.plan.sender && run.target.get_or_insert_with(|| key.to_owned()) == key;
    let hold = if target && peer != leader { delay } else { 0 };
    run.next += 1;
    writeln!(
        run.log,
        "{us},{seq},{peer},{kind},{bytes},{},{key},{txs},{hold},{}",
        u8::from(drop),
        u8::from(target)
    )
    .expect("publication ledger write failed");
    // Mysticeti is stopped by the observer. Its logger must survive process termination.
    if kind == "OWN_BLOCK" {
        run.log.flush().expect("publication ledger flush failed");
    }
    if drop {
        Action::Drop
    } else if hold > 0 {
        Action::Delay(hold)
    } else {
        Action::Pass
    }
}

/// A delayed copy is credited only after transport acceptance.
pub fn released(now_us: u64, peer: usize, key: &str) {
    let mut run = RUN.get().unwrap().lock().unwrap();
    let us = now_us.checked_sub(run.epoch.unwrap()).unwrap();
    writeln!(run.releases.as_mut().unwrap(), "{us},{peer},{key}")
        .expect("release ledger write failed");
}

pub fn flush() -> Result<(), String> {
    if let Some(run) = RUN.get() {
        let mut run = run.lock().unwrap();
        if let Some(releases) = &mut run.releases {
            releases.flush().map_err(|e| e.to_string())?;
        }
        run.log.flush().map_err(|e| e.to_string())?;
        if run.invalid {
            return Err("publication ledger invalid or offsets exhausted".into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn publication_v3_rejects_wrong_domain_and_bounds() {
        let raw = "publication-v3 1000000 3000000 0 0 1 500000 31\n10 25\n";
        assert!(Plan::parse(raw).is_err());
        let parse = |s: &str| Plan::parse_for(s, Some((1, 31, true)));
        let plan = parse(raw).unwrap();
        assert!(plan.validate_window(0, 3_500_000).is_err());
        assert!(plan.validate_window(0, 3_500_001).is_ok());
        assert!(plan.validate_window(0, 60_000_001).is_err());
        assert!(Plan::parse_for(raw, Some((31, 31, true))).is_err());
        assert!(Plan::parse_for(raw, Some((2, 50, true))).is_err());
        assert!(Plan::parse_for(raw, Some((0, 31, false))).is_err());
        for n in [4, 7, 10, 13, 16, 19, 22, 25, 28, 31, 50] {
            let s = format!("publication-v3 1 2 0 1 {} 0 {n}\n0\n", n - 1);
            assert!(Plan::parse_for(&s, Some((n - 1, n, false))).is_ok());
        }
        for bad in [
            "publication-v2 1 2 0 1 1 0\n1",
            "publication-v3 0 2 0 1 1 0 31\n1",
            "publication-v3 1 2 0 1 1 0 31 0\n1",
            "publication-v3 1 2 0 1 1 0 31\n1\n1",
            "publication-v3 1 2 0 1 1 0 31\n100",
            "publication-v3 1 2 0 1 1 1 31\n1",
            "publication-v3 1 2 0 0 1 10000001 31\n1",
            "publication-v3 1 2 31 0 1 1000 31\n1",
            "publication-v3 1 2 0 0 31 1000 31\n1",
            "publication-v3 1 2 1 0 1 1000 31\n1",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn sender_wide_schedule_across_recipients() {
        let p = Plan::parse("figure4-v1 10 20 0 1 10 75").unwrap();
        assert_eq!(p.select(0, 1, 9, 10), None);
        assert_eq!(p.select(0, 0, 10, 10), None);
        assert_eq!(p.select(0, 1, 10, 10), Some(true));
        assert_eq!(p.select(0, 1, 20, 10), None);
        assert_eq!(p.select(2, 1, 11, 10), Some(false));
        let chosen: Vec<_> = (0..200)
            .filter(|&i| p.select(0, 1 + i % 19, 19, i) == Some(true))
            .collect();
        assert_eq!(chosen, vec![10, 175]);
        let disabled = Plan::parse("figure4-v1 10 20 0 0 10").unwrap();
        assert_eq!(disabled.select(0, 2, 19, 10), Some(false));
        for invalid in [
            "",
            "figure4-v1 0 0 0 0 1",
            "figure4-v1 1 3 0 1 100",
            "figure4-v1 1 3 0 1",
        ] {
            assert!(Plan::parse(invalid).is_err());
        }
    }
}
