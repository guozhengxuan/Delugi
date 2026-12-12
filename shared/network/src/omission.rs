//! Opt-in local benchmark at the logical message boundary, before transport.
//! A single process owns one validator. Count remote recipient copies once,
//! including repair traffic but excluding self-delivery, stream ACKs and retries.
use std::{
    env,
    fs::{self, OpenOptions},
    io::{BufWriter, Write},
    sync::{Mutex, OnceLock},
};

const DIR: &str = "DELUGI_LOCAL_OMISSION_DIR";
static RUN: OnceLock<Mutex<Run>> = OnceLock::new();

struct Plan {
    start_us: u64,
    end_us: u64,
    sender: usize,
    loss: bool,
    positions: Vec<u8>,
}

impl Plan {
    fn parse(text: &str) -> Result<Self, String> {
        let mut it = text.split_whitespace();
        if it.next() != Some("figure4-v1") {
            return Err("unknown logical loss schedule".into());
        }
        let mut number = || {
            it.next()
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or("invalid logical loss schedule")
        };
        let start_us = number()?;
        let end_us = number()?;
        let sender = number()? as usize;
        let mode = number()?;
        let mut positions = Vec::new();
        for v in it {
            positions.push(
                v.parse::<u8>()
                    .ok()
                    .filter(|&x| x < 100)
                    .ok_or("expected a message offset from 0 to 99")?,
            );
        }
        if start_us >= end_us || mode > 1 || positions.is_empty() {
            return Err("invalid logical loss bounds".into());
        }
        Ok(Self {
            start_us,
            end_us,
            sender,
            loss: mode == 1,
            positions,
        })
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
}

/// When unset the injector is absent, with no new files or RNG.
pub fn init(id: usize, loopback_only: bool) -> Result<(), String> {
    let Some(dir) = env::var_os(DIR) else {
        return Ok(());
    };
    if !loopback_only {
        return Err("logical omission is restricted to the localhost benchmark".into());
    }
    let dir = std::path::PathBuf::from(dir);
    let text = fs::read_to_string(dir.join("schedule.txt")).map_err(|e| e.to_string())?;
    let plan = Plan::parse(&text)?;
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dir.join(format!("replica-{id}.csv")))
        .map_err(|e| e.to_string())?;
    let mut log = BufWriter::with_capacity(65536, file);
    writeln!(log, "elapsed_us,sequence,peer,kind,bytes,omitted").map_err(|e| e.to_string())?;
    RUN.set(Mutex::new(Run {
        plan,
        id,
        epoch: None,
        next: 0,
        log,
    }))
    .map_err(|_| "omission profile already initialized".into())
}

/// The same monotonic origin must be used by the node's measurement and send paths.
pub fn arm(epoch_us: u64) {
    if let Some(run) = RUN.get() {
        let mut run = run.lock().unwrap();
        assert!(run.epoch.replace(epoch_us).is_none(), "loss clock rearmed");
    }
}

pub fn omit(now_us: u64, peer: usize, kind: &str, bytes: usize) -> bool {
    let Some(run) = RUN.get() else { return false };
    let mut run = run.lock().unwrap();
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

pub fn flush() -> Result<(), String> {
    if let Some(run) = RUN.get() {
        run.lock().unwrap().log.flush().map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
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
