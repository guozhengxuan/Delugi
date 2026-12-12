//! December 12 recovery rules. The deadlines only finish local outcomes.
//! An exclusion proof is a separate, forward-only delivery decision.
use super::*;
use serde::Serialize;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Check {
    Progress(u64), // the exact prefix h = q - 4
    MissingProposal(u64),
    HeaderOnly(u64),
    FullBody(u64),
    Equivocation(u64),
    Mute(u64, u64), // (round, pinned admission wave)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub enum Exclusion {
    Strict(Vec<Signed<Statement>>),
    Mixed {
        headers: [Signed<Header>; 2],
        statements: Vec<Signed<Statement>>,
    },
}

pub(super) struct Recovery {
    pub(super) schedule: OrderingSchedule,
    // First entry through r+1 and the exact wave admitting r+2 (including jumps).
    vote_entry: BTreeMap<u64, u64>,
    admission_wave: BTreeMap<u64, u64>,
    header_seen: BTreeMap<u64, u64>,
    header_ready: BTreeSet<u64>,
    progress_ready: BTreeSet<u64>,
    expired_prefixes: BTreeSet<u64>,
    deadlines: BTreeSet<(u64, Check)>,
    mute_deadlines: BTreeMap<u64, (u64, u64)>,
    proofs: BTreeMap<u64, Exclusion>,
    awaiting_anchor: BTreeSet<u64>,
}

impl Recovery {
    pub(super) fn new(schedule: OrderingSchedule) -> Self {
        Self {
            schedule,
            vote_entry: BTreeMap::new(),
            admission_wave: BTreeMap::new(),
            header_seen: BTreeMap::new(),
            header_ready: BTreeSet::new(),
            progress_ready: BTreeSet::new(),
            expired_prefixes: BTreeSet::new(),
            deadlines: BTreeSet::new(),
            mute_deadlines: BTreeMap::new(),
            proofs: BTreeMap::new(),
            awaiting_anchor: BTreeSet::new(),
        }
    }

    pub(super) fn promises(&self) -> bool {
        self.schedule != OrderingSchedule::RecoveryTimers
    }

    pub(super) fn progress_threshold(&mut self, q: u64) {
        if q >= 5 {
            self.progress_ready.insert(q - 4);
        }
    }

    pub(super) fn header(&mut self, round: u64, now: u64, current: u64) {
        self.header_seen.entry(round).or_insert(now);
        if current >= round + 2 {
            self.header_ready.insert(round);
        }
    }

    fn arm(&mut self, at: u64, check: Check, now: u64, outbox: &mut Vec<Effect>) {
        if self.deadlines.insert((at, check)) && at > now {
            outbox.push(Effect::Wake { at });
        }
    }

    pub(super) fn scan_from(&self, next: u64) -> u64 {
        self.awaiting_anchor.first().copied().unwrap_or(next)
    }

    pub(super) fn snapshot(&self) -> Value {
        json!({
            "mute_deadlines": self.mute_deadlines.iter().map(|(r,(at,q))|
                json!({"round":r,"deadline":at,"wave":q})).collect::<Vec<_>>(),
            "exclusions": self.proofs,
        })
    }
}

fn deadline(start: u64, delay: u64) -> Result<u64, String> {
    start
        .checked_add(delay)
        .ok_or_else(|| "recovery clock overflow".into())
}

impl Replica {
    /// Clock a is admission through r+2, independent of earlier closures.
    pub(super) fn recovery_entry(&mut self, entered: u64, wave: u64) -> Result<(), String> {
        let Some(state) = &mut self.recovery else {
            return Ok(());
        };
        if entered >= 2 {
            state.vote_entry.insert(entered - 1, self.now);
        }
        if entered >= 3 {
            let r = entered - 2;
            state.admission_wave.insert(r, wave);
            if state.header_seen.contains_key(&r) {
                state.header_ready.insert(r);
            }
            state.arm(
                deadline(self.now, 4 * self.bound)?,
                Check::MissingProposal(r),
                self.now,
                &mut self.outbox,
            );
            self.arm_main(r, 5)?;
        }
        Ok(())
    }

    pub(super) fn arm_recovery(&mut self, mute_ready: Vec<u64>) -> Result<(), String> {
        let state = self.recovery.as_mut().unwrap();
        let now = self.now;
        let d = self.bound;
        for r in mute_ready {
            let q = state.admission_wave[&r];
            let at = deadline(now, 2 * d)?;
            state.mute_deadlines.insert(r, (at, q));
            state.arm(at, Check::Mute(r, q), now, &mut self.outbox);
            self.main_arm_ready.remove(&r);
        }
        for h in std::mem::take(&mut state.progress_ready) {
            state.arm(deadline(now, d)?, Check::Progress(h), now, &mut self.outbox);
        }
        // If the header arrived before admission, use the original p. A past
        // deadline is checked in this step, after the positive fixed point.
        for r in std::mem::take(&mut state.header_ready) {
            if !self.open_outcomes.contains(&r) {
                continue;
            }
            let p = state.header_seen[&r];
            let e = state.vote_entry[&r];
            if self
                .headers
                .range((r, [0; 32])..=(r, [u8::MAX; 32]))
                .nth(1)
                .is_some()
            {
                state.arm(now, Check::Equivocation(r), now, &mut self.outbox);
            } else {
                state.arm(deadline(p, d)?, Check::HeaderOnly(r), now, &mut self.outbox);
                state.arm(
                    deadline(p, 2 * d)?.max(deadline(e, 3 * d)?),
                    Check::FullBody(r),
                    now,
                    &mut self.outbox,
                );
            }
        }
        Ok(())
    }

    pub(super) fn expire_recovery(&mut self) -> Result<(), String> {
        let Some(state) = &mut self.recovery else {
            return Ok(());
        };
        let mut due = Vec::new();
        while state
            .deadlines
            .first()
            .is_some_and(|(at, _)| *at <= self.now)
        {
            match state.deadlines.pop_first().unwrap().1 {
                Check::Progress(h) => {
                    state.expired_prefixes.insert(h);
                }
                check => due.push(check),
            }
        }
        // A prefix cannot fire until the whole horizon is eligible, even if
        // individual earlier slots are already admitted. Nested prefixes combine.
        let mut through = 0;
        while state
            .expired_prefixes
            .first()
            .is_some_and(|h| *h + 2 <= self.current)
        {
            through = state.expired_prefixes.pop_first().unwrap();
        }
        if self.open_outcomes.first().is_some_and(|&r| r <= through) {
            self.notice("progress_catchup_expiry", through);
            self.finish_prefix(through)?;
        }
        for check in due {
            let (r, reason) = match check {
                Check::MissingProposal(r) if !self.has_complete_proposal(r) => {
                    (r, "missing_proposal_expiry")
                }
                Check::HeaderOnly(r) if !self.has_complete_proposal(r) => {
                    (r, "missing_body_expiry")
                }
                Check::FullBody(r) if self.has_complete_proposal(r) => (r, "full_body_expiry"),
                Check::Equivocation(r) => (r, "equivocation_finish"),
                Check::Mute(r, q)
                    if !self.has_complete_proposal(r)
                        && !self.progress[&q].contains_key(&self.leader(r)) =>
                {
                    (r, "mute_expiry")
                }
                _ => continue,
            };
            if self.open_outcomes.contains(&r) {
                debug_assert!(self.current >= r + 2);
                self.notice(reason, r);
                self.finish(r)?;
            }
        }
        Ok(())
    }

    pub(super) fn finish_prefix(&mut self, h: u64) -> Result<(), String> {
        while let Some(&r) = self.open_outcomes.first().filter(|&&r| r <= h) {
            self.finish(r)?;
        }
        Ok(())
    }

    /// Evidence is authenticated at ingress. Closure tags share one signer
    /// index, with promises preferred even when a conflicting tag arrives last.
    fn exclusion(&self, r: u64) -> Option<Exclusion> {
        let state = self.recovery.as_ref()?;
        if !state.promises() || self.current < r + 2 {
            return None;
        }
        let mut counted = BTreeMap::new();
        if let Some(closures) = self.closed.get(&r) {
            for (&id, s) in closures {
                if s.body.kind == Kind::ClosedNoVote {
                    counted.insert(id, s);
                }
            }
        }
        if counted.len() >= self.quorum() {
            return Some(Exclusion::Strict(
                counted.into_values().take(self.quorum()).cloned().collect(),
            ));
        }
        if state.schedule != OrderingSchedule::Recovery {
            return None;
        }
        let mut headers = self
            .headers
            .range((r, [0; 32])..=(r, [u8::MAX; 32]))
            .map(|(_, h)| h);
        let (first, second) = (headers.next()?, headers.next()?);
        let leader = self.leader(r);
        counted.remove(&leader);
        // Digest order chooses the least signed digest from a conflicting
        // voter. Promises win. No additional promise is required.
        let mut m = 0;
        for (_, signed) in self.votes.range((r, [0; 32])..=(r, [u8::MAX; 32])) {
            let before = counted.len();
            for (&id, vote) in signed {
                if id != leader {
                    counted.entry(id).or_insert(vote);
                }
            }
            m = m.max(counted.len() - before);
        }
        // At most f-1 other signers can be faulty. Every digest must
        // therefore have at least f+1 correct non-supporters forever.
        let f = self.amplification() - 1;
        (counted.len() - m >= 2 * f).then(|| Exclusion::Mixed {
            headers: [first.clone(), second.clone()],
            statements: counted.into_values().cloned().collect(),
        })
    }

    pub fn exclusion_proof(&self, round: u64) -> Option<&Exclusion> {
        self.recovery.as_ref()?.proofs.get(&round)
    }

    pub(super) fn release_prefix(&mut self) {
        if let Some(state) = &mut self.recovery {
            while let Some(&r) = state.awaiting_anchor.first() {
                match self.statuses[&r] {
                    Status::Undecided => break,
                    Status::Skip => {
                        state.awaiting_anchor.remove(&r);
                    }
                    Status::Commit(_) => panic!("commit contradicts retained vote exclusion"),
                }
            }
        }
        loop {
            for d in scanner::release_with_committee(
                &self.committee,
                &self.statuses,
                &self.headers,
                &self.values,
                &mut self.cursor,
            ) {
                if let Some(trace) = &self.causal {
                    trace.mark("prefix_release", d.round, json!({"digest":d.digest}));
                }
                self.deliveries.push(d.clone());
                self.outbox.push(Effect::Deliver(d));
            }
            let r = self.cursor + 1;
            if self.statuses.get(&r) != Some(&Status::Undecided) {
                break;
            }
            let Some(proof) = self.exclusion(r) else {
                break;
            };
            let reason = match &proof {
                Exclusion::Strict(_) => "no_vote_skip",
                Exclusion::Mixed { .. } => "equivocation_exclusion",
            };
            let state = self.recovery.as_mut().unwrap();
            state.proofs.insert(r, proof);
            state.awaiting_anchor.insert(r);
            self.cursor = r;
            self.notice(reason, r);
        }
    }
}
