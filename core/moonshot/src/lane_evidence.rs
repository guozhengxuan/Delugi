//! Bind the batches actually expanded at an observer to its signed final receipt.
//! Replay verifies their signatures and availability proofs independently, then
//! applies the committed cuts in order using the same materialization code.
use crate::{
    dissemination::Dissemination,
    lane::{Header, Pool},
    lane_auth as auth,
    process::{file_sha256, MoonshotConfig},
    types::{hex_encode, sha256, Committee, NodeId},
};
use bincode::Options;
use serde_json::{json, Value};
use std::{
    fs::{self, OpenOptions},
    io::{BufWriter, Write},
    path::Path,
};

type Record = (Header, auth::Cert, Option<auth::Cert>);

fn counter(row: &Value, name: &str) -> Result<u64, String> {
    row[name]
        .as_u64()
        .ok_or_else(|| format!("invalid Moonshot lane counter {name}"))
}

impl Pool {
    pub(crate) fn save(&self, observer_dir: &Path) -> Result<Value, String> {
        // Borrow the payloads so simultaneous finalization doesn't clone each
        // replica's complete workload. The format is bincode Vec<Record>.
        let mut records = Vec::with_capacity(self.ordered.len());
        for tip in &self.ordered {
            records.push((
                self.bodies.get(tip).ok_or("missing applied lane header")?,
                self.weak
                    .get(tip)
                    .ok_or("missing applied lane availability proof")?,
                self.strong.get(tip),
            ));
        }
        let path = observer_dir.join("lanes.bin");
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| format!("create lanes.bin: {e}"))?;
        let mut writer = BufWriter::with_capacity(128 * 1024, file);
        bincode::serialize_into(&mut writer, &records).map_err(|e| e.to_string())?;
        writer.flush().map_err(|e| e.to_string())?;
        writer.get_ref().sync_all().map_err(|e| e.to_string())?;

        // Include the unfinished local tail. A null certificate time is a
        // censored observation, not a zero-duration certificate.
        let mut local: Vec<_> = self
            .created_us
            .iter()
            .filter(|(tip, _)| tip.origin == self.me)
            .collect();
        local.sort_unstable_by_key(|(tip, _)| tip.height);
        let mut batches = Vec::with_capacity(local.len());
        for (tip, created) in local {
            let header = self
                .bodies
                .get(tip)
                .ok_or("missing locally created lane header")?;
            batches.push(json!({
                "height": tip.height,
                "created_us": created,
                "certified_us": self.certified_us.get(tip),
                "requests": header.body.len(),
            }));
        }
        Ok(json!({
            "verification_workers": self.net.worker_count,
            "peak_queued": self.peak_queued,
            "lookahead_deferred": self.net.lookahead_deferred,
            "unresolved_lookahead": self.unresolved_lookahead(),
            "proof_repairs": self.net.proof_repairs,
            "limit_drops": self.limit_drops,
            "deferral_checks": self.deferral_checks,
            "deferral_verify_us": self.deferral_verify_us,
            "crypto": auth::metrics(), "cuts": self.cuts, "expanded": self.delivered.len(),
            "headers": self.headers, "votes": self.votes, "repairs": self.repairs,
            "evidence_sha256": file_sha256(&path)?, "batches": batches,
        }))
    }

    pub(crate) fn replay(
        cfg: &MoonshotConfig,
        committee: &Committee,
        me: NodeId,
        metrics: Option<&Value>,
    ) -> Result<Option<Self>, String> {
        if (cfg.dissemination == Dissemination::Simpleit) != metrics.is_some() {
            return Err("signed lane mode differs from Moonshot configuration".into());
        }
        let Some(metrics) = metrics else {
            return Ok(None);
        };
        let mut pool = Self::new(cfg, committee, me, None)?;
        pool.expected = Some((counter(metrics, "cuts")?, counter(metrics, "expanded")?));
        let node = cfg.nodes.get(me as usize).ok_or("invalid lane observer")?;
        let batches = metrics["batches"]
            .as_array()
            .ok_or("missing Moonshot lane batch timings")?;
        if counter(metrics, "headers")? != batches.len() as u64 {
            return Err("Moonshot lane header count differs from batch timings".into());
        }
        let mut previous = 0;
        for (idx, batch) in batches.iter().enumerate() {
            let created = counter(batch, "created_us")?;
            if counter(batch, "height")? != idx as u64 + 1
                || counter(batch, "requests")? == 0
                || created < previous
            {
                return Err("invalid Moonshot lane batch sequence".into());
            }
            match batch.get("certified_us") {
                Some(Value::Null) if idx + 1 == batches.len() => {}
                Some(time) if time.as_u64().is_some_and(|t| t >= created) => {
                    previous = counter(batch, "certified_us")?;
                }
                _ => return Err("invalid Moonshot lane certification clock".into()),
            }
        }
        counter(metrics, "repairs")?;
        let votes = counter(metrics, "votes")?;
        let crypto = &metrics["crypto"];
        let profile = cfg.lanes.as_ref().ok_or("missing Moonshot lane settings")?;
        if counter(metrics, "peak_queued")? > profile.queue_capacity as u64
            || counter(metrics, "limit_drops")? != 0
            || counter(metrics, "unresolved_lookahead")? != 0
        {
            return Err("lane capacity or unrepaired lookahead gap".into());
        }
        if let Some(expected) = profile.verification_workers {
            if counter(metrics, "verification_workers")? != expected as u64 {
                return Err("Moonshot lane verification worker count mismatch".into());
            }
        }
        if crypto["schema"] != "autobahn-threshold-v1"
            || crypto["signer"] != node.public_key
            || crypto["public_sha256"] != profile.public_sha256
        {
            return Err("invalid Moonshot lane threshold identity".into());
        }
        for phase in ["availability", "prepare"] {
            let row = &crypto["phases"][phase];
            counter(row, "sign")?;
            if counter(row, "verify_share")? < votes
                || counter(row, "verify_certificate")? < counter(row, "combine")?
            {
                return Err("inconsistent Moonshot lane threshold counts".into());
            }
        }

        let raw = fs::read(node.observer_dir.join("lanes.bin"))
            .map_err(|e| format!("read lanes.bin: {e}"))?;
        if metrics["evidence_sha256"] != hex_encode(&sha256(&raw)) {
            return Err("Moonshot lanes.bin SHA-256 mismatch".into());
        }
        let records: Vec<Record> = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(raw.len() as u64)
            .reject_trailing_bytes()
            .deserialize(&raw)
            .map_err(|e| format!("decode lanes.bin: {e}"))?;
        drop(raw);
        for (header, weak, strong) in records {
            pool.validate(&header)?;
            let tip = header.tip;
            let origin = *pool
                .c
                .public_keys_bytes
                .get(tip.origin as usize)
                .ok_or("invalid lane origin")?;
            if !auth::check(&weak, origin, tip.height, tip.id, false)
                || strong
                    .as_ref()
                    .is_some_and(|cert| !auth::check(cert, origin, tip.height, tip.id, true))
            {
                return Err("invalid archived Moonshot lane certificate".into());
            }
            if tip.origin == me {
                let idx = tip.height.checked_sub(1).ok_or("invalid lane height")?;
                let batch = batches
                    .get(idx as usize)
                    .ok_or("missing local lane timing")?;
                if counter(batch, "requests")? != header.body.len() as u64
                    || batch["certified_us"].is_u64() != strong.is_some()
                {
                    return Err("local lane timing differs from archived batch".into());
                }
            }
            if pool.bodies.insert(tip, header).is_some() {
                return Err("duplicate Moonshot lane evidence".into());
            }
            pool.weak.insert(tip, weak);
            if let Some(cert) = strong {
                pool.strong.insert(tip, cert);
            }
        }
        Ok(Some(pool))
    }

    pub(crate) fn finish(&self, blocks: u64) -> Result<(), String> {
        if self.cuts != blocks || self.expected != Some((blocks, self.delivered.len() as u64)) {
            return Err("signed Moonshot lane totals differ from replay".into());
        }
        let applied: std::collections::HashSet<_> = self.ordered.iter().copied().collect();
        if applied.len() != self.ordered.len()
            || applied.len() != self.bodies.len()
            || !self.bodies.keys().all(|tip| applied.contains(tip))
        {
            return Err("unconsumed Moonshot lane evidence".into());
        }
        Ok(())
    }
}
