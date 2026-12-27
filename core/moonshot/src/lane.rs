//! Experimental Simple-IT threshold lane eligibility and prefix cuts,
//! ordered by Commit Moonshot. No lane data are inferred from the schedule.
use crate::{
    consensus::CommittedBlockEvent,
    dissemination::{Dissemination, Layout},
    lane_auth as auth,
    process::{file_sha256, MoonshotConfig},
    types::{
        hex_decode_32, sha256, Block, Committee, Digest, NodeId, Sig64, ValidatorKeypair,
        WireMessage,
    },
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs,
    net::IpAddr,
    os::unix::fs::DirBuilderExt,
    path::Path,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaneConfig {
    /// Explicitly opt into one private overlay address per validator.
    #[serde(default, skip_serializing_if = "local_only")]
    pub(crate) remote: bool,
    pub(crate) batch_bytes: usize,
    #[serde(default = "default_queue_capacity")]
    pub(crate) queue_capacity: usize,
    pub(crate) delay_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) verification_workers: Option<usize>,
    pub(crate) public_sha256: String,
}

fn default_queue_capacity() -> usize {
    4096
}

fn local_only(remote: &bool) -> bool {
    !*remote
}

/// Trusted controller. The validators retain their independently generated
/// Ed25519 keys. Only their public committee is required to deal lane shares.
pub fn deal_for_committee(directory: &Path, path: &Path) -> Result<Vec<String>, String> {
    let meta = path.symlink_metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.len() > 8192 {
        return Err("expected a small regular Moonshot membership file".into());
    }
    let keys: Vec<String> = serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    if !(4..=31).contains(&keys.len()) || keys.len() % 3 != 1 {
        return Err("unsupported Moonshot lane committee size".into());
    }
    let members = keys
        .iter()
        .map(|s| hex_decode_32(s))
        .collect::<Result<Vec<_>, _>>()?;
    if members
        .iter()
        .zip(&keys)
        .any(|(m, s)| crate::types::hex_encode(m) != *s)
    {
        return Err("noncanonical Moonshot member key".into());
    }
    let committee = Committee::new(members)?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(directory)
        .map_err(|e| e.to_string())?;
    auth::generate(directory, &committee.public_keys_bytes)?;
    Ok(keys)
}

#[derive(Copy, Clone, Debug, Ord, PartialOrd, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub(crate) struct Tip {
    pub(crate) origin: NodeId,
    pub(crate) height: u64,
    pub(crate) id: Digest,
}
impl Tip {
    pub(crate) fn zero(origin: NodeId) -> Self {
        Self {
            origin,
            height: 0,
            id: [0; 32],
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Header {
    pub(crate) tip: Tip,
    pub(crate) parent: Digest,
    pub(crate) body: Vec<Vec<u8>>,
    pub(crate) signature: Sig64,
}

fn header_digest(
    run: Digest,
    origin: NodeId,
    height: u64,
    parent: Digest,
    body: &[Vec<u8>],
) -> Digest {
    sha256(
        &bincode::serialize(&(
            b"moonshot/simpleit-header/v1",
            run,
            origin,
            height,
            parent,
            body,
        ))
        .unwrap(),
    )
}

pub(crate) fn encode(cut: &[Tip]) -> Vec<Vec<u8>> {
    cut.iter().map(|t| bincode::serialize(t).unwrap()).collect()
}
fn decode(entries: &[Vec<u8>], n: usize) -> Result<Vec<Tip>, String> {
    if entries.len() != n {
        return Err("incomplete Moonshot lane cut".into());
    }
    entries
        .iter()
        .enumerate()
        .map(|(i, entry)| {
            if entry.len() != 44 {
                return Err("wrong encoded tip length".into());
            }
            let tip: Tip = bincode::deserialize(entry).map_err(|e| e.to_string())?;
            if tip.origin as usize != i || (tip.height == 0) != (tip.id == [0; 32]) {
                return Err("noncanonical Moonshot lane tip".into());
            }
            Ok(tip)
        })
        .collect()
}

pub(crate) fn validate_config(cfg: &MoonshotConfig) -> Result<(), String> {
    if cfg.dissemination != Dissemination::Simpleit {
        return if cfg.lanes.is_some() {
            Err("unused Moonshot lane settings".into())
        } else {
            Ok(())
        };
    }
    let profile = cfg.lanes.as_ref().ok_or("missing Moonshot lane settings")?;
    let n = cfg.nodes.len();
    let item = cfg.useful_bytes + 52;
    let mut seen = HashSet::new();
    for node in &cfg.nodes {
        let ip = node.address.ip();
        if profile.remote {
            if !matches!(ip, IpAddr::V4(addr) if addr.is_private())
                || node.address.port() == 0
                || !seen.insert(ip)
            {
                return Err(
                    "remote lanes require distinct private IPv4 addresses and nonzero ports".into(),
                );
            }
        } else if !ip.is_loopback() {
            return Err("local lanes require loopback addresses".into());
        }
    }
    if !(4..=31).contains(&n)
        || n % 3 != 1
        || cfg.active.len() != n
        || cfg.drain_us != 5_000_000
        || cfg.max_block_txs.is_some()
        || cfg.forward_interval_ms.is_some()
        || cfg.max_block_bytes.unwrap_or(1 << 20) < n * 52
        || !(item..=1_048_576).contains(&profile.batch_bytes)
        || !(1..=1_000_000).contains(&profile.queue_capacity)
        || profile.verification_workers.is_some_and(|n| n > 3)
        || profile.delay_ms > 1000
        || profile.batch_bytes / item * (item + 8) + 256 > cfg.max_wire_bytes
    {
        return Err("invalid Simple-IT lane configuration or wire budget".into());
    }
    hex_decode_32(&profile.public_sha256)?;
    Ok(())
}

pub(crate) fn initialize(cfg: &MoonshotConfig, signer: Option<NodeId>) -> Result<(), String> {
    let Some(profile) = &cfg.lanes else {
        return Ok(());
    };
    let node = cfg
        .nodes
        .get(signer.unwrap_or(0) as usize)
        .ok_or("missing signer")?;
    let dir = node.key_path.parent().ok_or("missing key directory")?;
    let public = dir.join("threshold-public.json");
    if file_sha256(&public)? != profile.public_sha256 {
        return Err("lane dealer public key hash mismatch".into());
    }
    let private = signer.map(|_| dir.join(format!("threshold-{}.json", node.public_key)));
    let members = cfg
        .nodes
        .iter()
        .map(|n| hex_decode_32(&n.public_key))
        .collect::<Result<Vec<_>, _>>()?;
    auth::initialize(&public, private.as_deref(), &members, signer)
}

pub(crate) struct Pool {
    pub(crate) c: Committee,
    pub(crate) me: NodeId,
    pub(crate) cfg: LaneConfig,
    kp: Option<ValidatorKeypair>,
    run: Digest,
    layout: Layout,
    pub(crate) queue: VecDeque<(u64, Vec<u8>)>,
    pub(crate) peak_queued: usize,
    pub(crate) latest: Vec<Tip>,
    pub(crate) bodies: HashMap<Tip, Header>,
    pub(crate) weak: HashMap<Tip, auth::Cert>,
    pub(crate) strong: HashMap<Tip, auth::Cert>,
    pub(crate) net: crate::lane_network::State,
    pub(crate) missing: HashSet<Tip>,
    pub(crate) headers: u64,
    pub(crate) limit_drops: u64,
    pub(crate) deferral_checks: u64,
    pub(crate) deferral_verify_us: u64,
    pub(crate) votes: u64,
    pub(crate) repairs: u64,
    pub(crate) certified_us: HashMap<Tip, u64>,
    pub(crate) created_us: HashMap<Tip, u64>,
    waiting: VecDeque<(Vec<Tip>, NodeId, WireMessage)>,
    pending: VecDeque<CommittedBlockEvent>,
    applied: Vec<Vec<Tip>>,
    next: Vec<u64>,
    pub(crate) ordered: Vec<Tip>,
    pub(crate) delivered: HashSet<Digest>,
    pub(crate) cuts: u64,
    pub(crate) expected: Option<(u64, u64)>,
}

impl Pool {
    pub(crate) fn new(
        cfg: &MoonshotConfig,
        c: &Committee,
        me: NodeId,
        kp: Option<ValidatorKeypair>,
    ) -> Result<Self, String> {
        let latest: Vec<_> = (0..c.n as NodeId).map(Tip::zero).collect();
        Ok(Self {
            c: c.clone(),
            me,
            kp,
            cfg: cfg.lanes.clone().ok_or("missing lane config")?,
            run: hex_decode_32(&cfg.run_id)?,
            layout: Layout::from_config(cfg)?.ok_or("missing lane layout")?,
            queue: VecDeque::new(),
            peak_queued: 0,
            applied: latest.iter().map(|t| vec![*t]).collect(),
            latest,
            bodies: HashMap::new(),
            weak: HashMap::new(),
            strong: HashMap::new(),
            net: Default::default(),
            missing: HashSet::new(),
            headers: 0,
            limit_drops: 0,
            deferral_checks: 0,
            deferral_verify_us: 0,
            votes: 0,
            repairs: 0,
            certified_us: HashMap::new(),
            created_us: HashMap::new(),
            waiting: VecDeque::new(),
            pending: VecDeque::new(),
            next: vec![0; c.n],
            ordered: Vec::new(),
            delivered: HashSet::new(),
            cuts: 0,
            expected: None,
        })
    }

    pub(crate) fn make_header(&self, parent: Tip, body: Vec<Vec<u8>>) -> Header {
        let height = parent.height + 1;
        let id = header_digest(self.run, self.me, height, parent.id, &body);
        let signature = self.kp.as_ref().expect("live signer").sign(&id);
        Header {
            tip: Tip {
                origin: self.me,
                height,
                id,
            },
            parent: parent.id,
            body,
            signature,
        }
    }

    pub(crate) fn validate(&self, h: &Header) -> Result<(), String> {
        let t = h.tip;
        if t.height == 0
            || t.id == [0; 32]
            || (t.height == 1) != (h.parent == [0; 32])
            || h.body.is_empty()
            || h.body.iter().map(Vec::len).sum::<usize>() > self.cfg.batch_bytes
            || header_digest(self.run, t.origin, t.height, h.parent, &h.body) != t.id
        {
            return Err("invalid lane header".into());
        }
        self.c.verify_sig(t.origin, &t.id, &h.signature)?;
        let mut last = None;
        for tx in &h.body {
            let seq = self
                .layout
                .validate(t.origin, tx)
                .ok_or("invalid lane request")?;
            if (last.is_none() && (seq < t.height - 1 || (t.height == 1 && seq != 0)))
                || last.is_some_and(|s| s + 1 != seq)
            {
                return Err("noncontiguous lane batch".into());
            }
            last = Some(seq);
        }
        Ok(())
    }

    pub(crate) fn full(&self) -> bool {
        self.queue.len() >= self.cfg.queue_capacity
    }

    fn conflicts(&self, cut: &[Tip]) -> bool {
        cut.iter().any(|t| {
            self.net
                .endorsed
                .get(&(t.origin, t.height))
                .is_some_and(|known| known != t)
                || self.applied[t.origin as usize]
                    .get(t.height as usize)
                    .is_some_and(|known| known != t)
        })
    }

    fn supported(&self, cut: &[Tip]) -> bool {
        // A share quorum alone does not bind the local voter's ancestry.
        // progress_lane signs only once and only after checking the complete
        // contiguous, weakly supported prefix. Keep that binding after GC.
        !self.conflicts(cut)
            && cut.iter().all(|t| {
                t.height == 0
                    || (self.weak.contains_key(t)
                        && self.net.endorsed.get(&(t.origin, t.height)) == Some(t))
            })
    }

    // Authenticate deferred proposals before buffering. Unsupported cuts,
    // including fetch responses, cannot trigger optimistic or ordinary votes.
    pub(crate) fn gate(
        &mut self,
        from: NodeId,
        msg: WireMessage,
        genesis: &Digest,
    ) -> Option<WireMessage> {
        let block = match &msg {
            WireMessage::Proposal(p) => p.block(),
            WireMessage::BlockData(b) => b,
            _ => return Some(msg),
        };
        let cut = decode(&block.transactions, self.c.n).ok()?;
        if self.conflicts(&cut) {
            return None;
        }
        if self.supported(&cut) {
            return Some(msg);
        }
        if self
            .waiting
            .iter()
            .any(|(_, peer, m)| *peer == from && *m == msg)
        {
            return None;
        }
        if self.waiting.len() >= 4 * self.c.n {
            self.limit_drops += 1;
            return None;
        }
        match &msg {
            WireMessage::Proposal(p) => {
                let start = std::time::Instant::now();
                let result = p.verify(&self.c, genesis);
                self.deferral_checks += 1;
                self.deferral_verify_us += start.elapsed().as_micros() as u64;
                result.ok()?;
            }
            _ => block.verify_well_formed(&self.c).ok()?,
        };
        for tip in &cut {
            self.schedule_repair(*tip);
        }
        self.waiting.push_back((cut, from, msg));
        None
    }

    pub(crate) fn ready(&mut self) -> Option<(NodeId, WireMessage)> {
        let mut queued = std::mem::take(&mut self.waiting);
        queued.retain(|(cut, _, _)| !self.conflicts(cut));
        self.waiting = queued;
        let pos = self
            .waiting
            .iter()
            .position(|(cut, _, _)| self.supported(cut))?;
        self.waiting.remove(pos).map(|(_, peer, msg)| (peer, msg))
    }

    pub(crate) fn expand(
        &mut self,
        events: Vec<CommittedBlockEvent>,
    ) -> Result<Vec<CommittedBlockEvent>, String> {
        self.pending.extend(events);
        let mut out = Vec::new();
        while let Some(mut ev) = self.pending.pop_front() {
            let Some(ids) = self.apply(&ev.block)? else {
                self.pending.push_front(ev);
                break;
            };
            ev.transaction_ids = ids;
            out.push(ev);
        }
        Ok(out)
    }

    // Resolve all prefixes before mutating any delivery state. Stale matching
    // prefixes are legal. A different digest at the same height is a fork.
    pub(crate) fn apply(&mut self, block: &Block) -> Result<Option<Vec<Digest>>, String> {
        let cut = decode(&block.transactions, self.c.n)?;
        let mut fresh = Vec::new();
        let mut next = self.next.clone();
        for mut tip in cut {
            let i = tip.origin as usize;
            if tip.height > 0 && block.proposer == self.me && !self.strong.contains_key(&tip) {
                return Err("leader selected an uncertified lane".into());
            }
            let base = fresh.len();
            while tip.height >= self.applied[i].len() as u64 {
                let Some(header) = self.bodies.get(&tip) else {
                    self.missing.insert(tip);
                    return Ok(None);
                };
                if !self.weak.contains_key(&tip) {
                    return Ok(None);
                }
                fresh.push(tip);
                tip = Tip {
                    origin: tip.origin,
                    height: tip.height - 1,
                    id: header.parent,
                };
            }
            if self.applied[i][tip.height as usize] != tip {
                return Err("conflicting committed lane".into());
            }
            fresh[base..].reverse();
            for added in &fresh[base..] {
                let h = &self.bodies[added];
                if self.layout.validate(added.origin, &h.body[0]) != Some(next[i]) {
                    return Err("lane skipped or repeated requests".into());
                }
                next[i] += h.body.len() as u64;
            }
        }
        let mut ids = Vec::new();
        for tip in fresh {
            for tx in &self.bodies[&tip].body {
                let id = sha256(tx);
                if !self.delivered.insert(id) {
                    return Err("duplicate materialized request".into());
                }
                ids.push(id);
            }
            self.applied[tip.origin as usize].push(tip);
            self.ordered.push(tip);
        }
        self.next = next;
        self.cuts += 1;
        Ok(Some(ids))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::hex_encode;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    fn members(n: NodeId) -> Vec<String> {
        (0..n)
            .map(|i| {
                let key = ValidatorKeypair::from_seed(i, [i as u8; 32]).unwrap();
                hex_encode(&key.public_bytes())
            })
            .collect()
    }

    #[test]
    fn private_lane_addresses_are_explicit_and_distinct() {
        let nodes: Vec<_> = members(31)
            .iter()
            .enumerate()
            .map(|(i, key)| {
                json!({
                    "id":i, "public_key":key, "address":format!("10.231.0.{}:9010", i+1),
                    "key_path":"", "ingress_path":"", "observer_dir":""
                })
            })
            .collect();
        let mut cfg: MoonshotConfig = serde_json::from_value(json!({
            "nodes":nodes, "active": (0..31).collect::<Vec<_>>(), "arm_path":"",
            "run_id":hex_encode(&[7;32]), "dissemination":"simpleit", "useful_bytes":25,
            "total_rate":50000, "duration_us":45000000, "drain_us":5000000,
            "lanes":{"batch_bytes":65536,"delay_ms":0,"public_sha256":hex_encode(&[8;32])}
        }))
        .unwrap();
        assert!(cfg.build_committee().is_err());
        cfg.lanes.as_mut().unwrap().remote = true;
        assert_eq!(cfg.build_committee().unwrap().quorum, 21);
        for bad in [
            "127.0.0.1:9010",
            "10.231.0.2:9999",
            "10.1.0.1:0",
            "0.0.0.0:123",
            "192.0.2.1:9010",
            "[::1]:9010",
        ] {
            cfg.nodes[0].address = bad.parse().unwrap();
            assert!(cfg.build_committee().is_err(), "accepted {bad}");
        }
    }

    #[test]
    fn remote_dealer_binds_existing_members_without_node_secrets() {
        let mut nonce = [0; 16];
        getrandom::getrandom(&mut nonce).unwrap();
        let dir = std::env::temp_dir().join(format!("lane-dealer-{}", hex_encode(&nonce)));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let input = dir.join("members.json");
        let out = dir.join("dealer");
        let keys = members(4);
        for invalid in [
            members(5),
            vec![keys[0].clone(); 4],
            vec!["bad".to_string(); 4],
        ] {
            fs::write(&input, serde_json::to_vec(&invalid).unwrap()).unwrap();
            assert!(deal_for_committee(&out, &input).is_err());
            assert!(!out.exists());
        }
        fs::write(&input, serde_json::to_vec(&keys).unwrap()).unwrap();
        assert_eq!(deal_for_committee(&out, &input).unwrap(), keys);
        assert!(deal_for_committee(&out, &input).is_err());
        assert_eq!(fs::read_dir(&out).unwrap().count(), keys.len() + 1);
        let public = file_sha256(&out.join("threshold-public.json")).unwrap();
        for key in keys {
            let share = out.join(format!("threshold-{key}.json"));
            assert_eq!(
                share.metadata().unwrap().permissions().mode() & 0o777,
                0o600
            );
            let record: serde_json::Value =
                serde_json::from_slice(&fs::read(share).unwrap()).unwrap();
            assert_eq!(record["signer"], key);
            assert_eq!(record["public_sha256"], public);
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cut_is_complete_canonical_and_budgeted_by_tips() {
        let mut tips: Vec<_> = (0..4).map(Tip::zero).collect();
        tips[2].height = 7;
        tips[2].id = [9; 32];
        let entries = encode(&tips);
        assert_eq!(entries.iter().map(|e| e.len() + 8).sum::<usize>(), 4 * 52);
        assert_eq!(decode(&entries, 4).unwrap(), tips);
        assert!(decode(&entries[..3], 4).is_err());
        let mut shuffled = entries.clone();
        shuffled.swap(1, 2);
        assert!(decode(&shuffled, 4).is_err());
        let mut garbage = entries.clone();
        garbage[0].push(0);
        assert!(decode(&garbage, 4).is_err());
        for (height, id) in [(0, [3; 32]), (1, [0; 32])] {
            tips[2] = Tip {
                origin: 2,
                height,
                id,
            };
            assert!(decode(&encode(&tips), 4).is_err());
        }
    }
}
