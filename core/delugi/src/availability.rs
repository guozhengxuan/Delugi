//! Signed cumulative observations and the immutable availability predicate.
//!
//! Bases are authenticated by earlier directly certified ordering descriptors.
//! Validation uses only supplied evidence; it never consults a mutable frontier.
//! Observations are signed once on round entry. Leaders join them to a certified base.

use crate::batch::BatchStore;
pub use crate::batch::ForkProof;
use crate::history::{Entries, Entry};
use crate::mmr::{self, Checkpoint, Config as MmrConfig, PrefixProof};
#[cfg(test)]
use crate::wire::Digest;
use crate::wire::{self, Committee, Context, Header, Id, Kind, Signed, SigningDomain, Statement};
use ed25519_dalek::Keypair;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NamedBase {
    pub round: u64,
    pub identity: u64,
    pub frontier: Vec<Checkpoint>,
    pub authentication: Vec<u8>,
}

/// Public genesis needs no external certificate. Its name binds the full base.
pub fn genesis_binding(config: &MmrConfig, round: u64, n: usize) -> NamedBase {
    let frontier: Vec<_> = (0..n).map(|id| mmr::genesis(config, id as Id)).collect();
    NamedBase {
        round,
        identity: 0,
        frontier,
        authentication: Vec::new(),
    }
}

/// A bounded, nonrecursive certificate for the target frontier of an earlier
/// ordering proposal. Short CER signatures certify the unsigned header digest.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BaseCertificate {
    pub header: Signed<Header>,
    pub value: Vec<u8>,
    pub cers: Vec<Signed<Statement>>,
}

/// A round-entry observation. All checkpoints refer to complete prefixes
/// held from genesis. No base, proof, or request is part of the signed vector.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Observation {
    pub context: Context,
    pub round: u64,
    pub coordinates: Vec<Checkpoint>,
}

impl SigningDomain for Observation {
    const DOMAIN: &'static str = "dissemination-observation-v2";
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Descriptor {
    pub base: u64,
    pub frontier: Vec<Checkpoint>,
    pub targets: Vec<Checkpoint>,
    pub freezes: Vec<bool>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Witness {
    pub signer: Id,
    pub proof: PrefixProof,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PrefixAvailability {
    /// Empty at equality. For an advancing coordinate this links F[k] to T[k].
    pub base_to_target: PrefixProof,
    pub witnesses: Vec<Witness>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AvailabilityProof {
    pub authentication: Vec<u8>,
    pub pool: Vec<Signed<Observation>>,
    pub coordinates: Vec<Option<PrefixAvailability>>,
    pub forks: Vec<ForkProof>,
}

impl AvailabilityProof {
    pub fn witness_ids(&self, k: usize) -> Option<Vec<Id>> {
        Some(
            self.coordinates
                .get(k)?
                .as_ref()?
                .witnesses
                .iter()
                .map(|w| w.signer)
                .collect(),
        )
    }
}

/// Constructor metrics distinguish indexed checkpoints, provable advances, and
/// valid descriptors with no advance. The workload ledger tracks pending requests.
#[derive(Clone, Debug, Default, Serialize)]
pub struct ConstructionMetrics {
    pub completed_constructions: u64,
    /// Positive bases that lacked enough constructible chains at the fixed quorum.
    pub rejected_bases: u64,
    /// Inputs built on an earlier base after at least one such rejection.
    pub base_fallbacks: u64,
    /// Of those fallbacks, inputs that needed genesis.
    pub genesis_fallbacks: u64,
    pub observations: u64,
    pub idle_coordinates: u64,
    pub unproven_coordinates: u64,
    pub fork_excluded_coordinates: u64,
    pub advanced_coordinates: u64,
    pub empty_coordinates: u64,
    pub indexed_candidates: u64,
    pub examined_candidates: u64,
    pub base_proof_unavailable: u64,
    /// Historical count of rejections by the former leader-custody check.
    pub source_suffix_unavailable: u64,
    pub target_proof_unavailable: u64,
    pub source_threshold_unmet: u64,
    pub empty_with_local_candidates: u64,
    pub empty_with_observed_advance: u64,
    pub wholly_empty_inputs: u64,
    pub wholly_empty_with_local_candidates: u64,
    pub wholly_empty_with_observed_advance: u64,
}

/// Optional observations from the real selection loop. Heights identify a prefix
/// in the non-equivocating benchmark workload. They are not fork identifiers.
#[derive(Default)]
pub struct ConstructionTrace {
    pub local_heights: Vec<u64>,
    pub target_heights: Vec<u64>,
    pub selected_checkpoints: Vec<Checkpoint>,
    pub candidates: Vec<CandidateTrace>,
}

#[derive(Serialize)]
pub struct CandidateTrace {
    producer: Id,
    height: u64,
    checkpoint: Checkpoint,
    base_proof: bool,
    usable_signers: Vec<Id>,
}

impl ConstructionMetrics {
    pub fn add(&mut self, other: &Self) {
        self.completed_constructions += other.completed_constructions;
        self.rejected_bases += other.rejected_bases;
        self.base_fallbacks += other.base_fallbacks;
        self.genesis_fallbacks += other.genesis_fallbacks;
        self.observations += other.observations;
        self.idle_coordinates += other.idle_coordinates;
        self.unproven_coordinates += other.unproven_coordinates;
        self.fork_excluded_coordinates += other.fork_excluded_coordinates;
        self.advanced_coordinates += other.advanced_coordinates;
        self.empty_coordinates += other.empty_coordinates;
        self.indexed_candidates += other.indexed_candidates;
        self.examined_candidates += other.examined_candidates;
        self.base_proof_unavailable += other.base_proof_unavailable;
        self.source_suffix_unavailable += other.source_suffix_unavailable;
        self.target_proof_unavailable += other.target_proof_unavailable;
        self.source_threshold_unmet += other.source_threshold_unmet;
        self.empty_with_local_candidates += other.empty_with_local_candidates;
        self.empty_with_observed_advance += other.empty_with_observed_advance;
        self.wholly_empty_inputs += other.wholly_empty_inputs;
        self.wholly_empty_with_local_candidates += other.wholly_empty_with_local_candidates;
        self.wholly_empty_with_observed_advance += other.wholly_empty_with_observed_advance;
    }
}

/// Conservative canonical upper bound for any u64-height PrefixProof. A basic
/// proof has at most 64 peaks and 128 dyadic-cover roots. Crossing adds two
/// such proofs, a completed root, and at most 64 top peaks. This does not cap
/// checkpoint heights beyond their u64 representation.
pub const MAX_PREFIX_PROOF_BYTES: usize =
    4 + 2 * (4 + 8 + 64 * 36 + 8 + 128 * 32) + 32 + 8 + 64 * 36;

/// A clone contains only immutable public validation inputs. In particular, Q
/// neither observes a local cache nor asks a network service for source bytes.
#[derive(Clone, Debug)]
pub struct AvailabilityConfig {
    pub committee: Committee,
    pub mmr: MmrConfig,
    observation_budget: usize,
    base_certificate_budget: usize,
    /// Experimental constructor filter. Only advancing targets require exact endpoints.
    #[cfg(test)]
    horizontal_exact: bool,
}

impl AvailabilityConfig {
    pub fn new(committee: Committee, chunk_capacity: u64) -> Result<Self, String> {
        if committee
            .recovery_binding()
            .is_some_and(|(_, _, chunk)| chunk != chunk_capacity)
        {
            return Err("recovery committee and MMR chunk capacity differ".into());
        }
        let mmr = MmrConfig {
            context: committee.context.clone(),
            chunk_capacity,
        };
        mmr.validate()?;
        let (observation_budget, base_certificate_budget) = compatible_budgets(&committee, &mmr)?;
        Ok(Self {
            committee,
            mmr,
            observation_budget,
            base_certificate_budget,
            #[cfg(test)]
            horizontal_exact: false,
        })
    }

    /// Maximum complete signed OBS accepted by this configuration. The reserve
    /// admits all n observations and all per-chain proofs in one complete input.
    pub fn observation_budget(&self) -> usize {
        self.observation_budget
    }

    pub fn verify_named_base(&self, base: &NamedBase) -> Result<(), String> {
        wire::encoded_size(base)?;
        self.verify_base(
            base.round,
            base.identity,
            &base.frontier,
            &base.authentication,
        )
    }

    fn verify_frontier(&self, frontier: &[Checkpoint]) -> Result<(), String> {
        if frontier.len() != self.committee.keys.len() {
            return Err("frontier must have exactly one checkpoint per producer".into());
        }
        for (k, checkpoint) in frontier.iter().enumerate() {
            if checkpoint.producer != k as Id {
                return Err("frontier producer index mismatch".into());
            }
            mmr::validate_checkpoint(&self.mmr, checkpoint)?;
        }
        Ok(())
    }

    pub fn verify_base(
        &self,
        r: u64,
        b: u64,
        frontier: &[Checkpoint],
        eta: &[u8],
    ) -> Result<(), String> {
        wire::encoded_size(&(r, b, frontier, eta))?;
        if r == 0 || r > wire::MAX_ROUND || b >= r {
            return Err("base must be an earlier round of a supported round".into());
        }
        self.verify_frontier(frontier)?;
        let n = self.committee.keys.len();
        let f = (n - 1) / 3;
        if b == 0 {
            let genesis = genesis_binding(&self.mmr, r, n);
            return if frontier == genesis.frontier && eta.is_empty() {
                Ok(())
            } else {
                Err("genesis requires the public frontier and empty evidence".into())
            };
        }
        if f == 0 {
            return Err("zero-fault configuration requires a genesis base".into());
        }
        if eta.len() > self.base_certificate_budget {
            return Err("base certificate exceeds its compatible component budget".into());
        }
        let cert: BaseCertificate = wire::decode(eta)?;
        self.committee.verify_header(&cert.header)?;
        if cert.header.body.round != b || cert.header.body.value_hash != wire::hash(&cert.value) {
            return Err("base certificate header round or value binding mismatch".into());
        }
        let descriptor = self.decode_descriptor(&cert.value)?;
        if descriptor.base >= b || descriptor.targets != frontier {
            return Err(
                "base certificate descriptor is malformed or targets another frontier".into(),
            );
        }
        if cert.cers.len() != n - f {
            return Err("base certificate requires exactly n-f CER signatures".into());
        }
        let digest = wire::proposal_digest(&cert.header.body);
        let mut signers = BTreeSet::new();
        for cer in &cert.cers {
            self.committee.verify_statement(cer)?;
            if cer.body.kind != Kind::Cer
                || cer.body.round != b
                || cer.body.digest != Some(digest)
                || !signers.insert(cer.signer)
            {
                return Err("base certificate has a mismatched or duplicate CER".into());
            }
        }
        Ok(())
    }

    pub fn verify_observation(
        &self,
        round: u64,
        observation: &Signed<Observation>,
    ) -> Result<(), String> {
        if wire::encoded_size(observation)? > self.observation_budget as u64 {
            return Err("observation exceeds component budget".into());
        }
        if round == 0
            || round > wire::MAX_ROUND
            || observation.body.round != round
            || observation.body.context != self.committee.context
        {
            return Err("observation round or context mismatch".into());
        }
        self.verify_frontier(&observation.body.coordinates)?;
        self.committee.verify_signature(observation)
    }

    pub fn observe(
        &self,
        round: u64,
        id: Id,
        key: &Keypair,
        store: &mut BatchStore,
    ) -> Result<Signed<Observation>, String> {
        if self.committee.keys.get(id as usize).map(|k| k.as_bytes()) != Some(key.public.as_bytes())
            || round == 0
            || round > wire::MAX_ROUND
        {
            return Err("incorrect observation signer or round".into());
        }
        store.check_storage_health()?;
        let coordinates = store.observation_frontier().to_vec();
        self.verify_frontier(&coordinates)?;
        for tip in &coordinates {
            store.register_custody(&mmr::genesis(&self.mmr, tip.producer), tip)?;
        }
        let body = Observation {
            context: self.committee.context.clone(),
            round,
            coordinates,
        };
        Ok(wire::sign(key, id, body))
    }

    pub fn decode_descriptor(&self, bytes: &[u8]) -> Result<Descriptor, String> {
        let x: Descriptor = wire::decode(bytes)?;
        self.verify_frontier(&x.frontier)?;
        self.verify_frontier(&x.targets)?;
        if x.freezes.len() != self.committee.keys.len() {
            return Err("expected one freeze flag per producer".into());
        }
        Ok(x)
    }

    pub fn q(&self, r: u64, x: &[u8], pi: &[u8]) -> bool {
        self.verify_encoded(r, x, pi).is_ok()
    }

    pub fn verify_encoded(&self, r: u64, x: &[u8], pi: &[u8]) -> Result<(), String> {
        self.committee.validate_input_size(x, pi)?;
        let x = self.decode_descriptor(x)?;
        let pi: AvailabilityProof = self.committee.decode(pi)?;
        self.verify_availability(r, &x, &pi)
    }

    fn checked_pool<'a>(
        &self,
        r: u64,
        pool: &'a [Signed<Observation>],
    ) -> Result<BTreeMap<Id, &'a Observation>, String> {
        let n = self.committee.keys.len();
        if !(n - (n - 1) / 3..=n).contains(&pool.len()) {
            return Err("observation count outside n-f..n".into());
        }
        let mut signers = BTreeMap::new();
        for observation in pool {
            self.verify_observation(r, observation)?;
            if signers
                .insert(observation.signer, &observation.body)
                .is_some()
            {
                return Err("duplicate observation signer".into());
            }
        }
        Ok(signers)
    }

    pub fn verify_availability(
        &self,
        r: u64,
        x: &Descriptor,
        pi: &AvailabilityProof,
    ) -> Result<(), String> {
        let n = self.committee.keys.len();
        let f = (n - 1) / 3;
        let xb = self.committee.encoded_size(x)? as usize;
        let pb = self.committee.encoded_size(pi)? as usize;
        self.committee.validate_input_lengths(xb, pb)?;
        self.verify_base(r, x.base, &x.frontier, &pi.authentication)?;
        self.verify_frontier(&x.targets)?;
        if x.freezes.len() != n || pi.coordinates.len() != n || pi.forks.len() > n {
            return Err("availability coordinate count mismatch".into());
        }
        let pool = self.checked_pool(r, &pi.pool)?;
        let mut excluded = BTreeSet::new();
        for fork in &pi.forks {
            let k = fork.verify(&self.committee)?;
            if !x.freezes[k as usize] || !excluded.insert(k) {
                return Err("unused or duplicate fork proof".into());
            }
        }
        let mut proven = 0;
        for k in 0..n {
            let base = &x.frontier[k];
            let target = &x.targets[k];
            if x.freezes[k] != excluded.contains(&(k as Id)) {
                return Err("freeze flag without fork evidence".into());
            }
            let Some(w) = &pi.coordinates[k] else {
                if target != base {
                    return Err("coordinate without a prefix witness must stay at base".into());
                }
                proven += usize::from(x.freezes[k]);
                continue;
            };
            if x.freezes[k] || w.witnesses.len() != f + 1 {
                return Err("incorrect witness count or frozen coordinate".into());
            }
            mmr::verify_prefix(&self.mmr, base, target, &w.base_to_target)?;
            let mut signers = BTreeSet::new();
            for witness in &w.witnesses {
                if !signers.insert(witness.signer) {
                    return Err("duplicate witness signer".into());
                }
                let tip = &pool
                    .get(&witness.signer)
                    .ok_or("unresolved witness signer")?
                    .coordinates[k];
                // Only an idle coordinate may link a shorter observation towards the base.
                if target == base && tip.height < base.height {
                    mmr::verify_prefix(&self.mmr, tip, base, &witness.proof)?;
                } else {
                    mmr::verify_prefix(&self.mmr, target, tip, &witness.proof)?;
                }
            }
            proven += 1;
        }
        if proven < n - f {
            return Err("fewer than n-f proven chains".into());
        }
        Ok(())
    }

    /// Evaluate the leader's chosen base without changing it. A quorum can
    /// still be insufficient while delayed records or observations arrive.
    pub fn try_construct(
        &self,
        base: &NamedBase,
        pool: &[Signed<Observation>],
        store: &BatchStore,
        mut trace: Option<&mut ConstructionTrace>,
    ) -> Result<Option<(Vec<u8>, Vec<u8>, ConstructionMetrics)>, String> {
        let _cost = crate::meter::measure(crate::meter::Operation::AvailabilityConstruct);
        let n = self.committee.keys.len();
        let quorum = n - (n - 1) / 3;
        self.verify_named_base(base)?;
        if pool.len() < quorum {
            return Ok(None);
        }
        self.checked_pool(base.round, pool)?;
        let mut metrics = ConstructionMetrics {
            observations: pool.len() as u64,
            ..Default::default()
        };
        let mut targets = Vec::with_capacity(n);
        let mut coordinates = Vec::with_capacity(n);
        let mut freezes = Vec::with_capacity(n);
        let mut forks = Vec::new();
        for (k, a) in base.frontier.iter().enumerate() {
            let fork = store.fork_proof(k as Id);
            let (target, witness) = if let Some(proof) = fork {
                forks.push(proof.clone());
                metrics.fork_excluded_coordinates += 1;
                if let Some(t) = trace.as_deref_mut() {
                    t.local_heights.push(store.observation_frontier()[k].height);
                }
                (a.clone(), None)
            } else {
                self.build_coordinate(a, k, pool, store, &mut metrics, trace.as_deref_mut())?
            };
            if let Some(t) = trace.as_deref_mut() {
                t.target_heights.push(target.height);
                t.selected_checkpoints.push(target.clone());
            }
            targets.push(target);
            coordinates.push(witness);
            freezes.push(fork.is_some());
        }
        if metrics.unproven_coordinates > (n - quorum) as u64 {
            return Ok(None);
        }
        let x = Descriptor {
            base: base.identity,
            frontier: base.frontier.clone(),
            targets,
            freezes,
        };
        let pi = AvailabilityProof {
            authentication: base.authentication.clone(),
            pool: pool.to_vec(),
            coordinates,
            forks,
        };
        self.verify_availability(base.round, &x, &pi)?;
        metrics.completed_constructions = 1;
        if metrics.advanced_coordinates == 0 {
            metrics.wholly_empty_inputs = 1;
            metrics.wholly_empty_with_local_candidates =
                u64::from(metrics.empty_with_local_candidates > 0);
            metrics.wholly_empty_with_observed_advance =
                u64::from(metrics.empty_with_observed_advance > 0);
        }
        Ok(Some((
            self.committee.encode(&x)?,
            self.committee.encode(&pi)?,
            metrics,
        )))
    }

    pub fn build_all_current(
        &self,
        base: &NamedBase,
        pool: &[Signed<Observation>],
        store: &BatchStore,
    ) -> Result<(Vec<u8>, Vec<u8>), String> {
        let (x, pi, _) = self
            .try_construct(base, pool, store, None)?
            .ok_or("awaiting n-f proven chains")?;
        Ok((x, pi))
    }

    pub fn construct(
        &self,
        base: &NamedBase,
        store: &BatchStore,
        pool: &[Signed<Observation>],
    ) -> Result<(Vec<u8>, Vec<u8>), String> {
        self.build_all_current(base, pool, store)
    }

    fn build_coordinate(
        &self,
        a: &Checkpoint,
        k: usize,
        pool: &[Signed<Observation>],
        store: &BatchStore,
        metrics: &mut ConstructionMetrics,
        mut trace: Option<&mut ConstructionTrace>,
    ) -> Result<(Checkpoint, Option<PrefixAvailability>), String> {
        let threshold = (self.committee.keys.len() - 1) / 3 + 1;
        let mut candidates = store.checkpoints_above(k as Id, a.height);
        let local_candidates = candidates.len();
        // Signed tips can supply an exact target even before its payload
        // arrives. Intermediate checkpoints still come from the MMR index.
        candidates.extend(
            pool.iter()
                .map(|o| &o.body.coordinates[k])
                .filter(|tip| tip.height > a.height)
                .cloned(),
        );
        sort_checkpoints(&mut candidates);
        if let Some(t) = trace.as_deref_mut() {
            t.local_heights.push(store.observation_frontier()[k].height);
        }
        metrics.indexed_candidates += local_candidates as u64;
        // Source ordering is independent of the candidate intermediate target.
        let mut observations: Vec<_> = pool.iter().collect();
        observations.sort_by_key(|o| (std::cmp::Reverse(o.body.coordinates[k].height), o.signer));
        for target in candidates {
            metrics.examined_candidates += 1;
            let Ok(base_to_target) = store.proof(a, &target) else {
                metrics.base_proof_unavailable += 1;
                continue;
            };
            let mut witnesses = Vec::new();
            for o in &observations {
                let tip = &o.body.coordinates[k];
                if tip.height < target.height {
                    break;
                }
                #[cfg(test)]
                if self.horizontal_exact && tip != &target {
                    continue;
                }
                let Ok(proof) = store.proof(&target, tip) else {
                    metrics.target_proof_unavailable += 1;
                    continue;
                };
                witnesses.push(Witness {
                    signer: o.signer,
                    proof,
                });
                if witnesses.len() == threshold {
                    break;
                }
            }
            if let Some(t) = trace.as_deref_mut() {
                t.candidates.push(CandidateTrace {
                    producer: k as Id,
                    height: target.height,
                    checkpoint: target.clone(),
                    base_proof: true,
                    usable_signers: witnesses.iter().map(|w| w.signer).collect(),
                });
            }
            if witnesses.len() == threshold {
                metrics.advanced_coordinates += 1;
                return Ok((
                    target,
                    Some(PrefixAvailability {
                        base_to_target,
                        witnesses,
                    }),
                ));
            }
            metrics.source_threshold_unmet += 1;
        }
        metrics.empty_coordinates += 1;
        metrics.empty_with_local_candidates += u64::from(local_candidates > 0);
        metrics.empty_with_observed_advance +=
            u64::from(pool.iter().any(|o| o.body.coordinates[k].height > a.height));
        let mut witnesses = Vec::new();
        for o in observations {
            let tip = &o.body.coordinates[k];
            let (from, to) = if tip.height < a.height {
                (tip, a)
            } else {
                (a, tip)
            };
            if let Ok(proof) = store.proof(from, to) {
                witnesses.push(Witness {
                    signer: o.signer,
                    proof,
                });
                if witnesses.len() == threshold {
                    metrics.idle_coordinates += 1;
                    return Ok((
                        a.clone(),
                        Some(PrefixAvailability {
                            base_to_target: PrefixProof::Empty,
                            witnesses,
                        }),
                    ));
                }
            }
        }
        metrics.unproven_coordinates += 1;
        Ok((a.clone(), None))
    }
}

/// Fixed-width wire lengths let us reserve exact framing plus a conservative
/// canonical proof bound without allocating a worst-case aggregate message.
fn compatible_budgets(committee: &Committee, mmr: &MmrConfig) -> Result<(usize, usize), String> {
    let n = committee.keys.len();
    let f = (n - 1) / 3;
    let quorum = n - f;
    let frontier = genesis_binding(mmr, 1, n).frontier;
    let descriptor = Descriptor {
        base: 0,
        frontier: frontier.clone(),
        targets: frontier.clone(),
        freezes: vec![false; n],
    };
    let value = wire::encode(&descriptor)?;
    let header = Signed {
        signer: 0,
        body: Header {
            context: committee.context.clone(),
            round: 6,
            value_hash: [0; 32],
            witness_hash: [0; 32],
            history_hash: [0; 32],
            entries: Entries {
                horizon: 3,
                pivot: 3,
                digest: Some([0; 32]),
                previous: vec![(1, Entry::Cer([0; 32])), (2, Entry::Cer([0; 32]))],
            },
        },
        signature: vec![0; 64],
    };
    let statement = Signed {
        signer: 0,
        body: Statement {
            context: committee.context.clone(),
            kind: Kind::Cer,
            round: 1,
            digest: Some([0; 32]),
        },
        signature: vec![0; 64],
    };
    let cert = BaseCertificate {
        header,
        value: value.clone(),
        cers: vec![],
    };
    let certificate_bytes = wire::encode(&cert)?
        .len()
        .checked_add(
            quorum
                .checked_mul(wire::encode(&statement)?.len())
                .ok_or("certificate size overflow")?,
        )
        .ok_or("certificate size overflow")?;

    let observation = Signed {
        signer: 0,
        signature: vec![0; 64],
        body: Observation {
            context: committee.context.clone(),
            round: 1,
            coordinates: frontier,
        },
    };
    let obs_bytes = wire::encoded_size(&observation)? as usize;
    let chain_bytes = 1 + MAX_PREFIX_PROOF_BYTES + 8 + (f + 1) * (4 + MAX_PREFIX_PROOF_BYTES);
    // Each chain contributes either its full witness or one two-header fork
    // proof. The former upper bound dominates even at f=1.
    let total_bytes = value.len() + 32 + certificate_bytes + n * (obs_bytes + chain_bytes);
    if total_bytes > committee.input_budget() {
        return Err("committee cannot fit its complete observation pool and prefix proofs".into());
    }
    Ok((obs_bytes, certificate_bytes))
}

fn checkpoint_order(a: &Checkpoint, b: &Checkpoint) -> std::cmp::Ordering {
    b.height
        .cmp(&a.height)
        .then_with(|| mmr::checkpoint_digest(a).cmp(&mmr::checkpoint_digest(b)))
}

fn sort_checkpoints(checkpoints: &mut Vec<Checkpoint>) {
    checkpoints.sort_by(checkpoint_order);
    checkpoints.dedup();
}

#[cfg(test)]
#[path = "../tests/support/prefix_ablation.rs"]
mod prefix_ablation;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::fixture_key;

    fn fixture() -> (AvailabilityConfig, BatchStore) {
        let committee =
            Committee::new([71; 32], (0..4).map(|id| fixture_key(id).public).collect()).unwrap();
        let store = BatchStore::new(committee.clone(), 4).unwrap();
        (AvailabilityConfig::new(committee, 4).unwrap(), store)
    }

    fn base(config: &AvailabilityConfig, r: u64) -> NamedBase {
        genesis_binding(&config.mmr, r, config.committee.keys.len())
    }

    fn observations(
        config: &AvailabilityConfig,
        base: &NamedBase,
        store: &mut BatchStore,
    ) -> Vec<Signed<Observation>> {
        (0..3)
            .map(|id| {
                config
                    .observe(base.round, id, &fixture_key(id), store)
                    .unwrap()
            })
            .collect()
    }

    fn decoded(
        config: &AvailabilityConfig,
        base: &NamedBase,
        pool: &[Signed<Observation>],
        store: &BatchStore,
    ) -> (Descriptor, AvailabilityProof) {
        let (x, pi) = config.build_all_current(base, pool, store).unwrap();
        (wire::decode(&x).unwrap(), wire::decode(&pi).unwrap())
    }

    fn certified(
        config: &AvailabilityConfig,
        b: u64,
        r: u64,
        targets: Vec<Checkpoint>,
    ) -> NamedBase {
        let value = wire::encode(&Descriptor {
            base: 0,
            frontier: base(config, b).frontier,
            targets: targets.clone(),
            freezes: vec![false; targets.len()],
        })
        .unwrap();
        let leader = ((b - 1) % config.committee.keys.len() as u64) as Id;
        let header = wire::sign(
            &fixture_key(leader),
            leader,
            Header {
                context: config.committee.context.clone(),
                round: b,
                value_hash: wire::hash(&value),
                witness_hash: [44; 32],
                history_hash: wire::empty_history_hash(),
                entries: Entries::empty(),
            },
        );
        let digest = wire::proposal_digest(&header.body);
        let n = config.committee.keys.len();
        let cers = (0..(n - (n - 1) / 3) as Id)
            .map(|id| {
                wire::sign(
                    &fixture_key(id),
                    id,
                    Statement {
                        context: config.committee.context.clone(),
                        kind: Kind::Cer,
                        round: b,
                        digest: Some(digest),
                    },
                )
            })
            .collect();
        NamedBase {
            round: r,
            identity: b,
            frontier: targets,
            authentication: wire::encode(&BaseCertificate {
                header,
                value,
                cers,
            })
            .unwrap(),
        }
    }

    #[test]
    fn fifty_recovery_requires_thirty_four_observations_chains_and_cers_but_seventeen_witnesses() {
        let mut c = Committee::with_profile(
            [71; 32],
            (0..50).map(|id| fixture_key(id).public).collect(),
            wire::ResourceProfile::Complete64MibN50V1,
        )
        .unwrap();
        c.bind_recovery("recovery", 100, 4);
        let mut store = BatchStore::new(c.clone(), 4).unwrap();
        let cfg = AvailabilityConfig::new(c, 4).unwrap();
        let genesis = base(&cfg, 1);
        store.produce(&fixture_key(0), 0, vec![1]).unwrap();
        let pool: Vec<_> = (0..34)
            .map(|id| cfg.observe(1, id, &fixture_key(id), &mut store).unwrap())
            .collect();
        assert!(cfg
            .try_construct(&genesis, &pool[..33], &store, None)
            .unwrap()
            .is_none());
        let (x, mut pi) = decoded(&cfg, &genesis, &pool, &store);
        assert_eq!(x.targets[0].height, 1);
        assert_eq!(pi.witness_ids(0).unwrap().len(), 17);
        cfg.verify_availability(1, &x, &pi).unwrap();
        let mut short = pi.clone();
        short.pool.pop();
        assert!(cfg.verify_availability(1, &x, &short).is_err());
        let mut short = pi.clone();
        short.coordinates[0].as_mut().unwrap().witnesses.pop();
        assert!(cfg.verify_availability(1, &x, &short).is_err());
        pi.coordinates[34..].fill(None);
        cfg.verify_availability(1, &x, &pi).unwrap();
        pi.coordinates[33] = None;
        assert!(cfg.verify_availability(1, &x, &pi).is_err());

        let mut b = certified(&cfg, 1, 2, x.targets);
        cfg.verify_named_base(&b).unwrap();
        let mut cert: BaseCertificate = wire::decode(&b.authentication).unwrap();
        assert_eq!(cert.cers.len(), 34);
        cert.cers.pop();
        b.authentication = wire::encode(&cert).unwrap();
        assert!(cfg.verify_named_base(&b).is_err());
    }

    #[test]
    fn base_certificate_rejects_malformed_or_mismatched_authentication() {
        let (config, _) = fixture();
        let valid = certified(&config, 1, 2, base(&config, 1).frontier);
        let original: BaseCertificate = wire::decode(&valid.authentication).unwrap();
        let reject = |cert: BaseCertificate| {
            let mut changed = valid.clone();
            changed.authentication = wire::encode(&cert).unwrap();
            assert!(config.verify_named_base(&changed).is_err());
        };
        let mut cert = original.clone();
        cert.cers.pop();
        reject(cert);
        let mut cert = original.clone();
        cert.cers.push(cert.cers[0].clone());
        reject(cert);
        let mut cert = original.clone();
        cert.cers[1] = cert.cers[0].clone();
        reject(cert);
        let mut cert = original.clone();
        cert.value[0] ^= 1;
        reject(cert);
        let mut cert = original.clone();
        cert.header.signature[0] ^= 1;
        reject(cert);
        let mut cert = original.clone();
        cert.header = wire::sign(&fixture_key(1), 1, cert.header.body.clone());
        reject(cert);
        for change in 0..4 {
            let mut cert = original.clone();
            let mut body = cert.cers[0].body.clone();
            match change {
                0 => body.kind = Kind::Vote,
                1 => body.round += 1,
                2 => body.digest = Some([12; 32]),
                _ => body.context.instance = [99; 32],
            }
            cert.cers[0] = wire::sign(&fixture_key(0), 0, body);
            reject(cert);
        }
        let mut changed = valid.clone();
        changed.identity = 0;
        assert!(config.verify_named_base(&changed).is_err());
        let mut changed = valid.clone();
        changed.round = 1;
        assert!(config.verify_named_base(&changed).is_err());
        let mut changed = valid.clone();
        changed.identity = 2;
        assert!(config.verify_named_base(&changed).is_err());
        let mut changed = valid;
        changed.authentication.push(0);
        assert!(config.verify_named_base(&changed).is_err());
    }

    #[test]
    fn certificate_targets_and_original_descriptor_fields_are_bound() {
        let (config, mut store) = fixture();
        let mut frontier = base(&config, 1).frontier;
        store.produce(&fixture_key(0), 0, vec![1]).unwrap();
        frontier[0] = store
            .checkpoints(0)
            .into_iter()
            .max_by_key(|c| c.height)
            .unwrap();
        let mut authenticated = certified(&config, 1, 2, frontier);
        authenticated.frontier = base(&config, 1).frontier;
        assert!(config.verify_named_base(&authenticated).is_err());
        let mut cert: BaseCertificate = wire::decode(&authenticated.authentication).unwrap();
        let mut descriptor: Descriptor = wire::decode(&cert.value).unwrap();
        descriptor.base = 1; // The prior descriptor cannot name itself as base.
        cert.value = wire::encode(&descriptor).unwrap();
        cert.header.body.value_hash = wire::hash(&cert.value);
        cert.header = wire::sign(&fixture_key(0), 0, cert.header.body);
        let digest = wire::proposal_digest(&cert.header.body);
        for cer in &mut cert.cers {
            cer.body.digest = Some(digest);
            *cer = wire::sign(&fixture_key(cer.signer), cer.signer, cer.body.clone());
        }
        authenticated.frontier = descriptor.targets;
        authenticated.authentication = wire::encode(&cert).unwrap();
        assert!(config.verify_named_base(&authenticated).is_err());
    }

    #[test]
    fn profile_excludes_zero_fault_committees() {
        // VerifyBase retains the specification's f=0/genesis guard, while
        // every supported ordering profile requires f >= 1.
        assert!(Committee::new([71; 32], vec![fixture_key(0).public]).is_err());
    }
    #[test]
    fn only_genesis_contiguous_records_enter_the_observation() {
        let (cfg, mut source) = fixture();
        let (_, mut receiver) = fixture();
        let first = source.produce(&fixture_key(0), 0, vec![1]).unwrap();
        let second = source.produce(&fixture_key(0), 0, vec![2]).unwrap();
        let before = source.checkpoints(0)[1].clone();
        receiver
            .install_boundary(&source.boundary(&before).unwrap())
            .unwrap();
        receiver.receive(second).unwrap();
        let obs = cfg.observe(2, 1, &fixture_key(1), &mut receiver).unwrap();
        assert_eq!(obs.body.coordinates[0].height, 0);
        assert!(cfg.verify_observation(1, &obs).is_err());
        receiver.receive(first).unwrap();
        let next = cfg.observe(3, 1, &fixture_key(1), &mut receiver).unwrap();
        assert_eq!(next.body.coordinates[0].height, 2);
        assert_eq!(
            wire::encoded_size(&obs).unwrap(),
            wire::encoded_size(&next).unwrap()
        );
        assert_eq!(cfg.observation_budget(), wire::encode(&next).unwrap().len());
    }

    #[test]
    fn growing_pool_and_batch_arrivals_prove_four_distinct_cases_on_the_same_base() {
        let (cfg, mut source) = fixture();
        let (_, mut leader) = fixture();
        let mut observers: Vec<_> = (0..4).map(|_| fixture().1).collect();
        for producer in 0..4 {
            for height in 1..=4 {
                let rec = source
                    .produce(&fixture_key(producer), producer, vec![height])
                    .unwrap();
                if producer == 0 || producer == 2 {
                    leader.receive(rec.clone()).unwrap();
                }
                for (signer, store) in observers.iter_mut().enumerate() {
                    let tip = match producer {
                        0 => [4, 3, 1, 0][signer],
                        1 => 1,
                        2 => 2,
                        _ => [1, 1, 1, 2][signer],
                    };
                    if height <= tip {
                        store.receive(rec.clone()).unwrap();
                    }
                }
            }
        }
        let f: Vec<_> = (0..4).map(|k| source.checkpoints(k)[2].clone()).collect();
        let b = certified(&cfg, 1, 2, f);
        let mut alternate = fixture().1;
        let bad = alternate.produce(&fixture_key(2), 2, vec![9]).unwrap();
        leader.receive(bad).unwrap();
        let pool: Vec<_> = observers
            .iter_mut()
            .enumerate()
            .map(|(i, s)| cfg.observe(2, i as Id, &fixture_key(i as Id), s).unwrap())
            .collect();
        // Both chain 1 and chain 3 require proofs from height 1 to the selected
        // base, whose trees are initially missing. No timer or base reset can
        // make either proof available.
        assert!(cfg
            .try_construct(&b, &pool[..3], &leader, None)
            .unwrap()
            .is_none());
        assert!(cfg
            .try_construct(&b, &pool, &leader, None)
            .unwrap()
            .is_none());
        let genesis = mmr::genesis(&cfg.mmr, 1);
        for rec in source.local_records(&genesis, &b.frontier[1]).unwrap() {
            leader.receive(rec.clone()).unwrap();
        }
        let (value, bytes, metrics) = cfg
            .try_construct(&b, &pool, &leader, None)
            .unwrap()
            .unwrap();
        assert!(cfg.q(2, &value, &bytes));
        let x: Descriptor = wire::decode(&value).unwrap();
        let pi: AvailabilityProof = wire::decode(&bytes).unwrap();
        assert_eq!(x.base, 1);
        assert_eq!(
            x.targets.iter().map(|c| c.height).collect::<Vec<_>>(),
            [3, 2, 2, 2]
        );
        assert_eq!(x.freezes, [false, false, true, false]);
        assert_eq!(
            (
                metrics.advanced_coordinates,
                metrics.idle_coordinates,
                metrics.fork_excluded_coordinates,
                metrics.unproven_coordinates
            ),
            (1, 1, 1, 1)
        );
        assert_eq!(pi.witness_ids(0).unwrap(), [0, 1]);
        assert_eq!(pi.forks.len(), 1);
        assert!(pi.coordinates[1].is_some());
        assert!(pi.coordinates[2].is_none() && pi.coordinates[3].is_none());
        // Reject duplicate signers, a missing or extraneous fork proof, forged
        // fork pairs, backwards evidence for an advance, and too few proven chains.
        let mut p = pi.clone();
        p.pool[0] = p.pool[1].clone();
        assert!(cfg.verify_availability(2, &x, &p).is_err());
        let mut p = pi.clone();
        p.coordinates[0].as_mut().unwrap().witnesses[0].signer = 1;
        assert!(cfg.verify_availability(2, &x, &p).is_err());
        let mut p = pi.clone();
        p.coordinates[0].as_mut().unwrap().witnesses[0].signer = 3;
        assert!(cfg.verify_availability(2, &x, &p).is_err());
        let mut p = pi.clone();
        p.coordinates[1] = None;
        assert!(cfg.verify_availability(2, &x, &p).is_err());
        let mut p = pi.clone();
        p.forks.clear();
        assert!(cfg.verify_availability(2, &x, &p).is_err());
        let mut p = pi.clone();
        p.forks[0].second = p.forks[0].first.clone();
        assert!(cfg.verify_availability(2, &x, &p).is_err());
        let mut p = pi.clone();
        p.forks.push(p.forks[0].clone());
        assert!(cfg.verify_availability(2, &x, &p).is_err());
        let mut y = x.clone();
        y.freezes[2] = false;
        assert!(cfg.verify_availability(2, &y, &pi).is_err());
        let mut p = pi.clone();
        p.pool[0].body.coordinates[0].height += 1;
        assert!(cfg.verify_availability(2, &x, &p).is_err());
    }

    #[test]
    fn adding_the_fourth_observation_can_complete_the_original_positive_base() {
        let (cfg, mut source) = fixture();
        let (_, leader) = fixture();
        let genesis = base(&cfg, 1);
        for k in 0..4 {
            for h in 1..=2 {
                source.produce(&fixture_key(k), k, vec![h]).unwrap();
            }
        }
        let frontier = (0..4).map(|k| source.checkpoints(k)[2].clone()).collect();
        let b = certified(&cfg, 1, 2, frontier);
        let pool: Vec<_> = (0..4)
            .map(|i| {
                // Two equal tips for chains 2 and 3 arrive only with the fourth OBS.
                let coordinates = (0..4)
                    .map(|k| {
                        if k < 2 || i == 0 || i == 3 {
                            b.frontier[k].clone()
                        } else {
                            source.checkpoints(k as Id)[1].clone()
                        }
                    })
                    .collect();
                wire::sign(
                    &fixture_key(i),
                    i,
                    Observation {
                        context: cfg.committee.context.clone(),
                        round: 2,
                        coordinates,
                    },
                )
            })
            .collect();
        assert!(cfg
            .try_construct(&b, &pool[..3], &leader, None)
            .unwrap()
            .is_none());
        let (x, p, _) = cfg
            .try_construct(&b, &pool, &leader, None)
            .unwrap()
            .unwrap();
        assert_eq!(cfg.decode_descriptor(&x).unwrap().targets, b.frontier);
        assert!(cfg.q(2, &x, &p));
        assert_ne!(genesis.frontier, b.frontier);
    }

    #[test]
    fn two_matching_tips_advance_only_with_a_provable_base_link() {
        let (cfg, mut leader) = fixture();
        let (_, mut first) = fixture();
        let (_, mut second) = fixture();
        let one = first.produce(&fixture_key(1), 1, vec![1]).unwrap();
        let two = first.produce(&fixture_key(1), 1, vec![2]).unwrap();
        second.receive(one.clone()).unwrap();
        second.receive(two.clone()).unwrap();
        let pool = vec![
            cfg.observe(5, 0, &fixture_key(0), &mut leader).unwrap(),
            cfg.observe(5, 1, &fixture_key(1), &mut first).unwrap(),
            cfg.observe(5, 2, &fixture_key(2), &mut second).unwrap(),
        ];
        let genesis = base(&cfg, 5);
        let tip = &pool[1].body.coordinates[1];
        assert_eq!(tip, &pool[2].body.coordinates[1]);
        assert!(!leader.holds(&genesis.frontier[1], tip));
        let (x, pi) = decoded(&cfg, &genesis, &pool, &leader);
        assert_eq!(&x.targets[1], tip);
        assert_eq!(pi.witness_ids(1).unwrap(), [1, 2]);
        assert!(cfg.verify_availability(5, &x, &pi).is_ok());

        // The same signers establish custody of the target, but their equal
        // tips cannot establish ancestry from a positive certified base.
        let mut frontier = genesis.frontier.clone();
        frontier[1] = first.checkpoints(1)[1].clone();
        let positive = certified(&cfg, 1, 5, frontier);
        let (waiting, _) = decoded(&cfg, &positive, &pool, &leader);
        assert_eq!(waiting.targets[1], positive.frontier[1]);
        leader.receive(one).unwrap();
        leader.receive(two).unwrap();
        let (ready, pi) = decoded(&cfg, &positive, &pool, &leader);
        assert_eq!(&ready.targets[1], tip);
        assert!(cfg.verify_availability(5, &ready, &pi).is_ok());
    }

    #[test]
    fn genesis_needs_no_inline_proofs_and_q_rejects_malformed_inputs() {
        let (cfg, mut store) = fixture();
        let b = base(&cfg, 1);
        let mut pool = observations(&cfg, &b, &mut store);
        for o in &mut pool[1..] {
            let mut body = o.body.clone();
            // A canonical height-1 checkpoint is sufficient for an idle genesis
            // witness. No corresponding subtree or opening is held by the leader.
            body.coordinates[0].height = 1;
            // Different roots at the same height cannot jointly witness an advance.
            body.coordinates[0].partial = [o.signer as u8; 32];
            *o = wire::sign(&fixture_key(o.signer), o.signer, body);
        }
        let (x, p) = decoded(&cfg, &b, &pool, &store);
        assert_eq!(x.targets, b.frontier);
        assert!(p.coordinates[0]
            .as_ref()
            .unwrap()
            .witnesses
            .iter()
            .all(|w| w.proof == PrefixProof::Empty));
        assert!(cfg.verify_availability(2, &x, &p).is_err());
        let mut bad = p.clone();
        bad.coordinates[0].as_mut().unwrap().witnesses[0].signer = 99;
        assert!(cfg.verify_availability(1, &x, &bad).is_err());
        let mut y = x.clone();
        y.freezes.pop();
        assert!(cfg.verify_availability(1, &y, &p).is_err());
        let mut pbytes = wire::encode(&p).unwrap();
        pbytes.push(0);
        assert!(!cfg.q(1, &wire::encode(&x).unwrap(), &pbytes));
        assert!(!cfg.q(1, &[255; 2], &[]));
        assert!(!cfg.q(1, &vec![0; wire::MAX_WIRE_BYTES], &[]));
        let mut bad = p.pool[0].clone();
        bad.signature = vec![0; cfg.observation_budget()];
        assert!(cfg.verify_observation(1, &bad).is_err());
    }

    #[test]
    fn complete_profiles_reserve_all_n_observations_and_max_height_proofs() {
        use crate::mmr::{BasicProof, Peak};
        let basic = BasicProof::Extension {
            peaks: vec![
                Peak {
                    height: 0,
                    root: [0; 32]
                };
                64
            ],
            suffix: vec![[0; 32]; 128],
        };
        let proof = PrefixProof::Crossing {
            completion: basic.clone(),
            completed_root: [0; 32],
            top_peaks: vec![
                Peak {
                    height: 0,
                    root: [0; 32]
                };
                64
            ],
            remaining: basic,
        };
        assert_eq!(
            wire::encoded_size(&proof).unwrap(),
            MAX_PREFIX_PROOF_BYTES as u64
        );
        for (n, profile) in [
            (4, wire::ResourceProfile::Legacy1MibV1),
            (7, wire::ResourceProfile::Legacy1MibV1),
            (31, wire::ResourceProfile::Complete32MibN31V1),
            (50, wire::ResourceProfile::Complete64MibN50V1),
        ] {
            let committee = Committee::with_profile(
                [71; 32],
                (0..n).map(|i| fixture_key(i).public).collect(),
                profile,
            )
            .unwrap();
            let config = AvailabilityConfig::new(committee, 4).unwrap();
            let mut store = BatchStore::new(config.committee.clone(), 4).unwrap();
            let b = base(&config, 1);
            let pool = (0..n)
                .map(|i| config.observe(1, i, &fixture_key(i), &mut store).unwrap())
                .collect::<Vec<_>>();
            let (x, mut pi) = decoded(&config, &b, &pool, &store);
            pi.authentication = vec![0; config.base_certificate_budget];
            for w in pi.coordinates.iter_mut().flatten() {
                w.base_to_target = proof.clone();
                for witness in &mut w.witnesses {
                    witness.proof = proof.clone();
                }
            }
            let value_bytes = config.committee.encoded_size(&x).unwrap() as usize;
            let proof_bytes = config.committee.encoded_size(&pi).unwrap() as usize;
            config
                .committee
                .validate_input_lengths(value_bytes, proof_bytes)
                .unwrap();
        }
    }
}
