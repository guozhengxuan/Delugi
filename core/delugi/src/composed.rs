//! Round-entry observations, certified frontier assembly, and canonical batch output.
use crate::availability::{
    genesis_binding, AvailabilityConfig, AvailabilityProof, BaseCertificate, ConstructionTrace,
    Descriptor, NamedBase, Observation,
};
use crate::batch::{record_digest, BatchHeader, BatchStore, Data, DataPart, Record};
use crate::causal::Trace as CausalTrace;
use crate::mmr::{self, Checkpoint};
use crate::replica::{Effect as OrderingEffect, Replica};
use crate::wire::{self, Committee, Digest, Id, Signed};
use ed25519_dalek::Keypair;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Message {
    Batch(Record),
    Observation(Signed<Observation>),
    Fetch {
        base: Checkpoint,
        target: Checkpoint,
    },
    Data(Data),
    DataPart(DataPart),
    // Append only, so the existing dissemination discriminants stay stable.
    GetDescriptor {
        round: u64,
        digest: Digest,
    },
    Descriptor {
        header: Signed<wire::Header>,
        value: Vec<u8>,
    },
}

#[derive(Clone, Debug)]
pub enum Effect {
    Ordering(OrderingEffect),
    Send { to: Option<Id>, message: Message },
    Trace(Value),
}

/// A deterministic payload-integrity workload, not a smart-contract engine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transaction {
    pub id: Digest,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Executed {
    pub round: u64,
    pub producer: Id,
    pub height: u64,
    pub batch_digest: Digest,
    pub transaction: Digest,
    pub state_hash: Digest,
}

/// Canonical output contains authenticated unsigned fields and ordered payload.
/// Signature encodings authenticate records but are not part of logical output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaterializedBatch {
    pub round: u64,
    pub header: BatchHeader,
    pub payload: Vec<u8>,
}

type RequestMetadata = Option<(Id, u64, usize)>;

pub struct Node {
    pub id: Id,
    pub ordering: Replica,
    pub store: BatchStore,
    pub executed: Vec<Executed>,
    pub materialized_batches: Vec<MaterializedBatch>,
    pub executed_rounds: Vec<u64>,
    /// Completion telemetry maintained by this node, not a mutable retry control.
    pub input_ready: BTreeMap<u64, u64>,
    pub ordered_at: BTreeMap<u64, u64>,
    pub executed_at: BTreeMap<u64, u64>,
    pub observations: BTreeMap<u64, Signed<Observation>>,
    pub construction_metrics: crate::availability::ConstructionMetrics,
    /// Optional measurement observer; absent from protocol identities/guards.
    pub output_observed_us: Vec<u64>,
    pub batch_observed_us: Vec<u64>,
    output_clock: Option<Instant>,
    output_receipt_observer:
        Option<Box<dyn Fn(&Transaction, RequestMetadata, &mut dyn FnMut()) + Send>>,
    // Only the sustained workload retains identities, for one effect drain.
    workload_instance: Option<Digest>,
    request_metadata: Vec<RequestMetadata>,
    committee: Committee,
    key: Keypair,
    availability: AvailabilityConfig,
    collected: BTreeMap<u64, BTreeMap<Id, Signed<Observation>>>,
    pending_input_rounds: BTreeSet<u64>,
    dirty_inputs: BTreeSet<u64>,
    inherited_bases: BTreeMap<u64, NamedBase>,
    // A recovery leader tries the newest base first, then fixes the first
    // constructible choice in the same handler as the observation quorum.
    bindings: BTreeMap<u64, NamedBase>,
    construction_limit: u64,
    delivered_descriptors: BTreeMap<u64, Digest>,
    pending_ordered: delugi_shared_output::OrderedQueue<(u64, Digest, Descriptor)>,
    cumulative_heights: Vec<u64>,
    requested: BTreeMap<Digest, (Checkpoint, Checkpoint)>,
    pending_requests: BTreeMap<(Id, Digest), (Checkpoint, Checkpoint)>,
    served: BTreeSet<(Id, Digest)>,
    canonical: Vec<Vec<Checkpoint>>,
    frozen: Vec<bool>,
    next_output_chain: usize,
    transaction_ids: BTreeSet<Digest>,
    state: Digest,
    causal: Option<CausalTrace>,
}

impl Node {
    /// Measurement-only synchronization around the exact contiguous append.
    /// The observer must invoke append once; validation and effects stay outside.
    pub fn observe_output_receipts(
        &mut self,
        observer: impl Fn(&Transaction, &mut dyn FnMut()) + Send + 'static,
    ) {
        self.output_receipt_observer = Some(Box::new(move |tx, _, append| observer(tx, append)));
    }

    pub(crate) fn track_workload(&mut self, instance: Digest) {
        self.workload_instance = Some(instance);
    }
    pub(crate) fn observe_workload_receipts(
        &mut self,
        observer: impl Fn(RequestMetadata, &mut dyn FnMut()) + Send + 'static,
    ) {
        self.output_receipt_observer = Some(Box::new(move |_, metadata, append| {
            observer(metadata, append)
        }));
    }
    pub(crate) fn take_workload_metadata(&mut self) -> Vec<RequestMetadata> {
        std::mem::take(&mut self.request_metadata)
    }
    pub fn observe_output_from(&mut self, clock: Instant) -> Result<(), String> {
        if !self.executed.is_empty() || !self.materialized_batches.is_empty() {
            return Err("output observer must attach before any materialization".into());
        }
        self.output_clock = Some(clock);
        Ok(())
    }
    pub fn new(
        committee: Committee,
        id: Id,
        key: Keypair,
        bound: u64,
        availability: AvailabilityConfig,
        chunk_capacity: u64,
    ) -> Result<Self, String> {
        if availability.committee.context != committee.context
            || availability.committee.keys != committee.keys
            || availability.mmr.context != committee.context
            || availability.mmr.chunk_capacity != chunk_capacity
        {
            return Err("ordering and availability configurations differ".into());
        }
        let verifier = availability.clone();
        let ordering_key = Keypair::from_bytes(&key.to_bytes()).map_err(|e| e.to_string())?;
        let ordering = Replica::try_new(
            committee.clone(),
            id,
            ordering_key,
            bound,
            BTreeMap::new(),
            move |r, x, pi| verifier.q(r, x, pi),
        )?;
        let store = BatchStore::new(committee.clone(), chunk_capacity)?;
        let canonical = (0..committee.keys.len())
            .map(|id| vec![mmr::genesis(store.config(), id as Id)])
            .collect();
        let frozen = vec![false; committee.keys.len()];
        let cumulative_heights = vec![0; committee.keys.len()];
        Ok(Self {
            id,
            ordering,
            store,
            executed: Vec::new(),
            materialized_batches: Vec::new(),
            executed_rounds: Vec::new(),
            input_ready: BTreeMap::new(),
            ordered_at: BTreeMap::new(),
            executed_at: BTreeMap::new(),
            observations: BTreeMap::new(),
            construction_metrics: crate::availability::ConstructionMetrics::default(),
            output_observed_us: Vec::new(),
            batch_observed_us: Vec::new(),
            output_clock: None,
            output_receipt_observer: None,
            workload_instance: None,
            request_metadata: Vec::new(),
            committee,
            key,
            availability,
            collected: BTreeMap::new(),
            pending_input_rounds: BTreeSet::new(),
            dirty_inputs: BTreeSet::new(),
            inherited_bases: BTreeMap::new(),
            bindings: BTreeMap::new(),
            construction_limit: wire::MAX_ROUND,
            delivered_descriptors: BTreeMap::new(),
            pending_ordered: delugi_shared_output::OrderedQueue::new(),
            cumulative_heights,
            requested: BTreeMap::new(),
            pending_requests: BTreeMap::new(),
            served: BTreeSet::new(),
            canonical,
            frozen,
            next_output_chain: 0,
            transaction_ids: BTreeSet::new(),
            state: wire::hash(&"delugi/deterministic-materialization/v1"),
            causal: None,
        })
    }
    pub(crate) fn enable_causal_trace(&mut self, trace: CausalTrace) {
        self.ordering.enable_causal_trace(trace.clone());
        self.causal = Some(trace);
    }
    /// Finite workloads can stop constructing new inputs while every entered
    /// round still sends its OBS and drives ordering progress.
    pub fn set_construction_round_limit(&mut self, last: u64) -> Result<(), String> {
        if last == 0 || last > wire::MAX_ROUND || self.ordering.current_round() != 0 {
            return Err("construction round limit must be fixed before starting".into());
        }
        self.construction_limit = last;
        Ok(())
    }
    pub fn start(&mut self, now: u64) -> Result<Vec<Effect>, String> {
        let effects = self.ordering.start(now)?;
        self.handle_ordering(now, effects)
    }
    pub fn tick(&mut self, now: u64) -> Result<Vec<Effect>, String> {
        let effects = self.ordering.tick(now)?;
        self.handle_ordering(now, effects)
    }
    pub fn receive_ordering(
        &mut self,
        now: u64,
        message: wire::Message,
    ) -> Result<Vec<Effect>, String> {
        let (kind, round, _) = crate::causal::ordering_key(&message);
        let ordering_start = self
            .causal
            .as_ref()
            .filter(|t| t.sampled(round))
            .map(CausalTrace::now_us);
        let recovery = self.ordering.ordering_schedule().is_recovery();
        let mut verified = None;
        let effects = self.ordering.receive_with_base(now, message, |proposal| {
            // Called only on first full validation. Q has checked this exact
            // certificate, including its descriptor, signer set and context.
            let proof: AvailabilityProof = self.committee.decode(&proposal.witness)?;
            let descriptor = self.availability.decode_descriptor(&proposal.value)?;
            let base = if recovery && descriptor.base > 0 {
                Some(wire::decode(&proof.authentication)?)
            } else {
                None
            };
            verified = Some((proposal.header.body.round, descriptor, proof));
            Ok(base)
        })?;
        if let Some((r, descriptor, proof)) = verified {
            if descriptor.base > 0 {
                self.inherited_bases
                    .entry(descriptor.base)
                    .or_insert(NamedBase {
                        round: r,
                        identity: descriptor.base,
                        frontier: descriptor.frontier,
                        authentication: proof.authentication,
                    });
            }
            for fork in &proof.forks {
                self.store.remember_fork(fork)?;
            }
            if !proof.forks.is_empty() {
                self.dirty_inputs.extend(&self.pending_input_rounds);
            }
        }
        if let Some(start) = ordering_start {
            self.causal.as_ref().unwrap().span(
                "ordering_return",
                round,
                start,
                json!({"kind":kind}),
            );
        }
        self.handle_ordering(now, effects)
    }
    fn handle_ordering(
        &mut self,
        now: u64,
        effects: Vec<OrderingEffect>,
    ) -> Result<Vec<Effect>, String> {
        let mut result = self.accept_ordering(now, effects)?;
        result.extend(self.retry(now)?);
        Ok(result)
    }
    pub fn produce(&mut self, now: u64, payload: Vec<u8>) -> Result<Vec<Effect>, String> {
        let record = self.store.produce(&self.key, self.id, payload)?;
        self.dirty_inputs.extend(&self.pending_input_rounds);
        if let Some(trace) = &self.causal {
            trace.mark("batch_sealed", 0, json!({"exact_batch_id":record_digest(&record),
                "producer":self.id,"height":record.header.body.height,"payload_bytes":record.payload.len()}));
        }
        let mut effects = vec![Effect::Send {
            to: None,
            message: Message::Batch(record),
        }];
        effects.extend(self.retry(now)?);
        Ok(effects)
    }
    fn leader(&self, round: u64) -> Id {
        ((round - 1) % self.committee.keys.len() as u64) as Id
    }
    fn choose_base(&self, round: u64) -> Result<NamedBase, String> {
        self.latest_base_before(round, round)
    }
    // Merge direct and inherited certificates in descending round order.
    // Reusing a round as the exclusive bound also deduplicates certificates.
    fn latest_base_before(&self, round: u64, before: u64) -> Result<NamedBase, String> {
        let direct = self.ordering.direct_certificates_before(before).next();
        if let Some((&b, inherited)) = self.inherited_bases.range(..before).next_back() {
            if direct
                .as_ref()
                .is_none_or(|(header, _, _)| header.body.round <= b)
            {
                return Ok(NamedBase {
                    round,
                    ..inherited.clone()
                });
            }
        }
        if let Some((header, value, cers)) = direct {
            let descriptor = self.availability.decode_descriptor(&value)?;
            let base = NamedBase {
                round,
                identity: header.body.round,
                frontier: descriptor.targets,
                authentication: wire::encode(&BaseCertificate {
                    header,
                    value,
                    cers,
                })?,
            };
            self.availability.verify_named_base(&base)?;
            return Ok(base);
        }
        Ok(genesis_binding(
            self.store.config(),
            round,
            self.committee.keys.len(),
        ))
    }
    fn observe_entry(&mut self, now: u64, round: u64) -> Result<Vec<Effect>, String> {
        if self.observations.contains_key(&round) {
            return Ok(Vec::new());
        }
        let snapshot_start = self.causal.as_ref().map(CausalTrace::now_us);
        let observation = self
            .availability
            .observe(round, self.id, &self.key, &mut self.store)?;
        let to = self.leader(round);
        let heights: Vec<_> = observation
            .body
            .coordinates
            .iter()
            .map(|c| c.height)
            .collect();
        if let (Some(trace), Some(start)) = (&self.causal, snapshot_start) {
            trace.span(
                "observation_fixed",
                round,
                start,
                json!({"heights":heights,"checkpoints":observation.body.coordinates}),
            );
            trace.mark(
                "dissemination_outbox",
                round,
                json!({"kind":"OBS","signer":self.id,"to":to}),
            );
        }
        self.committee
            .encoded_size(&Message::Observation(observation.clone()))?;
        self.observations.insert(round, observation.clone());
        let mut effects = vec![Effect::Trace(
            json!({"event":"observation_snapshot","replica":self.id,
            "round":round,"at":now,"heights":heights}),
        )];
        if to == self.id {
            self.collect(observation)?;
        } else {
            effects.push(Effect::Send {
                to: Some(to),
                message: Message::Observation(observation),
            });
        }
        Ok(effects)
    }
    fn collect(&mut self, observation: Signed<Observation>) -> Result<(), String> {
        let round = observation.body.round;
        if round == 0 || round > wire::MAX_ROUND || self.leader(round) != self.id {
            return Err("observation addressed to wrong collector".into());
        }
        self.availability.verify_observation(round, &observation)?;
        if round > self.construction_limit || self.input_ready.contains_key(&round) {
            return Ok(());
        }
        let quorum = self.committee.keys.len() - (self.committee.keys.len() - 1) / 3;
        let recovery = self.ordering.ordering_schedule().is_recovery();
        let received = self.collected.entry(round).or_default();
        if received.contains_key(&observation.signer) {
            return Ok(());
        }
        // Reserve one seat for the leader even if a complete remote quorum
        // arrives before entry. Retain the first distinct arrivals, not the
        // smallest signer IDs. Sorting for serialization does not change them.
        if recovery
            && observation.signer != self.id
            && received.len() - usize::from(received.contains_key(&self.id)) >= quorum - 1
        {
            return Ok(());
        }
        received.insert(observation.signer, observation);
        if received.len() >= quorum
            && received.contains_key(&self.id)
            && !self.bindings.contains_key(&round)
        {
            let signers = self
                .causal
                .as_ref()
                .map(|_| received.keys().copied().collect::<Vec<_>>());
            let base = self.choose_base(round)?;
            if let Some(trace) = &self.causal {
                let detail = if recovery {
                    json!({"signers":signers, "first_candidate":base.identity})
                } else {
                    json!({"signers":signers, "base":base.identity})
                };
                trace.mark("observation_quorum", round, detail);
            }
            self.bindings.insert(round, base);
            self.pending_input_rounds.insert(round);
        }
        if self.pending_input_rounds.contains(&round) {
            self.dirty_inputs.insert(round);
        }
        Ok(())
    }
    /// `from` is authenticated by the transport. The deterministic scheduler
    /// fixes it when enqueueing; a production transport must enforce this contract.
    pub fn receive(&mut self, now: u64, from: Id, message: Message) -> Result<Vec<Effect>, String> {
        if from as usize >= self.committee.keys.len() {
            return Err("unknown channel peer".into());
        }
        self.committee.encoded_size(&message)?;
        match message {
            Message::GetDescriptor { round, digest } => {
                let reply = self.ordering.serve_descriptor(from, round, digest);
                return Ok(reply
                    .into_iter()
                    .map(|(header, value)| Effect::Send {
                        to: Some(from),
                        message: Message::Descriptor { header, value },
                    })
                    .collect());
            }
            Message::Descriptor { header, value } => {
                let effects = self.ordering.receive_descriptor(now, from, header, value)?;
                return self.handle_ordering(now, effects);
            }
            Message::Batch(record) => {
                let identity = self.causal.as_ref().map(|trace| {
                    (
                        trace.now_us(),
                        record.header.body.producer,
                        record.header.body.height,
                        record_digest(&record),
                    )
                });
                let inserted = self.store.receive(record)?;
                if inserted {
                    self.dirty_inputs.extend(&self.pending_input_rounds);
                }
                if let (Some(trace), Some((start, producer, height, digest))) =
                    (&self.causal, identity)
                {
                    trace.span(
                        "batch_stored",
                        0,
                        start,
                        json!({"peer":from, "producer":producer,
                        "height":height, "exact_batch_id":digest, "inserted":inserted}),
                    );
                }
            }
            Message::Observation(observation) => {
                self.collect(observation)?;
            }
            Message::Fetch { base, target } => {
                mmr::validate_checkpoint(self.store.config(), &base)?;
                mmr::validate_checkpoint(self.store.config(), &target)?;
                if base.producer as usize >= self.committee.keys.len()
                    || base.producer != target.producer
                    || base.height > target.height
                {
                    return Err("invalid fetch endpoints".into());
                }
                // Endpoint syntax and exact branch membership are also checked by serve.
                let key = suffix_key(&base, &target);
                if !self.served.contains(&(from, key)) {
                    self.pending_requests
                        .entry((from, key))
                        .or_insert((base, target));
                }
            }
            Message::Data(data) => {
                let key = suffix_key(&data.from, &data.to);
                if self.requested.get(&key) != Some(&(data.from.clone(), data.to.clone())) {
                    return Err("unsolicited or mismatched DATA endpoints".into());
                }
                if self
                    .store
                    .accept_requested_data(&data.from, &data.to, &data)?
                {
                    self.dirty_inputs.extend(&self.pending_input_rounds);
                }
            }
            Message::DataPart(part) => {
                let key = suffix_key(&part.requested_from, &part.requested_to);
                if self.requested.get(&key)
                    != Some(&(part.requested_from.clone(), part.requested_to.clone()))
                {
                    return Err("unsolicited or mismatched DATA part endpoints".into());
                }
                if self.store.accept_requested_part(
                    &part.requested_from,
                    &part.requested_to,
                    &part,
                )? {
                    self.dirty_inputs.extend(&self.pending_input_rounds);
                }
            }
        }
        self.retry(now)
    }
    fn retry(&mut self, now: u64) -> Result<Vec<Effect>, String> {
        let mut effects = Vec::new();
        // Legacy leaders retry the same base on new proof state. Recovery
        // leaders use the fixed quorum and finish in this handler, even if
        // a newer certificate still lacks enough local MMR nodes.
        while let Some(r) = self.dirty_inputs.pop_first() {
            let construction_start = self.causal.as_ref().map(CausalTrace::now_us);
            let mut membership = self.causal.as_ref().map(|_| ConstructionTrace::default());
            let pool: Vec<_> = self.collected[&r].values().cloned().collect();
            let mut rejected = 0;
            let result = loop {
                let base = &self.bindings[&r];
                let result = self.availability.try_construct(
                    base,
                    &pool,
                    &self.store,
                    membership.as_mut(),
                )?;
                if result.is_some() || !self.ordering.ordering_schedule().is_recovery() {
                    break result;
                }
                if base.identity == 0 {
                    return Err(
                        "genesis construction failed with a valid observation quorum".into(),
                    );
                }
                let earlier = self.latest_base_before(r, base.identity)?;
                self.bindings.insert(r, earlier);
                rejected += 1;
                // Membership describes the selected input, never a rejected attempt.
                membership = self.causal.as_ref().map(|_| ConstructionTrace::default());
            };
            let Some((x, pi, mut construction)) = result else {
                continue;
            };
            if rejected > 0 {
                construction.rejected_bases = rejected;
                construction.base_fallbacks = 1;
                construction.genesis_fallbacks = u64::from(self.bindings[&r].identity == 0);
            }
            let (value_bytes, witness_bytes) = (x.len(), pi.len());
            if let (Some(trace), Some(start), Some(membership)) =
                (&self.causal, construction_start, membership)
            {
                let end = trace.now_us();
                let base = &self.bindings[&r];
                let pool = pool
                    .iter()
                    .map(|o| {
                        json!({"signer":o.signer,"checkpoints":o.body.coordinates,
                    "heights":o.body.coordinates.iter().map(|c| c.height).collect::<Vec<_>>()})
                    })
                    .collect::<Vec<_>>();
                trace.at("input_membership", r, end, Some(start), json!({"base":base.identity,
                    "frontier_heights":base.frontier.iter().map(|c| c.height).collect::<Vec<_>>(),
                    "local_heights":membership.local_heights, "target_heights":membership.target_heights,
                    "selected_checkpoints":membership.selected_checkpoints,
                    "value_hash":self.committee.hash(&x),
                    "pool":pool, "candidates":membership.candidates}));
                if trace.sampled(r) {
                    trace.at("input_construct", r, end, Some(start),
                        json!({"value_bytes":value_bytes,"witness_bytes":witness_bytes,"construction":construction}));
                }
            }
            self.committee.validate_input_size(&x, &pi)?;
            let signers = self
                .causal
                .as_ref()
                .map(|_| pool.iter().map(|o| o.signer).collect());
            let next = self
                .ordering
                .supply_observed_input(now, r, x, pi, signers)?;
            self.input_ready.insert(r, now);
            self.construction_metrics.add(&construction);
            // Inputs and their signed observations are immutable once supplied.
            self.pending_input_rounds.remove(&r);
            effects.push(Effect::Trace(
                json!({"event":"ordering_input_ready","replica":self.id,"round":r,"at":now,
                    "value_bytes": value_bytes, "witness_bytes": witness_bytes, "construction": construction}),
            ));
            effects.extend(self.accept_ordering(now, next)?);
        }
        let pending: Vec<_> = self
            .pending_requests
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        for ((requester, key), (base, target)) in pending {
            if self.store.holds(&base, &target) {
                // An empty unknown boundary can be logically held but not yet
                // serveable. Retain that request until its opening is available.
                let Ok(parts) = self.store.serve_parts(&base, &target) else {
                    continue;
                };
                let messages: Vec<_> = parts.into_iter().map(Message::DataPart).collect();
                for message in &messages {
                    self.committee.encoded_size(message)?;
                }
                self.served.insert((requester, key));
                self.pending_requests.remove(&(requester, key));
                for message in messages {
                    effects.push(Effect::Send {
                        to: Some(requester),
                        message,
                    });
                }
            }
        }
        effects.extend(self.materialize(now)?);
        Ok(effects)
    }
    fn accept_ordering(
        &mut self,
        now: u64,
        effects: Vec<OrderingEffect>,
    ) -> Result<Vec<Effect>, String> {
        let mut result = Vec::new();
        for effect in effects {
            if let OrderingEffect::Deliver(delivery) = &effect {
                let descriptor = self.availability.decode_descriptor(&delivery.value)?;
                let identity = wire::hash(&delivery.value);
                if let Some(previous) = self.delivered_descriptors.get(&delivery.round) {
                    if *previous != identity {
                        return Err("conflicting ordered descriptor for one round".into());
                    }
                    continue;
                }
                if self
                    .delivered_descriptors
                    .keys()
                    .next_back()
                    .map_or(false, |r| *r >= delivery.round)
                {
                    return Err("ordered descriptor rounds must increase".into());
                }
                self.delivered_descriptors.insert(delivery.round, identity);
                self.ordered_at.insert(delivery.round, now);
                self.pending_ordered
                    .push_back((delivery.round, delivery.digest, descriptor));
            }
            if let OrderingEffect::Notice { kind, round } = &effect {
                if kind == "admission" {
                    result.extend(self.observe_entry(now, *round)?);
                }
            }
            result.push(Effect::Ordering(effect));
        }
        for (round, digest) in self.ordering.take_descriptor_requests() {
            result.push(Effect::Send {
                to: None,
                message: Message::GetDescriptor { round, digest },
            });
        }
        result.extend(self.materialize(now)?);
        Ok(result)
    }
    fn materialize(&mut self, now: u64) -> Result<Vec<Effect>, String> {
        let materialize_round = self.pending_ordered.front().map(|(r, _, _)| *r);
        let materialize_start = self
            .causal
            .as_ref()
            .filter(|t| materialize_round.is_some_and(|r| t.sampled(r)))
            .map(CausalTrace::now_us);
        let mut effects = Vec::new();
        while let Some((round, digest, descriptor)) = self.pending_ordered.front().cloned() {
            if self.next_output_chain < descriptor.targets.len() {
                let k = self.next_output_chain;
                let base = &descriptor.frontier[k];
                let target = &descriptor.targets[k];
                let canonical = &self.canonical[k];
                let height = self.cumulative_heights[k];
                if self.frozen[k] || descriptor.freezes[k] {
                    self.frozen[k] = true;
                    self.next_output_chain += 1;
                    continue;
                }
                if target.height <= height {
                    self.frozen[k] = canonical[target.height as usize] != *target;
                    self.next_output_chain += 1;
                    continue;
                }
                // A non-frozen delivered base precedes this descriptor and
                // was accepted on the canonical branch (Lemma 9).
                if base.height > height || canonical[base.height as usize] != *base {
                    return Err("delivered base violates canonical prefix precedence".into());
                }
                if !self.store.holds(base, target) {
                    let key = suffix_key(base, target);
                    if !self.requested.contains_key(&key) {
                        let recipients = self
                            .ordering
                            .validated_witness(round, digest)
                            .map(|bytes| self.committee.decode::<AvailabilityProof>(bytes))
                            .transpose()?
                            .and_then(|proof| proof.witness_ids(k));
                        let message = Message::Fetch {
                            base: base.clone(),
                            target: target.clone(),
                        };
                        if let Some(witnesses) = recipients {
                            for id in witnesses {
                                effects.push(Effect::Send {
                                    to: Some(id),
                                    message: message.clone(),
                                });
                            }
                        } else {
                            effects.push(Effect::Send { to: None, message });
                        }
                        self.requested.insert(key, (base.clone(), target.clone()));
                    }
                    if let Some(trace) = &self.causal {
                        if trace.sampled(round) {
                            trace.mark(
                                "payload_wait",
                                round,
                                json!({"requested_suffixes":self.requested.len()}),
                            );
                        }
                    }
                    break;
                }
                let checkpoints = self.store.range_checkpoints(base, target)?;
                let overlap = (height - base.height) as usize;
                if overlap > 0 && checkpoints[overlap - 1] != canonical[height as usize] {
                    self.frozen[k] = true;
                    self.next_output_chain += 1;
                    continue;
                }
                let records = self.store.local_records(base, target)?;
                if let Some(trace) = &self.causal {
                    trace.mark("payload_ready", round, json!({"producer":k}));
                }
                self.canonical[k].extend_from_slice(&checkpoints[overlap..]);
                self.cumulative_heights[k] = target.height;
                self.next_output_chain += 1;
                for record in records.into_iter().skip(overlap) {
                    let digest = record_digest(record);
                    // Decode only a previously unseen batch. A faulty producer's
                    // malformed application payload remains in the common batch log
                    // and executes as a no-op.
                    let transactions: Vec<Transaction> =
                        wire::decode(&record.payload).unwrap_or_default();
                    self.materialized_batches.push(MaterializedBatch {
                        round,
                        header: record.header.body.clone(),
                        payload: record.payload.clone(),
                    });
                    if let Some(trace) = &self.causal {
                        trace.mark(
                            "batch_materialized",
                            round,
                            json!({"exact_batch_id":digest,
                        "producer":record.header.body.producer,"height":record.header.body.height}),
                        );
                    }
                    for tx in transactions {
                        // Application convention: unique transaction IDs execute once;
                        // repeated IDs are deterministic no-ops, even in other batches.
                        if !self.transaction_ids.insert(tx.id) {
                            continue;
                        }
                        let mut appended = false;
                        let mut append = || {
                            assert!(!appended, "output observer attempted a second append");
                            appended = true;
                            self.state =
                                wire::hash(&("execution-step", self.state, tx.id, &tx.bytes));
                            self.executed.push(Executed {
                                round,
                                producer: record.header.body.producer,
                                height: record.header.body.height,
                                batch_digest: digest,
                                transaction: tx.id,
                                state_hash: self.state,
                            });
                            if let Some(clock) = self.output_clock {
                                self.output_observed_us
                                    .push(clock.elapsed().as_micros() as u64);
                            }
                        };
                        // Bind content to the exact accepted ID, before the
                        // eligibility latch. Duplicate/no-op IDs emit no row.
                        let metadata = self
                            .workload_instance
                            .and_then(|instance| crate::workload::identify(instance, &tx));
                        if let Some(observer) = &self.output_receipt_observer {
                            observer(&tx, metadata, &mut append);
                        } else {
                            append();
                        }
                        assert!(appended, "output observer omitted application append");
                        if self.workload_instance.is_some() {
                            self.request_metadata.push(metadata);
                        }
                    }
                    if let Some(clock) = self.output_clock {
                        self.batch_observed_us
                            .push(clock.elapsed().as_micros() as u64);
                    }
                }
                continue;
            }
            self.next_output_chain = 0;
            self.pending_ordered.pop_front();
            self.executed_rounds.push(round);
            self.executed_at.insert(round, now);
            effects.push(Effect::Trace(
                json!({"event":"materialized","replica":self.id,"round":round,
                "at":now,"total_transactions":self.executed.len(),"state_hash":self.state}),
            ));
        }
        if let Some(start) = materialize_start {
            self.causal.as_ref().unwrap().span(
                "materialize",
                materialize_round.unwrap(),
                start,
                json!({"pending":self.pending_ordered.len()}),
            );
        }
        Ok(effects)
    }
    pub fn cumulative_heights(&self) -> &[u64] {
        &self.cumulative_heights
    }
    pub fn state_hash(&self) -> Digest {
        self.state
    }
    pub fn pending_materialization(&self) -> usize {
        self.pending_ordered.len()
    }
    pub fn served_count(&self) -> usize {
        self.served.len()
    }
    pub fn requested_count(&self) -> usize {
        self.requested.len()
    }
}

fn suffix_key(base: &Checkpoint, target: &Checkpoint) -> Digest {
    wire::hash(&("exact-suffix", base, target))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replica::OrderingSchedule;
    use crate::scanner::Delivery;

    fn node(id: Id) -> Node {
        let c = Committee::new(
            [71; 32],
            (0..4).map(|i| wire::fixture_key(i).public).collect(),
        )
        .unwrap();
        let a = AvailabilityConfig::new(c.clone(), 4).unwrap();
        let mut node = Node::new(c, id, wire::fixture_key(id), 100, a, 4).unwrap();
        node.set_construction_round_limit(4).unwrap();
        node
    }
    fn payload(tag: u8) -> Vec<u8> {
        wire::encode(&vec![Transaction {
            id: [tag; 32],
            bytes: vec![tag; 4],
        }])
        .unwrap()
    }
    fn obs(n: &mut Node, round: u64) -> Signed<Observation> {
        n.availability
            .observe(round, n.id, &n.key, &mut n.store)
            .unwrap()
    }
    fn progress(round: u64, signer: Id, node: &Node) -> wire::Message {
        wire::Message::Prog(wire::sign(
            &wire::fixture_key(signer),
            signer,
            wire::Statement {
                context: node.committee.context.clone(),
                kind: wire::Kind::Prog,
                round,
                digest: None,
            },
        ))
    }

    #[test]
    fn future_observations_buffer_until_own_entry_and_jumps_send_each_obs_once() {
        let mut leader = node(0);
        // A quorum can arrive before the leader enters the round.
        for id in [1, 2, 3] {
            let mut peer = node(id);
            let observation = obs(&mut peer, 1);
            leader
                .receive(0, id, Message::Observation(observation))
                .unwrap();
        }
        assert_eq!(leader.collected[&1].len(), 3);
        assert!(leader.bindings.is_empty() && leader.input_ready.is_empty());
        let produced = leader.start(1).unwrap();
        assert_eq!(leader.collected[&1].len(), 4);
        assert_eq!(leader.input_ready[&1], 1);
        assert!(produced
            .iter()
            .any(|e| matches!(e,Effect::Trace(t) if t["event"]=="ordering_input_ready")));
        // Quorum at a future round enters all skipped indices in one handler.
        for id in [1, 2, 3] {
            let message = progress(5, id, &leader);
            leader.receive_ordering(2, message).unwrap();
        }
        assert_eq!(
            leader.observations.keys().copied().collect::<Vec<_>>(),
            [1, 2, 3, 4, 5, 6]
        );
        let old = leader.observations.clone();
        leader.tick(3).unwrap();
        assert_eq!(leader.observations, old);
        assert!(leader.input_ready.keys().all(|r| *r <= 4));
    }

    #[test]
    fn waiting_positive_base_keeps_collecting_and_retries_on_batch_or_obs() {
        for finish_with_data in [true, false] {
            let mut holders = [node(0), node(1), node(2)];
            let mut first = Vec::new();
            let mut second = Vec::new();
            for producer in [2, 3] {
                let mut p = node(producer);
                let a = p
                    .store
                    .produce(&p.key, p.id, payload(producer as u8))
                    .unwrap();
                let b = p
                    .store
                    .produce(&p.key, p.id, payload(producer as u8 + 10))
                    .unwrap();
                for h in &mut holders {
                    h.store.receive(a.clone()).unwrap();
                    h.store.receive(b.clone()).unwrap();
                }
                first.push(a);
                second.push(b);
            }
            let pool: Vec<_> = holders.iter_mut().map(|n| obs(n, 1)).collect();
            let base = genesis_binding(holders[0].store.config(), 1, 4);
            let (x, pi, _) = holders[0]
                .availability
                .try_construct(&base, &pool, &holders[0].store, None)
                .unwrap()
                .unwrap();
            let p = complete_proposal(1, x, pi);
            let cert = base_certificate(&p);
            let mut leader = node(1);
            leader.start(0).unwrap();
            leader
                .receive_ordering(0, wire::Message::Propose(p))
                .unwrap();
            for c in cert.cers {
                leader.receive_ordering(0, wire::Message::Cer(c)).unwrap();
            }
            let mut near = node(2);
            for record in &first {
                leader.store.receive(record.clone()).unwrap();
                near.store.receive(record.clone()).unwrap();
            }
            for id in [0, 2, 3] {
                let m = progress(1, id, &leader);
                leader.receive_ordering(1, m).unwrap();
            }
            let o = obs(&mut near, 2);
            leader.receive(1, 2, Message::Observation(o)).unwrap();
            let o = obs(&mut node(0), 2);
            leader.receive(1, 0, Message::Observation(o)).unwrap();
            assert_eq!(leader.bindings[&2].identity, 1);
            assert!(!leader.input_ready.contains_key(&2));
            leader.tick(900).unwrap();
            assert_eq!(leader.bindings[&2].identity, 1);
            assert!(!leader.input_ready.contains_key(&2));
            if finish_with_data {
                leader
                    .receive(901, 2, Message::Batch(second[0].clone()))
                    .unwrap();
            } else {
                let o = obs(&mut node(3), 2);
                leader.receive(901, 3, Message::Observation(o)).unwrap();
            }
            assert_eq!(leader.input_ready[&2], 901);
            assert_eq!(leader.bindings[&2].identity, 1);
            assert_eq!(
                leader.collected[&2].len(),
                if finish_with_data { 3 } else { 4 }
            );
        }
    }

    #[test]
    fn authenticated_base_settles_before_same_event_mute_expiry() {
        let schedule = OrderingSchedule::Recovery;
        let mut committee = node(0).committee;
        committee.bind_recovery(schedule.recovery_tag().unwrap(), 100, 4);
        let config = AvailabilityConfig::new(committee.clone(), 4).unwrap();
        let make_node = |id| {
            let mut n = Node::new(
                committee.clone(),
                id,
                wire::fixture_key(id),
                100,
                config.clone(),
                4,
            )
            .unwrap();
            n.ordering.configure_ordering(schedule).unwrap();
            n
        };
        let mut peers = [make_node(0), make_node(1), make_node(2)];
        let mut prepare = |base: &NamedBase| {
            let pool = peers
                .iter_mut()
                .map(|n| obs(n, base.round))
                .collect::<Vec<_>>();
            let (value, witness) = config
                .build_all_current(base, &pool, &peers[0].store)
                .unwrap();
            proposal_for(committee.context.clone(), base.round, value, witness)
        };
        let first = prepare(&genesis_binding(&config.mmr, 1, 4));
        let second = prepare(&NamedBase {
            round: 2,
            identity: 1,
            frontier: config.decode_descriptor(&first.value).unwrap().targets,
            authentication: wire::encode(&base_certificate(&first)).unwrap(),
        });
        let mut receiver = make_node(3);
        receiver.start(0).unwrap();
        for id in [1, 2] {
            receiver
                .receive_ordering(0, progress(2, id, &receiver))
                .unwrap();
        }
        // Leave the signed base certificate intact but corrupt the outer
        // value. Nothing from the invalid body may be imported.
        let mut bad = second.clone();
        bad.value.push(0);
        receiver
            .receive_ordering(199, wire::Message::Propose(bad))
            .unwrap();
        assert_eq!(receiver.ordering.committed(1), None);
        assert!(receiver.inherited_bases.is_empty());
        receiver
            .receive_ordering(200, wire::Message::Propose(second))
            .unwrap();
        let digest = wire::proposal_digest(&first.header.body);
        assert_eq!(receiver.ordering.committed(1), Some(digest));
        assert_eq!(
            receiver.ordering.terminal(1),
            crate::slot::Terminal::Cer(digest)
        );
        assert_eq!(receiver.ordered_at.get(&1), Some(&200));
        assert!(receiver.ordering.exclusion_proof(1).is_none());
    }

    #[test]
    fn recovery_fixes_first_quorum_on_greatest_constructible_base() {
        // The first two peers hold height 2 on two chains. The third peer
        // and the round-4 leader initially hold only height 1. Quorum OBS
        // with heights [2, 1, 1] cannot prove idle on either height-2 base
        // coordinate without the missing MMR links.
        for (schedule, expected_base) in [
            (OrderingSchedule::RecoveryTimers, 0),
            (OrderingSchedule::RecoveryStrict, 1),
            (OrderingSchedule::Recovery, 1),
            (OrderingSchedule::Recovery, 2),
        ] {
            let mut committee = node(0).committee;
            committee.bind_recovery(schedule.recovery_tag().unwrap(), 100, 4);
            assert!(AvailabilityConfig::new(committee.clone(), 8).is_err());
            let config = AvailabilityConfig::new(committee.clone(), 4).unwrap();
            let make_node = |id| {
                let mut n = Node::new(
                    committee.clone(),
                    id,
                    wire::fixture_key(id),
                    100,
                    config.clone(),
                    4,
                )
                .unwrap();
                n.ordering.configure_ordering(schedule).unwrap();
                n
            };
            let mut peers = [make_node(0), make_node(1), make_node(2)];
            let mut leader = make_node(3);
            let mut delayed = Vec::new();
            for id in [0, 1] {
                let mut source = make_node(id);
                let first = source
                    .store
                    .produce(&source.key, id, payload(id as u8))
                    .unwrap();
                let second = source
                    .store
                    .produce(&source.key, id, payload(id as u8 + 10))
                    .unwrap();
                for n in peers.iter_mut().chain([&mut leader]) {
                    n.store.receive(first.clone()).unwrap();
                }
                delayed.push(second);
            }
            let prepare = |peers: &mut [Node], base: &NamedBase| {
                let pool = peers
                    .iter_mut()
                    .map(|n| obs(n, base.round))
                    .collect::<Vec<_>>();
                let (value, witness) = config
                    .build_all_current(base, &pool, &peers[0].store)
                    .unwrap();
                proposal_for(committee.context.clone(), base.round, value, witness)
            };
            let genesis = |r| genesis_binding(&config.mmr, r, 4);
            let first = prepare(&mut peers, &genesis(1));
            let earlier = if expected_base == 0 {
                genesis(2)
            } else {
                // Learned solely via round 2's authenticated base certificate.
                NamedBase {
                    round: 2,
                    identity: 1,
                    frontier: config.decode_descriptor(&first.value).unwrap().targets,
                    authentication: wire::encode(&base_certificate(&first)).unwrap(),
                }
            };
            for record in &delayed {
                for peer in &mut peers[..2] {
                    peer.store.receive(record.clone()).unwrap();
                }
                if expected_base == 2 {
                    leader.store.receive(record.clone()).unwrap();
                }
            }
            let second = prepare(&mut peers, &earlier);
            let third = prepare(&mut peers, &genesis(3));
            let certify = |leader: &mut Node, now, proposal: wire::Proposal| {
                let cert = base_certificate(&proposal);
                leader
                    .receive_ordering(now, wire::Message::Propose(proposal))
                    .unwrap();
                for cer in cert.cers {
                    leader
                        .receive_ordering(now, wire::Message::Cer(cer))
                        .unwrap();
                }
            };
            leader.start(0).unwrap();
            certify(&mut leader, 1, second);
            assert_eq!(leader.choose_base(4).unwrap().identity, 2);

            // All peers report before leader entry. Preserve the first two
            // distinct remote arrivals, reserving the last seat for self.
            for i in [2, 0, 1] {
                let o = obs(&mut peers[i], 4);
                leader.receive(2, i as Id, Message::Observation(o)).unwrap();
            }
            assert!(!leader.input_ready.contains_key(&4));
            for id in [0, 1, 2] {
                leader
                    .receive_ordering(3, progress(3, id, &leader))
                    .unwrap();
            }
            assert_eq!(leader.input_ready[&4], 3);
            assert!(!leader.ordering.input_preparation_ready(4)); // history still pending
            let (value, witness) = leader.ordering.prepared_input(4).unwrap();
            assert!(config.q(4, value, witness));
            assert_eq!(config.decode_descriptor(value).unwrap().base, expected_base);
            let proof: AvailabilityProof = committee.decode(witness).unwrap();
            assert_eq!(
                proof.pool.iter().map(|o| o.signer).collect::<Vec<_>>(),
                [0, 2, 3]
            );
            let fixed = (value.to_vec(), witness.to_vec());
            assert_eq!(
                leader.construction_metrics.rejected_bases,
                u64::from(expected_base < 2)
            );
            assert_eq!(
                leader.construction_metrics.genesis_fallbacks,
                u64::from(expected_base == 0)
            );
            certify(&mut leader, 4, third);
            for record in delayed {
                leader
                    .receive(5, record.header.body.producer, Message::Batch(record))
                    .unwrap();
            }
            assert_eq!(leader.choose_base(4).unwrap().identity, 3);
            assert_eq!(
                leader.ordering.prepared_input(4),
                Some((fixed.0.as_slice(), fixed.1.as_slice()))
            );
            assert_eq!(leader.construction_metrics.completed_constructions, 1);
        }
    }
    #[test]
    fn incoming_size_guard_matches_bounded_encoding_before_mutation() {
        let mut source = node(1);
        let mut receiver = node(0);
        let mut record = source
            .store
            .produce(&source.key, source.id, payload(1))
            .unwrap();
        record.payload = vec![0; wire::MAX_WIRE_BYTES];
        let message = Message::Batch(record);
        let error = wire::encode(&message).unwrap_err();
        assert_eq!(receiver.receive(0, 1, message).unwrap_err(), error);
        assert_eq!(receiver.store.record_count(), 0);
        assert!(receiver.pending_input_rounds.is_empty());
    }
    fn deliver(
        node: &mut Node,
        round: u64,
        targets: Vec<Checkpoint>,
    ) -> Result<Vec<Effect>, String> {
        let base = genesis_binding(node.store.config(), round, 4);
        let x = Descriptor {
            base: base.identity,
            frontier: base.frontier.clone(),
            freezes: vec![false; targets.len()],
            targets,
        };
        node.accept_ordering(
            round,
            vec![OrderingEffect::Deliver(Delivery {
                round,
                digest: [round as u8; 32],
                value: wire::encode(&x).unwrap(),
            })],
        )
    }
    #[test]
    fn causal_trace_does_not_change_both_layer_effects_or_fixed_inputs() {
        let mut traced = node(0);
        let mut plain = node(0);
        let trace = CausalTrace::for_test();
        traced.enable_causal_trace(trace.clone());
        let compare = |a: Vec<Effect>, b: Vec<Effect>| {
            assert_eq!(format!("{a:?}"), format!("{b:?}"));
        };
        let first_batch = traced.produce(0, payload(1)).unwrap();
        let record = match &first_batch[0] {
            Effect::Send {
                message: Message::Batch(record),
                ..
            } => record.clone(),
            _ => panic!("missing first batch broadcast"),
        };
        compare(first_batch, plain.produce(0, payload(1)).unwrap());
        compare(
            traced.produce(0, payload(2)).unwrap(),
            plain.produce(0, payload(2)).unwrap(),
        );
        let a = traced.start(1).unwrap();
        let b = plain.start(1).unwrap();
        compare(a, b);
        for signer in [1, 2] {
            let mut observer = node(signer);
            // Only the first batch is present at a second signer when the pool freezes.
            if signer == 1 {
                let remote = CausalTrace::for_test();
                observer.enable_causal_trace(remote.clone());
                observer
                    .receive(1, 0, Message::Batch(record.clone()))
                    .unwrap();
                let page = remote.page(0, 128).unwrap();
                let stored = page["events"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|e| e["event"] == "batch_stored")
                    .unwrap();
                assert_eq!(
                    stored["detail"]["exact_batch_id"],
                    json!(record_digest(&record))
                );
                assert_eq!(stored["detail"]["inserted"], true);
                assert!(stored["start_us"].as_u64() <= stored["at_us"].as_u64());
            }
            let observation = observer
                .start(2)
                .unwrap()
                .into_iter()
                .find_map(|e| match e {
                    Effect::Send {
                        message: m @ Message::Observation(_),
                        ..
                    } => Some(m),
                    _ => None,
                })
                .unwrap();
            compare(
                traced.receive(2, signer, observation.clone()).unwrap(),
                plain.receive(2, signer, observation).unwrap(),
            );
        }
        for signer in [1, 2] {
            let prog = wire::Message::Prog(wire::sign(
                &wire::fixture_key(signer),
                signer,
                wire::Statement {
                    context: traced.committee.context.clone(),
                    kind: wire::Kind::Prog,
                    round: 2,
                    digest: None,
                },
            ));
            compare(
                traced.receive_ordering(3, prog.clone()).unwrap(),
                plain.receive_ordering(3, prog).unwrap(),
            );
        }
        assert_eq!(traced.ordering.snapshot(), plain.ordering.snapshot());
        assert_eq!(traced.observations, plain.observations);
        assert_eq!(traced.input_ready, plain.input_ready);
        assert_eq!(traced.pending_input_rounds, plain.pending_input_rounds);
        assert_eq!(traced.executed, plain.executed);
        assert_eq!(traced.state_hash(), plain.state_hash());
        let page = trace.page(0, 1024).unwrap();
        let events = page["events"].as_array().unwrap();
        let event = |kind| {
            events
                .iter()
                .find(|e| e["event"] == kind && e["round"] == 1)
                .unwrap()
        };
        let selection = &event("input_membership")["detail"];
        assert_eq!(selection["local_heights"], json!([2, 0, 0, 0]));
        assert_eq!(selection["target_heights"], json!([1, 0, 0, 0]));
        assert_eq!(selection["selected_checkpoints"][0]["height"], 1);
        assert_eq!(
            event("observation_fixed")["detail"]["heights"],
            json!([2, 0, 0, 0])
        );
        let emitted = events
            .iter()
            .find(|e| {
                e["event"] == "ordering_outbox"
                    && e["detail"]["kind"] == "PROPOSE"
                    && e["round"] == 1
            })
            .unwrap();
        assert_eq!(selection["value_hash"], emitted["detail"]["value_hash"]);
        assert_eq!(
            emitted["detail"]["digest"],
            event("proposal_validated")["detail"]["digest"]
        );
        let counts = trace.summary()["counts"].clone();
        for event in [
            "admission",
            "observation_fixed",
            "input_fixed",
            "proposal_ready",
            "proposal_assembled",
            "ordering_outbox",
            "dissemination_outbox",
        ] {
            assert!(counts[event].as_u64().unwrap_or(0) > 0, "missing {event}");
        }
    }

    #[test]
    fn observation_never_resigns_after_later_payload() {
        let mut n = node(0);
        n.produce(0, payload(1)).unwrap();
        n.start(1).unwrap();
        let signed = n.observations[&1].clone();
        n.produce(2, payload(2)).unwrap();
        assert!(n.observe_entry(3, 1).unwrap().is_empty());
        assert_eq!(n.observations[&1], signed);
        assert_eq!(signed.body.coordinates[0].height, 1);
        assert!(n.store.custody_count() > 0);
    }
    #[test]
    fn synchronous_produce_retry_latches_admitted_output_before_own_ready_publication() {
        use crate::workload::{self, AdmissionReceipt};
        use std::sync::{Arc, Mutex};
        let instance = [88; 32];
        let bytes = wire::encode(&vec![workload::transaction(instance, 0, 0, 8)]).unwrap();
        let mut source = node(0);
        source.produce(0, bytes.clone()).unwrap();
        let mut full = node(0);
        let mut compact = node(0);
        full.observe_output_from(Instant::now()).unwrap();
        let a = Arc::new(Mutex::new(AdmissionReceipt::new(1)));
        let b = Arc::new(Mutex::new(AdmissionReceipt::new(1)));
        for (node, receipt) in [(&mut full, a.clone()), (&mut compact, b.clone())] {
            receipt.lock().unwrap().admitted.insert(0);
            node.observe_output_receipts(move |_, append| {
                let mut receipt = receipt.lock().unwrap();
                append();
                receipt.materialized(0);
            });
        }
        let mut targets = genesis(&full);
        targets[0] = source.store.checkpoints(0).pop().unwrap();
        deliver(&mut full, 1, targets.clone()).unwrap();
        deliver(&mut compact, 1, targets).unwrap();
        assert!(full.executed.is_empty());
        assert!(compact.executed.is_empty());
        let left = full.produce(2, bytes.clone()).unwrap();
        let right = compact.produce(2, bytes).unwrap();
        assert_eq!(format!("{left:?}"), format!("{right:?}"));
        assert_eq!(full.executed, compact.executed);
        assert_eq!(full.executed.len(), 1);
        for receipt in [&a, &b] {
            let mut receipt = receipt.lock().unwrap();
            assert_eq!(receipt.ready.ones, 0);
            assert_eq!(receipt.completed.ones, 1);
            receipt.mark_ready(0);
            assert_eq!(receipt.ready_pending, 0);
        }
    }
    #[test]
    fn full_and_compact_receipts_preserve_execution_and_latch_before_publication() {
        use crate::workload::{self, AdmissionReceipt};
        use std::sync::{Arc, Mutex};
        let instance = [77; 32];
        let normal = workload::transaction(instance, 0, 0, 8);
        let preplayed = workload::transaction(instance, 0, 1, 8);
        let mut wrong = workload::transaction(instance, 0, 2, 8);
        wrong.bytes[20] ^= 1;
        let mut source = node(1);
        source
            .produce(
                0,
                wire::encode(&vec![normal.clone(), preplayed, wrong, normal]).unwrap(),
            )
            .unwrap();
        source
            .produce(0, wire::encode(&Vec::<Transaction>::new()).unwrap())
            .unwrap();
        source.produce(0, vec![255]).unwrap(); // Exact malformed application no-op.
        let mut full = node(0);
        let mut compact = node(0);
        full.observe_output_from(Instant::now()).unwrap();
        let a = Arc::new(Mutex::new(AdmissionReceipt::new(3)));
        let b = Arc::new(Mutex::new(AdmissionReceipt::new(3)));
        for (node, receipt) in [(&mut full, a.clone()), (&mut compact, b.clone())] {
            {
                let mut r = receipt.lock().unwrap();
                r.admitted.insert(0);
                r.mark_ready(0);
            }
            node.track_workload(instance);
            node.observe_workload_receipts(move |metadata, append| {
                if let Some((origin, seq, bytes)) = metadata {
                    if origin == 0 && seq < 3 && bytes == 8 {
                        let mut membership = receipt.lock().unwrap();
                        append();
                        membership.materialized(seq);
                        return;
                    }
                }
                append();
            });
        }
        let mut targets = genesis(&full);
        targets[1] = source.store.checkpoints(1).pop().unwrap();
        assert_eq!(
            format!("{:?}", deliver(&mut full, 1, targets.clone()).unwrap()),
            format!("{:?}", deliver(&mut compact, 1, targets.clone()).unwrap())
        );
        for part in source
            .store
            .serve_parts(&genesis(&full)[1], &targets[1])
            .unwrap()
        {
            assert_eq!(
                format!(
                    "{:?}",
                    full.receive(2, 1, Message::DataPart(part.clone())).unwrap()
                ),
                format!(
                    "{:?}",
                    compact.receive(2, 1, Message::DataPart(part)).unwrap()
                )
            );
        }
        // Independent ingress can advance before Runtime publishes handler
        // effects. The append callback already froze preplay eligibility.
        for receipt in [&a, &b] {
            let mut r = receipt.lock().unwrap();
            r.admitted.insert(1);
            r.mark_ready(1);
            assert_eq!(r.completed.ones, 1);
            assert!(!r.completed.contains(1));
            assert!(!r.seen_output.contains(2));
        }
        assert_eq!(full.executed, compact.executed);
        assert_eq!(full.materialized_batches, compact.materialized_batches);
        assert_eq!(full.executed.len(), 3);
        let expected = vec![Some((0, 0, 8)), Some((0, 1, 8)), None];
        assert_eq!(full.take_workload_metadata(), expected);
        assert_eq!(compact.take_workload_metadata(), expected);
        assert!(full.take_workload_metadata().is_empty());
        assert_eq!(full.materialized_batches.len(), 3);
        assert_eq!(full.output_observed_us.len(), 3);
        assert!(compact.output_observed_us.is_empty());
        assert!(compact.batch_observed_us.is_empty());
        assert_eq!(
            full.executed
                .iter()
                .fold(workload::output_seed(), workload::output_step),
            compact
                .executed
                .iter()
                .fold(workload::output_seed(), workload::output_step)
        );
        assert_eq!(
            full.materialized_batches
                .iter()
                .fold(workload::batch_seed(), workload::batch_step),
            compact
                .materialized_batches
                .iter()
                .fold(workload::batch_seed(), workload::batch_step)
        );
        assert_ne!(
            compact.materialized_batches[..1]
                .iter()
                .fold(workload::batch_seed(), workload::batch_step),
            compact
                .materialized_batches
                .iter()
                .fold(workload::batch_seed(), workload::batch_step)
        );
    }
    #[test]
    fn append_observer_tracks_verified_output_without_changing_log_or_effects() {
        let mut source = node(1);
        source.produce(0, payload(1)).unwrap();
        let mut plain = node(0);
        let mut observed = node(0);
        let clock = Instant::now();
        observed.observe_output_from(clock).unwrap();
        let mut targets = genesis(&plain);
        targets[1] = source.store.checkpoints(1).pop().unwrap();
        let a = deliver(&mut plain, 1, targets.clone()).unwrap();
        let b = deliver(&mut observed, 1, targets.clone()).unwrap();
        assert_eq!(format!("{a:?}"), format!("{b:?}"));
        assert!(observed.output_observed_us.is_empty());
        let part = source
            .store
            .serve_parts(&genesis(&plain)[1], &targets[1])
            .unwrap()
            .remove(0);
        let a = plain
            .receive(2, 1, Message::DataPart(part.clone()))
            .unwrap();
        let b = observed
            .receive(2, 1, Message::DataPart(part.clone()))
            .unwrap();
        let after = clock.elapsed().as_micros() as u64;
        assert_eq!(format!("{a:?}"), format!("{b:?}"));
        assert_eq!(plain.executed, observed.executed);
        assert_eq!(plain.materialized_batches, observed.materialized_batches);
        assert!(plain.output_observed_us.is_empty());
        assert_eq!(observed.output_observed_us.len(), 1);
        assert_eq!(observed.batch_observed_us.len(), 1);
        assert!(observed.output_observed_us[0] <= observed.batch_observed_us[0]);
        assert!(observed.batch_observed_us[0] <= after);
        observed.receive(3, 1, Message::DataPart(part)).unwrap();
        assert_eq!(observed.output_observed_us.len(), 1);
        assert!(observed.observe_output_from(clock).is_err());
    }
    #[test]
    fn invalid_data_is_atomic_and_valid_retry_materializes_once() {
        let mut source = node(1);
        let mut receiver = node(0);
        source.produce(0, payload(1)).unwrap();
        let mut targets = genesis(&receiver);
        targets[1] = source.store.checkpoints(1).pop().unwrap();
        let effects = deliver(&mut receiver, 1, targets.clone()).unwrap();
        assert!(effects.iter().any(|e| matches!(
            e,
            Effect::Send {
                message: Message::Fetch { .. },
                ..
            }
        )));
        let part = source
            .store
            .serve_parts(&genesis(&receiver)[1], &targets[1])
            .unwrap()
            .remove(0);
        let mut bad = part.clone();
        bad.data.records[0].payload[0] ^= 1;
        assert!(receiver.receive(2, 1, Message::DataPart(bad)).is_err());
        assert!(receiver.executed.is_empty());
        assert_eq!(receiver.store.record_count(), 0);
        let mut wrong = part.clone();
        wrong.requested_to = wrong.requested_from.clone();
        assert!(receiver.receive(2, 1, Message::DataPart(wrong)).is_err());
        receiver
            .receive(2, 1, Message::DataPart(part.clone()))
            .unwrap();
        assert_eq!(receiver.executed.len(), 1);
        receiver.receive(3, 1, Message::DataPart(part)).unwrap();
        assert_eq!(receiver.executed.len(), 1);
        assert_eq!(receiver.executed_rounds, [1]);
    }

    #[test]
    fn leader_proposes_a_witnessed_batch_before_fetching_its_payload() {
        let mut leader = node(0);
        let mut producer = node(1);
        let mut witness = node(2);
        let record = producer
            .store
            .produce(&producer.key, 1, payload(7))
            .unwrap();
        witness.store.receive(record.clone()).unwrap();
        let target = producer.store.observation_frontier()[1].clone();

        leader.start(0).unwrap();
        let first = obs(&mut producer, 1);
        leader.receive(1, 1, Message::Observation(first)).unwrap();
        let second = obs(&mut witness, 1);
        let proposal = leader
            .receive(1, 2, Message::Observation(second))
            .unwrap()
            .into_iter()
            .find_map(|e| match e {
                Effect::Ordering(OrderingEffect::Send {
                    message: wire::Message::Propose(p),
                    ..
                }) => Some(p),
                _ => None,
            })
            .expect("leader broadcasts the proposal after its third observation");
        let descriptor = leader
            .availability
            .decode_descriptor(&proposal.value)
            .unwrap();
        assert_eq!(descriptor.targets[1], target);
        assert_eq!(leader.store.record_count(), 0);

        let mut requests = Vec::new();
        for cer in base_certificate(&proposal).cers {
            for effect in leader.receive_ordering(2, wire::Message::Cer(cer)).unwrap() {
                if let Effect::Send {
                    to: Some(id),
                    message: fetch @ Message::Fetch { .. },
                } = effect
                {
                    requests.push((id, fetch));
                }
            }
        }
        requests.sort_by_key(|(id, _)| *id);
        assert_eq!(
            requests.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            [1, 2]
        );
        assert!(leader.materialized_batches.is_empty());
        let (_, fetch) = requests.pop().unwrap();
        let reply = witness
            .receive(3, 0, fetch)
            .unwrap()
            .into_iter()
            .find_map(|e| match e {
                Effect::Send {
                    to: Some(0),
                    message: reply @ Message::DataPart(_),
                } => Some(reply),
                _ => None,
            })
            .unwrap();
        leader.receive(4, 2, reply).unwrap();
        assert_eq!(
            leader
                .executed
                .iter()
                .map(|e| e.batch_digest)
                .collect::<Vec<_>>(),
            [record_digest(&record)]
        );
        assert_eq!(leader.materialized_batches.len(), 1);
        assert_eq!(leader.materialized_batches[0].payload, record.payload);
    }

    #[test]
    fn fetch_waits_for_payload_and_serves_once_even_with_duplicates() {
        let mut holder = node(0);
        let mut producer = node(1);
        producer.produce(0, payload(2)).unwrap();
        let base = genesis(&holder)[1].clone();
        let target = producer.store.checkpoints(1).pop().unwrap();
        let request = Message::Fetch {
            base: base.clone(),
            target: target.clone(),
        };
        assert!(holder.receive(0, 2, request.clone()).unwrap().is_empty());
        assert_eq!(holder.pending_requests.len(), 1);
        let data = producer.store.serve(&base, &target).unwrap();
        let effects = holder
            .receive(1, 1, Message::Batch(data.records[0].clone()))
            .unwrap();
        assert_eq!(
            effects
                .iter()
                .filter(|e| matches!(
                    e,
                    Effect::Send {
                        message: Message::DataPart(_),
                        ..
                    }
                ))
                .count(),
            1
        );
        assert!(holder.receive(2, 2, request).unwrap().is_empty());
        assert_eq!(holder.served_count(), 1);
        assert!(holder.pending_requests.is_empty());
        // An equal unknown endpoint has no payload obligation, but still needs
        // an authenticated boundary to construct a DATA response.
        let mut other = node(0);
        assert!(other
            .receive(
                0,
                2,
                Message::Fetch {
                    base: target.clone(),
                    target
                }
            )
            .unwrap()
            .is_empty());
        assert_eq!(other.pending_requests.len(), 1);
    }
    fn genesis(node: &Node) -> Vec<Checkpoint> {
        genesis_binding(node.store.config(), 1, 4).frontier
    }
    fn deliver_with_base(
        node: &mut Node,
        round: u64,
        base: u64,
        frontier: Vec<Checkpoint>,
        targets: Vec<Checkpoint>,
    ) -> Result<Vec<Effect>, String> {
        let descriptor = Descriptor {
            base,
            frontier,
            freezes: vec![false; targets.len()],
            targets,
        };
        node.accept_ordering(
            round,
            vec![OrderingEffect::Deliver(Delivery {
                round,
                digest: [round as u8; 32],
                value: wire::encode(&descriptor).unwrap(),
            })],
        )
    }
    fn copy_suffix(destination: &mut Node, source: &Node, target: &Checkpoint) {
        let base = mmr::genesis(source.store.config(), target.producer);
        destination
            .store
            .accept_data(&source.store.serve(&base, target).unwrap())
            .unwrap();
    }
    fn valid_input(base: &NamedBase, source: &Node, target: &Checkpoint) -> (Vec<u8>, Vec<u8>) {
        let mut holders = [node(0), node(1), node(2)];
        let mut pool = Vec::new();
        for holder in &mut holders {
            copy_suffix(holder, source, target);
            pool.push(
                holder
                    .availability
                    .observe(
                        base.round,
                        holder.id,
                        &wire::fixture_key(holder.id),
                        &mut holder.store,
                    )
                    .unwrap(),
            );
        }
        let (value, witness, _) = holders[0]
            .availability
            .try_construct(base, &pool, &holders[0].store, None)
            .unwrap()
            .unwrap();
        assert!(source.availability.q(base.round, &value, &witness));
        let descriptor: Descriptor = wire::decode(&value).unwrap();
        assert_eq!(descriptor.targets[target.producer as usize], *target);
        (value, witness)
    }
    fn complete_proposal(round: u64, value: Vec<u8>, witness: Vec<u8>) -> wire::Proposal {
        proposal_for(node(0).committee.context, round, value, witness)
    }
    fn proposal_for(
        context: wire::Context,
        round: u64,
        value: Vec<u8>,
        witness: Vec<u8>,
    ) -> wire::Proposal {
        let history = crate::history::History::Empty;
        let header = wire::Header {
            context,
            round,
            value_hash: wire::hash(&value),
            witness_hash: wire::hash(&witness),
            history_hash: wire::hash(&history),
            entries: crate::history::project(round, &history),
        };
        let leader = ((round - 1) % 4) as Id;
        wire::Proposal {
            header: wire::sign(&wire::fixture_key(leader), leader, header),
            value,
            witness,
            history,
        }
    }
    fn base_certificate(proposal: &wire::Proposal) -> BaseCertificate {
        let digest = wire::proposal_digest(&proposal.header.body);
        let cers = (0..3)
            .map(|id| {
                wire::sign(
                    &wire::fixture_key(id),
                    id,
                    wire::Statement {
                        context: proposal.header.body.context.clone(),
                        kind: wire::Kind::Cer,
                        round: proposal.header.body.round,
                        digest: Some(digest),
                    },
                )
            })
            .collect();
        BaseCertificate {
            header: proposal.header.clone(),
            value: proposal.value.clone(),
            cers,
        }
    }
    #[test]
    fn certificate_received_inside_a_valid_proposal_can_anchor_the_next_input() {
        let mut producer = node(3);
        producer.produce(0, payload(1)).unwrap();
        let checkpoint = producer.store.checkpoints(3).pop().unwrap();
        let genesis = genesis_binding(producer.store.config(), 1, 4);
        let (x, pi) = valid_input(&genesis, &producer, &checkpoint);
        let first = complete_proposal(1, x, pi);
        let descriptor: Descriptor = wire::decode(&first.value).unwrap();
        let base = NamedBase {
            round: 2,
            identity: 1,
            frontier: descriptor.targets,
            authentication: wire::encode(&base_certificate(&first)).unwrap(),
        };
        let (x, pi) = valid_input(&base, &producer, &checkpoint);
        let mut receiver = node(2);
        receiver
            .receive_ordering(0, wire::Message::Propose(complete_proposal(2, x, pi)))
            .unwrap();
        assert_eq!(receiver.choose_base(1).unwrap().identity, 0);
        let next = receiver.choose_base(3).unwrap();
        assert_eq!(next.identity, 1);
        assert_eq!(next.round, 3);
        assert_eq!(next.authentication, base.authentication);
    }
    #[test]
    fn q_valid_forks_with_authenticated_base_materialize_same_log_everywhere() {
        let mut alpha = node(3);
        let mut beta = node(3);
        alpha.produce(0, payload(1)).unwrap();
        beta.produce(0, payload(1)).unwrap();
        alpha.produce(0, payload(2)).unwrap();
        let a2 = alpha.store.checkpoints(3).pop().unwrap();
        alpha.produce(0, payload(3)).unwrap();
        let a3 = alpha.store.checkpoints(3).pop().unwrap();
        beta.produce(0, payload(4)).unwrap();
        let b2 = beta.store.checkpoints(3).pop().unwrap();
        let base1 = genesis_binding(alpha.store.config(), 1, 4);
        let (x1, pi1) = valid_input(&base1, &alpha, &a2);
        let first = complete_proposal(1, x1, pi1);
        let descriptor: Descriptor = wire::decode(&first.value).unwrap();
        let base2 = NamedBase {
            round: 2,
            identity: 1,
            frontier: descriptor.targets,
            authentication: wire::encode(&base_certificate(&first)).unwrap(),
        };
        let (x2, pi2) = valid_input(&base2, &alpha, &a3);
        let second = complete_proposal(2, x2, pi2);
        let base3 = genesis_binding(alpha.store.config(), 3, 4);
        let (x3, pi3) = valid_input(&base3, &beta, &b2);
        let third = complete_proposal(3, x3, pi3);
        let mut replicas = [node(0), node(1), node(2), node(3)];
        for replica in &mut replicas {
            // Every input is a complete, signed proposal with genuine current
            // observations, MMR proofs, and immutable Q validation. Delivery below
            // isolates the deterministic output contract from ordering scheduling.
            copy_suffix(replica, &alpha, &a3);
            copy_suffix(replica, &beta, &b2);
            for proposal in [&first, &second, &third] {
                replica
                    .committee
                    .verify_proposal(proposal, |r, x, pi| replica.availability.q(r, x, pi))
                    .unwrap();
                let round = proposal.header.body.round;
                replica
                    .accept_ordering(
                        round,
                        vec![OrderingEffect::Deliver(Delivery {
                            round,
                            digest: wire::proposal_digest(&proposal.header.body),
                            value: proposal.value.clone(),
                        })],
                    )
                    .unwrap();
            }
            assert_eq!(
                replica
                    .materialized_batches
                    .iter()
                    .map(|b| b.header.height)
                    .collect::<Vec<_>>(),
                [1, 2, 3]
            );
            assert_eq!(
                replica
                    .executed
                    .iter()
                    .map(|e| e.transaction[0])
                    .collect::<Vec<_>>(),
                [1, 2, 3]
            );
            assert_eq!(replica.cumulative_heights()[3], 3);
        }
        for replica in &replicas[1..] {
            assert_eq!(
                replica.materialized_batches,
                replicas[0].materialized_batches
            );
            assert_eq!(replica.executed, replicas[0].executed);
            assert_eq!(replica.state_hash(), replicas[0].state_hash());
        }
    }
    #[test]
    fn fetch_contacts_the_selected_witnesses_or_all_on_descriptor_only_delivery() {
        let mut producer = node(2);
        producer.produce(0, payload(1)).unwrap();
        let target = producer.store.observation_frontier()[2].clone();
        let base = genesis_binding(producer.store.config(), 1, 4);
        let (value, proof) = valid_input(&base, &producer, &target);
        let p = complete_proposal(1, value.clone(), proof.clone());
        let pi: AvailabilityProof = wire::decode(&proof).unwrap();
        let mut ids = pi.witness_ids(2).unwrap();
        ids.sort();
        let digest = wire::proposal_digest(&p.header.body);
        for knows_proof in [true, false] {
            let mut voter = node(3);
            if knows_proof {
                voter
                    .receive_ordering(0, wire::Message::Propose(p.clone()))
                    .unwrap();
            }
            let event = OrderingEffect::Deliver(Delivery {
                round: 1,
                digest,
                value: value.clone(),
            });
            let effects = voter.accept_ordering(1, vec![event]).unwrap();
            let mut recipients: Vec<_> = effects
                .iter()
                .filter_map(|e| {
                    if let Effect::Send {
                        to,
                        message: Message::Fetch { .. },
                    } = e
                    {
                        Some(*to)
                    } else {
                        None
                    }
                })
                .collect();
            recipients.sort();
            assert_eq!(
                recipients,
                if knows_proof {
                    ids.iter().copied().map(Some).collect()
                } else {
                    vec![None]
                }
            );
            assert!(voter.tick(2).unwrap().iter().all(|e| !matches!(
                e,
                Effect::Send {
                    message: Message::Fetch { .. },
                    ..
                }
            )));
        }
    }
    #[test]
    fn greatest_complete_earlier_certificate_is_eligible_before_payload_execution() {
        let mut source = node(3);
        source.produce(0, payload(1)).unwrap();
        let target = source.store.checkpoints(3).pop().unwrap();
        let mut receiver = node(2);
        for round in [1, 2] {
            let base = genesis_binding(source.store.config(), round, 4);
            let (value, witness) = valid_input(&base, &source, &target);
            let proposal = complete_proposal(round, value, witness);
            let cert = base_certificate(&proposal);
            receiver
                .ordering
                .receive(0, wire::Message::Propose(proposal))
                .unwrap();
            for cer in cert.cers {
                receiver
                    .ordering
                    .receive(0, wire::Message::Cer(cer))
                    .unwrap();
            }
        }
        assert_eq!(receiver.store.record_count(), 0);
        assert!(receiver.executed.is_empty());
        assert_eq!(receiver.choose_base(2).unwrap().identity, 1);
        let chosen = receiver.choose_base(3).unwrap();
        assert_eq!(chosen.identity, 2);
        assert_eq!(chosen.frontier[3], target);
        receiver.availability.verify_named_base(&chosen).unwrap();
        // OBS is always rooted in the signer's own persisted prefix.
        let signed = obs(&mut receiver, 3);
        assert_eq!(signed.body.coordinates[3], genesis(&receiver)[3]);
        assert_eq!(receiver.store.record_count(), 0);
    }
    #[test]
    fn earlier_height_conflict_freezes_the_chain_and_preserves_the_original_branch() {
        let mut n = node(0);
        let mut alpha = node(3);
        let mut beta = node(3);
        // Same first batch, then different signed records at equal heights.
        alpha.produce(0, payload(1)).unwrap();
        beta.produce(0, payload(1)).unwrap();
        alpha.produce(0, payload(2)).unwrap();
        let a2 = alpha.store.checkpoints(3).pop().unwrap();
        alpha.produce(0, payload(3)).unwrap();
        let a3 = alpha.store.checkpoints(3).pop().unwrap();
        beta.produce(0, payload(4)).unwrap();
        let b2 = beta.store.checkpoints(3).pop().unwrap();
        copy_suffix(&mut n, &alpha, &a3);
        copy_suffix(&mut n, &beta, &b2);
        let mut targets = genesis(&n);
        targets[3] = a2.clone();
        deliver(&mut n, 1, targets.clone()).unwrap();
        let mut higher = targets.clone();
        higher[3] = a3;
        // A different authenticated base selects just the next alpha suffix.
        deliver_with_base(&mut n, 2, 1, targets.clone(), higher.clone()).unwrap();
        assert_eq!(n.cumulative_heights()[3], 3);
        let mut lower = genesis(&n);
        lower[3] = b2;
        deliver(&mut n, 3, lower.clone()).unwrap();
        assert_eq!(n.cumulative_heights()[3], 3);
        assert_eq!(
            n.executed
                .iter()
                .map(|e| e.transaction[0])
                .collect::<Vec<_>>(),
            [1, 2, 3]
        );
        assert_eq!(
            n.materialized_batches
                .iter()
                .map(|b| b.header.height)
                .collect::<Vec<_>>(),
            [1, 2, 3]
        );
        let before = n.state_hash();
        // Duplicate deliveries and overlapping already-emitted suffixes are no-ops.
        deliver(&mut n, 3, lower).unwrap();
        deliver(&mut n, 4, higher).unwrap();
        assert_eq!(n.materialized_batches.len(), 3);
        assert!(n.frozen[3]);
        assert_eq!(n.state_hash(), before);
        assert_eq!(n.executed_rounds, [1, 2, 3, 4]);
    }
    #[test]
    fn equal_height_fork_freezes_even_with_repeated_transaction_ids() {
        let mut n = node(0);
        let mut alpha = node(3);
        let mut beta = node(3);
        alpha.produce(0, payload(1)).unwrap();
        let transactions = vec![Transaction {
            id: [1; 32],
            bytes: vec![99; 4],
        }];
        beta.produce(0, wire::encode(&transactions).unwrap())
            .unwrap();
        for (round, source) in [(1, &alpha), (2, &beta)] {
            let target = source.store.checkpoints(3).pop().unwrap();
            copy_suffix(&mut n, source, &target);
            let mut targets = genesis(&n);
            targets[3] = target;
            deliver(&mut n, round, targets).unwrap();
        }
        assert_eq!(n.materialized_batches.len(), 1);
        assert_eq!(n.executed.len(), 1);
        assert_eq!(n.cumulative_heights()[3], 1);
        assert!(n.frozen[3]);
    }
    #[test]
    fn malformed_byzantine_payload_is_logged_and_honest_execution_continues() {
        let mut n = node(0);
        let mut faulty = node(3);
        faulty.produce(0, vec![0xff]).unwrap();
        let target = faulty.store.checkpoints(3).pop().unwrap();
        copy_suffix(&mut n, &faulty, &target);
        let mut targets = genesis(&n);
        targets[3] = target;
        deliver(&mut n, 1, targets).unwrap();
        assert_eq!(n.materialized_batches.len(), 1);
        assert!(n.executed.is_empty());
        n.produce(0, payload(1)).unwrap();
        let mut targets = genesis(&n);
        targets[0] = n.store.checkpoints(0).pop().unwrap();
        deliver(&mut n, 2, targets).unwrap();
        assert_eq!(n.materialized_batches.len(), 2);
        assert_eq!(n.executed.len(), 1);
        assert_eq!(n.executed_rounds, [1, 2]);
    }
    #[test]
    fn longer_divergent_suffix_freezes_and_never_fetches_again() {
        let mut n = node(0);
        let mut alpha = node(3);
        let mut beta = node(3);
        for i in [1, 2] {
            alpha.produce(0, payload(i)).unwrap();
        }
        for i in [1, 3, 4] {
            beta.produce(0, payload(i)).unwrap();
        }
        let mut a = genesis(&n);
        a[3] = alpha.store.checkpoints(3).pop().unwrap();
        let mut b = genesis(&n);
        b[3] = beta.store.checkpoints(3).pop().unwrap();
        copy_suffix(&mut n, &alpha, &a[3]);
        deliver(&mut n, 1, a).unwrap();
        // Above H, compare the reconstructed checkpoint at H after fetching.
        assert!(deliver(&mut n, 2, b.clone())
            .unwrap()
            .iter()
            .any(|e| matches!(
                e,
                Effect::Send {
                    message: Message::Fetch { .. },
                    ..
                }
            )));
        assert!(!n.frozen[3]);
        let data = beta.store.serve(&genesis(&n)[3], &b[3]).unwrap();
        n.receive(2, 3, Message::Data(data)).unwrap();
        assert!(n.frozen[3]);
        assert_eq!(n.cumulative_heights()[3], 2);
        assert_eq!(n.materialized_batches.len(), 2);
        beta.produce(0, payload(5)).unwrap();
        b[3] = beta.store.checkpoints(3).pop().unwrap();
        assert!(!deliver(&mut n, 3, b).unwrap().iter().any(|e| matches!(
            e,
            Effect::Send {
                message: Message::Fetch { .. },
                ..
            }
        )));
        assert_eq!(n.executed_rounds, [1, 2, 3]);
    }

    #[test]
    fn ordered_freeze_skips_even_a_later_unavailable_target() {
        let mut n = node(0);
        let mut faulty = node(3);
        faulty.produce(0, payload(2)).unwrap();
        let desc = Descriptor {
            base: 0,
            frontier: genesis(&n),
            targets: genesis(&n),
            freezes: vec![false, false, false, true],
        };
        n.accept_ordering(
            0,
            vec![OrderingEffect::Deliver(Delivery {
                round: 1,
                digest: [1; 32],
                value: wire::encode(&desc).unwrap(),
            })],
        )
        .unwrap();
        let mut targets = genesis(&n);
        targets[3] = faulty.store.checkpoints(3).pop().unwrap();
        deliver(&mut n, 2, targets).unwrap();
        assert!(n.frozen[3] && n.materialized_batches.is_empty());
        assert_eq!(n.requested_count(), 0);
        assert_eq!(n.executed_rounds, [1, 2]);
    }
    #[test]
    fn ordered_freeze_does_not_stop_serving_an_earlier_exact_suffix() {
        let mut holder = node(0);
        let mut lagging = node(1);
        let mut producer = node(3);
        let frontier = genesis(&holder);
        let base = frontier[3].clone();
        producer.produce(0, payload(1)).unwrap();
        let target = producer.store.checkpoints(3).pop().unwrap();
        let record = producer.store.serve(&base, &target).unwrap().records[0].clone();
        holder.receive(0, 3, Message::Batch(record)).unwrap();

        let mut targets = frontier.clone();
        targets[3] = target.clone();
        deliver(&mut holder, 1, targets.clone()).unwrap();
        let fetch = deliver(&mut lagging, 1, targets.clone())
            .unwrap()
            .into_iter()
            .find_map(|effect| match effect {
                Effect::Send {
                    message: message @ Message::Fetch { .. },
                    ..
                } => Some(message),
                _ => None,
            })
            .expect("lagging reader requests the earlier committed suffix");

        let freeze = Descriptor {
            base: 1,
            frontier: targets.clone(),
            targets,
            freezes: vec![false, false, false, true],
        };
        let value = wire::encode(&freeze).unwrap();
        for node in [&mut holder, &mut lagging] {
            node.accept_ordering(
                2,
                vec![OrderingEffect::Deliver(Delivery {
                    round: 2,
                    digest: [2; 32],
                    value: value.clone(),
                })],
            )
            .unwrap();
        }
        assert!(holder.frozen[3]);
        assert!(!lagging.frozen[3]);
        assert!(lagging.materialized_batches.is_empty());

        let mut served = 0;
        for effect in holder.receive(3, 1, fetch).unwrap() {
            if let Effect::Send {
                to: Some(1),
                message: Message::DataPart(part),
            } = effect
            {
                assert_eq!(part.requested_from, base);
                assert_eq!(part.requested_to, target);
                lagging.receive(4, 0, Message::DataPart(part)).unwrap();
                served += 1;
            }
        }
        assert_eq!(served, 1);
        assert!(lagging.frozen[3]);
        assert_eq!(holder.materialized_batches.len(), 1);
        assert_eq!(lagging.materialized_batches, holder.materialized_batches);
        assert_eq!(lagging.executed, holder.executed);
        assert_eq!(lagging.executed_rounds, [1, 2]);
    }

    #[test]
    fn output_order_and_state_ignore_record_signature_encoding() {
        // The compared log serializes unsigned headers and ordered payload only.
        let n = node(0);
        let mut source = node(3);
        source.produce(0, payload(1)).unwrap();
        let target = source.store.checkpoints(3).pop().unwrap();
        let data = source.store.serve(&genesis(&n)[3], &target).unwrap();
        let mut record = data.records[0].clone();
        let first = MaterializedBatch {
            round: 1,
            header: record.header.body.clone(),
            payload: record.payload.clone(),
        };
        let digest = record_digest(&record);
        record.header.signature.fill(0);
        let second = MaterializedBatch {
            round: 1,
            header: record.header.body.clone(),
            payload: record.payload.clone(),
        };
        assert_eq!(record_digest(&record), digest);
        assert_eq!(first, second);
        assert_eq!(
            wire::encode(&first).unwrap(),
            wire::encode(&second).unwrap()
        );
        // The altered authentication is still rejected on input.
        let mut receiver = node(0);
        assert!(receiver.receive(0, 3, Message::Batch(record)).is_err());
    }
    #[test]
    fn local_materialization_matches_segmented_transfer_across_large_forks() {
        let mut alpha = node(3);
        let large_payload = |tag| {
            wire::encode(&vec![Transaction {
                id: [tag; 32],
                bytes: vec![tag; crate::batch::MAX_BATCH_PAYLOAD - 48],
            }])
            .unwrap()
        };
        let mut main_records = Vec::new();
        for tag in 1..=3 {
            main_records.push(
                alpha
                    .store
                    .produce(&wire::fixture_key(3), 3, large_payload(tag))
                    .unwrap(),
            );
        }
        let mut beta = node(3);
        beta.store = alpha.store.try_clone_memory().unwrap();
        for tag in 4..=7 {
            main_records.push(
                alpha
                    .store
                    .produce(&wire::fixture_key(3), 3, large_payload(tag))
                    .unwrap(),
            );
        }
        let fork_records: Vec<_> = (14..=15)
            .map(|tag| {
                beta.store
                    .produce(&wire::fixture_key(3), 3, large_payload(tag))
                    .unwrap()
            })
            .collect();
        let mut local = node(0);
        let mut transferred = node(0);
        for record in main_records.iter().chain(&fork_records) {
            local.store.receive(record.clone()).unwrap();
        }
        let base = genesis(&local)[3].clone();
        let main_end = alpha.store.checkpoints(3).pop().unwrap();
        let fork_end = beta.store.checkpoints(3).pop().unwrap();
        assert!(
            alpha.store.serve(&base, &main_end).is_err(),
            "fixture must exceed a single DATA frame"
        );
        for (round, source, target) in [
            (1, &alpha, &main_end),
            (2, &beta, &fork_end),
            (3, &alpha, &main_end),
        ] {
            let parts = source.store.serve_parts(&base, target).unwrap();
            assert!(parts.len() > 1);
            let network_records: Vec<_> = parts
                .iter()
                .flat_map(|part| part.data.records.iter())
                .collect();
            assert_eq!(
                source.store.local_records(&base, target).unwrap(),
                network_records
            );
            for part in parts.iter().rev() {
                transferred
                    .store
                    .accept_requested_part(&base, target, part)
                    .unwrap();
            }
            let mut targets = genesis(&local);
            targets[3] = target.clone();
            deliver(&mut local, round, targets.clone()).unwrap();
            deliver(&mut transferred, round, targets).unwrap();
            assert_eq!(local.materialized_batches, transferred.materialized_batches);
            assert_eq!(local.executed, transferred.executed);
            assert_eq!(local.state_hash(), transferred.state_hash());
        }
        assert_eq!(
            local
                .materialized_batches
                .iter()
                .map(|b| b.header.height)
                .collect::<Vec<_>>(),
            vec![1, 2, 3, 4, 5, 6, 7]
        );
        assert_eq!(
            local
                .executed
                .iter()
                .map(|tx| tx.transaction[0])
                .collect::<Vec<_>>(),
            vec![1, 2, 3, 4, 5, 6, 7]
        );
        assert_eq!(local.cumulative_heights()[3], 7);
        assert_eq!(local.executed_rounds, vec![1, 2, 3]);
        let main_four = alpha
            .store
            .checkpoints(3)
            .into_iter()
            .find(|cp| cp.height == 4)
            .unwrap();
        assert!(local.store.local_records(&main_four, &fork_end).is_err());
    }
}
