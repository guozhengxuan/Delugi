//! Optional authenticated Simple-IT Mempool experiment. The reference wire
//! layout serializes each extra field as zero bytes (bincode unit).
use crate::error::{DagError, DagResult};
use crate::messages::{CutCertificate, Decide, Vote};
use bls::{
    threshold::{self as t, Phase},
    Digest, PublicKey as Member, Signature,
};
use config::Committee;
use crypto::{Digest as Id, PublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{convert::TryInto, env, fs, path::Path, sync::Arc, time::Instant};
use tokio::sync::Semaphore;

type Votes = Vec<(Member, Signature)>;

// The unified build copies this module to profiles/mempool/primary/src.
#[cfg(test)]
#[path = "../../../../threshold/verification_tests.rs"]
mod verification_tests;

/// One limit shared by every incoming connection at this primary. Only
/// threshold lane votes need the pairing work. Local votes still go through
/// Core::process_vote directly.
#[derive(Clone)]
pub(crate) struct LaneVerifier {
    committee: Arc<Committee>,
    slots: Arc<Semaphore>,
}

impl LaneVerifier {
    pub(crate) fn for_primary(committee: &Committee) -> Option<Self> {
        if !t::enabled() {
            return None;
        }
        // Leave capacity for the reactor, proposer, and local aggregation.
        let limit = std::thread::available_parallelism()
            .map_or(1, |n| n.get().saturating_sub(1).clamp(1, 6));
        log::info!("Simple-IT threshold lane verification workers: {}", limit);
        Some(Self {
            committee: Arc::new(committee.clone()),
            slots: Arc::new(Semaphore::new(limit)),
        })
    }

    /// The connection awaits its own check before reading the next frame.
    /// The local verification marker on the moved proof lets the core repeat
    /// all its authorization checks without repeating successful pairings.
    pub(crate) async fn verify(&self, vote: Vote) -> Result<Option<Vote>, tokio::task::JoinError> {
        if crate::evaluation::quiesced() {
            return Ok(None);
        }
        let queued = Instant::now();
        let permit = self
            .slots
            .clone()
            .acquire_owned()
            .await
            .expect("private semaphore");
        t::observe_role("lane_vote_permit", queued);
        let submitted = Instant::now();
        let committee = self.committee.clone();
        let checked = tokio::task::spawn_blocking(move || {
            // Cancelling the socket task cannot release capacity while its
            // non-cancellable blocking work is still running.
            let _permit = permit;
            if crate::evaluation::quiesced() {
                return None;
            }
            t::observe_role("lane_vote_queue", queued);
            t::observe_role("lane_vote_dispatch", submitted);
            let start = Instant::now();
            match vote.verify(&committee) {
                Ok(()) => {
                    t::observe_role("lane_vote_verify", start);
                    Some((vote, Instant::now()))
                }
                Err(error) => {
                    log::warn!("Rejected lane vote: {}", error);
                    None
                }
            }
        })
        .await?;
        Ok(checked.and_then(|(vote, finished)| {
            t::observe_role("lane_vote_resume", finished);
            (!crate::evaluation::quiesced()).then_some(vote)
        }))
    }
}

pub fn dealer(committee: config::Comm, dir: &Path) -> Result<(), String> {
    let members = committee.authorities.keys().map(|k| Member(k.0)).collect();
    t::generate_simpleit(dir, members)
}

fn public_digest(path: &Path) -> String {
    hex::encode(Sha256::digest(
        fs::read(path).expect("threshold commitments"),
    ))
}

pub(crate) fn start(committee: &Committee, me: PublicKey) {
    let get = |suffix| env::var_os(format!("DELUGI_AUTOBAHN_THRESHOLD_{}", suffix));
    match (get("PUBLIC"), get("PRIVATE"), get("METRICS")) {
        (None, None, None) => (),
        (Some(pk), Some(sk), Some(_)) => {
            let n = committee.size();
            assert!((4..=50).contains(&n) && committee.total_stake() as usize == n);
            assert!(committee.authorities.values().all(|a| a.stake == 1));
            assert_eq!(committee.f_num as usize, (n - 1) / 3);
            let members = committee.authorities.keys().map(|k| Member(k.0)).collect();
            t::initialize_simpleit(
                Path::new(&pk),
                Some(Path::new(&sk)),
                members,
                Some(Member(me.0)),
            )
            .expect("Simple-IT threshold initialization");
        }
        _ => panic!("incomplete Simple-IT threshold configuration"),
    }
}

// Install the signed experiment policy before any protocol tasks are spawned.
// The dissemination-only control leaves CutVote, CutCertificate and DECIDE
// on the native bincode layout while retaining both lane gates.
static LANES_ONLY: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

pub(crate) fn ordering_enabled() -> bool {
    t::enabled() && !*LANES_ONLY.get().expect("missing threshold scope")
}

pub(crate) mod ordering_wire {
    use super::*;

    pub fn serialize<T: Serialize, S: serde::Serializer>(
        value: &T,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        if ordering_enabled() {
            value.serialize(s)
        } else {
            s.serialize_unit()
        }
    }

    pub fn deserialize<'de, T: Deserialize<'de> + Default, D: serde::Deserializer<'de>>(
        d: D,
    ) -> Result<T, D::Error> {
        if ordering_enabled() {
            T::deserialize(d)
        } else {
            <()>::deserialize(d)?;
            Ok(T::default())
        }
    }
}

// Separate profile and signed statement domain. Existing lanes and ordering
// retain the original compact encoding, including on archived replay.
static AUTHOR_COLLECTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

pub(crate) fn author_collected() -> bool {
    AUTHOR_COLLECTED.get().copied().unwrap_or(false)
}

fn install_profile(lanes_only: bool, author: bool) {
    assert!(
        !author || lanes_only,
        "author collection requires signature-free ordering"
    );
    AUTHOR_COLLECTED
        .set(author)
        .expect("collection mode already installed");
}

// Unit encodes to zero bytes in the legacy bincode layout.
macro_rules! conditional_wire {
    ($module:ident, $present:expr) => {
        pub(crate) mod $module {
            use super::*;
            pub fn serialize<T: Serialize, S: serde::Serializer>(
                value: &T,
                s: S,
            ) -> Result<S::Ok, S::Error> {
                if $present {
                    value.serialize(s)
                } else {
                    s.serialize_unit()
                }
            }
            pub fn deserialize<'de, T: Deserialize<'de> + Default, D: serde::Deserializer<'de>>(
                d: D,
            ) -> Result<T, D::Error> {
                if $present {
                    T::deserialize(d)
                } else {
                    <()>::deserialize(d)?;
                    Ok(T::default())
                }
            }
        }
    };
}
conditional_wire!(author_wire, author_collected());
conditional_wire!(broadcast_wire, !author_collected());

pub(crate) fn check_mode(expected: Option<&str>, lanes_only: bool, author: bool) {
    install_profile(lanes_only, author);
    assert!(!lanes_only || expected.is_some());
    LANES_ONLY
        .set(lanes_only)
        .expect("threshold scope already installed");
    assert_eq!(expected.is_some(), t::enabled(), "threshold mode mismatch");
    if let Some(hash) = expected {
        let pk = env::var_os("DELUGI_AUTOBAHN_THRESHOLD_PUBLIC").unwrap();
        assert_eq!(hash, public_digest(Path::new(&pk)));
    }
}

fn check(valid: bool) -> DagResult<()> {
    if valid {
        Ok(())
    } else {
        Err(DagError::InvalidHeaderId)
    }
}

fn statement(tag: u8, round: u64, value: &Id, lane: Option<PublicKey>) -> Digest {
    let mut h = Sha256::new();
    if author_collected() {
        h.update(b"simpleit-mempool/author/v1");
    } else {
        h.update(b"simpleit-mempool/threshold/v1");
    }
    h.update([tag]);
    h.update(round.to_le_bytes());
    h.update(value.0);
    if let Some(key) = lane {
        h.update(key.0);
    }
    Digest(h.finalize().into())
}

#[derive(Clone, Debug, Default)]
pub struct Share(Option<Signature>);

impl Serialize for Share {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if t::enabled() {
            self.0
                .as_ref()
                .ok_or_else(|| serde::ser::Error::custom("missing share"))?
                .serialize(s)
        } else {
            s.serialize_unit()
        }
    }
}

impl<'de> Deserialize<'de> for Share {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if t::enabled() {
            Ok(Self(Some(Signature::deserialize(d)?)))
        } else {
            <()>::deserialize(d)?;
            Ok(Self::default())
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Certificate(Votes);

impl Serialize for Certificate {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if t::enabled() {
            t::votes::serialize(&self.0, s)
        } else {
            s.serialize_unit()
        }
    }
}

impl<'de> Deserialize<'de> for Certificate {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if t::enabled() {
            Ok(Self(t::votes::deserialize(d)?))
        } else {
            <()>::deserialize(d)?;
            Ok(Self::default())
        }
    }
}

fn sign(phase: Phase, digest: &Digest, paired: bool) -> Share {
    let mut sig = Signature::default();
    sig.threshold = Some(t::sign(phase, digest, paired));
    Share(Some(sig))
}

fn verify(
    share: &Share,
    who: PublicKey,
    phase: Phase,
    digest: &Digest,
    paired: bool,
) -> DagResult<()> {
    check(
        share
            .0
            .as_ref()
            .is_some_and(|sig| t::verify_share(&Member(who.0), phase, digest, paired, sig)),
    )
}

fn combine(votes: &Votes, phase: Phase, digest: &Digest) -> DagResult<Certificate> {
    let mut proof = votes.clone();
    // The shared backend verifies every input, interpolates, and verifies the
    // combined BLS signature before replacing the inputs with the proof.
    t::combine(phase, digest, &mut proof).map_err(|_| DagError::InvalidHeaderId)?;
    Ok(Certificate(proof))
}

// Native block certificates and local advancement (n-f) are independent. The
// n=50 extension selects at n-f, sharing the same verified statement as
// advancement. The legacy 33-share key is never used by this profile.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Lane(#[serde(with = "broadcast_wire")] Share, Share);

fn distinct_selection(n: usize) -> bool {
    n != 50 && n != 3 * ((n - 1) / 3) + 1
}

impl Lane {
    pub(crate) fn new(origin: PublicKey, height: u64, id: &Id) -> Self {
        if !t::enabled() {
            return Self::default();
        }
        let digest = statement(0, height, id, Some(origin));
        if author_collected() {
            return Self(Share::default(), sign(Phase::Prepare, &digest, false));
        }
        Self(
            sign(Phase::Availability, &digest, false),
            sign(
                Phase::Prepare,
                &digest,
                distinct_selection(t::member_count()),
            ),
        )
    }

    pub(crate) fn verify(&self, v: &crate::messages::Vote, c: &Committee) -> DagResult<()> {
        if !t::enabled() {
            return Ok(());
        }
        let digest = statement(0, v.height, &v.id, Some(v.origin));
        if author_collected() {
            return verify(&self.1, v.author, Phase::Prepare, &digest, false);
        }
        verify(&self.0, v.author, Phase::Availability, &digest, false)?;
        verify(
            &self.1,
            v.author,
            Phase::Prepare,
            &digest,
            distinct_selection(c.size()),
        )
    }
}

#[derive(Default)]
pub(crate) struct LaneVotes(Votes, Votes);

impl LaneVotes {
    pub(crate) fn append(
        &mut self,
        v: &crate::messages::Vote,
        c: &Committee,
        local: bool,
    ) -> DagResult<Certificate> {
        if !t::enabled() {
            return Ok(Certificate::default());
        }
        let who = Member(v.author.0);
        let digest = statement(0, v.height, &v.id, Some(v.origin));
        if author_collected() {
            check(local)?;
            // The single n-f proof also implies f+1 holders. The shared
            // backend names this strong key Prepare. No ordering vote is signed.
            if self.1.len() >= c.quorum_threshold() as usize {
                return Ok(Certificate::default());
            }
            self.1
                .push((who, v.proof.1 .0.clone().ok_or(DagError::InvalidHeaderId)?));
            if self.1.len() == c.quorum_threshold() as usize {
                let start = Instant::now();
                let proof = combine(&self.1, Phase::Prepare, &digest)?;
                t::observe_role("availability_generate", start);
                return Ok(proof);
            }
            return Ok(Certificate::default());
        }
        self.0
            .push((who, v.proof.0 .0.clone().ok_or(DagError::InvalidHeaderId)?));
        self.1
            .push((who, v.proof.1 .0.clone().ok_or(DagError::InvalidHeaderId)?));
        let f = c.f_num as usize;
        let count = self.0.len();
        let mut cert = Certificate::default();
        // The aggregator consumes this proof exactly when it emits the
        // certificate. For n divisible by three the f+1 verified votes used
        // by BatchVotes::supported precede the native block threshold.
        if count == c.block_threshold() as usize {
            let start = std::time::Instant::now();
            let proof = combine(&self.0, Phase::Availability, &digest)?;
            if local {
                // Every primary builds lane proofs. Only the origin is the
                // proposer of this batch. Its own advance needs a later quorum.
                t::observe_role("availability_generate", start);
            } else {
                cert = proof;
            }
        }
        if count == 2 * f + 1 && distinct_selection(c.size()) {
            let start = std::time::Instant::now();
            combine(&self.1, Phase::Fast, &digest)?;
            if local {
                t::observe_role("lane_selection_generate", start);
            }
        }
        if count == c.quorum_threshold() as usize && (local || !distinct_selection(c.size())) {
            let start = std::time::Instant::now();
            let proof = combine(&self.1, Phase::Prepare, &digest)?;
            if local {
                t::observe_role("lane_advance_generate", start);
                cert = proof;
            }
        }
        Ok(cert)
    }
}

impl Certificate {
    pub(crate) fn lane(
        &self,
        origin: PublicKey,
        height: u64,
        id: &Id,
        local: bool,
    ) -> DagResult<()> {
        if !t::enabled() {
            return Ok(());
        }
        let phase = if local || author_collected() {
            Phase::Prepare
        } else {
            Phase::Availability
        };
        check(t::verify_certificate(
            phase,
            &statement(0, height, id, Some(origin)),
            &self.0,
        ))
    }

    pub(crate) fn cut(&self, round: u64, id: &Id) -> DagResult<()> {
        if !ordering_enabled() {
            return Ok(());
        }
        check(t::verify_certificate(
            Phase::Prepare,
            &statement(1, round, id, None),
            &self.0,
        ))
    }
}

fn ordering(decide: bool, round: u64, id: &Id) -> (Phase, Digest) {
    if decide {
        (Phase::Confirm, statement(2, round, id, None))
    } else {
        (Phase::Prepare, statement(1, round, id, None))
    }
}

impl Share {
    pub(crate) fn new(decide: bool, round: u64, id: &Id) -> Self {
        if !ordering_enabled() {
            return Self::default();
        }
        let (phase, digest) = ordering(decide, round, id);
        sign(phase, &digest, false)
    }

    pub(crate) fn verify(
        &self,
        who: PublicKey,
        decide: bool,
        round: u64,
        id: &Id,
    ) -> DagResult<()> {
        if !ordering_enabled() {
            return Ok(());
        }
        let (phase, digest) = ordering(decide, round, id);
        verify(self, who, phase, &digest, false)
    }
}

#[derive(Default)]
pub(crate) struct Ballot(Votes, Option<(u64, Id)>);
impl Ballot {
    pub(crate) fn append(
        &mut self,
        share: &Share,
        who: PublicKey,
        decide: bool,
        round: u64,
        id: &Id,
        quorum: bool,
    ) -> DagResult<Certificate> {
        if !ordering_enabled() {
            return Ok(Certificate::default());
        }
        check(self.1.get_or_insert_with(|| (round, id.clone())) == &(round, id.clone()))?;
        self.0.push((
            Member(who.0),
            share.0.clone().ok_or(DagError::InvalidHeaderId)?,
        ));
        if !quorum {
            return Ok(Certificate::default());
        }
        let (phase, digest) = ordering(decide, round, id);
        combine(&self.0, phase, &digest)
    }
}

pub(crate) fn replay(dir: &Path, hash: &str, keys: &[String], lanes_only: bool, author: bool) {
    install_profile(lanes_only, author);
    LANES_ONLY
        .set(lanes_only)
        .expect("threshold scope already installed");
    let public = dir.parent().unwrap().join("threshold-public.json");
    assert_eq!(public_digest(&public), hash);
    let members = keys
        .iter()
        .map(|key| Member(hex::decode(key).unwrap().try_into().unwrap()))
        .collect();
    t::initialize_simpleit(&public, None, members, None).expect("threshold replay");
}

pub(crate) fn verify_event(event: serde_json::Value, members: &[String]) {
    if author_collected() && event["event"] == "apply" {
        for row in event["cuts"].as_array().expect("applied cuts") {
            let cut: crate::messages::CutProposal =
                serde_json::from_value(row.clone()).expect("typed cut");
            assert_eq!(cut.tips.len(), members.len());
            assert!(cut.tips.keys().all(|k| members.contains(&hex::encode(k.0))));
            cut.verify_lane_proofs(|_, _, _| false)
                .expect("invalid certified frontier");
        }
    }
    // In lane-only mode enforce native, proof-free ordering messages even on
    // replay. The ordinary decision verifier checks the authenticated tallies.
    if !ordering_enabled() {
        match event["event"].as_str() {
            Some("cut_certificate") => assert!(event["certificate"]["proof"].is_null()),
            Some("decide") => assert!(event["message"]["proof"].is_null()),
            _ => (),
        }
        return;
    }
    match event["event"].as_str() {
        Some("cut_certificate") => {
            let cert: CutCertificate =
                serde_json::from_value(event["certificate"].clone()).unwrap();
            cert.proof
                .cut(cert.round, &cert.cut_id)
                .expect("cut certificate");
        }
        Some("decide") => {
            let v: Decide = serde_json::from_value(event["message"].clone()).unwrap();
            assert_eq!(v.origin, v.author);
            v.proof
                .verify(v.author, true, v.round, &v.id)
                .expect("DECIDE share");
        }
        _ => (),
    }
}

impl crate::messages::Header {
    pub(crate) fn verify_parent_proof(&self) -> DagResult<()> {
        if !author_collected() {
            return Ok(());
        }
        match (self.height, &self.parent_proof) {
            (1, None) => check(self.parent == Id::default()),
            (h, Some(proof)) if h > 1 && self.parent != Id::default() => {
                proof.lane(self.author, h - 1, &self.parent, false)
            }
            _ => Err(DagError::InvalidHeaderId),
        }
    }
}

impl Certificate {
    pub(crate) fn identical(&self, other: &Self) -> bool {
        matches!((bincode::serialize(self), bincode::serialize(other)), (Ok(a),Ok(b)) if a == b)
    }
}

impl crate::messages::CutProposal {
    /// Accept exactly one strong proof for each non-genesis tip. The
    /// caller may reuse a verified proof only for the identical statement.
    pub(crate) fn verify_lane_proofs(
        &self,
        known: impl Fn(&PublicKey, &crate::messages::Proposal, &Certificate) -> bool,
    ) -> DagResult<Vec<crate::messages::Certificate>> {
        check(author_collected())?;
        check(self.lane_proofs.len() == self.tips.values().filter(|p| p.height > 0).count())?;
        let mut result = Vec::new();
        for (origin, tip) in &self.tips {
            check((tip.height == 0) == (tip.header_digest == Id::default()))?;
            if tip.height == 0 {
                continue;
            }
            let proof = self
                .lane_proofs
                .get(origin)
                .ok_or(DagError::InvalidHeaderId)?;
            if !known(origin, tip, proof) {
                proof.lane(*origin, tip.height, &tip.header_digest, false)?;
                result.push(crate::messages::Certificate {
                    origin: *origin,
                    height: tip.height,
                    header_id: tip.header_digest.clone(),
                    proof: proof.clone(),
                });
            }
        }
        Ok(result)
    }
}
