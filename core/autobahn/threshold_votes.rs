//! Optional threshold vote authentication for both artifact profiles. Preserve native
//! transport IDs (the leader fills the cut after using those IDs as map keys).
//! Each BLS phase separately binds the completed, order-independent cut.
use super::{Certificate, ConsensusMessage, Header, Proposal, Timeout, Vote, QC};
use crate::core::crypto_pool::cpu;
use crate::error::{DagError, DagResult};
use config::Committee;
use crypto::{
    threshold::{self, Phase},
    Digest, Hash, PublicKey, Signature,
};
use ed25519_dalek::{Digest as _, Sha512};
use std::{collections::HashMap, convert::TryInto};

fn finish(hash: Sha512) -> Digest {
    Digest(hash.finalize()[..32].try_into().unwrap())
}

fn statement(slot: u64, view: u64, tips: &HashMap<PublicKey, Proposal>) -> Digest {
    let mut hash = Sha512::new();
    hash.update(b"autobahn/cut/v1");
    hash.update(slot.to_le_bytes());
    hash.update(view.to_le_bytes());
    hash.update((tips.len() as u64).to_le_bytes());
    let mut ordered: Vec<_> = tips.iter().collect();
    ordered.sort_unstable_by_key(|(author, _)| **author);
    for (author, proposal) in ordered {
        hash.update(author.as_ref());
        hash.update(proposal.height.to_le_bytes());
        hash.update(proposal.header_digest.as_ref());
    }
    finish(hash)
}

fn availability(author: &PublicKey, height: u64, id: &Digest) -> Digest {
    let mut hash = Sha512::new();
    hash.update(b"autobahn/availability/v1");
    hash.update(author.as_ref());
    hash.update(height.to_le_bytes());
    hash.update(id.as_ref());
    finish(hash)
}

impl Vote {
    pub(crate) fn sign_availability(&self, signature: &mut Signature) {
        if threshold::enabled() {
            let id = availability(&self.origin, self.height, &self.id);
            signature.threshold = Some(threshold::sign(Phase::Availability, &id, false));
        }
    }

    pub(crate) fn check_availability(&self, header: &Header) -> DagResult<()> {
        if !threshold::enabled() {
            return Ok(());
        }
        if (self.origin, self.height, &self.id) != (header.author, header.height, &header.id) {
            return Err(DagError::UnexpectedVote(self.id.clone()));
        }
        self.check_availability_share()
    }

    pub(crate) fn check_availability_share(&self) -> DagResult<()> {
        let id = availability(&self.origin, self.height, &self.id);
        if !threshold::verify_share(
            &self.author,
            Phase::Availability,
            &id,
            false,
            &self.signature,
        ) {
            return Err(DagError::UnexpectedVote(self.id.clone()));
        }
        Ok(())
    }
}

impl Certificate {
    fn statement(&self) -> Digest {
        availability(&self.author, self.height, &self.header_digest)
    }

    pub(crate) async fn seal_availability(mut self) -> DagResult<Self> {
        if !threshold::enabled() {
            return Ok(self);
        }
        cpu(move || {
            threshold::combine(Phase::Availability, &self.statement(), &mut self.votes)
                .map_err(|_| DagError::CertificateRequiresQuorum)?;
            Ok(self)
        })
        .await
    }

    pub(crate) fn verify_availability(&self) -> DagResult<()> {
        if !threshold::verify_certificate(Phase::Availability, &self.statement(), &self.votes) {
            return Err(DagError::CertificateRequiresQuorum);
        }
        if threshold::compact() {
            return Ok(());
        }
        let mut hash = Sha512::new();
        hash.update(self.header_digest.as_ref());
        hash.update(self.height.to_le_bytes());
        Signature::verify_batch(&finish(hash), &self.votes).map_err(DagError::from)
    }
}

impl QC {
    /// A compact certificate carries its phase instead of a signer vector.
    /// The enclosing message verifies it against the cut and the phase key.
    pub fn is_fast_commit(&self, committee: &Committee) -> bool {
        if threshold::compact() {
            threshold::certificate_phase(&self.votes) == Some(Phase::Fast)
        } else {
            self.votes.len() == committee.size()
        }
    }

    // Only used after valid_proof has authenticated the full compact statement.
    pub(super) fn check_native_votes(&self, committee: &Committee) -> bool {
        threshold::compact() || self.verify(committee).is_ok()
    }
}

impl Header {
    pub(crate) fn check_threshold_parent(&self) -> DagResult<()> {
        if !threshold::enabled() || self.parent_cert.height == 0 {
            return Ok(());
        }
        if self.parent_cert.author != self.author
            || self.parent_cert.height.checked_add(1) != Some(self.height)
        {
            return Err(DagError::MalformedHeader(self.id.clone()));
        }
        self.parent_cert.verify_availability()
    }
}

impl ConsensusMessage {
    // The native request ID is a routing key independent of lane tips.
    // Authenticate the actual proposal as well, leaving QC wire IDs intact.
    pub(super) fn request_statement(&self) -> Digest {
        let mut hash = Sha512::new();
        hash.update(b"autobahn/request/v1");
        hash.update(self.digest().as_ref());
        hash.update(self.cut().as_ref());
        finish(hash)
    }

    /// Offline comparison of decided values across replicas. A new view may
    /// re-certify the same cut. Normalize the view only for this comparison,
    /// never for signing or for checking a certificate.
    pub fn committed_cut_fingerprint(&self) -> Option<Digest> {
        match self {
            Self::Commit {
                slot, proposals, ..
            } => Some(statement(*slot, 0, proposals)),
            _ => None,
        }
    }

    pub(crate) fn cut(&self) -> Digest {
        match self {
            Self::Prepare {
                slot,
                view,
                proposals,
                ..
            }
            | Self::Confirm {
                slot,
                view,
                proposals,
                ..
            }
            | Self::Commit {
                slot,
                view,
                proposals,
                ..
            } => statement(*slot, *view, proposals),
        }
    }

    fn phase(&self) -> Phase {
        match self {
            Self::Prepare { .. } => Phase::Prepare,
            Self::Confirm { .. } => Phase::Confirm,
            Self::Commit { .. } => unreachable!("commit messages do not collect votes"),
        }
    }

    pub(crate) fn sign_cut(&self, sig: &mut Signature, fast: bool) {
        if threshold::enabled() {
            sig.threshold = Some(threshold::sign(self.phase(), &self.cut(), fast));
        }
    }

    pub(crate) fn check_cut_share(
        &self,
        author: &PublicKey,
        sig: &Signature,
        try_fast: bool,
    ) -> DagResult<()> {
        if threshold::enabled() {
            let fast = try_fast && matches!(self, Self::Prepare { .. });
            if !threshold::verify_share(author, self.phase(), &self.cut(), fast, sig) {
                return Err(DagError::UnexpectedVote(self.digest()));
            }
        }
        Ok(())
    }

    pub(crate) async fn seal_cut(&self, mut qc: QC, fast: bool) -> DagResult<QC> {
        if !threshold::enabled() {
            return Ok(qc);
        }
        let phase = if fast { Phase::Fast } else { self.phase() };
        let cut = self.cut();
        cpu(move || {
            threshold::combine(phase, &cut, &mut qc.votes)
                .map_err(|_| DagError::InvalidQCTicket)?;
            Ok(qc)
        })
        .await
    }

    /// Consumers check the phase against the native QC id as well.
    /// A fast commit additionally needs the independent n-of-n key.
    pub(crate) fn valid_proof(&self, committee: &Committee) -> bool {
        let (qc, phase, tips) = match self {
            Self::Confirm { qc, proposals, .. } => (qc, Phase::Prepare, proposals),
            Self::Commit { qc, proposals, .. } => (
                qc,
                if qc.is_fast_commit(committee) {
                    Phase::Fast
                } else {
                    Phase::Confirm
                },
                proposals,
            ),
            _ => return false,
        };
        tips.len() == committee.size()
            && tips.keys().all(|author| committee.stake(author) > 0)
            && threshold::verify_certificate(phase, &self.cut(), &qc.votes)
    }
}

impl super::TC {
    // Invoke only on verified, distinct TIMEOUTs. Normalize the view when
    // grouping reports, but retain every reported view for ranking.
    pub fn get_winning_proposals(&self, committee: &Committee) -> HashMap<PublicKey, Proposal> {
        let mut cuts = HashMap::new();
        let mut reports = Vec::new();
        let mut certified = None;
        for timeout in &self.timeouts {
            match &timeout.high_qc {
                Some(ConsensusMessage::Commit { proposals, .. }) => return proposals.clone(),
                Some(ConsensusMessage::Confirm {
                    view, proposals, ..
                }) => {
                    let key = statement(self.slot, 0, proposals);
                    cuts.insert(key.clone(), proposals);
                    certified = certified.max(Some((*view, key)));
                }
                _ => {}
            }
            if let Some(ConsensusMessage::Prepare {
                view, proposals, ..
            }) = &timeout.high_prop
            {
                let key = statement(self.slot, 0, proposals);
                cuts.insert(key.clone(), proposals);
                reports.push((*view, key, committee.stake(&timeout.author)));
            }
        }
        crate::core::first_view_timer::recovery_winner(
            reports,
            certified,
            committee.validity_threshold(),
        )
        .map(|key| cuts[&key].clone())
        .unwrap_or_default()
    }
}

// Distinct timeout reports are still individually authenticated. Bind the
// reported cut to each author instead of combining non-identical reports.
impl Timeout {
    pub(crate) fn bound_report(&self) -> Digest {
        let mut hash = Sha512::new();
        hash.update(b"autobahn/timeout/v1");
        hash.update(self.slot.to_le_bytes());
        hash.update(self.view.to_le_bytes());
        hash.update(self.author.as_ref());
        for claim in [&self.high_qc, &self.high_prop] {
            if let Some(message) = claim {
                hash.update([match message {
                    ConsensusMessage::Prepare { .. } => 1,
                    ConsensusMessage::Confirm { .. } => 2,
                    ConsensusMessage::Commit { .. } => 3,
                }]);
                hash.update(message.cut().as_ref());
                hash.update(message.digest().as_ref());
            } else {
                hash.update([0]);
            }
        }
        finish(hash)
    }

    pub(crate) fn valid_claims(&self, committee: &Committee) -> bool {
        if self.slot == 0
            || self.view == 0
            || self
                .slot
                .checked_add(self.view)
                .and_then(|v| v.checked_add(1))
                .is_none()
        {
            return false;
        }
        let valid = |slot: u64, view: u64, proposals: &HashMap<PublicKey, Proposal>| {
            slot == self.slot
                && (1..=self.view).contains(&view)
                && proposals.len() == committee.size()
                && proposals.keys().all(|author| committee.stake(author) > 0)
        };
        let certified = match &self.high_qc {
            None => true,
            Some(
                m @ ConsensusMessage::Confirm {
                    slot,
                    view,
                    proposals,
                    ..
                },
            ) => valid(*slot, *view, proposals) && super::verify_confirm(m, committee),
            Some(
                m @ ConsensusMessage::Commit {
                    slot,
                    view,
                    proposals,
                    ..
                },
            ) => valid(*slot, *view, proposals) && super::verify_commit(m, committee),
            _ => false,
        };
        certified
            && match &self.high_prop {
                None => true,
                Some(ConsensusMessage::Prepare {
                    slot,
                    view,
                    proposals,
                    tc,
                    qc_ticket,
                }) => tc.is_none() && qc_ticket.is_none() && valid(*slot, *view, proposals),
                _ => false,
            }
    }
}

#[cfg(test)]
mod view_change_tests {
    use super::*;
    use crate::common::{committee, keys};
    use crate::messages::TC;

    #[test]
    fn timeout_certificates_require_distinct_signed_reports_for_the_same_slot_and_view() {
        let voters = keys();
        let committee = committee();
        let reports = |i: usize, view| {
            let (key, secret) = &voters[i];
            Timeout::new_from_key(None, None, 2028, view, *key, secret)
        };
        let mut tc = TC {
            slot: 2028,
            view: 1,
            timeouts: vec![reports(0, 1), reports(1, 1)],
        };
        assert!(TC::default().verify(&committee).is_err());
        assert!(tc.verify(&committee).is_err());
        tc.timeouts.push(reports(0, 1));
        assert!(tc.verify(&committee).is_err());
        tc.timeouts[2] = reports(2, 2);
        assert!(tc.verify(&committee).is_err());
        tc.timeouts[2] = reports(2, 1);
        assert!(tc.verify(&committee).is_ok());
        tc.slot = 2135;
        assert!(tc.verify(&committee).is_err());
        for timeout in &mut tc.timeouts {
            timeout.slot = tc.slot;
        }
        assert!(tc.verify(&committee).is_err());
    }

    #[test]
    fn recovery_matches_same_cut_across_views_and_authenticates_the_complete_map() {
        let voters = keys();
        let committee = committee();
        let cut = |heights: [u64; 4]| {
            voters
                .iter()
                .zip(heights.iter())
                .map(|((key, _), &height)| {
                    (
                        *key,
                        Proposal {
                            height,
                            header_digest: Digest([height as u8; 32]),
                        },
                    )
                })
                .collect::<HashMap<_, _>>()
        };
        let first = cut([1801, 1799, 1799, 1799]);
        let later = cut([1801, 1800, 1800, 1799]);
        let proposal = |view, proposals| ConsensusMessage::Prepare {
            slot: 2028,
            view,
            tc: None,
            qc_ticket: None,
            proposals,
        };
        assert_ne!(
            proposal(1, first.clone()).request_statement(),
            proposal(1, later.clone()).request_statement()
        );
        let mut tc = TC {
            slot: 2028,
            view: 3,
            timeouts: Vec::new(),
        };
        for (i, value) in [
            proposal(3, later.clone()),
            proposal(2, first.clone()),
            proposal(1, first.clone()),
        ]
        .iter()
        .enumerate()
        {
            let (key, secret) = &voters[i];
            tc.timeouts.push(Timeout::new_from_key(
                Some(value.clone()),
                None,
                2028,
                3,
                *key,
                secret,
            ));
        }
        assert!(tc.verify(&committee).is_ok());
        assert_eq!(tc.get_winning_proposals(&committee), first);
        tc.timeouts[2].high_prop = Some(proposal(1, later));
        assert!(tc.verify(&committee).is_err());
    }
}
