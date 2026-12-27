//! Wire admission for the witnessed Simple-IT Mempool build.
//! Channel authentication is hop-by-hop. A relayer cannot attest others' votes.
use crate::primary::PrimaryMessage;
use crypto::PublicKey;

#[derive(Debug, PartialEq)]
pub(crate) enum Route {
    Direct(PublicKey),
    Repair,
    VerifyProof,
    Ignore,
}

pub(crate) fn route(message: &PrimaryMessage, signed_lanes: bool, signed_ordering: bool) -> Route {
    use PrimaryMessage::*;
    match message {
        Header(header, false) => Route::Direct(header.author),
        Header(_, true) => Route::Repair,
        Timeout(m) => Route::Direct(m.author),
        TimeoutAccept(m) => Route::Direct(m.author),
        Decide(m) => Route::Direct(m.author),
        Vote(m) => Route::Direct(m.author),
        CutVote(m) => Route::Direct(m.author),
        CutProposal(m) => Route::Direct(m.proposer),
        ConsensusVote(m) => Route::Direct(m.author),
        CertificatesRequest(_, author) | HeadersRequest(_, author) => Route::Direct(*author),
        Certificate(_) if signed_lanes => Route::VerifyProof,
        CutCertificate(_) if signed_ordering => Route::VerifyProof,
        // Unsigned certificates are local tallies only. All votes are broadcast
        // directly, so the receiver can form its own certificate in Core.
        Certificate(_) | CutCertificate(_) => Route::Ignore,
        // Inactive legacy external-consensus and worker messages.
        TC(_) | ConsensusMessage(_) | ConsensusRequest(_) | ProposalHeadersRequest(..) => {
            Route::Ignore
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::Header;
    use crypto::{Digest, Hash};

    #[test]
    fn relayed_body_is_never_an_origin_broadcast() {
        let h = Header {
            author: PublicKey([7; 32]),
            ..Default::default()
        };
        for (lanes, ordering) in [(false, false), (true, false), (true, true)] {
            assert_eq!(
                route(&PrimaryMessage::Header(h.clone(), false), lanes, ordering),
                Route::Direct(h.author)
            );
            assert_eq!(
                route(&PrimaryMessage::Header(h.clone(), true), lanes, ordering),
                Route::Repair
            );
        }
    }

    #[test]
    fn forwarded_tallies_require_the_corresponding_proof_mode() {
        let cut = PrimaryMessage::CutCertificate(Default::default());
        let lane = PrimaryMessage::Certificate(Default::default());
        assert_eq!(route(&cut, false, false), Route::Ignore);
        assert_eq!(route(&cut, true, false), Route::Ignore);
        assert_eq!(route(&cut, true, true), Route::VerifyProof);
        assert_eq!(route(&lane, false, false), Route::Ignore);
        assert_eq!(route(&lane, true, false), Route::VerifyProof);
    }

    #[test]
    fn header_id_commits_to_parent_and_transaction_boundaries() {
        let mut h = Header {
            author: PublicKey([1; 32]),
            height: 2,
            parent: Digest([2; 32]),
            payload: vec![vec![1, 2], vec![3]],
            ..Default::default()
        };
        let expected = h.digest();
        h.parent = Digest([3; 32]);
        assert_ne!(expected, h.digest());
        h.parent = Digest([2; 32]);
        h.payload = vec![vec![1], vec![2, 3]];
        assert_ne!(expected, h.digest());
    }
}
