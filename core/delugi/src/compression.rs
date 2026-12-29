//! Optional transport encoding of one already signed PROPOSE. No changes to
//! the ordering message format, signed domains, or validation predicates.
use crate::wire::{Committee, Message};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use shared_proposal_codec as codec;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

mod poa;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod replay;

// Authenticated transport member. Neither discriminator overlaps a canonical
// bincode Message tag or the existing standalone Zstd frame. The length is
// always that of the *final signed message*, including the enum discriminator.
const POA_MAGIC: [u8; 4] = *b"POA1";
const HEADER: usize = 9;
const PLAIN: u8 = 0;
const ZSTD: u8 = 1;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum ProposalCompression {
    #[default]
    #[serde(rename = "off")]
    Off,
    #[serde(rename = "zstd-1")]
    Zstd1,
    #[serde(rename = "poa-v1")]
    PoaV1,
    #[serde(rename = "poa-v1+zstd-1")]
    PoaV1Zstd1,
}

impl ProposalCompression {
    pub(crate) fn is_off(&self) -> bool {
        *self == Self::Off
    }

    fn structured(self) -> bool {
        matches!(self, Self::PoaV1 | Self::PoaV1Zstd1)
    }

    fn inspect(self, bytes: &[u8], limit: usize) -> Result<usize, String> {
        if self == Self::Zstd1 && bytes.starts_with(&codec::MAGIC) {
            return codec::inspect(bytes, limit);
        }
        if !self.structured() || !bytes.starts_with(&POA_MAGIC) || bytes.len() <= HEADER {
            return Err("unexpected or truncated proposal frame".into());
        }
        let logical = u32::from_le_bytes(bytes[5..HEADER].try_into().unwrap()) as usize;
        if logical <= bytes.len() || logical > limit {
            return Err("invalid compact proposal expansion".into());
        }
        match bytes[4] {
            PLAIN => (),
            ZSTD if self == Self::PoaV1Zstd1 => {
                // Bound the one transient member independently. Its uncompressed
                // structured representation can exceed the canonical length.
                codec::inspect(&bytes[HEADER..], codec::MAX_LOGICAL)?;
            }
            _ => return Err("unsupported compact proposal format".into()),
        }
        Ok(logical)
    }

    fn encode_poa(
        self,
        committee: &Committee,
        message: &Message,
        logical: usize,
    ) -> Result<Option<Vec<u8>>, String> {
        // Some valid older witnesses order the same signers differently.
        // They must keep their exact signed bytes. Only a locally constructed
        // candidate may fall back. A received malformed frame always fails.
        let Ok(Some((body, _))) = poa::encode(committee, message) else {
            return Ok(None);
        };
        if body.len() > committee.max_wire_bytes()
            || poa::decode(committee, &body, logical).as_ref().ok() != Some(message)
        {
            return Ok(None);
        }
        // PZ is one fixed transform. Try it even if P by itself expands.
        // Never run Zstd over the canonical proposal in this mode.
        let compressed = if self == Self::PoaV1Zstd1 {
            codec::compress(&body, committee.max_wire_bytes())?
        } else {
            None
        };
        let (kind, payload) = match compressed.as_deref() {
            Some(z) => (ZSTD, z),
            None => (PLAIN, body.as_slice()),
        };
        if payload.len() + HEADER >= logical {
            return Ok(None);
        }
        let mut frame = Vec::with_capacity(HEADER + payload.len());
        frame.extend_from_slice(&POA_MAGIC);
        frame.push(kind);
        frame.extend_from_slice(
            &u32::try_from(logical)
                .map_err(|_| "proposal too large")?
                .to_le_bytes(),
        );
        frame.extend_from_slice(payload);
        Ok(Some(frame))
    }

    /// Return the wire member and the original canonical length. Compression
    /// runs once per send effect, before the per-recipient fan-out.
    pub fn encode(
        self,
        committee: &Committee,
        message: &Message,
    ) -> Result<(Vec<u8>, usize), String> {
        let raw = committee.encode(message)?;
        let logical = raw.len();
        if matches!(message, Message::Propose(_)) {
            let frame = match self {
                Self::Off => None,
                Self::Zstd1 => codec::compress(&raw, committee.max_wire_bytes())?,
                Self::PoaV1 | Self::PoaV1Zstd1 => self.encode_poa(committee, message, logical)?,
            };
            if let Some(frame) = frame {
                return Ok((frame, logical));
            }
        }
        Ok((raw, logical))
    }

    /// Bound aggregate expansion within a bundle. Reserve the raw length of
    /// every sibling first, then charge expansion in original member order.
    /// An invalid member gets a zero allowance without suppressing its peers.
    pub(crate) fn member_limit(self, bytes: &[u8], spare: &mut usize) -> usize {
        if !encoded(bytes) {
            return bytes.len();
        }
        match self.inspect(bytes, bytes.len().saturating_add(*spare)) {
            Ok(logical) => {
                *spare -= logical - bytes.len();
                logical
            }
            Err(_) => 0,
        }
    }

    /// Called only on authenticated, sequence-checked transport payloads in
    /// production. The returned message still requires normal core processing.
    pub fn decode(
        self,
        committee: &Committee,
        bytes: &[u8],
        limit: usize,
    ) -> Result<Message, String> {
        let limit = limit.min(committee.max_wire_bytes());
        if bytes.len() > limit {
            return Err("ordering member exceeds its logical budget".into());
        }
        // Canonical bincode enum tags are little-endian u32 values 0..=5.
        // The ordinary Zstd magic can never name a canonical message.
        if !encoded(bytes) {
            return committee.decode(bytes);
        }
        if bytes.starts_with(&POA_MAGIC) {
            let logical = self.inspect(bytes, limit)?;
            let payload = &bytes[HEADER..];
            let expanded;
            let body = if bytes[4] == ZSTD {
                expanded = codec::decompress(payload, committee.max_wire_bytes())?;
                expanded.as_slice()
            } else {
                payload
            };
            return poa::decode(committee, body, logical);
        }
        if self != Self::Zstd1 {
            return Err("standalone Zstd proposal is disabled".into());
        }
        let raw = codec::decompress(bytes, limit)?;
        // Reject nested encodings and other variants before deserialization.
        if !raw.starts_with(&0u32.to_le_bytes()) {
            return Err("compressed ordering member is not a PROPOSE".into());
        }
        let message: Message = committee.decode(&raw)?;
        if !matches!(message, Message::Propose(_)) || committee.encode(&message)? != raw {
            return Err("noncanonical compressed proposal".into());
        }
        Ok(message)
    }
}

fn encoded(bytes: &[u8]) -> bool {
    bytes.starts_with(&codec::MAGIC) || bytes.starts_with(&POA_MAGIC)
}

/// Per-peer sends count once when accepted into the bounded queue. Socket
/// writes are counted separately, including partial writes and replay.
#[derive(Default)]
pub(crate) struct Stats {
    proposals: u64,
    compressed: u64,
    logical_bytes: u64,
    wire_bytes: u64,
    pub written_bytes: Arc<AtomicU64>,
    received_compressed: u64,
    rejected_compressed: u64,
}

impl Stats {
    pub fn sent(&mut self, logical: usize, wire: usize) {
        self.proposals += 1;
        self.compressed += u64::from(wire < logical);
        self.logical_bytes += logical as u64;
        self.wire_bytes += wire as u64;
    }

    pub fn decode(
        &mut self,
        mode: ProposalCompression,
        committee: &Committee,
        bytes: &[u8],
        limit: usize,
    ) -> Result<Message, String> {
        let result = mode.decode(committee, bytes, limit);
        if !mode.is_off() && encoded(bytes) {
            if result.is_ok() {
                self.received_compressed += 1;
            } else {
                self.rejected_compressed += 1;
            }
        }
        result
    }

    pub fn record(&self, mode: ProposalCompression, snapshot: &mut Value) {
        if mode.is_off() {
            return;
        }
        snapshot["proposal_compression"] = json!(mode);
        snapshot["proposal_compression_stats"] = json!({
            "proposals":self.proposals, "compressed":self.compressed,
            "logical_bytes":self.logical_bytes, "wire_bytes":self.wire_bytes,
            "written_bytes":self.written_bytes.load(Ordering::Relaxed),
            "received_compressed":self.received_compressed,
            "rejected_compressed":self.rejected_compressed,
        });
    }
}

#[cfg(test)]
pub(crate) fn structured_sample() -> (Committee, Message) {
    poa::tests::fixture()
}

#[cfg(test)]
pub(crate) fn sample(committee: &Committee) -> Message {
    use crate::{history, wire};
    let value = vec![42; 4096];
    let witness = vec![8; 2048];
    let history = history::History::Empty;
    let header = wire::sign(
        &wire::fixture_key(0),
        0,
        wire::Header {
            context: committee.context.clone(),
            round: 1,
            value_hash: wire::hash(&value),
            witness_hash: wire::hash(&witness),
            history_hash: wire::hash(&history),
            entries: history::Entries::empty(),
        },
    );
    Message::Propose(wire::Proposal {
        header,
        value,
        witness,
        history,
    })
}

#[cfg(test)]
mod tests {
    use super::ProposalCompression::{Off, PoaV1, PoaV1Zstd1, Zstd1};
    use super::*;
    use crate::wire;

    #[test]
    fn inner_zstd_limit_preserves_plain_structured_fallback() {
        // Transport-only boundary probe. A large opaque value exercises the cap
        // without treating the synthetic body as a valid availability proof.
        let (_, mut message) = structured_sample();
        let c = Committee::with_profile(
            [71; 32],
            (0..4).map(|i| wire::fixture_key(i).public).collect(),
            wire::ResourceProfile::Complete32MibN31V1,
        )
        .unwrap();
        let Message::Propose(p) = &mut message else {
            unreachable!()
        };
        p.value.resize(codec::MAX_LOGICAL, 1);
        let (raw, logical) = Off.encode(&c, &message).unwrap();
        assert_eq!(Zstd1.encode(&c, &message).unwrap().0, raw);
        let plain = PoaV1.encode(&c, &message).unwrap().0;
        assert!(plain.len() > codec::MAX_LOGICAL && plain.len() < logical);
        assert_eq!(PoaV1Zstd1.encode(&c, &message).unwrap().0, plain);
        assert_eq!(PoaV1Zstd1.decode(&c, &plain, logical).unwrap(), message);
    }

    #[test]
    fn compact_envelopes_bind_mode_length_and_one_payload() {
        let (c, p) = structured_sample();
        let (standalone, logical) = Zstd1.encode(&c, &p).unwrap();
        let (plain, _) = PoaV1.encode(&c, &p).unwrap();
        let (zipped, _) = PoaV1Zstd1.encode(&c, &p).unwrap();
        assert_eq!(plain[4], PLAIN);
        assert_eq!(zipped[4], ZSTD);
        assert!(zipped.len() < plain.len() && plain.len() < logical);
        assert!(PoaV1.decode(&c, &zipped, logical).is_err());
        assert_eq!(PoaV1Zstd1.decode(&c, &plain, logical).unwrap(), p);
        let raw = c.encode(&p).unwrap();
        for (mode, frame) in [(PoaV1, plain), (PoaV1Zstd1, zipped)] {
            assert_eq!(mode.decode(&c, &raw, logical).unwrap(), p);
            assert_eq!(mode.decode(&c, &frame, logical).unwrap(), p);
            assert!(mode.decode(&c, &standalone, logical).is_err());
            assert!(mode.decode(&c, &frame, logical - 1).is_err());
            for other in [Off, Zstd1] {
                assert!(other.decode(&c, &frame, logical).is_err());
            }
            let mut bad = frame.clone();
            bad[4] = 2;
            assert!(mode.decode(&c, &bad, logical).is_err());
            for len in [
                0,
                frame.len() as u32,
                logical as u32 - 1,
                logical as u32 + 1,
                u32::MAX,
            ] {
                let mut bad = frame.clone();
                bad[5..HEADER].copy_from_slice(&len.to_le_bytes());
                assert!(mode.decode(&c, &bad, c.max_wire_bytes()).is_err());
            }
            for cut in 0..=HEADER {
                assert!(mode.decode(&c, &frame[..cut], logical).is_err());
            }
            for bad in [
                [frame.as_slice(), &[0]].concat(),
                [&frame[..HEADER], &standalone].concat(),
            ] {
                assert!(mode.decode(&c, &bad, logical).is_err());
            }
            let unstructured = sample(&c);
            assert_eq!(
                mode.encode(&c, &unstructured).unwrap().0,
                c.encode(&unstructured).unwrap()
            );
        }
    }

    #[test]
    fn preserves_raw_proposals_and_rejects_wrong_types_and_trailing_data() {
        let c = Committee::new(
            [71; 32],
            (0..4).map(|i| wire::fixture_key(i).public).collect(),
        )
        .unwrap();
        let m = sample(&c);
        let raw = c.encode(&m).unwrap();
        let (frame, logical) = Zstd1.encode(&c, &m).unwrap();
        assert_eq!(logical, raw.len());
        assert!(frame.len() < raw.len());
        assert_eq!(Off.encode(&c, &m).unwrap().0, raw);
        assert_eq!(Zstd1.decode(&c, &raw, logical).unwrap(), m);
        assert_eq!(Zstd1.decode(&c, &frame, logical).unwrap(), m);
        assert!(Off.decode(&c, &frame, logical).is_err());
        assert!(Zstd1.decode(&c, &frame, logical - 1).is_err());
        let mut malformed = raw.clone();
        malformed.push(0);
        let mut not_a_proposal = raw.clone();
        not_a_proposal[..4].copy_from_slice(&1u32.to_le_bytes());
        let nested = [frame.clone(), vec![0; 4096]].concat();
        let mut stats = Stats::default();
        for bad in [malformed, not_a_proposal, nested] {
            let wire = codec::compress(&bad, c.max_wire_bytes()).unwrap().unwrap();
            assert!(stats.decode(Zstd1, &c, &wire, c.max_wire_bytes()).is_err());
        }
        assert_eq!(stats.rejected_compressed, 3);
        stats.decode(Zstd1, &c, &frame, logical).unwrap();
        stats.sent(logical, frame.len());
        stats.sent(logical, logical);
        let mut snapshot = json!({});
        stats.record(Off, &mut snapshot);
        assert_eq!(snapshot, json!({}));
        stats.record(Zstd1, &mut snapshot);
        assert_eq!(
            snapshot["proposal_compression_stats"],
            json!({
                "proposals":2, "compressed":1, "logical_bytes":2*logical, "wire_bytes":logical+frame.len(),
                "written_bytes":0, "received_compressed":1, "rejected_compressed":3
            })
        );
    }
}
