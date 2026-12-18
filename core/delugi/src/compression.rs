//! Optional transport encoding of one already signed PROPOSE. No changes to
//! the ordering message format, signed domains, or validation predicates.
use crate::wire::{Committee, Message};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use shared_proposal_codec as codec;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum ProposalCompression {
    #[default]
    #[serde(rename = "off")]
    Off,
    #[serde(rename = "zstd-1")]
    Zstd1,
}

impl ProposalCompression {
    pub(crate) fn is_off(&self) -> bool {
        *self == Self::Off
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
        if self == Self::Zstd1 && matches!(message, Message::Propose(_)) {
            if let Some(frame) = codec::compress(&raw, committee.max_wire_bytes())? {
                return Ok((frame, logical));
            }
        }
        Ok((raw, logical))
    }

    /// Bound aggregate expansion within a bundle. Reserve the raw length of
    /// every sibling first, then charge expansion in original member order.
    /// An invalid member gets a zero allowance without suppressing its peers.
    pub(crate) fn member_limit(self, bytes: &[u8], spare: &mut usize) -> usize {
        if self.is_off() || !bytes.starts_with(&codec::MAGIC) {
            return bytes.len();
        }
        match codec::inspect(bytes, bytes.len() + *spare) {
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
        if !bytes.starts_with(&codec::MAGIC) {
            return committee.decode(bytes);
        }
        if self.is_off() {
            return Err("proposal compression is disabled".into());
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
        if !mode.is_off() && bytes.starts_with(&codec::MAGIC) {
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
    use super::ProposalCompression::{Off, Zstd1};
    use super::*;
    use crate::wire;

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
