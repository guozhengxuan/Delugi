//! Structural transport encoding for the signed availability witness. The other
//! PROPOSE fields keep their canonical encodings. All integers are LE.
//!
//! Per producer, the context, capacity and producer index are common. A tip's
//! remaining identity is (height, top, partial), even on conflicting branches.
//! Proof slots follow the selected dictionary entries in byte order. The fixed
//! target and each tip determine the direction, including both idle cases.
//! This module never verifies votes, availability or history on behalf of Q.
//!
//! Body layout (all counts except those explicitly sized are inferred):
//! - u32 shell length, (header, value, history), u32 authentication length, authentication
//! - u16 row count, (u32 signer, 64-byte signature) per row, u64 chunk capacity
//! - per producer: u16 dictionary length, tips, packed row indices, option tag
//! - for Some: original base proof, packed witness bitmap, shared prefix proofs
//! - original bincode vector of fork proofs

use crate::availability::MAX_PREFIX_PROOF_BYTES;
use crate::history::History;
use crate::wire::{Committee, Header, Message, Proposal, Signed};
use std::cmp::Reverse;

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Breakdown {
    pub(super) columns: usize,
    pub(super) rows: usize,
    pub(super) distinct: usize,
    pub(super) assignment_bytes: usize,
    pub(super) bitmap_bytes: usize,
    pub(super) dictionary_bytes: usize,
    pub(super) proof_bytes: usize,
}

// Fixed-integer bincode 1.3 field widths for the existing signed types.
// Borrow raw slices so identical proofs are copied without parsing hash values.
const TIP: usize = 8 + 32 + 32;
const CHECKPOINT: usize = 64 + 8 + 4 + TIP;
const SIGNATURE: usize = 64;
const ROW_FIXED: usize = 4 + 64 + 8 + 8 + 8 + SIGNATURE;
const SIGNED_BATCH_HEADER: usize = 4 + 64 + 4 + 8 + 32 + 32 + 8 + SIGNATURE;
const PROPOSAL_OVERHEAD: usize = 4 + 8; // Message tag and witness vector length

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, bytes: usize) -> Result<&'a [u8], String> {
        if bytes > self.0.len() {
            return Err("truncated PoA record".into());
        }
        let (record, tail) = self.0.split_at(bytes);
        self.0 = tail;
        Ok(record)
    }

    fn u16(&mut self) -> Result<usize, String> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()) as usize)
    }

    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn count(&mut self, max: usize) -> Result<usize, String> {
        let count = u64::from_le_bytes(self.take(8)?.try_into().unwrap());
        if count > max as u64 {
            return Err("PoA count exceeds limit".into());
        }
        Ok(count as usize)
    }

    fn option(&mut self) -> Result<bool, String> {
        match self.take(1)?[0] {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err("bad PoA option tag".into()),
        }
    }

    fn signature(&mut self) -> Result<(), String> {
        if self.count(SIGNATURE)? != SIGNATURE {
            return Err("bad signature length".into());
        }
        self.take(SIGNATURE)?;
        Ok(())
    }

    fn optional_digest(&mut self) -> Result<(), String> {
        if self.option()? {
            self.take(32)?;
        }
        Ok(())
    }

    fn statement(&mut self) -> Result<(), String> {
        self.take(4 + 64 + 4 + 8)?; // signer, context, tag, round
        self.optional_digest()?;
        self.signature()
    }

    fn optional_cer(&mut self, n: usize) -> Result<(), String> {
        if self.option()? {
            self.statement()?;
            for _ in 0..self.count(n)? {
                self.statement()?;
            }
        }
        Ok(())
    }

    // Scan the original (Signed<Header>, value, History) tuple without
    // allocating from its nested Vec lengths. The ordinary decoder still
    // checks the complete tuple and the core subsequently validates it.
    fn shell(mut self, n: usize, value_budget: usize) -> Result<(), String> {
        self.take(4 + 64 + 8 + 3 * 32 + 8 + 8)?; // through Entries.pivot
        self.optional_digest()?;
        for _ in 0..self.count(2)? {
            self.take(8)?;
            match self.u32()? {
                0 => {
                    self.take(32)?;
                }
                1 => (),
                _ => return Err("invalid entry variant".into()),
            }
        }
        self.signature()?;
        let value = self.count(value_budget)?;
        self.take(value)?;
        match self.u32()? {
            0 => (),
            1 => {
                for _ in 0..self.count(n)? {
                    self.take(4 + 64 + 8)?;
                    let positives = self.count(3)?;
                    self.take(positives * (8 + 32))?;
                    self.signature()?;
                }
                self.take(8)?;
                self.optional_cer(n)?;
                for _ in 0..self.count(2)? {
                    self.take(8)?;
                    self.optional_cer(n)?;
                }
            }
            _ => return Err("invalid history variant".into()),
        }
        if !self.0.is_empty() {
            return Err("trailing PoA shell data".into());
        }
        Ok(())
    }

    fn peaks(&mut self) -> Result<(), String> {
        let count = self.count(64)?;
        self.take(count * (4 + 32))?;
        Ok(())
    }

    fn basic(&mut self) -> Result<(), String> {
        match self.u32()? {
            0 => Ok(()),
            1 => {
                self.peaks()?;
                let suffixes = self.count(128)?;
                self.take(suffixes * 32)?;
                Ok(())
            }
            _ => Err("unknown basic MMR proof".into()),
        }
    }

    // PrefixProof is self-delimiting. Bound every nested vector before use
    // instead of allocating from lengths supplied by the sender.
    fn proof(&mut self) -> Result<&'a [u8], String> {
        let start = self.0;
        match self.u32()? {
            0 => {}
            1 | 2 => self.basic()?,
            3 => {
                self.basic()?;
                self.take(32)?;
                self.peaks()?;
                self.basic()?;
            }
            _ => return Err("unknown MMR proof".into()),
        }
        let len = start.len() - self.0.len();
        debug_assert!(len <= MAX_PREFIX_PROOF_BYTES);
        Ok(&start[..len])
    }

    // Fork proofs are opaque to this transform. Preserve their original order.
    fn forks(mut self, n: usize) -> Result<&'a [u8], String> {
        let tail = self.0;
        let count = self.count(n)?;
        if self.0.len() != count * 2 * SIGNED_BATCH_HEADER {
            return Err("truncated forks or trailing PoA bytes".into());
        }
        for header in self.0.chunks_exact(SIGNED_BATCH_HEADER) {
            let mut sig = Reader(&header[SIGNED_BATCH_HEADER - SIGNATURE - 8..]);
            if sig.count(SIGNATURE)? != SIGNATURE {
                return Err("invalid fork signature length".into());
            }
        }
        Ok(tail)
    }
}

fn width(count: usize) -> usize {
    (usize::BITS - (count - 1).leading_zeros()) as usize
}

// Low bits first. Each column and signer bitmap starts on a byte boundary.
fn pack(out: &mut Vec<u8>, entries: &[usize], bits: usize) {
    let start = out.len();
    out.resize(start + (entries.len() * bits).div_ceil(8), 0);
    for (i, &value) in entries.iter().enumerate() {
        for j in 0..bits {
            let at = i * bits + j;
            out[start + at / 8] |= (((value >> j) & 1) as u8) << (at % 8);
        }
    }
}

fn unpack(input: &mut Reader<'_>, count: usize, bits: usize) -> Result<Vec<usize>, String> {
    let len = count * bits;
    let bytes = input.take(len.div_ceil(8))?;
    if len % 8 != 0 && bytes[len / 8] >> (len % 8) != 0 {
        return Err("noncanonical PoA padding".into());
    }
    let mut entries = vec![0; count];
    for (i, value) in entries.iter_mut().enumerate() {
        for j in 0..bits {
            let at = i * bits + j;
            *value |= (((bytes[at / 8] >> (at % 8)) & 1) as usize) << j;
        }
    }
    Ok(entries)
}

fn height(tip: &[u8]) -> u64 {
    u64::from_le_bytes(tip[..8].try_into().unwrap())
}

pub(super) fn encode(
    committee: &Committee,
    message: &Message,
) -> Result<Option<(Vec<u8>, Breakdown)>, String> {
    let Message::Propose(p) = message else {
        return Ok(None);
    };
    let shell = committee.encode(&(&p.header, &p.value, &p.history))?;
    let mut out = Vec::with_capacity(shell.len() + 4);
    out.extend_from_slice(&(shell.len() as u32).to_le_bytes());
    out.extend_from_slice(&shell);
    // Some legal legacy witnesses (e.g. a different signer ordering) have no
    // exact compact encoding. Never normalize those bytes under their signature.
    let Ok(stats) = encode_witness(committee, p, &mut out) else {
        return Ok(None);
    };
    Ok((out.len() <= committee.max_wire_bytes()).then_some((out, stats)))
}

fn encode_witness(c: &Committee, p: &Proposal, out: &mut Vec<u8>) -> Result<Breakdown, String> {
    let n = c.keys.len();
    let f = (n - 1) / 3;
    let mut input = Reader(&p.witness);
    let auth = input.count(c.input_budget())?;
    out.extend_from_slice(&(auth as u32).to_le_bytes());
    out.extend_from_slice(input.take(auth)?);
    let m = input.count(n)?;
    if m < n - f {
        return Err("short PoA pool".into());
    }
    out.extend_from_slice(&(m as u16).to_le_bytes());
    let ctx = c.encode(&p.header.body.context)?;
    let mut rows = Vec::with_capacity(m);
    let mut positions = vec![None; n];
    let mut capacity = None;
    for i in 0..m {
        let signer = input.u32()?;
        if signer as usize >= n
            || positions[signer as usize].replace(i).is_some()
            || input.take(ctx.len())? != ctx
            || input.take(8)? != p.header.body.round.to_le_bytes()
            || input.count(n)? != n
        {
            return Err("incompatible observation".into());
        }
        let cells = input.take(n * CHECKPOINT)?;
        for (k, cell) in cells.chunks_exact(CHECKPOINT).enumerate() {
            let cap = &cell[64..72];
            if cell[..64] != ctx
                || *capacity.get_or_insert(cap) != cap
                || cell[72..76] != (k as u32).to_le_bytes()
            {
                return Err("incompatible checkpoint".into());
            }
        }
        rows.push(cells);
        if input.count(SIGNATURE)? != SIGNATURE {
            return Err("wrong observation signature length".into());
        }
        out.extend_from_slice(&signer.to_le_bytes());
        out.extend_from_slice(input.take(SIGNATURE)?);
    }
    out.extend_from_slice(capacity.ok_or("missing checkpoint")?);
    if input.count(n)? != n {
        return Err("wrong coordinate count".into());
    }
    let mut stats = Breakdown {
        columns: n,
        rows: m,
        ..Breakdown::default()
    };
    for k in 0..n {
        let end = (k + 1) * CHECKPOINT;
        let tips: Vec<_> = rows.iter().map(|row| &row[end - TIP..end]).collect();
        let mut dict = tips.clone();
        dict.sort_unstable();
        dict.dedup();
        let ids: Vec<_> = tips
            .iter()
            .map(|tip| dict.binary_search(tip).unwrap())
            .collect();
        out.extend_from_slice(&(dict.len() as u16).to_le_bytes());
        for item in &dict {
            out.extend_from_slice(item);
        }
        stats.distinct += dict.len();
        stats.dictionary_bytes += 2 + dict.len() * TIP;
        let before = out.len();
        pack(out, &ids, width(dict.len()));
        stats.assignment_bytes += out.len() - before;

        let tag = input.take(1)?[0];
        out.push(tag);
        if tag == 0 {
            continue;
        }
        if tag != 1 {
            return Err("bad coordinate tag".into());
        }
        let base_link = input.proof()?;
        out.extend_from_slice(base_link);
        stats.proof_bytes += base_link.len();
        if input.count(f + 1)? != f + 1 {
            return Err("wrong witness count".into());
        }
        let mut bitmap = vec![0; m];
        let mut slots = vec![None; dict.len()];
        let mut previous = None;
        for _ in 0..=f {
            let signer = input.u32()?;
            let row = positions
                .get(signer as usize)
                .copied()
                .flatten()
                .ok_or("missing witness")?;
            let key = (Reverse(height(tips[row])), signer);
            if previous.replace(key).is_some_and(|old| old >= key) {
                return Err("non-constructor witness order".into());
            }
            bitmap[row] = 1;
            let proof = input.proof()?;
            if *slots[ids[row]].get_or_insert(proof) != proof {
                return Err("distinct witness proofs for one endpoint pair".into());
            }
        }
        pack(out, &bitmap, 1);
        stats.bitmap_bytes += m.div_ceil(8);
        for proof in slots.into_iter().flatten() {
            out.extend_from_slice(proof);
            stats.proof_bytes += proof.len();
        }
    }
    out.extend_from_slice(input.forks(n)?);
    debug_assert!((stats.columns..=stats.columns * stats.rows).contains(&stats.distinct));
    Ok(stats)
}

// Preflight stores only bounded references into the wire member. Charge each
// logical copy before allocating the expanded observation matrix and proofs.
struct Column<'a> {
    tips: Vec<&'a [u8]>,
    base: Option<&'a [u8]>,
    witnesses: Vec<(u32, &'a [u8])>,
}

fn read_column<'a>(
    input: &mut Reader<'a>,
    rows: &[(u32, &[u8])],
    threshold: usize,
    remaining: &mut usize,
) -> Result<Column<'a>, String> {
    let m = rows.len();
    let count = input.u16()?;
    if count == 0 || count > m {
        return Err("invalid checkpoint dictionary size".into());
    }
    let dict: Vec<_> = input.take(count * TIP)?.chunks_exact(TIP).collect();
    if dict.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err("unsorted or duplicate checkpoint".into());
    }
    let ids = unpack(input, m, width(count))?;
    let mut used = vec![false; count];
    let mut tips = Vec::with_capacity(m);
    for &id in &ids {
        if id >= count {
            return Err("invalid PoA dictionary index".into());
        }
        used[id] = true;
        tips.push(dict[id]);
    }
    if used.contains(&false) {
        return Err("unused checkpoint".into());
    }
    let mut col = Column {
        tips,
        base: None,
        witnesses: Vec::new(),
    };
    match input.take(1)?[0] {
        0 => return Ok(col),
        1 => (),
        _ => return Err("unknown PoA coordinate".into()),
    }
    let base = input.proof()?;
    col.base = Some(base);
    let bitmap = unpack(input, m, 1)?;
    let mut selected: Vec<_> = (0..m).filter(|&i| bitmap[i] == 1).collect();
    if selected.len() != threshold {
        return Err("invalid PoA witness bitmap".into());
    }
    used.fill(false);
    for &i in &selected {
        used[ids[i]] = true;
    }
    let mut proofs = vec![&[][..]; count];
    for (slot, present) in proofs.iter_mut().zip(used) {
        if present {
            *slot = input.proof()?;
        }
    }
    selected.sort_unstable_by_key(|&i| (Reverse(height(col.tips[i])), rows[i].0));
    *remaining = remaining
        .checked_sub(base.len() + 8)
        .ok_or("PoA coordinate expansion")?;
    for i in selected {
        let proof = proofs[ids[i]];
        *remaining = remaining
            .checked_sub(4 + proof.len())
            .ok_or("PoA proof expansion")?;
        col.witnesses.push((rows[i].0, proof));
    }
    Ok(col)
}

pub(super) fn decode(c: &Committee, bytes: &[u8], logical: usize) -> Result<Message, String> {
    if bytes.len() > c.max_wire_bytes() || logical > c.max_wire_bytes() {
        return Err("PoA proposal exceeds committee limit".into());
    }
    let n = c.keys.len();
    let f = (n - 1) / 3;
    let mut input = Reader(bytes);
    let shell_len = input.u32()? as usize;
    let size = logical
        .checked_sub(shell_len)
        .and_then(|v| v.checked_sub(PROPOSAL_OVERHEAD))
        .ok_or("oversized PoA shell")?;
    let shell = input.take(shell_len)?;
    let value_budget = c
        .input_budget()
        .checked_sub(size)
        .ok_or("oversized witness")?;
    Reader(shell).shell(n, value_budget)?;
    let (header, value, history): (Signed<Header>, Vec<u8>, History) = c.decode(shell)?;
    let auth_len = input.u32()? as usize;
    let auth = input.take(auth_len)?;
    let m = input.u16()?;
    if m < n - f || m > n {
        return Err("invalid PoA pool size".into());
    }
    // n and m are bounded by the local committee. The four vector lengths,
    // row widths and Option tags are present even without a single proof.
    let fixed = 32 + auth_len + m * (ROW_FIXED + n * CHECKPOINT) + n;
    let mut remaining = size
        .checked_sub(fixed)
        .ok_or("PoA matrix exceeds declared size")?;
    let mut seen = vec![false; n];
    let mut rows = Vec::with_capacity(m);
    for _ in 0..m {
        let signer = input.u32()?;
        if signer as usize >= n || std::mem::replace(&mut seen[signer as usize], true) {
            return Err("invalid or duplicate observation signer".into());
        }
        rows.push((signer, input.take(SIGNATURE)?));
    }
    let capacity = input.take(8)?;
    let mut columns = Vec::with_capacity(n);
    for _ in 0..n {
        columns.push(read_column(&mut input, &rows, f + 1, &mut remaining)?);
    }
    let forks = input.forks(n)?;
    if remaining != forks.len() - 8 {
        return Err("incorrect expanded PoA length".into());
    }

    let mut witness = Vec::with_capacity(size);
    let ctx = c.encode(&header.body.context)?;
    witness.extend_from_slice(&(auth_len as u64).to_le_bytes());
    witness.extend_from_slice(auth);
    witness.extend_from_slice(&(m as u64).to_le_bytes());
    for (i, (signer, signature)) in rows.iter().enumerate() {
        witness.extend_from_slice(&signer.to_le_bytes());
        witness.extend_from_slice(&ctx);
        witness.extend_from_slice(&header.body.round.to_le_bytes());
        witness.extend_from_slice(&(n as u64).to_le_bytes());
        for (k, col) in columns.iter().enumerate() {
            witness.extend_from_slice(&ctx);
            witness.extend_from_slice(capacity);
            witness.extend_from_slice(&(k as u32).to_le_bytes());
            witness.extend_from_slice(col.tips[i]);
        }
        witness.extend_from_slice(&(SIGNATURE as u64).to_le_bytes());
        witness.extend_from_slice(signature);
    }
    witness.extend_from_slice(&(n as u64).to_le_bytes());
    for col in columns {
        witness.push(u8::from(col.base.is_some()));
        if let Some(link) = col.base {
            witness.extend_from_slice(link);
            witness.extend_from_slice(&(col.witnesses.len() as u64).to_le_bytes());
            for (signer, proof) in col.witnesses {
                witness.extend_from_slice(&signer.to_le_bytes());
                witness.extend_from_slice(proof);
            }
        }
    }
    witness.extend_from_slice(forks);
    let message = Message::Propose(Proposal {
        header,
        value,
        witness,
        history,
    });
    if c.encoded_size(&message)? != logical as u64 {
        return Err("PoA canonical size mismatch".into());
    }
    Ok(message)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::availability::{
        genesis_binding, AvailabilityConfig, AvailabilityProof, BaseCertificate, Descriptor,
        ForkProof, Observation, PrefixAvailability, Witness,
    };
    use crate::batch::BatchStore;
    use crate::history::Entries;
    use crate::mmr::PrefixProof;
    use crate::wire::{self, fixture_key, sign, Kind, Statement};

    // A signed proposal with a certified base, one advance, an idle coordinate
    // proved both ways, one fork and one unproven coordinate. Two observers
    // share the same nonempty crossing proof, but both signatures must survive.
    pub(in crate::compression) fn fixture() -> (Committee, Message) {
        let c = Committee::new([71; 32], (0..4).map(|i| fixture_key(i).public).collect()).unwrap();
        let cfg = AvailabilityConfig::new(c.clone(), 4).unwrap();
        let mut store = BatchStore::new(c.clone(), 4).unwrap();
        for k in 0..2 {
            for h in 1..=5 {
                store.produce(&fixture_key(k), k, vec![h]).unwrap();
            }
        }
        let a = store.checkpoints(0);
        let b = store.checkpoints(1);
        let genesis = genesis_binding(&cfg.mmr, 1, 4).frontier;
        let mut frontier = genesis.clone();
        frontier[0] = a[1].clone();
        frontier[1] = b[2].clone();
        let value = c
            .encode(&Descriptor {
                base: 0,
                frontier: genesis,
                targets: frontier.clone(),
                freezes: vec![false; 4],
            })
            .unwrap();
        let header = |round: u64, x: &Vec<u8>, pi: &Vec<u8>| {
            let signer = (round - 1) as u32;
            sign(
                &fixture_key(signer),
                signer,
                Header {
                    context: c.context.clone(),
                    round,
                    value_hash: c.hash(x),
                    witness_hash: c.hash(pi),
                    history_hash: c.hash(&History::Empty),
                    entries: Entries::empty(),
                },
            )
        };
        let h = header(1, &value, &vec![]);
        let digest = wire::proposal_digest(&h.body);
        let cers = (0..3)
            .map(|i| {
                sign(
                    &fixture_key(i),
                    i,
                    Statement {
                        context: c.context.clone(),
                        kind: Kind::Cer,
                        round: 1,
                        digest: Some(digest),
                    },
                )
            })
            .collect();
        let authentication = c
            .encode(&BaseCertificate {
                header: h,
                value,
                cers,
            })
            .unwrap();
        let mut targets = frontier.clone();
        targets[0] = a[2].clone();
        let pool = [2, 1, 3, 0]
            .into_iter()
            .map(|i| {
                let mut coordinates = frontier.clone();
                coordinates[0] = a[5].clone();
                if i == 2 {
                    coordinates[0].partial[0] ^= 1;
                }
                if i == 3 {
                    coordinates[0].top[0] ^= 1;
                }
                coordinates[1] = b[if i == 0 { 5 } else { 1 }].clone();
                sign(
                    &fixture_key(i),
                    i,
                    Observation {
                        context: c.context.clone(),
                        round: 2,
                        coordinates,
                    },
                )
            })
            .collect();
        let shared = store.proof(&a[2], &a[5]).unwrap();
        assert!(matches!(shared, PrefixProof::Crossing { .. }));
        let evidence = |base_to_target, first, second| {
            Some(PrefixAvailability {
                base_to_target,
                witnesses: vec![
                    Witness {
                        signer: 0,
                        proof: first,
                    },
                    Witness {
                        signer: 1,
                        proof: second,
                    },
                ],
            })
        };
        let fork = |v| {
            BatchStore::new(c.clone(), 4)
                .unwrap()
                .produce(&fixture_key(2), 2, vec![v])
                .unwrap()
                .header
        };
        let witness = c
            .encode(&AvailabilityProof {
                authentication,
                pool,
                coordinates: vec![
                    evidence(store.proof(&a[1], &a[2]).unwrap(), shared.clone(), shared),
                    evidence(
                        PrefixProof::Empty,
                        store.proof(&b[2], &b[5]).unwrap(),
                        store.proof(&b[1], &b[2]).unwrap(),
                    ),
                    None,
                    None,
                ],
                forks: vec![ForkProof {
                    first: fork(0),
                    second: fork(1),
                }],
            })
            .unwrap();
        let value = c
            .encode(&Descriptor {
                base: 1,
                frontier,
                targets,
                freezes: vec![false, false, true, false],
            })
            .unwrap();
        let p = Proposal {
            header: header(2, &value, &witness),
            value,
            witness,
            history: History::Empty,
        };
        c.verify_proposal(&p, |r, x, pi| cfg.q(r, x, pi)).unwrap();
        (c, Message::Propose(p))
    }

    #[test]
    fn signed_columns_preserve_every_byte_and_original_order() {
        let (c, mut message) = fixture();
        let raw = c.encode(&message).unwrap();
        let (body, stats) = encode(&c, &message).unwrap().unwrap();
        assert_eq!((stats.columns, stats.rows, stats.distinct), (4, 4, 7));
        assert_eq!(stats.assignment_bytes, 2);
        assert_eq!(stats.bitmap_bytes, 2);
        let decoded = decode(&c, &body, raw.len()).unwrap();
        assert_eq!(c.encode(&decoded).unwrap(), raw);
        assert_eq!(encode(&c, &decoded).unwrap().unwrap().0, body);
        let Message::Propose(p) = &mut message else {
            unreachable!()
        };
        let mut proof: AvailabilityProof = c.decode(&p.witness).unwrap();
        proof.coordinates[0].as_mut().unwrap().witnesses.reverse();
        p.witness = c.encode(&proof).unwrap();
        p.header.body.witness_hash = c.hash(&p.witness);
        p.header = sign(&fixture_key(1), 1, p.header.body.clone());
        let cfg = AvailabilityConfig::new(c.clone(), 4).unwrap();
        c.verify_proposal(p, |r, x, pi| cfg.q(r, x, pi)).unwrap();
        assert!(encode(&c, &message).unwrap().is_none());
    }

    #[test]
    fn rejects_out_of_range_counts_bad_padding_and_missing_or_unused_records() {
        let (c, message) = fixture();
        let logical = c.encoded_size(&message).unwrap() as usize;
        let (body, _) = encode(&c, &message).unwrap().unwrap();
        let reject = |bytes: &[u8]| assert!(decode(&c, bytes, logical).is_err());
        let mut rd = Reader(&body);
        let shell = rd.u32().unwrap() as usize;
        rd.take(shell).unwrap();
        let auth = rd.u32().unwrap() as usize;
        rd.take(auth).unwrap();
        let pool = body.len() - rd.0.len();
        let m = rd.u16().unwrap();
        let rows = pool + 2;
        let dict = rows + m * (4 + SIGNATURE) + 8;
        rd.take(dict - rows).unwrap();
        assert_eq!(rd.u16().unwrap(), 3);
        rd.take(3 * TIP).unwrap();
        let assignment = body.len() - rd.0.len();
        rd.take(2).unwrap(); // assignments and Some tag
        rd.proof().unwrap();
        let bitmap = body.len() - rd.0.len();
        rd.take(1).unwrap();
        let shared = rd.proof().unwrap();
        let next = body.len() - rd.0.len();
        assert_eq!(rd.u16().unwrap(), 2);

        for (offset, value) in [
            (pool, 0),
            (rows, body[rows + 4 + SIGNATURE]),
            (dict, 0),
            (dict, m as u8 + 1),
            (assignment, 0),
            (assignment, 0xff),
            (assignment + 1, 2),
            (bitmap, 0),
            (bitmap, 0x0f),
            (bitmap, body[bitmap] | 0x80),
            (bitmap + 1, 0xff),
            (next + 2 + 2 * TIP, 0xf0),
        ] {
            let mut bad = body.clone();
            bad[offset] = value;
            reject(&bad);
        }
        let mut bad = body.clone();
        bad.copy_within(dict + 2..dict + 2 + TIP, dict + 2 + TIP);
        reject(&bad);
        let mut bad = body.clone();
        bad.splice(next..next, shared.iter().copied());
        reject(&bad);
        let mut bad = body.clone();
        bad.drain(bitmap + 1..next);
        reject(&bad);
        let mut bad = body.clone();
        bad.extend_from_slice(&[0]);
        reject(&bad);
        for i in [
            0,
            4 + 4 + 64 + 8 + 3 * 32 + 8 + 8 + 1,
            4 + shell,
            bitmap + 1 + 4 + 4,
        ] {
            let mut bad = body.clone();
            bad[i..i + 8].fill(0xff);
            reject(&bad);
        }
        for end in [0, 3, shell, dict, bitmap, next, body.len() - 1] {
            reject(&body[..end]);
        }
        for wrong_size in [logical - 1, logical + 1, usize::MAX] {
            assert!(decode(&c, &body, wrong_size).is_err());
        }
    }

    #[test]
    fn packed_indices_round_trip_across_byte_boundaries() {
        for count in [1, 2, 3, 4, 5, 8, 17, 31, 34, 50, 257, 1024] {
            let expected: Vec<_> = (0..count).rev().collect();
            let mut buf = Vec::new();
            pack(&mut buf, &expected, width(count));
            assert_eq!(buf.len(), (count * width(count)).div_ceil(8));
            assert_eq!(
                unpack(&mut Reader(&buf), count, width(count)).unwrap(),
                expected
            );
        }
    }
}
