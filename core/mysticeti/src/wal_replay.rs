//! Independent binary WAL auditor and replayer for Mysticeti-C (`96fd8315`).
//!
//! Decodes the native WAL format (`<crc32:u64, len:u32, tag:u32>` inside `MAP_SIZE`
//! segments) WITHOUT touching `mysticeti_core::core::Core` or `BlockStore`:
//!   - Verifies zero-padded map tails, segment boundaries, and CRC32 checksums.
//!   - Independently decodes bincode `StatementBlock` records (tags 1 and 3),
//!     recomputes the `Blake2b-256` unsigned preimage, verifies the `ed25519-consensus`
//!     block signature against the committee's raw 32-byte public keys, and verifies
//!     `BlockReference.digest == Blake2b-256(unsigned || signature)` (and genesis zero rules).
//!   - Replays persisted `CommitData` records (tag 5), checking anchor membership in
//!     `sub_dag`, single-commit uniqueness, causal ancestor retention, exact batch IDs,
//!     and `DLGCOH01` (or raw UTF-8) ordered transaction extraction.

use blake2::{Blake2b, Digest as _};
use digest::consts::{U32, U64};
use ed25519_consensus::{Signature, VerificationKey};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

pub const DEFAULT_WAL_MAP_SIZE: u64 = 0x10_000_000;
const WAL_HEADER_BYTES: u64 = 16;

type Blake2b256 = Blake2b<U32>;
type Blake2b512 = Blake2b<U64>;

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DecodedBlockRef {
    pub authority: u64,
    pub round: u64,
    pub digest_hex: String,
    pub bincode_id_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedBlock {
    pub reference: DecodedBlockRef,
    pub includes: Vec<DecodedBlockRef>,
    pub shared_transactions: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaterializedBatch {
    pub exact_batch_id: String,
    pub slot: String,
    pub payload_bytes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaterializedOutput {
    pub output_index: u64,
    pub exact_batch_id: String,
    pub origin: u64,
    pub sequence: u64,
    pub useful_bytes: usize,
    pub request_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalReplayReport {
    pub wal_sha256: String,
    pub boundary_bytes: u64,
    pub wal_entries: u64,
    pub native_blocks_verified: usize,
    pub native_commit_count: u64,
    pub committed_anchors: Vec<String>,
    pub batches: Vec<MaterializedBatch>,
    pub outputs: Vec<MaterializedOutput>,
    pub raw_utf8_transactions: Vec<String>,
    pub native_output_count: u64,
    pub uncredited_payload_count: u64,
}

struct BincodeReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BincodeReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if n > self.data.len().saturating_sub(self.pos) {
            return Err("truncated native bincode value".into());
        }
        let slice = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn u32_le(&mut self) -> Result<u32, String> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes(b.try_into().unwrap()))
    }

    fn u64_le(&mut self) -> Result<u64, String> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes(b.try_into().unwrap()))
    }

    fn u128_le(&mut self) -> Result<u128, String> {
        let b = self.take(16)?;
        Ok(u128::from_le_bytes(b.try_into().unwrap()))
    }

    fn vec_bytes(&mut self) -> Result<&'a [u8], String> {
        let len = usize::try_from(self.u64_le()?).map_err(|_| "bincode length overflow")?;
        self.take(len)
    }

    fn count(&mut self, min_elem_bytes: usize) -> Result<usize, String> {
        let c = usize::try_from(self.u64_le()?).map_err(|_| "bincode count overflow")?;
        let rem = self.data.len().saturating_sub(self.pos);
        if min_elem_bytes > 0 && c > rem / min_elem_bytes {
            return Err("native vector count exceeds remaining bytes".into());
        }
        Ok(c)
    }

    fn finish(&self) -> Result<(), String> {
        if self.pos != self.data.len() {
            return Err(format!(
                "trailing native bincode bytes: {} remaining",
                self.data.len() - self.pos
            ));
        }
        Ok(())
    }
}

fn read_reference(reader: &mut BincodeReader<'_>) -> Result<(DecodedBlockRef, [u8; 32]), String> {
    let start = reader.pos;
    let authority = reader.u64_le()?;
    let round = reader.u64_le()?;
    let digest_slice = reader.vec_bytes()?;
    if digest_slice.len() != 32 {
        return Err("native reference digest is not 32 bytes".into());
    }
    let mut digest = [0u8; 32];
    digest.copy_from_slice(digest_slice);
    let bincode_id_hex = hex::encode(&reader.data[start..reader.pos]);
    Ok((
        DecodedBlockRef {
            authority,
            round,
            digest_hex: hex::encode(digest),
            bincode_id_hex,
        },
        digest,
    ))
}

fn hash_reference_bytes(authority: u64, round: u64, digest: &[u8; 32]) -> [u8; 48] {
    let mut out = [0u8; 48];
    out[..8].copy_from_slice(&authority.to_be_bytes());
    out[8..16].copy_from_slice(&round.to_be_bytes());
    out[16..48].copy_from_slice(digest);
    out
}

pub fn decode_and_verify_block(
    raw: &[u8],
    committee_pubkeys: &[[u8; 32]],
) -> Result<DecodedBlock, String> {
    let mut reader = BincodeReader::new(raw);
    let (reference, ref_digest) = read_reference(&mut reader)?;
    let include_count = reader.count(56)?;
    let mut includes = Vec::with_capacity(include_count);
    let mut unsigned = Vec::with_capacity(raw.len());
    unsigned.extend_from_slice(&reference.authority.to_be_bytes());
    unsigned.extend_from_slice(&reference.round.to_be_bytes());

    for _ in 0..include_count {
        let (inc, inc_dig) = read_reference(&mut reader)?;
        unsigned.extend_from_slice(&hash_reference_bytes(inc.authority, inc.round, &inc_dig));
        includes.push(inc);
    }

    let stmt_count = reader.count(4)?;
    let mut shared_transactions = Vec::new();
    for _ in 0..stmt_count {
        let kind = reader.u32_le()?;
        match kind {
            0 => {
                let payload = reader.vec_bytes()?;
                unsigned.push(0u8);
                unsigned.extend_from_slice(payload);
                shared_transactions.push(payload.to_vec());
            }
            1 => {
                let (loc_ref, loc_dig) = read_reference(&mut reader)?;
                let offset = reader.u64_le()?;
                let vote = reader.u32_le()?;
                match vote {
                    0 => {
                        unsigned.push(1u8);
                        unsigned.extend_from_slice(&hash_reference_bytes(
                            loc_ref.authority,
                            loc_ref.round,
                            &loc_dig,
                        ));
                        unsigned.extend_from_slice(&offset.to_be_bytes());
                    }
                    1 => {
                        let opt = reader.u8()?;
                        match opt {
                            0 => {
                                unsigned.push(2u8);
                                unsigned.extend_from_slice(&hash_reference_bytes(
                                    loc_ref.authority,
                                    loc_ref.round,
                                    &loc_dig,
                                ));
                                unsigned.extend_from_slice(&offset.to_be_bytes());
                            }
                            1 => {
                                let (other_ref, other_dig) = read_reference(&mut reader)?;
                                let other_off = reader.u64_le()?;
                                unsigned.push(3u8);
                                unsigned.extend_from_slice(&hash_reference_bytes(
                                    loc_ref.authority,
                                    loc_ref.round,
                                    &loc_dig,
                                ));
                                unsigned.extend_from_slice(&offset.to_be_bytes());
                                unsigned.extend_from_slice(&hash_reference_bytes(
                                    other_ref.authority,
                                    other_ref.round,
                                    &other_dig,
                                ));
                                unsigned.extend_from_slice(&other_off.to_be_bytes());
                            }
                            _ => return Err("invalid native optional reject locator".into()),
                        }
                    }
                    _ => return Err("invalid native vote discriminant".into()),
                }
            }
            2 => {
                let (loc_ref, loc_dig) = read_reference(&mut reader)?;
                let start_off = reader.u64_le()?;
                let end_off = reader.u64_le()?;
                unsigned.push(4u8);
                unsigned.extend_from_slice(&hash_reference_bytes(
                    loc_ref.authority,
                    loc_ref.round,
                    &loc_dig,
                ));
                unsigned.extend_from_slice(&start_off.to_be_bytes());
                unsigned.extend_from_slice(&end_off.to_be_bytes());
            }
            _ => return Err(format!("invalid native BaseStatement tag {kind}")),
        }
    }

    let meta_creation_time_ns = reader.u128_le()?;
    unsigned.extend_from_slice(&meta_creation_time_ns.to_be_bytes());
    let epoch = reader.u8()?;
    if epoch > 1 {
        return Err("invalid native epoch boolean".into());
    }
    unsigned.push(epoch);

    let sig_slice = reader.vec_bytes()?;
    reader.finish()?;
    if sig_slice.len() != 64 {
        return Err("invalid native signature size".into());
    }
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(sig_slice);

    let mut full_hasher = Blake2b256::new();
    full_hasher.update(&unsigned);
    full_hasher.update(&sig_bytes);
    let computed_digest: [u8; 32] = full_hasher.finalize().into();
    if computed_digest != ref_digest {
        return Err("native block digest mismatch".into());
    }

    if reference.round > 0 {
        let author_idx = usize::try_from(reference.authority).map_err(|_| "author overflow")?;
        if author_idx >= committee_pubkeys.len() {
            return Err("native block author outside committee".into());
        }
        let vk = VerificationKey::try_from(committee_pubkeys[author_idx])
            .map_err(|e| format!("invalid committee public key: {e}"))?;
        let sig = Signature::from(sig_bytes);
        let preimage_digest: [u8; 32] = Blake2b256::digest(&unsigned).into();
        vk.verify(&sig, &preimage_digest)
            .map_err(|e| format!("native Ed25519 block signature failed: {e}"))?;
    } else if !shared_transactions.is_empty() || !includes.is_empty() || sig_bytes != [0u8; 64] {
        return Err("unexpected nonempty native genesis block".into());
    }

    Ok(DecodedBlock {
        reference,
        includes,
        shared_transactions,
    })
}

pub fn decode_dlgcoh01_identity(
    payload: &[u8],
    expected_author: u64,
) -> Option<(u64, u64, usize, String)> {
    if payload.len() < 40 || &payload[8..16] != b"DLGCOH01" {
        return None;
    }
    let origin = u64::from_le_bytes(payload[16..24].try_into().ok()?);
    let sequence = u64::from_le_bytes(payload[24..32].try_into().ok()?);
    let useful = u64::from_le_bytes(payload[32..40].try_into().ok()?) as usize;
    if origin != expected_author || useful != payload.len() - 40 {
        return None;
    }
    for (idx, &byte) in payload[40..].iter().enumerate() {
        let expected = ((origin as usize)
            .wrapping_add(sequence as usize)
            .wrapping_add(idx)
            % 251) as u8;
        if byte != expected {
            return None;
        }
    }
    let full_digest: [u8; 64] = Blake2b512::digest(&payload[8..]).into();
    let request_id = format!("{origin}:{sequence}:{}", hex::encode(&full_digest[..32]));
    Some((origin, sequence, useful, request_id))
}

fn sha256_file_prefix(path: &Path, boundary: u64) -> Result<String, String> {
    use sha2_or_blake::sha256_reader;
    let file = File::open(path).map_err(|e| e.to_string())?;
    sha256_reader(file.take(boundary))
}

pub mod sha2_or_blake {
    use sha2::{Digest, Sha256};
    use std::io::Read;

    #[derive(Default)]
    pub struct Sha256State(Sha256);

    impl Sha256State {
        pub fn new() -> Self {
            Self::default()
        }

        pub fn update(&mut self, data: &[u8]) {
            self.0.update(data);
        }

        pub fn finalize(self) -> [u8; 32] {
            self.0.finalize().into()
        }
    }

    pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
        let mut s = Sha256State::new();
        s.update(data);
        s.finalize()
    }

    pub fn sha256_hex(data: &[u8]) -> String {
        hex::encode(sha256_bytes(data))
    }

    pub fn sha256_reader(mut r: impl Read) -> Result<String, String> {
        let mut s = Sha256State::new();
        let mut buf = [0u8; 65536];
        loop {
            let n = r.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            s.update(&buf[..n]);
        }
        Ok(hex::encode(s.finalize()))
    }
}

pub fn replay_wal_file(
    wal_path: &Path,
    committee_pubkeys: &[[u8; 32]],
    boundary_override: Option<u64>,
    map_size: u64,
) -> Result<WalReplayReport, String> {
    let mut stream = File::open(wal_path).map_err(|e| format!("open WAL {}: {e}", wal_path.display()))?;
    let file_len = stream.metadata().map_err(|e| e.to_string())?.len();
    let boundary = boundary_override.unwrap_or(file_len);
    if boundary > file_len {
        return Err("declared WAL boundary exceeds file size".into());
    }
    let wal_sha256 = sha256_file_prefix(wal_path, boundary)?;

    let mut pos: u64 = 0;
    let mut entries: u64 = 0;
    let mut commits: u64 = 0;
    let mut ordinal: u64 = 0;
    let mut invalid_payloads: u64 = 0;
    let mut blocks: HashMap<String, DecodedBlock> = HashMap::new();
    let mut committed: HashSet<String> = HashSet::new();
    let mut committed_anchors = Vec::new();
    let mut batches = Vec::new();
    let mut outputs = Vec::new();
    let mut raw_utf8_transactions = Vec::new();

    while pos < boundary {
        let rem_in_map = map_size - (pos % map_size);
        let avail_hdr = WAL_HEADER_BYTES.min(rem_in_map);
        if boundary - pos < avail_hdr {
            return Err("incomplete WAL entry: truncated native WAL header or map padding".into());
        }
        stream
            .seek(SeekFrom::Start(pos))
            .map_err(|e| e.to_string())?;
        let mut hdr_buf = vec![0u8; avail_hdr as usize];
        stream.read_exact(&mut hdr_buf).map_err(|e| e.to_string())?;
        if avail_hdr < WAL_HEADER_BYTES {
            if hdr_buf.iter().any(|&b| b != 0) {
                return Err("nonzero native WAL short map tail padding".into());
            }
            pos = ((pos / map_size) + 1) * map_size;
            continue;
        }
        let crc = u64::from_le_bytes(hdr_buf[0..8].try_into().unwrap());
        let length = u32::from_le_bytes(hdr_buf[8..12].try_into().unwrap()) as u64;
        let tag = u32::from_le_bytes(hdr_buf[12..16].try_into().unwrap());

        if length == 0 {
            if crc != 0 || tag != 0 {
                return Err("nonzero CRC or tag at zero-length WAL padding header".into());
            }
            let next_map = ((pos / map_size) + 1) * map_size;
            if next_map > boundary {
                return Err("WAL zero-padding extends past declared boundary".into());
            }
            let pad_rem = (next_map - pos - WAL_HEADER_BYTES) as usize;
            let mut pad_buf = vec![0u8; pad_rem];
            stream.read_exact(&mut pad_buf).map_err(|e| e.to_string())?;
            if pad_buf.iter().any(|&b| b != 0) {
                return Err("nonzero byte inside WAL map boundary padding".into());
            }
            pos = next_map;
            continue;
        }

        if length < WAL_HEADER_BYTES || length > map_size || pos + length > boundary {
            return Err("incomplete WAL entry at declared boundary".into());
        }
        if (pos / map_size) != ((pos + length - 1) / map_size) {
            return Err("native WAL record crosses map boundary".into());
        }

        let payload_len = (length - WAL_HEADER_BYTES) as usize;
        let mut payload = vec![0u8; payload_len];
        stream.read_exact(&mut payload).map_err(|e| e.to_string())?;
        let actual_crc = crc32fast::hash(&payload) as u64;
        if actual_crc != crc {
            return Err(format!(
                "native WAL CRC mismatch at offset {pos}: expected {crc}, got {actual_crc}"
            ));
        }

        entries += 1;
        match tag {
            1 | 3 => {
                let block_slice = if tag == 3 {
                    if payload.len() < 8 {
                        return Err("truncated OwnBlockData next_entry prefix".into());
                    }
                    &payload[8..]
                } else {
                    &payload[..]
                };
                let decoded = decode_and_verify_block(block_slice, committee_pubkeys)?;
                let bid = decoded.reference.bincode_id_hex.clone();
                if let Some(existing) = blocks.get(&bid) {
                    if existing != &decoded {
                        return Err("conflicting exact native block identity in WAL".into());
                    }
                } else {
                    blocks.insert(bid, decoded);
                }
            }
            5 => {
                let mut reader = BincodeReader::new(&payload);
                let commit_vec_len = reader.count(64)?;
                for _ in 0..commit_vec_len {
                    let (leader, _) = read_reference(&mut reader)?;
                    let subdag_len = reader.count(56)?;
                    let mut subdag = Vec::with_capacity(subdag_len);
                    for _ in 0..subdag_len {
                        let (r, _) = read_reference(&mut reader)?;
                        subdag.push(r);
                    }
                    if !subdag
                        .iter()
                        .any(|r| r.bincode_id_hex == leader.bincode_id_hex)
                    {
                        return Err("native commit omits its anchor".into());
                    }
                    committed_anchors.push(format!("{}:{}", leader.round, leader.authority));
                    for r in subdag {
                        let batch_id = r.bincode_id_hex.clone();
                        if !committed.insert(batch_id.clone()) {
                            return Err("native block committed twice in WAL".into());
                        }
                        let blk = blocks
                            .get(&batch_id)
                            .ok_or_else(|| "committed payload absent from native WAL".to_owned())?;
                        for inc in &blk.includes {
                            if inc.round > 0 && !blocks.contains_key(&inc.bincode_id_hex) {
                                return Err("native committed block lacks retained ancestor".into());
                            }
                        }
                        let payload_bytes: usize =
                            blk.shared_transactions.iter().map(Vec::len).sum();
                        batches.push(MaterializedBatch {
                            exact_batch_id: batch_id.clone(),
                            slot: format!("{}:{}", r.round, r.authority),
                            payload_bytes,
                        });
                        for tx in &blk.shared_transactions {
                            if let Ok(s) = std::str::from_utf8(tx) {
                                raw_utf8_transactions.push(s.to_owned());
                            }
                            if let Some((origin, sequence, useful_bytes, request_id)) =
                                decode_dlgcoh01_identity(tx, r.authority)
                            {
                                outputs.push(MaterializedOutput {
                                    output_index: ordinal,
                                    exact_batch_id: batch_id.clone(),
                                    origin,
                                    sequence,
                                    useful_bytes,
                                    request_id,
                                });
                            } else {
                                invalid_payloads += 1;
                            }
                            ordinal += 1;
                        }
                    }
                    commits += 1;
                }
                let _committed_state_bytes = reader.vec_bytes()?;
                reader.finish()?;
            }
            2 | 4 => {
                // WAL_ENTRY_PAYLOAD (2) and WAL_ENTRY_STATE (4)
            }
            other => return Err(format!("unknown native WAL tag {other}")),
        }

        pos += length;
    }

    Ok(WalReplayReport {
        wal_sha256,
        boundary_bytes: boundary,
        wal_entries: entries,
        native_blocks_verified: blocks.len(),
        native_commit_count: commits,
        committed_anchors,
        batches,
        outputs,
        raw_utf8_transactions,
        native_output_count: ordinal,
        uncredited_payload_count: invalid_payloads,
    })
}
