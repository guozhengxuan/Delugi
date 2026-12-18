//! Experimental, bounded Zstandard-1 encoding of one canonical proposal.
//! The caller authenticates the wire bytes first, provides a disjoint wire
//! discriminator, and performs all ordinary validation after decompression.
//! No protocol-specific serialization, dictionary, or cross-message state.
#![forbid(unsafe_code)]

pub const MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
pub const MAX_LOGICAL: usize = 4 * 1024 * 1024;
pub const WINDOW_LOG: u32 = 19;
pub const MAX_WINDOW: usize = 1 << WINDOW_LOG;
pub const MAX_EXPANSION: usize = 128;
pub const MAX_BLOCKS: usize = 64;

/// None means retain the original bytes, including when the receiver's
/// resource contract would exclude an otherwise valid encoder output.
pub fn compress(raw: &[u8], limit: usize) -> Result<Option<Vec<u8>>, String> {
    if raw.len() > limit {
        return Err("canonical proposal exceeds its protocol limit".into());
    }
    if raw.len() > MAX_LOGICAL || raw.is_empty() {
        return Ok(None);
    }
    let mut encoder = zstd::bulk::Compressor::new(1).map_err(|e| e.to_string())?;
    encoder.window_log(WINDOW_LOG).map_err(|e| e.to_string())?;
    let bytes = encoder.compress(raw).map_err(|e| e.to_string())?;
    Ok((inspect(&bytes, limit) == Ok(raw.len())).then_some(bytes))
}

/// Validate a restrictive subset of RFC 8878 section 3.1.1. This pass
/// touches only the frame header and at most MAX_BLOCKS block headers.
/// A bulk decoder alone does not enforce a streaming window limit.
pub fn inspect(frame: &[u8], limit: usize) -> Result<usize, String> {
    let cap = limit.min(MAX_LOGICAL);
    if frame.len() >= cap || frame.len() < 9 || !frame.starts_with(&MAGIC) {
        return Err("invalid proposal frame length or magic".into());
    }
    let descriptor = frame[4];
    // No unused/reserved bits, checksum or dictionary ID. The enclosing
    // authenticated transport already binds the complete encoded payload.
    if descriptor & 0x1f != 0 {
        return Err("unsupported proposal frame flags".into());
    }
    let single = descriptor & 0x20 != 0;
    let mut offset = if single { 5 } else { 6 };
    let size_bytes = match descriptor >> 6 {
        0 if !single => return Err("proposal frame requires an explicit content size".into()),
        flag => 1 << flag,
    };
    let mut field = [0u8; 8];
    field[..size_bytes].copy_from_slice(
        frame
            .get(offset..offset + size_bytes)
            .ok_or("truncated proposal content size")?,
    );
    offset += size_bytes;
    let size = u64::from_le_bytes(field) + if size_bytes == 2 { 256 } else { 0 };
    if size > cap as u64
        || size <= frame.len() as u64
        || size > (frame.len() * MAX_EXPANSION) as u64
    {
        return Err("proposal content size or expansion exceeds profile".into());
    }
    let window = if single {
        size
    } else {
        let base = 1u64 << (10 + frame[5] / 8);
        base + (base / 8) * u64::from(frame[5] % 8)
    };
    if window > MAX_WINDOW as u64 {
        return Err("proposal window exceeds profile".into());
    }
    let block_limit = (window as usize).min(128 * 1024);
    for _ in 0..MAX_BLOCKS {
        let block = frame
            .get(offset..offset + 3)
            .ok_or("truncated proposal block header")?;
        let word = u32::from_le_bytes([block[0], block[1], block[2], 0]);
        let kind = (word >> 1) & 3;
        let length = (word >> 3) as usize;
        if kind == 3 || length == 0 || length > block_limit {
            return Err("invalid or oversized proposal block".into());
        }
        offset += 3 + if kind == 1 { 1 } else { length };
        if offset > frame.len() {
            return Err("truncated proposal block".into());
        }
        if word & 1 != 0 {
            if offset != frame.len() {
                return Err("trailing bytes or multiple proposal frames".into());
            }
            return Ok(size as usize);
        }
    }
    Err("too many proposal blocks".into())
}

/// Decode into a single fixed-size destination only after preflight.
pub fn decompress(frame: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    let size = inspect(frame, limit)?;
    let mut output = vec![0; size];
    let written = zstd::bulk::decompress_to_buffer(frame, &mut output[..])
        .map_err(|e| format!("invalid compressed proposal: {e}"))?;
    if written != size {
        return Err("decoded proposal length differs from its content size".into());
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(n: usize) -> Vec<u8> {
        let mut state = 41u32;
        (0..n)
            .map(|_| {
                state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                ((state >> 24) & 15) as u8
            })
            .collect()
    }

    #[test]
    fn bounded_roundtrip_and_raw_fallback() {
        for size in [
            128,
            256,
            65535,
            65536,
            MAX_WINDOW,
            MAX_WINDOW + 1,
            MAX_LOGICAL,
        ] {
            let raw = data(size);
            let frame = compress(&raw, size).unwrap().unwrap();
            assert!(frame.len() < size);
            assert_eq!(inspect(&frame, size), Ok(size));
            assert_eq!(decompress(&frame, size).unwrap(), raw);
            assert!(decompress(&frame, size - 1).is_err());
            assert!(compress(&raw, size - 1).is_err());
        }
        for bytes in [
            vec![],
            vec![1, 2, 3],
            vec![0; MAX_LOGICAL],
            vec![0; MAX_LOGICAL + 1],
        ] {
            assert_eq!(compress(&bytes, bytes.len()).unwrap(), None);
        }
    }

    #[test]
    fn reject_truncated_unknown_skippable_trailing_and_concatenated_frames() {
        let bytes = compress(&data(1024), 1024).unwrap().unwrap();
        for cut in 0..bytes.len() {
            assert!(inspect(&bytes[..cut], MAX_LOGICAL).is_err());
        }
        for tail in [&[0u8][..], &bytes[..]] {
            assert!(inspect(&[&bytes[..], tail].concat(), MAX_LOGICAL).is_err());
        }
        for flag in [1, 2, 4, 8, 16] {
            let mut bad = bytes.clone();
            bad[4] |= flag;
            assert!(inspect(&bad, MAX_LOGICAL).is_err());
        }
        let mut bad = bytes.clone();
        bad[4] = 0;
        assert!(inspect(&bad, MAX_LOGICAL).unwrap_err().contains("explicit"));
        bad[..4].copy_from_slice(&0x184d2a50u32.to_le_bytes());
        assert!(inspect(&bad, MAX_LOGICAL).is_err());
    }

    #[test]
    fn reject_excess_window_expansion_work_and_false_size() {
        let mut bytes = compress(&data(8192), MAX_LOGICAL).unwrap().unwrap();
        assert_eq!(bytes[4], 0x60);
        bytes[5] ^= 1;
        assert!(inspect(&bytes, MAX_LOGICAL).is_ok());
        assert!(decompress(&bytes, MAX_LOGICAL).is_err());
        bytes[4] = 0x40;
        bytes.insert(5, 73); // 512 KiB plus 1/8
        assert!(inspect(&bytes, MAX_LOGICAL).unwrap_err().contains("window"));
        let oversized = zstd::bulk::compress(&vec![0; MAX_LOGICAL], 1).unwrap();
        assert!(inspect(&oversized, MAX_LOGICAL)
            .unwrap_err()
            .contains("expansion"));
        let mut blocks = MAGIC.to_vec();
        blocks.extend_from_slice(&[0x60, 0, 1]); // 512 decoded bytes
        for _ in 0..MAX_BLOCKS {
            blocks.extend_from_slice(&[8, 0, 0, 0]);
        }
        blocks.extend_from_slice(&[3, 14, 0, 0]);
        assert!(inspect(&blocks, MAX_LOGICAL)
            .unwrap_err()
            .contains("too many"));
        blocks[7] = 7;
        assert!(inspect(&blocks, MAX_LOGICAL).unwrap_err().contains("block"));
    }
}
