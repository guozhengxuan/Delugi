//! Offline, message-by-message compression probe. Stdin is a sequence of
//! little-endian u32 lengths and canonical payloads, without transport headers.
//! Write one CSV row per input, in order. Never emit the input or compressed bytes.
//! Use the precise codec linked to this build, including its raw fallback policy.

use shared_proposal_codec::{compress, decompress, MAX_LOGICAL};
use std::io::{self, Read, Write};
use std::time::Instant;

// Bound fixture reads independently of the smaller codec eligibility limit.
const MAX_INPUT: usize = 64 << 20;

fn probe(mut input: impl Read, mut output: impl Write) -> Result<(), String> {
    writeln!(
        output,
        "index,raw_bytes,wire_bytes,mode,encode_ns,decode_ns"
    )
    .map_err(|e| e.to_string())?;
    let mut index = 0_u64;
    loop {
        let mut prefix = [0; 4];
        match input.read_exact(&mut prefix[..1]) {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && index > 0 => return Ok(()),
            Err(e) => return Err(format!("sample {index} missing length: {e}")),
            Ok(()) => {}
        }
        input
            .read_exact(&mut prefix[1..])
            .map_err(|e| format!("sample {index} truncated length: {e}"))?;
        let n = u32::from_le_bytes(prefix) as usize;
        if !(1..=MAX_INPUT).contains(&n) {
            return Err(format!("sample {index} length outside 1..={MAX_INPUT}"));
        }
        let mut raw = vec![0; n];
        input
            .read_exact(&mut raw)
            .map_err(|e| format!("sample {index} truncated body: {e}"))?;
        let start = Instant::now();
        let encoded = compress(&raw, MAX_INPUT)?;
        let encode_ns = start.elapsed().as_nanos();
        let (wire, mode, decode_ns) = if let Some(frame) = encoded {
            let start = Instant::now();
            let restored = decompress(&frame, MAX_INPUT)?;
            let decode_ns = start.elapsed().as_nanos();
            if restored != raw || frame.len() >= n {
                return Err(format!("sample {index} failed lossless compression check"));
            }
            (frame.len(), "zstd-1", decode_ns)
        } else {
            (n, if n > MAX_LOGICAL { "over-limit" } else { "raw" }, 0)
        };
        writeln!(output, "{index},{n},{wire},{mode},{encode_ns},{decode_ns}")
            .map_err(|e| e.to_string())?;
        index += 1;
    }
}

fn main() -> Result<(), String> {
    let mut writer = io::BufWriter::new(io::stdout().lock());
    probe(io::stdin().lock(), &mut writer)?;
    writer.flush().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(body: &[u8]) -> Vec<u8> {
        let mut bytes = (body.len() as u32).to_le_bytes().to_vec();
        bytes.extend_from_slice(body);
        bytes
    }

    #[test]
    fn exact_round_trip_and_no_expansion_in_original_order() {
        let mut input = sample(&[1, 2, 3]);
        input.extend(sample(&(0..=255).cycle().take(4096).collect::<Vec<u8>>()));
        input.extend(sample(&vec![8; MAX_LOGICAL + 1]));
        input.extend(sample(&[0; 65536])); // expansion ratio beyond policy
        let mut result = vec![];
        probe(&input[..], &mut result).unwrap();
        let text = String::from_utf8(result).unwrap();
        let rows: Vec<_> = text.lines().skip(1).collect();
        assert_eq!(rows.len(), 4);
        assert!(rows[0].starts_with("0,3,3,raw,"));
        assert!(rows[1].starts_with("1,4096,") && rows[1].contains(",zstd-1,"));
        assert!(rows[2].contains(",over-limit,"));
        assert!(rows[3].starts_with("3,65536,65536,raw,"));
    }

    #[test]
    fn reject_missing_truncated_or_excessive_records() {
        for body in [
            vec![],
            vec![1],
            vec![0; 4],
            vec![255; 4],
            vec![2, 0, 0, 0, 7],
        ] {
            assert!(probe(&body[..], io::sink()).is_err());
        }
        let mut valid = sample(&[42]);
        valid.push(1);
        assert!(probe(&valid[..], io::sink()).is_err());
    }
}
