//! Offline replay of trusted, signed test fixtures. No production meter overhead.
//! See scripts/poa_replay.py for the locked invocation and summary.
use super::*;
use crate::availability::{AvailabilityConfig, Descriptor};
use crate::wire::{self, ResourceProfile};
use sha2::{Digest as _, Sha256};
use std::fs;
use std::io::{BufWriter, Write};
use std::path::Path;

const MODES: [ProposalCompression; 4] = [
    ProposalCompression::Off,
    ProposalCompression::Zstd1,
    ProposalCompression::PoaV1,
    ProposalCompression::PoaV1Zstd1,
];

fn clock() -> u64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: the pointer refers to a writable timespec for the entire call.
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) },
        0
    );
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

fn fixture(n: usize, instance: wire::Digest) -> AvailabilityConfig {
    let profile = match n {
        50 => ResourceProfile::Complete64MibN50V1,
        31 => ResourceProfile::Complete32MibN31V1,
        _ => panic!("unexpected fixture size"),
    };
    let mut c = Committee::with_profile(
        instance,
        (0..n as u32)
            .map(|id| wire::fixture_key(id).public)
            .collect(),
        profile,
    )
    .unwrap();
    c.bind_recovery("recovery", 2_000, 64);
    AvailabilityConfig::new(c, 64).unwrap()
}

fn validate(a: &AvailabilityConfig, message: &Message) {
    let Message::Propose(p) = message else {
        panic!("expected a proposal")
    };
    a.committee
        .verify_proposal(p, |r, x, pi| a.q(r, x, pi))
        .unwrap();
}

// A separate constructor stress input. Each observer has a different complete
// prefix on every chain, using real signed batches and verified prefix proofs.
fn dispersed(n: usize, name: &str) -> Vec<u8> {
    use crate::availability::genesis_binding;
    use crate::batch::BatchStore;
    use crate::history::{Entries, History};
    use wire::{fixture_key, sign, Header, Proposal};
    let a = fixture(n, wire::hash(&("delugi/poa-holdout-v1", name)));
    let c = &a.committee;
    let base = genesis_binding(&a.mmr, 1, n);
    let mut store = BatchStore::new(c.clone(), 64).unwrap();
    let mut pool = Vec::new();
    let q = n - (n - 1) / 3;
    for h in 1..=q {
        for producer in 0..n as u32 {
            store
                .produce(&fixture_key(producer), producer, vec![h as u8])
                .unwrap();
        }
        let id = (h % q) as u32;
        pool.push(a.observe(1, id, &fixture_key(id), &mut store).unwrap());
    }
    let (value, witness) = a.construct(&base, &store, &pool).unwrap();
    let history = History::Empty;
    let header = sign(
        &fixture_key(0),
        0,
        Header {
            context: c.context.clone(),
            round: 1,
            value_hash: c.hash(&value),
            witness_hash: c.hash(&witness),
            history_hash: c.hash(&history),
            entries: Entries::empty(),
        },
    );
    c.encode(&Message::Propose(Proposal {
        header,
        value,
        witness,
        history,
    }))
    .unwrap()
}

fn run_one(raw: Vec<u8>, set: &str, name: &str, trials: usize) -> Value {
    // The historical suite is all n=50. Select the resource envelope first
    // so large fixtures do not pass through the legacy 1 MiB decoder.
    let n = if set == "historical" {
        50
    } else {
        name.split_once('-')
            .unwrap()
            .0
            .strip_prefix('n')
            .unwrap()
            .parse()
            .unwrap()
    };
    let instance = if set == "historical" {
        [91; 32]
    } else {
        wire::hash(&("delugi/poa-holdout-v1", name))
    };
    let a = fixture(n, instance);
    let c = &a.committee;
    let m: Message = c.decode(&raw).unwrap();
    let Message::Propose(p) = &m else {
        unreachable!()
    };
    let x: Descriptor = c.decode(&p.value).unwrap();
    assert_eq!(x.targets.len(), n);
    assert_eq!(c.encode(&m).unwrap(), raw);
    validate(&a, &m);
    let (body, b) = poa::encode(c, &m)
        .unwrap()
        .expect("constructor proposal must be representable");
    assert_eq!(b.columns, n);
    if set == "stress" {
        assert_eq!(b.distinct, n * b.rows);
    }
    let mut sizes = [0; 4];
    let mut forms = [""; 4];
    let mut send = [0u64; 4];
    let mut receive = [0u64; 4];
    // Warm each policy, then rotate the first policy on every repeat.
    // Report per-call thread CPU. Exclude file I/O, equality checks and Q.
    for i in 0..=trials {
        for j in 0..4 {
            let k = (j + i + p.header.body.round as usize) % 4;
            let mode = MODES[k];
            let start = clock();
            let (frame, logical) = mode.encode(c, &m).unwrap();
            let mid = clock();
            let decoded = mode.decode(c, &frame, c.max_wire_bytes()).unwrap();
            let end = clock();
            if i == 0 {
                assert_eq!(logical, raw.len());
                assert_eq!(c.encode(&decoded).unwrap(), raw);
                validate(&a, &decoded);
                sizes[k] = frame.len();
                forms[k] = if frame.starts_with(&POA_MAGIC) {
                    if frame[4] == ZSTD {
                        "PZ"
                    } else {
                        "P"
                    }
                } else if frame.starts_with(&codec::MAGIC) {
                    "Z"
                } else {
                    "R"
                };
            } else {
                send[k] += mid - start;
                receive[k] += end - mid;
                assert_eq!(sizes[k], frame.len());
                assert_eq!(decoded, m);
            }
        }
    }
    // Full cold check once with a new committee and fresh signature cache.
    let cold = fixture(n, instance);
    let start = clock();
    validate(&cold, &m);
    let check_ns = clock() - start;
    json!({
        "set":set,"profile":name,"round":p.header.body.round,
        "sha256": format!("{:x}",Sha256::digest(&raw)),
        "n":n,"m":b.rows,"U":b.distinct,"witness":p.witness.len(),
        "assignments":b.assignment_bytes,"bitmaps":b.bitmap_bytes,
        "dictionary":b.dictionary_bytes,"proofs":b.proof_bytes,
        "structured_body":body.len(),"sizes":sizes,"forms":forms,
        "eligible":[raw.len()<=codec::MAX_LOGICAL,body.len()<=codec::MAX_LOGICAL],
        "encode_ns":send.map(|v| v/trials as u64),
        "decode_ns":receive.map(|v| v/trials as u64),
        "cold_validation_ns":check_ns
    })
}

#[test]
#[ignore = "requires the signed historical and independent holdout corpora"]
fn signed_fixtures() {
    let dir = std::env::var("POA_FIXTURES").unwrap();
    let trials: usize = std::env::var("POA_TRIALS").unwrap().parse().unwrap();
    assert!(trials > 0);
    let mut out =
        BufWriter::new(fs::File::create_new(std::env::var("POA_OUTPUT").unwrap()).unwrap());
    for set in ["historical", "holdout"] {
        let mut profiles: Vec<_> = fs::read_dir(Path::new(&dir).join(set))
            .unwrap()
            .map(|p| p.unwrap().path())
            .filter(|p| p.is_dir())
            .collect();
        profiles.sort();
        assert!(!profiles.is_empty());
        for profile in profiles {
            let name = profile.file_name().unwrap().to_str().unwrap();
            let mut paths: Vec<_> = fs::read_dir(&profile)
                .unwrap()
                .map(|f| f.unwrap().path())
                .filter(|f| f.extension().is_some_and(|e| e == "bin"))
                .collect();
            paths.sort();
            assert!(!paths.is_empty());
            for path in paths {
                writeln!(
                    out,
                    "{}",
                    run_one(fs::read(path).unwrap(), set, name, trials)
                )
                .unwrap();
            }
        }
    }
    for n in [31, 50] {
        let name = format!("n{n}-dispersed");
        writeln!(
            out,
            "{}",
            run_one(dispersed(n, &name), "stress", &name, trials)
        )
        .unwrap();
    }
    out.flush().unwrap();
}
