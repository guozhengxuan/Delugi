//! Release-mode microbenchmark for OBS and WA construction with one height above the base.
use delugi_core::availability::{
    genesis_binding, AvailabilityConfig, BaseCertificate, Descriptor, NamedBase,
};
use delugi_core::batch::BatchStore;
use delugi_core::history::Entries;
use delugi_core::wire::{self, fixture_key, Committee, Header, Kind, Statement};
use ed25519_dalek::Keypair;
use std::time::Instant;

fn certified_base(
    config: &AvailabilityConfig,
    store: &BatchStore,
    height: u64,
    keys: &[Keypair],
) -> NamedBase {
    let genesis = genesis_binding(&config.mmr, 1, keys.len());
    let targets: Vec<_> = (0..keys.len() as u32)
        .map(|id| {
            store
                .checkpoints(id)
                .into_iter()
                .find(|cp| cp.height == height)
                .unwrap()
        })
        .collect();
    let value = wire::encode(&Descriptor {
        base: 0,
        frontier: genesis.frontier,
        targets: targets.clone(),
        freezes: vec![false; keys.len()],
    })
    .unwrap();
    let header = wire::sign(
        &keys[0],
        0,
        Header {
            context: config.committee.context.clone(),
            round: 1,
            value_hash: wire::hash(&value),
            witness_hash: [44; 32],
            history_hash: wire::empty_history_hash(),
            entries: Entries::empty(),
        },
    );
    let cer = Statement {
        context: config.committee.context.clone(),
        kind: Kind::Cer,
        round: 1,
        digest: Some(wire::proposal_digest(&header.body)),
    };
    let cers = (0..3)
        .map(|id| wire::sign(&keys[id], id as u32, cer.clone()))
        .collect();
    NamedBase {
        round: 3,
        identity: 1,
        frontier: targets,
        authentication: wire::encode(&BaseCertificate {
            header,
            value,
            cers,
        })
        .unwrap(),
    }
}

#[test]
#[ignore = "local release timing; run with --ignored --nocapture"]
fn checkpoint_history_timing() {
    let keys: Vec<_> = (0..4).map(fixture_key).collect();
    let committee = Committee::new([71; 32], keys.iter().map(|key| key.public).collect()).unwrap();
    let mut store = BatchStore::new(committee.clone(), 4).unwrap();
    let config = AvailabilityConfig::new(committee, 4).unwrap();
    let mut previous = 0;
    for height in [16, 512, 4096] {
        for h in previous + 1..=height {
            for (id, key) in keys.iter().enumerate() {
                store
                    .produce(key, id as u32, vec![(h % 255) as u8; 16])
                    .unwrap();
            }
        }
        previous = height;
        let base = certified_base(&config, &store, height - 1, &keys);
        let pool: Vec<_> = (0..3)
            .map(|id| {
                config
                    .observe(base.round, id as u32, &keys[id], &mut store)
                    .unwrap()
            })
            .collect();
        let expected = config.build_all_current(&base, &pool, &store).unwrap();
        let mut obs_ns = Vec::new();
        let mut wa_ns = Vec::new();
        for rep in 0..410 {
            let start = Instant::now();
            let obs = config
                .observe(base.round, 0, &keys[0], &mut store)
                .unwrap();
            let obs_elapsed = start.elapsed();
            let start = Instant::now();
            let wa = config.build_all_current(&base, &pool, &store).unwrap();
            let wa_elapsed = start.elapsed();
            assert_eq!(obs, pool[0]);
            assert_eq!(wa, expected);
            if rep >= 10 {
                obs_ns.push(obs_elapsed.as_nanos());
                wa_ns.push(wa_elapsed.as_nanos());
            }
        }
        obs_ns.sort_unstable();
        wa_ns.sort_unstable();
        println!("height={height} samples=400 obs_median_ns={} obs_p95_ns={} wa_median_ns={} wa_p95_ns={} digest={:02x?}",
            obs_ns[199], obs_ns[379], wa_ns[199], wa_ns[379], wire::hash(&(&pool, &expected)));
    }
}

#[test]
#[ignore = "local release timing with a lagging certified base"]
fn long_custody_suffix() {
    let keys: Vec<_> = (0..4).map(fixture_key).collect();
    let committee = Committee::new([72; 32], keys.iter().map(|key| key.public).collect()).unwrap();
    let config = AvailabilityConfig::new(committee.clone(), 64).unwrap();
    let mut store = BatchStore::new(committee, 64).unwrap();
    let mut previous = 0;
    for height in [16_u64, 128, 1024] {
        for h in previous + 1..=height {
            for (id, key) in keys.iter().enumerate() {
                store
                    .produce(key, id as u32, h.to_le_bytes().to_vec())
                    .unwrap();
            }
        }
        previous = height;
        let base = certified_base(&config, &store, 1, &keys);
        let pool: Vec<_> = (0..3)
            .map(|id| {
                config
                    .observe(base.round, id as u32, &keys[id], &mut store)
                    .unwrap()
            })
            .collect();
        let expected = config.build_all_current(&base, &pool, &store).unwrap();
        assert!(config.q(base.round, &expected.0, &expected.1));
        let x = config.decode_descriptor(&expected.0).unwrap();
        assert!(x.targets.iter().all(|cp| cp.height == height));
        let mut samples = Vec::new();
        for rep in 0..70 {
            let t = Instant::now();
            let observation = config
                .observe(base.round, 0, &keys[0], &mut store)
                .unwrap();
            let obs = t.elapsed();
            let t = Instant::now();
            let input = config.build_all_current(&base, &pool, &store).unwrap();
            let wa = t.elapsed();
            assert_eq!(observation, pool[0]);
            assert_eq!(input, expected);
            if rep >= 10 {
                samples.push((obs.as_nanos(), wa.as_nanos()));
            }
        }
        samples.sort_by_key(|s| s.0);
        let obs = samples[29].0;
        samples.sort_by_key(|s| s.1);
        println!(
            "{}",
            serde_json::json!({"height":height, "base":1, "samples":samples.len(),
            "obs_median_ns":obs, "wa_median_ns":samples[29].1, "digest":wire::hash(&(&pool,&expected))})
        );
    }
}
