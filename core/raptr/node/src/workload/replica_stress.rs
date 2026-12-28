//! Closed-loop network and consensus are excluded. Replay an open-loop 75k/s
//! signed workload at ONE replica using production FIFO ingress, QS storage,
//! fetch validation, materialization, verification and disk journals.
//! Run this ignored test by itself in release mode, with RAPTR_STRESS_DIR
//! naming a fresh local directory (allow 7 GiB). Optional RAPTR_STRESS_CONFIG
//! supplies the sustained n31 configuration. No addresses are contacted.
//! RAPTR_STRESS_ORIGIN selects the local ingress (default 0). The other
//! authorities are signed inputs, not independently scheduled processes.
//! RAPTR_STRESS_WAVE=1 holds a full final wave per stalled payload in place
//! of a single proof batch. RAPTR_STRESS_EXTRA_HOLD_MS delays release after
//! the third reservation blocks. RAPTR_STRESS_INGRESS overrides the generated
//! profile's ingress slots only. RAPTR_STRESS_RATE=50000 replays the
//! older load. RAPTR_STRESS_COMMIT_SLOTS controls the bounded synthetic
//! producer queue. The 75k generated replay uses 8192 FIFO entries and
//! 16 synthetic commit slots; 50k retains its original 4096/4. Overrides
//! of 4096 and 4 reproduce the separate undersized 75k control. Neither
//! fixture changes the production FIFO nor native commit channel.

use super::*;
use crate::dissemination::CommittedFetch;
use crate::output::Materializer;
use anyhow::Context as _;
use aptos_consensus_types::{
    common::Payload,
    payload::{DataFetchFut, RaptrPayload, SubBlocks},
    proof_of_store::{BatchId, BatchInfo, ProofCache, ProofOfStore},
};
use aptos_crypto::HashValue;
use aptos_types::validator_signer::ValidatorSigner;
use aptos_types::validator_verifier::ValidatorVerifier;
use delugi_raptr_core::Limits;
use futures::FutureExt;
use raptr::raptr::dissemination::CommittedPayload;
use raptr_qs::payload_manager::{
    QuorumStoreCommitNotifier, QuorumStorePayloadManager, TPayloadManager,
};
use raptr_qs::quorum_store::{
    batch_store::BatchReader, quorum_store_coordinator::CoordinatorCommand,
};
use raptr_qs::quorum_store::{
    quorum_store_db::{QuorumStoreDB, QuorumStoreStorage},
    types::{Batch, PersistedValue},
};
use shared_crypto::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
};
use tokio::sync::{mpsc, watch};

const N: usize = 31;
#[derive(Clone, Copy)]
struct Load {
    rate: usize,
    total: usize,
    warm: usize,
    wave: usize,
    incident: usize,
    first: usize,
    second: usize,
    third: usize,
}

impl Load {
    fn new(rate: usize) -> Result<Self> {
        ensure!(matches!(rate, 50_000 | 75_000));
        // Preserve the original 13.5 s start and the two exact observed
        // reservation sizes regardless of the aggregate arrival rate.
        let incident = rate * 27 / 2;
        Ok(Self {
            rate,
            total: rate * 45,
            warm: rate * 15,
            wave: rate * 150 / 1000,
            incident,
            first: incident + 49_859,
            second: incident + 99_719,
            third: incident + 99_719 + 21_814,
        })
    }

    fn fixture_limits(self) -> (usize, usize) {
        // At 75k the held span (121,533 arrivals plus 1.5 s of load)
        // retains at least 7,549 local offers and ten synthetic 150 ms
        // waves before processing resumes. Round up to powers of two.
        match self.rate {
            75_000 => (8192, 16),
            _ => (4096, 4),
        }
    }

    fn offset(self, position: usize) -> u64 {
        // floor(13 1/3 us * i) at 75k. Rounding each interval to 13 us
        // would put the last wave 1.125 s ahead of the real ingress.
        position as u64 * 1_000_000 / self.rate as u64
    }
}

fn count_before(total: usize, i: usize) -> usize {
    (total + N - 1 - i) / N
}

fn config_for(load: Load, dir: &Path, id: usize) -> Result<Config> {
    let raw = if let Some(f) = std::env::var_os("RAPTR_STRESS_CONFIG") {
        fs::read(f)?
    } else {
        let ingress = std::env::var("RAPTR_STRESS_INGRESS")
            .unwrap_or_else(|_| load.fixture_limits().0.to_string())
            .parse::<usize>()?;
        serde_json::to_vec(&json!({
            "schema":2, "epoch":1, "run_id":"2e".repeat(32),
            "key_directory":dir, "output_directory":dir, "arm_path":dir.join("unused"),
            "addresses":(0..N).map(|i|format!("127.0.0.1:{}",30000+i)).collect::<Vec<_>>(),
            "delta_ms":2000, "measurement_duration_ms":45000,"drain_ms":5000,
            "finite_workload":{"counts":(0..N).map(|i|count_before(load.total,i)).collect::<Vec<_>>(),
                "useful_bytes":25,"interval_us":0,"start_delay_ms":0},
            "sustained_workload":{"total_honest_input_tps":load.rate,
                "honest_origins":(0..N).collect::<Vec<_>>(),"spool_limit_bytes":count_before(load.total,0)*(3*25+8192)},
            "limits":{"ingress_capacity":ingress,"max_journal_bytes":4294967296u64},
            "scheduling":{"offload_publication":true,"tokio_workers":4,"rayon_workers":4},
            "output_verification":{"verify_on_ingest":true,"parallel":true}
        }))?
    };
    let mut cfg = Config::parse(&raw, id as u32)?;
    cfg.key_directory = dir.join("keys");
    cfg.output_directory = dir.to_owned();
    ensure!(
        cfg.addresses.len() == N
            && cfg.measurement_duration_ms == 45_000
            && cfg.drain_ms == 5000
            && cfg.finite_workload.useful_bytes == 25
            && cfg.limits.max_pending_transactions == 100_000
            && cfg
                .sustained_workload
                .as_ref()
                .unwrap()
                .total_honest_input_tps
                == load.rate as u64
    );
    for i in 0..N {
        ensure!(cfg.finite_workload.counts[i] == count_before(load.total, i) as u64);
        ensure!(cfg.planned_offset_us(i as u32, 0)? == load.offset(i));
    }
    Ok(cfg)
}

// Native batches at <=150 ms intervals. Only the aggregate size of the first
// two pending slices was retained on replica 19. Their split is synthetic.
fn waves(load: Load) -> Vec<(usize, usize)> {
    let mut out = vec![];
    let mut lo = 0;
    for end in [
        load.incident,
        load.first,
        load.second,
        load.third,
        load.total,
    ] {
        while lo < end {
            let hi = (lo + load.wave).min(end);
            out.push((lo, hi));
            lo = hi;
        }
    }
    out
}

fn prepare_remote(load: Load, dir: &Path, w: &Workload, authors: &[AccountAddress]) -> Result<()> {
    // Sign once before timing just like Workload::prepare. Only the local
    // origin enters this replica's ingress. Do not pre-validate remote data.
    let keys = (0..N)
        .map(|i| {
            let k = config::Keys::load(&w.config.key_directory, i as u32)?;
            Ok(Ed25519PrivateKey::try_from(
                k.transport.secret.to_bytes().as_slice(),
            )?)
        })
        .collect::<Result<Vec<_>>>()?;
    waves(load)
        .into_par_iter()
        .try_for_each(|(lo, hi)| -> Result<()> {
            let mut batches = vec![];
            for (i, key) in keys.iter().enumerate() {
                if i == w.id as usize {
                    continue;
                }
                let origin = &w.origins[i];
                let mut txs = vec![];
                for seq in count_before(lo, i)..count_before(hi, i) {
                    let payload =
                        shared_crypto_aptos::encode(&request(&w.config, i as u32, seq as u64))?;
                    let raw = RawTransaction::new_script(
                        origin.sender,
                        seq as u64,
                        Script::new(payload, vec![], vec![]),
                        1_000_000,
                        1,
                        u64::MAX,
                        ChainId::test(),
                    );
                    txs.push(
                        shared_crypto_aptos::workload_signing(|| {
                            raw.sign(key, origin.public.clone())
                        })?
                        .into_inner(),
                    );
                }
                let batch = Batch::new(
                    BatchId::new_for_test(hi as u64),
                    txs,
                    1,
                    u64::MAX,
                    authors[i],
                    0,
                );
                batches.push(PersistedValue::from(batch));
            }
            fs::write(
                dir.join(format!("wave-{hi}")),
                shared_crypto_aptos::encode(&batches)?,
            )?;
            Ok(())
        })
}

struct Commit {
    end: usize,
    native: CommittedPayload,
}

// No simulated peer or successful fallback. Every requested batch must be on
// disk. Stall one fetch in each earlier slice until the next reservation has
// actually blocked. The native manager still controls subblock/proof order.
struct LocalBatches {
    load: Load,
    db: Arc<QuorumStoreDB>,
    gate: watch::Receiver<bool>,
    proof_author: AccountAddress,
    wave: bool,
    blocked: Arc<std::sync::atomic::AtomicUsize>,
}

impl BatchReader for LocalBatches {
    fn exists(&self, digest: &HashValue) -> Option<AccountAddress> {
        self.db
            .get_batch(digest)
            .unwrap()
            .map(|batch| batch.batch_info().author())
    }
    fn get_batch(&self, info: BatchInfo, _: Vec<AccountAddress>) -> DataFetchFut {
        let db = self.db.clone();
        let mut gate = self.gate.clone();
        let batch = info.batch_id().id as usize;
        let load = self.load;
        let hold = if self.wave {
            [load.first, load.second].contains(&batch)
        } else {
            info.author() == self.proof_author
                && [load.incident + load.wave, load.first + load.wave].contains(&batch)
        };
        let blocked = self.blocked.clone();
        async move {
            if hold {
                blocked.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                gate.wait_for(|open| *open)
                    .await
                    .expect("retrieval gate closed");
            }
            let stored = db
                .get_batch(info.digest())
                .unwrap()
                .expect("missing persisted batch");
            assert_eq!(&info, stored.batch_info());
            Ok(stored.unpack().1.expect("empty persisted payload"))
        }
        .boxed()
        .shared()
    }
    fn update_certified_timestamp(&self, _: u64) {}
}

fn produce(
    load: Load,
    w: Workload,
    db: Arc<QuorumStoreDB>,
    authors: Vec<AccountAddress>,
    signers: Vec<ValidatorSigner>,
    verifier: Arc<ValidatorVerifier>,
    epoch: u64,
    send: mpsc::Sender<Commit>,
) -> Result<Value> {
    let i = w.id as usize;
    let mut pending = vec![];
    let cache = ProofCache::builder().max_capacity(1000).build();
    let (mut lag, mut peak_fifo, mut sent, mut batches, mut round) = (0, 0, 0u64, 0, 0_i64);
    let mut last = 0;
    for (lo, hi) in waves(load) {
        let path = w.config.output_directory.join(format!("wave-{hi}"));
        let remote: Vec<PersistedValue> = shared_crypto_aptos::decode(&fs::read(&path)?)?;
        fs::remove_file(path)?;
        let due = epoch + load.offset(hi);
        wait_for_offer(due, clock, std::thread::sleep);
        // Spread author writes within a fixed interval. The producer never
        // waits for the output consumer or for a free commit queue slot.
        let spread = (load.offset(hi) - load.offset(lo)) / 2;
        for (j, batch) in remote.into_iter().enumerate() {
            wait_for_offer(
                due + j as u64 * spread / N as u64,
                clock,
                std::thread::sleep,
            );
            pending.push(batch.batch_info().clone());
            db.save_batch(batch)?;
            batches += 1;
        }
        let expected = count_before(hi, i) - count_before(lo, i);
        {
            let s = w.state.lock().unwrap();
            ensure!(s.error.is_none(), "{:?}", s.error);
            peak_fifo = peak_fifo.max(s.retained);
        }
        let (reply, mut response) = futures::channel::oneshot::channel();
        w.handle_pool_request(QuorumStoreRequest::GetBatchRequest(
            expected as u64,
            u64::MAX,
            true,
            BTreeMap::new(),
            reply,
        ))?;
        let QuorumStoreResponse::GetBatchResponse(local) =
            response.try_recv()?.context("FIFO response missing")??
        else {
            return Err(anyhow!("wrong FIFO response"));
        };
        ensure!(
            local.len() == expected || hi == load.total,
            "local admission lag at {hi}: {} of {expected}",
            local.len()
        );
        if !local.is_empty() {
            let batch = Batch::new(
                BatchId::new_for_test(hi as u64),
                local,
                1,
                u64::MAX,
                authors[i],
                0,
            );
            pending.push(batch.batch_info().clone());
            db.save_batch(batch.into())?;
            batches += 1;
        }
        last = clock();
        lag = lag.max(last - due);
        if hi > load.incident && hi < load.third && hi != load.first && hi != load.second {
            continue;
        }
        round += 1;
        // Exercise native subblock-first fetch and proofs-first publication.
        // One real quorum proof per slice. This is timed local BLS work, not
        // evidence that 21 independent network hosts persisted the batch.
        sent += pending.iter().map(BatchInfo::num_txns).sum::<u64>();
        let proved = pending.remove(0);
        let signatures = signers
            .iter()
            .map(|signer| {
                Ok((
                    signer.author(),
                    shared_crypto_aptos::sign_validator(signer, &proved)?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let aggregate = verifier.aggregate_signatures(signatures.iter().map(|(a, s)| (a, s)))?;
        let proof = ProofOfStore::new(proved, aggregate);
        let mut sub = SubBlocks::default();
        sub[0] = std::mem::take(&mut pending).into();
        let payload = Payload::Raptr(RaptrPayload::new(vec![proof].into(), sub).with_prefix(1));
        payload.verify(&verifier, &cache, true)?;
        let native = CommittedPayload {
            block_digest: HashValue::new(shared_crypto::sha256(
                &[b"stress", &round.to_le_bytes()],
                None,
            )),
            payload: raptr::raptr::types::Payload::new(round, round as usize % N, payload),
            include_proofs: true,
        };
        send.try_send(Commit { end: hi, native })
            .map_err(|_| anyhow!("bounded commit queue full or closed at {hi}"))?;
    }
    Ok(
        json!({"submitted":sent,"batches":batches,"slices":round,"last_store_us":last-epoch,"max_store_lag_us":lag,"peak_sampled_fifo":peak_fifo}),
    )
}

async fn materialize(
    load: Load,
    w: Workload,
    db: Arc<QuorumStoreDB>,
    m: Materializer,
    mut rx: mpsc::Receiver<Commit>,
    authors: Vec<AccountAddress>,
) -> Result<Value> {
    let mut fetches = tokio::task::JoinSet::<Result<()>>::new();
    let (gate, hold) = watch::channel(false);
    let mut release_us = None;
    let wave = std::env::var("RAPTR_STRESS_WAVE").as_deref() == Ok("1");
    let extra_ms = std::env::var("RAPTR_STRESS_EXTRA_HOLD_MS")
        .unwrap_or_else(|_| "0".into())
        .parse::<u64>()?;
    let blocked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (mut peak, mut peak_bytes, mut peak_input, mut peak_fetches, mut wait) = (0, 0, 0, 0, 0);
    let (sender, mut notifications) = futures_channel::mpsc::channel(1);
    let manager = Arc::new(QuorumStorePayloadManager::new(
        Arc::new(LocalBatches {
            load,
            db,
            gate: hold,
            proof_author: authors[usize::from(w.id == 0)],
            wave,
            blocked: blocked.clone(),
        }),
        Box::new(QuorumStoreCommitNotifier::new(sender)),
        authors.clone(),
        authors.iter().enumerate().map(|(i, a)| (*a, i)).collect(),
    ));
    let fetch = CommittedFetch {
        manager: manager.clone(),
        materializer: m.clone(),
        sink: Arc::new(w.clone()),
        materialization_delay: Duration::ZERO,
    };
    let mut notified = 0;
    while let Some(Commit { end, native }) = rx.recv().await {
        manager.notify_commit(0, vec![native.payload.inner.clone()]);
        let Some(CoordinatorCommand::CommitNotification(_, infos)) = notifications.next().await
        else {
            anyhow::bail!("no native QS commitment")
        };
        ensure!(
            infos
                == native
                    .payload
                    .inner
                    .as_raptr_payload()
                    .get_all_batch_infos()
                    .cloned()
                    .collect::<Vec<_>>()
        );
        notified += infos.len();
        let slice = crate::output::describe(1, &authors, &native)?;
        while let Some(done) = fetches.try_join_next() {
            done??;
        }
        ensure!(fetches.len() < 16, "overload in bounded fetch workers");
        peak_input = peak_input.max(rx.len() + 1);
        let request = m.reserve_ready(slice);
        tokio::pin!(request);
        if end == load.third {
            let snapshot = m.snapshot();
            ensure!(
                snapshot.pending_slices == 2
                    && snapshot.pending_transactions == 99_719
                    && snapshot.resolved_pending_slices == 0,
                "unexpected pressure state: {snapshot:?}"
            );
            let began = clock();
            ensure!(
                futures::poll!(&mut request).is_pending(),
                "oversubscribed reservation failed to wait"
            );
            ensure!(
                blocked.load(std::sync::atomic::Ordering::Relaxed) >= 2,
                "did not stall both payloads"
            );
            if extra_ms > 0 {
                tokio::time::sleep(Duration::from_millis(extra_ms)).await;
            }
            release_us = Some(clock());
            gate.send(true).unwrap();
            wait = began;
        }
        let ticket = request.await?.context("frozen during stress")?;
        if end == load.third {
            wait = clock() - wait;
        }
        let snap = m.snapshot();
        peak = peak.max(snap.pending_transactions);
        peak_bytes = peak_bytes.max(snap.pending_payload_bytes);
        ensure!(peak <= 100_000 && peak_bytes <= w.config.limits.max_pending_payload_bytes);
        let fetch = fetch.clone();
        fetches.spawn(async move { fetch.finish(native, None, ticket).await });
        peak_fetches = peak_fetches.max(fetches.len());
    }
    while let Some(done) = fetches.join_next().await {
        done??;
    }
    ensure!(wait > 0 && peak >= 99_719);
    let telemetry = m.delay_telemetry();
    ensure!(
        telemetry.pending_capacity_waits > 0
            && telemetry.peak_pending_transactions >= peak
            && telemetry.peak_pending_transactions <= w.config.limits.max_pending_transactions
            && telemetry.peak_pending_payload_bytes <= w.config.limits.max_pending_payload_bytes
            && telemetry.peak_reserved_output_slots <= w.config.limits.output_capacity
            && telemetry.late_reservations_discarded == 0
            && telemetry.late_resolutions_discarded == 0
    );
    Ok(
        json!({"stall_final_wave":wave,"extra_hold_ms":extra_ms,"gate_release_us":release_us,"notified_batches":notified,"incident_reservation_wait_us":wait,"peak_reserved":peak,
            "peak_reserved_payload_bytes":peak_bytes,"max_sampled_input_slices":peak_input,
            "peak_fetch_workers":peak_fetches,"telemetry":telemetry}),
    )
}

#[derive(Deserialize)]
struct Entry {
    ordinal: usize,
    app_processing_start_us: u64,
    append_us: u64,
    batches: Vec<BatchRow>,
}
#[derive(Deserialize)]
struct BatchRow {
    transactions: Vec<Credit>,
}
#[derive(Deserialize)]
struct Credit {
    origin: usize,
    sequence: usize,
    eligible: bool,
    first_seen: bool,
    own_credit: bool,
}

// The timed path verifies payload hashes and Ed25519 signatures on all
// transactions. Independently scan the actual journal for identity coverage,
// stable ordering, cutoff and credit. Do not infer success from a counter.
fn audit(
    load: Load,
    dir: &Path,
    epoch: u64,
    id: usize,
    rows: &[Row],
    output: &Value,
    release_us: u64,
    releases: &[u64],
) -> Result<Value> {
    let mut hash = Sha256::new();
    let mut seen = Seen::new(load.total);
    let mut origins = [0usize; N];
    let (mut window, mut measured, mut last) = (0usize, 0usize, 0u64);
    let mut sections = 0;
    let mut consumer_waits = Vec::new();
    let mut application = Vec::new();
    let mut fp = BufReader::new(fs::File::open(dir.join("output.jsonl"))?);
    let mut buf = vec![];
    loop {
        buf.clear();
        if fp.read_until(b'\n', &mut buf)? == 0 {
            break;
        }
        hash.update(&buf);
        let line: Entry = serde_json::from_slice(&buf)?;
        let released = *releases.get(sections).context("missing FIFO release")?;
        ensure!(
            line.ordinal == sections
                && released <= line.app_processing_start_us
                && line.app_processing_start_us <= line.append_us
                && line.append_us >= last
                && line.append_us < epoch + 50_000_000
        );
        sections += 1;
        last = line.append_us;
        for batch in line.batches {
            for c in batch.transactions {
                let index = c.sequence * N + c.origin;
                ensure!(
                    c.origin < N
                        && index < load.total
                        && c.eligible
                        && c.first_seen
                        && !seen.contains(index)
                );
                ensure!(c.own_credit == (c.origin == id));
                if c.own_credit {
                    ensure!(rows[c.sequence].first_materialized_us == Some(last));
                }
                seen.insert(index);
                origins[c.origin] += 1;
                if index >= load.warm {
                    if c.own_credit {
                        consumer_waits.push(line.app_processing_start_us - released);
                        application.push(line.append_us - line.app_processing_start_us);
                    }
                    measured += 1;
                    window += usize::from(last < epoch + 45_000_000);
                }
            }
        }
    }
    ensure!(
        output["rows"] == sections && output["sha256"] == config::hex(hash.finalize().as_slice())
    );
    for (i, count) in origins.iter().enumerate() {
        if i != id {
            ensure!(*count == count_before(load.total, i));
        }
    }
    let mut delays = vec![];
    let mut incident_delays = vec![];
    let mut gate_waits = vec![];
    let mut local_window = 0;
    for row in rows {
        if let Some(start) = row.admitted_us {
            let end = row
                .first_materialized_us
                .context("unfinished local request")?;
            ensure!(end >= start && seen.contains(row.sequence as usize * N + id));
            if (load.incident..load.third).contains(&(row.sequence as usize * N + id)) {
                incident_delays.push(end - start);
            }
            if row.planned_us >= 15_000_000 {
                // The 15s measured cohort follows both stalled predecessor
                // sections, so every measured origin output waits for release.
                // Its exact forced-wait lower bound uses admission, not plan.
                ensure!(end >= release_us);
                gate_waits.push(release_us.saturating_sub(start));
                delays.push(end - start);
                local_window += usize::from(end < epoch + 45_000_000);
            }
        } else {
            ensure!(row.first_materialized_us.is_none());
        }
    }
    ensure!(sections == releases.len() && consumer_waits.len() == delays.len());
    ensure!(!delays.is_empty() && !incident_delays.is_empty());
    let mean = |v: &[u64]| v.iter().sum::<u64>() as f64 / v.len() as f64;
    incident_delays.sort_unstable();
    gate_waits.sort_unstable();
    delays.sort_unstable();
    let percentile = |p: usize| delays[(delays.len() * p).div_ceil(100) - 1];
    Ok(
        json!({"output_rows":sections,"per_origin_occurrences":origins,"exact_unique":seen.len(),
        "final_acceptance_us":last-epoch,"measured_completed":measured,"measured_in_window":window,
        "measured_window_replica_tps":window as f64/30.0,"measured_local_completed":delays.len(),
        "incident_local_completed":incident_delays.len(),
        "gate_release_offset_us":release_us-epoch,
        "measured_local_p99_gate_floor_us":gate_waits[(gate_waits.len()*99).div_ceil(100)-1],
        "mean_consumer_wait_us":mean(&consumer_waits),"mean_application_us":mean(&application),
        "mean_latency_us":mean(&delays),
        "incident_local_p99_us":incident_delays[(incident_delays.len()*99).div_ceil(100)-1],
        "measured_local_in_window":local_window,"measured_local_latency_us":{"p50":percentile(50),"p95":percentile(95),"p99":percentile(99)}}),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "45 seconds of load, n31 native signatures and a multi-GiB journal"]
async fn signed_replica_19_pipeline() -> Result<()> {
    let dir = PathBuf::from(
        std::env::var_os("RAPTR_STRESS_DIR")
            .context("set RAPTR_STRESS_DIR to a new local directory")?,
    );
    let id = std::env::var("RAPTR_STRESS_ORIGIN")
        .unwrap_or_else(|_| "0".into())
        .parse::<usize>()?;
    ensure!(id < N);
    let load = Load::new(
        std::env::var("RAPTR_STRESS_RATE")
            .unwrap_or_else(|_| "75000".into())
            .parse()?,
    )?;
    let pipe: usize = std::env::var("RAPTR_STRESS_COMMIT_SLOTS")
        .unwrap_or_else(|_| load.fixture_limits().1.to_string())
        .parse()?;
    ensure!((1..=32).contains(&pipe));
    let cfg = Arc::new(config_for(load, &dir, id)?);
    rayon::ThreadPoolBuilder::new()
        .num_threads(4)
        .build_global()?;
    fs::create_dir(&dir)?;
    let node = dir.join(format!("node-{id}"));
    fs::create_dir(&node)?;
    config::generate_keys(&cfg.key_directory, N)?;
    let keys = config::Keys::load(&cfg.key_directory, id as u32)?;
    let w = Workload::prepare(
        cfg.clone(),
        Arc::new(keys.committee.clone()),
        id as u32,
        &keys.transport,
    )?;
    ensure!(w.verified.is_some());
    prepare_remote(load, &dir, &w, &keys.authors)?;
    let l = &cfg.limits;
    let executor = shared_runtime_async::Executor::new(
        tokio::runtime::Handle::current(),
        shared_runtime_async::Limits {
            max_async_tasks: l.max_async_tasks,
            max_blocking_tasks: l.max_blocking_tasks,
        },
        |_| {},
    )?;
    let tasks = executor.group("output")?;
    let db = Arc::new(w.observe_writes(QuorumStoreDB::open(&node)?, executor.group("ingest")?));
    let (m, mut output) = Materializer::new(
        Limits {
            max_slices: 100_000,
            max_sections: 900_000,
            max_batch_occurrences: 1_000_000,
            max_pending_transactions: l.max_pending_transactions,
            max_pending_payload_bytes: l.max_pending_payload_bytes,
        },
        l.output_capacity,
    );
    let m = m.with_prechecks(w.verified.clone());
    let consumer = w.clone();
    let publication = tasks.clone();
    let published = tasks.spawn(async move {
        let mut peak = 0;
        while let Some(section) = output.recv().await {
            peak = peak.max(1 + output.len());
            consumer.publish_ordered(section, &publication).await?;
        }
        Ok::<_, anyhow::Error>(peak)
    });
    let (tx, rx) = mpsc::channel(pipe);
    let (keep, requests) = futures_channel::mpsc::channel(1);
    let (producer, writer) = (w.clone(), db.clone());
    let authors = keys.authors.clone();
    let readers = authors.clone();
    let signers = (0..21)
        .map(|i| {
            let member = config::Keys::load(&cfg.key_directory, i as u32)?;
            Ok(ValidatorSigner::new(authors[i], member.consensus))
        })
        .collect::<Result<Vec<_>>>()?;
    let verifier = keys.verifier.clone();
    // The native materializer records these in FIFO order under its release
    // lock. Keep only one timestamp per synthetic section.
    use delugi_raptr_core::latency::{self, Event, EventKind};
    let (recorder, reader) = latency::install(250_000, clock).map_err(anyhow::Error::msg)?;
    let prefix = |event: Event| {
        matches!(event.kind, EventKind::PrefixReleased { .. }).then_some(event.at_us)
    };
    let events = std::thread::spawn(move || {
        reader
            .into_iter()
            .flatten()
            .filter_map(prefix)
            .collect::<Vec<_>>()
    });
    profile::start();
    let epoch = clock();
    let (mut ingress, pool) = w.start(epoch, requests, tasks.clone())?;
    let commits = tasks.spawn_blocking(move || {
        produce(
            load, producer, writer, authors, signers, verifier, epoch, tx,
        )
    });
    let (feed, reservations, peak_output) = tokio::time::timeout(Duration::from_secs(50), async {
        let reservations = materialize(load, w.clone(), db.clone(), m.clone(), rx, readers).await?;
        let feed = commits.await??;
        let snap = m.snapshot();
        ensure!(
            snap.pending_transactions == 0
                && snap.pending_slices == 0
                && snap.pending_payload_bytes == 0
        );
        ensure!(feed["submitted"] == snap.published_transactions);
        ensure!(feed["batches"] == reservations["notified_batches"]);
        drop(m);
        let peak_output = published.await??;
        Ok::<_, anyhow::Error>((feed, reservations, peak_output))
    })
    .await??;
    let end = clock();
    let profile = profile::freeze();
    let snapshot = recorder.freeze().map_err(anyhow::Error::msg)?;
    let mut releases = events.join().expect("release reader");
    releases.extend(snapshot.tail.into_iter().filter_map(prefix));
    ensure!(end <= epoch + 50_000_000 && w.drained());
    ingress.stop();
    drop(keep);
    pool.await??;
    drop(db);
    executor.check()?;
    let jobs = executor.shutdown().await?;
    let stats = w.ingest_statistics().unwrap();
    ensure!(stats["failed_checks"] == 0);
    let (_, mut frozen, mut counts) = w.freeze_archive()?;
    let mut rows = vec![];
    frozen.visit(&mut counts, |r| {
        rows.push(r);
        Ok(())
    })?;
    let files = frozen.write(&node, l.max_journal_bytes, &mut counts)?;
    let output = &files[1];
    let release_us = reservations["gate_release_us"]
        .as_u64()
        .context("missing delayed release")?;
    let coverage = audit(load, &node, epoch, id, &rows, output, release_us, &releases)?;
    let total =
        load.total as u64 - cfg.finite_workload.counts[id] + counts["admitted"].as_u64().unwrap();
    ensure!(counts["benchmark_mempool"]["notified_commits"] == counts["admitted"]);
    ensure!(
        counts["native_commit_transactions"] == total && counts["unique_eligible_output"] == total
    );
    ensure!(counts["retained_admitted_transactions"] == 0 && counts["unfinished"] == 0);
    ensure!(counts["ingress_error"].is_null() && counts["unadmitted_first_outputs"] == 0);
    ensure!(coverage["exact_unique"] == total && feed["submitted"] == total);
    ensure!(
        stats["hit_transactions"].as_u64().unwrap() + stats["miss_transactions"].as_u64().unwrap()
            == total
    );
    ensure!(
        stats["published_hit_transactions"] == stats["hit_transactions"]
            && stats["published_miss_transactions"] == stats["miss_transactions"]
    );
    let report = json!({"local_origin":id,"planned":load.total,"unadmitted":load.total as u64-total,
        "timed_duration_us":end-epoch,"producer":feed,"materializer":reservations,
        "peak_sampled_output_sections":peak_output,"output_capacity":l.output_capacity,"ingress_capacity":l.ingress_capacity,
        "executor":jobs,"commit_queue_limit":pipe,"aggregate_tps":load.rate,"local":counts,"ingest":stats,
        "profile":profile,"coverage":coverage,"journal":files});
    fs::write(
        dir.join("summary.json"),
        serde_json::to_vec_pretty(&report)?,
    )?;
    println!("REPLICA_STRESS {report}");
    // A last-moment unadmitted offer does not turn into a completion.
    // Keep its diagnostic data, but do not claim a full scheduled pass.
    ensure!(
        total == load.total as u64,
        "not all scheduled arrivals admitted"
    );
    ensure!(coverage["measured_completed"] == load.total - load.warm);
    ensure!(
        coverage["measured_local_completed"]
            == count_before(load.total, id) - count_before(load.warm, id)
    );
    ensure!(
        feed["max_store_lag_us"].as_u64().unwrap() < 200_000,
        "producer lag exceeded 200 ms"
    );
    ensure!(
        coverage["measured_local_latency_us"]["p99"]
            .as_u64()
            .unwrap()
            < 2_000_000,
        "measured admission-to-verified-origin p99 reached 2 s"
    );
    Ok(())
}

#[test]
fn stress_producer_follows_exact_native_rate_and_incident_bounds() -> Result<()> {
    for rate in [50_000, 75_000] {
        let load = Load::new(rate)?;
        assert_eq!(load.offset(load.total), 45_000_000);
        assert_eq!(load.offset(load.warm), 15_000_000);
        assert_eq!(load.offset(load.incident), 13_500_000);
        if rate == 75_000 {
            let (ingress, commit_slots) = load.fixture_limits();
            let held = load.third - load.incident + rate * 3 / 2;
            assert!((4096..=ingress).contains(&held.div_ceil(N)));
            assert!((5..=commit_slots).contains(&(rate * 3 / 2 / load.wave)));
        } else {
            assert_eq!(load.fixture_limits(), (4096, 4));
        }
        assert_eq!(load.second - load.incident, 99_719);
        let mut previous = 0;
        for (lo, hi) in waves(load) {
            assert_eq!(lo, previous);
            assert!(hi > lo && load.offset(hi) - load.offset(lo) <= 150_000);
            previous = hi;
        }
        assert_eq!(previous, load.total);
        for origin in 0..N {
            let plan =
                shared_mempool::RatePlan::new(rate as u64, 45_000_000, N as u64, origin as u64, 0)
                    .map_err(anyhow::Error::msg)?;
            for seq in [0, 1, 10_001, count_before(load.total, origin) - 1] {
                assert_eq!(
                    plan.planned_us(seq as u64),
                    Some(load.offset(seq * N + origin))
                );
            }
        }
    }
    Ok(())
}
