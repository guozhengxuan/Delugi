// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::{cmp::min, sync::Arc, time::Duration};

use rand::{rngs::StdRng, Rng, SeedableRng};
use tokio::sync::mpsc;

use crate::{
    config::{ClientParameters, NodePublicConfig},
    crypto::AsBytes,
    metrics::Metrics,
    runtime::{self, timestamp_utc},
    types::{AuthorityIndex, Transaction},
};

pub struct TransactionGenerator {
    sender: mpsc::Sender<Vec<Transaction>>,
    rng: StdRng,
    origin: AuthorityIndex,
    client_parameters: ClientParameters,
    node_public_config: NodePublicConfig,
    metrics: Arc<Metrics>,
}

pub fn encode_dlgcoh01_payload(origin: u64, sequence: u64, useful_bytes: usize) -> Vec<u8> {
    let mut buf = Vec::with_capacity(40 + useful_bytes);
    buf.push(1u8);
    buf.extend_from_slice(&[0u8; 7]);
    buf.extend_from_slice(b"DLGCOH01");
    buf.extend_from_slice(&origin.to_le_bytes());
    buf.extend_from_slice(&sequence.to_le_bytes());
    buf.extend_from_slice(&(useful_bytes as u64).to_le_bytes());
    for index in 0..useful_bytes {
        let val = ((origin as usize)
            .wrapping_add(sequence as usize)
            .wrapping_add(index))
            % 251;
        buf.push(val as u8);
    }
    buf
}

impl TransactionGenerator {
    const TARGET_BLOCK_INTERVAL: Duration = Duration::from_millis(100);

    pub fn start(
        sender: mpsc::Sender<Vec<Transaction>>,
        seed: AuthorityIndex,
        client_parameters: ClientParameters,
        node_public_config: NodePublicConfig,
        metrics: Arc<Metrics>,
    ) {
        metrics.latency_s.with_label_values(&["shared"]);
        metrics
            .benchmark_origin_latency_s
            .with_label_values(&[&seed.to_string()]);
        if client_parameters.load == 0 || client_parameters.max_transactions == Some(0) {
            return;
        }
        if client_parameters.dlgcoh01_workload {
            let useful = client_parameters
                .useful_bytes
                .unwrap_or_else(|| client_parameters.transaction_size.saturating_sub(40).max(1));
            assert!(useful >= 1);
        } else {
            assert!(client_parameters.transaction_size > 8 + 8); // 8 bytes timestamp + 8 bytes random
        }
        metrics
            .benchmark_transaction_encoded_size_bytes
            .set((client_parameters.transaction_size + 8) as i64);
        tracing::info!(
            "Starting generator with {} transactions per second, initial delay {:?}",
            client_parameters.load,
            client_parameters.initial_delay
        );
        if std::env::var_os("BENCHMARK_COHORT_PATH").is_some() {
            std::thread::Builder::new()
                .name("independent-arrivals".into())
                .spawn(move || {
                    cohort::run(sender, seed, client_parameters, node_public_config, metrics)
                })
                .expect("start independent arrival thread");
            return;
        }
        runtime::Handle::current().spawn(
            Self {
                sender,
                rng: StdRng::seed_from_u64(seed),
                origin: seed,
                client_parameters,
                node_public_config,
                metrics,
            }
            .run(),
        );
    }

    pub async fn run(mut self) {
        let batch_interval = if self.client_parameters.batch_interval.is_zero() {
            Self::TARGET_BLOCK_INTERVAL
        } else {
            self.client_parameters.batch_interval
        };
        let intervals_per_sec = (1000u128 / batch_interval.as_millis().max(1)).max(1) as usize;
        let load = self.client_parameters.load;
        let transactions_per_block_interval =
            (load + intervals_per_sec - 1) / intervals_per_sec;
        tracing::info!(
            "Generating {transactions_per_block_interval} transactions per {} ms",
            batch_interval.as_millis()
        );
        let max_block_size = self.node_public_config.parameters.max_block_size;
        let target_block_size = min(max_block_size, transactions_per_block_interval.max(1));

        let mut counter: u64 = 0;
        let mut tx_to_report = 0;
        let mut random: u64 = self.rng.gen(); // 8 bytes
        let useful_bytes = self
            .client_parameters
            .useful_bytes
            .unwrap_or_else(|| self.client_parameters.transaction_size.saturating_sub(40).max(1));
        let zeros = if self.client_parameters.dlgcoh01_workload {
            Vec::new()
        } else {
            vec![0u8; self.client_parameters.transaction_size - 8 - 8]
        };

        let mut interval = runtime::TimeInterval::new(batch_interval);
        runtime::sleep(self.client_parameters.initial_delay).await;
        loop {
            if let Some(limit) = self.client_parameters.max_transactions {
                if counter >= limit {
                    if tx_to_report > 0 {
                        self.metrics.submitted_transactions.inc_by(tx_to_report);
                    }
                    return;
                }
            }
            interval.tick().await;
            let timestamp = (timestamp_utc().as_millis() as u64).to_le_bytes();

            let mut block = Vec::with_capacity(target_block_size);
            let mut block_size = 0;
            for _ in 0..transactions_per_block_interval {
                if let Some(limit) = self.client_parameters.max_transactions {
                    if counter >= limit {
                        break;
                    }
                }
                let transaction_bytes = if self.client_parameters.dlgcoh01_workload {
                    let mut raw = encode_dlgcoh01_payload(self.origin, counter, useful_bytes);
                    raw[..8].copy_from_slice(&timestamp);
                    raw
                } else {
                    random = random.wrapping_add(counter);
                    let mut transaction =
                        Vec::with_capacity(self.client_parameters.transaction_size);
                    transaction.extend_from_slice(&timestamp); // 8 bytes
                    transaction.extend_from_slice(&random.to_le_bytes()); // 8 bytes
                    transaction.extend_from_slice(&zeros[..]);
                    assert_eq!(transaction.len(), self.client_parameters.transaction_size);
                    transaction
                };
                let tx_len = transaction_bytes.len();
                let transaction = Transaction::new(transaction_bytes);
                assert_eq!(
                    bincode::serialized_size(&transaction).unwrap(),
                    (tx_len + 8) as u64
                );
                block.push(transaction);
                block_size += tx_len;
                counter += 1;
                tx_to_report += 1;

                if block_size >= max_block_size {
                    if self.sender.send(block.clone()).await.is_err() {
                        return;
                    }
                    self.record_enqueued(&block);
                    block.clear();
                    block_size = 0;
                }
            }

            if !block.is_empty() {
                let count = block.len() as u64;
                let bytes = block.iter().map(|tx| tx.as_bytes().len() as u64).sum();
                if self.sender.send(block).await.is_err() {
                    return;
                }
                self.metrics.benchmark_enqueued_transactions.inc_by(count);
                self.metrics
                    .benchmark_enqueued_transaction_bytes
                    .inc_by(bytes);
                self.metrics
                    .benchmark_enqueued_encoded_transaction_bytes
                    .inc_by(bytes + 8 * count);
            }

            if counter % 10_000 == 0 {
                self.metrics.submitted_transactions.inc_by(tx_to_report);
                tx_to_report = 0
            }
        }
    }

    fn record_enqueued(&self, block: &[Transaction]) {
        self.metrics
            .benchmark_enqueued_transactions
            .inc_by(block.len() as u64);
        self.metrics
            .benchmark_enqueued_transaction_bytes
            .inc_by(block.iter().map(|tx| tx.as_bytes().len() as u64).sum());
        self.metrics
            .benchmark_enqueued_encoded_transaction_bytes
            .inc_by(
                block
                    .iter()
                    .map(|tx| bincode::serialized_size(tx).unwrap())
                    .sum(),
            );
    }

    pub fn extract_timestamp(transaction: &Transaction) -> Duration {
        let bytes = transaction.as_bytes()[0..8]
            .try_into()
            .expect("Transactions should be at least 8 bytes");
        Duration::from_millis(u64::from_le_bytes(bytes))
    }
}

#[cfg(test)]
mod benchmark_tests {
    use super::*;

    #[test]
    fn encoded_transaction_size_includes_vector_length() {
        let transaction = Transaction::new(vec![0u8; 504]);
        assert_eq!(transaction.as_bytes().len(), 504);
        assert_eq!(bincode::serialize(&transaction).unwrap().len(), 512);
    }

    #[test]
    fn foreign_application_origin_does_not_abort_native_commit_observation() {
        let mut bytes = vec![0u8; 8];
        bytes.extend_from_slice(b"DLGCOH01");
        bytes.extend_from_slice(&1u64.to_le_bytes());
        bytes.extend_from_slice(&0u64.to_le_bytes());
        bytes.extend_from_slice(&1u64.to_le_bytes());
        bytes.push(1);
        let transaction = Transaction::new(bytes);
        assert!(cohort::identity(&transaction).is_some());
        cohort::materialized(&transaction, 0, "native-block", 17);
    }
}

/// Opt-in experiment observation. No consensus, voting, storage, or block rules change.
pub mod cohort {
    use super::*;
    use blake2::{Blake2b512, Digest};
    use std::{
        fs::File,
        io::{BufWriter, Read, Write},
        sync::{Mutex, OnceLock},
        time::Instant,
    };

    struct Shared {
        writer: BufWriter<File>,
        receipt: Option<ReceiptState>,
        frozen: bool,
    }
    struct Journal {
        epoch: Instant,
        detailed: bool,
        shared: Mutex<Shared>,
    }
    static JOURNAL: OnceLock<Option<Journal>> = OnceLock::new();
    fn journal() -> Option<&'static Journal> {
        JOURNAL
            .get_or_init(|| {
                std::env::var_os("BENCHMARK_COHORT_PATH").map(|path| {
                    let mode = std::env::var("BENCHMARK_COHORT_OBSERVER")
                        .unwrap_or_else(|_| "full".into());
                    assert!(mode == "full" || mode == "compact");
                    let receipt = std::env::var_os("BENCHMARK_RECEIPT_DIR").map(|directory| {
                        let counts = std::env::var("BENCHMARK_RECEIPT_COUNTS")
                            .expect("finite native counts")
                            .split(',')
                            .map(|x| x.parse().expect("finite native count"))
                            .collect();
                        ReceiptState::new(
                            counts,
                            setting("BENCHMARK_RECEIPT_ORIGIN", u64::MAX) as usize,
                            setting("BENCHMARK_RECEIPT_USEFUL_BYTES", 0) as usize,
                            directory.into(),
                        )
                    });
                    assert!(
                        mode == "full" || receipt.is_some(),
                        "compact requires finite receipts"
                    );
                    Journal {
                        epoch: Instant::now(),
                        detailed: mode == "full",
                        shared: Mutex::new(Shared {
                            writer: BufWriter::new(
                                File::create(path).expect("create cohort journal"),
                            ),
                            receipt,
                            frozen: false,
                        }),
                    }
                })
            })
            .as_ref()
    }
    pub fn now_us() -> u64 {
        journal()
            .map(|j| j.epoch.elapsed().as_micros() as u64)
            .unwrap_or(0)
    }
    fn emit(line: String) {
        if let Some(j) = journal() {
            let mut out = j.shared.lock().unwrap();
            if out.frozen {
                return;
            }
            writeln!(out.writer, "{line}").expect("write cohort journal");
        }
    }
    pub fn flush() {
        if let Some(j) = journal() {
            j.shared
                .lock()
                .unwrap()
                .writer
                .flush()
                .expect("flush cohort journal");
        }
    }
    // The receipt records a complete block at the original cutoff. Publication
    // waits for the sub-DAG's WAL append. A failed append never opens this gate.
    pub(crate) fn begin_commit() {
        if let Some(j) = journal() {
            if let Some(r) = j.shared.lock().unwrap().receipt.as_mut() {
                if r.frozen_us.is_none() {
                    r.wal_pending = true;
                }
            }
        }
    }
    pub(crate) fn commit_written() {
        if let Some(j) = journal() {
            if let Some(r) = j.shared.lock().unwrap().receipt.as_mut() {
                r.wal_pending = false;
            }
        }
    }
    fn receipt_exporter() {
        let Some(request) = std::env::var_os("BENCHMARK_RECEIPT_REQUEST") else {
            return;
        };
        let mut drain = std::env::var_os("BENCHMARK_DRAIN_DIR").map(std::path::PathBuf::from);
        if drain.is_some() {
            assert_eq!(setting("BENCHMARK_DRAIN_US", 0), 5_000_000);
            assert_eq!(
                std::env::var("BENCHMARK_POPULATION_PROFILE").as_deref(),
                Ok("compact-n10-n50-v1")
            );
        }
        std::thread::Builder::new()
            .name("native-receipt-export".into())
            .spawn(move || {
                while !std::path::Path::new(&request).exists() {
                    if let Some(j) = journal() {
                        let mut shared = j.shared.lock().unwrap();
                        if let Some(r) = shared.receipt.as_mut() {
                            if let Some((a, b)) = r.window {
                                let at = j.epoch.elapsed().as_micros() as u64;
                                if r.process_window.len() < 2
                                    && at >= if r.process_window.is_empty() { a } else { b }
                                {
                                    r.process_window.push(process_sample(at));
                                }
                                // The supervisor still needs a unanimous release or its
                                // own deadline to request a freeze. A vote never freezes
                                // this validator or moves another validator's cutoff.
                                if drain.is_some() && at < b + 5_000_000 && r.drained(at) {
                                    let dir = drain.take().unwrap();
                                    assert_eq!(r.directory, dir);
                                    drop(shared);
                                    File::create_new(dir.join("drain.ready"))
                                        .expect("publish fresh local drain vote");
                                }
                            }
                        }
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                let wait = Instant::now();
                loop {
                    let j = journal().unwrap();
                    let mut shared = j.shared.lock().unwrap();
                    let at = j.epoch.elapsed().as_micros() as u64;
                    let receipt = shared
                        .receipt
                        .as_mut()
                        .expect("receipt export requires finite state");
                    receipt.request(at);
                    if receipt.ready_for_export() {
                        shared.frozen = true;
                        shared.writer.flush().expect("flush frozen full journal");
                        let mut receipt = shared.receipt.take().unwrap();
                        drop(shared);
                        // The supervisor can stop the process as soon as it reads
                        // this receipt, even when adaptive drain ends early.
                        if crate::publication_observer::benchmark_enabled() {
                            crate::publication_observer::flush().expect("flush publication ledger");
                        }
                        receipt.export(if j.detailed { "full" } else { "compact" });
                        break;
                    }
                    drop(shared);
                    assert!(
                        wait.elapsed() < Duration::from_secs(10),
                        "native complete-block receipt freeze timed out"
                    );
                    std::thread::sleep(Duration::from_millis(1));
                }
            })
            .expect("native receipt export thread");
    }
    fn setting(name: &str, default: u64) -> u64 {
        std::env::var(name)
            .ok()
            .map(|s| s.parse().expect("integer benchmark setting"))
            .unwrap_or(default)
    }
    pub fn identity(tx: &Transaction) -> Option<(u64, u64, usize, String)> {
        let b = tx.as_bytes();
        if b.len() < 40 || &b[8..16] != b"DLGCOH01" {
            return None;
        }
        let origin = u64::from_le_bytes(b[16..24].try_into().unwrap());
        let seq = u64::from_le_bytes(b[24..32].try_into().unwrap());
        let size = u64::from_le_bytes(b[32..40].try_into().unwrap()) as usize;
        if size != b.len() - 40 {
            return None;
        }
        // Content is native-block authenticated; verify deterministic application bytes as well.
        if b[40..]
            .iter()
            .enumerate()
            .any(|(i, x)| *x != (origin.wrapping_add(seq).wrapping_add(i as u64) % 251) as u8)
        {
            return None;
        }
        let digest = hex::encode(&Blake2b512::digest(&b[8..])[..32]);
        Some((origin, seq, size, format!("{origin}:{seq}:{digest}")))
    }
    pub fn credited_identity(value: Option<&(u64, u64, usize, String)>, author: u64) -> bool {
        value.map(|x| x.0 == author).unwrap_or(false)
    }
    pub fn stage(event: &str, tx: &Transaction) {
        stage_before(event, tx, u64::MAX);
    }
    fn stage_before(event: &str, tx: &Transaction, cutoff: u64) -> bool {
        let identity = identity(tx);
        if let (Some(j), Some((origin, seq, size, id))) = (journal(), identity) {
            let mut shared = j.shared.lock().unwrap();
            // Check and record admission under the same lock as the drain voter.
            // A blocked generator cannot admit after the last vote.
            let at = j.epoch.elapsed().as_micros() as u64;
            if shared.frozen || at >= cutoff {
                return false;
            }
            if let Some(receipt) = shared.receipt.as_mut() {
                if receipt.frozen_us.is_some() {
                    return false;
                }
                receipt.stage(event, origin, seq, size, at);
            }
            if j.detailed {
                writeln!(shared.writer,r#"{{"event":"{event}","request_id":"{id}","origin":{origin},"sequence":{seq},"useful_bytes":{size},"elapsed_us":{at}}}"#).expect("write native detailed stage");
            }
            return true;
        }
        false
    }
    pub fn materialized(tx: &Transaction, author: u64, batch: &str, index: u64) {
        let identity = identity(tx);
        if let Some(j) = journal() {
            let mut shared = j.shared.lock().unwrap();
            if shared.frozen {
                return;
            }
            let at = j.epoch.elapsed().as_micros() as u64;
            if let Some(receipt) = shared.receipt.as_mut() {
                if receipt.frozen_us.is_some() {
                    return;
                }
                receipt.output(tx.as_bytes(), author, batch, index, identity.as_ref(), at);
            }
            // Every raw native output advances the common fingerprint; only
            // application identities authenticated by that author earn credit.
            if j.detailed && credited_identity(identity.as_ref(), author) {
                let (origin, seq, size, id) = identity.unwrap();
                let eligible = shared
                    .receipt
                    .as_ref()
                    .map(|r| {
                        if origin as usize != r.origin {
                            "null"
                        } else if r.eligible.get(seq) {
                            "true"
                        } else {
                            "false"
                        }
                    })
                    .unwrap_or("true");
                writeln!(shared.writer,r#"{{"event":"materialized","request_id":"{id}","origin":{origin},"sequence":{seq},"useful_bytes":{size},"exact_batch_id":"{batch}","output_index":{index},"origin_eligible":{eligible},"elapsed_us":{at}}}"#).expect("write native detailed output");
            }
        }
    }
    pub fn batch(batch: &str, payload_bytes: usize) {
        if let Some(j) = journal() {
            let mut shared = j.shared.lock().unwrap();
            if shared.frozen {
                return;
            }
            let at = j.epoch.elapsed().as_micros() as u64;
            if let Some(receipt) = shared.receipt.as_mut() {
                if receipt.frozen_us.is_some() {
                    return;
                }
                receipt.begin(batch, payload_bytes as u64);
            }
            if j.detailed {
                writeln!(shared.writer,r#"{{"event":"batch","exact_batch_id":"{batch}","payload_bytes":{payload_bytes},"elapsed_us":{at}}}"#).expect("write native detailed batch");
            }
        }
    }
    pub fn batch_end() {
        if let Some(j) = journal() {
            let mut shared = j.shared.lock().unwrap();
            let at = j.epoch.elapsed().as_micros() as u64;
            if let Some(receipt) = shared.receipt.as_mut() {
                receipt.end(at);
            }
        }
    }
    pub fn run(
        sender: mpsc::Sender<Vec<Transaction>>,
        origin: u64,
        parameters: ClientParameters,
        config: NodePublicConfig,
        metrics: Arc<Metrics>,
    ) {
        let control = std::env::var("BENCHMARK_COHORT_START").expect("cohort start path");
        let _ = journal();
        receipt_exporter();
        while !std::path::Path::new(&control).exists() {
            std::thread::sleep(Duration::from_millis(5));
        }
        let start = now_us();
        let warmup = setting("BENCHMARK_WARMUP_US", 0);
        let duration = setting("BENCHMARK_DURATION_US", 1_000_000);
        let drain = setting("BENCHMARK_DRAIN_US", 1_000_000);
        let cadence = setting("BENCHMARK_INGRESS_US", 100_000);
        let rate = parameters.load as u64;
        let compact = std::env::var("BENCHMARK_POPULATION_PROFILE")
            .ok()
            .as_deref()
            == Some("compact-n10-n50-v1");
        let local_publications = crate::local_publications();
        if local_publications {
            assert!(warmup == 0 && duration > 0 && duration <= 180_000_000 && drain <= 21_000_000);
            assert_eq!(setting("BENCHMARK_MEMBER_COUNT", 0), 20);
        }
        if crate::publication_observer::publications_enabled() {
            // A v3 schedule is relative to the load epoch, including any warmup.
            // The signed-profile check at process startup validates its end.
            crate::publication_observer::arm(start);
        }
        let global = if compact || local_publications {
            if compact {
                assert!(warmup == 0 && duration > 0 && duration <= 60_000_000 && drain <= 15_000_000);
            }
            let members = setting("BENCHMARK_MEMBER_COUNT", 0);
            assert!((4..=50).contains(&members) && origin < members);
            let origins: Vec<u64> = std::env::var("BENCHMARK_HONEST_ORIGINS")
                .unwrap()
                .split(',')
                .map(|s| s.parse().unwrap())
                .collect();
            assert!(
                !origins.is_empty()
                    && origins.windows(2).all(|w| w[0] < w[1])
                    && *origins.last().unwrap() < members
            );
            let total = setting("BENCHMARK_GLOBAL_RATE", 0);
            assert!((1..=500_000).contains(&total));
            origins
                .iter()
                .position(|&i| i == origin)
                .map(|rank| (total, origins.len() as u64, rank as u64))
        } else {
            None
        };
        let offset = |sequence: u64| match global {
            Some((total, k, rank)) => (sequence * k + rank) * 1_000_000 / total,
            None => sequence * 1_000_000 / rate,
        };
        assert!(cadence > 0);
        let useful = parameters
            .transaction_size
            .checked_sub(40)
            .expect("cohort payload metadata size");
        let count = match global {
            Some((total, k, rank)) => (duration * total / 1_000_000 + k - 1 - rank) / k,
            None => ((warmup + duration) as u128 * rate as u128 / 1_000_000) as u64,
        };
        if let Some(j) = journal() {
            let mut shared = j.shared.lock().unwrap();
            if let Some(receipt) = shared.receipt.as_mut() {
                assert_eq!(receipt.origin, origin as usize);
                assert_eq!(receipt.counts[origin as usize], count);
                assert_eq!(receipt.useful, useful);
                receipt.window = Some((start + warmup, start + warmup + duration));
            }
        }
        emit(format!(
            r#"{{"event":"start","origin":{origin},"elapsed_us":{start},"window_start_us":{},"window_end_us":{},"observed_us":{},"rate":{rate},"count":{count},"useful_bytes":{useful},"global_rate":{},"honest_origin_count":{},"origin_rank":{},"population_profile":"{}"}}"#,
            start + warmup,
            start + warmup + duration,
            start + warmup + duration + drain,
            global.map(|v| v.0).unwrap_or(0),
            global.map(|v| v.1).unwrap_or(0),
            global.map(|v| v.2).unwrap_or(0),
            if compact {
                "compact-n10-n50-v1"
            } else if local_publications {
                "local-figure4-publications-v2"
            } else {
                "legacy"
            }
        ));
        flush();
        let deadline = start + warmup + duration + drain;
        let admission_end = if compact || local_publications {
            start + duration
        } else {
            deadline
        };
        let mut sequence = 0;
        while sequence < count && now_us() < admission_end {
            let scheduled = start + offset(sequence);
            let flush_at =
                (start + ((scheduled - start) / cadence + 1) * cadence).min(admission_end);
            let last = match global {
                Some((total, k, rank)) => {
                    (((flush_at - start) * total + 999_999) / 1_000_000 + k - 1 - rank) / k
                }
                None => (((flush_at - start) as u128 * rate as u128 + 999_999) / 1_000_000) as u64,
            }
            .min(count);
            let mut block = Vec::new();
            let mut bytes = 0;
            while sequence < last {
                let due = start + offset(sequence);
                while now_us() < due {
                    std::thread::sleep(Duration::from_micros(
                        due.saturating_sub(now_us()).min(1000),
                    ));
                }
                let mut payload = Vec::with_capacity(parameters.transaction_size);
                payload.extend_from_slice(&(timestamp_utc().as_millis() as u64).to_le_bytes());
                payload.extend_from_slice(b"DLGCOH01");
                payload.extend_from_slice(&origin.to_le_bytes());
                payload.extend_from_slice(&sequence.to_le_bytes());
                payload.extend_from_slice(&(useful as u64).to_le_bytes());
                payload.extend(
                    (0..useful).map(|i| {
                        (origin.wrapping_add(sequence).wrapping_add(i as u64) % 251) as u8
                    }),
                );
                let tx = Transaction::new(payload);
                let accepted = stage_before("admitted", &tx, admission_end);
                if accepted {
                    block.push(tx);
                    bytes += parameters.transaction_size;
                    sequence += 1;
                } else if block.is_empty() {
                    flush();
                    return;
                }
                if !accepted || bytes >= config.parameters.max_block_size || sequence == last {
                    if sequence == last {
                        while now_us() < flush_at {
                            std::thread::sleep(Duration::from_micros(
                                flush_at.saturating_sub(now_us()).min(1000),
                            ));
                        }
                    }
                    for tx in &block {
                        stage("batch_ready", tx);
                    }
                    loop {
                        // The last cadence ends at the admission cutoff. Already
                        // admitted work may still enter the native queue in drain.
                        if now_us() >= deadline {
                            for tx in &block {
                                stage("not_admitted", tx);
                            }
                            flush();
                            return;
                        }
                        match sender.try_reserve() {
                            Ok(permit) => {
                                for tx in &block {
                                    stage("native_enqueued", tx);
                                }
                                let n = block.len() as u64;
                                metrics.benchmark_enqueued_transactions.inc_by(n);
                                metrics
                                    .benchmark_enqueued_transaction_bytes
                                    .inc_by(bytes as u64);
                                metrics
                                    .benchmark_enqueued_encoded_transaction_bytes
                                    .inc_by(bytes as u64 + 8 * n);
                                permit.send(block);
                                break;
                            }
                            Err(mpsc::error::TrySendError::Full(_)) => {
                                if compact {
                                    for tx in &block {
                                        stage("not_admitted", tx);
                                    }
                                    break;
                                }
                                std::thread::sleep(Duration::from_millis(1))
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => return,
                        }
                    }
                    block = Vec::new();
                    bytes = 0;
                    flush();
                    if !accepted {
                        return;
                    }
                }
            }
        }
        emit(format!(
            r#"{{"event":"arrivals_finished","elapsed_us":{}}}"#,
            now_us()
        ));
        flush();
        if crate::publication_observer::publications_enabled() {
            crate::publication_observer::flush().expect("flush own-block ledger");
        }
    }
    // Shared correctness receipt state. No native consensus/storage decisions use it.
    const MAX_ORIGIN_COUNT: u64 = 5_000_000;
    const PAGE: usize = 4096;
    #[derive(Clone)]
    struct Bits {
        count: u64,
        bytes: Vec<u8>,
    }
    impl Bits {
        fn new(count: u64) -> Self {
            assert!(count <= MAX_ORIGIN_COUNT);
            Self {
                count,
                bytes: vec![0; (count as usize + 7) / 8],
            }
        }
        fn get(&self, n: u64) -> bool {
            n < self.count && self.bytes[n as usize / 8] & (1 << (n % 8)) != 0
        }
        fn set(&mut self, n: u64) -> bool {
            assert!(n < self.count);
            let was = self.get(n);
            self.bytes[n as usize / 8] |= 1 << (n % 8);
            !was
        }
        fn ones(&self) -> u64 {
            self.bytes.iter().map(|b| b.count_ones() as u64).sum()
        }
    }
    fn process_sample(at: u64) -> String {
        let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) }, 0);
        let user = usage.ru_utime.tv_sec as u64 * 1_000_000 + usage.ru_utime.tv_usec as u64;
        let system = usage.ru_stime.tv_sec as u64 * 1_000_000 + usage.ru_stime.tv_usec as u64;
        let rss = usage.ru_maxrss as u64 * if cfg!(target_os = "macos") { 1 } else { 1024 };
        format!("{{\"elapsed_us\":{at},\"user_cpu_us\":{user},\"system_cpu_us\":{system},\"peak_rss_bytes\":{rss}}}")
    }
    fn field(hash: &mut Blake2b512, bytes: &[u8]) {
        hash.update((bytes.len() as u64).to_le_bytes());
        hash.update(bytes);
    }
    fn hash_hex(hash: &Blake2b512) -> String {
        hex::encode(hash.clone().finalize())
    }
    struct ReceiptState {
        counts: Vec<u64>,
        origin: usize,
        useful: usize,
        admitted: Bits,
        ready: Bits,
        eligible: Bits,
        seen: Bits,
        window_admitted: Bits,
        window_completed: Bits,
        materialized: Vec<Bits>,
        outputs: u64,
        batches: u64,
        payload_bytes: u64,
        output_hash: Blake2b512,
        batch_hash: Blake2b512,
        active: Option<(String, u64)>,
        window: Option<(u64, u64)>,
        requested_us: Option<u64>,
        frozen_us: Option<u64>,
        wal_pending: bool,
        checkpoints: BufWriter<File>,
        directory: std::path::PathBuf,
        process_window: Vec<String>,
    }
    impl ReceiptState {
        fn new(
            counts: Vec<u64>,
            origin: usize,
            useful: usize,
            directory: std::path::PathBuf,
        ) -> Self {
            let maximum = if std::env::var("BENCHMARK_POPULATION_PROFILE")
                .ok()
                .as_deref()
                == Some("compact-n10-n50-v1")
            {
                50
            } else {
                31
            };
            assert!(!counts.is_empty() && counts.len() <= maximum && origin < counts.len());
            assert!(counts.iter().all(|n| *n <= MAX_ORIGIN_COUNT));
            std::fs::create_dir(&directory).expect("exclusive native receipt directory");
            let checkpoints = BufWriter::new(
                File::options()
                    .write(true)
                    .create_new(true)
                    .open(directory.join("checkpoints.jsonl"))
                    .expect("native receipt checkpoints"),
            );
            let own = counts[origin];
            let materialized = counts.iter().map(|n| Bits::new(*n)).collect();
            Self {
                counts,
                origin,
                useful,
                admitted: Bits::new(own),
                ready: Bits::new(own),
                eligible: Bits::new(own),
                seen: Bits::new(own),
                window_admitted: Bits::new(own),
                window_completed: Bits::new(own),
                materialized,
                outputs: 0,
                batches: 0,
                payload_bytes: 0,
                output_hash: Blake2b512::new(),
                batch_hash: Blake2b512::new(),
                active: None,
                window: None,
                requested_us: None,
                frozen_us: None,
                wal_pending: false,
                checkpoints,
                directory,
                process_window: Vec::new(),
            }
        }
        fn in_window(&self, at: u64) -> bool {
            self.window.map(|(a, b)| a <= at && at < b).unwrap_or(false)
        }
        fn drained(&self, at: u64) -> bool {
            self.window.is_some_and(|(_, end)| at >= end)
                && self.requested_us.is_none()
                && self.active.is_none()
                && !self.wal_pending
                && self.admitted.bytes == self.eligible.bytes
        }
        fn stage(&mut self, event: &str, origin: u64, seq: u64, size: usize, at: u64) {
            if self.frozen_us.is_some()
                || origin as usize != self.origin
                || size != self.useful
                || seq >= self.counts[self.origin]
            {
                return;
            }
            if event == "admitted" {
                if self.admitted.set(seq) && self.in_window(at) {
                    self.window_admitted.set(seq);
                }
            } else if event == "batch_ready" {
                assert!(self.admitted.get(seq));
                self.ready.set(seq);
            }
        }
        fn begin(&mut self, batch: &str, bytes: u64) {
            if self.frozen_us.is_some() {
                return;
            }
            assert!(self.active.is_none());
            self.active = Some((batch.to_string(), bytes));
        }
        fn output(
            &mut self,
            raw: &[u8],
            author: u64,
            batch: &str,
            index: u64,
            identity: Option<&(u64, u64, usize, String)>,
            at: u64,
        ) {
            if self.frozen_us.is_some() {
                return;
            }
            assert_eq!(self.outputs, index);
            assert_eq!(self.active.as_ref().unwrap().0, batch);
            self.output_hash.update(b"mysticeti-native-output-v1\0");
            self.output_hash.update(index.to_le_bytes());
            self.output_hash.update(author.to_le_bytes());
            // batch is full hex(bincode(BlockReference)), never a Display digest.
            field(
                &mut self.output_hash,
                &hex::decode(batch).expect("full native block reference"),
            );
            field(&mut self.output_hash, raw);
            self.outputs += 1;
            if let Some((origin, seq, size, _)) = identity {
                if *origin != author
                    || *origin as usize >= self.counts.len()
                    || *size != self.useful
                    || *seq >= self.counts[*origin as usize]
                {
                    return;
                }
                self.materialized[*origin as usize].set(*seq);
                if *origin as usize == self.origin && self.seen.set(*seq) && self.admitted.get(*seq)
                {
                    self.eligible.set(*seq);
                    if self.in_window(at) {
                        self.window_completed.set(*seq);
                    }
                }
            }
        }
        fn end(&mut self, at: u64) {
            if self.frozen_us.is_some() {
                return;
            }
            let (batch, bytes) = self.active.take().expect("native receipt batch begin");
            self.batch_hash.update(b"mysticeti-native-batch-v1\0");
            self.batch_hash.update(self.batches.to_le_bytes());
            field(
                &mut self.batch_hash,
                &hex::decode(&batch).expect("full native block reference"),
            );
            self.batch_hash.update(bytes.to_le_bytes());
            self.batch_hash.update(self.outputs.to_le_bytes());
            field(&mut self.batch_hash, &self.output_hash.clone().finalize());
            self.batches += 1;
            self.payload_bytes += bytes;
            writeln!(self.checkpoints,"{{\"batch_count\":{},\"output_count\":{},\"payload_bytes\":{},\"output_hash\":\"{}\",\"batch_hash\":\"{}\"}}",self.batches,self.outputs,self.payload_bytes,hash_hex(&self.output_hash),hash_hex(&self.batch_hash)).expect("write native receipt checkpoint");
            if self.requested_us.is_some() {
                self.frozen_us = Some(at);
            }
        }
        fn request(&mut self, at: u64) {
            if self.requested_us.is_none() {
                self.requested_us = Some(at);
            }
            if self.active.is_none() && self.frozen_us.is_none() {
                self.frozen_us = Some(at);
            }
        }
        fn ready_for_export(&self) -> bool {
            self.active.is_none() && self.frozen_us.is_some() && !self.wal_pending
        }
        fn export(&mut self, mode: &str) {
            assert!(self.ready_for_export());
            self.checkpoints
                .flush()
                .expect("flush native receipt checkpoints");
            let mut descriptors = Vec::new();
            for (name, origin, bits) in [
                ("admitted", self.origin, &self.admitted),
                ("ready", self.origin, &self.ready),
                ("eligible", self.origin, &self.eligible),
                ("seen", self.origin, &self.seen),
                ("window_admitted", self.origin, &self.window_admitted),
                ("window_completed", self.origin, &self.window_completed),
            ]
            .into_iter()
            .chain(
                self.materialized
                    .iter()
                    .enumerate()
                    .map(|(origin, bits)| ("materialized", origin, bits)),
            ) {
                let path = format!("{name}-{origin}.bits");
                let mut file = File::options()
                    .write(true)
                    .create_new(true)
                    .open(self.directory.join(&path))
                    .expect("exclusive bitmap");
                let mut hash = Blake2b512::new();
                for chunk in bits.bytes.chunks(PAGE) {
                    file.write_all(chunk).expect("write bounded bitmap");
                    hash.update(chunk);
                }
                descriptors.push(format!("{{\"name\":\"{name}\",\"origin\":{origin},\"path\":\"{path}\",\"count\":{},\"bytes\":{},\"ones\":{},\"hash\":\"{}\"}}",bits.count,bits.bytes.len(),bits.ones(),hash_hex(&hash)));
            }
            let mut checkpoint_file = File::open(self.directory.join("checkpoints.jsonl"))
                .expect("read frozen checkpoints");
            let mut checkpoint_hash = Blake2b512::new();
            let mut checkpoint_bytes = 0u64;
            let mut buffer = [0u8; PAGE];
            loop {
                let n = checkpoint_file
                    .read(&mut buffer)
                    .expect("read checkpoint chunk");
                if n == 0 {
                    break;
                }
                checkpoint_hash.update(&buffer[..n]);
                checkpoint_bytes += n as u64;
            }
            let (a, b) = self.window.expect("native finite workload start");
            let header=format!("{{\"schema\":1,\"format\":\"mysticeti-native-receipt-v1\",\"mode\":\"{mode}\",\"origin\":{},\"counts\":{:?},\"useful_bytes\":{},\"window_start_us\":{a},\"window_end_us\":{b},\"requested_us\":{},\"frozen_us\":{},\"output_count\":{},\"batch_count\":{},\"payload_bytes\":{},\"output_hash\":\"{}\",\"batch_hash\":\"{}\",\"process_window\":[{}],\"checkpoint_bytes\":{},\"checkpoint_hash\":\"{}\",\"streams\":[{}]}}\n",self.origin,self.counts,self.useful,self.requested_us.unwrap(),self.frozen_us.unwrap(),self.outputs,self.batches,self.payload_bytes,hash_hex(&self.output_hash),hash_hex(&self.batch_hash),self.process_window.join(","),checkpoint_bytes,hash_hex(&checkpoint_hash),descriptors.join(","));
            assert!(header.len() <= 256 * 1024);
            let tmp = self.directory.join("header.tmp");
            let mut f = File::options()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .expect("receipt header");
            f.write_all(header.as_bytes())
                .expect("write receipt header");
            drop(f);
            std::fs::rename(tmp, self.directory.join("header.json"))
                .expect("publish complete native receipt");
        }
    }

    #[cfg(test)]
    mod receipt_tests {
        use super::*;
        fn state(root: &std::path::Path, name: &str) -> ReceiptState {
            let mut value = ReceiptState::new(vec![3, 3], 0, 8, root.join(name));
            value.window = Some((0, 100));
            value
        }
        fn identity(origin: u64, seq: u64) -> (u64, u64, usize, String) {
            (origin, seq, 8, format!("{origin}:{seq}"))
        }
        #[test]
        fn drain_vote_requires_closed_admission_and_complete_local_wal_output() {
            let root = tempfile::tempdir().unwrap();
            let mut r = state(root.path(), "drain");
            assert!(!r.drained(99));
            r.stage("admitted", 0, 0, 8, 99);
            assert!(!r.drained(100));
            r.wal_pending = true;
            r.begin("abcd", 48);
            r.output(b"own", 0, "abcd", 0, Some(&identity(0, 0)), 101);
            assert!(!r.drained(101));
            r.end(102);
            assert!(!r.drained(102));
            r.wal_pending = false;
            assert!(r.drained(103));
            r.request(104);
            assert!(!r.drained(104));
        }
        #[test]
        fn compact_high_rate_flushes_the_final_admitted_batch() {
            run_compact_drain(false);
        }
        #[test]
        fn benchmark_publication_preserves_compact_receipt_and_drain() {
            run_compact_drain(true);
        }
        fn run_compact_drain(publications: bool) {
            use crate::publication_observer as observer;
            // Isolate the process-global journal and settings from other tests.
            let Ok(root) = std::env::var("MYSTICETI_TEST_DRAIN_ROOT") else {
                let dir = tempfile::tempdir().unwrap();
                let root = dir.path();
                File::create(root.join("start")).unwrap();
                let mut command = std::process::Command::new(std::env::current_exe().unwrap());
                if publications {
                    let folder = root.join("publication");
                    std::fs::create_dir(&folder).unwrap();
                    std::fs::write(
                        folder.join("schedule.txt"),
                        "publication-v3 1000 100000 0 1 1 0 31\n0\n",
                    ).unwrap();
                    command.arg("benchmark_publication_preserves_compact_receipt_and_drain")
                        .env_remove("DELUGI_LOCAL_OMISSION_DIR")
                        .env("DELUGI_BENCH_PUBLICATION_DIR", folder);
                } else {
                    command.arg("compact_high_rate_flushes_the_final_admitted_batch");
                }
                let status = command
                    .env("MYSTICETI_TEST_DRAIN_ROOT", root)
                    .env("BENCHMARK_COHORT_PATH", root.join("journal"))
                    .env("BENCHMARK_COHORT_START", root.join("start"))
                    .env("BENCHMARK_COHORT_OBSERVER", "compact")
                    .env("BENCHMARK_RECEIPT_DIR", root.join("observer"))
                    .env("BENCHMARK_RECEIPT_ORIGIN", "0")
                    .env("BENCHMARK_RECEIPT_USEFUL_BYTES", "25")
                    .env("BENCHMARK_RECEIPT_COUNTS", vec!["2000"; 31].join(","))
                    .env("BENCHMARK_RECEIPT_REQUEST", root.join("request"))
                    .env("BENCHMARK_DRAIN_DIR", root.join("observer"))
                    .env("BENCHMARK_POPULATION_PROFILE", "compact-n10-n50-v1")
                    .env("BENCHMARK_GLOBAL_RATE", "500000")
                    .env("BENCHMARK_MEMBER_COUNT", "31")
                    .env(
                        "BENCHMARK_HONEST_ORIGINS",
                        (0..31).map(|i| i.to_string()).collect::<Vec<_>>().join(","),
                    )
                    .env("BENCHMARK_INGRESS_US", "124000")
                    .env("BENCHMARK_WARMUP_US", "0")
                    .env("BENCHMARK_DURATION_US", "124000")
                    .env("BENCHMARK_DRAIN_US", "5000000")
                    .status()
                    .unwrap();
                assert!(status.success());
                assert!(root.join("observer/header.json").is_file());
                if publications {
                    let ledger = std::fs::read_to_string(root.join("publication/replica-0.csv")).unwrap();
                    assert_eq!(ledger.lines().count(), 2);
                    assert!(ledger.contains("1010,0,30,OWN_BLOCK,100,1,test,1,0,1"));
                }
                return;
            };
            let root = std::path::Path::new(&root);
            if publications {
                observer::init_benchmark(0, 31, false).unwrap();
                observer::validate_window(0, 124_000).unwrap();
                assert!(observer::benchmark_enabled() && !crate::local_publications());
            }
            let (sender, mut receiver) = mpsc::channel(1);
            let (metrics, _reporter) = Metrics::new(&prometheus::Registry::new(), None);
            let client = ClientParameters {
                load: 16_130,
                transaction_size: 65,
                ..Default::default()
            };
            let mut node = NodePublicConfig::new_for_tests(31);
            node.parameters.max_block_size = 1 << 20;
            run(sender, 0, client, node, metrics);
            if publications {
                // Replay one synthetic event against the actual armed cohort epoch.
                let start = journal().unwrap().shared.lock().unwrap()
                    .receipt.as_ref().unwrap().window.unwrap().0;
                assert!(matches!(
                    observer::publication(start + 1010, 30, "OWN_BLOCK", "test", 100, 1),
                    observer::Action::Drop
                ));
            }
            let tail = receiver
                .try_recv()
                .expect("admitted tail entered native queue");
            assert!(!tail.is_empty());
            assert!(!root.join("observer/drain.ready").exists());
            begin_commit();
            batch("abcd", tail.len() * 65);
            for (index, tx) in tail.iter().enumerate() {
                materialized(tx, 0, "abcd", index as u64);
            }
            batch_end();
            commit_written();
            let wait = |path: &str| {
                let start = Instant::now();
                while !root.join(path).is_file() {
                    assert!(start.elapsed() < Duration::from_secs(3), "missing {path}");
                    std::thread::sleep(Duration::from_millis(5));
                }
            };
            wait("observer/drain.ready");
            assert!(!root.join("observer/header.json").exists());
            File::create(root.join("observer/drain.release")).unwrap();
            File::create(root.join("request")).unwrap();
            wait("observer/header.json");
        }
        #[test]
        fn full_and_compact_preserve_raw_prefix_preplay_and_independent_readiness() {
            let root = tempfile::tempdir().unwrap();
            let mut signatures = Vec::new();
            for mode in ["full", "compact"] {
                let mut r = state(root.path(), mode);
                r.begin("abcd0001", 48);
                r.output(b"preplay", 0, "abcd0001", 0, Some(&identity(0, 0)), 1);
                r.stage("admitted", 0, 0, 8, 2);
                r.output(b"same", 0, "abcd0001", 1, Some(&identity(0, 0)), 3);
                r.stage("admitted", 0, 1, 8, 4);
                r.output(b"before-ready", 0, "abcd0001", 2, Some(&identity(0, 1)), 5);
                assert!(r.eligible.get(1));
                assert!(!r.ready.get(1));
                r.stage("batch_ready", 0, 1, 8, 6);
                r.output(b"unknown", 0, "abcd0001", 3, None, 7);
                r.output(b"foreign", 1, "abcd0001", 4, Some(&identity(0, 2)), 8);
                assert!(!r.materialized[0].get(2));
                assert!(!r.eligible.get(0));
                r.end(9);
                r.begin("abcd0002", 0);
                r.end(10); // Empty native batch remains in receipt.
                r.request(11);
                r.export(mode);
                signatures.push((
                    r.outputs,
                    r.batches,
                    r.eligible.bytes.clone(),
                    hash_hex(&r.output_hash),
                    hash_hex(&r.batch_hash),
                    std::fs::read(r.directory.join("checkpoints.jsonl")).unwrap(),
                ));
            }
            assert_eq!(signatures[0], signatures[1]);
            assert_eq!(signatures[0].0, 5);
            assert_eq!(signatures[0].1, 2);
        }
        #[test]
        fn frozen_receipt_waits_for_wal_append_without_moving_cutoff() {
            let root = tempfile::tempdir().unwrap();
            let mut r = state(root.path(), "wal");
            r.wal_pending = true;
            r.begin("aabb0001", 5);
            r.request(5);
            r.end(7);
            assert!(!r.ready_for_export());
            r.request(8);
            assert!(!r.ready_for_export());
            r.wal_pending = false;
            assert!(r.ready_for_export());
            assert_eq!(r.frozen_us, Some(7));
        }
        #[test]
        fn complete_block_freeze_cannot_drop_unknown_tail_or_empty_batch() {
            let root = tempfile::tempdir().unwrap();
            let mut r = state(root.path(), "freeze");
            r.begin("aabb0001", 5);
            r.request(5);
            assert!(r.frozen_us.is_none());
            r.output(b"unknown", 1, "aabb0001", 0, None, 6);
            r.end(7);
            assert_eq!(r.frozen_us, Some(7));
            assert_eq!(r.outputs, 1);
            let hash = hash_hex(&r.output_hash);
            r.begin("aabb0002", 1);
            r.output(b"later-native-work", 0, "aabb0002", 1, None, 8);
            r.end(9);
            assert_eq!(hash, hash_hex(&r.output_hash));
            assert_eq!(r.batches, 1);
        }
        #[test]
        fn full_block_references_distinguish_display_prefix_collisions() {
            let root = tempfile::tempdir().unwrap();
            let mut a = state(root.path(), "a");
            let mut b = state(root.path(), "b");
            a.begin("112233440001", 0);
            a.end(1);
            b.begin("112233440002", 0);
            b.end(1);
            assert_ne!(hash_hex(&a.batch_hash), hash_hex(&b.batch_hash));
            assert_eq!(hash_hex(&a.output_hash), hash_hex(&b.output_hash));
        }
    }
}
