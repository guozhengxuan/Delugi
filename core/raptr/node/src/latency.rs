//! Lossless, bounded Raptr latency observations. Only the consumer touches
//! disk during the run. Freeze precedes final metadata and receipt binding.
use crate::config;
use anyhow::{anyhow, ensure, Result};
use delugi_raptr_core::{
    latency::{self, Event, EventKind, Recorder, Snapshot, VoteKind},
    BatchKey, SectionKind,
};
use serde_json::{json, Value};
use shared_crypto::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{BufWriter, Read, Seek, Write},
    path::Path,
    sync::{mpsc::Receiver, Arc},
    thread::{self, JoinHandle},
};

pub(crate) const HEADER_END: &[u8] = b",\"events\":[\n";
pub(crate) const LINE_LIMIT: usize = 64 * 1024 * 1024;

fn section(kind: SectionKind) -> Value {
    match kind {
        SectionKind::Proofs => json!({"kind":"proofs"}),
        SectionKind::SubBlock(index) => json!({"kind":"sub_block","index":index}),
    }
}

fn batch_value(batch: &BatchKey) -> Value {
    json!({"epoch":batch.epoch,"author":config::hex(&batch.author),
          "nonce":batch.nonce,"id":batch.id,"digest":config::hex(&batch.digest)})
}

fn event_value(event: Event) -> Value {
    let name = match &event.kind {
        EventKind::BatchBroadcast { .. } => "batch_broadcast",
        EventKind::BatchReceived { .. } => "batch_received",
        EventKind::BatchQueued { .. } => "batch_queued",
        EventKind::ProofQueued { .. } => "proof_queued",
        EventKind::ProposalPullStarted { .. } => "proposal_pull_started",
        EventKind::RestrictedBroadcast { .. } => "restricted_broadcast",
        EventKind::ProposalPayloadSelected { .. } => "proposal_payload_selected",
        EventKind::ProposalEmitted { .. } => "proposal_emitted",
        EventKind::Vote { kind, .. } => match kind {
            VoteKind::QcSent => "qc_vote_sent",
            VoteKind::QcReceived => "qc_vote_received",
            VoteKind::CcSent => "cc_vote_sent",
            VoteKind::CcReceived => "cc_vote_received",
        },
        EventKind::BatchStored { .. } => "batch_stored",
        EventKind::AvailabilityQuorum { .. } => "availability_quorum",
        EventKind::ProposalValidated { .. } => "proposal_validated",
        EventKind::Committed { .. } => "committed",
        EventKind::PayloadReady { .. } => "payload_ready",
        EventKind::PrefixReleased { .. } => "prefix_released",
    };
    let mut value = match event.kind {
        EventKind::BatchStored { batch }
        | EventKind::AvailabilityQuorum { batch }
        | EventKind::BatchBroadcast { batch }
        | EventKind::BatchReceived { batch }
        | EventKind::ProofQueued { batch } => json!({"batch":batch_value(&batch)}),
        EventKind::BatchQueued {
            batch,
            creation_wall_us,
            observer_wall_us,
        } => {
            json!({"batch":batch_value(&batch),"creation_wall_us":creation_wall_us,"observer_wall_us":observer_wall_us})
        }
        EventKind::ProposalPullStarted {
            round,
            minimum_batch_age_us,
            excluded_authors,
        } => {
            json!({"round":round,"minimum_batch_age_us":minimum_batch_age_us,"excluded_authors":excluded_authors})
        }
        EventKind::RestrictedBroadcast {
            round,
            batch,
            recipients,
        } => json!({"round":round,"batch":batch_value(&batch),"recipients":recipients}),
        EventKind::ProposalPayloadSelected {
            round,
            proof_count,
            batches,
            subblock_sizes,
        } => {
            let mut selected = json!({"round":round,"proof_count":proof_count,"batches":batches.iter().map(batch_value).collect::<Vec<_>>()});
            if let Some(sizes) = subblock_sizes {
                selected["subblock_sizes"] = json!(sizes);
            }
            selected
        }
        EventKind::Vote {
            round,
            digest,
            prefix,
            peer,
            ..
        } => json!({"round":round,"digest":config::hex(&digest),"prefix":prefix,"peer":peer}),
        EventKind::ProposalEmitted { round, digest }
        | EventKind::ProposalValidated { round, digest } => {
            json!({"round":round,"digest":config::hex(&digest)})
        }
        EventKind::Committed {
            round,
            digest,
            include_proofs,
            from_prefix,
            to_prefix,
        } => {
            json!({"round":round,"digest":config::hex(&digest),"include_proofs":include_proofs,"from_prefix":from_prefix,"to_prefix":to_prefix})
        }
        EventKind::PayloadReady {
            round,
            digest,
            section: kind,
        }
        | EventKind::PrefixReleased {
            round,
            digest,
            section: kind,
        } => json!({"round":round,"digest":config::hex(&digest),"section":section(kind)}),
    };
    value["at_us"] = event.at_us.into();
    value["event"] = name.into();
    value
}

pub(crate) struct Spool {
    file: BufWriter<File>,
    digest: Sha256,
    bytes: u64,
    count: u64,
}

impl Spool {
    fn collect(file: File, rx: Receiver<Vec<Event>>) -> Result<Self> {
        let mut spool = Self {
            file: BufWriter::with_capacity(256 * 1024, file),
            digest: Sha256::new(),
            bytes: 0,
            count: 0,
        };
        for batch in rx {
            spool.append(batch)?;
        }
        Ok(spool)
    }

    fn append(&mut self, batch: Vec<Event>) -> Result<()> {
        let mut line = Vec::new();
        for event in batch {
            line.clear();
            if self.count != 0 {
                line.extend_from_slice(b",\n");
            }
            serde_json::to_writer(&mut line, &event_value(event))?;
            ensure!(line.len() + 2 <= LINE_LIMIT, "oversized latency event");
            self.bytes += line.len() as u64;
            ensure!(
                self.bytes <= crate::verify::JOURNAL_LIMIT,
                "oversized latency archive"
            );
            self.file.write_all(&line)?;
            self.digest.update(&line);
            self.count += 1;
        }
        Ok(())
    }

    fn export(mut self, directory: &Path, snapshot: Snapshot, mut metadata: Value) -> Result<()> {
        self.append(snapshot.tail)?;
        ensure!(
            self.count == snapshot.event_count,
            "latency writer lost events"
        );
        let mut data = self.file.into_inner().map_err(|e| e.into_error())?;
        data.sync_data()?;
        data.rewind()?;
        metadata["schema"] = json!("raptr-latency-trace-v1");
        metadata["clock"] = json!("CLOCK_MONOTONIC");
        metadata["dropped"] = json!(0);
        metadata["max_events"] = json!(snapshot.max_events);
        metadata["event_count"] = json!(self.count);
        metadata["spool"] = json!({"backpressure_count": snapshot.backpressure_count,
            "backpressure_us": snapshot.backpressure_us, "bytes": self.bytes});
        let mut header = serde_json::to_vec(&metadata)?;
        ensure!(header.pop() == Some(b'}'), "invalid latency metadata");
        header.extend_from_slice(HEADER_END);
        let trailer: &[u8] = if self.count == 0 { b"]}\n" } else { b"\n]}\n" };
        ensure!(
            header.len() <= LINE_LIMIT
                && self.bytes + (header.len() + trailer.len()) as u64
                    <= crate::verify::JOURNAL_LIMIT,
            "oversized latency document"
        );
        let mut output = File::create_new(directory.join("latency-trace.json"))?;
        output.write_all(&header)?;
        let mut digest = Sha256::new();
        let mut bytes = 0;
        let mut buffer = [0u8; 65536];
        loop {
            let n = data.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            bytes += n as u64;
            digest.update(&buffer[..n]);
            output.write_all(&buffer[..n])?;
        }
        ensure!(
            bytes == self.bytes && digest.finalize() == self.digest.finalize(),
            "latency spill checksum mismatch"
        );
        output.write_all(trailer)?;
        output.sync_data()?;
        Ok(())
    }
}

pub(crate) struct Writer(JoinHandle<Result<Spool>>);

pub(crate) fn install(directory: &Path, max_events: usize) -> Result<(Arc<Recorder>, Writer)> {
    // The result directory is newly owned. Unlink the scratch file immediately
    // so failed attempts and interrupted processes never leave a second trace.
    let path = directory.join("latency.spool");
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(&path)?;
    fs::remove_file(path)?;
    let (recorder, rx) = latency::install(max_events, || {
        shared_runtime::monotonic_us().expect("host monotonic clock")
    })
    .map_err(anyhow::Error::msg)?;
    let task = thread::Builder::new()
        .name("raptr-trace".into())
        .spawn(move || Spool::collect(file, rx))?;
    Ok((recorder, Writer(task)))
}

impl Writer {
    pub(crate) fn export(
        self,
        directory: &Path,
        snapshot: Result<Snapshot, &'static str>,
        metadata: Value,
    ) -> Result<()> {
        let spool = self
            .0
            .join()
            .map_err(|_| anyhow!("latency writer panicked"))??;
        spool.export(directory, snapshot.map_err(anyhow::Error::msg)?, metadata)
    }
}

/// Hash the exact bytes parsed. The serialized shape stays a single JSON value
/// for old tools, but each new event is independently framed and bounded.
pub(crate) fn verify(
    file: File,
    size: u64,
    legacy_limit: u64,
    max_events: usize,
) -> Result<(Value, String, u64)> {
    use std::io::{BufRead, BufReader};
    ensure!(
        size <= crate::verify::JOURNAL_LIMIT,
        "oversized latency trace"
    );
    let mut input = BufReader::new(file.take(size + 1));
    let mut line = Vec::new();
    let mut hash = Sha256::new();
    let mut bytes = 0;
    let mut read_line = |buffer: &mut Vec<u8>| -> Result<()> {
        buffer.clear();
        let n = input
            .by_ref()
            .take(LINE_LIMIT as u64 + 1)
            .read_until(b'\n', buffer)?;
        bytes += n as u64;
        hash.update(&*buffer);
        Ok(())
    };
    read_line(&mut line)?;
    let trace = if line.ends_with(HEADER_END) {
        ensure!(line.len() <= LINE_LIMIT, "oversized latency metadata");
        line.truncate(line.len() - HEADER_END.len());
        line.push(b'}');
        let metadata: Value = serde_json::from_slice(&line)?;
        let count = metadata["event_count"]
            .as_u64()
            .ok_or_else(|| anyhow!("missing latency event count"))?;
        ensure!(
            count <= size && metadata.get("events").is_none(),
            "invalid latency trace metadata"
        );
        let mut spool_bytes = 0;
        for i in 0..count {
            read_line(&mut line)?;
            spool_bytes += line.len() as u64;
            let end: &[u8] = if i + 1 == count { b"\n" } else { b",\n" };
            ensure!(
                line.len() <= LINE_LIMIT && line.ends_with(end),
                "invalid latency event framing"
            );
            let event: Value = serde_json::from_slice(&line[..line.len() - end.len()])?;
            ensure!(
                event["at_us"].is_u64() && event["event"].is_string(),
                "malformed latency event"
            );
        }
        if let Some(stats) = metadata.get("spool") {
            ensure!(
                stats["bytes"].as_u64() == Some(spool_bytes.saturating_sub(1))
                    && stats["backpressure_count"].is_u64()
                    && stats["backpressure_us"].is_u64(),
                "invalid latency spool statistics"
            );
        }
        read_line(&mut line)?;
        ensure!(line == b"]}\n", "invalid latency event count or trailer");
        read_line(&mut line)?;
        ensure!(line.is_empty(), "trailing latency evidence");
        metadata
    } else {
        // Archived single-line v1 documents retain the original manifest and
        // hard event limits. No unframed file may assert a larger population.
        ensure!(size <= legacy_limit, "oversized legacy latency trace");
        let first = line.len();
        input.read_to_end(&mut line)?;
        hash.update(&line[first..]);
        bytes = line.len() as u64;
        let mut metadata: Value = serde_json::from_slice(&line)?;
        ensure!(
            metadata.get("event_count").is_none()
                && metadata["events"]
                    .as_array()
                    .is_some_and(|rows| rows.len() <= max_events),
            "invalid legacy latency trace"
        );
        metadata["events"].take();
        metadata
    };
    ensure!(
        bytes == size
            && trace["dropped"].as_u64() == Some(0)
            && trace["max_events"].as_u64() == Some(max_events as u64),
        "incomplete or mismatched latency trace"
    );
    Ok((trace, config::hex(&hash.finalize()), bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publication_trace_carries_exact_subblock_sizes_only_when_requested() {
        let selected = |subblock_sizes| {
            event_value(Event {
                at_us: 10,
                kind: EventKind::ProposalPayloadSelected {
                    round: 1,
                    proof_count: 0,
                    batches: vec![],
                    subblock_sizes,
                },
            })
        };
        let old = selected(None);
        assert!(old.get("subblock_sizes").is_none());
        let mut observed = selected(Some(vec![0; 8]));
        assert_eq!(
            observed.as_object_mut().unwrap().remove("subblock_sizes"),
            Some(json!(vec![0; 8]))
        );
        assert_eq!(old, observed);
    }

    fn event(round: i64) -> Event {
        Event {
            at_us: (10 - round) as u64,
            kind: EventKind::Vote {
                kind: VoteKind::QcSent,
                round,
                digest: [7; 32],
                prefix: 2,
                peer: 3,
            },
        }
    }

    fn snapshot(tail: Vec<Event>, event_count: u64) -> Snapshot {
        Snapshot {
            tail,
            event_count,
            max_events: 1,
            backpressure_count: 1,
            backpressure_us: 3,
        }
    }

    fn scratch() -> Result<std::path::PathBuf> {
        let path = std::env::temp_dir().join(format!(
            "raptr-trace-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        fs::create_dir(&path)?;
        Ok(path)
    }

    fn spool(dir: &Path, events: Vec<Event>) -> Result<Spool> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(dir.join("data"))?;
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(events).unwrap();
        drop(tx);
        Spool::collect(file, rx)
    }

    #[test]
    fn streamed_json_preserves_order_metadata_and_signed_bytes() -> Result<()> {
        let dir = scratch()?;
        let path = dir.join("latency-trace.json");
        let metadata = json!({"run_id":"example","role_timing":{"votes":3},"replica":0});
        spool(&dir, vec![event(1), event(2)])?.export(
            &dir,
            snapshot(vec![event(3)], 3),
            metadata,
        )?;
        let raw = fs::read(&path)?;
        let document: Value = serde_json::from_slice(&raw)?;
        assert_eq!(document["event_count"], 3);
        assert_eq!(document["events"][0]["at_us"], 9);
        assert_eq!(document["events"][2]["at_us"], 7);
        assert_eq!(document["events"][2]["event"], "qc_vote_sent");
        assert_eq!(document["events"][2]["digest"], "07".repeat(32));
        let size = raw.len() as u64;
        let (header, hash, bytes) = verify(File::open(&path)?, size, 10, 1)?;
        assert_eq!(bytes, size);
        assert_eq!(hash, config::hex(&Sha256::digest(&raw)));
        assert_eq!(header["role_timing"]["votes"], 3);
        assert!(header.get("events").is_none());
        assert!(verify(File::open(&path)?, size, 10, 2).is_err());
        assert!(verify(File::open(&path)?, size - 1, 10, 1).is_err());
        let text = String::from_utf8(raw)?;
        for bad in [
            text.replace("\"event_count\":3", "\"event_count\":2"),
            text.replace("\"dropped\":0", "\"dropped\":1"),
            text.replace("\"bytes\":", "\"bytes\":1"),
            text.trim_end().to_string(),
            format!("{text}x"),
        ] {
            fs::write(&path, &bad)?;
            assert!(verify(File::open(&path)?, bad.len() as u64, 10, 1).is_err());
        }
        fs::remove_dir_all(&dir)?;
        Ok(())
    }

    #[test]
    fn empty_trace_and_legacy_documents_retain_their_envelopes() -> Result<()> {
        let dir = scratch()?;
        let path = dir.join("latency-trace.json");
        spool(&dir, vec![])?.export(&dir, snapshot(vec![], 0), json!({}))?;
        let (trace, _, _) = verify(File::open(&path)?, fs::metadata(&path)?.len(), 0, 1)?;
        assert_eq!(trace["event_count"], 0);
        for n in 1..=2 {
            let legacy = json!({"max_events":1,"dropped":0,"events":vec![event_value(event(1));n]});
            let data = serde_json::to_vec(&legacy)?;
            fs::write(&path, &data)?;
            assert_eq!(
                verify(File::open(&path)?, data.len() as u64, 4096, 1).is_ok(),
                n == 1
            );
        }
        fs::remove_dir_all(&dir)?;
        Ok(())
    }

    #[test]
    fn corrupt_spill_and_writer_failure_cannot_be_sealed() -> Result<()> {
        let dir = scratch()?;
        let mut data = spool(&dir, vec![event(1)])?;
        data.file.flush()?;
        fs::write(dir.join("data"), b"corruption")?;
        assert!(data.export(&dir, snapshot(vec![], 1), json!({})).is_err());
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(vec![event(1)]).unwrap();
        drop(tx);
        let spool = Spool::collect(File::open(dir.join("data"))?, rx)?;
        assert!(spool.export(&dir, snapshot(vec![], 1), json!({})).is_err());
        fs::remove_dir_all(&dir)?;
        Ok(())
    }
}
