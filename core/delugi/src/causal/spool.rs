//! Lossless configured trace. Pages and their variable-width event offsets
//! live in anonymous temporary files. Only the writer touches disk during load.
use super::Event;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Instant;

const PAGE: usize = 1024;
const MAX_BUFFERED: usize = 8 * PAGE;
const INDEX_ENTRY: u64 = 8 + 8 + 8 + 32; // first event, data offset, length, SHA-256
const MAX_PAGE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_ARCHIVE_BYTES: u64 = 8 * 1024 * 1024 * 1024; // index + data per replica

fn checksum(page: u64, offset: usize, data: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(page.to_le_bytes());
    hash.update((offset as u64).to_le_bytes());
    hash.update(data);
    hash.finalize().into()
}

fn invalid(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

struct Archive {
    data: File,
    index: File,
    count: usize,
    bytes: u64,
    pages: u64,
}

impl Archive {
    fn write(
        data: File,
        index: File,
        batches: Receiver<Vec<Event>>,
        tail: Arc<Mutex<Vec<Event>>>,
        cap: u64,
    ) -> io::Result<Self> {
        let mut data = BufWriter::new(data);
        let mut index = BufWriter::new(index);
        let (mut bytes, mut pages, mut count) = (0u64, 0u64, 0usize);
        let mut encoded = Vec::new();
        let mut one = Vec::new();
        // Closing the channel publishes the partial page without ever
        // waiting for a queue slot or sync_data in the quiesce RPC.
        let tail = std::iter::once_with(|| std::mem::take(&mut *tail.lock().unwrap()));
        for batch in batches.into_iter().chain(tail) {
            let mut flush = |body: &mut Vec<u8>, n: usize| -> io::Result<()> {
                if n == 0 {
                    return Ok(());
                }
                body.push(b']');
                let len = body.len() as u64;
                if bytes + len + (pages + 1) * INDEX_ENTRY > cap {
                    return Err(invalid("causal trace exceeded hard archive byte limit"));
                }
                data.write_all(body)?;
                index.write_all(&(count as u64).to_le_bytes())?;
                index.write_all(&bytes.to_le_bytes())?;
                index.write_all(&len.to_le_bytes())?;
                index.write_all(&checksum(pages, count, body))?;
                bytes += len;
                pages += 1;
                count += n;
                body.clear();
                Ok(())
            };
            let mut n = 0;
            for event in batch {
                one.clear();
                serde_json::to_writer(&mut one, &event)?;
                if one.len() + 2 > MAX_PAGE_BYTES as usize {
                    return Err(invalid("one trace event exceeds byte limit"));
                }
                if encoded.len() + one.len() + 2 > MAX_PAGE_BYTES as usize {
                    flush(&mut encoded, n)?;
                    n = 0;
                }
                encoded.push(if n == 0 { b'[' } else { b',' });
                encoded.extend_from_slice(&one);
                n += 1;
            }
            flush(&mut encoded, n)?;
        }
        let data = data.into_inner().map_err(|e| e.into_error())?;
        let index = index.into_inner().map_err(|e| e.into_error())?;
        data.sync_data()?;
        index.sync_data()?;
        Ok(Self {
            data,
            index,
            count,
            bytes,
            pages,
        })
    }

    fn entry(&mut self, page: u64) -> io::Result<(usize, u64, u64, [u8; 32])> {
        self.index.seek(SeekFrom::Start(page * INDEX_ENTRY))?;
        let mut entry = [0u8; INDEX_ENTRY as usize];
        self.index.read_exact(&mut entry)?;
        let first = u64::from_le_bytes(entry[..8].try_into().unwrap()) as usize;
        let pos = u64::from_le_bytes(entry[8..16].try_into().unwrap());
        let len = u64::from_le_bytes(entry[16..24].try_into().unwrap());
        if first >= self.count
            || len == 0
            || len > MAX_PAGE_BYTES
            || pos > self.bytes
            || len > self.bytes - pos
        {
            return Err(invalid("invalid trace page index"));
        }
        Ok((first, pos, len, entry[24..].try_into().unwrap()))
    }

    fn read(&mut self, offset: usize, end: usize) -> io::Result<Vec<Value>> {
        let mut result = Vec::with_capacity(end - offset);
        if offset == end {
            return Ok(result);
        }
        let (mut page, mut hi) = (0, self.pages);
        while page + 1 < hi {
            let mid = (page + hi) / 2;
            if self.entry(mid)?.0 <= offset {
                page = mid;
            } else {
                hi = mid;
            }
        }
        let mut cursor = offset;
        let mut bytes = 0u64;
        while cursor < end {
            let (first, pos, len, digest) = self.entry(page)?;
            if bytes + len > MAX_PAGE_BYTES {
                break;
            }
            self.data.seek(SeekFrom::Start(pos))?;
            let mut raw = vec![0; len as usize];
            self.data.read_exact(&mut raw)?;
            if checksum(page, first, &raw) != digest {
                return Err(invalid("trace page checksum mismatch"));
            }
            let events: Vec<Value> = serde_json::from_slice(&raw)?;
            let next = if page + 1 < self.pages {
                self.entry(page + 1)?.0
            } else {
                self.count
            };
            if first > cursor
                || cursor >= next
                || first + events.len() != next
                || (!result.is_empty() && first != cursor)
            {
                return Err(invalid("wrong trace page length"));
            }
            let take = (next - cursor).min(end - cursor);
            result.extend(events.into_iter().skip(cursor - first).take(take));
            cursor += take;
            page += 1;
            bytes += len;
        }
        Ok(result)
    }
}

struct Writer {
    tx: Option<SyncSender<Vec<Event>>>,
    tail: Arc<Mutex<Vec<Event>>>,
    task: JoinHandle<io::Result<Archive>>,
}

pub(super) struct Spool {
    width: usize,
    pending: Vec<Event>,
    writer: Option<Writer>,
    archive: Option<Result<Archive, String>>,
    count: usize,
    waits: u64,
    wait_us: u64,
}

impl Spool {
    pub(super) fn new(max_events: usize, directory: Option<&Path>) -> Result<Self, String> {
        let open = || {
            match directory {
                Some(dir) => tempfile::tempfile_in(dir),
                None => tempfile::tempfile(),
            }
            .map_err(|e| format!("cannot create private causal trace spool: {e}"))
        };
        Self::start(max_events, open()?, open()?, MAX_ARCHIVE_BYTES)
    }

    fn start(max_events: usize, data: File, index: File, cap: u64) -> Result<Self, String> {
        let budget = max_events.min(MAX_BUFFERED);
        let width = (budget / 4).clamp(1, PAGE);
        let (tx, rx) = mpsc::sync_channel((budget / width).saturating_sub(2));
        let tail = Arc::new(Mutex::new(Vec::new()));
        let writer_tail = tail.clone();
        let task = thread::Builder::new()
            .name("delugi-trace".into())
            .spawn(move || Archive::write(data, index, rx, writer_tail, cap))
            .map_err(|e| format!("cannot start causal trace writer: {e}"))?;
        Ok(Self {
            width,
            pending: Vec::with_capacity(width),
            writer: Some(Writer {
                tx: Some(tx),
                tail,
                task,
            }),
            archive: None,
            count: 0,
            waits: 0,
            wait_us: 0,
        })
    }

    // Called with exclusive producer ownership, outside Trace's state lock.
    pub(super) fn push(&mut self, event: Event) -> bool {
        let Some(tx) = self.writer.as_ref().and_then(|w| w.tx.as_ref()) else {
            return false;
        };
        self.pending.push(event);
        if self.pending.len() == self.width {
            let batch = std::mem::replace(&mut self.pending, Vec::with_capacity(self.width));
            let sent = match tx.try_send(batch) {
                Ok(()) => true,
                Err(TrySendError::Disconnected(_)) => false,
                Err(TrySendError::Full(batch)) => {
                    let start = Instant::now();
                    let sent = tx.send(batch).is_ok();
                    self.waits += 1;
                    self.wait_us += start.elapsed().as_micros() as u64;
                    sent
                }
            };
            if !sent {
                self.finish();
                return false;
            }
        }
        self.count += 1;
        true
    }

    pub(super) fn seal(&mut self) {
        if let Some(writer) = &mut self.writer {
            if writer.tx.is_some() {
                *writer.tail.lock().unwrap() = std::mem::take(&mut self.pending);
                writer.tx.take();
            }
        }
    }

    pub(super) fn finishing(&self) -> bool {
        self.writer
            .as_ref()
            .is_some_and(|w| w.tx.is_none() && !w.task.is_finished())
    }

    pub(super) fn len(&self) -> usize {
        // A failed archive cannot be authenticated, so none of its pages
        // count as retained, even if earlier batches reached the writer.
        if matches!(self.archive, Some(Err(_))) {
            0
        } else {
            self.count
        }
    }

    fn finish(&mut self) {
        self.seal();
        let Some(writer) = self.writer.take() else {
            return;
        };
        self.archive = Some(match writer.task.join() {
            Ok(Ok(a)) if a.count == self.count => Ok(a),
            Ok(Ok(_)) => Err("incomplete causal trace spool".into()),
            Ok(Err(e)) => Err(format!("causal trace spool write failed: {e}")),
            Err(_) => Err("causal trace writer panicked".into()),
        });
    }

    pub(super) fn read(&mut self, offset: usize, end: usize) -> Result<Vec<Value>, String> {
        self.finish();
        let archive = self
            .archive
            .as_mut()
            .unwrap()
            .as_mut()
            .map_err(|e| e.clone())?;
        archive
            .read(offset, end)
            .map_err(|e| format!("causal trace spool read failed: {e}"))
    }

    pub(super) fn stats(&self) -> Value {
        serde_json::json!({
            "page_events": self.width, "backpressure_count":self.waits,
            "backpressure_us":self.wait_us,
            "bytes": self.archive.as_ref().and_then(|a| a.as_ref().ok()).map(|a| a.bytes)
        })
    }
}

impl Drop for Spool {
    fn drop(&mut self) {
        self.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variable_pages_return_short_control_replies_and_resume_exactly() {
        let mut s = Spool::new(8192, None).unwrap();
        for i in 0..4 {
            let mut e = event();
            e.round = i;
            e.detail = Value::String("x".repeat(3 * 1024 * 1024));
            assert!(s.push(e));
        }
        s.seal();
        let first = s.read(0, 4).unwrap();
        assert_eq!(first.len(), 2);
        assert!(serde_json::to_vec(&first).unwrap().len() <= MAX_PAGE_BYTES as usize);
        let rest = s.read(first.len(), 4).unwrap();
        assert_eq!(rest.len(), 2);
        assert_eq!(rest[0]["round"], 2);
        assert_eq!(rest[1]["round"], 3);
    }

    #[test]
    fn hard_limit_fails_closed_and_does_not_count_unreadable_pages() {
        let mut s = Spool::start(
            1,
            tempfile::tempfile().unwrap(),
            tempfile::tempfile().unwrap(),
            1,
        )
        .unwrap();
        assert!(s.push(event()));
        assert!(!s.push(event()));
        assert_eq!(s.len(), 0);
        assert!(s
            .read(0, 0)
            .unwrap_err()
            .contains("hard archive byte limit"));
    }

    fn event() -> Event {
        Event {
            at_us: 42,
            event: "classified",
            round: 3,
            start_us: None,
            detail: Value::Null,
        }
    }

    #[test]
    fn read_detects_corrupt_spool_and_truncated_index() {
        let mut s = Spool::new(2, None).unwrap();
        assert!(s.push(event()));
        s.finish();
        let archive = s.archive.as_mut().unwrap().as_mut().unwrap();
        archive.data.seek(SeekFrom::Start(0)).unwrap();
        archive.data.write_all(b"!").unwrap();
        assert!(s.read(0, 1).unwrap_err().contains("checksum mismatch"));
        s.archive
            .as_mut()
            .unwrap()
            .as_mut()
            .unwrap()
            .index
            .set_len(0)
            .unwrap();
        assert!(s.read(0, 1).unwrap_err().contains("read failed"));
    }

    #[test]
    fn reordered_pages_do_not_replay_as_complete_evidence() {
        let mut s = Spool::new(1, None).unwrap();
        assert!(s.push(event()));
        assert!(s.push(event()));
        s.finish();
        let archive = s.archive.as_mut().unwrap().as_mut().unwrap();
        let mut entry = [0; INDEX_ENTRY as usize];
        archive.index.seek(SeekFrom::Start(0)).unwrap();
        archive.index.read_exact(&mut entry).unwrap();
        archive.index.write_all(&entry).unwrap();
        assert!(s.read(1, 2).unwrap_err().contains("checksum mismatch"));
    }

    #[test]
    fn writer_error_is_sticky_even_if_last_batch_was_queued() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("read-only");
        File::create(&path).unwrap();
        let mut s = Spool::start(
            1024,
            File::open(&path).unwrap(),
            tempfile::tempfile().unwrap(),
            MAX_ARCHIVE_BYTES,
        )
        .unwrap();
        assert!(s.push(event()));
        let error = s.read(0, 1).unwrap_err();
        assert!(error.contains("write failed"), "{error}");
        assert_eq!(s.read(0, 1).unwrap_err(), error);
    }
}
