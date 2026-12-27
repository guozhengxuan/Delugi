//! Bounded disk spools and streamed observer journals. Files are private, newly
//! created, and never reused. A failed write poisons the file for the run.
use anyhow::{ensure, Context, Result};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};
use shared_crypto::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{BufWriter, Read, Seek, SeekFrom, Write},
    marker::PhantomData,
    path::{Path, PathBuf},
};

fn create(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.create_new(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    Ok(options.open(path)?)
}

pub struct Slots {
    file: File,
    path: PathBuf,
    count: u64,
    width: u64,
    poisoned: bool,
}
impl Slots {
    pub fn create(
        path: &Path,
        count: u64,
        maximum_record: usize,
        maximum_bytes: u64,
    ) -> Result<Self> {
        ensure!(
            maximum_record > 0 && maximum_record <= 128 * 1024,
            "invalid spool record bound"
        );
        let width = maximum_record as u64 + 4;
        let bytes = count.checked_mul(width).context("spool size overflow")?;
        ensure!(bytes <= maximum_bytes, "spool storage envelope exhausted");
        let file = create(path)?;
        file.set_len(bytes)?;
        Ok(Self {
            file,
            path: path.into(),
            count,
            width,
            poisoned: false,
        })
    }
    pub fn len(&self) -> u64 {
        self.count
    }
    pub fn write(&mut self, index: u64, bytes: &[u8]) -> Result<()> {
        ensure!(
            !self.poisoned && index < self.count,
            "invalid/poisoned spool position"
        );
        ensure!(
            !bytes.is_empty() && bytes.len() as u64 <= self.width - 4,
            "oversized spool record"
        );
        self.poisoned = true;
        self.file.seek(SeekFrom::Start(index * self.width))?;
        self.file.write_all(&(bytes.len() as u32).to_le_bytes())?;
        self.file.write_all(bytes)?;
        self.poisoned = false;
        Ok(())
    }
    pub fn read(&mut self, index: u64) -> Result<Vec<u8>> {
        ensure!(
            !self.poisoned && index < self.count,
            "invalid/poisoned spool position"
        );
        self.file.seek(SeekFrom::Start(index * self.width))?;
        let mut size = [0; 4];
        self.file.read_exact(&mut size)?;
        let size = u32::from_le_bytes(size) as u64;
        ensure!(
            size > 0 && size <= self.width - 4,
            "missing or corrupt spool record"
        );
        let mut bytes = vec![0; size as usize];
        self.file.read_exact(&mut bytes)?;
        Ok(bytes)
    }
    pub fn remove(self) -> Result<()> {
        drop(self.file);
        std::fs::remove_file(self.path)?;
        Ok(())
    }
}

pub enum Rows<T> {
    Memory(Vec<T>),
    Disk(Slots, PhantomData<T>),
}
impl<T: Serialize + DeserializeOwned + Clone> Rows<T> {
    pub fn disk(path: &Path, count: u64, bytes: u64) -> Result<Self> {
        Ok(Self::Disk(
            Slots::create(path, count, 2048, bytes)?,
            PhantomData,
        ))
    }
    pub fn len(&self) -> usize {
        match self {
            Self::Memory(v) => v.len(),
            Self::Disk(s, _) => s.len() as usize,
        }
    }
    pub fn read(&mut self, index: usize) -> Result<T> {
        match self {
            Self::Memory(v) => v.get(index).cloned().context("row outside manifest"),
            Self::Disk(s, _) => Ok(serde_json::from_slice(&s.read(index as u64)?)?),
        }
    }
    pub fn write(&mut self, index: usize, row: T) -> Result<()> {
        match self {
            Self::Memory(v) => {
                *v.get_mut(index).context("row outside manifest")? = row;
                Ok(())
            }
            Self::Disk(s, _) => s.write(index as u64, &serde_json::to_vec(&row)?),
        }
    }
    pub fn remove(self) -> Result<()> {
        if let Self::Disk(s, _) = self {
            s.remove()?;
        }
        Ok(())
    }
}

// One ordered hash consumer per sustained output file. The writer keeps
// doing all IO itself. Send the exact owned bytes already written (including
// the newline), never re-read a mutable path for signing. The per-row limit
// bounds each of the two retained buffers: one processing and one waiting.
struct OutputHash {
    sender: Option<std::sync::mpsc::SyncSender<Vec<u8>>>,
    worker: Option<std::thread::JoinHandle<(Sha256, u64)>>,
}

impl OutputHash {
    fn start() -> Result<Self> {
        let (sender, receiver) = std::sync::mpsc::sync_channel::<Vec<u8>>(1);
        let worker = std::thread::Builder::new()
            .name("raptr-output-hash".into())
            .spawn(move || {
                let mut hash = Sha256::new();
                let mut count = 0;
                for bytes in receiver {
                    hash.update(&bytes);
                    count += bytes.len() as u64;
                }
                (hash, count)
            })?;
        Ok(Self {
            sender: Some(sender),
            worker: Some(worker),
        })
    }

    fn finish(&mut self, expected: u64) -> Result<Sha256> {
        self.sender.take();
        let (hash, count) = self
            .worker
            .take()
            .context("closed output hash")?
            .join()
            .map_err(|_| anyhow::anyhow!("output hasher failed"))?;
        ensure!(count == expected, "incomplete output hash");
        Ok(hash)
    }
}

impl Drop for OutputHash {
    fn drop(&mut self) {
        self.sender.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

pub struct Journal {
    writer: BufWriter<File>,
    path: PathBuf,
    hash: Sha256,
    output_hash: Option<OutputHash>,
    bytes: u64,
    rows: u64,
    limit: u64,
    poisoned: bool,
}
impl Journal {
    pub fn create(path: &Path, limit: u64) -> Result<Self> {
        Ok(Self {
            writer: BufWriter::with_capacity(64 * 1024, create(path)?),
            path: path.into(),
            hash: Sha256::new(),
            output_hash: None,
            bytes: 0,
            rows: 0,
            limit,
            poisoned: false,
        })
    }
    pub fn output(path: &Path, limit: u64) -> Result<Self> {
        let mut journal = Self::create(path, limit)?;
        journal.output_hash = Some(OutputHash::start()?);
        Ok(journal)
    }

    pub fn append(&mut self, value: &impl Serialize) -> Result<()> {
        self.append_encoded(serde_json::to_vec(value)?)
    }
    fn append_encoded(&mut self, mut bytes: Vec<u8>) -> Result<()> {
        bytes.push(b'\n');
        ensure!(!self.poisoned, "journal write previously failed");
        ensure!(
            bytes.len() <= 64 * 1024 * 1024,
            "journal record exceeds64MiB"
        );
        let total = self
            .bytes
            .checked_add(bytes.len() as u64)
            .context("journal size overflow")?;
        ensure!(total <= self.limit, "journal storage envelope exhausted");
        self.poisoned = true;
        self.writer.write_all(&bytes)?;
        if let Some(ordered) = &self.output_hash {
            // Transfer the written allocation. Avoid a shrink copy on each
            // large frame, but never retain excess capacity above the cap.
            if bytes.capacity() > 64 << 20 {
                bytes = bytes.into_boxed_slice().into_vec();
            }
            ordered
                .sender
                .as_ref()
                .context("output hash already closed")?
                .send(bytes)
                .map_err(|_| anyhow::anyhow!("output hasher stopped"))?;
        } else {
            self.hash.update(&bytes);
        }
        self.bytes = total;
        self.rows += 1;
        self.poisoned = false;
        Ok(())
    }
    pub fn len(&self) -> usize {
        self.rows as usize
    }
    pub fn finish(mut self) -> Result<Value> {
        ensure!(!self.poisoned, "incomplete journal");
        self.writer.flush()?;
        self.writer.get_ref().sync_all()?;
        if let Some(mut ordered) = self.output_hash.take() {
            self.hash = ordered.finish(self.bytes)?;
        }
        Ok(
            json!({"name":self.path.file_name().unwrap().to_str().unwrap(),
                  "sha256":crate::config::hex(self.hash.finalize().as_slice()),
                  "bytes":self.bytes,"rows":self.rows}),
        )
    }
}

pub enum Outputs {
    Memory(Vec<Value>),
    Disk(Journal),
}
impl Outputs {
    pub fn len(&self) -> usize {
        match self {
            Self::Memory(v) => v.len(),
            Self::Disk(j) => j.len(),
        }
    }
    /// The output consumer has already encoded this row for exact byte
    /// accounting. Hash and store that same buffer, adding one newline.
    pub fn push_encoded(&mut self, bytes: Vec<u8>) -> Result<()> {
        match self {
            Self::Memory(rows) => {
                rows.push(serde_json::from_slice(&bytes)?);
                Ok(())
            }
            Self::Disk(j) => j.append_encoded(bytes),
        }
    }
    pub fn finish(self, path: &Path, limit: u64) -> Result<Value> {
        match self {
            Self::Disk(j) => j.finish(),
            Self::Memory(rows) => {
                let mut j = Journal::create(path, limit)?;
                for r in rows {
                    j.append(&r)?;
                }
                j.finish()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    fn directory() -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "delugi-spool-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&p).unwrap();
        p
    }
    #[test]
    fn slots_bound_storage_and_reject_missing_truncated_and_oversized_data() {
        let d = directory();
        let p = d.join("slots");
        assert!(Slots::create(&p, u64::MAX, 100, 4096).is_err());
        let mut s = Slots::create(&p, 3, 100, 312).unwrap();
        assert!(s.read(0).is_err());
        assert!(s.write(0, &[1; 101]).is_err());
        s.write(0, b"abc").unwrap();
        s.write(2, b"last").unwrap();
        assert_eq!(s.read(0).unwrap(), b"abc");
        s.write(0, b"x").unwrap();
        assert_eq!(s.read(0).unwrap(), b"x");
        assert!(Slots::create(&p, 3, 100, 312).is_err());
        s.file.set_len(210).unwrap();
        assert!(s.read(2).is_err());
        s.remove().unwrap();
        std::fs::remove_dir(d).unwrap();
    }
    #[test]
    fn ordered_output_requires_all_bytes_before_receipt() -> Result<()> {
        let d = directory();
        let path = d.join("ordered.jsonl");
        let mut journal = Journal::output(&path, 16 << 20)?;
        for i in 0..16 {
            journal.append(&json!({"i":i,"payload":"ab".repeat(512 * (i + 1))}))?;
        }
        let proof = journal.finish()?;
        let bytes = std::fs::read(&path)?;
        assert_eq!(proof["sha256"], crate::config::digest(&bytes));
        assert_eq!(proof["rows"], 16);
        assert_eq!(proof["bytes"], bytes.len());
        let mut damaged = Journal::output(&d.join("bad.jsonl"), 16)?;
        damaged.append(&json!(1))?;
        damaged.bytes += 1;
        assert!(damaged.finish().is_err());
        let mut stopped = Journal::output(&d.join("closed.jsonl"), 16)?;
        stopped.output_hash.as_mut().unwrap().sender.take();
        assert!(stopped.append(&json!(1)).is_err());
        assert!(stopped.finish().is_err());
        std::fs::remove_dir_all(d)?;
        Ok(())
    }

    #[test]
    fn encoded_outputs_bind_exact_bytes_including_the_newline() -> Result<()> {
        let d = directory();
        let p = d.join("encoded.jsonl");
        let row = br#"{"z":0,"a":1}"#.to_vec();
        let limit = row.len() as u64 + 1;
        let mut outputs = Outputs::Disk(Journal::create(&p, limit)?);
        outputs.push_encoded(row.clone())?;
        assert!(outputs.push_encoded(row.clone()).is_err());
        let receipt = outputs.finish(&p, limit)?;
        let bytes = std::fs::read(&p)?;
        assert_eq!(bytes, [row.as_slice(), b"\n"].concat());
        assert_eq!(receipt["sha256"], crate::config::digest(&bytes));
        assert_eq!(receipt["rows"], 1);
        assert_eq!(receipt["bytes"], limit);
        std::fs::remove_dir_all(d)?;
        Ok(())
    }

    #[test]
    fn journal_hash_and_count_bind_exact_stream_and_limit_failure_does_not_credit() {
        let d = directory();
        let p = d.join("rows.jsonl");
        let mut j = Journal::create(&p, 16).unwrap();
        j.append(&json!({"a":1})).unwrap();
        j.append(&json!({"a":2})).unwrap();
        assert!(j.append(&json!({"a":3})).is_err());
        let r = j.finish().unwrap();
        let b = std::fs::read(&p).unwrap();
        assert_eq!(r["sha256"], crate::config::digest(&b));
        assert_eq!(r["rows"], 2);
        assert_eq!(r["bytes"], 16);
        std::fs::remove_dir_all(d).unwrap();
    }
}
