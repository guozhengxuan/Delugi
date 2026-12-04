//! Offline evidence from the native commit upcall, enabled only by the local evaluator.
use crate::messages::{ConsensusMessage, Header};
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::PathBuf;

pub struct Capture {
    directory: PathBuf,
    headers: Vec<Header>,
}

impl Capture {
    pub fn begin() -> Option<Self> {
        std::env::var_os("DELUGI_AUTOBAHN_SLOT_EVIDENCE").map(|dir| Self {
            directory: dir.into(),
            headers: Vec::new(),
        })
    }

    pub fn retain(&mut self, header: &Header) {
        self.headers.push(header.clone());
    }

    pub fn finish(self, slot: u64, message: &ConsensusMessage) -> std::io::Result<()> {
        fs::create_dir_all(&self.directory)?;
        let temporary = self.directory.join(format!("slot-{slot}.partial"));
        let mut writer = BufWriter::new(File::create(&temporary)?);
        bincode::serialize_into(&mut writer, &(message, self.headers))
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        writer.flush()?;
        drop(writer);
        fs::rename(temporary, self.directory.join(format!("slot-{slot}.bin")))
    }
}
