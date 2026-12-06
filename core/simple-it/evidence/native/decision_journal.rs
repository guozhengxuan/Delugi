//! Local observer transcript of successful native decision steps.
//! Membership and commit authorization stay in the primary's original handlers.
use serde_json::{json, Value};
use std::fs::File;
use std::io::{BufWriter, Write};

pub(crate) struct Journal {
    writer: BufWriter<File>,
    bytes: u64,
    rows: u64,
}

impl Journal {
    pub(crate) fn new(file: File) -> Self {
        Self { writer: BufWriter::new(file), bytes: 0, rows: 0 }
    }

    pub(crate) fn record(&mut self, limit: u64, event: Value) {
        let encoded = serde_json::to_vec(&event).expect("serialize decision event");
        let n = encoded.len() as u64 + 1;
        assert!(n <= 64 * 1024 * 1024 && self.bytes + n <= limit, "decision journal byte limit");
        self.writer.write_all(&encoded).expect("write decision event");
        self.writer.write_all(b"\n").expect("write decision delimiter");
        self.bytes += n;
        self.rows += 1;
    }

    pub(crate) fn finish(&mut self) {
        self.writer.flush().expect("flush decision journal");
        self.writer.get_ref().sync_all().expect("sync decision journal");
    }

    pub(crate) fn descriptor(&self, file: Value, variant: &str) -> Value {
        json!({"schema":1, "format":"simpleit-native-decisions-v1", "variant":variant,
               "authentication":"observer-signed-local-and-mutual-TLS-transcript",
               "rows":self.rows, "file":file})
    }
}
