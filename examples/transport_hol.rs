//! Replay real signed Delugi frames across one rate-limited link to production receivers.
use delugi_core::availability::{genesis_binding, AvailabilityConfig};
use delugi_core::batch::{verify_record, BatchStore};
use delugi_core::composed;
use delugi_core::transport::{Layer, Received, Transport, TransportSettings};
use delugi_core::wire::{self, Committee, Kind, Message, Statement};
use serde_json::json;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

const RATE_BYTES_PER_SECOND: u64 = 2_500_000; // One shared 20 Mbit/s bottleneck.
const QUANTUM: usize = 4096;

fn committee(tag: u8) -> Committee {
    Committee::new(
        [tag; 32],
        (0..4).map(|id| wire::fixture_key(id).public).collect(),
    )
    .unwrap()
}

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn settings() -> TransportSettings {
    TransportSettings {
        ack_timeout: Duration::from_secs(10),
        ..TransportSettings::default()
    }
}

fn endpoints(address: SocketAddr) -> Vec<SocketAddr> {
    let mut addresses = vec![loopback(); 4];
    addresses[1] = address;
    addresses
}

// Obtain exactly the bytes that a production transport signs and puts on TCP.
// Stop the capture after reading the requested initial window; it does not
// manufacture ACKs or supply any timestamps for the measured replay.
fn capture(c: Committee, messages: Vec<(Layer, Vec<u8>)>) -> Vec<Vec<u8>> {
    let tap = TcpListener::bind(loopback()).unwrap();
    let mut tx = Transport::bind_at(
        0,
        c,
        wire::fixture_key(0),
        endpoints(tap.local_addr().unwrap()),
        loopback(),
        settings(),
    )
    .unwrap();
    let n = messages.len();
    for (layer, body) in messages {
        tx.send(1, layer, body).unwrap();
    }
    let (mut stream, _) = tap.accept().unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut output = Vec::new();
    for _ in 0..n {
        let mut prefix = [0; 4];
        stream.read_exact(&mut prefix).unwrap();
        let size = u32::from_le_bytes(prefix) as usize;
        let mut bytes = Vec::from(prefix);
        bytes.resize(4 + size, 0);
        stream.read_exact(&mut bytes[4..]).unwrap();
        output.push(bytes);
    }
    tx.shutdown();
    output
}

fn receiver(c: Committee) -> (TcpStream, Transport) {
    let reservation = TcpListener::bind(loopback()).unwrap();
    let address = reservation.local_addr().unwrap();
    drop(reservation);
    let rx = Transport::bind_at(
        1,
        c,
        wire::fixture_key(1),
        endpoints(address),
        address,
        settings(),
    )
    .unwrap();
    let stream = TcpStream::connect(address).unwrap();
    stream.set_nodelay(true).unwrap();
    (stream, rx)
}

fn verify_control(c: &Committee, msg: &Received) {
    assert_eq!((msg.from, msg.layer), (0, Layer::Ordering));
    let Message::Prog(s) = c.decode(&msg.payload).unwrap() else {
        panic!("expected PROG")
    };
    c.verify_statement(&s).unwrap();
    assert_eq!(s.body.round, 17);
}

fn take(rx: &Transport) -> Received {
    rx.recv_timeout(Duration::from_secs(5)).unwrap()
}

fn warm(stream: &mut TcpStream, rx: &Transport, frame: &[u8], c: &Committee) {
    stream.write_all(frame).unwrap();
    let msg = take(rx);
    assert_eq!(msg.sequence, 1);
    verify_control(c, &msg);
}

struct Link {
    start: Instant,
    bytes_sent: u64,
}

impl Link {
    fn serialize(&mut self, stream: &mut TcpStream, bytes: &[u8]) {
        self.bytes_sent += bytes.len() as u64;
        let target = self.start
            + Duration::from_nanos(self.bytes_sent * 1_000_000_000 / RATE_BYTES_PER_SECOND);
        std::thread::sleep(target.saturating_duration_since(Instant::now()));
        stream.write_all(bytes).unwrap();
    }
}

fn trial(payload: usize, count: usize, split: bool, repeat: u32) -> serde_json::Value {
    let bulk_domain = committee(134);
    let control_domain = committee(135); // Independent signed sequence space in the split control.
    let control = Message::Prog(wire::sign(
        &wire::fixture_key(0),
        0,
        Statement {
            context: bulk_domain.context.clone(),
            kind: Kind::Prog,
            round: 17,
            digest: None,
        },
    ));
    let control = (Layer::Ordering, bulk_domain.encode(&control).unwrap());
    let mut store = BatchStore::new(bulk_domain.clone(), 4).unwrap();
    let mut batches = vec![control.clone()];
    for _ in 0..count {
        let record = store
            .produce(&wire::fixture_key(0), 0, vec![0x55; payload])
            .unwrap();
        batches.push((
            Layer::Dissemination,
            bulk_domain
                .encode(&composed::Message::Batch(record))
                .unwrap(),
        ));
    }
    let (mut bulk_frames, control_frame, warm_control) = if split {
        let mut control_frames = capture(control_domain.clone(), vec![control.clone(), control]);
        let measured = control_frames.pop().unwrap();
        (
            capture(bulk_domain.clone(), batches),
            measured,
            control_frames.pop(),
        )
    } else {
        batches.push(control);
        let mut frames = capture(bulk_domain.clone(), batches);
        let last = frames.pop().unwrap();
        (frames, last, None)
    };
    let warm_bulk = bulk_frames.remove(0);
    let bulk_bytes: usize = bulk_frames.iter().map(Vec::len).sum();
    let (mut bulk, bulk_rx) = receiver(bulk_domain.clone());
    let mut independent = split.then(|| receiver(control_domain));
    warm(&mut bulk, &bulk_rx, &warm_bulk, &bulk_domain);
    if let (Some((stream, rx)), Some(frame)) = (independent.as_mut(), warm_control) {
        warm(stream, rx, &frame, &bulk_domain);
    }
    let mut link = Link {
        start: Instant::now(),
        bytes_sent: 0,
    };
    let first = &bulk_frames[0];
    let quantum = first.len().min(QUANTUM);
    link.serialize(&mut bulk, &first[..quantum]);
    let eligible = Instant::now();
    // A delayed wake-up after the first write must not give either arm credit
    // to transmit the newly available control frame above the shared rate.
    link = Link {
        start: eligible,
        bytes_sent: 0,
    };
    if let Some((stream, _)) = independent.as_mut() {
        link.serialize(stream, &control_frame);
    }
    for (i, frame) in bulk_frames.iter().enumerate() {
        let remaining = if i == 0 { &frame[quantum..] } else { frame };
        for chunk in remaining.chunks(QUANTUM) {
            link.serialize(&mut bulk, chunk);
        }
    }
    if !split {
        link.serialize(&mut bulk, &control_frame);
    }
    let mut last_bulk = eligible;
    for i in 0..count {
        let msg = take(&bulk_rx);
        assert_eq!(
            (msg.sequence, msg.layer),
            ((i + 2) as u64, Layer::Dissemination)
        );
        last_bulk = msg.received_at;
        let composed::Message::Batch(record) = bulk_domain.decode(&msg.payload).unwrap() else {
            panic!("expected BATCH")
        };
        verify_record(&bulk_domain, &record).unwrap();
        assert_eq!(
            (record.header.body.height, record.payload.len()),
            ((i + 1) as u64, payload)
        );
    }
    let msg = match independent.as_ref() {
        Some((_, rx)) => take(rx),
        None => take(&bulk_rx),
    };
    assert_eq!(msg.sequence, if split { 2 } else { count as u64 + 2 });
    verify_control(&bulk_domain, &msg);
    let receipt_us = msg.received_at.duration_since(eligible).as_micros() as u64;
    json!({"repeat":repeat,"split":split,"batch_payload_bytes":payload,"batch_count":count,
           "bulk_tcp_bytes":bulk_bytes,"control_tcp_bytes":control_frame.len(),
           "remaining_bulk_bytes_when_control_ready":bulk_bytes-quantum,
           "control_ready_to_verified_mailbox_us":receipt_us,
           "control_preceded_last_bulk":msg.received_at<last_bulk})
}

fn snapshot_order() -> serde_json::Value {
    let c = committee(140);
    let availability = AvailabilityConfig::new(c.clone(), 4).unwrap();
    let mut producer = BatchStore::new(c.clone(), 4).unwrap();
    let payload = wire::encode(&delugi_core::end_to_end::transactions(0, 1, 1, 8)).unwrap();
    let batch =
        composed::Message::Batch(producer.produce(&wire::fixture_key(0), 0, payload).unwrap());
    let base = genesis_binding(producer.config(), 1, 4);
    let report = composed::Message::Report {
        request: availability
            .report(&base, &wire::fixture_key(0), 0)
            .unwrap(),
        base: base.clone(),
    };
    let apply = |first, second| {
        let mut node = composed::Node::new(
            c.clone(),
            1,
            wire::fixture_key(1),
            100,
            availability.clone(),
            4,
        )
        .unwrap();
        node.receive(10, 0, first).unwrap();
        node.receive(20, 0, second).unwrap();
        // Re-delivering REPORT after both bytes arrive cannot change a signed snapshot.
        node.receive(30, 0, report.clone()).unwrap();
        assert_eq!(node.observations.len(), 1);
        let obs = &node.observations[&1];
        availability.verify_observation(&base, obs).unwrap();
        obs.body.coordinates[0].checkpoint.height
    };
    let ordered = apply(batch.clone(), report.clone());
    let reordered = apply(report.clone(), batch);
    assert_eq!((ordered, reordered), (1, 0));
    json!({"batch_then_report_signed_height":ordered,"report_then_batch_signed_height":reordered})
}

fn main() {
    let mut trials = Vec::new();
    for repeat in 0..3 {
        for (payload, count) in [(69, 1), (65_536, 1), (262_144, 1), (262_144, 4)] {
            for split in [repeat % 2 != 0, repeat % 2 == 0] {
                trials.push(trial(payload, count, split, repeat));
            }
        }
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "shared_rate_Bps":RATE_BYTES_PER_SECOND,"scheduler_chunk_bytes":QUANTUM,"trials":trials,
            "cross_frame_dependency":snapshot_order()
        }))
        .unwrap()
    );
}
