//! Real loopback tests; all keys below are public deterministic test fixtures.
use raptr_shared_transport::{AsyncLimits, Auth, ByteAccounting, Channel, Context, Service};
use shared_crypto::{Keypair, PublicKey, SecretKey};
use shared_network::{Authentication, Transport, TransportSettings};
use std::io::Read;
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::Duration;

fn auth(id: u32) -> Auth {
    let keys: Vec<_> = (0..2)
        .map(|i| {
            let secret = SecretKey::from_bytes(&[i + 1; 32]).unwrap();
            Arc::new(Keypair {
                public: PublicKey::from(&secret),
                secret,
            })
        })
        .collect();
    Auth::new(
        id,
        Context {
            instance: [7; 32],
            configuration: [8; 32],
        },
        keys.iter().map(|k| k.public).collect(),
        keys[id as usize].clone(),
        128,
    )
    .unwrap()
}
fn addresses() -> Vec<SocketAddr> {
    let sockets: Vec<_> = (0..2)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    sockets.iter().map(|s| s.local_addr().unwrap()).collect()
}
fn start(
    id: u32,
    addresses: Vec<SocketAddr>,
    limits: AsyncLimits,
) -> (
    Service<Auth>,
    raptr_shared_transport::Sender,
    raptr_shared_transport::Receiver,
) {
    let transport = Transport::bind(id, auth(id), addresses, TransportSettings::default()).unwrap();
    Service::start(transport, id, 128, limits).unwrap()
}

#[tokio::test]
async fn four_frames_reach_peer_before_any_ack() {
    let mut addresses = addresses();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    addresses[1] = listener.local_addr().unwrap();
    let (mut service, tx, _rx) = start(0, addresses, AsyncLimits::default());
    let peer = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        for expected in 1..=4 {
            let mut size = [0; 4];
            stream.read_exact(&mut size).unwrap();
            let mut body = vec![0; u32::from_le_bytes(size) as usize];
            stream.read_exact(&mut body).unwrap();
            let (meta, payload) = auth(1).decode_frame(1, &body).unwrap();
            assert_eq!(meta.sequence, expected);
            assert_eq!(payload, vec![expected as u8; 64]);
            // Deliberately send no ACK: all four frames must already be pipelined.
        }
    });
    for i in 1..=4 {
        tokio::time::timeout(
            Duration::from_millis(100),
            tx.send(
                1,
                Channel::Consensus,
                vec![i; 64],
                ByteAccounting::default(),
            ),
        )
        .await
        .unwrap()
        .unwrap();
    }
    tokio::task::spawn_blocking(move || peer.join().unwrap())
        .await
        .unwrap();
    let snapshot = tx.snapshot();
    assert_eq!(
        snapshot.transport.peers[&1].layers[&Channel::Consensus].acknowledged_frames,
        0
    );
    assert!(snapshot.transport.peers[&1].layers[&Channel::Consensus].full_frames_written >= 4);
    service.shutdown();
}

#[tokio::test]
async fn remote_fifo_keeps_byte_lease_through_consumer_and_releases_on_drop() {
    let addresses = addresses();
    let (mut a, tx, _arx) = start(0, addresses.clone(), AsyncLimits::default());
    let (mut b, btx, mut rx) = start(
        1,
        addresses,
        AsyncLimits {
            inbox_frames: 1,
            inbox_bytes: 128,
            ..AsyncLimits::default()
        },
    );
    for i in 1..=3 {
        tx.send(
            1,
            Channel::QuorumStore,
            vec![i; 128],
            ByteAccounting::default(),
        )
        .await
        .unwrap();
    }
    let first = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.frame.payload, vec![1; 128]);
    assert_eq!(btx.snapshot().leased_bytes, 128);
    assert!(tokio::time::timeout(Duration::from_millis(20), rx.recv())
        .await
        .is_err());
    drop(first);
    for i in 2..=3 {
        let next = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(next.frame.payload, vec![i; 128]);
        assert_eq!(next.frame.sequence, i as u64);
    }
    let snapshot = btx.snapshot();
    assert_eq!(snapshot.leased_bytes, 0);
    assert!(snapshot.maximum_leased_bytes <= 128);
    assert!(snapshot.maximum_pending_bytes <= 128);
    a.shutdown();
    b.shutdown();
}

#[tokio::test]
async fn remote_pressure_preserves_local_delivery_and_remote_order() {
    // Exercise each bound independently, keeping the other nonbinding.
    for (size, frames, bytes) in [(128, 32, 256), (1, 2, 1024)] {
        let addresses = addresses();
        let (mut a, tx, _arx) = start(0, addresses.clone(), AsyncLimits::default());
        let (mut b, local, mut rx) = start(
            1,
            addresses,
            AsyncLimits {
                inbox_frames: frames,
                inbox_bytes: bytes,
                ..AsyncLimits::default()
            },
        );
        for i in 1..=3 {
            tx.send(
                1,
                Channel::QuorumStore,
                vec![i; size],
                ByteAccounting::default(),
            )
            .await
            .unwrap();
        }
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let snapshot = local.snapshot();
                if snapshot.inbound_frames == 1 && snapshot.pending_bytes == size as u64 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        local
            .send(
                1,
                Channel::Consensus,
                vec![9; 128],
                ByteAccounting::default(),
            )
            .await
            .unwrap();
        for byte in [1, 9, 2, 3] {
            let item = tokio::time::timeout(Duration::from_secs(3), rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(item.frame.payload[0], byte);
            assert_eq!(item.frame.from, u32::from(byte == 9));
        }
        let snapshot = local.snapshot();
        assert_eq!(snapshot.leased_bytes, 0);
        assert!(snapshot.maximum_leased_bytes <= bytes as u64);
        assert_eq!((snapshot.self_frames, snapshot.inbound_frames), (1, 3));
        a.shutdown();
        b.shutdown();
    }
}

#[tokio::test]
async fn self_delivery_has_no_tcp_bytes_and_exhaustion_is_explicit() {
    let (mut service, tx, mut rx) = start(
        0,
        addresses(),
        AsyncLimits {
            inbox_frames: 1,
            inbox_bytes: 128,
            ..AsyncLimits::default()
        },
    );
    tx.send(
        0,
        Channel::Consensus,
        vec![1; 128],
        ByteAccounting::default(),
    )
    .await
    .unwrap();
    assert!(tx
        .send(0, Channel::Consensus, vec![2; 1], ByteAccounting::default())
        .await
        .is_err());
    let first = rx.recv().await.unwrap();
    assert_eq!(first.frame.sequence, 1);
    assert!(tx
        .send(0, Channel::Consensus, vec![2; 1], ByteAccounting::default())
        .await
        .is_err());
    drop(first);
    tx.send(0, Channel::Consensus, vec![2; 1], ByteAccounting::default())
        .await
        .unwrap();
    let next = rx.recv().await.unwrap();
    assert_eq!(next.frame.sequence, 2);
    drop(next);
    let snapshot = tx.snapshot();
    assert_eq!(snapshot.self_frames, 2);
    assert_eq!(
        snapshot.transport.peers[&1]
            .written_categories
            .total_written_bytes,
        0
    );
    tx.fail("injected terminal driver error".into());
    assert_eq!(
        rx.recv().await.unwrap_err(),
        "injected terminal driver error"
    );
    assert!(tx
        .send(0, Channel::Consensus, vec![], ByteAccounting::default())
        .await
        .is_err());
    service.shutdown();
}

#[tokio::test]
async fn cancelled_receive_does_not_consume_the_next_message() {
    let (mut service, tx, mut rx) = start(0, addresses(), AsyncLimits::default());
    assert!(tokio::time::timeout(Duration::from_millis(2), rx.recv())
        .await
        .is_err());
    tx.send(0, Channel::Consensus, vec![9], ByteAccounting::default())
        .await
        .unwrap();
    assert_eq!(rx.recv().await.unwrap().frame.payload, vec![9]);
    service.shutdown();
    assert!(rx.recv().await.is_err());
}

#[test]
fn excessive_poll_interval_cannot_hold_shutdown_open() {
    let transport = Transport::bind(0, auth(0), addresses(), TransportSettings::default()).unwrap();
    let result = Service::start(
        transport,
        0,
        128,
        AsyncLimits {
            poll_interval: Duration::from_secs(3600),
            ..AsyncLimits::default()
        },
    );
    assert!(result.is_err());
}

#[test]
fn three_authenticated_streams_preserve_fifo_and_shared_budgets() {
    let pairs = addresses();
    let split = |id| auth(id).with_split_streams(true);
    let config = TransportSettings::default();
    let b = Transport::bind(1, split(1), pairs.clone(), config.clone()).unwrap();
    let mut a = Transport::bind(0, split(0), pairs, config.clone()).unwrap();
    let frames = [
        (Channel::Consensus, vec![0, 0]),
        (Channel::QuorumStore, vec![0, 0]),
        (Channel::QuorumStore, vec![0, 1]),
    ];
    for i in 0..8 {
        for (stream, (channel, payload)) in frames.iter().enumerate() {
            let seq = a.send(1, *channel, payload.clone()).unwrap();
            assert_eq!(seq, 3 * i + stream as u64 + 1);
        }
    }
    let mut next = [1, 2, 3];
    for _ in 0..24 {
        let item = b.recv_timeout(Duration::from_secs(3)).unwrap();
        let stream = split(1).stream_for(item.layer, &item.payload);
        assert_eq!(item.sequence, next[stream]);
        next[stream] += 3;
    }
    assert_eq!(next, [25, 26, 27]);
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        let stats = a.snapshot();
        let peer = &stats.peers[&1];
        if peer.outstanding_frames == 0 && stats.retained_outbound_bytes == 0 {
            assert_eq!(stats.limits["streams_per_peer"], 3);
            assert_eq!(peer.established_connections, 3);
            assert_eq!((peer.inflight_bytes, peer.inflight_frames), (0, 0));
            assert!(peer.maximum_inflight_bytes <= config.max_inflight_bytes as u64);
            assert!(peer.maximum_inflight_frames <= config.max_inflight_frames as u64);
            break;
        }
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn blocked_batch_socket_cannot_hold_the_consensus_or_control_ack() {
    use std::io::Write;
    let mut pairs = addresses();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    pairs[1] = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut config = TransportSettings::default();
    config.max_inflight_frames = 3;
    config.ack_timeout = Duration::from_secs(10);
    let peer = auth(1).with_split_streams(true);
    let mut a = Transport::bind(0, auth(0).with_split_streams(true), pairs, config).unwrap();
    a.send(1, Channel::QuorumStore, vec![0, 0, 7]).unwrap();
    a.send(1, Channel::QuorumStore, vec![0, 0, 8]).unwrap();
    a.send(1, Channel::QuorumStore, vec![0, 1]).unwrap();
    a.send(1, Channel::Consensus, vec![0, 0, 7]).unwrap();
    let mut sockets = Vec::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(4);
    while sockets.len() < 3 {
        assert!(std::time::Instant::now() < deadline);
        let Ok((mut socket, _)) = listener.accept() else {
            std::thread::sleep(Duration::from_millis(1));
            continue;
        };
        socket.set_nonblocking(false).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut size = [0; 4];
        socket.read_exact(&mut size).unwrap();
        let mut raw = vec![0; u32::from_le_bytes(size) as usize];
        socket.read_exact(&mut raw).unwrap();
        let (frame, bytes) = peer.decode_frame(1, &raw).unwrap();
        let stream = peer.stream_for(frame.layer, &bytes);
        if stream != 1 {
            socket.write_all(&peer.encode_ack(1, &frame)).unwrap();
        }
        sockets.push(socket);
    }
    loop {
        let s = a.snapshot();
        let p = &s.peers[&1];
        if p.outstanding_frames == 2 {
            assert_eq!(p.inflight_frames, 1);
            assert_eq!(p.layers[&Channel::Consensus].acknowledged_frames, 1);
            assert_eq!(p.layers[&Channel::QuorumStore].acknowledged_frames, 1);
            break;
        }
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn insufficient_split_windows_are_rejected_before_binding() {
    let mut settings = TransportSettings::default();
    settings.max_inflight_frames = 2;
    assert!(Transport::bind(
        0,
        auth(0).with_split_streams(true),
        addresses(),
        settings.clone()
    )
    .is_err());
    assert!(Transport::bind(0, auth(0), addresses(), settings).is_ok());
}
