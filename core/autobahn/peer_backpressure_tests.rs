use super::*;
use futures::{SinkExt, StreamExt};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::ReadBuf;
use tokio::net::TcpListener;
use tokio::time::timeout;

#[tokio::test]
async fn preconnect_starts_each_primary_and_worker_connection_without_sending_data() {
    timeout(Duration::from_secs(3), async {
        let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = peer.local_addr().unwrap();
        let mut primary = ReliableSender::new();
        primary.preconnect([address, address]);
        let (socket, _) = peer.accept().await.unwrap();
        let mut wire = Framed::new(socket, LengthDelimitedCodec::new());
        let ack = primary.send(address, Bytes::from_static(b"first")).await;
        assert_eq!(&wire.next().await.unwrap().unwrap()[..], b"first");
        wire.send(Bytes::from_static(b"ack")).await.unwrap();
        assert_eq!(&ack.await.unwrap()[..], b"ack");

        let mut worker = crate::SimpleSender::new();
        worker.preconnect([address, address]);
        let (socket, _) = peer.accept().await.unwrap();
        let mut wire = Framed::new(socket, LengthDelimitedCodec::new());
        worker.send(address, Bytes::from_static(b"batch")).await;
        assert_eq!(&wire.next().await.unwrap().unwrap()[..], b"batch");
        assert!(timeout(Duration::from_millis(40), peer.accept())
            .await
            .is_err());
    })
    .await
    .expect("preconnect must not wait for the first payload");
}

#[tokio::test]
async fn stalled_peer_leaves_healthy_peer_live_and_replays_in_order() {
    timeout(Duration::from_secs(10), async {
        let healthy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let late = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let healthy_address = healthy.local_addr().unwrap();
        let late_address = late.local_addr().unwrap();
        let mut sender = ReliableSender::new();

        // Hold the exact wait used for connect and backoff. Release it only
        // after the healthy peer has acknowledged a subsequent broadcast.
        let (tx, rx) = channel(CONNECTION_QUEUE_CAPACITY);
        sender.connections.insert(late_address, tx);
        let (release, waiting) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let mut connection = Connection {
                address: late_address,
                receiver: rx,
                retry_delay: 1,
                buffer: VecDeque::new(),
                enqueues_since_prune: 0,
            };
            connection.wait_for_io(waiting).await.unwrap();
            connection.run().await;
        });

        let first = sender
            .send(late_address, Bytes::from_static(b"first"))
            .await;
        for _ in 0..2 * CONNECTION_QUEUE_CAPACITY {
            drop(
                sender
                    .send(late_address, Bytes::from_static(b"cancelled"))
                    .await,
            );
        }
        let mut replies = sender
            .broadcast(
                vec![late_address, healthy_address],
                Bytes::from_static(b"second"),
            )
            .await;
        let healthy_reply = replies.pop().unwrap();
        let late_reply = replies.pop().unwrap();
        let (socket, _) = healthy.accept().await.unwrap();
        let mut wire = Framed::new(socket, LengthDelimitedCodec::new());
        assert_eq!(&wire.next().await.unwrap().unwrap()[..], b"second");
        wire.send(Bytes::from_static(b"healthy")).await.unwrap();
        assert_eq!(&healthy_reply.await.unwrap()[..], b"healthy");
        release.send(()).unwrap();

        // Drop the first connection before acknowledging anything. The retried
        // connection must skip canceled frames and preserve both live ACK handles.
        let (socket, _) = late.accept().await.unwrap();
        let mut first_connection = Framed::new(socket, LengthDelimitedCodec::new());
        assert_eq!(
            &first_connection.next().await.unwrap().unwrap()[..],
            b"first"
        );
        drop(first_connection);
        let (socket, _) = late.accept().await.unwrap();
        let mut retried = Framed::new(socket, LengthDelimitedCodec::new());
        for expected in [b"first".as_slice(), b"second".as_slice()] {
            let received = retried.next().await.unwrap().unwrap().freeze();
            assert_eq!(&received[..], expected);
            retried.send(received).await.unwrap();
        }
        assert_eq!(&first.await.unwrap()[..], b"first");
        assert_eq!(&late_reply.await.unwrap()[..], b"second");
        task.abort();
    })
    .await
    .expect("a stalled peer blocked unrelated delivery or FIFO replay");
}

// Bytes can reach the peer while a local flush remains pending. Make the first
// flush succeed and hold the second forever to exercise both ACK positions.
struct HoldSecondFlush {
    stream: TcpStream,
    flushed_first: bool,
}

impl AsyncRead for HoldSecondFlush {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, out)
    }
}

impl AsyncWrite for HoldSecondFlush {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.flushed_first {
            return Poll::Pending;
        }
        let result = Pin::new(&mut self.stream).poll_flush(cx);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.flushed_first = true;
        }
        result
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

fn connection() -> (Sender<InnerMessage>, Connection) {
    let (tx, rx) = channel(CONNECTION_QUEUE_CAPACITY);
    (
        tx,
        Connection {
            address: "127.0.0.1:0".parse().unwrap(),
            receiver: rx,
            retry_delay: 1,
            buffer: VecDeque::new(),
            enqueues_since_prune: 0,
        },
    )
}

async fn enqueue(tx: &Sender<InnerMessage>, bytes: &'static [u8]) -> CancelHandler {
    let (cancel_handler, ack) = oneshot::channel();
    tx.send(InnerMessage {
        data: Bytes::from_static(bytes),
        cancel_handler,
    })
    .await
    .unwrap();
    ack
}

async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (local, peer) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    (local.unwrap(), peer.unwrap().0)
}

#[tokio::test]
async fn reads_acks_and_eof_while_a_frame_is_flushing() {
    timeout(Duration::from_secs(5), async {
        for ack_current in [false, true] {
            let (tx, mut connection) = connection();
            let (local, peer) = tcp_pair().await;
            let (retry, second_peer) = tcp_pair().await;
            let task = tokio::spawn(async move {
                connection
                    .keep_alive(HoldSecondFlush {
                        stream: local,
                        flushed_first: false,
                    })
                    .await;
                connection.keep_alive(retry).await;
            });
            let first = enqueue(&tx, b"A").await;
            let mut second = enqueue(&tx, b"B").await;
            let third = enqueue(&tx, b"C").await;
            let mut peer = Framed::new(peer, LengthDelimitedCodec::new());
            assert_eq!(&peer.next().await.unwrap().unwrap()[..], b"A");
            assert_eq!(&peer.next().await.unwrap().unwrap()[..], b"B");
            peer.send(Bytes::from_static(b"ack-A")).await.unwrap();
            assert_eq!(&first.await.unwrap()[..], b"ack-A");
            if ack_current {
                peer.send(Bytes::from_static(b"ack-B")).await.unwrap();
                assert_eq!(&(&mut second).await.unwrap()[..], b"ack-B");
            }
            drop(peer);
            let mut wire = Framed::new(second_peer, LengthDelimitedCodec::new());
            if !ack_current {
                assert_eq!(&wire.next().await.unwrap().unwrap()[..], b"B");
                wire.send(Bytes::from_static(b"retry-B")).await.unwrap();
                assert_eq!(&second.await.unwrap()[..], b"retry-B");
            }
            assert_eq!(&wire.next().await.unwrap().unwrap()[..], b"C");
            wire.send(Bytes::from_static(b"ack-C")).await.unwrap();
            assert_eq!(&third.await.unwrap()[..], b"ack-C");
            drop(wire);
            task.await.unwrap();
        }
    })
    .await
    .expect("stalled flush blocked ACK processing or EOF recovery");
}

#[tokio::test]
async fn cancellation_pruning_spans_multiple_short_connection_attempts() {
    timeout(Duration::from_secs(5), async {
        let (tx, mut connection) = connection();
        let burst = CONNECTION_QUEUE_CAPACITY / 4;
        for _ in 0..8 {
            let (release, wait) = oneshot::channel();
            let producer = async {
                let mut live = Vec::new();
                for _ in 0..burst {
                    live.push(enqueue(&tx, b"later cancelled").await);
                }
                while tx.capacity() != CONNECTION_QUEUE_CAPACITY {
                    tokio::task::yield_now().await;
                }
                release.send(()).unwrap();
                live
            };
            let (result, live) = tokio::join!(connection.wait_for_io(wait), producer);
            result.unwrap();
            drop(live);
        }
        // The last burst was still live at the most recent pruning pass.
        assert_eq!(connection.buffer.len(), burst);
    })
    .await
    .expect("connection waiter did not accept a complete burst");
}
