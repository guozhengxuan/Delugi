use super::*;
use futures::{SinkExt, StreamExt};
use tokio::net::TcpListener;
use tokio::time::timeout;

#[tokio::test]
async fn stalled_peer_leaves_healthy_peer_live_and_replays_in_order() {
    timeout(Duration::from_secs(10), async {
        let healthy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let late = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let healthy_address = healthy.local_addr().unwrap();
        let late_address = late.local_addr().unwrap();
        let mut sender = ReliableSender::new();

        // Hold the exact wait used for connect, backoff and writes. Release it only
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
