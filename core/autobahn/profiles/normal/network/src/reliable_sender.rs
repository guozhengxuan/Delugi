// Copyright(C) Facebook, Inc. and its affiliates.
use crate::error::NetworkError;
use bytes::Bytes;
use futures::sink::SinkExt as _;
use futures::stream::StreamExt as _;
use log::{info, warn};
use rand::prelude::SliceRandom as _;
use rand::rngs::SmallRng;
use rand::SeedableRng as _;
use std::cmp::min;
use std::collections::{HashMap, VecDeque};
use std::fmt::Debug;
use std::future::{poll_fn, Future};
use std::net::SocketAddr;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::mpsc::{channel, Receiver, Sender};
use tokio::sync::oneshot;
use tokio::time::{sleep, Duration};
use tokio_util::codec::{Framed, LengthDelimitedCodec};

#[cfg(test)]
#[path = "tests/reliable_sender_tests.rs"]
pub mod reliable_sender_tests;

#[cfg(test)]
#[path = "../../../../peer_backpressure_tests.rs"]
mod peer_backpressure_tests;

const CONNECTION_QUEUE_CAPACITY: usize = 1_000;

/// Convenient alias for cancel handlers returned to the caller task.
pub type CancelHandler = oneshot::Receiver<Bytes>;

/// We keep alive one TCP connection per peer, each connection is handled by a separate task (called `Connection`).
/// We communicate with our 'connections' through a dedicated channel kept by the HashMap called `connections`.
/// This sender is 'reliable' in the sense that it keeps trying to re-transmit messages for which it didn't
/// receive an ACK back (until they succeed or are canceled).
pub struct ReliableSender {
    /// A map holding the channels to our connections.
    connections: HashMap<SocketAddr, Sender<InnerMessage>>,
    /// Small RNG just used to shuffle nodes and randomize connections (not crypto related).
    rng: SmallRng,
}

impl std::default::Default for ReliableSender {
    fn default() -> Self {
        Self::new()
    }
}

impl ReliableSender {
    pub fn new() -> Self {
        Self {
            connections: HashMap::new(),
            rng: SmallRng::from_entropy(),
        }
    }

    /// Start the same peer tasks used by send(), without emitting dummy
    /// application messages or waiting on an offline peer.
    pub fn preconnect(&mut self, addresses: impl IntoIterator<Item = SocketAddr>) {
        for address in addresses {
            self.connections.entry(address).or_insert_with(|| Self::spawn_connection(address));
        }
    }

    /// Helper function to spawn a new connection.
    fn spawn_connection(address: SocketAddr) -> Sender<InnerMessage> {
        let (tx, rx) = channel(CONNECTION_QUEUE_CAPACITY);
        Connection::spawn(address, rx);
        tx
    }

    /// Reliably send a message to a specific address.
    pub async fn send(&mut self, address: SocketAddr, data: Bytes) -> CancelHandler {
        let (sender, receiver) = oneshot::channel();
        self.connections
            .entry(address)
            .or_insert_with(|| Self::spawn_connection(address))
            .send(InnerMessage {
                data,
                cancel_handler: sender,
            })
            .await
            .expect("Failed to send internal message");
        receiver
    }

    /// Broadcast the message to all specified addresses in a reliable manner. It returns a vector of
    /// cancel handlers ordered as the input `addresses` vector.
    pub async fn broadcast(
        &mut self,
        addresses: Vec<SocketAddr>,
        data: Bytes,
    ) -> Vec<CancelHandler> {
        let mut handlers = Vec::new();
        for address in addresses {
            let handler = self.send(address, data.clone()).await;
            handlers.push(handler);
        }
        handlers
    }

    /// Pick a few addresses at random (specified by `nodes`) and send the message only to them.
    /// It returns a vector of cancel handlers with no specific order.
    pub async fn lucky_broadcast(
        &mut self,
        mut addresses: Vec<SocketAddr>,
        data: Bytes,
        nodes: usize,
    ) -> Vec<CancelHandler> {
        addresses.shuffle(&mut self.rng);
        addresses.truncate(nodes);
        self.broadcast(addresses, data).await
    }
}

/// Simple message used by `ReliableSender` to communicate with its connections.
#[derive(Debug)]
struct InnerMessage {
    /// The data to transmit.
    data: Bytes,
    /// The cancel handler allowing the caller task to cancel the transmission of this message
    /// and to be notified of its successfully transmission.
    cancel_handler: oneshot::Sender<Bytes>,
}

/// A connection is responsible to reliably establish (and keep alive) a connection with a single peer.
struct Connection {
    /// The destination address.
    address: SocketAddr,
    /// Channel from which the connection receives its commands.
    receiver: Receiver<InnerMessage>,
    /// The initial delay to wait before re-attempting a connection (in ms).
    retry_delay: u64,
    /// Buffer keeping all messages that need to be re-transmitted.
    buffer: VecDeque<(Bytes, oneshot::Sender<Bytes>)>,
    enqueues_since_prune: usize,
}

impl Connection {
    fn spawn(address: SocketAddr, receiver: Receiver<InnerMessage>) {
        tokio::spawn(async move {
            Self {
                address,
                receiver,
                retry_delay: 200,
                buffer: VecDeque::new(),
                enqueues_since_prune: 0,
            }
            .run()
            .await;
        });
    }

    fn enqueue(&mut self, message: InnerMessage) {
        if !message.cancel_handler.is_closed() {
            self.buffer.push_back((message.data, message.cancel_handler));
        }
        self.enqueues_since_prune += 1;
        if self.enqueues_since_prune == CONNECTION_QUEUE_CAPACITY {
            self.buffer.retain(|(_, handler)| !handler.is_closed());
            self.enqueues_since_prune = 0;
        }
    }

    // Keep accepting commands for this peer while a connect or retry delay is pending. The existing FIFO owns unacknowledged messages until ACK or cancellation.
    async fn wait_for_io<F: Future>(&mut self, io: F) -> F::Output {
        tokio::pin!(io);
        loop {
            tokio::select! {
                biased;
                result = &mut io => return result,
                Some(message) = self.receiver.recv() => self.enqueue(message),
            }
        }
    }

    /// Main loop trying to connect to the peer and transmit messages.
    async fn run(&mut self) {
        let mut delay = self.retry_delay;
        let mut retry = 0;
        loop {
            match self.wait_for_io(TcpStream::connect(self.address)).await {
                Ok(stream) => {
                    info!("Outgoing connection established with {}", self.address);

                    // Reset the delay.
                    delay = self.retry_delay;
                    retry = 0;

                    // Try to transmit all messages in the buffer and keep transmitting incoming messages.
                    // The following function only returns if there is an error.
                    let error = self.keep_alive(crate::observer::CountedStream(stream)).await;
                    warn!("{}", error);
                }
                Err(e) => {
                    warn!("{}", NetworkError::FailedToConnect(self.address, retry, e));
                    self.wait_for_io(sleep(Duration::from_millis(delay))).await;
                    delay = min(2 * delay, 60_000);
                    retry += 1;
                }
            }
        }
    }

    /// Drive the two directions independently, including during a partial frame flush.
    async fn keep_alive<T: AsyncRead + AsyncWrite + Unpin>(&mut self, stream: T) -> NetworkError {
        let mut pending_replies: VecDeque<(Bytes, oneshot::Sender<Bytes>)> = VecDeque::new();
        let (mut writer, mut reader) = Framed::new(stream, LengthDelimitedCodec::new()).split();
        let mut flushing = false;
        let error = loop {
            // All partially written bytes stay in the sink between polls. A submitted
            // frame enters pending_replies before polling flush: the peer can ACK it
            // even if our local flush has not yet returned.
            let write_ready = poll_fn(|cx| {
                if flushing {
                    writer.poll_flush_unpin(cx)
                } else {
                    writer.poll_ready_unpin(cx)
                }
            });
            tokio::select! {
                biased;
                response = reader.next() => {
                    let ack = match response {
                        Some(Ok(ack)) => ack,
                        _ => break NetworkError::FailedToReceiveAck(self.address),
                    };
                    match pending_replies.pop_front() {
                        Some((_, handler)) => { let _ = handler.send(ack.freeze()); }
                        None => break NetworkError::UnexpectedAck(self.address),
                    }
                }
                result = write_ready, if flushing || !self.buffer.is_empty() => {
                    if let Err(error) = result {
                        break NetworkError::FailedToSendMessage(self.address, error);
                    }
                    if flushing {
                        flushing = false;
                        continue;
                    }
                    let (data, handler) = self.buffer.pop_front().expect("buffer checked above");
                    if handler.is_closed() {
                        continue;
                    }
                    if let Err(error) = writer.start_send_unpin(data.clone()) {
                        self.buffer.push_front((data, handler));
                        break NetworkError::FailedToSendMessage(self.address, error);
                    }
                    pending_replies.push_back((data, handler));
                    flushing = true;
                }
                Some(message) = self.receiver.recv() => self.enqueue(message),
            }
        };

        // If we reach this code, it means something went wrong. Put the messages for which we didn't receive an ACK
        // back into the sending buffer, we will try to send them again once we manage to establish a new connection.
        while let Some(message) = pending_replies.pop_back() {
            self.buffer.push_front(message);
        }
        error
    }
}
