// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    ops::Range,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use futures::{
    future::{select, select_all, Either},
    FutureExt,
};
use rand::{prelude::ThreadRng, Rng};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf},
    net::{TcpListener, TcpSocket, TcpStream},
    runtime::Handle,
    select,
    sync::mpsc,
    time::Instant,
};

use crate::{
    committee::Committee,
    config::{NodeParameters, NodePublicConfig, PortMode},
    crypto::Signer,
    data::Data,
    metrics::{print_network_address_table, Metrics},
    runtime,
    stat::HistogramSender,
    types::{AuthorityIndex, BlockReference, RoundNumber, StatementBlock},
};

// Counts completed socket operations, including partial progress before a later failure.
// This wrapper is used only for replica streams; metrics HTTP traffic is excluded.
struct MeteredStream<T> {
    inner: T,
    written: prometheus::IntCounter,
    read: prometheus::IntCounter,
}

impl<T> MeteredStream<T> {
    fn new(inner: T, metrics: &Metrics) -> Self {
        Self {
            inner,
            written: metrics.benchmark_tcp_written_bytes.clone(),
            read: metrics.benchmark_tcp_read_bytes.clone(),
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for MeteredStream<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        this.read.inc_by((buf.filled().len() - before) as u64);
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for MeteredStream<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(count)) = &result {
            this.written.inc_by(*count as u64);
        }
        result
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

const PING_INTERVAL: Duration = Duration::from_secs(30);
const EXPLICIT_HANDSHAKE_DOMAIN: &[u8] = b"MYSTICETI-PEER-HANDSHAKE-V1";

fn explicit_handshake_preimage(from_id: u64, to_id: u64) -> [u8; 43] {
    let mut out = [0u8; 43];
    out[..27].copy_from_slice(EXPLICIT_HANDSHAKE_DOMAIN);
    out[27..35].copy_from_slice(&from_id.to_be_bytes());
    out[35..43].copy_from_slice(&to_id.to_be_bytes());
    out
}

#[derive(Debug, Serialize, Deserialize)]
pub enum NetworkMessage {
    SubscribeOwnFrom(RoundNumber), // subscribe from round number excluding
    Block(Data<StatementBlock>),
    /// Request a few specific block references (this is not indented for large requests).
    RequestBlocks(Vec<BlockReference>),
    /// Indicate that a requested block is not found.
    BlockNotFound(Vec<BlockReference>),
}

pub struct Network {
    connection_receiver: mpsc::Receiver<Connection>,
}

pub struct Connection {
    pub peer_id: usize,
    pub sender: mpsc::Sender<NetworkMessage>,
    pub receiver: mpsc::Receiver<NetworkMessage>,
}

impl Network {
    pub fn new_from_raw(connection_receiver: mpsc::Receiver<Connection>) -> Self {
        Self {
            connection_receiver,
        }
    }

    pub fn from_duplex_mesh(
        committee_size: usize,
        parameters: &NodeParameters,
        metrics: &[Arc<Metrics>],
        active_authorities: Option<&std::collections::HashSet<usize>>,
    ) -> Vec<Self> {
        assert_eq!(committee_size, metrics.len());
        let cap = parameters.connection_channel_capacity.max(1);
        let max_frame = parameters.max_network_frame_bytes.max(1024);
        let ping_interval = parameters.ping_interval.max(Duration::from_millis(50));
        let handle = Handle::current();

        let mut tx_by_node = Vec::with_capacity(committee_size);
        let mut nets = Vec::with_capacity(committee_size);
        for _ in 0..committee_size {
            let (tx, rx) = mpsc::channel(cap.max(committee_size * 2));
            tx_by_node.push(tx);
            nets.push(Self {
                connection_receiver: rx,
            });
        }

        for i in 0..committee_size {
            for j in (i + 1)..committee_size {
                if let Some(active) = active_authorities {
                    if !active.contains(&i) || !active.contains(&j) {
                        continue;
                    }
                }
                let (stream_ij, stream_ji) = tokio::io::duplex((max_frame as usize).min(256 * 1024));
                let metered_ij = MeteredStream::new(stream_ij, &metrics[i]);
                let metered_ji = MeteredStream::new(stream_ji, &metrics[j]);

                let tx_i = tx_by_node[i].clone();
                let lat_ij = metrics[i]
                    .connection_latency_sender
                    .get(j)
                    .expect("missing latency_sender")
                    .clone();
                handle.spawn(async move {
                    let (in_s, in_r) = mpsc::channel(cap);
                    let (out_s, out_r) = mpsc::channel(cap);
                    if tx_i
                        .send(Connection {
                            peer_id: j,
                            sender: out_s,
                            receiver: in_r,
                        })
                        .await
                        .is_ok()
                    {
                        let wc = WorkerConnection {
                            sender: in_s,
                            receiver: out_r,
                            peer_id: j,
                            latency_sender: lat_ij,
                        };
                        let _ =
                            Worker::handle_generic_stream(metered_ij, wc, max_frame, ping_interval)
                                .await;
                    }
                });

                let tx_j = tx_by_node[j].clone();
                let lat_ji = metrics[j]
                    .connection_latency_sender
                    .get(i)
                    .expect("missing latency_sender")
                    .clone();
                handle.spawn(async move {
                    let (in_s, in_r) = mpsc::channel(cap);
                    let (out_s, out_r) = mpsc::channel(cap);
                    if tx_j
                        .send(Connection {
                            peer_id: i,
                            sender: out_s,
                            receiver: in_r,
                        })
                        .await
                        .is_ok()
                    {
                        let wc = WorkerConnection {
                            sender: in_s,
                            receiver: out_r,
                            peer_id: i,
                            latency_sender: lat_ji,
                        };
                        let _ =
                            Worker::handle_generic_stream(metered_ji, wc, max_frame, ping_interval)
                                .await;
                    }
                });
            }
        }
        nets
    }

    pub async fn load(
        parameters: &NodePublicConfig,
        our_id: AuthorityIndex,
        local_addr: SocketAddr,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self::load_with_auth(parameters, None, None, our_id, local_addr, metrics).await
    }

    pub async fn load_with_auth(
        parameters: &NodePublicConfig,
        committee: Option<Arc<Committee>>,
        signer: Option<Arc<Signer>>,
        our_id: AuthorityIndex,
        local_addr: SocketAddr,
        metrics: Arc<Metrics>,
    ) -> Self {
        let addresses = parameters.all_network_addresses().collect::<Vec<_>>();
        print_network_address_table(&addresses);
        Self::from_socket_addresses_with_params(
            &addresses,
            &parameters.parameters,
            committee,
            signer,
            our_id as usize,
            local_addr,
            metrics,
        )
        .await
    }

    pub fn connection_receiver(&mut self) -> &mut mpsc::Receiver<Connection> {
        &mut self.connection_receiver
    }

    pub async fn from_socket_addresses(
        addresses: &[SocketAddr],
        our_id: usize,
        local_addr: SocketAddr,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self::from_socket_addresses_with_params(
            addresses,
            &NodeParameters::default(),
            None,
            None,
            our_id,
            local_addr,
            metrics,
        )
        .await
    }

    pub async fn from_socket_addresses_with_params(
        addresses: &[SocketAddr],
        params: &NodeParameters,
        committee: Option<Arc<Committee>>,
        signer: Option<Arc<Signer>>,
        our_id: usize,
        local_addr: SocketAddr,
        metrics: Arc<Metrics>,
    ) -> Self {
        if our_id >= addresses.len() {
            panic!(
                "our_id {our_id} is larger then address length {}",
                addresses.len()
            );
        }
        let server = TcpListener::bind(local_addr)
            .await
            .expect("Failed to bind to local socket");
        let mut worker_senders_by_addr: HashMap<SocketAddr, mpsc::UnboundedSender<TcpStream>> =
            HashMap::default();
        let mut worker_senders_by_id: HashMap<usize, mpsc::UnboundedSender<TcpStream>> =
            HashMap::default();
        let handle = Handle::current();
        let cap = params.connection_channel_capacity.max(1);
        let (connection_sender, connection_receiver) = mpsc::channel(cap);
        let delay_min = params.reconnect_delay_min;
        let delay_max = params.reconnect_delay_max.max(delay_min + Duration::from_millis(1));
        for (id, address) in addresses.iter().enumerate() {
            if id == our_id {
                continue;
            }
            let (sender, receiver) = mpsc::unbounded_channel();
            assert!(
                worker_senders_by_addr.insert(*address, sender.clone()).is_none(),
                "Duplicated address {} in list",
                address
            );
            worker_senders_by_id.insert(id, sender);
            handle.spawn(
                Worker {
                    peer: *address,
                    our_id,
                    peer_id: id,
                    port_mode: params.port_mode,
                    signer: signer.clone(),
                    max_frame_size: params.max_network_frame_bytes.max(1024),
                    channel_capacity: cap,
                    ping_interval: params.ping_interval.max(Duration::from_millis(50)),
                    reconnect_delay_min: delay_min,
                    reconnect_delay_max: delay_max,
                    connection_sender: connection_sender.clone(),
                    bind_addr: if params.port_mode == PortMode::NativePort10x {
                        Some(bind_addr(local_addr))
                    } else {
                        None
                    },
                    active_immediately: id < our_id,
                    metrics: metrics.clone(),
                    latency_sender: metrics.connection_latency_sender.get(id).expect("Can not locate connection_latency_sender metric - did you initialize metrics with correct committee?").clone()
                }
                .run(receiver),
            );
        }
        handle.spawn(
            Server {
                server,
                our_id,
                port_mode: params.port_mode,
                committee,
                worker_senders_by_addr,
                worker_senders_by_id,
            }
            .run(),
        );
        Self {
            connection_receiver,
        }
    }
}

struct Server {
    server: TcpListener,
    our_id: usize,
    port_mode: PortMode,
    committee: Option<Arc<Committee>>,
    worker_senders_by_addr: HashMap<SocketAddr, mpsc::UnboundedSender<TcpStream>>,
    worker_senders_by_id: HashMap<usize, mpsc::UnboundedSender<TcpStream>>,
}

impl Server {
    async fn run(self) {
        loop {
            let Ok((mut socket, remote_peer)) = self.server.accept().await else {
                continue;
            };
            match self.port_mode {
                PortMode::NativePort10x => {
                    let remote_peer = remote_to_local_port(remote_peer);
                    if let Some(sender) = self.worker_senders_by_addr.get(&remote_peer) {
                        sender.send(socket).ok();
                    } else {
                        tracing::warn!("Dropping connection from unknown peer {remote_peer}");
                    }
                }
                PortMode::ExplicitSigned => {
                    let committee = self.committee.clone();
                    let senders = self.worker_senders_by_id.clone();
                    let our_id = self.our_id;
                    tokio::spawn(async move {
                        let Ok(magic) = socket.read_u64().await else { return };
                        if magic != Worker::ACTIVE_HANDSHAKE_EXPLICIT {
                            tracing::warn!("Invalid explicit handshake magic: {magic}");
                            return;
                        }
                        let Ok(remote_id) = socket.read_u64().await else { return };
                        let Ok(target_id) = socket.read_u64().await else { return };
                        if target_id != our_id as u64 {
                            tracing::warn!("Mismatched handshake target {target_id} != {our_id}");
                            return;
                        }
                        let mut sig = [0u8; 64];
                        if socket.read_exact(&mut sig).await.is_err() {
                            return;
                        }
                        if let Some(c) = committee {
                            let Some(pk) = c.get_public_key(remote_id) else {
                                tracing::warn!("Unknown peer authority {remote_id}");
                                return;
                            };
                            let preimage = explicit_handshake_preimage(remote_id, target_id);
                            if pk.verify_message(&preimage, &sig).is_err() {
                                tracing::warn!("Invalid explicit peer signature from {remote_id}");
                                return;
                            }
                        }
                        if let Some(sender) = senders.get(&(remote_id as usize)) {
                            sender.send(socket).ok();
                        }
                    });
                }
            }
        }
    }
}

// just ignore these two functions for now :)
fn remote_to_local_port(mut remote_peer: SocketAddr) -> SocketAddr {
    match &mut remote_peer {
        SocketAddr::V4(v4) => {
            v4.set_port(v4.port() / 10);
        }
        SocketAddr::V6(v6) => {
            v6.set_port(v6.port() / 10);
        }
    }
    remote_peer
}

fn bind_addr(mut local_peer: SocketAddr) -> SocketAddr {
    match &mut local_peer {
        SocketAddr::V4(v4) => {
            v4.set_port(v4.port() * 10);
        }
        SocketAddr::V6(v6) => {
            v6.set_port(v6.port() * 10);
        }
    }
    local_peer
}

struct Worker {
    metrics: Arc<Metrics>,
    peer: SocketAddr,
    our_id: usize,
    peer_id: usize,
    port_mode: PortMode,
    signer: Option<Arc<Signer>>,
    max_frame_size: u32,
    channel_capacity: usize,
    ping_interval: Duration,
    reconnect_delay_min: Duration,
    reconnect_delay_max: Duration,
    connection_sender: mpsc::Sender<Connection>,
    bind_addr: Option<SocketAddr>,
    active_immediately: bool,
    latency_sender: HistogramSender<Duration>,
}

struct WorkerConnection {
    sender: mpsc::Sender<NetworkMessage>,
    receiver: mpsc::Receiver<NetworkMessage>,
    peer_id: usize,
    latency_sender: HistogramSender<Duration>,
}

impl Worker {
    const ACTIVE_HANDSHAKE: u64 = 0xFEFE0000;
    const ACTIVE_HANDSHAKE_EXPLICIT: u64 = 0xFEFE0001;
    const PASSIVE_HANDSHAKE: u64 = 0x0000AEAE;
    const MAX_SIZE: u32 = 16 * 1024 * 1024;

    async fn run(self, mut receiver: mpsc::UnboundedReceiver<TcpStream>) -> Option<()> {
        let initial_delay = if self.active_immediately {
            Duration::ZERO
        } else {
            sample_delay(self.reconnect_delay_min..self.reconnect_delay_max)
        };
        let mut work = self.connect_and_handle(initial_delay, self.peer).boxed();
        loop {
            match select(work, receiver.recv().boxed()).await {
                Either::Left((_work, _receiver)) => {
                    let delay = sample_delay(self.reconnect_delay_min..self.reconnect_delay_max);
                    work = self.connect_and_handle(delay, self.peer).boxed();
                }
                Either::Right((received, _work)) => {
                    if let Some(received) = received {
                        tracing::debug!("Replaced connection for {}", self.peer_id);
                        work = self.handle_passive_stream(received).boxed();
                    } else {
                        // Channel closed, server is terminated
                        return None;
                    }
                }
            }
        }
    }

    async fn connect_and_handle(&self, delay: Duration, peer: SocketAddr) -> io::Result<()> {
        // this is critical to avoid race between active and passive connections
        runtime::sleep(delay).await;
        let stream = loop {
            let connect_res = if let Some(bind_addr) = self.bind_addr {
                let socket = if bind_addr.is_ipv4() {
                    TcpSocket::new_v4().unwrap()
                } else {
                    TcpSocket::new_v6().unwrap()
                };
                socket.set_reuseport(true).unwrap();
                socket.bind(bind_addr).unwrap();
                socket.connect(peer).await
            } else {
                TcpStream::connect(peer).await
            };
            match connect_res {
                Ok(stream) => break stream,
                Err(_err) => {
                    tokio::time::sleep(self.reconnect_delay_min.max(Duration::from_millis(20)))
                        .await;
                }
            }
        };
        stream.set_nodelay(true)?;
        let mut stream = MeteredStream::new(stream, &self.metrics);
        match self.port_mode {
            PortMode::NativePort10x => {
                stream.write_u64(Self::ACTIVE_HANDSHAKE).await?;
            }
            PortMode::ExplicitSigned => {
                stream.write_u64(Self::ACTIVE_HANDSHAKE_EXPLICIT).await?;
                stream.write_u64(self.our_id as u64).await?;
                stream.write_u64(self.peer_id as u64).await?;
                let sig = if let Some(s) = &self.signer {
                    let preimage =
                        explicit_handshake_preimage(self.our_id as u64, self.peer_id as u64);
                    s.sign_message(&preimage)
                } else {
                    [0u8; 64]
                };
                stream.write_all(&sig).await?;
            }
        }
        let handshake = stream.read_u64().await?;
        if handshake != Self::PASSIVE_HANDSHAKE {
            tracing::warn!("Invalid passive handshake: {handshake}");
            return Ok(());
        }
        let Some(connection) = self.make_connection().await else {
            // todo - pass signal to break the main loop
            return Ok(());
        };
        Self::handle_generic_stream(stream, connection, self.max_frame_size, self.ping_interval)
            .await
    }

    async fn handle_passive_stream(&self, stream: TcpStream) -> io::Result<()> {
        stream.set_nodelay(true)?;
        let mut stream = MeteredStream::new(stream, &self.metrics);
        stream.write_u64(Self::PASSIVE_HANDSHAKE).await?;
        if self.port_mode == PortMode::NativePort10x {
            let handshake = stream.read_u64().await?;
            if handshake != Self::ACTIVE_HANDSHAKE {
                tracing::warn!("Invalid active handshake: {handshake}");
                return Ok(());
            }
        }
        let Some(connection) = self.make_connection().await else {
            // todo - pass signal to break the main loop
            return Ok(());
        };
        Self::handle_generic_stream(stream, connection, self.max_frame_size, self.ping_interval)
            .await
    }

    #[allow(dead_code)]
    async fn handle_stream(
        stream: MeteredStream<TcpStream>,
        connection: WorkerConnection,
    ) -> io::Result<()> {
        Self::handle_generic_stream(stream, connection, Self::MAX_SIZE, PING_INTERVAL).await
    }

    async fn handle_generic_stream<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        stream: MeteredStream<S>,
        connection: WorkerConnection,
        max_frame_size: u32,
        ping_interval: Duration,
    ) -> io::Result<()> {
        let WorkerConnection {
            sender,
            receiver,
            peer_id,
            latency_sender,
        } = connection;
        tracing::debug!("Connected to {}", peer_id);
        let (reader, writer) = tokio::io::split(stream);
        let (pong_sender, pong_receiver) = mpsc::channel(16);
        let write_fut = Self::handle_write_stream(
            writer,
            receiver,
            pong_receiver,
            latency_sender,
            peer_id,
            ping_interval,
            max_frame_size,
        )
        .boxed();
        let read_fut =
            Self::handle_read_stream(reader, sender, pong_sender, max_frame_size).boxed();
        let (r, _, _) = select_all([write_fut, read_fut]).await;
        tracing::debug!("Disconnected from {}", peer_id);
        r
    }

    async fn handle_write_stream<S: AsyncRead + AsyncWrite + Unpin>(
        mut writer: WriteHalf<MeteredStream<S>>,
        mut receiver: mpsc::Receiver<NetworkMessage>,
        mut pong_receiver: mpsc::Receiver<i64>,
        latency_sender: HistogramSender<Duration>,
        peer_id: usize,
        ping_interval: Duration,
        max_frame_size: u32,
    ) -> io::Result<()> {
        let start = Instant::now();
        let mut ping_deadline = start + ping_interval;
        loop {
            select! {
                _deadline = tokio::time::sleep_until(ping_deadline) => {
                    ping_deadline += ping_interval;
                    let ping_time = start.elapsed().as_micros() as i64;
                    // because we wait for PING_INTERVAL the interval it can't be 0
                    assert!(ping_time > 0);
                    let ping = encode_ping(ping_time);
                    writer.write_all(&ping).await?;
                }
                received = pong_receiver.recv() => {
                    // We have an embedded ping-pong protocol for measuring RTT:
                    //
                    // Every PING_INTERVAL node emits a "ping", positive number encoding some local time
                    // On receiving positive ping, node replies with "pong" which is negative number (e.g. "ping".neg())
                    // On receiving negative number we can calculate RTT(by negating it again and getting original ping time)
                    // todo - we trust remote peer here, might want to enforce ping (not critical for safety though)

                    let Some(ping) = received else {return Ok(())}; // todo - pass signal? (pong_sender closed)
                    if ping == 0 {
                        tracing::warn!("Invalid ping: {ping}");
                        return Ok(());
                    }
                    if ping > 0 {
                        match ping.checked_neg() {
                            Some(pong) => {
                                let pong = encode_ping(pong);
                                writer.write_all(&pong).await?;
                            },
                            None => {
                                tracing::warn!("Invalid ping: {ping}");
                                return Ok(());
                            }
                        }
                    } else {
                        match ping.checked_neg().and_then(|n|u64::try_from(n).ok()) {
                            Some(our_ping) => {
                                let time = start.elapsed().as_micros() as u64;
                                match time.checked_sub(our_ping) {
                                    Some(delay) => {
                                        latency_sender.observe(Duration::from_micros(delay));
                                    },
                                    None => {
                                        tracing::warn!("Invalid ping: {ping}, greater then current time {time}");
                                        return Ok(());
                                    }
                                }

                            },
                            None => {
                                tracing::warn!("Invalid pong: {ping}");
                                return Ok(());
                            }
                        }
                    }
                }
                received = receiver.recv() => {
                    // todo - pass signal to break main loop
                    let Some(message) = received else {return Ok(())};
                    let serialized = bincode::serialize(&message).expect("Serialization should not fail");
                    if serialized.len() > max_frame_size as usize {
                        return Err(io::Error::new(io::ErrorKind::InvalidData,
                            format!("outbound Mysticeti frame {} exceeds {max_frame_size}", serialized.len())));
                    }
                    if let NetworkMessage::Block(block) = &message {
                        let faulty_author = std::env::var("BENCHMARK_FAULT_AUTHOR").ok().and_then(|x| x.parse::<u64>().ok());
                        if faulty_author == Some(block.author()) && !benchmark_fault::permit("own_signed_block", &peer_id.to_string(), serialized.len()) { continue; }
                    }
                    writer.write_u32(serialized.len() as u32).await?;
                    writer.write_all(&serialized).await?;
                }
            }
        }
    }

    async fn handle_read_stream<S: AsyncRead + AsyncWrite + Unpin>(
        mut stream: ReadHalf<MeteredStream<S>>,
        sender: mpsc::Sender<NetworkMessage>,
        pong_sender: mpsc::Sender<i64>,
        max_frame_size: u32,
    ) -> io::Result<()> {
        // stdlib has a special fast implementation for generating n-size byte vectors,
        // see impl SpecFromElem for u8
        let mut buf = vec![0u8; max_frame_size as usize].into_boxed_slice();
        loop {
            let size = stream.read_u32().await?;
            if size > max_frame_size {
                tracing::warn!("Invalid size: {size}");
                return Ok(());
            }
            if size == 0 {
                // ping message
                let buf = &mut buf[..PING_SIZE - 4 /*Already read size(u32)*/];
                let read = stream.read_exact(buf).await?;
                assert_eq!(read, buf.len());
                let pong = decode_ping(buf);
                if pong_sender.send(pong).await.is_err() {
                    return Ok(()); // write stream closed
                }
                continue;
            }
            let buf = &mut buf[..size as usize];
            let read = stream.read_exact(buf).await?;
            assert_eq!(read, buf.len());
            match bincode::deserialize::<NetworkMessage>(buf) {
                Ok(message) => {
                    if sender.send(message).await.is_err() {
                        // todo - pass signal to break main loop
                        return Ok(());
                    }
                }
                Err(err) => {
                    tracing::warn!("Failed to deserialize: {}", err);
                    return Ok(());
                }
            }
        }
    }

    async fn make_connection(&self) -> Option<WorkerConnection> {
        let cap = self.channel_capacity.max(1);
        let (network_in_sender, network_in_receiver) = mpsc::channel(cap);
        let (network_out_sender, network_out_receiver) = mpsc::channel(cap);
        let connection = Connection {
            peer_id: self.peer_id,
            sender: network_out_sender,
            receiver: network_in_receiver,
        };
        self.connection_sender.send(connection).await.ok()?;
        Some(WorkerConnection {
            sender: network_in_sender,
            receiver: network_out_receiver,
            peer_id: self.peer_id,
            latency_sender: self.latency_sender.clone(),
        })
    }
}

fn sample_delay(range: Range<Duration>) -> Duration {
    ThreadRng::default().gen_range(range)
}

const PING_SIZE: usize = 12;
fn encode_ping(message: i64) -> [u8; PING_SIZE] {
    let mut m = [0u8; 12];
    m[4..].copy_from_slice(&message.to_le_bytes());
    m
}

fn decode_ping(message: &[u8]) -> i64 {
    let mut m = [0u8; 8];
    m.copy_from_slice(message); // asserts message.len() == 8
    i64::from_le_bytes(m)
}

#[cfg(test)]
mod test {
    use std::collections::HashSet;

    use prometheus::Registry;

    use crate::{committee::Committee, metrics::Metrics, test_util::networks_and_addresses};

    #[tokio::test]
    async fn benchmark_byte_counters_include_partial_io_and_eof() {
        use super::MeteredStream;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (left, mut right) = tokio::io::duplex(3);
        let (metrics, _) = Metrics::new(&Registry::default(), None);
        let mut left = MeteredStream::new(left, &metrics);
        let sending = tokio::spawn(async move {
            left.write_all(b"123456789").await.unwrap();
            left.shutdown().await.unwrap();
            let mut response = Vec::new();
            left.read_to_end(&mut response).await.unwrap();
            response
        });
        let mut request = Vec::new();
        right.read_to_end(&mut request).await.unwrap();
        assert_eq!(request, b"123456789");
        right.write_all(b"abcd").await.unwrap();
        right.shutdown().await.unwrap();
        assert_eq!(sending.await.unwrap(), b"abcd");
        assert_eq!(metrics.benchmark_tcp_written_bytes.get(), 9);
        assert_eq!(metrics.benchmark_tcp_read_bytes.get(), 4);
    }

    #[tokio::test]
    async fn benchmark_failed_write_does_not_count_requested_bytes() {
        use super::MeteredStream;
        use tokio::io::AsyncWriteExt;
        let (left, right) = tokio::io::duplex(3);
        let (metrics, _) = Metrics::new(&Registry::default(), None);
        let mut left = MeteredStream::new(left, &metrics);
        drop(right);
        assert!(left.write_all(b"not-written").await.is_err());
        assert_eq!(metrics.benchmark_tcp_written_bytes.get(), 0);
    }

    #[ignore]
    #[tokio::test]
    async fn network_connect_test() {
        let committee = Committee::new_test(vec![1, 1, 1]);
        let metrics: Vec<_> = committee
            .authorities()
            .map(|_| Metrics::new(&Registry::default(), Some(&committee)).0)
            .collect();
        let (networks, addresses) = networks_and_addresses(&metrics).await;
        for (mut network, address) in networks.into_iter().zip(addresses.iter()) {
            let mut waiting_peers: HashSet<_> = HashSet::from_iter(addresses.iter().copied());
            waiting_peers.remove(address);
            while let Some(connection) = network.connection_receiver.recv().await {
                let peer = &addresses[connection.peer_id];
                eprintln!("{address} connected to {peer}");
                waiting_peers.remove(peer);
                if waiting_peers.len() == 0 {
                    break;
                }
            }
        }
    }
}

pub mod benchmark_fault {
// Copied verbatim into each native transport module. Only a configured faulty
// sender invokes this on native payload/publication units. It does not edit data,
// quorum predicates, honest custody, or native request/recovery algorithms.
use std::{collections::HashSet, fs, io::Write, os::raw::{c_int,c_long}, path::PathBuf,
    sync::{Mutex,OnceLock}};
#[repr(C)] struct Timespec { tv_sec:c_long, tv_nsec:c_long }
extern "C" { fn clock_gettime(id:c_int, time:*mut Timespec)->c_int; }
#[cfg(target_os="linux")] const CLOCK:c_int=1;
#[cfg(target_os="macos")] const CLOCK:c_int=6;
pub fn monotonic_ns()->u64 { let mut ts=Timespec{tv_sec:0,tv_nsec:0};assert_eq!(unsafe{clock_gettime(CLOCK,&mut ts)},0);ts.tv_sec as u64*1_000_000_000+ts.tv_nsec as u64 }
struct Config { control:PathBuf, log:PathBuf, allowed:HashSet<String>, repair:bool }
static CONFIG:OnceLock<Option<Config>>=OnceLock::new();
static INTERVAL:OnceLock<(u64,u64)>=OnceLock::new();
static LOG:Mutex<()>=Mutex::new(());
pub fn permit(kind:&str, peer:&str, bytes:usize)->bool {
    let config=CONFIG.get_or_init(|| Some(Config {
        control:PathBuf::from(std::env::var_os("BENCHMARK_FAULT_CONTROL")?),
        log:PathBuf::from(std::env::var_os("BENCHMARK_FAULT_LOG")?),
        allowed:std::env::var("BENCHMARK_FAULT_ALLOWED").unwrap_or_default().split(',').filter(|x|!x.is_empty()).map(str::to_owned).collect(),
        repair:std::env::var("BENCHMARK_FAULT_REPAIR").as_deref()==Ok("1"),
    }));
    let Some(config)=config else{return true};
    if kind=="payload_repair" && !config.repair {return true}
    if INTERVAL.get().is_none() {
        match fs::read_to_string(&config.control) {
            Ok(text)=>{let values:Vec<u64>=text.split_whitespace().map(|x|x.parse().expect("invalid benchmark fault time")).collect();assert_eq!(values.len(),2);assert!(values[0]<values[1]);let _=INTERVAL.set((values[0],values[1]));},
            Err(error) if error.kind()==std::io::ErrorKind::NotFound=>return true,
            Err(error)=>panic!("read benchmark fault interval: {}",error),
        }
    }
    let (start,end)=*INTERVAL.get().unwrap();let now=monotonic_ns();
    if now<start || now>=end || config.allowed.contains(peer) {return true}
    let _guard=LOG.lock().unwrap();let mut file=fs::OpenOptions::new().create(true).append(true).open(&config.log).expect("open omission log");
    writeln!(file,"{{\"kind\":\"{}\",\"peer\":\"{}\",\"serialized_bytes_omitted\":{},\"monotonic_ns\":{}}}",kind,peer,bytes,now).expect("write omission log");
    false
}

}
