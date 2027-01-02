// Copyright (c) 2019-2026 Provable Inc.
// This file is part of the snarkOS library.

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at:

// http://www.apache.org/licenses/LICENSE-2.0

// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use super::{
    tests::{ChannelSink, tcp_with_limits},
    *,
};
use crate::{
    P2P,
    protocols::{Disconnect, Handshake, OnConnect},
};

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::atomic::{AtomicBool, AtomicU16},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::mpsc,
};

/// The upper bound on every wait for something that must happen.
const WAIT: Duration = Duration::from_secs(5);

/// A first-bytes timeout that no test reaches: a connection that waited would not be connected
/// within `WAIT`, and only its bytes, a close or `shut_down` end its wait.
const NO_DEADLINE_MS: u64 = 60_000;

impl Tcp {
    /// Returns the number of inbound connections waiting for their first bytes.
    fn num_waiting(&self) -> usize {
        self.waiting.lock().values().sum()
    }

    /// Returns the number of tasks kept for connections that wait for their first bytes, or
    /// `None` once `shut_down` has taken them.
    fn num_waiting_tasks(&self) -> Option<usize> {
        self.waiting_tasks.lock().as_ref().map(Vec::len)
    }
}

/// Gives the `Tcp` a sink and starts its listener.
async fn listen_with_sink(tcp: Tcp) -> (Tcp, SocketAddr, mpsc::UnboundedReceiver<(TcpStream, SocketAddr)>) {
    let (tx, rx) = mpsc::unbounded_channel();
    tcp.set_tls_sink(Arc::new(ChannelSink(tx)));
    let addr = tcp.enable_listener().await.unwrap();
    (tcp, addr, rx)
}

const IP_A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const IP_B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const IP_C: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 3);

/// The first bytes of a TLS ClientHello.
const TLS: &[u8] = &[0x16, 0x03, 0x01];
/// First bytes that are not a TLS ClientHello: a small frame length.
const OTHER: &[u8] = &[0x40, 0x00, 0x00, 0x00];

/// Passes connections to `handle_connection` under made-up peer addresses: loopback has one
/// IP, and a real listener has only the inbound permits that its limits give it.
struct Inbound {
    tcp: Tcp,
    source: TcpListener,
    permits: Arc<Semaphore>,
    next_port: u16,
}

impl Inbound {
    /// More permits than any test has connections.
    const PERMITS: usize = 64;

    async fn new(tcp: &Tcp) -> Self {
        let source = TcpListener::bind("127.0.0.1:0").await.unwrap();
        Self { tcp: tcp.clone(), source, permits: Arc::new(Semaphore::new(Self::PERMITS)), next_port: 1000 }
    }

    /// Connects a client that writes the bytes; the `Tcp` handles it as a connection from the IP.
    async fn connect(&mut self, ip: impl Into<IpAddr>, bytes: &[u8]) -> TcpStream {
        let client = connect_client(self.source.local_addr().unwrap(), bytes).await;
        let (stream, _) = self.source.accept().await.unwrap();
        let permit = self.permits.clone().acquire_owned().await.unwrap();
        self.next_port += 1;
        self.tcp.handle_connection(stream, SocketAddr::new(ip.into(), self.next_port), permit);
        client
    }

    /// Connects `n` such clients, one after another.
    async fn connect_n(&mut self, n: usize, ip: Ipv4Addr, bytes: &[u8]) -> Vec<TcpStream> {
        let mut clients = Vec::new();
        for _ in 0..n {
            clients.push(self.connect(ip, bytes).await);
        }
        clients
    }

    /// The number of connections passed in that still hold their permit.
    fn num_busy(&self) -> usize {
        Self::PERMITS - self.permits.available_permits()
    }

    /// Whether a connection passed in still holds its permit.
    fn busy(&self) -> bool {
        self.num_busy() > 0
    }
}

/// Calls `f` from eight threads at once, each with an address of its own on `IP_A`.
fn race<T: Send>(f: impl Fn(SocketAddr) -> T + Sync) -> Vec<T> {
    let barrier = std::sync::Barrier::new(8);
    std::thread::scope(|scope| {
        let threads: Vec<_> = (0..8u16)
            .map(|i| {
                let (f, barrier) = (&f, &barrier);
                scope.spawn(move || {
                    let addr = SocketAddr::from((IP_A, 1000 + i));
                    barrier.wait();
                    f(addr)
                })
            })
            .collect();
        threads.into_iter().map(|thread| thread.join().unwrap()).collect()
    })
}

/// Polls the condition every 10 ms until it holds or `WAIT` has passed.
async fn eventually(cond: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + WAIT;
    while !cond() {
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    true
}

/// Connects to the address and writes the bytes.
async fn connect_client(addr: SocketAddr, bytes: &[u8]) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.set_nodelay(true).unwrap();
    stream.write_all(bytes).await.unwrap();
    stream
}

/// Returns the next thing the sink sent.
async fn handed_off<T>(rx: &mut mpsc::UnboundedReceiver<T>) -> T {
    timeout(WAIT, rx.recv()).await.expect("nothing was handed to the sink").unwrap()
}

/// Waits until the server closes the connection; returns false if it sends data or stays open.
async fn closed_by_server(client: &mut TcpStream) -> bool {
    matches!(timeout(WAIT, client.read(&mut [0u8; 1])).await, Ok(Ok(0) | Err(_)))
}

/// Gives the IP an established connection on the `Tcp`, so that its inbound connections may
/// wait for their first bytes. Returns the address the connection is recorded under.
async fn establish(tcp: &Tcp, ip: impl Into<IpAddr>) -> SocketAddr {
    static NEXT_PORT: AtomicU16 = AtomicU16::new(20_000);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stream = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
    let addr = SocketAddr::new(ip.into(), NEXT_PORT.fetch_add(1, Relaxed));
    tcp.connections.add(Connection::new(addr, stream, ConnectionSide::Responder, Span::none()));
    addr
}

/// Gives loopback the one connection that `max_connections: 1` allows; with it, clients of the
/// listener may wait for their first bytes.
async fn fill_connections(tcp: &Tcp) {
    let addr = establish(tcp, Ipv4Addr::LOCALHOST).await;
    assert!(tcp.can_add_connection(addr).is_err());
}

/// Passes in a TLS client from the IP and checks that it is handled as a regular connection at
/// once: it does not wait, it is connected, and the sink is given nothing.
async fn connects_without_waiting(
    tcp: &Tcp,
    inbound: &mut Inbound,
    rx: &mut mpsc::UnboundedReceiver<(TcpStream, SocketAddr)>,
    ip: impl Into<IpAddr>,
) -> TcpStream {
    let ip = ip.into();
    let num_connected = tcp.num_connected();
    let client = inbound.connect(ip, TLS).await;
    assert_eq!(tcp.num_waiting(), 0, "{ip} waits");
    assert!(eventually(|| tcp.num_connected() == num_connected + 1).await, "{ip} was not connected");
    assert_eq!(tcp.num_waiting(), 0);
    assert!(rx.try_recv().is_err());
    client
}

#[tokio::test]
async fn sink_receives_tls_connection() {
    let (tcp, addr, mut rx) = listen_with_sink(tcp_with_limits(2, 4, 200)).await;
    let established = establish(&tcp, Ipv4Addr::LOCALHOST).await;
    assert!(tcp.can_add_connection(established).is_ok());

    let hello = [0x16, 0x03, 0x01, 0x00, 0x2a];
    let client = connect_client(addr, &hello).await;
    let (mut stream, peer_addr) = handed_off(&mut rx).await;
    assert_eq!(peer_addr, client.local_addr().unwrap());

    let mut got = [0u8; 5];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(got, hello);
    assert_eq!(tcp.num_connecting(), 0);
    assert_eq!(tcp.num_connected(), 1);
}

#[tokio::test]
async fn sink_receives_tls_at_connection_limit() {
    let (tcp, addr, mut rx) = listen_with_sink(tcp_with_limits(1, 4, 200)).await;
    fill_connections(&tcp).await;

    let _client = connect_client(addr, TLS).await;
    handed_off(&mut rx).await;
    assert_eq!(tcp.num_connected(), 1);
    assert_eq!(tcp.num_connecting(), 0);
}

#[tokio::test]
async fn sink_other_protocol_is_connected() {
    let (tcp, addr, mut rx) = listen_with_sink(tcp_with_limits(2, 4, 200)).await;
    establish(&tcp, Ipv4Addr::LOCALHOST).await;

    let _client = connect_client(addr, OTHER).await;
    assert!(eventually(|| tcp.num_connected() == 2).await);
    // The connection was admitted, so it can no longer reach the sink.
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn sink_other_protocol_rejected_at_limit() {
    let (tcp, addr, _rx) = listen_with_sink(tcp_with_limits(1, 4, 200)).await;
    fill_connections(&tcp).await;

    let mut client = connect_client(addr, OTHER).await;
    assert!(closed_by_server(&mut client).await);
    assert_eq!(tcp.num_connected(), 1);
    assert_eq!(tcp.num_connecting(), 0);
}

#[tokio::test]
async fn sink_ip_without_a_connection_does_not_wait() {
    let (tcp, _addr, mut rx) = listen_with_sink(tcp_with_limits(4, 4, NO_DEADLINE_MS)).await;
    let mut inbound = Inbound::new(&tcp).await;

    let _client = connects_without_waiting(&tcp, &mut inbound, &mut rx, IP_A).await;
}

#[tokio::test]
async fn sink_ip_with_only_a_pending_connection_does_not_wait() {
    let (tcp, _addr, mut rx) = listen_with_sink(tcp_with_limits(4, 4, NO_DEADLINE_MS)).await;
    let mut inbound = Inbound::new(&tcp).await;
    tcp.connecting.lock().insert(SocketAddr::from((IP_A, 999)));

    let _client = connects_without_waiting(&tcp, &mut inbound, &mut rx, IP_A).await;
}

#[tokio::test]
async fn sink_ip_with_a_connection_waits() {
    let (tcp, _addr, mut rx) = listen_with_sink(tcp_with_limits(2, 4, NO_DEADLINE_MS)).await;
    let mut inbound = Inbound::new(&tcp).await;
    establish(&tcp, IP_A).await;

    let _client = inbound.connect(IP_A, TLS).await;
    assert_eq!(tcp.num_waiting(), 1);
    let (_stream, peer_addr) = handed_off(&mut rx).await;
    assert_eq!(peer_addr.ip(), IP_A);

    // Also at `max_connections`.
    establish(&tcp, IP_B).await;
    assert!(tcp.can_add_connection(SocketAddr::from((IP_A, 999))).is_err());
    let _client = inbound.connect(IP_A, TLS).await;
    assert_eq!(tcp.num_waiting(), 1);
    handed_off(&mut rx).await;
    assert_eq!(tcp.num_connected(), 2);
    assert_eq!(tcp.num_connecting(), 0);
}

#[tokio::test]
async fn sink_no_wait_once_the_peers_connection_is_gone() {
    let (tcp, _addr, mut rx) = listen_with_sink(tcp_with_limits(4, 4, NO_DEADLINE_MS)).await;
    let mut inbound = Inbound::new(&tcp).await;
    let established = establish(&tcp, IP_A).await;

    let _client = inbound.connect(IP_A, TLS).await;
    handed_off(&mut rx).await;

    tcp.connections.remove(established);
    let _client = connects_without_waiting(&tcp, &mut inbound, &mut rx, IP_A).await;
}

/// A handshake that reads one byte: it lasts until the peer sends or closes.
#[derive(Clone)]
struct ReadingHandshake(Tcp);

impl P2P for ReadingHandshake {
    fn tcp(&self) -> &Tcp {
        &self.0
    }
}

#[async_trait::async_trait]
impl Handshake for ReadingHandshake {
    async fn perform_handshake(&self, mut conn: Connection) -> Result<Connection, ConnectError> {
        self.borrow_stream(&mut conn).read_u8().await?;
        Ok(conn)
    }
}

#[tokio::test]
async fn sink_hosts_without_a_connection_hold_nothing_new() {
    // The same connections are made to a listener with a sink and to one with none. On both a
    // silent connection stays in its handshake until it is closed.
    let (with_sink, _addr, mut rx) = listen_with_sink(tcp_with_limits(21, 4, NO_DEADLINE_MS)).await;
    let no_sink = tcp_with_limits(21, 4, NO_DEADLINE_MS);
    no_sink.enable_listener().await.unwrap();
    for tcp in [&with_sink, &no_sink] {
        ReadingHandshake(tcp.clone()).enable_handshake().await;
        // A third host has an established connection on both.
        establish(tcp, IP_C).await;
    }
    let mut to_sink = Inbound::new(&with_sink).await;
    let mut to_no_sink = Inbound::new(&no_sink).await;

    // Two hosts without one open 21 silent connections between them, close them, and reopen.
    for _ in 0..3 {
        let mut open = Vec::new();
        for (ip, n) in [(IP_A, 14), (IP_B, 7)] {
            for _ in 0..n {
                open.push(to_sink.connect(ip, &[]).await);
                open.push(to_no_sink.connect(ip, &[]).await);

                // None waits: each is admitted or refused at once, as on the listener with no sink.
                assert_eq!(with_sink.num_waiting(), 0);
                assert_eq!(with_sink.num_connecting(), no_sink.num_connecting());
                assert_eq!(with_sink.num_connected(), no_sink.num_connected());
                assert_eq!(to_sink.num_busy(), to_no_sink.num_busy());

                // The third host's TLS client is handed off.
                let _tls = to_sink.connect(IP_C, TLS).await;
                let handed_off = timeout(Duration::from_secs(1), rx.recv()).await;
                assert!(matches!(handed_off, Ok(Some(_))), "no hand-off within a second");
            }
        }
        // All but the last were admitted.
        assert_eq!(with_sink.num_connecting(), 20);
        assert_eq!(with_sink.num_connected(), 1);

        drop(open);
        assert!(eventually(|| with_sink.num_connecting() == 0 && no_sink.num_connecting() == 0).await);
        assert!(eventually(|| !to_sink.busy() && !to_no_sink.busy()).await);
    }
}

#[tokio::test]
async fn sink_waiting_entry_is_removed_at_zero() {
    let (tcp, _addr, _rx) = listen_with_sink(tcp_with_limits(200, 4, NO_DEADLINE_MS)).await;
    let mut inbound = Inbound::new(&tcp).await;

    let mut clients = Vec::new();
    for i in 0..50 {
        let ip = Ipv4Addr::new(10, 1, 0, i);
        establish(&tcp, ip).await;
        clients.push(inbound.connect(ip, &[]).await);
    }
    assert_eq!(tcp.num_waiting(), 50);
    assert_eq!(tcp.waiting.lock().len(), 50);

    // A close ends each wait.
    drop(clients);
    assert!(eventually(|| tcp.num_waiting() == 0).await);
    assert_eq!(tcp.waiting.lock().len(), 0);
    assert_eq!(tcp.num_connected(), 50);
}

/// A sink that reports how many connections are waiting when it is given one.
struct NumWaitingSink {
    tcp: Tcp,
    tx: mpsc::UnboundedSender<usize>,
}

impl TlsSink for NumWaitingSink {
    fn accept(&self, _stream: TcpStream, _addr: SocketAddr) {
        let _ = self.tx.send(self.tcp.num_waiting());
    }
}

#[tokio::test]
async fn sink_wait_is_over_at_the_hand_off() {
    let tcp = tcp_with_limits(4, 4, NO_DEADLINE_MS);
    let (tx, mut rx) = mpsc::unbounded_channel();
    tcp.set_tls_sink(Arc::new(NumWaitingSink { tcp: tcp.clone(), tx }));
    tcp.enable_listener().await.unwrap();
    let mut inbound = Inbound::new(&tcp).await;
    establish(&tcp, IP_A).await;

    let _client = inbound.connect(IP_A, TLS).await;
    assert_eq!(tcp.num_waiting(), 1);
    assert_eq!(handed_off(&mut rx).await, 0);
}

/// On a listener with a sink and a peer connected, as many connections wait as may wait and two
/// more are in their handshake: the listener has a permit for the next connection, which is set
/// up, and for the one after it, which is turned away at the limit.
#[tokio::test]
async fn sink_listener_has_a_permit_while_connections_wait() {
    // Of the four connections one is the peer's. Two may wait.
    let (tcp, addr, _rx) = listen_with_sink(tcp_with_limits(4, 4, NO_DEADLINE_MS)).await;
    ReadingHandshake(tcp.clone()).enable_handshake().await;
    establish(&tcp, Ipv4Addr::LOCALHOST).await;

    let mut silent = Vec::new();
    for _ in 0..4 {
        silent.push(connect_client(addr, &[]).await);
    }
    assert!(eventually(|| (tcp.num_waiting(), tcp.num_connecting()) == (2, 2)).await);

    silent.push(connect_client(addr, &[]).await);
    assert!(eventually(|| tcp.num_connecting() == 3).await, "the listener did not accept the next connection");
    let mut turned_away = connect_client(addr, &[]).await;
    assert!(closed_by_server(&mut turned_away).await);
    assert_eq!((tcp.num_waiting(), tcp.num_connecting(), tcp.num_connected()), (2, 3, 1));
}

/// A sink that reports how many of the permits are held when it is given a connection.
struct HeldPermitsSink {
    permits: Arc<Semaphore>,
    tx: mpsc::UnboundedSender<usize>,
}

impl TlsSink for HeldPermitsSink {
    fn accept(&self, _stream: TcpStream, _addr: SocketAddr) {
        let _ = self.tx.send(Inbound::PERMITS - self.permits.available_permits());
    }
}

#[tokio::test]
async fn sink_permit_is_held_until_accept_returns() {
    let tcp = tcp_with_limits(4, 4, NO_DEADLINE_MS);
    let mut inbound = Inbound::new(&tcp).await;
    let (tx, mut rx) = mpsc::unbounded_channel();
    tcp.set_tls_sink(Arc::new(HeldPermitsSink { permits: inbound.permits.clone(), tx }));
    tcp.enable_listener().await.unwrap();
    establish(&tcp, IP_A).await;

    let _client = inbound.connect(IP_A, TLS).await;
    assert_eq!(handed_off(&mut rx).await, 1);
    assert!(eventually(|| !inbound.busy()).await);
}

#[tokio::test]
async fn sink_silent_connection_is_handled_as_a_regular_connection_at_the_deadline() {
    let (tcp, _addr, _rx) = listen_with_sink(tcp_with_limits(2, 4, 300)).await;
    let mut inbound = Inbound::new(&tcp).await;
    establish(&tcp, IP_A).await;

    let started = Instant::now();
    let _silent = inbound.connect(IP_A, &[]).await;
    assert_eq!(tcp.num_waiting(), 1);
    assert!(eventually(|| tcp.num_connected() == 2).await);
    assert!(started.elapsed() >= Duration::from_millis(240));
    assert_eq!(tcp.num_waiting(), 0);
    assert!(eventually(|| !inbound.busy()).await);
}

#[tokio::test]
async fn sink_silent_connection_at_the_limit_is_refused_at_the_deadline() {
    let (tcp, _addr, mut rx) = listen_with_sink(tcp_with_limits(4, 4, 1_000)).await;
    let mut inbound = Inbound::new(&tcp).await;

    // Reach `max_connections`.
    establish(&tcp, IP_A).await;
    establish(&tcp, IP_B).await;
    let _peers = inbound.connect_n(2, IP_C, OTHER).await;
    assert!(eventually(|| tcp.num_connected() == 4).await);
    assert_eq!(tcp.num_waiting(), 0);

    let started = Instant::now();
    let mut silent = inbound.connect(IP_A, &[]).await;

    // While it waits, a TLS client from another IP is handed off.
    let _client = inbound.connect(IP_B, TLS).await;
    handed_off(&mut rx).await;
    assert_eq!(tcp.num_waiting(), 1);

    assert!(closed_by_server(&mut silent).await);
    assert!(started.elapsed() >= Duration::from_millis(800));
    assert_eq!(tcp.num_waiting(), 0);
    assert_eq!(tcp.num_connected(), 4);
    assert_eq!(tcp.num_connecting(), 0);
}

#[tokio::test]
async fn sink_wait_is_capped_per_ip() {
    let (tcp, _addr, mut rx) = listen_with_sink(tcp_with_limits(20, 2, 5_000)).await;
    let mut inbound = Inbound::new(&tcp).await;
    establish(&tcp, IP_A).await;
    establish(&tcp, IP_B).await;

    let _silent = inbound.connect_n(5, IP_A, &[]).await;
    // Two wait; the other three were handled as regular connections at once.
    assert_eq!(tcp.num_waiting(), 2);
    assert_eq!(tcp.num_connected() + tcp.num_connecting(), 2 + 3);

    // While they wait, a second IP's TLS client is handed off and its other client is connected.
    let _tls = inbound.connect(IP_B, TLS).await;
    let (_stream, peer_addr) = handed_off(&mut rx).await;
    assert_eq!(peer_addr.ip(), IP_B);
    let _other = inbound.connect(IP_B, OTHER).await;
    assert!(eventually(|| tcp.num_connected() == 2 + 4).await);
    assert_eq!(tcp.num_waiting(), 2);
}

#[tokio::test]
async fn sink_wait_is_capped_in_total() {
    // Half of `max_connections` may wait.
    let (tcp, _addr, _rx) = listen_with_sink(tcp_with_limits(4, 2, 5_000)).await;
    let mut inbound = Inbound::new(&tcp).await;
    for ip in [IP_A, IP_B, IP_C] {
        establish(&tcp, ip).await;
    }

    let _a = inbound.connect(IP_A, &[]).await;
    let _b = inbound.connect(IP_B, &[]).await;
    assert_eq!(tcp.num_waiting(), 2);
    assert_eq!(tcp.num_connected() + tcp.num_connecting(), 3);

    // The third IP's connection is handled as a regular connection at once.
    let _c = inbound.connect(IP_C, &[]).await;
    assert_eq!(tcp.num_waiting(), 2);
    assert_eq!(tcp.num_connected() + tcp.num_connecting(), 4);
    assert!(eventually(|| tcp.num_connected() == 4).await);
}

#[tokio::test]
async fn sink_total_cap_is_half_rounded_up() {
    let (tcp, _addr, _rx) = listen_with_sink(tcp_with_limits(5, 4, 5_000)).await;
    let mut inbound = Inbound::new(&tcp).await;
    establish(&tcp, IP_A).await;

    let _waiting = inbound.connect_n(3, IP_A, &[]).await;
    assert_eq!(tcp.num_waiting(), 3);

    let _fourth = inbound.connect(IP_A, &[]).await;
    assert_eq!(tcp.num_waiting(), 3);
    assert!(eventually(|| tcp.num_connected() == 2).await);
}

#[tokio::test]
async fn sink_banned_ip_does_not_wait() {
    let (tcp, _addr, mut rx) = listen_with_sink(tcp_with_limits(8, 4, NO_DEADLINE_MS)).await;
    let mut inbound = Inbound::new(&tcp).await;
    for ip in [IP_A, IP_B, IP_C] {
        establish(&tcp, ip).await;
    }

    // One IP is banned in its native form, the other in its IPv4-mapped form.
    let (native_a, mapped_a) = (IpAddr::V4(IP_A), IpAddr::V6(IP_A.to_ipv6_mapped()));
    let (native_b, mapped_b) = (IpAddr::V4(IP_B), IpAddr::V6(IP_B.to_ipv6_mapped()));
    tcp.banned_peers().update_ip_ban(native_a);
    tcp.banned_peers().update_ip_ban(mapped_b);

    // In either form, a banned IP's TLS client is handled as a regular connection at once.
    for ip in [native_a, mapped_a, native_b, mapped_b] {
        let _banned = connects_without_waiting(&tcp, &mut inbound, &mut rx, ip).await;
    }

    // Another IP's TLS client is handed off.
    let _client = inbound.connect(IP_C, TLS).await;
    let (_stream, peer_addr) = handed_off(&mut rx).await;
    assert_eq!(peer_addr.ip(), IP_C);
    assert_eq!(tcp.num_connected(), 3 + 4);
}

/// A sink that forwards what it is given, then panics if told to.
struct PanickingSink {
    tx: mpsc::UnboundedSender<(TcpStream, SocketAddr)>,
    panic: Arc<AtomicBool>,
}

impl TlsSink for PanickingSink {
    fn accept(&self, stream: TcpStream, addr: SocketAddr) {
        let _ = self.tx.send((stream, addr));
        assert!(!self.panic.load(Relaxed), "the sink was told to panic");
    }
}

#[tokio::test]
async fn sink_waiting_counts_return_to_zero() {
    // One connection per IP may wait, so a count that stays up keeps the next one from waiting.
    let tcp = tcp_with_limits(10, 1, 200);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let panic = Arc::new(AtomicBool::new(false));
    tcp.set_tls_sink(Arc::new(PanickingSink { tx, panic: panic.clone() }));
    tcp.enable_listener().await.unwrap();
    let mut inbound = Inbound::new(&tcp).await;
    establish(&tcp, IP_A).await;

    // Handed to the sink.
    let _tls = inbound.connect(IP_A, TLS).await;
    assert_eq!(tcp.num_waiting(), 1);
    handed_off(&mut rx).await;
    assert!(eventually(|| tcp.num_waiting() == 0).await);

    // Another protocol.
    let _other = inbound.connect(IP_A, OTHER).await;
    assert_eq!(tcp.num_waiting(), 1);
    assert!(eventually(|| tcp.num_connected() == 2).await);
    assert!(eventually(|| tcp.num_waiting() == 0).await);

    // Closed before its first byte: it is not connected, as it would be at the deadline.
    let closed = inbound.connect(IP_A, &[]).await;
    assert_eq!(tcp.num_waiting(), 1);
    drop(closed);
    assert!(eventually(|| tcp.num_waiting() == 0).await);
    assert_eq!(tcp.num_connected(), 2);

    // Silent until the deadline.
    let _silent = inbound.connect(IP_A, &[]).await;
    assert_eq!(tcp.num_waiting(), 1);
    assert!(eventually(|| tcp.num_connected() == 3).await);
    assert!(eventually(|| tcp.num_waiting() == 0).await);

    // Handed to a sink that panics.
    panic.store(true, Relaxed);
    let _tls = inbound.connect(IP_A, TLS).await;
    assert_eq!(tcp.num_waiting(), 1);
    handed_off(&mut rx).await;
    assert!(eventually(|| tcp.num_waiting() == 0).await);

    // The IP can wait again.
    let _again = inbound.connect(IP_A, &[]).await;
    assert_eq!(tcp.num_waiting(), 1);
}

#[tokio::test]
async fn sink_no_hand_off_after_shut_down() {
    let (tcp, addr, mut rx) = listen_with_sink(tcp_with_limits(4, 4, 5_000)).await;
    establish(&tcp, Ipv4Addr::LOCALHOST).await;

    let mut tls = connect_client(addr, &[]).await;
    let mut other = connect_client(addr, &[]).await;
    assert!(eventually(|| tcp.num_waiting() == 2).await);

    tcp.shut_down().await;
    tls.write_all(TLS).await.unwrap();
    other.write_all(OTHER).await.unwrap();

    assert!(closed_by_server(&mut tls).await);
    assert!(closed_by_server(&mut other).await);
    assert_eq!(tcp.num_waiting(), 0);
    assert!(rx.try_recv().is_err());
    assert_eq!(tcp.num_connected(), 0);
    assert_eq!(tcp.num_connecting(), 0);
}

#[tokio::test]
async fn sink_shut_down_ends_waiting_tasks() {
    let (tcp, _addr, mut rx) = listen_with_sink(tcp_with_limits(4, 4, NO_DEADLINE_MS)).await;
    let mut inbound = Inbound::new(&tcp).await;
    let established = establish(&tcp, IP_A).await;

    let mut clients = inbound.connect_n(2, IP_A, &[]).await;
    assert_eq!(tcp.num_waiting(), 2);
    assert_eq!(tcp.num_waiting_tasks(), Some(2));
    assert_eq!(inbound.num_busy(), 2);

    // With no connection to disconnect, `shut_down` waits only for the tasks.
    tcp.connections.remove(established);

    timeout(WAIT, tcp.shut_down()).await.expect("shut_down did not end the waiting tasks");
    assert_eq!(tcp.num_waiting_tasks(), None);
    assert_eq!(tcp.num_waiting(), 0);
    assert!(!inbound.busy());

    for client in &mut clients {
        assert!(closed_by_server(client).await);
    }
    assert!(rx.try_recv().is_err());
    assert_eq!(tcp.num_connecting(), 0);
}

/// A sink whose `accept` says that it has begun, and returns when the test lets it.
///
/// `accept` waits inside `parking`, so the runtime of the test keeps both of its workers while it
/// waits: a timer of the test ends only when a worker is there to drive the runtime's timers.
struct HeldSink {
    begun: mpsc::UnboundedSender<()>,
    let_go: Mutex<std::sync::mpsc::Receiver<()>>,
}

impl TlsSink for HeldSink {
    fn accept(&self, _stream: TcpStream, _addr: SocketAddr) {
        let _ = self.begun.send(());
        parking(|| {
            let _ = self.let_go.lock().recv();
        });
    }
}

/// Runs `wait`, which parks its thread, without taking a worker from the runtime: the worker's
/// place moves to another thread. The runtime of the shuttle build has no `block_in_place`.
#[cfg(not(shuttle))]
fn parking<T>(wait: impl FnOnce() -> T) -> T {
    tokio::task::block_in_place(wait)
}

#[cfg(shuttle)]
fn parking<T>(wait: impl FnOnce() -> T) -> T {
    wait()
}

/// Two calls of `shut_down` at the same time, while an `accept` is in progress: neither call
/// returns in the 200 ms before `accept` does, and both return after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sink_shut_down_calls_at_the_same_time_both_wait_for_accept() {
    let tcp = tcp_with_limits(4, 4, NO_DEADLINE_MS);
    let (begun, mut has_begun) = mpsc::unbounded_channel();
    let (let_go, held) = std::sync::mpsc::channel();
    tcp.set_tls_sink(Arc::new(HeldSink { begun, let_go: Mutex::new(held) }));
    let mut inbound = Inbound::new(&tcp).await;
    establish(&tcp, IP_A).await;

    let _client = inbound.connect(IP_A, TLS).await;
    handed_off(&mut has_begun).await;

    let call = || {
        let tcp = tcp.clone();
        tokio::spawn(async move { tcp.shut_down().await })
    };
    let calls = [call(), call()];
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(calls.each_ref().map(|call| call.is_finished()), [false, false]);

    let_go.send(()).unwrap();
    for call in calls {
        timeout(WAIT, call).await.expect("shut_down did not return").unwrap();
    }
    assert!(!inbound.busy());
    assert_eq!(tcp.num_connected(), 0);
}

/// A call of `shut_down` that is dropped while an `accept` is in progress, and a call after it:
/// the second does not return in the 200 ms before `accept` does, and returns after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sink_shut_down_after_a_dropped_call_waits_for_accept() {
    let tcp = tcp_with_limits(4, 4, NO_DEADLINE_MS);
    let (begun, mut has_begun) = mpsc::unbounded_channel();
    let (let_go, held) = std::sync::mpsc::channel();
    tcp.set_tls_sink(Arc::new(HeldSink { begun, let_go: Mutex::new(held) }));
    let mut inbound = Inbound::new(&tcp).await;
    establish(&tcp, IP_A).await;

    let _client = inbound.connect(IP_A, TLS).await;
    handed_off(&mut has_begun).await;

    // The first call is dropped while it waits for the task of the connection.
    assert!(timeout(Duration::from_millis(200), tcp.shut_down()).await.is_err());
    assert!(inbound.busy());

    let second = tokio::spawn({
        let tcp = tcp.clone();
        async move { tcp.shut_down().await }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!second.is_finished());

    let_go.send(()).unwrap();
    timeout(WAIT, second).await.expect("shut_down did not return").unwrap();
    assert!(!inbound.busy());
    assert_eq!(tcp.num_connected(), 0);
}

/// A disconnect handler that says that it has begun, and returns when the test lets it.
#[derive(Clone)]
struct HeldDisconnect {
    tcp: Tcp,
    begun: mpsc::UnboundedSender<()>,
    let_go: Arc<Semaphore>,
}

impl P2P for HeldDisconnect {
    fn tcp(&self) -> &Tcp {
        &self.tcp
    }
}

#[async_trait::async_trait]
impl Disconnect for HeldDisconnect {
    async fn handle_disconnect(&self, _addr: SocketAddr, _origin: DisconnectOrigin) {
        let _ = self.begun.send(());
        let _ = self.let_go.acquire().await;
    }
}

/// A call of `shut_down` that is dropped while the disconnect handler runs for a peer, and a call
/// after it: the second does not return in the 200 ms before the handler does, and the peer is
/// disconnected when it returns.
#[tokio::test]
async fn shut_down_after_a_dropped_call_waits_for_the_disconnect() {
    // The listener starts before the handler: `shut_down` takes the first task the `Tcp` keeps
    // to be the listener's.
    let tcp = tcp_with_limits(4, 4, NO_DEADLINE_MS);
    tcp.enable_listener().await.unwrap();
    let (begun, mut has_begun) = mpsc::unbounded_channel();
    let let_go = Arc::new(Semaphore::new(0));
    HeldDisconnect { tcp: tcp.clone(), begun, let_go: let_go.clone() }.enable_disconnect().await;
    establish(&tcp, IP_A).await;

    // The first call is dropped while the handler runs.
    assert!(timeout(Duration::from_millis(200), tcp.shut_down()).await.is_err());
    handed_off(&mut has_begun).await;
    assert_eq!(tcp.num_connected(), 1);

    let second = tokio::spawn({
        let tcp = tcp.clone();
        async move { tcp.shut_down().await }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!second.is_finished());

    let_go.add_permits(1);
    timeout(WAIT, second).await.expect("shut_down did not return").unwrap();
    assert_eq!(tcp.num_connected(), 0);
    assert!(has_begun.try_recv().is_err());
}

#[async_trait::async_trait]
impl OnConnect for HeldDisconnect {
    async fn on_connect(&self, _addr: SocketAddr) {}
}

/// A call of `shut_down` that is dropped while the disconnect handler runs for a peer, on a `Tcp`
/// whose protocols started before its listener, and a call after it: when the second returns,
/// the listener accepts no connection and the tasks of the protocols have ended.
#[tokio::test]
async fn shut_down_after_a_dropped_call_ends_the_tasks_of_the_stack() {
    let tcp = tcp_with_limits(4, 4, NO_DEADLINE_MS);
    let (begun, mut has_begun) = mpsc::unbounded_channel();
    let let_go = Arc::new(Semaphore::new(0));
    // The protocols start before the listener: the first task the `Tcp` keeps is not the
    // listener's.
    let node = HeldDisconnect { tcp: tcp.clone(), begun, let_go: let_go.clone() };
    node.enable_on_connect().await;
    node.enable_disconnect().await;
    drop(node);
    let listening_addr = tcp.enable_listener().await.unwrap();
    establish(&tcp, IP_A).await;

    // The first call is dropped while the handler runs.
    assert!(timeout(Duration::from_millis(200), tcp.shut_down()).await.is_err());
    handed_off(&mut has_begun).await;
    assert_eq!(tcp.num_connected(), 1);

    let_go.add_permits(1);
    timeout(WAIT, tcp.shut_down()).await.expect("shut_down did not return");
    assert_eq!(tcp.num_connected(), 0);
    // The listener is closed.
    assert!(TcpStream::connect(listening_addr).await.is_err());
    // The tasks of the two protocols have ended: each held the node.
    assert_eq!(Arc::strong_count(&let_go), 1);
}

/// A task of the stack that is in the middle of a poll: `shut_down` does not return in the 200 ms
/// before the poll ends, and the task has ended when it returns.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shut_down_waits_for_a_task_of_the_stack_in_its_poll() {
    let tcp = tcp_with_limits(4, 4, NO_DEADLINE_MS);
    tcp.enable_listener().await.unwrap();
    let (begun, mut has_begun) = mpsc::unbounded_channel();
    let (let_go, held) = std::sync::mpsc::channel::<()>();
    let ended = Arc::new(());
    // The task is kept as the tasks of the protocols are. It holds `ended` until it has ended.
    let task = tokio::spawn({
        let ended = ended.clone();
        async move {
            let _ended = ended;
            let _ = begun.send(());
            parking(|| {
                let _ = held.recv();
            });
        }
    });
    tcp.tasks.lock().push(task);
    handed_off(&mut has_begun).await;

    let call = tokio::spawn({
        let tcp = tcp.clone();
        async move { tcp.shut_down().await }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!call.is_finished());
    assert_eq!(Arc::strong_count(&ended), 2);

    let_go.send(()).unwrap();
    timeout(WAIT, call).await.expect("shut_down did not return").unwrap();
    assert_eq!(Arc::strong_count(&ended), 1);
}

/// A disconnect handler that reports how many connections are waiting when it runs.
#[derive(Clone)]
struct NumWaitingAtDisconnect {
    tcp: Tcp,
    tx: mpsc::UnboundedSender<usize>,
}

impl P2P for NumWaitingAtDisconnect {
    fn tcp(&self) -> &Tcp {
        &self.tcp
    }
}

#[async_trait::async_trait]
impl Disconnect for NumWaitingAtDisconnect {
    async fn handle_disconnect(&self, _addr: SocketAddr, _origin: DisconnectOrigin) {
        let _ = self.tx.send(self.tcp.num_waiting());
    }
}

#[tokio::test]
async fn sink_shut_down_ends_the_waits_before_it_disconnects() {
    // The listener starts before the handler: `shut_down` takes the first task the `Tcp` keeps
    // to be the listener's.
    let (tcp, _addr, mut rx) = listen_with_sink(tcp_with_limits(4, 4, NO_DEADLINE_MS)).await;
    let (tx, mut num_waiting) = mpsc::unbounded_channel();
    NumWaitingAtDisconnect { tcp: tcp.clone(), tx }.enable_disconnect().await;
    let mut inbound = Inbound::new(&tcp).await;
    establish(&tcp, IP_A).await;

    let _clients = inbound.connect_n(2, IP_A, &[]).await;
    assert_eq!(tcp.num_waiting(), 2);

    // The waits end first: a connection still waiting while the peers are disconnected could
    // be handed to the sink or connected.
    timeout(WAIT, tcp.shut_down()).await.expect("shut_down did not return");
    assert_eq!(num_waiting.try_recv().ok(), Some(0));
    assert!(rx.try_recv().is_err());
    assert_eq!(tcp.num_connected(), 0);
}

#[tokio::test]
async fn sink_no_wait_after_shut_down() {
    let (tcp, _addr, mut rx) = listen_with_sink(tcp_with_limits(4, 4, NO_DEADLINE_MS)).await;
    let mut inbound = Inbound::new(&tcp).await;
    tcp.shut_down().await;

    // The connection would wait: it is dropped.
    establish(&tcp, IP_A).await;
    let mut client = inbound.connect(IP_A, TLS).await;
    assert_eq!(tcp.num_waiting(), 0);
    assert_eq!(tcp.num_waiting_tasks(), None);
    assert!(!inbound.busy());
    assert!(closed_by_server(&mut client).await);
    assert!(rx.try_recv().is_err());
    assert_eq!(tcp.num_connecting(), 0);
}

#[tokio::test]
async fn sink_shut_down_leaves_a_connection_in_its_handshake() {
    let (tcp, _addr, _rx) = listen_with_sink(tcp_with_limits(4, 4, 200)).await;
    ReadingHandshake(tcp.clone()).enable_handshake().await;
    let mut inbound = Inbound::new(&tcp).await;
    establish(&tcp, IP_A).await;

    // Silent until the deadline, then in its handshake.
    let client = inbound.connect(IP_A, &[]).await;
    assert_eq!(tcp.num_waiting(), 1);
    assert!(eventually(|| tcp.num_connecting() == 1).await);

    // As on a listener with no sink, `shut_down` does not end the task that sets it up...
    tcp.shut_down().await;
    assert!(inbound.busy());
    assert_eq!(tcp.num_connecting(), 1);

    // ...so the handshake can return the connection when it ends.
    drop(client);
    assert!(eventually(|| !inbound.busy()).await);
    assert_eq!(tcp.num_connecting(), 0);
}

#[tokio::test]
async fn sink_ended_waiting_tasks_are_not_kept() {
    let (tcp, _addr, mut rx) = listen_with_sink(tcp_with_limits(4, 4, NO_DEADLINE_MS)).await;
    let mut inbound = Inbound::new(&tcp).await;
    establish(&tcp, IP_A).await;

    for _ in 0..10 {
        let _client = inbound.connect(IP_A, TLS).await;
        handed_off(&mut rx).await;
        assert!(eventually(|| !inbound.busy()).await);
    }
    // Only the last task, which no later connection has replaced.
    assert_eq!(tcp.num_waiting_tasks(), Some(1));
}

#[tokio::test]
async fn waiting_admission_is_one_step() {
    let tcp = tcp_with_limits(20, 1, 5_000);
    establish(&tcp, IP_A).await;

    for _ in 0..500 {
        let granted = race(|addr| tcp.admit_waiting(addr));
        assert_eq!(granted.iter().flatten().count(), 1);
        assert_eq!(tcp.num_waiting(), 1);
        drop(granted);
        assert_eq!(tcp.num_waiting(), 0);
    }
}

#[tokio::test]
async fn waiting_admission_folds_mapped_addresses() {
    let tcp = tcp_with_limits(20, 1, 5_000);
    establish(&tcp, IP_A).await;

    let native = SocketAddr::from((IP_A, 1000));
    let mapped = SocketAddr::from((IP_A.to_ipv6_mapped(), 1001));
    let waiting = tcp.admit_waiting(native).unwrap();
    assert!(tcp.admit_waiting(mapped).is_none());

    // The connection that lets the mapped form wait is recorded under the native form.
    drop(waiting);
    assert!(tcp.admit_waiting(mapped).is_some());
}

/// As many of `num` connections of `ip` as may wait at once.
fn admitted(tcp: &Tcp, ip: IpAddr, num: u16) -> Vec<super::Waiting> {
    (1000..1000 + num).filter_map(|port| tcp.admit_waiting(SocketAddr::new(ip, port))).collect()
}

/// Tests that a loopback IP, in each of its forms, has the number of its own if that is set, and
/// that another IP keeps the number for an IP.
#[tokio::test]
async fn waiting_admission_has_a_number_of_its_own_for_loopback() {
    let (v4, v6) = (IpAddr::from(Ipv4Addr::LOCALHOST), IpAddr::from(Ipv6Addr::LOCALHOST));
    let mapped = IpAddr::from(Ipv4Addr::LOCALHOST.to_ipv6_mapped());

    let tcp = Tcp::new(Config {
        listener_ip: Some(v4),
        max_connections: 40,
        max_waiting_per_ip: 1,
        max_waiting_per_loopback_ip: Some(3),
        ..Default::default()
    });
    for ip in [v4, v6, IP_A.into()] {
        establish(&tcp, ip).await;
    }
    let of_v4 = admitted(&tcp, v4, 5);
    assert_eq!(of_v4.len(), 3);
    // The mapped form is the same IP.
    assert!(admitted(&tcp, mapped, 5).is_empty());
    assert_eq!(admitted(&tcp, v6, 5).len(), 3);
    assert_eq!(admitted(&tcp, IP_A.into(), 5).len(), 1);

    // Without the number, loopback is an IP as any other.
    let tcp = tcp_with_limits(40, 1, 5_000);
    establish(&tcp, v4).await;
    assert_eq!(admitted(&tcp, v4, 5).len(), 1);
}

#[tokio::test]
async fn sink_closed_before_first_byte() {
    let (tcp, addr, mut rx) = listen_with_sink(tcp_with_limits(1, 4, NO_DEADLINE_MS)).await;
    establish(&tcp, Ipv4Addr::LOCALHOST).await;

    // The wait runs in this task, so a panic in it fails the test.
    let source = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = connect_client(source.local_addr().unwrap(), &[]).await;
    let (stream, peer_addr) = source.accept().await.unwrap();
    drop(client);
    let sink = tcp.tls_sink.get().cloned().unwrap();
    let waiting = tcp.admit_waiting(peer_addr).unwrap();
    let permit = Arc::new(Semaphore::new(1)).acquire_owned().await.unwrap();
    let handled = timeout(WAIT, tcp.handle_by_first_bytes(sink, waiting, stream, peer_addr, permit)).await;
    assert!(handled.is_ok(), "the close did not end the wait");
    assert_eq!(tcp.num_waiting(), 0);

    // Through the listener, where one connection may wait: the TLS connection comes once the
    // closed one no longer counts as waiting, so it waits in its turn and is handed off.
    let closed = connect_client(addr, &[]).await;
    assert!(eventually(|| tcp.num_waiting() == 1).await);
    drop(closed);
    assert!(eventually(|| tcp.num_waiting() == 0).await, "the close did not end the wait");
    let _client = connect_client(addr, TLS).await;
    handed_off(&mut rx).await;
    assert_eq!(tcp.num_connecting(), 0);
    assert_eq!(tcp.num_connected(), 1);
    // Both connections gave their permit back: the listener holds one for the next connection.
    assert!(eventually(|| tcp.inbound_permits.available_permits() == 1).await);
}

#[tokio::test]
async fn sink_reset_before_first_byte_is_dropped() {
    let (tcp, _addr, mut rx) = listen_with_sink(tcp_with_limits(4, 4, NO_DEADLINE_MS)).await;
    let mut inbound = Inbound::new(&tcp).await;
    establish(&tcp, IP_A).await;

    let client = inbound.connect(IP_A, &[]).await;
    assert_eq!(tcp.num_waiting(), 1);

    // A reset makes the read of the first bytes fail.
    client.set_zero_linger().unwrap();
    drop(client);
    assert!(eventually(|| !inbound.busy()).await);
    assert_eq!(tcp.num_waiting(), 0);
    assert_eq!(tcp.num_connected(), 1);
    assert_eq!(tcp.num_connecting(), 0);
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn sink_inbound_respects_limit() {
    // All eight connections may wait; two connections per IP are allowed, and the IP has one.
    let tcp = Tcp::new(Config {
        listener_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        max_connections: 16,
        max_connections_per_ip: 2,
        max_waiting_per_ip: 8,
        first_bytes_timeout_ms: 200,
        ..Default::default()
    });
    let (tcp, _addr, _rx) = listen_with_sink(tcp).await;
    let mut inbound = Inbound::new(&tcp).await;
    establish(&tcp, IP_A).await;

    // This checks the count from end to end. The handlers do not run in parallel on this
    // runtime: `admit_inbound_is_one_step` tests the lock.
    let _clients = inbound.connect_n(8, IP_A, OTHER).await;

    // The limit holds while the handlers run...
    let done = eventually(|| {
        assert!(tcp.num_connected() + tcp.num_connecting() <= 2);
        !inbound.busy()
    });
    assert!(done.await, "the handlers did not finish");
    // ...and once they are all done.
    assert_eq!(tcp.num_connected(), 2);
    assert_eq!(tcp.num_connecting(), 0);
}

#[tokio::test]
async fn admit_inbound_is_one_step() {
    // The listener gives `admit_inbound` the address it checks for self-connects.
    let (tcp, _addr, _rx) = listen_with_sink(tcp_with_limits(1, 4, 200)).await;

    for _ in 0..500 {
        let admitted = race(|addr| tcp.admit_inbound(addr));
        assert_eq!(admitted.iter().filter(|admitted| **admitted).count(), 1);
        assert_eq!(tcp.num_connecting(), 1);
        tcp.connecting.lock().clear();
    }
}

#[tokio::test]
async fn sink_registered_after_listener_start() {
    let tcp = tcp_with_limits(1, 4, 200);
    let addr = tcp.enable_listener().await.unwrap();
    let (tx, mut rx) = mpsc::unbounded_channel();
    tcp.set_tls_sink(Arc::new(ChannelSink(tx)));
    establish(&tcp, Ipv4Addr::LOCALHOST).await;

    let _client = connect_client(addr, TLS).await;
    handed_off(&mut rx).await;
}

#[tokio::test]
async fn no_sink_tls_bytes_are_handled_as_a_regular_connection() {
    let tcp = tcp_with_limits(1, 4, 200);
    let addr = tcp.enable_listener().await.unwrap();

    let _client = connect_client(addr, TLS).await;
    assert!(eventually(|| tcp.num_connected() == 1).await);
}

/// Tests the IPv4-mapped form of loopback where it is the first form of the IP to wait: it has
/// the number of loopback if that is set, and the number of an IP if it is not.
#[tokio::test]
async fn the_mapped_form_of_loopback_has_the_number_of_loopback_when_it_waits_first() {
    let v4 = IpAddr::from(Ipv4Addr::LOCALHOST);
    let mapped = IpAddr::from(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
    for (max_waiting_per_loopback_ip, of_ten) in [(Some(6), 6), (None, 2)] {
        let tcp = Tcp::new(Config {
            listener_ip: Some(v4),
            max_connections: 40,
            max_waiting_per_ip: 2,
            max_waiting_per_loopback_ip,
            ..Default::default()
        });
        establish(&tcp, v4).await;
        assert_eq!(admitted(&tcp, mapped, 10).len(), of_ten);
    }
}
