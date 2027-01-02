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

//! What the crate's tests share.

use crate::{
    Admission,
    Budget,
    Class,
    Config,
    EndReason,
    Established,
    Handler,
    Identity,
    LinkConfig,
    LinkEvent,
    Links,
    Observer,
    Peer,
    Place,
    Refusal,
    Reply,
    Requester,
    Role,
    Route,
    Server,
    Setup,
    SetupError,
    StartError,
    TlsConfigs,
    conn::CLIENT_PREFACE,
    items::{BODY_CHUNK_BYTES, ITEM_LENGTH_BYTES},
    link::Connector,
    setup::{accept, dial},
    start_requester,
    start_server,
};

use snarkos_utilities::locks::parking_lot::Mutex;

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame};
use std::{
    collections::{BTreeMap, HashMap},
    convert::Infallible,
    fmt::Debug,
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        LazyLock,
        OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker, ready},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, WriteHalf},
    sync::{mpsc, watch},
    task::JoinHandle,
    time::Sleep,
};

/// The upper bound of every wait in a test.
pub(crate) const WAIT: Duration = Duration::from_secs(5);
/// The IP the accepting end sees.
pub(crate) const IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
/// The link id the dialing end chooses.
pub(crate) const LINK: [u8; 16] = [9; 16];
/// The items `b"ab"` and `b""` as a reply body.
pub(crate) static TWO_ITEMS: [u8; 18] = [2, 0, 0, 0, 0, 0, 0, 0, 0x61, 0x62, 0, 0, 0, 0, 0, 0, 0, 0];

/// h2's name for the limit of `MAX_OWN_RESETS`.
pub(crate) const RESETS_SPENT: &str = "too_many_internal_resets";

/// The reason of a connection that ended at that limit.
pub(crate) fn resets_spent() -> EndReason {
    EndReason::LimitReached(RESETS_SPENT.into())
}

/// Waits for `future`, at most `WAIT`.
pub(crate) async fn soon<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(WAIT, future).await.expect("the wait took too long")
}

/// Waits until `holds` is true, at most `WAIT`.
pub(crate) async fn until(holds: impl Fn() -> bool) {
    let held = async {
        while !holds() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    soon(held).await;
}

/// Waits until `value` gives `expected`, at most `WAIT`.
pub(crate) async fn until_is<T: PartialEq + Debug>(value: impl Fn() -> T, expected: &T) {
    let reached = async {
        while value() != *expected {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    let reached = tokio::time::timeout(WAIT, reached).await;
    assert!(reached.is_ok(), "{:?} did not come to {expected:?}", value());
}

/// The settings of an end that sends a PING every 100 ms, and that ends its connection when a PING
/// goes unanswered for 200 ms or a pending write moves less than 64 KiB in 200 ms.
pub(crate) fn fast_keep_alive() -> Config {
    Config {
        keep_alive_interval: Duration::from_millis(100),
        keep_alive_timeout: Duration::from_millis(200),
        ..Config::default()
    }
}

/// An identity whose address is 32 bytes and whose "signature" is a 16-byte keyed checksum of
/// (address, message). It binds a signature to its address and message, which is all these tests
/// need; anyone can forge it.
pub(crate) struct FakeIdentity(pub [u8; 32]);

/// The identity whose address is `[n; 32]`.
pub(crate) fn fake(n: u8) -> Arc<FakeIdentity> {
    Arc::new(FakeIdentity([n; 32]))
}

/// FNV-1a, 64 bits, over `parts`, starting from `seed`.
fn fnv1a(seed: u64, parts: &[&[u8]]) -> u64 {
    parts
        .iter()
        .flat_map(|part| part.iter())
        .fold(seed, |hash, byte| (hash ^ u64::from(*byte)).wrapping_mul(0x100_0000_01b3))
}

/// Two FNV-1a hashes of `address || message`, the second seeded with the first.
fn checksum(address: &[u8; 32], message: &[u8]) -> Vec<u8> {
    let first = fnv1a(0xcbf2_9ce4_8422_2325, &[address, message]);
    let second = fnv1a(first, &[address, message]);
    [first.to_le_bytes(), second.to_le_bytes()].concat()
}

/// By address: the signatures that it made, and those of it that were verified.
type SignatureCounts = BTreeMap<[u8; 32], (usize, usize)>;

/// The counts of every test of the process.
static SIGNATURES: LazyLock<Mutex<SignatureCounts>> = LazyLock::new(Mutex::default);

/// How many signatures `fake(n)` made, and how many of its signatures were verified. A test that
/// asks has identities of its own.
pub(crate) fn signatures(n: u8) -> (usize, usize) {
    SIGNATURES.lock().get(&[n; 32]).copied().unwrap_or_default()
}

impl Identity for FakeIdentity {
    type Address = [u8; 32];

    const ADDRESS_BYTES: usize = 32;
    const SIGNATURE_BYTES: usize = 16;

    fn address(&self) -> Self::Address {
        self.0
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        SIGNATURES.lock().entry(self.0).or_default().0 += 1;
        checksum(&self.0, message)
    }

    fn verify(address: &Self::Address, message: &[u8], signature: &[u8]) -> bool {
        SIGNATURES.lock().entry(*address).or_default().1 += 1;
        checksum(address, message) == signature
    }

    fn address_bytes(address: &Self::Address) -> Vec<u8> {
        address.to_vec()
    }

    fn address_from_bytes(bytes: &[u8]) -> Option<Self::Address> {
        bytes.try_into().ok()
    }
}

/// What `fake(n)` sets up connections with. Its listener port is `4000 + n`.
pub(crate) fn setup(n: u8) -> Setup<FakeIdentity> {
    Setup {
        identity: fake(n),
        tls: TlsConfigs::generate().unwrap(),
        listener_port: 4000 + u16::from(n),
        deadline: Duration::from_secs(10),
    }
}

/// A connection that `fake(1)` dialed over `a` and `fake(2)` accepted over `b`: the dialing end, then
/// the accepting end.
pub(crate) async fn establish<A, B>(
    role: Role,
    a: A,
    b: B,
) -> (Established<A, FakeIdentity>, Established<B, FakeIdentity>)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (d, s, admit) = (setup(1), setup(2), AdmitOnly(vec![[1; 32]]));
    let (dialed, accepted) = tokio::join!(dial(&d, a, role, LINK, &[2; 32]), accept(&s, b, IP, &admit));
    (dialed.unwrap(), accepted.unwrap())
}

/// As `establish`, over an in-memory pipe.
pub(crate) async fn established_pair(
    role: Role,
) -> (Established<DuplexStream, FakeIdentity>, Established<DuplexStream, FakeIdentity>) {
    let (a, b) = tokio::io::duplex(64 * 1024);
    establish(role, a, b).await
}

/// The two ends of an established connection: the one that sends requests, then the one that serves.
pub(crate) async fn ends(
    role: Role,
) -> (Established<DuplexStream, FakeIdentity>, Established<DuplexStream, FakeIdentity>) {
    let (dialed, accepted) = established_pair(role).await;
    if dialed.sends_requests() { (dialed, accepted) } else { (accepted, dialed) }
}

/// Starts HTTP/2 on both ends of a connection. `serving` starts the end that serves. The
/// connection has a budget of its own.
pub(crate) async fn start_both<S>(
    requesting: Established<S, FakeIdentity>,
    serving: impl Future<Output = Result<Server, StartError>>,
    config: &Config,
) -> (Requester, Server)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    start_both_charging(requesting, serving, config, &Budget::default()).await
}

/// As `start_both`, with a connection that charges `budget`.
pub(crate) async fn start_both_charging<S>(
    requesting: Established<S, FakeIdentity>,
    serving: impl Future<Output = Result<Server, StartError>>,
    config: &Config,
    budget: &Budget,
) -> (Requester, Server)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (requester, server) = tokio::join!(start_requester(requesting, config, budget, Arc::default()), serving);
    (requester.unwrap(), server.unwrap())
}

/// A body by hand, without a stated length: its chunks, the last one first, and then either its
/// end or nothing more, for ever.
pub(crate) struct HandBody {
    pub chunks: Vec<&'static [u8]>,
    pub stalls: bool,
}

impl Body for HandBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        match self.chunks.pop() {
            Some(chunk) => Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(chunk))))),
            None if self.stalls => Poll::Pending,
            None => Poll::Ready(None),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.chunks.is_empty() && !self.stalls
    }
}

/// A body that a test feeds: the chunks sent to it, and its end once the sender is dropped.
#[derive(Default)]
pub(crate) struct FedBody(pub Option<mpsc::UnboundedReceiver<Bytes>>);

impl Body for FedBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let Some(chunks) = &mut self.0 else { return Poll::Ready(None) };
        let chunk = ready!(chunks.poll_recv(cx));
        if chunk.is_none() {
            self.0 = None;
        }
        Poll::Ready(chunk.map(|chunk| Ok(Frame::data(chunk))))
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_none()
    }
}

/// The bytes of `body`, and the size of its largest frame. No frame is empty.
pub(crate) async fn frames<B>(body: &mut B) -> (Vec<u8>, usize)
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Debug,
{
    let (mut bytes, mut largest) = (Vec::new(), 0);
    while let Some(frame) = soon(body.frame()).await {
        let chunk = frame.unwrap().into_data().unwrap();
        assert!(!chunk.is_empty());
        largest = largest.max(chunk.len());
        bytes.extend_from_slice(&chunk);
    }
    (bytes, largest)
}

/// The settings of an end that sends no PING within the time of a test, and whose connection must
/// take 64 KiB in each 200 ms while something waits to be written.
pub(crate) fn slow_writes_close() -> Config {
    Config {
        keep_alive_interval: Duration::from_secs(3600),
        keep_alive_timeout: Duration::from_millis(200),
        ..Config::default()
    }
}

/// What a test makes the reads of a `Stall` do.
#[derive(Clone, Copy)]
pub(crate) enum Fault {
    /// Give bytes that are no TLS record.
    Garbage,
    /// Fail with `ConnectionReset`.
    Reset,
}

/// What a test does to a `Stall`, and sees of it.
#[derive(Default)]
pub(crate) struct Stalls {
    /// Set to make every read pending.
    pub reads: AtomicBool,
    /// Set to make every read do this.
    pub fault: Mutex<Option<Fault>>,
    /// Set to make every write pending.
    pub writes: AtomicBool,
    /// Unless zero, the bytes that writes take in a second.
    pub write_rate: AtomicUsize,
    /// Whether the stream has been dropped.
    pub dropped: AtomicBool,
    /// Wakes the read that `reads` made pending.
    read_waker: Mutex<Option<Waker>>,
}

impl Stalls {
    /// Lets the reads through again.
    pub(crate) fn resume_reads(&self) {
        self.reads.store(false, Ordering::Relaxed);
        if let Some(waker) = self.read_waker.lock().take() {
            waker.wake();
        }
    }
}

/// A stream that passes reads and writes through until it is told to stall or slow them, or to
/// fail its reads.
pub(crate) struct Stall<T> {
    io: T,
    stalls: Arc<Stalls>,
    /// The bytes a slowed write may take, and when they were last counted. What the rate allows
    /// while nothing is written is saved up.
    allowed: (f64, Instant),
    /// Wakes a slowed write that waits.
    tick: Pin<Box<Sleep>>,
}

pub(crate) fn stall<T>(io: T) -> (Stall<T>, Arc<Stalls>) {
    let stalls = Arc::new(Stalls::default());
    let tick = Box::pin(tokio::time::sleep(Duration::ZERO));
    (Stall { io, stalls: stalls.clone(), allowed: (0.0, Instant::now()), tick }, stalls)
}

impl<T> Drop for Stall<T> {
    fn drop(&mut self) {
        self.stalls.dropped.store(true, Ordering::Relaxed);
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Stall<T> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let mut read_waker = self.stalls.read_waker.lock();
        if self.stalls.reads.load(Ordering::Relaxed) {
            *read_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        drop(read_waker);
        let fault = *self.stalls.fault.lock();
        match fault {
            Some(Fault::Garbage) => {
                let length = buf.remaining().min(64);
                buf.put_slice(&[0xAB; 64][..length]);
                Poll::Ready(Ok(()))
            }
            Some(Fault::Reset) => Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
            None => Pin::new(&mut self.io).poll_read(cx, buf),
        }
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Stall<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.stalls.writes.load(Ordering::Relaxed) {
            return Poll::Pending;
        }
        let this = &mut *self;
        let (now, rate) = (Instant::now(), this.stalls.write_rate.load(Ordering::Relaxed));
        if rate == 0 {
            this.allowed = (0.0, now);
            return Pin::new(&mut this.io).poll_write(cx, buf);
        }
        let (allowed, counted) = this.allowed;
        this.allowed = (allowed + rate as f64 * (now - counted).as_secs_f64(), now);
        if this.allowed.0 < 1.0 {
            this.tick.as_mut().reset(tokio::time::Instant::now() + Duration::from_millis(10));
            let _ = this.tick.as_mut().poll(cx);
            return Poll::Pending;
        }
        let take = buf.len().min(this.allowed.0 as usize);
        let written = ready!(Pin::new(&mut this.io).poll_write(cx, &buf[..take]))?;
        this.allowed.0 -= written as f64;
        Poll::Ready(Ok(written))
    }

    // As with a socket, there is nothing to flush below the writes.
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Counts itself in `live` until it is dropped.
struct Tracked(Vec<u8>, Arc<watch::Sender<usize>>);

impl AsRef<[u8]> for Tracked {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Tracked {
    fn drop(&mut self) {
        self.1.send_modify(|live| *live -= 1);
    }
}

/// `size` bytes that count in `live` for as long as anything holds them or a slice of them.
pub(crate) fn tracked(size: usize, live: &Arc<watch::Sender<usize>>) -> Bytes {
    live.send_modify(|live| *live += 1);
    Bytes::from_owner(Tracked(vec![7; size], live.clone()))
}

/// HTTP/2 frame types and flags.
pub(crate) mod raw {
    pub(crate) const DATA: u8 = 0;
    pub(crate) const HEADERS: u8 = 1;
    pub(crate) const RST_STREAM: u8 = 3;
    pub(crate) const SETTINGS: u8 = 4;
    pub(crate) const PING: u8 = 6;
    pub(crate) const GOAWAY: u8 = 7;
    pub(crate) const WINDOW_UPDATE: u8 = 8;
    pub(crate) const ACK: u8 = 0x1;
    pub(crate) const END_STREAM: u8 = 0x1;
    pub(crate) const END_HEADERS: u8 = 0x4;
    /// The error code CANCEL, as the payload of a RST_STREAM.
    pub(crate) const CANCEL: [u8; 4] = 8u32.to_be_bytes();
    /// The error code REFUSED_STREAM, as the payload of a RST_STREAM.
    pub(crate) const REFUSED_STREAM: [u8; 4] = 7u32.to_be_bytes();
    /// `:status: 200` as a header block: entry 8 of the HPACK static table.
    pub(crate) const STATUS_200: &[u8] = &[0x88];
    /// The setting of the initial window of a stream, set to zero.
    pub(crate) const NO_STREAM_WINDOW: &[u8] = &[0, 4, 0, 0, 0, 0];
}

/// One HTTP/2 frame, as bytes.
pub(crate) fn frame(kind: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let length = &(payload.len() as u32).to_be_bytes()[1..];
    [length, &[kind, flags], &stream_id.to_be_bytes(), payload].concat()
}

/// One HTTP/2 frame that was read.
#[derive(Debug)]
pub(crate) struct RawFrame {
    pub kind: u8,
    pub flags: u8,
    pub stream_id: u32,
    pub payload: Vec<u8>,
}

/// The next frame, or `None` once the stream has ended.
pub(crate) async fn read_frame(stream: &mut (impl AsyncRead + Unpin)) -> Option<RawFrame> {
    let mut head = [0u8; 9];
    stream.read_exact(&mut head).await.ok()?;
    let mut payload = vec![0u8; u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize];
    stream.read_exact(&mut payload).await.ok()?;
    let stream_id = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
    Some(RawFrame { kind: head[3], flags: head[4], stream_id, payload })
}

/// The end that sends requests, as bare HTTP/2 frames. It reads every frame the peer sends, and
/// answers none of them by itself.
pub(crate) struct RawClient<W> {
    reader: JoinHandle<()>,
    write: W,
    frames: mpsc::UnboundedReceiver<RawFrame>,
    next_id: u32,
}

impl<W> Drop for RawClient<W> {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

/// Sends the client preface and `settings` over `stream`.
pub(crate) async fn raw_client<S>(stream: S, settings: &[u8]) -> RawClient<WriteHalf<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut read, write) = tokio::io::split(stream);
    let (sender, frames) = mpsc::unbounded_channel();
    let reader = tokio::spawn(async move {
        while let Some(frame) = read_frame(&mut read).await {
            if sender.send(frame).is_err() {
                return;
            }
        }
    });
    let mut client = RawClient { reader, write, frames, next_id: 1 };
    client.send(CLIENT_PREFACE).await;
    client.send(&frame(raw::SETTINGS, 0, 0, settings)).await;
    client
}

/// A raw requesting end that has sent `settings` and done the ready exchange. It answers no PING.
pub(crate) async fn ready_client<S>(stream: S, settings: &[u8]) -> RawClient<WriteHalf<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut client = raw_client(stream, settings).await;
    client.settle().await;
    client.ready().await;
    client
}

impl<W: AsyncWrite + Unpin> RawClient<W> {
    pub(crate) async fn send(&mut self, bytes: &[u8]) {
        self.try_send(bytes).await.unwrap();
    }

    /// As `send`, for bytes that the peer may not take to the end.
    pub(crate) async fn try_send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.write.write_all(bytes).await?;
        self.write.flush().await
    }

    /// The HEADERS frame of a POST to `path` on a new stream, and the id of the stream.
    pub(crate) fn post_frame(&mut self, path: &str, flags: u8) -> (u32, Vec<u8>) {
        let id = self.next_id;
        self.next_id += 2;
        // `:method: POST`, `:scheme: https`, and `:path` as a literal.
        let block = [&[0x83, 0x87, 0x04, path.len() as u8], path.as_bytes()].concat();
        (id, frame(raw::HEADERS, flags | raw::END_HEADERS, id, &block))
    }

    /// Sends a POST to `path` on a new stream and returns the id of the stream.
    pub(crate) async fn post(&mut self, path: &str, flags: u8) -> u32 {
        let (id, headers) = self.post_frame(path, flags);
        self.send(&headers).await;
        id
    }

    /// Sends a POST to `path` with `body`, in one write, and returns the id of the stream.
    pub(crate) async fn post_with(&mut self, path: &str, body: &[u8]) -> u32 {
        let (id, headers) = self.post_frame(path, 0);
        self.send(&[headers, frame(raw::DATA, raw::END_STREAM, id, body)].concat()).await;
        id
    }

    /// Makes `id` the stream of the next request.
    pub(crate) fn skip_to(&mut self, id: u32) {
        self.next_id = id;
    }

    /// Waits until the peer has sent GOAWAY or the connection has ended.
    pub(crate) async fn ended(&mut self) {
        while let Some(frame) = self.frames.recv().await {
            if frame.kind == raw::GOAWAY {
                return;
            }
        }
    }

    /// The next frame that is `wanted`. Panics if the connection ends first.
    pub(crate) async fn next_frame(&mut self, wanted: impl Fn(&RawFrame) -> bool) -> RawFrame {
        loop {
            let frame = soon(self.frames.recv()).await.expect("the connection ended");
            if wanted(&frame) {
                return frame;
            }
        }
    }

    /// The next frame that is `wanted`, if one comes within `wait`.
    pub(crate) async fn frame_within(
        &mut self,
        wait: Duration,
        wanted: impl Fn(&RawFrame) -> bool,
    ) -> Option<RawFrame> {
        let next = async {
            loop {
                let frame = self.frames.recv().await?;
                if wanted(&frame) {
                    return Some(frame);
                }
            }
        };
        tokio::time::timeout(wait, next).await.ok().flatten()
    }

    /// The answer to the request on stream `id`: its HEADERS, or the RST_STREAM that cut it.
    pub(crate) async fn answer(&mut self, id: u32) -> RawFrame {
        self.next_frame(|frame| frame.stream_id == id && matches!(frame.kind, raw::HEADERS | raw::RST_STREAM)).await
    }

    /// Waits for the answer on stream `id` and checks that it is a 200.
    pub(crate) async fn answer_ok(&mut self, id: u32) {
        let answer = self.answer(id).await;
        assert_eq!((answer.kind, &answer.payload[..1]), (raw::HEADERS, raw::STATUS_200));
    }

    /// The HEADERS and DATA frames of the answer on stream `id`, up to the frame that ends the
    /// stream or the RST_STREAM that cuts it.
    pub(crate) async fn reply_frames(&mut self, id: u32) -> Vec<RawFrame> {
        let mut frames = Vec::new();
        loop {
            let wanted = |frame: &RawFrame| {
                frame.stream_id == id && matches!(frame.kind, raw::HEADERS | raw::DATA | raw::RST_STREAM)
            };
            let frame = self.next_frame(wanted).await;
            let last = frame.kind == raw::RST_STREAM || frame.flags & raw::END_STREAM != 0;
            frames.push(frame);
            if last {
                return frames;
            }
        }
    }

    /// Lets the peer send `bytes` more on stream `id`, and on the connection.
    pub(crate) async fn widen(&mut self, id: u32, bytes: u32) {
        let update = |id| frame(raw::WINDOW_UPDATE, 0, id, &bytes.to_be_bytes());
        self.send(&[update(0), update(id)].concat()).await;
    }

    /// Acknowledges the peer's settings.
    pub(crate) async fn settle(&mut self) {
        self.next_frame(|frame| frame.kind == raw::SETTINGS && frame.flags & raw::ACK == 0).await;
        self.send(&frame(raw::SETTINGS, raw::ACK, 0, &[])).await;
    }

    /// Sends the ready request and waits for its answer.
    pub(crate) async fn ready(&mut self) {
        let id = self.post(crate::conn::READY_PATH, raw::END_STREAM).await;
        self.answer_ok(id).await;
    }
}

/// The end that serves requests, as bare HTTP/2 frames. It acknowledges the settings and the PINGs
/// of the peer, and answers every request with a 200 that has no body.
pub(crate) struct RawServer {
    tasks: [JoinHandle<()>; 2],
    writes: mpsc::UnboundedSender<Vec<u8>>,
}

impl Drop for RawServer {
    fn drop(&mut self) {
        self.tasks.iter().for_each(JoinHandle::abort);
    }
}

impl RawServer {
    /// Writes `bytes` to the peer, after what is already waiting to be written.
    pub(crate) fn send(&self, bytes: Vec<u8>) {
        let _ = self.writes.send(bytes);
    }
}

/// Reads the client preface and sends empty settings over `stream`.
pub(crate) fn raw_server<S>(stream: S) -> RawServer
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut read, mut write) = tokio::io::split(stream);
    let (writes, mut waiting) = mpsc::unbounded_channel::<Vec<u8>>();
    let writer = tokio::spawn(async move {
        while let Some(bytes) = waiting.recv().await {
            if write.write_all(&bytes).await.is_err() || write.flush().await.is_err() {
                return;
            }
        }
    });
    let answers = writes.clone();
    let reader = tokio::spawn(async move {
        let mut preface = [0u8; 24];
        if read.read_exact(&mut preface).await.is_err() {
            return;
        }
        while let Some(got) = read_frame(&mut read).await {
            let answer = match got.kind {
                raw::SETTINGS if got.flags & raw::ACK == 0 => frame(raw::SETTINGS, raw::ACK, 0, &[]),
                raw::PING if got.flags & raw::ACK == 0 => frame(raw::PING, raw::ACK, 0, &got.payload),
                raw::HEADERS => frame(raw::HEADERS, raw::END_STREAM | raw::END_HEADERS, got.stream_id, raw::STATUS_200),
                _ => continue,
            };
            if answers.send(answer).is_err() {
                return;
            }
        }
    });
    let server = RawServer { tasks: [reader, writer], writes };
    server.send(frame(raw::SETTINGS, 0, 0, &[]));
    server
}

/// Admits every IP, and the peers whose address is in the list.
pub(crate) struct AdmitOnly(pub Vec<[u8; 32]>);

impl Admission<FakeIdentity> for AdmitOnly {
    fn admit_ip(&self, _ip: IpAddr) -> bool {
        true
    }

    fn admit_peer(&self, _listener_addr: SocketAddr, address: &[u8; 32]) -> bool {
        self.0.contains(address)
    }
}

async fn assert_data_flows(from: &mut (impl AsyncWrite + Unpin), to: &mut (impl AsyncRead + Unpin), data: &[u8; 4]) {
    from.write_all(data).await.unwrap();
    from.flush().await.unwrap();
    let mut buf = [0u8; 4];
    to.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, data);
}

/// Sends four bytes each way between the two ends of a connection.
pub(crate) async fn assert_data_flows_both_ways<A, B>(a: &mut A, b: &mut B)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    assert_data_flows(a, b, b"ping").await;
    assert_data_flows(b, a, b"pong").await;
}

#[test]
fn fake_identity_binds_address_and_message() {
    let a = fake(1);
    let sig = a.sign(b"hello");
    assert_eq!(sig.len(), FakeIdentity::SIGNATURE_BYTES);
    assert!(FakeIdentity::verify(&a.address(), b"hello", &sig));
    assert!(!FakeIdentity::verify(&a.address(), b"hellp", &sig));
    assert!(!FakeIdentity::verify(&fake(2).address(), b"hello", &sig));
    assert_eq!(FakeIdentity::address_from_bytes(&FakeIdentity::address_bytes(&a.address())), Some(a.address()));
    assert_eq!(FakeIdentity::address_from_bytes(&[0u8; 31]), None);
}

/// What a test does to the two ends of a `Wire`, and sees of them.
#[derive(Default)]
pub(crate) struct WireState {
    cut: AtomicBool,
    dropped: [AtomicBool; 2],
    readers: Mutex<[Option<Waker>; 2]>,
}

/// The end of a wire that the dialer holds.
pub(crate) const DIALER: usize = 0;
/// The end of a wire that the acceptor holds.
pub(crate) const ACCEPTOR: usize = 1;

impl WireState {
    /// Fails every later read and write of both ends.
    pub(crate) fn cut(&self) {
        self.cut.store(true, Ordering::Relaxed);
        self.readers.lock().iter_mut().filter_map(Option::take).for_each(Waker::wake);
    }

    /// Whether `end` has been dropped.
    pub(crate) fn is_dropped(&self, end: usize) -> bool {
        self.dropped[end].load(Ordering::Relaxed)
    }
}

/// One end of an in-memory pipe that a test can cut.
pub(crate) struct Wire {
    io: DuplexStream,
    state: Arc<WireState>,
    end: usize,
}

/// A pipe: the end for the dialer, the end for the acceptor, and what the test keeps.
pub(crate) fn wire() -> (Wire, Wire, Arc<WireState>) {
    let (a, b) = tokio::io::duplex(64 * 1024);
    let state = Arc::new(WireState::default());
    (Wire { io: a, state: state.clone(), end: DIALER }, Wire { io: b, state: state.clone(), end: ACCEPTOR }, state)
}

impl Drop for Wire {
    fn drop(&mut self) {
        self.state.dropped[self.end].store(true, Ordering::Relaxed);
    }
}

impl AsyncRead for Wire {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let mut readers = self.state.readers.lock();
        if self.state.cut.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        readers[self.end] = Some(cx.waker().clone());
        drop(readers);
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Wire {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.state.cut.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// The links of a test node.
pub(crate) type TestLinks = Links<FakeIdentity, Arc<Pipes>>;

/// Where the dials of a test node to an address go.
#[derive(Clone)]
pub(crate) enum Target {
    /// To the hand-over of these links, as a connection from this address.
    Node(TestLinks, SocketAddr),
    /// To the test.
    Hand(mpsc::UnboundedSender<Wire>),
    /// Nowhere: the connect stays pending.
    Pending,
}

/// The connector of a test node: it makes a wire for each dial, and counts the dials. A dial to
/// an address without a target is refused.
#[derive(Default)]
pub(crate) struct Pipes {
    targets: Mutex<HashMap<SocketAddr, Target>>,
    dials: AtomicUsize,
    /// Set to make the next dial panic.
    pub panics: AtomicBool,
    /// The peer and the local IP of each dial.
    pub asked: Mutex<Vec<(SocketAddr, Option<IpAddr>)>>,
    /// When each dial was made.
    pub times: Mutex<Vec<tokio::time::Instant>>,
    wires: Mutex<Vec<Arc<WireState>>>,
}

impl Pipes {
    pub(crate) fn route(&self, addr: SocketAddr, target: Target) {
        self.targets.lock().insert(addr, target);
    }

    /// The wires of the dials that reached a target, in their order.
    pub(crate) fn wires(&self) -> Vec<Arc<WireState>> {
        self.wires.lock().clone()
    }

    pub(crate) fn dials(&self) -> usize {
        self.dials.load(Ordering::Relaxed)
    }

    /// Whether both ends of every wire have been dropped.
    pub(crate) fn all_dropped(&self) -> bool {
        self.wires.lock().iter().all(|wire| wire.is_dropped(DIALER) && wire.is_dropped(ACCEPTOR))
    }
}

impl Connector for Arc<Pipes> {
    type Stream = Wire;

    async fn connect(&self, peer: SocketAddr, local_ip: Option<IpAddr>) -> io::Result<Wire> {
        self.dials.fetch_add(1, Ordering::Relaxed);
        self.asked.lock().push((peer, local_ip));
        self.times.lock().push(tokio::time::Instant::now());
        if self.panics.swap(false, Ordering::Relaxed) {
            std::panic::resume_unwind(Box::new("the connector panics"));
        }
        let target = self.targets.lock().get(&peer).cloned();
        let Some(target) = target else { return Err(io::ErrorKind::ConnectionRefused.into()) };
        if matches!(target, Target::Pending) {
            std::future::pending::<()>().await;
        }
        let (dialer, acceptor, state) = wire();
        self.wires.lock().push(state);
        match target {
            Target::Node(links, from) => links.hand_over(acceptor, from),
            Target::Hand(wires) => wires.send(acceptor).map_err(|_| io::ErrorKind::ConnectionRefused)?,
            Target::Pending => {}
        }
        Ok(dialer)
    }
}

/// What a test has `Seen` call with each event.
type CallBack = Box<dyn Fn(&LinkEvent<FakeIdentity>) + Send + Sync>;

/// Records the events of a test node.
pub(crate) struct Seen {
    events: Mutex<Vec<LinkEvent<FakeIdentity>>>,
    /// Counts the events, to wake `wait`.
    told: watch::Sender<usize>,
    /// Called with each event before it is recorded.
    pub first: OnceLock<CallBack>,
}

impl Default for Seen {
    fn default() -> Self {
        Self { events: Mutex::default(), told: watch::channel(0).0, first: OnceLock::new() }
    }
}

impl Observer<FakeIdentity> for Seen {
    fn event(&self, event: LinkEvent<FakeIdentity>) {
        if let Some(first) = self.first.get() {
            first(&event);
        }
        self.events.lock().push(event);
        self.told.send_modify(|told| *told += 1);
    }
}

impl Seen {
    /// How many of the events are `wanted`.
    pub(crate) fn count(&self, wanted: impl Fn(&LinkEvent<FakeIdentity>) -> bool) -> usize {
        self.events.lock().iter().filter(|event| wanted(event)).count()
    }

    /// What `of` gives for the events, in their order.
    pub(crate) fn collect<T>(&self, of: impl Fn(&LinkEvent<FakeIdentity>) -> Option<T>) -> Vec<T> {
        self.events.lock().iter().filter_map(of).collect()
    }

    pub(crate) fn len(&self) -> usize {
        self.events.lock().len()
    }

    /// Whether `Up` and `Down` took turns in the events, from an `Up`.
    pub(crate) fn alternates(&self) -> bool {
        let events = self.events.lock();
        let ups = events.iter().filter_map(|event| match event {
            LinkEvent::Up { .. } => Some(true),
            LinkEvent::Down { .. } => Some(false),
            _ => None,
        });
        ups.enumerate().all(|(nth, is_up)| is_up == (nth % 2 == 0))
    }

    /// The events, for the text of a failed assertion.
    pub(crate) fn text(&self) -> String {
        format!("{:?}", *self.events.lock())
    }

    /// Waits until `count` of the events are `wanted`.
    pub(crate) async fn wait(&self, count: usize, wanted: impl Fn(&LinkEvent<FakeIdentity>) -> bool) {
        let mut told = self.told.subscribe();
        let seen = async {
            while self.count(&wanted) < count {
                let _ = told.changed().await;
            }
        };
        if tokio::time::timeout(WAIT, seen).await.is_err() {
            panic!("the events did not come: {}", self.text());
        }
    }
}

pub(crate) fn is_up(event: &LinkEvent<FakeIdentity>) -> bool {
    matches!(event, LinkEvent::Up { .. })
}

pub(crate) fn is_down(event: &LinkEvent<FakeIdentity>) -> bool {
    matches!(event, LinkEvent::Down { .. })
}

/// A route of the link tests. Its requests wait for a slot for longer than a test runs.
pub(crate) const fn link_route(path: &'static str, class: Class) -> Route {
    Route {
        path,
        class,
        max_wait: Duration::from_secs(60),
        deadline: None,
        progress: WAIT,
        pace: None,
        max_request_bytes: 1000,
        max_response_bytes: 64 * 1024 * 1024,
        max_item_bytes: 64 * 1024 * 1024,
    }
}

/// Answered with the body of the request as one item.
pub(crate) static LINK_ECHO: Route = link_route("/echo", Class::Control);
/// Answered with one item of 1,000 bytes; the reply never ends.
pub(crate) static LINK_HOLD: Route = link_route("/hold", Class::Control);
/// Never answered.
pub(crate) static LINK_NEVER: Route = link_route("/never", Class::Control);
/// Answered with one item of `BULK_ITEM_BYTES`.
pub(crate) static LINK_BULK: Route =
    Route { max_item_bytes: BULK_ITEM_BYTES as u64, ..link_route("/bulk", Class::Bulk) };
pub(crate) const BULK_ITEM_BYTES: usize = 16 * 1024 * 1024;
/// Answered with one item of 1,000 bytes; the producer of the reply works until the handler's
/// `finish` is set, whoever reads the reply.
pub(crate) static LINK_BULK_WORK: Route = Route { max_item_bytes: 1000, ..link_route("/bulk-work", Class::Bulk) };
/// Never answered: the handler starts a producer as that of `LINK_BULK_WORK` and does not return
/// the reply.
pub(crate) static LINK_BULK_LATE: Route = Route { max_item_bytes: 1000, ..link_route("/bulk-late", Class::Bulk) };
/// Answered with the refusal of `REFUSALS` that the first byte of the body names.
pub(crate) static LINK_REFUSE: Route = link_route("/refuse", Class::Control);
/// As `LINK_REFUSE`, of the bulk class.
pub(crate) static LINK_BULK_REFUSE: Route = Route { max_item_bytes: 1000, ..link_route("/bulk-refuse", Class::Bulk) };
pub(crate) const REFUSALS: [Refusal; 7] = [
    Refusal::BadRequest,
    Refusal::UnknownRoute,
    Refusal::TooLarge,
    Refusal::RateLimited,
    Refusal::CannotServe,
    Refusal::NoPlace,
    Refusal::Other(418),
];
/// Answered with one item of 101 bytes, one more than the route allows.
pub(crate) static LINK_BIG_ITEM: Route = Route { max_item_bytes: 100, ..link_route("/big-item", Class::Control) };
/// As `LINK_BIG_ITEM`, of the bulk class.
pub(crate) static LINK_BULK_BIG_ITEM: Route =
    Route { max_item_bytes: 100, ..link_route("/bulk-big-item", Class::Bulk) };
/// Answered with items of 64 KiB without end. The serving end waits 300 ms for a part of the
/// request body, and for a chunk of the reply to be taken.
pub(crate) static LINK_FLOW: Route =
    Route { progress: Duration::from_millis(300), max_response_bytes: 1 << 40, ..link_route("/flow", Class::Control) };
/// As `LINK_FLOW`, of the bulk class.
pub(crate) static LINK_BULK_FLOW: Route = Route {
    progress: Duration::from_millis(300),
    max_response_bytes: 1 << 40,
    max_item_bytes: 64 * 1024,
    ..link_route("/bulk-flow", Class::Bulk)
};
/// Answered with one item of 150,000 bytes, which is three chunks. The serving end waits 300 ms for
/// a chunk of the reply to be taken.
pub(crate) static LINK_BULK_TAIL: Route =
    Route { progress: Duration::from_millis(300), max_item_bytes: 150_000, ..link_route("/bulk-tail", Class::Bulk) };
/// Answered with one item of `TWO_CHUNKS_ITEM_BYTES`. The serving end waits 300 ms for a chunk of
/// the reply to be taken.
pub(crate) static LINK_BULK_TWO_CHUNKS: Route = Route {
    progress: Duration::from_millis(300),
    max_item_bytes: TWO_CHUNKS_ITEM_BYTES as u64,
    ..link_route("/bulk-two-chunks", Class::Bulk)
};
/// With its length prefix, an item of this size is two chunks of a reply to the byte.
pub(crate) const TWO_CHUNKS_ITEM_BYTES: usize = 2 * BODY_CHUNK_BYTES - ITEM_LENGTH_BYTES;
/// Answered with one item of a chunk and 1,000 bytes by a sender that ends 100 ms later: the
/// item's second chunk goes out before the reply is known to have ended. The serving end waits
/// 300 ms for a chunk of the reply to be taken.
pub(crate) static LINK_BULK_ENDS_LATE: Route = Route {
    progress: Duration::from_millis(300),
    max_item_bytes: 2 * BODY_CHUNK_BYTES as u64,
    ..link_route("/bulk-ends-late", Class::Bulk)
};
/// Answered with three items of one byte, 50 ms apart.
pub(crate) static LINK_SLOW: Route = link_route("/slow", Class::Control);
/// Never answered. The requester gives up after 300 ms.
pub(crate) static LINK_HASTY: Route =
    Route { deadline: Some(Duration::from_millis(300)), ..link_route("/hasty", Class::Control) };
pub(crate) static LINK_ROUTES: &[&Route] = &[
    &LINK_ECHO,
    &LINK_HOLD,
    &LINK_NEVER,
    &LINK_BULK,
    &LINK_BULK_WORK,
    &LINK_BULK_LATE,
    &LINK_REFUSE,
    &LINK_BULK_REFUSE,
    &LINK_BIG_ITEM,
    &LINK_BULK_BIG_ITEM,
    &LINK_FLOW,
    &LINK_BULK_FLOW,
    &LINK_BULK_TAIL,
    &LINK_BULK_TWO_CHUNKS,
    &LINK_BULK_ENDS_LATE,
    &LINK_SLOW,
    &LINK_HASTY,
];

/// The handler of a test node.
pub(crate) struct LinkHandler {
    /// The peer and the path of each call.
    pub calls: Mutex<Vec<(SocketAddr, [u8; 32], &'static str)>>,
    /// How many futures of `LINK_NEVER` and of `LINK_BULK_LATE` have been dropped.
    pub dropped: Arc<AtomicUsize>,
    /// Set to end the producers of `LINK_BULK_WORK` and of `LINK_BULK_LATE`.
    pub finish: watch::Sender<bool>,
}

impl Default for LinkHandler {
    fn default() -> Self {
        Self { calls: Mutex::default(), dropped: Arc::default(), finish: watch::channel(false).0 }
    }
}

/// Counts itself when it is dropped.
struct CountDrop(Arc<AtomicUsize>);

impl Drop for CountDrop {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

impl Handler<FakeIdentity> for LinkHandler {
    async fn handle(&self, peer: &Peer<FakeIdentity>, route: &'static Route, body: Bytes, place: Place) -> Reply {
        self.calls.lock().push((peer.listener_addr, peer.address, route.path));
        match route.path {
            "/echo" => Reply::items(vec![body]),
            "/hold" => {
                let (sender, reply) = Reply::stream(place);
                tokio::spawn(async move {
                    let _ = sender.send(Bytes::from_static(&[7; 1000])).await;
                    // A second item is taken only when the reply is being read; it is never sent.
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                    drop(sender);
                });
                reply
            }
            "/bulk" => Reply::items(vec![Bytes::from(vec![7; BULK_ITEM_BYTES])]),
            "/bulk-work" | "/bulk-late" => {
                let (sender, reply) = Reply::stream(place);
                let mut finish = self.finish.subscribe();
                tokio::spawn(async move {
                    let _ = sender.send(Bytes::from_static(&[7; 1000])).await;
                    let _ = finish.wait_for(|finish| *finish).await;
                });
                if route.path == "/bulk-late" {
                    let _dropped = CountDrop(self.dropped.clone());
                    std::future::pending::<()>().await;
                }
                reply
            }
            "/refuse" | "/bulk-refuse" => Reply::refused(REFUSALS[usize::from(body[0])]),
            "/big-item" | "/bulk-big-item" => Reply::items(vec![Bytes::from_static(&[7; 101])]),
            "/flow" | "/bulk-flow" => {
                let (sender, reply) = Reply::stream(place);
                let item = Bytes::from(vec![7; 64 * 1024]);
                tokio::spawn(async move { while sender.send(item.clone()).await.is_ok() {} });
                reply
            }
            "/bulk-tail" => Reply::items(vec![Bytes::from(vec![7; 150_000])]),
            "/bulk-two-chunks" => Reply::items(vec![Bytes::from(vec![7; TWO_CHUNKS_ITEM_BYTES])]),
            "/bulk-ends-late" => {
                let (sender, reply) = Reply::stream(place);
                tokio::spawn(async move {
                    let _ = sender.send(Bytes::from(vec![7; BODY_CHUNK_BYTES + 1000])).await;
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    drop(sender);
                });
                reply
            }
            "/slow" => {
                let (sender, reply) = Reply::stream(place);
                tokio::spawn(async move {
                    for _ in 0..3 {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        if sender.send(Bytes::from_static(b"x")).await.is_err() {
                            return;
                        }
                    }
                });
                reply
            }
            _ => {
                let _dropped = CountDrop(self.dropped.clone());
                std::future::pending().await
            }
        }
    }
}

/// The IP of the test node `n`.
pub(crate) fn ip_of(n: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, n))
}

/// The listener address of the test node `n`: the key of its links on its peers.
pub(crate) fn addr_of(n: u8) -> SocketAddr {
    SocketAddr::new(ip_of(n), 4000 + u16::from(n))
}

/// The TRACE lines of this crate that name `peer`, of every test since the first call: a test
/// reads the lines of a peer that no other test has.
pub(crate) fn logged(peer: SocketAddr) -> Vec<String> {
    static LINES: OnceLock<Arc<Mutex<Vec<String>>>> = OnceLock::new();
    // For every thread: the tests run on several, and a line is skipped for good on all of them
    // once a thread without the subscriber has logged it.
    let lines = LINES.get_or_init(|| {
        let lines = Arc::<Mutex<Vec<String>>>::default();
        tracing::subscriber::set_global_default(Lines(lines.clone())).unwrap();
        lines
    });
    lines.lock().iter().filter(|line| line.contains(&format!("'{peer}'"))).cloned().collect()
}

/// Runs `hook` as each TRACE line of this crate that names `peer` is written, from now on: a
/// test sees what holds at a line. The hook must not log.
pub(crate) fn at_each_line_of(peer: SocketAddr, hook: impl Fn() + Send + Sync + 'static) {
    // The subscriber is there from the first call of `logged`.
    logged(peer);
    LINE_HOOKS.lock().push((format!("'{peer}'"), Box::new(hook)));
}

/// The name of a peer as its lines have it, and what runs at each of them.
type LineHook = (String, Box<dyn Fn() + Send + Sync>);

static LINE_HOOKS: LazyLock<Mutex<Vec<LineHook>>> = LazyLock::new(Mutex::default);

struct Lines(Arc<Mutex<Vec<String>>>);

impl tracing::Subscriber for Lines {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() == tracing::Level::TRACE && metadata.target().starts_with("snarkos_node_transport")
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        struct Message(Option<String>);
        impl tracing::field::Visit for Message {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn Debug) {
                if field.name() == "message" {
                    self.0 = Some(format!("{value:?}"));
                }
            }
        }
        let mut message = Message(None);
        event.record(&mut message);
        let Some(line) = message.0 else { return };
        LINE_HOOKS.lock().iter().filter(|(peer, _)| line.contains(peer)).for_each(|(_, hook)| hook());
        self.0.lock().push(line);
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// The address that the connections of the test node `n` come from.
pub(crate) fn source_of(n: u8) -> SocketAddr {
    SocketAddr::new(ip_of(n), 50_000)
}

/// The default settings of the test node `n`, with `setup_deadline`, with a wait before a redial
/// that no test lasts, and with no rate of attempts: an `open` is one attempt, and an IP may
/// come as often as it likes, unless a test sets these.
pub(crate) fn link_config(n: u8, setup_deadline: Duration) -> LinkConfig {
    let never = Duration::from_secs(3600);
    LinkConfig {
        setup_deadline,
        redial_min: never,
        redial_max: never,
        max_attempts_per_ip: u32::MAX,
        ..LinkConfig::new(addr_of(n).port(), 21)
    }
}

/// A node of the link tests, with the identity `fake(n)`.
pub(crate) struct Node {
    pub n: u8,
    pub links: TestLinks,
    pub pipes: Arc<Pipes>,
    pub seen: Arc<Seen>,
    pub handler: Arc<LinkHandler>,
    pub addr: SocketAddr,
}

/// A node that admits every IP and the peers `fake(1)` to `fake(9)`, with the default settings.
pub(crate) fn node(n: u8) -> Node {
    node_with(n, link_config(n, WAIT))
}

pub(crate) fn node_with(n: u8, config: LinkConfig) -> Node {
    node_admitting(n, config, Arc::new(AdmitOnly((1..=9).map(|n| [n; 32]).collect())))
}

/// A node with the admission `admission`, a budget of its own and the routes of the link tests.
pub(crate) fn node_admitting<A: Admission<FakeIdentity>>(n: u8, config: LinkConfig, admission: Arc<A>) -> Node {
    node_of(n, config, admission, Budget::default(), LINK_ROUTES).unwrap()
}

pub(crate) fn node_of<A: Admission<FakeIdentity>>(
    n: u8,
    config: LinkConfig,
    admission: Arc<A>,
    budget: Budget,
    routes: &'static [&'static Route],
) -> Result<Node, StartError> {
    let (pipes, handler, seen) = (Arc::default(), Arc::new(LinkHandler::default()), Arc::new(Seen::default()));
    let pipes: Arc<Pipes> = pipes;
    let links = Links::with_connector(
        fake(n),
        admission,
        handler.clone(),
        routes,
        seen.clone(),
        budget,
        config,
        pipes.clone(),
    )?;
    Ok(Node { n, links, pipes, seen, handler, addr: addr_of(n) })
}

/// Sends the dials of `from` to `to` to the hand-over of `to`.
pub(crate) fn join(from: &Node, to: &Node) {
    from.pipes.route(to.addr, Target::Node(to.links.clone(), source_of(from.n)));
}

/// Two joined nodes, `fake(1)` and `fake(2)`, with a link that the first dialed.
pub(crate) async fn linked() -> (Node, Node) {
    let (a, b) = (node(1), node(2));
    join(&a, &b);
    a.links.open(b.addr, [2; 32], None);
    a.seen.wait(1, is_up).await;
    b.seen.wait(1, is_up).await;
    (a, b)
}

/// `fake(n)` sets up one connection to `node` by hand, as from `from`: what the test keeps of its
/// wire, and the dialing end.
pub(crate) async fn dial_by_hand(
    node: &Node,
    n: u8,
    from: SocketAddr,
    role: Role,
    link_id: [u8; 16],
) -> (Arc<WireState>, Result<Established<Wire, FakeIdentity>, SetupError>) {
    let (dialer, acceptor, state) = wire();
    node.links.hand_over(acceptor, from);
    let dialed = dial(&setup(n), dialer, role, link_id, &[node.n; 32]).await;
    (state, dialed)
}

/// The dialing end of a link by hand.
pub(crate) struct HandLink {
    pub forward: Arc<WireState>,
    pub reverse: Arc<WireState>,
    pub requester: Requester,
    pub server: Server,
    pub handler: Arc<LinkHandler>,
}

/// Starts HTTP/2 on the two connections that a dialer by hand has set up to `node`.
pub(crate) async fn start_by_hand(
    node: &Node,
    forward: Established<Wire, FakeIdentity>,
    reverse: Established<Wire, FakeIdentity>,
) -> (Requester, Server, Arc<LinkHandler>) {
    try_start_by_hand(node, forward, reverse).await.unwrap()
}

/// As `start_by_hand`, for connections that `node` may end: the error of the first that fails.
pub(crate) async fn try_start_by_hand(
    node: &Node,
    forward: Established<Wire, FakeIdentity>,
    reverse: Established<Wire, FakeIdentity>,
) -> Result<(Requester, Server, Arc<LinkHandler>), StartError> {
    let (handler, config, budget) = (Arc::new(LinkHandler::default()), Config::default(), Budget::default());
    let serve = start_server(reverse, node.addr.ip(), handler.clone(), LINK_ROUTES, &config);
    let (requester, server) = tokio::try_join!(start_requester(forward, &config, &budget, Arc::default()), serve)?;
    Ok((requester, server, handler))
}

/// `fake(n)` dials a link to `node` by hand, as from `from`, and brings it up.
pub(crate) async fn link_by_hand(node: &Node, n: u8, from: SocketAddr, link_id: [u8; 16]) -> HandLink {
    let (forward, dialed_forward) = dial_by_hand(node, n, from, Role::Forward, link_id).await;
    let (reverse, dialed_reverse) = dial_by_hand(node, n, from, Role::Reverse, link_id).await;
    let (requester, server, handler) = start_by_hand(node, dialed_forward.unwrap(), dialed_reverse.unwrap()).await;
    HandLink { forward, reverse, requester, server, handler }
}
