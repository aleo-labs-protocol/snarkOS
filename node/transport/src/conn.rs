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

//! One HTTP/2 connection: its settings, its start, its two ends and how it ends.

use crate::{
    Budget,
    Established,
    Identity,
    Route,
    budget::Share,
    items::ChunkedBody,
    request::{MIN_ITEM_BYTES, Slots},
    route::check_routes,
    rt::{Exec, Timer},
};

use bytes::Bytes;
use hyper::{
    Method,
    Request,
    Response,
    StatusCode,
    body::{Body, Incoming},
    client::conn::http2 as client,
    server::conn::http2 as server,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use std::{
    error::Error,
    future::Future,
    io,
    mem,
    pin::Pin,
    sync::{
        Arc,
        OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{mpsc, watch},
    time::{Instant, Sleep, sleep, timeout},
};

/// The paths the transport keeps for itself start with this.
pub(crate) const LINK_PATHS: &str = "/link/";
/// The path of the ready exchange: the first request on a connection, answered by the transport.
pub(crate) const READY_PATH: &str = "/link/ready";

/// The most cancelled requests that may wait for the serving end to accept them. A cancelled
/// request frees its stream at once, so a requester can cancel more of them than there are streams,
/// and the count falls only when the task of the serving connection runs. A requester whose
/// caller cancels hundreds of requests while that task is not polled reaches the limit: the
/// connection then ends with `EndReason::LimitReached`. It does not end a connection that cancels
/// steadily: a request cancelled before it is served does not reach the handler.
pub(crate) const MAX_PENDING_RESET_STREAMS: usize = 1024;

/// The most streams an end resets by itself. h2 keeps state for each, and the count never goes down.
/// It counts two things: a frame on a stream that h2 has forgotten, which ordinary traffic causes
/// now and then (the rest of a request body or of a reply that was given up), and a peer's breach
/// of HTTP/2 on one stream. So a long-lived connection can reach the limit: the connection then
/// ends with `EndReason::LimitReached`.
pub(crate) const MAX_OWN_RESETS: usize = 1024;

/// The requesting end remembers a stream it has reset for the keep-alive interval, the keep-alive
/// timeout and this much more. What arrives after a stall no longer than the two, for a request
/// that was given up meanwhile, is for a remembered stream and is not counted against
/// `MAX_OWN_RESETS`. A connection can outlive a longer stall, since hyper restarts the keep-alive
/// clock whenever a body is read: what then arrives for a stream that is no longer remembered is
/// counted.
const RESET_MEMORY_MARGIN: Duration = Duration::from_secs(5);

/// The most reset streams the requesting end remembers at once, so that it ignores late frames on
/// them. A stream that is reset while this many are remembered is not remembered, and each late
/// frame on it counts against `MAX_OWN_RESETS`: a requester that gives up more replies in
/// mid-flight than this, in the time it remembers one, ends its connection. h2 keeps the memory
/// of the largest set until the connection ends, about 7 MiB for this many.
pub(crate) const MAX_REMEMBERED_RESETS: usize = 16_000;

/// The settings of one end of a connection. `max_streams` and `bulk_in_flight` must not be larger
/// on the requesting end than on the serving end; `max_waiting` is used by the requesting end
/// only.
#[derive(Debug, Clone)]
pub struct Config {
    /// The receive window of one stream: from 128 KiB to 2^31 - 1. A smaller one can hold the
    /// item of a bulk reply below the 64 KiB that it must bring in each `progress`
    /// (`Response::next`).
    pub stream_window: u32,
    /// The most streams open at once: at least 1, and so few that the window of the connection,
    /// this many times `stream_window`, is at most 2^31 - 1.
    pub max_streams: u32,
    /// How often a PING is sent, also on an idle connection. Not zero.
    pub keep_alive_interval: Duration,
    /// How long a PING may go unanswered before the connection ends. Also: a write, flush or
    /// shutdown of the connection that stays pending must move 64 KiB in this time, or the
    /// connection is closed. This measures the bytes that the stream of the connection takes; for
    /// the pace of a reply see `Route::progress`. Not zero.
    pub keep_alive_timeout: Duration,
    /// The time limit for starting HTTP/2, the ready exchange included. Not zero.
    pub start_deadline: Duration,
    /// The most requests of `Class::Bulk` routes in flight, on the end that sends them, and in
    /// service, on the end that serves them: at least 1 and below `max_streams`. The requests of
    /// `Class::Control` routes have the other streams.
    pub bulk_in_flight: u32,
    /// The most requests of one class that may wait for a slot on the connection. At least 1.
    pub max_waiting: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            stream_window: 1024 * 1024,
            max_streams: 32,
            keep_alive_interval: Duration::from_secs(15),
            keep_alive_timeout: Duration::from_secs(20),
            start_deadline: Duration::from_secs(10),
            bulk_in_flight: 4,
            max_waiting: 64,
        }
    }
}

impl Config {
    /// The longest that a duration of the settings may be.
    pub(crate) const MAX_DURATION: Duration = Duration::from_secs(3600);

    /// The receive window of the connection: unread streams cannot use it up. Panics on overflow.
    pub fn connection_window(&self) -> u32 {
        self.max_streams.checked_mul(self.stream_window).expect("the connection window overflows")
    }

    /// The most requests of `Class::Control` routes in flight: `max_streams - bulk_in_flight`.
    /// Panics if that is not at least 1.
    pub fn control_in_flight(&self) -> u32 {
        assert!(self.bulk_in_flight < self.max_streams, "`bulk_in_flight` is not below `max_streams`");
        self.max_streams - self.bulk_in_flight
    }

    /// Fails for settings that a connection cannot run with: a duration above one hour is among
    /// them.
    pub(crate) fn check(&self) -> Result<(), StartError> {
        /// The largest window of HTTP/2.
        const MAX_WINDOW: u64 = (1 << 31) - 1;
        /// Twice what an item of a bulk reply must bring in each `progress`.
        const MIN_WINDOW: u64 = 2 * MIN_ITEM_BYTES as u64;

        let (stream_window, max_streams) = (u64::from(self.stream_window), u64::from(self.max_streams));
        let below_min_window = format!("`stream_window` is below {} KiB", MIN_WINDOW / 1024);
        let invalid = if stream_window < MIN_WINDOW {
            below_min_window.as_str()
        } else if stream_window > MAX_WINDOW {
            "`stream_window` is above 2^31 - 1"
        } else if max_streams == 0 {
            "`max_streams` is 0"
        } else if max_streams * stream_window > MAX_WINDOW {
            "the connection window, `max_streams` times `stream_window`, is above 2^31 - 1"
        } else if self.keep_alive_interval.is_zero() {
            "`keep_alive_interval` is 0"
        } else if self.keep_alive_timeout.is_zero() {
            "`keep_alive_timeout` is 0"
        } else if self.start_deadline.is_zero() {
            "`start_deadline` is 0"
        } else if self.keep_alive_interval > Self::MAX_DURATION {
            "`keep_alive_interval` is above one hour"
        } else if self.keep_alive_timeout > Self::MAX_DURATION {
            "`keep_alive_timeout` is above one hour"
        } else if self.start_deadline > Self::MAX_DURATION {
            "`start_deadline` is above one hour"
        } else if self.bulk_in_flight == 0 {
            "`bulk_in_flight` is 0"
        } else if self.bulk_in_flight >= self.max_streams {
            "`bulk_in_flight` is not below `max_streams`"
        } else if self.max_waiting == 0 {
            "`max_waiting` is 0"
        } else {
            return Ok(());
        };
        Err(StartError::Invalid(invalid.into()))
    }
}

/// Why HTTP/2 did not start on a connection.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StartError {
    /// The ready exchange did not finish within the start deadline.
    #[error("the start timed out")]
    Timeout,
    /// The hello gave this end the other role.
    #[error("this end has the other role")]
    WrongRole,
    /// The connection failed.
    #[error("the connection failed: {0}")]
    Failed(String),
    /// The settings or the routes cannot be used. Nothing was sent.
    #[error("the settings or the routes cannot be used: {0}")]
    Invalid(String),
}

impl StartError {
    /// A failure, described with its causes.
    fn failed(error: impl Error) -> Self {
        let mut text = error.to_string();
        let mut source = error.source();
        while let Some(cause) = source {
            text = format!("{text}: {cause}");
            source = cause.source();
        }
        Self::Failed(text)
    }
}

/// The server gives up on a request without an answer; hyper resets its stream.
#[derive(Debug, thiserror::Error)]
#[error("the request was given up")]
pub(crate) struct GivenUp;

/// Why a connection ended. The first cause is the reason.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EndReason {
    /// This end closed it: `close`, or every handle was dropped.
    Local,
    /// The peer ended it: its stream ended, or it sent GOAWAY, whatever the code.
    PeerClosed,
    /// The peer answered no PING within `Config::keep_alive_timeout`.
    KeepAliveTimeout,
    /// A pending write did not keep the rate of `Config::keep_alive_timeout`. When only a PING
    /// waits to be written, this and the wait for its answer run out together: the requesting
    /// end then reports `KeepAliveTimeout`, the serving end this.
    WriteStall,
    /// This end ended the connection at a count limit of HTTP/2; the text is h2's name for the
    /// limit. It names no culprit: either end, or a task that was not polled for a while, can be the
    /// cause of most limits. `too_many_continuations` and `header_list_way_too_large`
    /// come only from the peer's bytes, and are told the same way. No byte of the text is the
    /// peer's; `label` gives it from a closed set, with `limit_` before it.
    LimitReached(String),
    /// The peer broke TLS or HTTP/2: this end ended the connection. The text is for logs only: it
    /// is of no closed set, and after a TLS failure it can hold a number that the peer chose.
    PeerProtocolError(String),
    /// The socket failed.
    Transport(io::ErrorKind),
}

/// What the requesting end writes before its first frame.
pub(crate) const CLIENT_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// The code of a GOAWAY that h2 sends at one of its count limits (`ENHANCE_YOUR_CALM`).
const LIMIT_CODE: u32 = 11;

impl EndReason {
    /// The reason as one of a closed set of names, for the label of a metric: the variant, and
    /// for `LimitReached` h2's name for the limit after `limit_`, or `limit_other` for a name
    /// that is not known here.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::PeerClosed => "peer_closed",
            Self::KeepAliveTimeout => "keep_alive_timeout",
            Self::WriteStall => "write_stall",
            Self::LimitReached(limit) => match limit.as_str() {
                "too_many_resets" => "limit_too_many_resets",
                "too_many_internal_resets" => "limit_too_many_internal_resets",
                "too_many_data_frames" => "limit_too_many_data_frames",
                "too_many_continuations" => "limit_too_many_continuations",
                "header_list_way_too_large" => "limit_header_list_way_too_large",
                _ => "limit_other",
            },
            Self::PeerProtocolError(_) => "peer_protocol_error",
            Self::Transport(_) => "transport",
        }
    }

    /// The reason for a failed read or write of the stream.
    fn of_io(error: &io::Error) -> Self {
        match error.get_ref().and_then(|inner| inner.downcast_ref::<rustls::Error>()) {
            // The peer ended the connection with an alert.
            Some(rustls::Error::AlertReceived(_)) => Self::PeerClosed,
            Some(tls) => Self::PeerProtocolError(format!("TLS: {tls}")),
            // TLS reports a stream that ended without its closing alert as `UnexpectedEof`, and a
            // write to a stream whose other end is gone fails with `BrokenPipe`.
            None if matches!(error.kind(), io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe) => {
                Self::PeerClosed
            }
            None => Self::Transport(error.kind()),
        }
    }

    /// The reason for what hyper's connection returned, when the stream showed no cause before.
    fn of_hyper(result: Result<(), hyper::Error>) -> Self {
        // hyper ends without an error when the peer has sent GOAWAY with `NO_ERROR`.
        let Err(error) = result else { return Self::PeerClosed };
        // The only timeout of hyper on HTTP/2 is the one for the answer to a PING.
        if error.is_timeout() {
            return Self::KeepAliveTimeout;
        }
        let mut source = error.source();
        while let Some(cause) = source {
            if let Some(h2) = cause.downcast_ref::<h2::Error>() {
                return Self::of_h2(h2);
            }
            if let Some(io) = cause.downcast_ref::<io::Error>() {
                return Self::of_io(io);
            }
            source = cause.source();
        }
        Self::PeerProtocolError(error.to_string())
    }

    fn of_h2(error: &h2::Error) -> Self {
        if error.is_remote() {
            Self::PeerClosed
        } else if error.is_library() && error.is_go_away() && error.reason() == Some(h2::Reason::ENHANCE_YOUR_CALM) {
            // h2 gives the debug data of its GOAWAY only in this text, as `(b"...")` at its end.
            let text = error.to_string();
            let limit = text.rsplit_once("(b\"").and_then(|(_, limit)| limit.strip_suffix("\")"));
            Self::LimitReached(limit.unwrap_or_default().into())
        } else if let Some(io) = error.get_io() {
            Self::of_io(io)
        } else {
            Self::PeerProtocolError(error.to_string())
        }
    }

    /// The reason for a GOAWAY that this end sent with `payload`, if it states an error.
    fn of_sent_goaway(payload: &[u8]) -> Option<Self> {
        let (code, debug) = payload.get(4..)?.split_first_chunk::<4>()?;
        let debug = String::from_utf8_lossy(debug);
        match u32::from_be_bytes(*code) {
            0 => None,
            LIMIT_CODE => Some(Self::LimitReached(debug.into())),
            code => Some(Self::PeerProtocolError(format!("this end sent GOAWAY with code {code}: {debug}"))),
        }
    }
}

/// Follows the HTTP/2 frames that an end writes, for the GOAWAY among them: h2 gives the error of
/// a serving end without the debug data of the GOAWAY it sent, which names the limit that a
/// connection ended at.
struct SentFrames {
    /// The bytes before the next frame header: the client preface, or the rest of a payload.
    skip: usize,
    /// The frame header, while it is incomplete.
    head: Vec<u8>,
    /// The payload of a GOAWAY that is being written, and how much of the frame is still to come.
    goaway: Option<(Vec<u8>, usize)>,
}

impl SentFrames {
    /// The frame type of a GOAWAY.
    const GOAWAY: u8 = 7;
    /// The length of a frame header.
    const HEAD_BYTES: usize = 9;
    /// The most that is kept of the payload of a GOAWAY.
    const KEPT_BYTES: usize = 128;

    /// `preface` bytes come before the first frame.
    fn after(preface: usize) -> Self {
        Self { skip: preface, head: Vec::new(), goaway: None }
    }

    /// Takes the next bytes written. Returns the reason that a GOAWAY which ends in them gives.
    fn written(&mut self, mut bytes: &[u8]) -> Option<EndReason> {
        let mut reason = None;
        while !bytes.is_empty() {
            if let Some((payload, left)) = &mut self.goaway {
                let take = bytes.len().min(*left);
                let kept = take.min(Self::KEPT_BYTES - payload.len());
                payload.extend_from_slice(&bytes[..kept]);
                (*left, bytes) = (*left - take, &bytes[take..]);
                if *left == 0 {
                    reason = reason.or(EndReason::of_sent_goaway(payload));
                    self.goaway = None;
                }
            } else if self.skip > 0 {
                let take = bytes.len().min(self.skip);
                (self.skip, bytes) = (self.skip - take, &bytes[take..]);
            } else {
                let take = bytes.len().min(Self::HEAD_BYTES - self.head.len());
                self.head.extend_from_slice(&bytes[..take]);
                bytes = &bytes[take..];
                if let [a, b, c, kind, ..] = self.head[..]
                    && self.head.len() == Self::HEAD_BYTES
                {
                    let length = u32::from_be_bytes([0, a, b, c]) as usize;
                    if kind == Self::GOAWAY && length > 0 {
                        self.goaway = Some((Vec::new(), length));
                    } else {
                        self.skip = length;
                    }
                    self.head.clear();
                }
            }
        }
        reason
    }
}

/// The HTTP/2 frames that one end of a connection has received, by type. A frame counts once its
/// header has arrived.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Frames {
    /// DATA frames.
    pub data: u64,
    /// The payload bytes of the DATA frames, as their headers state them.
    pub data_bytes: u64,
    /// HEADERS frames.
    pub headers: u64,
    /// RST_STREAM frames.
    pub rst_stream: u64,
    /// SETTINGS frames, acknowledgements included.
    pub settings: u64,
    /// PING frames, acknowledgements included.
    pub ping: u64,
    /// WINDOW_UPDATE frames.
    pub window_update: u64,
    /// The frames of every other type.
    pub other: u64,
}

/// What `ReceivedFrames` counts, for another thread to read.
#[derive(Default)]
pub(crate) struct FrameCounts {
    /// By type, in the order of the fields of `Frames`, without `data_bytes`.
    frames: [AtomicU64; ReceivedFrames::KINDS],
    data_bytes: AtomicU64,
}

impl FrameCounts {
    /// The counts as they are now.
    pub(crate) fn frames(&self) -> Frames {
        let [data, headers, rst_stream, settings, ping, window_update, other] =
            [0, 1, 2, 3, 4, 5, 6].map(|kind| self.frames[kind].load(Ordering::Relaxed));
        let data_bytes = self.data_bytes.load(Ordering::Relaxed);
        Frames { data, data_bytes, headers, rst_stream, settings, ping, window_update, other }
    }
}

/// Follows the HTTP/2 frames that an end reads, and counts them by type.
pub(crate) struct ReceivedFrames {
    /// The bytes before the next frame header: the client preface, or the rest of a payload.
    skip: usize,
    /// The frame header, while it is incomplete, and how many bytes of it have come.
    head: [u8; SentFrames::HEAD_BYTES],
    have: usize,
    counts: Arc<FrameCounts>,
}

impl ReceivedFrames {
    /// The place of DATA in the counts by type.
    const DATA: usize = 0;
    /// How many counts by type there are.
    const KINDS: usize = 7;

    /// `preface` bytes come before the first frame. The frames are counted in `counts`.
    pub(crate) fn after(preface: usize, counts: Arc<FrameCounts>) -> Self {
        Self { skip: preface, head: [0; SentFrames::HEAD_BYTES], have: 0, counts }
    }

    /// Takes the next bytes read. The counts move once for all the frames in them.
    fn read(&mut self, mut bytes: &[u8]) {
        if bytes.len() <= self.skip {
            self.skip -= bytes.len();
            return;
        }
        let (mut frames, mut data_bytes) = ([0u64; Self::KINDS], 0u64);
        bytes = &bytes[mem::take(&mut self.skip)..];
        while !bytes.is_empty() {
            let head = match bytes.split_first_chunk() {
                Some((head, rest)) if self.have == 0 => {
                    bytes = rest;
                    *head
                }
                _ => {
                    let take = bytes.len().min(self.head.len() - self.have);
                    self.head[self.have..self.have + take].copy_from_slice(&bytes[..take]);
                    (self.have, bytes) = (self.have + take, &bytes[take..]);
                    if self.have < self.head.len() {
                        break;
                    }
                    self.have = 0;
                    self.head
                }
            };
            let [a, b, c, kind, ..] = head;
            let length = u32::from_be_bytes([0, a, b, c]);
            // The place of the frame type among the counts.
            let place = match kind {
                0 => Self::DATA,
                1 => 1,
                3 => 2,
                4 => 3,
                6 => 4,
                8 => 5,
                _ => 6,
            };
            frames[place] += 1;
            if place == Self::DATA {
                data_bytes += u64::from(length);
            }
            let skipped = bytes.len().min(length as usize);
            (self.skip, bytes) = (length as usize - skipped, &bytes[skipped..]);
        }
        for (count, read) in self.counts.frames.iter().zip(frames) {
            if read > 0 {
                count.fetch_add(read, Ordering::Relaxed);
            }
        }
        if data_bytes > 0 {
            self.counts.data_bytes.fetch_add(data_bytes, Ordering::Relaxed);
        }
    }
}

/// The first cause of the end of a connection. Whoever sees a cause sets it, and only the first
/// one stays.
type Cause = Arc<OnceLock<EndReason>>;

/// What the handles of a connection share. Dropping it closes the connection.
pub(crate) struct Lifetime {
    /// Set to close the connection.
    close: watch::Sender<bool>,
    /// The reason, once the connection has ended.
    ended: watch::Receiver<Option<EndReason>>,
    cause: Cause,
}

impl Drop for Lifetime {
    fn drop(&mut self) {
        let _ = self.cause.set(EndReason::Local);
    }
}

impl Lifetime {
    /// Wraps the stream of a connection, which must take `MIN_WRITE_BYTES` in each `write_timeout`
    /// while a write, flush or shutdown stays pending. The end writes `preface` bytes before its
    /// first frame, and `received` follows what it reads. The task that runs the connection holds
    /// the `Ended`.
    fn new<T>(io: T, write_timeout: Duration, preface: usize, received: ReceivedFrames) -> (Closable<T>, Self, Ended) {
        let (close, mut closing) = watch::channel(false);
        let (ended_tx, ended) = watch::channel(None);
        let cause = Cause::default();
        let closed = Box::pin(async move {
            // An error means that every handle is gone.
            let _ = closing.wait_for(|close| *close).await;
        });
        let sent = SentFrames::after(preface);
        let io = Closable {
            io,
            closed,
            is_closed: false,
            write_timeout,
            write_timer: None,
            cause: cause.clone(),
            sent,
            received,
        };
        (io, Self { close, ended, cause: cause.clone() }, Ended { reason: ended_tx, cause })
    }

    fn close(&self) {
        let _ = self.cause.set(EndReason::Local);
        self.close.send_replace(true);
    }

    pub(crate) async fn closed(&self) -> EndReason {
        let mut ended = self.ended.clone();
        // The task that runs the connection gives the reason before it lets go of the channel.
        let reason = ended.wait_for(Option::is_some).await.ok().and_then(|reason| reason.clone());
        reason.unwrap_or(EndReason::Local)
    }

    #[cfg(test)]
    fn is_closed(&self) -> bool {
        *self.close.borrow() || self.ended.borrow().is_some()
    }
}

/// Marks a connection as ended, with the reason, when the task that runs it ends, however it ends.
struct Ended {
    reason: watch::Sender<Option<EndReason>>,
    cause: Cause,
}

impl Ended {
    /// Takes what hyper's connection returned as the cause, unless there was one before.
    fn by(&self, result: Result<(), hyper::Error>) {
        self.cause.get_or_init(|| EndReason::of_hyper(result));
    }
}

impl Drop for Ended {
    fn drop(&mut self) {
        // Without a cause the task was dropped, with its runtime.
        let reason = self.cause.get_or_init(|| EndReason::Local).clone();
        self.reason.send_replace(Some(reason));
    }
}

/// What a connection must take in each `write_timeout` while a write, flush or shutdown stays
/// pending. TLS takes up to this much while the socket takes nothing: a connection that has
/// stalled is closed within twice the time. The same number as `MIN_ITEM_BYTES` in `request.rs`,
/// which a reply asks of an item that is being received; either can change without the other.
const MIN_WRITE_BYTES: usize = 64 * 1024;

/// A stream that fails every read and write once its connection is closed. hyper offers no way
/// to end a connection at once: its tasks own the stream.
///
/// It closes the connection itself when writes are too slow: hyper's server waits for ever to
/// write its last frame to a peer that has stopped reading. The stream is the TLS stream, which
/// takes bytes before the socket does, so only a completed flush shows that nothing waits.
///
/// The limit measures the bytes that this stream takes. For the pace of a reply see
/// `Route::progress`.
struct Closable<T> {
    io: T,
    /// Resolves when the connection is closed.
    closed: Pin<Box<dyn Future<Output = ()> + Send>>,
    is_closed: bool,
    write_timeout: Duration,
    /// Runs from the first pending write, flush or shutdown until a flush or shutdown completes.
    /// The bytes the stream takes move it forward: one `write_timeout` for `MIN_WRITE_BYTES`, to
    /// at most one `write_timeout` from now.
    write_timer: Option<Pin<Box<Sleep>>>,
    /// Told what ends the connection, as the stream sees it.
    cause: Cause,
    sent: SentFrames,
    received: ReceivedFrames,
}

impl<T> Closable<T> {
    /// Fails if the connection is closed; otherwise `cx` is woken when it is.
    fn check(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if !self.is_closed && self.closed.as_mut().poll(cx).is_ready() {
            self.is_closed = true;
        }
        if self.is_closed { Err(io::ErrorKind::ConnectionAborted.into()) } else { Ok(()) }
    }

    /// Follows the first `written` bytes of `bufs`, which the stream took.
    fn sent(&mut self, bufs: &[io::IoSlice<'_>], mut written: usize) {
        for buf in bufs {
            let taken = &buf[..buf.len().min(written)];
            written -= taken.len();
            if let Some(reason) = self.sent.written(taken) {
                let _ = self.cause.set(reason);
            }
        }
    }
}

impl<T: Unpin> Closable<T> {
    /// One `step` of writing. `taken` gives the bytes a write took, and `None` for a flush or a
    /// shutdown, after which nothing waits to be written.
    fn write_step<R>(
        &mut self,
        cx: &mut Context<'_>,
        step: impl FnOnce(Pin<&mut T>, &mut Context<'_>) -> Poll<io::Result<R>>,
        taken: impl FnOnce(&R) -> Option<usize>,
    ) -> Poll<io::Result<R>> {
        self.check(cx)?;
        let result = step(Pin::new(&mut self.io), cx);
        match &result {
            Poll::Pending => {
                let write_timeout = self.write_timeout;
                self.write_timer.get_or_insert_with(|| Box::pin(sleep(write_timeout)));
            }
            Poll::Ready(Ok(done)) => match (taken(done), &mut self.write_timer) {
                (None, _) => self.write_timer = None,
                (Some(bytes), Some(timer)) => {
                    let bytes = u32::try_from(bytes).unwrap_or(u32::MAX);
                    let earned = self.write_timeout.saturating_mul(bytes) / MIN_WRITE_BYTES as u32;
                    let moved = timer.deadline().checked_add(earned);
                    let latest = Instant::now().checked_add(self.write_timeout);
                    if let Some(deadline) = [moved, latest].into_iter().flatten().min() {
                        timer.as_mut().reset(deadline);
                    }
                }
                (Some(_), None) => {}
            },
            Poll::Ready(Err(error)) => {
                let _ = self.cause.set(EndReason::of_io(error));
                return result;
            }
        }
        if let Some(timer) = &mut self.write_timer
            && timer.as_mut().poll(cx).is_ready()
        {
            self.is_closed = true;
            let _ = self.cause.set(EndReason::WriteStall);
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        result
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Closable<T> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.check(cx)?;
        let filled = buf.filled().len();
        let read = Pin::new(&mut self.io).poll_read(cx, buf);
        match &read {
            Poll::Ready(Ok(())) if buf.filled().len() == filled && buf.remaining() > 0 => {
                let _ = self.cause.set(EndReason::PeerClosed);
            }
            Poll::Ready(Ok(())) => self.received.read(&buf.filled()[filled..]),
            Poll::Ready(Err(error)) => {
                let _ = self.cause.set(EndReason::of_io(error));
            }
            _ => {}
        }
        read
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Closable<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let written = self.write_step(cx, |io, cx| io.poll_write(cx, buf), |written| Some(*written));
        if let Poll::Ready(Ok(written)) = written {
            self.sent(&[io::IoSlice::new(buf)], written);
        }
        written
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write_step(cx, |io, cx| io.poll_flush(cx), |()| None)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write_step(cx, |io, cx| io.poll_shutdown(cx), |()| None)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let written = self.write_step(cx, |io, cx| io.poll_write_vectored(cx, bufs), |written| Some(*written));
        if let Poll::Ready(Ok(written)) = written {
            self.sent(bufs, written);
        }
        written
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
}

/// The end of a connection that sends requests. Cheap to clone. Dropping every clone, and every
/// `Response` still being read, closes the connection.
#[derive(Clone)]
pub(crate) struct Requester {
    pub(crate) sender: client::SendRequest<ChunkedBody>,
    pub(crate) lifetime: Arc<Lifetime>,
    pub(crate) slots: Arc<Slots>,
    /// What the items of the replies on this connection are charged to.
    pub(crate) share: Share,
}

/// The end of a connection that serves requests. Dropping it closes the connection.
pub(crate) struct Server {
    lifetime: Lifetime,
}

impl Requester {
    /// Ends the connection now.
    pub fn close(&self) {
        self.lifetime.close();
    }

    /// Resolves once the connection has ended, with the first cause of its end. Every handle and
    /// every call get the same reason.
    pub async fn closed(&self) -> EndReason {
        self.lifetime.closed().await
    }

    /// Whether the connection has ended or `close` was called.
    #[cfg(test)]
    pub fn is_closed(&self) -> bool {
        self.lifetime.is_closed()
    }
}

impl Server {
    /// Ends the connection now.
    pub fn close(&self) {
        self.lifetime.close();
    }

    /// Resolves once the connection has ended, with the first cause of its end. Every handle and
    /// every call get the same reason.
    pub async fn closed(&self) -> EndReason {
        self.lifetime.closed().await
    }

    /// Whether the connection has ended or `close` was called.
    #[cfg(test)]
    pub fn is_closed(&self) -> bool {
        self.lifetime.is_closed()
    }
}

fn client_builder(config: &Config) -> client::Builder<Exec> {
    let keep_alive = config.keep_alive_interval.saturating_add(config.keep_alive_timeout);
    let reset_memory = keep_alive.saturating_add(RESET_MEMORY_MARGIN);
    let mut builder = client::Builder::new(Exec);
    builder
        .timer(Timer)
        .initial_stream_window_size(config.stream_window)
        .initial_connection_window_size(config.connection_window())
        .max_concurrent_streams(config.max_streams)
        .adaptive_window(false)
        .keep_alive_interval(config.keep_alive_interval)
        .keep_alive_timeout(config.keep_alive_timeout)
        .keep_alive_while_idle(true)
        .max_local_error_reset_streams(Some(MAX_OWN_RESETS))
        .max_concurrent_reset_streams(MAX_REMEMBERED_RESETS)
        .reset_stream_duration(reset_memory);
    builder
}

fn server_builder(config: &Config) -> server::Builder<Exec> {
    let mut builder = server::Builder::new(Exec);
    builder
        .timer(Timer)
        .initial_stream_window_size(config.stream_window)
        .initial_connection_window_size(config.connection_window())
        .max_concurrent_streams(config.max_streams)
        .adaptive_window(false)
        .keep_alive_interval(config.keep_alive_interval)
        .keep_alive_timeout(config.keep_alive_timeout)
        .max_pending_accept_reset_streams(MAX_PENDING_RESET_STREAMS)
        .max_local_error_reset_streams(Some(MAX_OWN_RESETS));
    builder
}

/// Whether `request` is a POST to exactly `path`. Nothing else of a request is looked at.
pub(crate) fn is_post_to<B>(request: &Request<B>, path: &str) -> bool {
    request.method() == Method::POST && request.uri().path_and_query().is_some_and(|target| target.as_str() == path)
}

pub(crate) fn response<B>(status: StatusCode, body: B) -> Response<B> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    response
}

/// Starts HTTP/2 on the end of a connection that sends requests, and waits for the peer's answer
/// to the ready request. The settings are checked first (`Invalid`), then the role (`WrongRole`).
/// The items of its bulk replies are charged to `budget`, the node's, of which the connection has
/// a share (`Budget::share_bytes`). The frames it receives are counted in `frames`.
pub(crate) async fn start_requester<S, I>(
    established: Established<S, I>,
    config: &Config,
    budget: &Budget,
    frames: Arc<FrameCounts>,
) -> Result<Requester, StartError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    I: Identity,
{
    config.check()?;
    if !established.sends_requests() {
        return Err(StartError::WrongRole);
    }
    let received = ReceivedFrames::after(0, frames);
    let (io, lifetime, ended) =
        Lifetime::new(established.stream, config.keep_alive_timeout, CLIENT_PREFACE.len(), received);

    // hyper's handshake returns without hearing from the peer; the answer to the ready request is
    // what shows that the peer speaks HTTP/2.
    let start = async {
        let (mut sender, connection) =
            client_builder(config).handshake(TokioIo::new(io)).await.map_err(StartError::failed)?;
        tokio::spawn(async move {
            ended.by(connection.await);
        });
        let ready = Request::post(READY_PATH).body(ChunkedBody::default()).map_err(StartError::failed)?;
        let answer = sender.send_request(ready).await.map_err(StartError::failed)?;
        if answer.status() != StatusCode::OK {
            return Err(StartError::Failed(format!("the peer answered the ready request with {}", answer.status())));
        }
        Ok(sender)
    };
    let sender = timeout(config.start_deadline, start).await.unwrap_or(Err(StartError::Timeout))?;
    Ok(Requester { sender, lifetime: Arc::new(lifetime), slots: Arc::new(Slots::new(config)), share: budget.share() })
}

/// Starts HTTP/2 on the end of a connection that serves requests, and waits for the peer's
/// ready request. `serve` answers every other request, a second ready request among them; one that
/// arrives before the ready request is given up. The settings are checked first, then `routes`, then
/// the role. The frames it receives, after the client preface, are counted in `frames`.
pub(crate) async fn start_serving<S, I, B, F, R>(
    established: Established<S, I>,
    routes: &[&Route],
    config: &Config,
    frames: Arc<FrameCounts>,
    serve: F,
) -> Result<Server, StartError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    I: Identity,
    B: Body<Data = Bytes> + Default + Send + 'static,
    B::Error: Into<Box<dyn Error + Send + Sync>>,
    F: Fn(Request<Incoming>) -> R + Send + 'static,
    R: Future<Output = Result<Response<B>, GivenUp>> + Send + 'static,
{
    config.check()?;
    check_routes(routes)?;
    if established.sends_requests() {
        return Err(StartError::WrongRole);
    }
    let received = ReceivedFrames::after(CLIENT_PREFACE.len(), frames);
    let (io, lifetime, ended) = Lifetime::new(established.stream, config.keep_alive_timeout, 0, received);

    // The first of: the ready request arrived, or the connection failed.
    let (started, mut start) = mpsc::channel(1);
    let ready = started.clone();
    let is_ready = AtomicBool::new(false);
    let service = service_fn(move |request: Request<Incoming>| {
        let reply = if is_ready.load(Ordering::Relaxed) {
            Ok(Some(serve(request)))
        } else if is_post_to(&request, READY_PATH) {
            is_ready.store(true, Ordering::Relaxed);
            let _ = ready.try_send(Ok(()));
            Ok(None)
        } else {
            Err(GivenUp)
        };
        async move {
            match reply? {
                Some(reply) => reply.await,
                None => Ok(Response::new(B::default())),
            }
        }
    });
    // hyper's server waits for ever for a silent client; the start deadline below does not.
    let connection = server_builder(config).serve_connection(TokioIo::new(io), service);
    tokio::spawn(async move {
        let result = connection.await;
        if let Err(error) = &result {
            let _ = started.try_send(Err(StartError::failed(error)));
        }
        ended.by(result);
    });

    match timeout(config.start_deadline, start.recv()).await {
        Ok(Some(Ok(()))) => Ok(Server { lifetime }),
        Ok(Some(Err(error))) => Err(error),
        Ok(None) => Err(StartError::Failed("the connection ended".into())),
        Err(_) => Err(StartError::Timeout),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Class,
        RequestError,
        Role,
        test_helpers::{
            FakeIdentity,
            Fault,
            RESETS_SPENT,
            Stall,
            Stalls,
            WAIT,
            ends,
            establish,
            established_pair,
            fast_keep_alive,
            frame,
            raw,
            raw_server,
            ready_client,
            resets_spent,
            slow_writes_close,
            soon,
            stall,
            start_both,
        },
    };

    use std::{sync::atomic::Ordering, time::Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Serves the ready exchange and refuses every request.
    async fn serve_nothing<S>(established: Established<S, FakeIdentity>, config: &Config) -> Result<Server, StartError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        start_serving(established, &[], config, Arc::default(), |_request| async {
            Ok(response(StatusCode::NOT_FOUND, ChunkedBody::default()))
        })
        .await
    }

    async fn started_over<A, B>(
        requesting: Established<A, FakeIdentity>,
        serving: Established<B, FakeIdentity>,
        config: &Config,
    ) -> (Requester, Server)
    where
        A: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        B: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        start_both(requesting, serve_nothing(serving, config), config).await
    }

    /// Follows the frames of a connection whose counts nobody reads.
    fn uncounted() -> ReceivedFrames {
        ReceivedFrames::after(0, Arc::default())
    }

    async fn started(role: Role, config: &Config) -> (Requester, Server) {
        let (requesting, serving) = ends(role).await;
        started_over(requesting, serving, config).await
    }

    /// A route whose reply may take as long as a test lasts.
    static WAITING: Route = Route {
        path: "/waiting",
        class: Class::Control,
        max_wait: WAIT,
        deadline: None,
        progress: WAIT,
        pace: None,
        max_request_bytes: 1000,
        max_response_bytes: 1000,
        max_item_bytes: 1000,
    };

    #[tokio::test]
    async fn a_request_that_hyper_leaves_waiting_ends_with_its_connection() {
        let config = Config::default();
        let (requesting, _serving) = ends(Role::Forward).await;
        let (io, lifetime, ended) =
            Lifetime::new(requesting.stream, config.keep_alive_timeout, CLIENT_PREFACE.len(), uncounted());
        // The connection's future is kept and never polled: hyper does not read the request that is
        // queued on `sender`, and does not refuse it.
        let (sender, _connection) = soon(client_builder(&config).handshake(TokioIo::new(io))).await.unwrap();
        let requester = Requester {
            sender,
            lifetime: Arc::new(lifetime),
            slots: Arc::new(Slots::new(&config)),
            share: Budget::default().share(),
        };
        let request = tokio::spawn(async move { requester.request(&WAITING, Bytes::new()).await.map(drop) });
        // The request waits for its reply, which hyper will not give.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!request.is_finished());

        // The task that runs a connection drops the `Ended` when it ends.
        drop(ended);
        let outcome = tokio::time::timeout(Duration::from_secs(1), request).await;
        let outcome = outcome.expect("the request is not over after 1 s").unwrap();
        assert!(matches!(outcome, Err(RequestError::Link(_))), "{outcome:?}");
    }

    #[test]
    fn default_config() {
        let config = Config::default();
        assert_eq!(config.stream_window, 1024 * 1024);
        assert_eq!(config.max_streams, 32);
        assert_eq!(config.keep_alive_interval, Duration::from_secs(15));
        assert_eq!(config.keep_alive_timeout, Duration::from_secs(20));
        assert_eq!(config.start_deadline, Duration::from_secs(10));
        assert_eq!(config.connection_window(), 32 * 1024 * 1024);
    }

    #[test]
    fn default_admission_config() {
        let config = Config::default();
        assert_eq!(config.bulk_in_flight, 4);
        assert_eq!(config.max_waiting, 64);
        assert_eq!(config.control_in_flight(), 28);
        assert!(config.check().is_ok());
    }

    #[test]
    fn wire_constants() {
        assert_eq!(READY_PATH, "/link/ready");
    }

    #[tokio::test]
    async fn role_table() {
        for (role, dialer_sends) in [(Role::Forward, true), (Role::Reverse, false)] {
            let (dialed, accepted) = established_pair(role).await;
            assert_eq!((dialed.sends_requests(), accepted.sends_requests()), (dialer_sends, !dialer_sends));
        }
    }

    #[tokio::test]
    async fn both_roles_start() {
        let config = Config::default();
        for role in [Role::Forward, Role::Reverse] {
            let (dialed, accepted) = established_pair(role).await;
            let (requester, server) = match role {
                Role::Forward => started_over(dialed, accepted, &config).await,
                Role::Reverse => started_over(accepted, dialed, &config).await,
            };
            assert!(!requester.is_closed() && !server.is_closed());
        }
    }

    #[tokio::test]
    async fn start_requester_on_the_serving_end_is_wrong_role() {
        let config = Config::default();
        for role in [Role::Forward, Role::Reverse] {
            let (requesting, serving) = ends(role).await;
            assert!(matches!(
                start_requester(serving, &config, &Budget::default(), Arc::default()).await,
                Err(StartError::WrongRole)
            ));
            assert!(matches!(serve_nothing(requesting, &config).await, Err(StartError::WrongRole)));
        }
    }

    #[tokio::test]
    async fn silent_peer_after_the_hello_times_out() {
        let config = Config { start_deadline: Duration::from_millis(300), ..Config::default() };

        // Each silent end stays open and neither reads nor writes.
        let (requesting, _silent) = ends(Role::Forward).await;
        let started = Instant::now();
        assert!(matches!(
            soon(start_requester(requesting, &config, &Budget::default(), Arc::default())).await,
            Err(StartError::Timeout)
        ));
        assert!(started.elapsed() >= Duration::from_millis(240));

        let (_silent, serving) = ends(Role::Forward).await;
        let started = Instant::now();
        assert!(matches!(soon(serve_nothing(serving, &config)).await, Err(StartError::Timeout)));
        assert!(started.elapsed() >= Duration::from_millis(240));
    }

    #[tokio::test]
    async fn a_config_a_connection_cannot_run_with_fails_the_start() {
        let config = Config { start_deadline: Duration::from_millis(300), ..Config::default() };
        let invalid = [
            (Config { stream_window: 0, ..config.clone() }, "stream_window"),
            (Config { stream_window: 128 * 1024 - 1, ..config.clone() }, "`stream_window` is below 128 KiB"),
            (Config { stream_window: 1 << 31, max_streams: 2, ..config.clone() }, "stream_window"),
            (Config { max_streams: 0, ..config.clone() }, "max_streams"),
            // A connection window of 2^31.
            (Config { stream_window: 1 << 26, max_streams: 32, ..config.clone() }, "connection window"),
            (Config { keep_alive_interval: Duration::ZERO, ..config.clone() }, "keep_alive_interval"),
            (Config { keep_alive_timeout: Duration::ZERO, ..config.clone() }, "keep_alive_timeout"),
            (Config { start_deadline: Duration::ZERO, ..config.clone() }, "start_deadline"),
            (Config { keep_alive_interval: Duration::from_secs(3601), ..config.clone() }, "keep_alive_interval"),
            (Config { keep_alive_interval: Duration::MAX, ..config.clone() }, "keep_alive_interval"),
            (Config { keep_alive_timeout: Duration::MAX, ..config.clone() }, "keep_alive_timeout"),
            (Config { start_deadline: Duration::MAX, ..config.clone() }, "start_deadline"),
            (Config { bulk_in_flight: 0, ..config.clone() }, "bulk_in_flight"),
            (Config { bulk_in_flight: 32, ..config.clone() }, "bulk_in_flight"),
            // No stream is left for a class.
            (Config { max_streams: 1, bulk_in_flight: 1, ..config.clone() }, "bulk_in_flight"),
            (Config { max_waiting: 0, ..config.clone() }, "max_waiting"),
        ];
        for (config, field) in invalid {
            let (requesting, serving) = ends(Role::Forward).await;
            for start in [
                soon(start_requester(requesting, &config, &Budget::default(), Arc::default())).await.map(drop),
                soon(serve_nothing(serving, &config)).await.map(drop),
            ] {
                assert!(matches!(&start, Err(StartError::Invalid(why)) if why.contains(field)), "{field}: {start:?}");
            }
        }

        // The smallest window starts, and so do the largest windows and the fewest streams.
        started(Role::Forward, &Config { stream_window: 128 * 1024, ..config.clone() }).await;
        let config =
            Config { stream_window: (1 << 30) - 1, max_streams: 2, bulk_in_flight: 1, max_waiting: 1, ..config };
        started(Role::Forward, &config).await;
    }

    #[tokio::test]
    async fn garbage_instead_of_http2_fails_the_start() {
        let config = Config::default();

        let (requesting, mut garbler) = ends(Role::Forward).await;
        garbler.stream.write_all(&[0xAB; 64]).await.unwrap();
        garbler.stream.flush().await.unwrap();
        assert!(matches!(
            soon(start_requester(requesting, &config, &Budget::default(), Arc::default())).await,
            Err(StartError::Failed(_))
        ));

        let (mut garbler, serving) = ends(Role::Forward).await;
        garbler.stream.write_all(&[0xAB; 64]).await.unwrap();
        garbler.stream.flush().await.unwrap();
        assert!(matches!(soon(serve_nothing(serving, &config)).await, Err(StartError::Failed(_))));
    }

    #[tokio::test]
    async fn close_ends_both_ends() {
        for requester_closes in [true, false] {
            let (requester, server) = started(Role::Forward, &Config::default()).await;
            assert!(!requester.is_closed() && !server.is_closed());
            if requester_closes {
                requester.close();
                assert!(requester.is_closed());
            } else {
                server.close();
                assert!(server.is_closed());
            }
            soon(requester.closed()).await;
            soon(server.closed()).await;
            assert!(requester.is_closed() && server.is_closed());
        }
    }

    #[tokio::test]
    async fn dropping_the_handles_ends_the_connection() {
        let (requester, server) = started(Role::Forward, &Config::default()).await;
        let clone = requester.clone();
        drop(requester);
        assert!(tokio::time::timeout(Duration::from_millis(200), server.closed()).await.is_err());
        drop(clone);
        soon(server.closed()).await;

        let (requester, server) = started(Role::Forward, &Config::default()).await;
        drop(server);
        soon(requester.closed()).await;
    }

    /// A started connection whose requesting end (if `requester_stalls`) or serving end runs over a
    /// stream that the returned `Stalls` control.
    async fn started_over_a_stall(requester_stalls: bool, config: &Config) -> (Requester, Server, Arc<Stalls>) {
        // The dialing end stalls: with `Forward` it sends requests, with `Reverse` it serves.
        let role = if requester_stalls { Role::Forward } else { Role::Reverse };
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (a, stalls) = stall(a);
        let (dialed, accepted) = establish(role, a, b).await;
        let (requester, server) = match role {
            Role::Forward => started_over(dialed, accepted, config).await,
            Role::Reverse => started_over(accepted, dialed, config).await,
        };
        (requester, server, stalls)
    }

    #[tokio::test]
    async fn keep_alive_ends_a_stalled_connection() {
        for requester_stalls in [true, false] {
            let (requester, server, stalls) = started_over_a_stall(requester_stalls, &fast_keep_alive()).await;

            // While PINGs are answered the connection stays up.
            tokio::time::sleep(Duration::from_millis(600)).await;
            assert!(!requester.is_closed() && !server.is_closed());

            stalls.reads.store(true, Ordering::Relaxed);
            stalls.writes.store(true, Ordering::Relaxed);
            // Both ends end, the stalled one too.
            soon(server.closed()).await;
            soon(requester.closed()).await;
        }
    }

    static ANY: Route = Route {
        path: "/any",
        class: Class::Control,
        max_wait: WAIT,
        deadline: None,
        progress: WAIT,
        pace: None,
        max_request_bytes: 0,
        max_response_bytes: 0,
        max_item_bytes: 0,
    };

    /// A GOAWAY frame with `code` and `debug` data.
    fn goaway(code: u32, debug: &[u8]) -> Vec<u8> {
        frame(raw::GOAWAY, 0, 0, &[&[0; 4], &code.to_be_bytes()[..], debug].concat())
    }

    /// The reason of the end that `requester_fails` names, when its reads do `fault`. The peer
    /// sends a PING every 100 ms, so the reads are polled.
    async fn reason_of_a_fault(requester_fails: bool, fault: Fault) -> EndReason {
        let (requester, server, stalls) = started_over_a_stall(requester_fails, &fast_keep_alive()).await;
        *stalls.fault.lock() = Some(fault);
        if requester_fails { soon(requester.closed()).await } else { soon(server.closed()).await }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn each_ending_has_its_reason() {
        const NO_ERROR: u32 = 0;
        let config = Config::default();

        // `close()`, on each end.
        let (requester, server) = started(Role::Forward, &config).await;
        requester.close();
        assert_eq!(soon(requester.closed()).await, EndReason::Local);
        assert_eq!(soon(server.closed()).await, EndReason::PeerClosed);
        let (requester, server) = started(Role::Forward, &config).await;
        server.close();
        assert_eq!(soon(server.closed()).await, EndReason::Local);
        assert_eq!(soon(requester.closed()).await, EndReason::PeerClosed);

        // Every handle of an end dropped: only its peer is left to say so.
        let (requester, server) = started(Role::Forward, &config).await;
        drop(requester);
        assert_eq!(soon(server.closed()).await, EndReason::PeerClosed);
        let (requester, server) = started(Role::Forward, &config).await;
        drop(server);
        assert_eq!(soon(requester.closed()).await, EndReason::PeerClosed);

        // A raw peer drops its stream, sends GOAWAY with `NO_ERROR` first, or sends the GOAWAY of
        // an end whose reset count ran out.
        let goaways = [None, Some(goaway(NO_ERROR, b"")), Some(goaway(LIMIT_CODE, RESETS_SPENT.as_bytes()))];
        for goaway in goaways {
            let (requesting, serving) = ends(Role::Forward).await;
            let peer = raw_server(serving.stream);
            let requester =
                soon(start_requester(requesting, &config, &Budget::default(), Arc::default())).await.unwrap();
            match goaway.clone() {
                // The stream stays open.
                Some(goaway) => peer.send(goaway),
                None => drop(peer),
            }
            assert_eq!(soon(requester.closed()).await, EndReason::PeerClosed);

            let (requesting, serving) = ends(Role::Forward).await;
            let (mut client, server) =
                tokio::join!(ready_client(requesting.stream, &[]), serve_nothing(serving, &config));
            let server = server.unwrap();
            if let Some(goaway) = goaway {
                client.send(&goaway).await;
            }
            drop(client);
            assert_eq!(soon(server.closed()).await, EndReason::PeerClosed);
        }

        // No PING is answered. The peers are raw: an end of this crate whose PINGs are not read
        // sees none of its own answered either.
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (a, stalls) = stall(a);
        let (requesting, serving) = establish(Role::Forward, a, b).await;
        let _peer = raw_server(serving.stream);
        let requester =
            soon(start_requester(requesting, &fast_keep_alive(), &Budget::default(), Arc::default())).await.unwrap();
        stalls.reads.store(true, Ordering::Relaxed);
        assert_eq!(soon(requester.closed()).await, EndReason::KeepAliveTimeout);

        let (requesting, serving) = ends(Role::Forward).await;
        let fast = fast_keep_alive();
        let (_client, server) = tokio::join!(ready_client(requesting.stream, &[]), serve_nothing(serving, &fast));
        assert_eq!(soon(server.unwrap().closed()).await, EndReason::KeepAliveTimeout);

        // The stream takes no writes while a request, or its answer, waits to be written.
        for requester_stalls in [true, false] {
            let (requester, server, stalls) = started_over_a_stall(requester_stalls, &slow_writes_close()).await;
            if !requester_stalls {
                stalls.writes.store(true, Ordering::Relaxed);
            }
            let request = tokio::spawn({
                let requester = requester.clone();
                async move { requester.request(&ANY, Bytes::new()).await.map(drop) }
            });
            if requester_stalls {
                stalls.writes.store(true, Ordering::Relaxed);
            }
            let (stalled, peer) = if requester_stalls {
                (soon(requester.closed()).await, soon(server.closed()).await)
            } else {
                (soon(server.closed()).await, soon(requester.closed()).await)
            };
            assert_eq!(
                (stalled, peer),
                (EndReason::WriteStall, EndReason::PeerClosed),
                "requester: {requester_stalls}"
            );
            assert!(matches!(soon(request).await.unwrap(), Err(RequestError::Link(_))));
        }

        // A frame HTTP/2 forbids: DATA on stream 0.
        let (requesting, serving) = ends(Role::Forward).await;
        let peer = raw_server(serving.stream);
        let requester = soon(start_requester(requesting, &config, &Budget::default(), Arc::default())).await.unwrap();
        peer.send(frame(raw::DATA, 0, 0, &[]));
        let reason = soon(requester.closed()).await;
        assert!(matches!(&reason, EndReason::PeerProtocolError(why) if why.contains("code 1")), "{reason:?}");

        // DATA frames under 256 bytes that nobody reads, past h2's budget for them.
        let (requesting, serving) = ends(Role::Forward).await;
        let unread = start_serving(serving, &[], &config, Arc::default(), |request| async move {
            let _unread = request;
            std::future::pending::<Result<Response<ChunkedBody>, GivenUp>>().await
        });
        let (mut client, server) = tokio::join!(ready_client(requesting.stream, &[]), unread);
        let server = server.unwrap();
        let id = client.post("/any", 0).await;
        let frames: Vec<u8> = (0..30_000).flat_map(|_| frame(raw::DATA, 0, id, &[7])).collect();
        // The serving end may end the connection before it has taken every frame.
        let _ = client.try_send(&frames).await;
        let reason = soon(server.closed()).await;
        assert_eq!(reason, EndReason::LimitReached("too_many_data_frames".into()));
        assert_eq!(reason.label(), "limit_too_many_data_frames");

        // Bytes that are no TLS record, and reads that fail.
        for requester_fails in [true, false] {
            let reason = reason_of_a_fault(requester_fails, Fault::Garbage).await;
            assert!(matches!(&reason, EndReason::PeerProtocolError(why) if why.starts_with("TLS")), "{reason:?}");
            let reason = reason_of_a_fault(requester_fails, Fault::Reset).await;
            assert_eq!(reason, EndReason::Transport(io::ErrorKind::ConnectionReset));
        }
    }

    #[test]
    fn an_end_reason_has_a_label_of_a_closed_set() {
        let limit = |name: &str| EndReason::LimitReached(name.into());
        let labelled = [
            (EndReason::Local, "local"),
            (EndReason::PeerClosed, "peer_closed"),
            (EndReason::KeepAliveTimeout, "keep_alive_timeout"),
            (EndReason::WriteStall, "write_stall"),
            (EndReason::PeerProtocolError("TLS: anything".into()), "peer_protocol_error"),
            (EndReason::Transport(io::ErrorKind::ConnectionReset), "transport"),
            (limit("too_many_resets"), "limit_too_many_resets"),
            (limit("too_many_internal_resets"), "limit_too_many_internal_resets"),
            (limit("too_many_data_frames"), "limit_too_many_data_frames"),
            (limit("too_many_continuations"), "limit_too_many_continuations"),
            (limit("header_list_way_too_large"), "limit_header_list_way_too_large"),
            // A text that is not a name of a limit is not a label.
            (limit(""), "limit_other"),
            (limit("too_many_reset"), "limit_other"),
            (limit("too_many_resets "), "limit_other"),
            (limit("local"), "limit_other"),
            (limit(&"x".repeat(1000)), "limit_other"),
        ];
        for (reason, label) in &labelled {
            assert_eq!(reason.label(), *label, "{reason:?}");
        }
        assert_eq!(resets_spent().label(), format!("limit_{RESETS_SPENT}"));
        let labels: std::collections::HashSet<_> = labelled.iter().map(|(_, label)| label).collect();
        assert_eq!(labels.len(), 12);
    }

    #[test]
    fn a_goaway_is_found_among_the_frames_written() {
        let spent = goaway(LIMIT_CODE, RESETS_SPENT.as_bytes());
        let frames = [frame(raw::SETTINGS, 0, 0, &[0; 12]), frame(raw::DATA, 0, 1, &[7; 300]), spent.clone()];
        let written = [CLIENT_PREFACE, &frames.concat()].concat();
        // In one write, and in writes of every size down to one byte.
        for size in [written.len(), 100, 9, 7, 1] {
            let mut sent = SentFrames::after(CLIENT_PREFACE.len());
            let reasons: Vec<_> = written.chunks(size).filter_map(|bytes| sent.written(bytes)).collect();
            assert_eq!(reasons, [resets_spent()], "in writes of {size} bytes");
        }

        // A GOAWAY without an error is no cause, and a payload that reads like a GOAWAY is not
        // one. Code 11 is a limit, whatever its text; the text of another code is kept.
        let mut sent = SentFrames::after(0);
        assert_eq!(sent.written(&goaway(0, b"")), None);
        assert_eq!(sent.written(&frame(raw::DATA, 0, 1, &spent)), None);
        for limit in ["too_many_resets", "too_many_data_frames", "too_many_continuations", "", "anything"] {
            let reason = sent.written(&goaway(LIMIT_CODE, limit.as_bytes()));
            assert_eq!(reason, Some(EndReason::LimitReached(limit.into())));
        }
        let breach = sent.written(&goaway(1, b"too_many_resets"));
        assert!(matches!(&breach, Some(EndReason::PeerProtocolError(why)) if why.ends_with("code 1: too_many_resets")));
        let long = sent.written(&goaway(1, &[b'x'; 1000]));
        assert!(matches!(&long, Some(EndReason::PeerProtocolError(why)) if why.len() < 200), "{long:?}");
        let long = sent.written(&goaway(LIMIT_CODE, &[b'x'; 1000]));
        assert!(matches!(&long, Some(EndReason::LimitReached(limit)) if limit.len() < 200), "{long:?}");
        assert_eq!(sent.written(&spent), Some(resets_spent()));
    }

    /// What an end counts that reads `pieces` one after the other, after `preface` bytes.
    fn counted(preface: usize, pieces: &[&[u8]]) -> Frames {
        let counts = Arc::<FrameCounts>::default();
        let mut received = ReceivedFrames::after(preface, counts.clone());
        pieces.iter().for_each(|piece| received.read(piece));
        counts.frames()
    }

    #[test]
    fn received_frames_are_counted_the_same_however_the_reads_split_them() {
        const PRIORITY: u8 = 2;
        const CONTINUATION: u8 = 9;

        // What a serving end reads: the preface, and frames of every type that has a count.
        let frames = [
            frame(raw::SETTINGS, 0, 0, &[0, 4, 0, 16, 0, 0]),
            frame(raw::WINDOW_UPDATE, 0, 0, &[0, 1, 0, 0]),
            frame(raw::SETTINGS, raw::ACK, 0, &[]),
            frame(raw::HEADERS, raw::END_STREAM | raw::END_HEADERS, 1, b"\x83\x87\x04\x0b/link/ready"),
            frame(raw::HEADERS, 0, 3, b"\x83\x87"),
            frame(CONTINUATION, raw::END_HEADERS, 3, b"\x04\x05/echo"),
            frame(raw::DATA, 0, 3, &[7; 100]),
            frame(raw::PING, 0, 0, &[7; 8]),
            frame(raw::PING, raw::ACK, 0, &[7; 8]),
            frame(PRIORITY, 0, 3, &[0; 5]),
            frame(raw::RST_STREAM, 0, 5, &raw::CANCEL),
            frame(0xfa, 0, 0, &[1, 2, 3]),
            frame(raw::GOAWAY, 0, 0, &[0; 8]),
            // A frame without a payload, as the last bytes.
            frame(raw::DATA, raw::END_STREAM, 3, &[]),
        ];
        let read = [CLIENT_PREFACE, &frames.concat()].concat();
        let preface = CLIENT_PREFACE.len();
        let expected = Frames {
            data: 2,
            data_bytes: 100,
            headers: 2,
            rst_stream: 1,
            settings: 2,
            ping: 2,
            window_update: 1,
            other: 4,
        };
        assert_eq!(counted(preface, &[&read]), expected);
        assert_eq!(counted(preface, &read.chunks(1).collect::<Vec<_>>()), expected);
        // In three reads, split at every two offsets: in two reads when the offsets are the same.
        for first in 0..=read.len() {
            for second in first..=read.len() {
                let pieces = [&read[..first], &read[first..second], &read[second..]];
                assert_eq!(counted(preface, &pieces), expected, "split at {first} and {second}");
            }
        }
        // A requesting end reads no preface.
        assert_eq!(counted(0, &[&read[preface..]]), expected);
    }

    #[test]
    fn a_payload_longer_than_a_read_is_not_read_as_frames() {
        // A payload that reads like 1,000 PING frames, and the frame after it.
        let payload = frame(raw::PING, 0, 0, &[7; 8]).repeat(1000);
        let read = [frame(raw::DATA, 0, 1, &payload), frame(raw::HEADERS, raw::END_HEADERS, 3, &[0x88])].concat();
        let expected = Frames { data: 1, data_bytes: payload.len() as u64, headers: 1, ..Frames::default() };
        for size in [read.len(), 16_384, 1000, 17, 9, 8, 1] {
            let pieces: Vec<_> = read.chunks(size).collect();
            assert_eq!(counted(0, &pieces), expected, "in reads of {size} bytes");
        }
    }

    /// A stream that takes 1 to 7 bytes of each write, and fails once it has taken `fails_at`.
    struct Short {
        taken: usize,
        fails_at: usize,
    }

    impl AsyncWrite for Short {
        fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            self.poll_write_vectored(cx, &[io::IoSlice::new(buf)])
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bufs: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            if self.taken >= self.fails_at {
                return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
            }
            let offered: usize = bufs.iter().map(|buf| buf.len()).sum();
            let take = offered.min(1 + self.taken % 7).min(self.fails_at - self.taken);
            self.taken += take;
            Poll::Ready(Ok(take))
        }

        fn is_write_vectored(&self) -> bool {
            true
        }
    }

    #[tokio::test]
    async fn a_goaway_is_followed_by_the_bytes_the_stream_took() {
        let spent = goaway(LIMIT_CODE, RESETS_SPENT.as_bytes());
        let before = frame(raw::DATA, 0, 1, &[7; 300]);
        let frames = [&before[..], &spent, &frame(raw::DATA, 0, 3, &[7; 50])].concat();
        // The cause after the frames are written, 16 bytes at most in a write, to a stream that
        // fails once it has taken `fails_at` bytes.
        let cause_of = async |fails_at: usize, vectored: bool| {
            let (mut io, lifetime, _ended) =
                Lifetime::new(Short { taken: 0, fails_at }, Duration::from_secs(1), 0, uncounted());
            let mut left = &frames[..];
            while !left.is_empty() {
                let (first, second) = left[..left.len().min(16)].split_at(left.len().min(3));
                let written = match vectored {
                    true => io.write_vectored(&[io::IoSlice::new(first), io::IoSlice::new(second)]).await,
                    false => io.write(&left[..left.len().min(16)]).await,
                };
                let Ok(written) = written else { break };
                left = &left[written..];
            }
            lifetime.cause.get().cloned()
        };
        for vectored in [false, true] {
            assert_eq!(cause_of(usize::MAX, vectored).await, Some(resets_spent()));
            // The stream fails before it has taken the last byte of the GOAWAY.
            let reset = EndReason::Transport(io::ErrorKind::ConnectionReset);
            assert_eq!(cause_of(before.len() + spent.len() - 1, vectored).await, Some(reset));
        }
    }

    #[tokio::test]
    async fn the_first_cause_is_the_reason() {
        // Writes stall; hyper then fails with the error of the stream.
        let (requester, _server, stalls) = started_over_a_stall(true, &slow_writes_close()).await;
        stalls.writes.store(true, Ordering::Relaxed);
        let outcome = soon(requester.request(&ANY, Bytes::new())).await.map(drop);
        assert!(matches!(outcome, Err(RequestError::Link(_))), "{outcome:?}");
        assert_eq!(soon(requester.closed()).await, EndReason::WriteStall);

        // The peer has closed: a `close()` after that changes nothing.
        let (requester, server) = started(Role::Forward, &Config::default()).await;
        server.close();
        assert_eq!(soon(requester.closed()).await, EndReason::PeerClosed);
        requester.close();
        assert_eq!(soon(requester.closed()).await, EndReason::PeerClosed);

        // This end closes; the peer then closes too.
        let (requester, server) = started(Role::Forward, &Config::default()).await;
        requester.close();
        server.close();
        assert_eq!(soon(requester.closed()).await, EndReason::Local);
        assert_eq!(soon(server.closed()).await, EndReason::Local);
    }

    #[tokio::test]
    async fn every_handle_reports_the_same_reason() {
        let (requester, server) = started(Role::Forward, &Config::default()).await;
        let clone = requester.clone();
        let waiting = tokio::spawn({
            let requester = requester.clone();
            async move { requester.closed().await }
        });
        server.close();
        assert_eq!(soon(requester.closed()).await, EndReason::PeerClosed);
        assert_eq!(soon(waiting).await.unwrap(), EndReason::PeerClosed);
        clone.close();
        assert_eq!(soon(clone.closed()).await, EndReason::PeerClosed);
        assert_eq!(soon(requester.closed()).await, EndReason::PeerClosed);
    }

    /// Checks that a wait that started at `started` ended when a write timer of 200 ms fired.
    fn assert_write_timer_fired(started: Instant) {
        let elapsed = started.elapsed();
        assert!(elapsed >= Duration::from_millis(160) && elapsed < Duration::from_millis(400), "{elapsed:?}");
    }

    #[tokio::test]
    async fn a_stalled_connection_closes_within_the_timeout() {
        for reads_too in [false, true] {
            let (requester, server, stalls) = started_over_a_stall(false, &fast_keep_alive()).await;
            tokio::time::sleep(Duration::from_millis(250)).await;
            assert!(!requester.is_closed() && !server.is_closed());

            // The stall is below TLS, which goes on taking the PINGs and the GOAWAY of the serving end.
            stalls.reads.store(reads_too, Ordering::Relaxed);
            stalls.writes.store(true, Ordering::Relaxed);
            let started = Instant::now();
            soon(server.closed()).await;
            assert_write_timer_fired(started);
            assert!(server.is_closed());
            // The task that ran the connection is gone.
            assert!(stalls.dropped.load(Ordering::Relaxed));
        }
    }

    #[tokio::test]
    async fn a_requesting_end_with_stalled_writes_closes_while_pings_are_due() {
        let (requester, _server, stalls) = started_over_a_stall(true, &fast_keep_alive()).await;
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(!requester.is_closed());

        // The stall is below TLS, which goes on taking the PINGs of the requesting end.
        stalls.writes.store(true, Ordering::Relaxed);
        let started = Instant::now();
        soon(requester.closed()).await;
        assert_write_timer_fired(started);
        assert!(stalls.dropped.load(Ordering::Relaxed));
    }

    /// Checks that `written` failed when a write timer of 200 ms fired.
    fn assert_timed_out<T: std::fmt::Debug>(written: io::Result<T>, started: Instant) {
        assert!(matches!(&written, Err(error) if error.kind() == io::ErrorKind::TimedOut), "{written:?}");
        assert_write_timer_fired(started);
    }

    #[tokio::test]
    async fn a_write_that_makes_no_progress_closes_the_stream() {
        // Nobody reads the other end, which holds 8 bytes.
        let (stream, _unread) = tokio::io::duplex(8);
        let (mut io, _lifetime, _ended) = Lifetime::new(stream, Duration::from_millis(200), 0, uncounted());

        let started = Instant::now();
        assert_timed_out(soon(io.write_all(&[7; 20])).await, started);

        // Reads fail from then on.
        let read = soon(io.read_u8()).await;
        assert!(matches!(&read, Err(error) if error.kind() == io::ErrorKind::ConnectionAborted), "{read:?}");
    }

    /// Takes nothing, and completes no flush and no shutdown.
    struct Pends;

    impl AsyncWrite for Pends {
        fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, _buf: &[u8]) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }

        fn poll_write_vectored(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _bufs: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn is_write_vectored(&self) -> bool {
            true
        }
    }

    #[tokio::test]
    async fn a_vectored_write_that_makes_no_progress_closes_the_stream() {
        let (mut io, _lifetime, _ended) = Lifetime::new(Pends, Duration::from_millis(200), 0, uncounted());
        let started = Instant::now();
        assert_timed_out(soon(io.write_vectored(&[io::IoSlice::new(&[7; 20])])).await, started);
    }

    #[tokio::test]
    async fn a_flush_that_makes_no_progress_closes_the_stream() {
        let (mut io, _lifetime, _ended) = Lifetime::new(Pends, Duration::from_millis(200), 0, uncounted());
        let started = Instant::now();
        assert_timed_out(soon(io.flush()).await, started);
    }

    #[tokio::test]
    async fn a_shutdown_that_makes_no_progress_closes_the_stream() {
        let (mut io, _lifetime, _ended) = Lifetime::new(Pends, Duration::from_millis(200), 0, uncounted());
        let started = Instant::now();
        assert_timed_out(soon(io.shutdown()).await, started);
    }

    /// A stream with a write timer of 200 ms, into a pipe that holds 4 KiB at once and is read empty.
    fn timed_stream() -> (Closable<Stall<tokio::io::DuplexStream>>, Arc<Stalls>, Lifetime, Ended) {
        let (stream, mut read) = tokio::io::duplex(4096);
        tokio::spawn(async move { tokio::io::copy(&mut read, &mut tokio::io::sink()).await });
        let (stream, stalls) = stall(stream);
        let (io, lifetime, ended) = Lifetime::new(stream, Duration::from_millis(200), 0, uncounted());
        (io, stalls, lifetime, ended)
    }

    #[tokio::test]
    async fn a_trickle_does_not_keep_the_stream() {
        let (mut io, stalls, _lifetime, _ended) = timed_stream();
        stalls.write_rate.store(300, Ordering::Relaxed);
        let started = Instant::now();
        assert_timed_out(soon(io.write_all(&[7; 4096])).await, started);
    }

    #[tokio::test]
    async fn a_stream_that_keeps_the_rate_is_not_closed() {
        const KIB: usize = 1024;

        let (mut io, stalls, _lifetime, _ended) = timed_stream();
        // 80 KiB in each 200 ms.
        stalls.write_rate.store(5 * 80 * KIB, Ordering::Relaxed);
        let started = Instant::now();
        soon(io.write_all(&vec![7; 600 * KIB])).await.unwrap();
        assert!(started.elapsed() >= Duration::from_millis(1200), "{:?}", started.elapsed());
    }

    #[tokio::test]
    async fn fast_writes_do_not_delay_the_close_of_a_stalled_stream() {
        let (mut io, stalls, _lifetime, _ended) = timed_stream();
        // Far more than the stream must take in the time of this test.
        soon(io.write_all(&vec![7; 1024 * 1024])).await.unwrap();

        stalls.writes.store(true, Ordering::Relaxed);
        let started = Instant::now();
        assert_timed_out(soon(io.write_all(&[7; 20])).await, started);
    }

    #[tokio::test]
    async fn a_request_that_cannot_be_written_ends_the_connection() {
        let (requester, server, stalls) = started_over_a_stall(true, &slow_writes_close()).await;

        // With nothing to write, a stream that takes no writes is not noticed.
        stalls.writes.store(true, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(!requester.is_closed() && !server.is_closed());

        let started = Instant::now();
        let outcome = soon(requester.request(&ANY, Bytes::new())).await.map(drop);
        assert!(matches!(outcome, Err(RequestError::Link(_))), "{outcome:?}");
        soon(requester.closed()).await;
        assert_write_timer_fired(started);
        assert!(stalls.dropped.load(Ordering::Relaxed));
    }
}
