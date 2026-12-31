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

//! The serving end of a connection: the node's handler, its replies, places and counts.

use crate::{
    Class,
    Config,
    Established,
    Identity,
    Pace,
    Refusal,
    Route,
    Server,
    StartError,
    conn::{FrameCounts, Frames, GivenUp, is_post_to, response, start_serving},
    items::{BODY_CHUNK_BYTES, item_prefix},
};

use snarkos_utilities::locks::parking_lot::Mutex;

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::{
    Request,
    Response,
    StatusCode,
    body::{Body, Frame, Incoming},
};
use std::{
    collections::{HashMap, VecDeque},
    fmt,
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, mpsc::error::TryRecvError, watch},
    task::{JoinHandle, yield_now},
    time::{Instant, timeout, timeout_at},
};
use tracing::trace;

/// The authenticated peer on the other end of a connection.
pub struct Peer<I: Identity> {
    /// The address its hello proved.
    pub address: I::Address,
    /// The IP it connected from, with the listener port from its hello.
    pub listener_addr: SocketAddr,
}

impl<I: Identity> Clone for Peer<I> {
    fn clone(&self) -> Self {
        Self { address: self.address.clone(), listener_addr: self.listener_addr }
    }
}

impl<I: Identity> fmt::Debug for Peer<I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Peer").field("address", &self.address).field("listener_addr", &self.listener_addr).finish()
    }
}

/// Serves requests.
///
/// Each request of a connection is served by a task of its own, so `handle` may see two requests in
/// another order than they were sent. A requester that needs an order waits for the reply before it
/// sends the next request.
pub trait Handler<I: Identity>: Send + Sync + 'static {
    /// Answers one request to `route`, whose whole body is `body`. A panic fails only this request.
    /// A handler that blocks its thread stalls the connection. A body that arrived in one frame
    /// keeps a few KiB of the connection's read buffer in memory while it is held.
    ///
    /// A request that was found up just before its link ended may reach the handler just after the
    /// `Down` of that link is told; it is counted in that `Down`.
    ///
    /// `place` is the request's [`Place`]. This future may be dropped before the reply ends: a
    /// task started for the request is in service only while it holds a copy, as the sender of a
    /// streamed reply does.
    fn handle(
        &self,
        peer: &Peer<I>,
        route: &'static Route,
        body: Bytes,
        place: Place,
    ) -> impl Future<Output = Reply> + Send;
}

/// What the serving end of a link did with the peer's requests, counted from when the link came
/// up, and the frames that both ends received. A request that arrives while the link is not up
/// counts nowhere, and so does one that is reset before the transport has decided what to do
/// with it. So does a stream above the `max_streams` of the connection: HTTP/2 refuses it before
/// the transport sees it. These show as HEADERS received on the serving end more than one above
/// the sum of the request counts, read when no request is in flight: the ready request is one
/// HEADERS frame in none of them.
///
/// Each field says whom a high count can name. The peer: its bytes alone move the count, however
/// either end is scheduled. Nobody: ordinary traffic, or scheduling, moves it too. This node: its
/// handler does. The transport ends no connection on any of them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct LinkStats {
    /// The handler was called. Names nobody: it is the traffic.
    pub served: u64,
    /// Refused with `UnknownRoute` by the transport: not a POST to the path of a route. Names
    /// the peer, which may be a node of another release with other routes.
    pub refused_unknown_route: u64,
    /// Refused with `TooLarge` by the transport: a body above the route's `max_request_bytes`.
    /// Names the peer, which may be a node of another release with another limit for the route.
    pub refused_too_large: u64,
    /// Refused with `NoPlace` by the transport: no place among the bulk requests in service
    /// came free in a second, of the peer, of its IP or of all peers of the listener. Names nobody:
    /// a requester that has just given up a reply may ask again before its place is free,
    /// which it is once the producer of that reply has ended, the two nodes may differ in
    /// `bulk_in_flight`, and the places of the listener are those of every peer.
    pub refused_serving_limit: u64,
    /// Refused with `RateLimited` by the transport: the peer or its IP had as many requests to
    /// bulk routes not read in the last `LinkConfig::unread_window` as it may (see `not_read`).
    /// Names nobody: a requester gives replies up, and the count may be that of the IP.
    pub refused_rate_limit: u64,
    /// Given up before the handler: no part of the request body came for the route's `progress`,
    /// or the stream failed or was reset while the body was read. Names nobody: a requester
    /// cancels, and a slow link stalls.
    pub given_up_unread: u64,
    /// Replies cut because a chunk waited for the route's `progress` to be handed to HTTP/2.
    /// Names nobody: a slow link does this to any reader.
    pub replies_cut_no_progress: u64,
    /// Replies cut below the `pace` of their route: in its `wait` of waiting for HTTP/2, neither
    /// the end of an item nor another `step_bytes` of the reply was taken. Names nobody: a slow
    /// link does this to any reader.
    pub replies_cut_below_pace: u64,
    /// Replies whose stream ended before their end was handed to HTTP/2: the requester
    /// reset it, or the connection ended. The two look the same here. Names nobody: a requester
    /// cancels, and gives up at its own deadline.
    pub replies_cut_by_reset: u64,
    /// Replies cut at an item above the route's `max_item_bytes`. Names this node: its handler
    /// made the item.
    pub replies_cut_item_too_large: u64,
    /// Requests to bulk routes that were not read to their end: the request ended before its
    /// response was decided (its body stalled, its stream was reset or its connection ended), or
    /// its reply was cut for want of progress, below its pace, by a reset or by the end of its
    /// connection. A
    /// refused request is not among them, nor a reply cut at an item too large. Names nobody: a
    /// requester gives replies up, and a link ends.
    pub not_read: u64,
    /// The refusals of the handler, as they were sent. Names this node: its handler chose them.
    pub handler_refused: Refusals,
    /// The frames that the two connections of the link received.
    pub frames_received: FramesReceived,
}

/// The HTTP/2 frames that the two connections of a link received, by type. They are counted from
/// the first frame of each connection, so those of the setup are among them for a link that came
/// up; the frames of a setup that fails are told nowhere.
///
/// A link at the default settings, as fast as one core carries it over loopback, receives about:
/// * DATA: one frame for each 16 KiB of a bulk reply, about 150,000 a second; otherwise one per
///   control request and one per reply, tens of thousands a second.
/// * HEADERS: one per request and one per reply.
/// * WINDOW_UPDATE: about 2 for each MiB of a bulk reply that is read, thousands a second.
/// * RST_STREAM: one per request or reply that is given up: at most about 10,000 in one second
///   and about 16,000 in 40 seconds, as a reset limit then ends the connection.
/// * PING: two per `Config::keep_alive_interval`.
/// * SETTINGS: two as the connection starts, and none after.
/// * `other`: none over the life of a link, and none at a `Links::close`, which ends the link
///   without a GOAWAY.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct FramesReceived {
    /// By the connection that this node serves requests on: the requests of the peer.
    pub serving: Frames,
    /// By the connection that this node sends requests on: the replies of the peer.
    pub requesting: Frames,
}

/// Refusals, by the status they were sent as.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Refusals {
    /// `Refusal::BadRequest`.
    pub bad_request: u64,
    /// `Refusal::UnknownRoute`.
    pub unknown_route: u64,
    /// `Refusal::TooLarge`.
    pub too_large: u64,
    /// `Refusal::RateLimited`.
    pub rate_limited: u64,
    /// `Refusal::CannotServe`.
    pub cannot_serve: u64,
    /// `Refusal::NoPlace`, sent by the handler: the transport's own are in
    /// `LinkStats::refused_serving_limit`.
    pub no_place: u64,
    /// `Refusal::Other`, whatever its status: it is sent as 500.
    pub other: u64,
}

/// What a link counts: its serving end the requests, and each end the frames it receives.
#[derive(Default)]
pub(crate) struct LinkCounts {
    served: AtomicU64,
    refused_unknown_route: AtomicU64,
    refused_too_large: AtomicU64,
    refused_serving_limit: AtomicU64,
    refused_rate_limit: AtomicU64,
    given_up_unread: AtomicU64,
    cut_no_progress: AtomicU64,
    cut_below_pace: AtomicU64,
    cut_by_reset: AtomicU64,
    cut_item_too_large: AtomicU64,
    not_read: AtomicU64,
    /// By refusal, in the order of the fields of `Refusals`.
    handler_refused: [AtomicU64; 7],
    /// The frames that the serving connection received.
    frames_serving: Arc<FrameCounts>,
    /// The frames that the requesting connection received.
    pub(crate) frames_requesting: Arc<FrameCounts>,
    /// For a link of a listener: what the links of the listener count together, and the key of
    /// the peer on them.
    listener: Option<(Arc<Serving>, SocketAddr)>,
}

impl LinkCounts {
    /// The counts of a link to the peer `key` whose listener counts in `listener`.
    pub(crate) fn of(listener: Arc<Serving>, key: SocketAddr) -> Self {
        Self { listener: Some((listener, key)), ..Self::default() }
    }

    /// Counts in `of_link`, and in the count of the listener that `of_listener` picks.
    fn count(&self, of_link: &AtomicU64, of_listener: impl FnOnce(&Serving) -> &AtomicU64) {
        count(of_link);
        if let Some((listener, _)) = &self.listener {
            count(of_listener(listener));
        }
    }

    /// The link is up: its IP may have the places of one more link in service.
    pub(crate) fn link_up(&self) {
        if let Some((listener, key)) = &self.listener {
            listener.edit(*key, |places| places.ips.entry(key.ip()).or_default().links_up += 1);
        }
    }

    /// The link, which was up, has ended.
    pub(crate) fn link_ended(&self) {
        if let Some((listener, key)) = &self.listener {
            listener.edit(*key, |places| {
                if let Some(ip) = places.ips.get_mut(&key.ip()) {
                    ip.links_up = ip.links_up.saturating_sub(1);
                }
            });
        }
    }

    /// The handler is called for a request.
    fn served(&self) {
        self.count(&self.served, |listener| &listener.served);
    }

    /// A request to a bulk route is refused for want of a place.
    fn refused_for_place(&self) {
        self.count(&self.refused_serving_limit, |listener| &listener.refused_for_place);
    }

    /// A request to a bulk route is refused for want of a place among those of all peers.
    fn refused_for_listener(&self) {
        self.count(&self.refused_serving_limit, |listener| &listener.refused_for_listener);
    }

    /// A request to a bulk route is refused at the limit of requests not read.
    fn rate_limited(&self) {
        self.count(&self.refused_rate_limit, |listener| &listener.rate_limited);
    }

    /// A request to a bulk route was not read to its end, for `why`: it counts for the peer and
    /// for its IP (see `Serving::note_unread`). `had_place` is whether it had its place among the
    /// requests in service. A line says so if the window of the peer had room for the request: at
    /// most `max_unread` lines of a peer in an `unread_window`.
    fn not_read(&self, why: NotRead, had_place: bool) {
        self.count(&self.not_read, |listener| &listener.not_read);
        let Some((listener, key)) = &self.listener else { return };
        if let Some(Noted { of_peer, of_ip, max_of_ip }) = listener.note_unread(*key, Instant::now(), had_place) {
            let (max, ip) = (listener.limits.max_unread, key.ip());
            trace!(
                "Counted a request of '{key}' as not read ({why}): {of_peer} of at most {max} of the peer, {of_ip} of \
                 at most {max_of_ip} of {ip}"
            );
        }
    }

    /// The counts as they are now.
    pub(crate) fn stats(&self) -> LinkStats {
        let load = |count: &AtomicU64| count.load(Ordering::Relaxed);
        let [bad_request, unknown_route, too_large, rate_limited, cannot_serve, no_place, other] =
            self.handler_refused.each_ref().map(load);
        LinkStats {
            served: load(&self.served),
            refused_unknown_route: load(&self.refused_unknown_route),
            refused_too_large: load(&self.refused_too_large),
            refused_serving_limit: load(&self.refused_serving_limit),
            refused_rate_limit: load(&self.refused_rate_limit),
            given_up_unread: load(&self.given_up_unread),
            replies_cut_no_progress: load(&self.cut_no_progress),
            replies_cut_below_pace: load(&self.cut_below_pace),
            replies_cut_by_reset: load(&self.cut_by_reset),
            replies_cut_item_too_large: load(&self.cut_item_too_large),
            not_read: load(&self.not_read),
            handler_refused: Refusals {
                bad_request,
                unknown_route,
                too_large,
                rate_limited,
                cannot_serve,
                no_place,
                other,
            },
            frames_received: FramesReceived {
                serving: self.frames_serving.frames(),
                requesting: self.frames_requesting.frames(),
            },
        }
    }

    /// The count of the handler's refusals that are sent as `refusal`.
    fn handler_refused(&self, refusal: Refusal) -> &AtomicU64 {
        &self.handler_refused[match refusal {
            Refusal::BadRequest => 0,
            Refusal::UnknownRoute => 1,
            Refusal::TooLarge => 2,
            Refusal::RateLimited => 3,
            Refusal::CannotServe => 4,
            Refusal::NoPlace => 5,
            Refusal::Other(_) => 6,
        }]
    }
}

fn count(count: &AtomicU64) {
    count.fetch_add(1, Ordering::Relaxed);
}

/// What the serving end saw of a request to a bulk route that counts as not read. It cannot tell
/// a stream that was reset from one whose connection ended, as at the end of its link.
#[derive(Clone, Copy)]
enum NotRead {
    /// Nothing of its body came for the `progress` of the route.
    BodyStalled,
    /// It was dropped before its response: its stream was reset or its connection ended.
    Dropped,
    /// Its link had ended when its place came.
    LinkEnded,
    /// Its reply was dropped before its end: its stream was reset or its connection ended.
    ReplyDropped,
    /// Nothing of its reply was taken for the `progress` of the route.
    ReplyStalled,
    /// Its reply was taken below the `pace` of the route.
    ReplySlow,
}

impl fmt::Display for NotRead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BodyStalled => "its body did not come",
            Self::Dropped => "dropped before its response",
            Self::LinkEnded => "its link had ended",
            Self::ReplyDropped => "its reply was dropped",
            Self::ReplyStalled => "its reply was not taken",
            Self::ReplySlow => "its reply was taken below the pace of its route",
        })
    }
}

/// The most requests to bulk routes that the serving ends of the links of one listener had in
/// service at once since these were last taken (see `Links::take_most_in_service`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct MostInService {
    /// Of all peers together.
    pub of_all: u64,
    /// Of one peer.
    pub of_a_peer: u64,
}

/// What the serving ends of the links of one listener have counted since the links started, and
/// how many requests to bulk routes they have in service now.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServingCounts {
    /// The handler was called (see `LinkStats::served`).
    pub served: u64,
    /// Refused with `NoPlace` by the transport for want of a place of the peer or of its IP (see
    /// `LinkStats::refused_serving_limit`).
    pub refused_for_place: u64,
    /// Refused with `NoPlace` by the transport for want of a place among those of all peers
    /// (`LinkConfig::max_bulk_in_service`), or among those of them that a request takes whose
    /// peer has another in service. These are not in `refused_for_place`.
    pub refused_for_listener: u64,
    /// Refused with `RateLimited` by the transport.
    pub rate_limited: u64,
    /// Requests to bulk routes that were not read to their end (see `LinkStats::not_read`).
    pub not_read: u64,
    /// Requests to bulk routes that hold a place among those of all peers now. A reply that was
    /// cut for want of progress, or below its pace, holds none (see [`Place`]).
    pub in_service: u64,
}

/// What the serving ends of the links of one listener count together, and the places of their
/// requests to bulk routes. A count that a link's end moves is here whether or not the `Down` of
/// the link has it.
pub(crate) struct Serving {
    served: AtomicU64,
    refused_for_place: AtomicU64,
    refused_for_listener: AtomicU64,
    rate_limited: AtomicU64,
    not_read: AtomicU64,
    in_service: AtomicU64,
    limits: ServingLimits,
    places: Mutex<Places>,
    /// A permit for each request to a bulk route in service, of all peers:
    /// `max_bulk_in_service` of them.
    of_all: Arc<Semaphore>,
    /// A permit for each request in service beyond the first of its peer: `max_bulk_in_service`
    /// less `kept_for_first` of them. A request takes one with its permit of `of_all`. How many
    /// each peer has is counted in the places (`PeerPlaces::later`), and they go back from there.
    of_later: Arc<Semaphore>,
}

/// The limits of the serving ends of one listener.
#[derive(Clone, Copy)]
pub(crate) struct ServingLimits {
    /// `Config::bulk_in_flight`: the places of a peer.
    pub bulk_in_flight: u32,
    /// `LinkConfig::max_bulk_in_service`: the places of all peers together.
    pub max_bulk_in_service: u32,
    /// How many of the places of all peers are kept for the first request in service of a peer:
    /// the other requests in service of a peer have the rest of the places together.
    pub kept_for_first: u32,
    /// `LinkConfig::max_unread`.
    pub max_unread: u32,
    /// `LinkConfig::unread_window`.
    pub unread_window: Duration,
}

/// The places of the requests to bulk routes of the peers of one listener. A peer has
/// `bulk_in_flight` places, whatever the number of its connections and links, an IP has in
/// service at most as many as its links that are up have together, and all peers have
/// `max_bulk_in_service` together. Of those, `kept_for_first` are for a request whose peer has no
/// place among them: the requests in service of a peer beyond its first have the others together,
/// whichever of its requests ends first. A place counts from its grant until every copy of its
/// [`Place`] is dropped, also when its link has ended by then; the place among those of all
/// peers counts until then, or until its reply is cut for want of progress or below its pace.
///
/// A peer also has a window of its requests that were not read (see `LinkStats::not_read`), on
/// whichever of its connections and links they came, and so has an IP, of the requests of all its
/// peers.
#[derive(Default)]
struct Places {
    /// The peers with a serving connection, a place that is out or a request in their window.
    peers: HashMap<SocketAddr, PeerPlaces>,
    /// The IPs with a link that is up, a place that is out or a request in their window.
    ips: HashMap<IpAddr, IpPlaces>,
    /// When all windows were last swept: once a window.
    swept_at: Option<Instant>,
    /// The most places that were out at once since `Serving::take_most_in_service`: of those of
    /// all peers, and of those of one peer.
    most_out: u64,
    most_out_of_a_peer: u32,
}

struct PeerPlaces {
    /// A permit for each of the peer's requests to bulk routes in service.
    permits: Arc<Semaphore>,
    /// The serving connections of the peer.
    connections: u32,
    /// The places of the peer that are out.
    out: u32,
    /// The requests of the peer that hold a place among those of all peers, or wait for one with
    /// the place of the peer.
    of_listener: u32,
    /// The permits of `Serving::of_later` that the requests of the peer have taken: at most one
    /// for each of `of_listener` but the first.
    later: u32,
    /// The requests of the peer that were counted as not read: at most `max_unread`.
    unread: Window,
}

impl PeerPlaces {
    fn new(limits: &ServingLimits) -> Self {
        let permits = Arc::new(Semaphore::new(limits.bulk_in_flight as usize));
        Self { permits, connections: 0, out: 0, of_listener: 0, later: 0, unread: Window::default() }
    }

    /// Gives up the later places that the peer has beyond one for each of `of_listener` but the
    /// first. Returns how many: the caller gives as many permits back.
    fn settle(&mut self) -> u32 {
        let spare = self.later.saturating_sub(self.of_listener.saturating_sub(1));
        self.later -= spare;
        spare
    }

    /// Whether nothing of the peer is kept.
    fn is_empty(&self) -> bool {
        self.connections == 0 && self.out == 0 && self.unread.is_empty()
    }
}

/// When each request of the last `unread_window` was counted as not read, oldest first.
#[derive(Default)]
struct Window(VecDeque<Instant>);

impl Window {
    /// Drops the requests that left the window.
    fn expire(&mut self, now: Instant, limits: &ServingLimits) {
        while self.0.front().is_some_and(|at| now.duration_since(*at) >= limits.unread_window) {
            self.0.pop_front();
        }
    }

    fn len(&self) -> usize {
        self.0.len()
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether the window, which holds at most `max`, has no room at `now`.
    fn is_full(&mut self, now: Instant, max: usize, limits: &ServingLimits) -> bool {
        self.expire(now, limits);
        self.0.len() >= max
    }

    /// Counts a request at `now` in the window, which holds at most `max`: in place of its
    /// oldest if it is full.
    fn push(&mut self, now: Instant, max: usize) {
        if self.0.len() >= max {
            self.0.pop_front();
        }
        self.0.push_back(now);
    }
}

/// What the windows hold after a request was counted that the window of its peer had room for.
struct Noted {
    of_peer: usize,
    of_ip: usize,
    /// The most that the window of the IP holds now.
    max_of_ip: usize,
}

#[derive(Default)]
struct IpPlaces {
    /// The links of the peers of the IP that are up.
    links_up: u32,
    /// The places of the peers of the IP that are out.
    out: u32,
    /// The requests of the peers of the IP that were counted as not read: at most `max_unread`
    /// for each link that was up at the count, and at least one.
    unread: Window,
}

impl IpPlaces {
    /// The most requests not read that the IP may have in its window.
    fn max_unread(&self, limits: &ServingLimits) -> usize {
        limits.max_unread.saturating_mul(self.links_up.max(1)) as usize
    }

    /// Whether the IP has as many places out as it may: `bulk_in_flight` for each of its links
    /// that are up.
    fn is_full(&self, limits: &ServingLimits) -> bool {
        self.out >= limits.bulk_in_flight.saturating_mul(self.links_up.max(1))
    }

    /// Whether nothing of the IP is kept.
    fn is_empty(&self) -> bool {
        self.links_up == 0 && self.out == 0 && self.unread.is_empty()
    }
}

impl Places {
    /// Forgets the peer `key` if it has no connection, no place out and nothing in its window,
    /// and its IP if it has no link up, no place out and nothing in its window. Once a window,
    /// forgets every such peer and IP.
    fn sweep(&mut self, key: SocketAddr, now: Instant, limits: &ServingLimits) {
        if self.swept_at.is_none_or(|at| now.duration_since(at) >= limits.unread_window) {
            self.swept_at = Some(now);
            self.peers.retain(|_, peer| {
                peer.unread.expire(now, limits);
                !peer.is_empty()
            });
            self.ips.retain(|_, ip| {
                ip.unread.expire(now, limits);
                !ip.is_empty()
            });
            return;
        }
        if let Some(peer) = self.peers.get_mut(&key) {
            peer.unread.expire(now, limits);
            if peer.is_empty() {
                self.peers.remove(&key);
            }
        }
        if let Some(ip) = self.ips.get_mut(&key.ip()) {
            ip.unread.expire(now, limits);
            if ip.is_empty() {
                self.ips.remove(&key.ip());
            }
        }
    }

    /// Why the peer `key` may not have one more request in service at `now`, if it may not:
    /// `RateLimited` if a window of requests not read is full (see `Self::is_over`), `OfPeer` if
    /// its IP has as many in service as it may.
    fn room(&mut self, key: SocketAddr, now: Instant, limits: &ServingLimits) -> Result<(), Unplaced> {
        if self.is_over(key, now, limits) {
            return Err(Unplaced::RateLimited);
        }
        if self.ips.get(&key.ip()).is_some_and(|ip| ip.is_full(limits)) {
            return Err(Unplaced::OfPeer);
        }
        Ok(())
    }

    /// A request of the peer `key` no longer holds a place among those of all peers, or waits for
    /// one. Returns how many later places of the peer go back (see `PeerPlaces::settle`).
    fn unclaim(&mut self, key: SocketAddr) -> u32 {
        let Some(peer) = self.peers.get_mut(&key) else { return 0 };
        peer.of_listener = peer.of_listener.saturating_sub(1);
        peer.settle()
    }

    /// Whether the window of the peer `key` or that of its IP is full at `now`.
    fn is_over(&mut self, key: SocketAddr, now: Instant, limits: &ServingLimits) -> bool {
        let max_of_peer = limits.max_unread as usize;
        self.peers.get_mut(&key).is_some_and(|peer| peer.unread.is_full(now, max_of_peer, limits))
            || self.ips.get_mut(&key.ip()).is_some_and(|ip| ip.unread.is_full(now, ip.max_unread(limits), limits))
    }
}

/// How many peers and IPs the places of a listener keep, by what they keep them for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Sizes {
    /// The peers with a serving connection or a place that is out.
    pub peers_with_places: usize,
    /// The IPs with a link that is up or a place that is out.
    pub ips_with_places: usize,
    /// The peers with a request in their window, as of the last look at it.
    pub unread_peers: usize,
    /// The IPs with a request in their window, as of the last look at it.
    pub unread_ips: usize,
}

/// The places of the peer of one serving connection: those of every serving connection of the peer.
struct PeerBulk {
    serving: Arc<Serving>,
    key: SocketAddr,
    permits: Arc<Semaphore>,
}

impl Drop for PeerBulk {
    fn drop(&mut self) {
        self.serving.edit(self.key, |places| {
            if let Some(peer) = places.peers.get_mut(&self.key) {
                peer.connections = peer.connections.saturating_sub(1);
            }
        });
    }
}

/// The places of the requests to bulk routes of one serving connection.
enum Bulk {
    /// Its own `Config::bulk_in_flight`: a connection without a listener.
    Own(Arc<Semaphore>),
    OfPeer(PeerBulk),
}

/// Why a request to a bulk route gets no place.
#[derive(Debug, Clone, Copy)]
enum Unplaced {
    /// A window of requests not read is full.
    RateLimited,
    /// The peer, or its IP, has as many in service as it may.
    OfPeer,
    /// All peers of the listener have as many in service together as they may.
    OfListener,
}

impl Unplaced {
    /// What the request is refused with.
    fn refusal(self) -> Refusal {
        match self {
            Self::RateLimited => Refusal::RateLimited,
            Self::OfPeer | Self::OfListener => Refusal::NoPlace,
        }
    }
}

impl Bulk {
    /// The place of one more request, after a wait of at most `PLACE_WAIT` in all: for a place
    /// of the peer and then, with that one, for a place among those of all peers of the listener.
    /// A request that waits for a place of its peer takes none of the listener's. A request whose
    /// peer has another that holds a place of the listener, or waits for one, first waits for one
    /// of the places that are not kept for first requests, and takes none of the others
    /// meanwhile. `OfPeer` or `OfListener` if a place of that kind did not come free in time.
    /// `RateLimited` if a window of requests
    /// not read is full (see `Serving::is_over`): the request then waits for no place. After each
    /// wait the request is refused if it may not have a place now (see `Serving::room`): nothing
    /// waits for a place of the IP.
    async fn place(&self) -> Result<Place, Unplaced> {
        let now = Instant::now();
        let until = now + PLACE_WAIT;
        match self {
            Self::Own(permits) => Ok(Place::of(permit(permits, until).await.ok_or(Unplaced::OfPeer)?, None)),
            Self::OfPeer(peer) => {
                if peer.serving.is_over(peer.key, now) {
                    return Err(Unplaced::RateLimited);
                }
                let of_peer = permit(&peer.permits, until).await.ok_or(Unplaced::OfPeer)?;
                peer.serving.room(peer.key, Instant::now())?;
                let claim = peer.serving.claim(peer.key);
                if !claim.is_first {
                    claim.later(until).await.ok_or(Unplaced::OfListener)?;
                }
                let of_listener = permit(&peer.serving.of_all, until).await.ok_or(Unplaced::OfListener)?;
                peer.serving.grant(claim, of_peer, of_listener)
            }
        }
    }
}

impl Serving {
    pub(crate) fn new(limits: ServingLimits) -> Self {
        let count = || AtomicU64::new(0);
        Self {
            served: count(),
            refused_for_place: count(),
            refused_for_listener: count(),
            rate_limited: count(),
            not_read: count(),
            in_service: count(),
            limits,
            places: Mutex::default(),
            of_all: Arc::new(Semaphore::new(limits.max_bulk_in_service as usize)),
            of_later: Arc::new(Semaphore::new(
                limits.max_bulk_in_service.saturating_sub(limits.kept_for_first) as usize
            )),
        }
    }

    /// Counts one more request of the peer `key` that waits for a place among those of all peers,
    /// with the place of its peer. It is the first of its peer if no other request of the peer
    /// holds such a place or waits for one.
    fn claim(self: &Arc<Self>, key: SocketAddr) -> Claim {
        let is_first = self.edit(key, |places| {
            let peer = places.peers.entry(key).or_insert_with(|| PeerPlaces::new(&self.limits));
            peer.of_listener += 1;
            peer.of_listener == 1
        });
        Claim { serving: self.clone(), key, is_first, granted: false }
    }

    /// Gives `later` permits of `of_later` back. Not called with the lock of the places held.
    fn give_later_back(&self, later: u32) {
        self.of_later.add_permits(later as usize);
    }

    /// Changes the places, then sweeps the peer `key`, in one step. A leaf lock: no other lock is
    /// taken and nothing is called or awaited with it held.
    fn edit<T>(&self, key: SocketAddr, change: impl FnOnce(&mut Places) -> T) -> T {
        self.edit_at(key, Instant::now(), change)
    }

    /// As `edit`, at the time `now`.
    fn edit_at<T>(&self, key: SocketAddr, now: Instant, change: impl FnOnce(&mut Places) -> T) -> T {
        let mut places = self.places.lock();
        let changed = change(&mut places);
        places.sweep(key, now, &self.limits);
        changed
    }

    /// Counts a request of the peer `key` as not read at `now`, in the window of the peer and in
    /// that of its IP. A window holds at most its limit. One that is full takes a request that
    /// `had_place` among those in service in place of its oldest, so a request that reached the
    /// handler always counts. A request without a place counts while the window of its peer has
    /// room, and then for its IP while that has room: a peer at its limit adds only the requests
    /// that had their place.
    ///
    /// Returns what the windows hold now if that of the peer had room.
    fn note_unread(&self, key: SocketAddr, now: Instant, had_place: bool) -> Option<Noted> {
        let (limits, max_of_peer) = (&self.limits, self.limits.max_unread as usize);
        self.edit_at(key, now, |places| {
            let peer = places.peers.entry(key).or_insert_with(|| PeerPlaces::new(limits));
            let had_room = !peer.unread.is_full(now, max_of_peer, limits);
            if !had_room && !had_place {
                return None;
            }
            peer.unread.push(now, max_of_peer);
            let of_peer = peer.unread.len();
            let ip = places.ips.entry(key.ip()).or_default();
            let max_of_ip = ip.max_unread(limits);
            if !ip.unread.is_full(now, max_of_ip, limits) || had_place {
                ip.unread.push(now, max_of_ip);
            }
            had_room.then(|| Noted { of_peer, of_ip: ip.unread.len(), max_of_ip })
        })
    }

    /// Whether the peer `key` has as many requests not read in its window at `now` as it may,
    /// `max_unread`, or its IP has: `max_unread` for each of its links that are up.
    fn is_over(&self, key: SocketAddr, now: Instant) -> bool {
        self.edit_at(key, now, |places| places.is_over(key, now, &self.limits))
    }

    /// Why the peer `key` may not have one more request in service at `now`, if it may not: a
    /// window of requests not read is full, or its IP has `bulk_in_flight` in service for each
    /// of its links that are up. Either may have come about while the request waited.
    fn room(&self, key: SocketAddr, now: Instant) -> Result<(), Unplaced> {
        self.edit_at(key, now, |places| places.room(key, now, &self.limits))
    }

    /// The places of the peer `key`, for one more serving connection of it.
    fn connect(self: &Arc<Self>, key: SocketAddr) -> PeerBulk {
        let permits = self.edit(key, |places| {
            let peer = places.peers.entry(key).or_insert_with(|| PeerPlaces::new(&self.limits));
            peer.connections += 1;
            peer.permits.clone()
        });
        PeerBulk { serving: self.clone(), key, permits }
    }

    /// The place that the two permits are: `of_peer`, of the peer of `claim`, and `of_listener`,
    /// of all peers. The request is refused if it may not have a place now (see `Self::room`).
    fn grant(
        self: &Arc<Self>,
        mut claim: Claim,
        of_peer: OwnedSemaphorePermit,
        of_listener: OwnedSemaphorePermit,
    ) -> Result<Place, Unplaced> {
        let (key, now) = (claim.key, Instant::now());
        let granted = self.edit_at(key, now, |places| {
            places.room(key, now, &self.limits)?;
            places.ips.entry(key.ip()).or_default().out += 1;
            let mut spare = 0;
            if let Some(peer) = places.peers.get_mut(&key) {
                peer.out += 1;
                places.most_out_of_a_peer = places.most_out_of_a_peer.max(peer.out);
                // A request that took a later place while another of its peer ended.
                spare = peer.settle();
            }
            // Counted with the lock held, as in `OfPeer::give_back`: the most at once misses none.
            let in_service = self.in_service.fetch_add(1, Ordering::Relaxed) + 1;
            places.most_out = places.most_out.max(in_service);
            Ok(spare)
        });
        // The permits of a refused request go back here, without the lock, and its claim ends.
        let spare = granted?;
        self.give_later_back(spare);
        // The place has the claim from here: `OfPeer::give_back` ends it.
        claim.granted = true;
        let of_listener = Mutex::new(Some(of_listener));
        Ok(Place::of(of_peer, Some(OfPeer { serving: self.clone(), key, of_listener })))
    }

    /// How many peers and how many IPs have what `Sizes` names.
    pub(crate) fn sizes(&self) -> Sizes {
        let places = self.places.lock();
        Sizes {
            peers_with_places: places.peers.values().filter(|peer| peer.connections > 0 || peer.out > 0).count(),
            ips_with_places: places.ips.values().filter(|ip| ip.links_up > 0 || ip.out > 0).count(),
            unread_peers: places.peers.values().filter(|peer| !peer.unread.is_empty()).count(),
            unread_ips: places.ips.values().filter(|ip| !ip.unread.is_empty()).count(),
        }
    }

    /// The most places that were out at once since the last call, of all peers and of one peer.
    /// Both start again at what is out now, so a place that stays out is in the next ones too.
    pub(crate) fn take_most_in_service(&self) -> MostInService {
        let mut places = self.places.lock();
        let of_a_peer = places.peers.values().map(|peer| peer.out).max().unwrap_or(0);
        MostInService {
            of_all: std::mem::replace(&mut places.most_out, self.in_service.load(Ordering::Relaxed)),
            of_a_peer: std::mem::replace(&mut places.most_out_of_a_peer, of_a_peer).into(),
        }
    }

    /// The counts as they are now.
    pub(crate) fn counts(&self) -> ServingCounts {
        let load = |count: &AtomicU64| count.load(Ordering::Relaxed);
        ServingCounts {
            served: load(&self.served),
            refused_for_place: load(&self.refused_for_place),
            refused_for_listener: load(&self.refused_for_listener),
            rate_limited: load(&self.rate_limited),
            not_read: load(&self.not_read),
            in_service: load(&self.in_service),
        }
    }
}

/// A request to a bulk route that has the place of its peer and waits for one among those of all
/// peers of the listener (see `Serving::claim`). Dropped without a grant, it is counted out again:
/// the request was refused, or its future was dropped.
struct Claim {
    serving: Arc<Serving>,
    /// The key of the peer.
    key: SocketAddr,
    /// Whether no other request of the peer held a place of the listener, or waited for one,
    /// when this one came.
    is_first: bool,
    /// Whether the request has its place, which then counts it out.
    granted: bool,
}

impl Claim {
    /// Takes one of the places that are not kept for first requests, after a wait that ends at
    /// `until`. `None` if none came free.
    async fn later(&self, until: Instant) -> Option<()> {
        let later = permit(&self.serving.of_later, until).await?;
        // Counted for the peer in the same step, with no wait between: it goes back from there.
        later.forget();
        self.serving.edit(self.key, |places| {
            if let Some(peer) = places.peers.get_mut(&self.key) {
                peer.later += 1;
            }
        });
        Some(())
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        if self.granted {
            return;
        }
        let spare = self.serving.edit(self.key, |places| places.unclaim(self.key));
        self.serving.give_later_back(spare);
    }
}

/// The place of a request among those of its peer that are in service: one of the
/// `Config::bulk_in_flight` places of the bulk routes, which the connections and the links of the
/// peer share, and with it one of the places of all peers of its listener, or nothing for a
/// request to a control route. The place is free once every copy is dropped: a copy kept by a
/// task that does not end keeps the place, also after the connection and the link of the request
/// have ended.
///
/// A reply has two copies. Its body has one until HTTP/2 has taken the end of the reply from it,
/// or until the body is dropped. The task that feeds the body has the other until it has ended and
/// has dropped the items that it held: a place is not free while that task holds an item of its
/// reply. The sender of a streamed reply has one more (see [`Reply::stream`]).
///
/// The task ends when HTTP/2 has taken the end of the reply, or at a cut. So a reply that was not
/// cut holds no place once its task has ended, and a reply that was cut holds one for as long as
/// its body or its sender is not dropped.
///
/// A reply that is cut by a clock of its route, for want of progress or below its pace, gives back
/// its place among those of all peers of the listener at the cut, when the task has dropped its
/// items. Its place among those of the peer stays until every copy is dropped, as that of any
/// other reply. Its peer then holds one place of the listener fewer: a reply that was cut is not
/// the first request in service of its peer, nor one beyond the first.
///
/// A reply that is cut at an item above the `max_item_bytes` of its route gives no place back at
/// the cut: it keeps both places until its body is dropped, and its sender if it has one.
#[derive(Clone)]
pub struct Place {
    held: Option<Arc<Held>>,
}

/// A place that is taken, until this is dropped.
struct Held {
    /// Goes back after `drop` has run.
    _permit: OwnedSemaphorePermit,
    /// For a place of a peer of a listener.
    of_peer: Option<OfPeer>,
}

/// Where a place of a peer of a listener counts, and its place among those of all peers.
struct OfPeer {
    serving: Arc<Serving>,
    /// The key of the peer.
    key: SocketAddr,
    /// The permit of the listener, until it goes back: with the place of the peer, or before it
    /// (see `Place`).
    of_listener: Mutex<Option<OwnedSemaphorePermit>>,
}

impl OfPeer {
    /// Gives the place among those of all peers back, if it is out; with `of_peer_too`, the place
    /// of the peer is counted as back in the same step, and its permit goes back when the caller
    /// drops it.
    fn give_back(&self, of_peer_too: bool) {
        let of_listener = self.of_listener.lock().take();
        if of_listener.is_none() && !of_peer_too {
            return;
        }
        let (serving, key) = (&self.serving, &self.key);
        // Before the permits go back: a request that waits for one finds room for its IP.
        let spare = serving.edit(*key, |places| {
            let mut spare = 0;
            if of_listener.is_some() {
                serving.in_service.fetch_sub(1, Ordering::Relaxed);
                spare = places.unclaim(*key);
            }
            if !of_peer_too {
                return spare;
            }
            if let Some(ip) = places.ips.get_mut(&key.ip()) {
                ip.out = ip.out.saturating_sub(1);
            }
            if let Some(peer) = places.peers.get_mut(key) {
                peer.out = peer.out.saturating_sub(1);
            }
            spare
        });
        // The permits of the listener go back here, without the lock.
        serving.give_later_back(spare);
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if let Some(of_peer) = &self.of_peer {
            of_peer.give_back(true);
        }
    }
}

impl Place {
    /// The place that `permit` is. `of_peer` has counted it as out and in service.
    fn of(permit: OwnedSemaphorePermit, of_peer: Option<OfPeer>) -> Self {
        Self { held: Some(Arc::new(Held { _permit: permit, of_peer })) }
    }

    /// That of a request to a control route.
    fn none() -> Self {
        Self { held: None }
    }

    /// Gives the place among those of all peers of the listener back, if this is a place of a
    /// peer of a listener and that place is out. The place of the peer stays.
    fn give_back_of_listener(&self) {
        if let Some(of_peer) = self.held.as_ref().and_then(|held| held.of_peer.as_ref()) {
            of_peer.give_back(false);
        }
    }
}

/// The answer to a request.
pub struct Reply(Result<Source, Refusal>, Option<OnTaken>);

/// Called with what HTTP/2 takes of a reply (see [`Reply::on_taken`]).
type OnTaken = Box<dyn FnMut(usize) + Send + Sync>;

impl Reply {
    /// A refusal.
    pub fn refused(refusal: Refusal) -> Self {
        Self(Err(refusal), None)
    }

    /// Zero or more items that are already in memory.
    pub fn items(items: Vec<Bytes>) -> Self {
        Self(Ok(Source::Items(items.into_iter())), None)
    }

    /// Items produced one at a time. Dropping the sender ends the reply, so a producer that stops
    /// early, by an error or a panic, leaves a shorter reply that looks whole.
    ///
    /// An item is sent on without waiting for the next one, unless that would leave fewer than 256
    /// bytes to send: an item of under 248 bytes may wait for the next item or for the end of the
    /// reply. The requester does not get it if neither comes within the route's `progress`: its
    /// request fails with `Deadline`.
    ///
    /// The handler returns the `Reply` before it awaits a second `send`: the first item is buffered,
    /// and nothing takes the second until the reply has been returned.
    ///
    /// The sender keeps `place`, the place of the request, until it is dropped: what a producer
    /// does is in service for as long as a task that holds the sender awaits it. The producer
    /// learns that nobody reads the reply at its next `send`, or from `closed`.
    pub fn stream(place: Place) -> (ItemSender, Self) {
        let (sender, items) = mpsc::channel(1);
        (ItemSender { items: sender, _place: place }, Self(Ok(Source::Stream(items)), None))
    }

    /// Has `on_taken` called with the bytes of each chunk of the reply that HTTP/2 takes. HTTP/2
    /// takes a chunk as the flow-control windows of the peer allow, and one chunk more, so what is
    /// told is at most those windows and one chunk ahead of what the peer has read.
    ///
    /// A refusal calls nothing. `on_taken` is called in the task of the reply's stream and must
    /// not block.
    pub fn on_taken(mut self, on_taken: impl FnMut(usize) + Send + Sync + 'static) -> Self {
        self.1 = Some(Box::new(on_taken));
        self
    }
}

/// Feeds the items of a streamed reply to the transport.
pub struct ItemSender {
    items: mpsc::Sender<Bytes>,
    _place: Place,
}

/// Nobody will read the rest of a reply.
#[derive(Debug, thiserror::Error)]
#[error("the reply has ended")]
pub struct ReplyEnded;

impl ItemSender {
    /// Waits until the transport has taken the previous item. Fails once nobody will read the reply:
    /// the requester cancelled, the reply made no progress, an item was above the route's
    /// `max_item_bytes`, or the connection ended. `Ok` means that the transport took the item, not
    /// that the peer got it.
    pub async fn send(&self, item: Bytes) -> Result<(), ReplyEnded> {
        self.items.send(item).await.map_err(|_| ReplyEnded)
    }

    /// Waits until nobody will read the reply (see `send`): for a producer that waits for
    /// something other than a `send`.
    pub async fn closed(&self) {
        self.items.closed().await
    }
}

/// The smallest chunk of a reply, unless it is the last one. h2 ends a connection on which too many
/// DATA frames shorter than this wait to be read.
const MIN_CHUNK_BYTES: usize = 256;

/// Where the items of a reply come from.
enum Source {
    Items(std::vec::IntoIter<Bytes>),
    Stream(mpsc::Receiver<Bytes>),
}

impl Source {
    async fn next(&mut self) -> Option<Bytes> {
        match self {
            Self::Items(items) => items.next(),
            Self::Stream(items) => items.recv().await,
        }
    }

    /// What `next` would return, if that takes no waiting.
    fn ready(&mut self) -> Option<Option<Bytes>> {
        match self {
            Self::Items(items) => Some(items.next()),
            Self::Stream(items) => match items.try_recv() {
                Ok(item) => Some(Some(item)),
                Err(TryRecvError::Disconnected) => Some(None),
                Err(TryRecvError::Empty) => None,
            },
        }
    }
}

/// A reply ended before its last item; hyper resets the stream.
#[derive(Debug, thiserror::Error)]
#[error("the reply was cut off")]
pub(crate) struct ReplyCut;

/// Why the pump of a reply stopped before the last item.
#[derive(Debug)]
enum Cut {
    /// A chunk waited for `progress` to be taken.
    NoProgress,
    /// The reply waited for the `wait` of the route's `pace` without a step of it.
    BelowPace,
    /// An item is above `max_item_bytes`.
    ItemTooLarge,
    /// The body is gone.
    BodyGone,
}

/// What the body of a reply and its pump share.
#[derive(Default)]
struct Pumping {
    /// Set by the first of the two that counts the reply as cut, and by the body when it gives
    /// hyper the end of the reply: a reply that ended whole is not counted as cut.
    cut: AtomicBool,
    /// Whether the reply is to a request to a bulk route: one that is cut by a reset or for want
    /// of progress then counts as not read.
    is_bulk: bool,
    counts: Arc<LinkCounts>,
}

impl Pumping {
    /// Counts the reply as cut in `kind` of the counts, unless it is counted as cut already or its
    /// body has given hyper its end. With `not_read`, a reply to a request to a bulk route also
    /// counts as not read, for that.
    fn cut(&self, kind: impl FnOnce(&LinkCounts) -> &AtomicU64, not_read: Option<NotRead>) {
        if !self.cut.swap(true, Ordering::AcqRel) {
            count(kind(&self.counts));
            // A reply is of a request that had its place.
            if let Some(why) = not_read.filter(|_| self.is_bulk) {
                self.counts.not_read(why, true);
            }
        }
    }
}

/// How long a request to a bulk route waits for a place before it is refused. A requester may
/// cancel a bulk request and send the next one at once: the new request can be handled before the
/// reply of the cancelled one is dropped, and before its producer has ended.
const PLACE_WAIT: Duration = Duration::from_secs(1);

/// One more of `permits`, after a wait that ends at `until`. They are given in the order of the
/// calls.
async fn permit(permits: &Arc<Semaphore>, until: Instant) -> Option<OwnedSemaphorePermit> {
    timeout_at(until, permits.clone().acquire_owned()).await.ok()?.ok()
}

/// The body of a response: empty, or the items of a reply.
#[derive(Default)]
pub(crate) struct ReplyBody(Option<Pumped>);

/// A task, the pump, owns the items and copies them into chunks; the body hands hyper one chunk at
/// a time. hyper takes one chunk more than the peer lets through, holds it, and does not poll the
/// body again until the peer reads. So the body cannot time the reply out; the pump can, and it
/// drops the items when it does. The pump ends when the body has taken the end of the reply, or
/// at a cut.
struct Pumped {
    chunks: mpsc::Receiver<(Bytes, bool)>,
    pumping: Arc<Pumping>,
    /// Whether the body has given hyper the end of the reply.
    whole: bool,
    /// Called with the bytes of each chunk that the body gives hyper.
    on_taken: Option<OnTaken>,
    pump: JoinHandle<()>,
    /// The body's copy of the place of the request, dropped when the end of the reply has been
    /// taken, or with the body: a reply with chunks that the peer does not let through keeps the
    /// place of its peer, also when the pump has cut it. The pump has a copy of its own (see
    /// `Pump`).
    _place: Place,
}

impl Drop for Pumped {
    fn drop(&mut self) {
        // The pump may be waiting for an item. Ending it fails the producer's next `send`. Its
        // items are dropped, and then its copy of the place, when its task has ended.
        self.pump.abort();
        // hyper drops a body early when the stream is reset or the connection ends.
        if !self.whole {
            self.pumping.cut(|counts| &counts.cut_by_reset, Some(NotRead::ReplyDropped));
        }
    }
}

impl ReplyBody {
    /// The body of the items of `source`, a reply to a request to `route`; it holds `place`.
    /// Spawns the pump. A reply that is cut is counted in `counts`, once; `on_taken` is called
    /// with what hyper takes of the reply.
    fn of_reply(
        source: Source,
        route: &Route,
        place: Place,
        counts: Arc<LinkCounts>,
        on_taken: Option<OnTaken>,
    ) -> Self {
        let is_bulk = route.class == Class::Bulk;
        let (progress, max_item_bytes) = (route.progress, route.max_item_bytes);
        let mut body = Self::paced(source, progress, route.pace, max_item_bytes, place, counts, is_bulk);
        if let Some(pumped) = &mut body.0 {
            pumped.on_taken = on_taken;
        }
        body
    }

    /// The body of the items of `source`, each of at most `max_item_bytes`, with at most
    /// `progress` between two chunks that are taken.
    #[cfg(test)]
    fn pumped(
        source: Source,
        progress: Duration,
        max_item_bytes: u64,
        place: Place,
        counts: Arc<LinkCounts>,
        is_bulk: bool,
    ) -> Self {
        Self::paced(source, progress, None, max_item_bytes, place, counts, is_bulk)
    }

    /// As `pumped`, for a reply that is taken at `pace` or faster.
    fn paced(
        source: Source,
        progress: Duration,
        pace: Option<Pace>,
        max_item_bytes: u64,
        place: Place,
        counts: Arc<LinkCounts>,
        is_bulk: bool,
    ) -> Self {
        let (body, chunks) = mpsc::channel(1);
        let pumping = Arc::new(Pumping { is_bulk, counts, ..Pumping::default() });
        let pace = pace.map(Paced::new);
        let chunks_out = Chunks { chunk: Vec::new(), body, progress, max_item_bytes, pace };
        let pump = Pump { source, chunks: chunks_out, pumping: pumping.clone(), place: place.clone() };
        let pump = tokio::spawn(pump.run());
        Self(Some(Pumped { chunks, pumping, whole: false, on_taken: None, pump, _place: place }))
    }
}

/// The bytes of a reply, cut into chunks of at most `BODY_CHUNK_BYTES` for the body.
struct Chunks {
    /// The chunk being filled. Its buffer is its own, so that a chunk hyper holds on to keeps no
    /// item in memory.
    chunk: Vec<u8>,
    body: mpsc::Sender<(Bytes, bool)>,
    /// The longest wait for the body to take a chunk.
    progress: Duration,
    /// The largest item the reply may have.
    max_item_bytes: u64,
    /// The clock of the route's `pace`, if it has one.
    pace: Option<Paced>,
}

/// The clock of a route's [`Pace`] for one reply. It runs while the pump waits for the body to
/// take a chunk, and starts again at each step: when a chunk with the end of an item has been
/// taken, and when `step_bytes` have been taken since the last step.
struct Paced {
    pace: Pace,
    /// Whether the chunk being filled holds the end of an item.
    ends_item: bool,
    /// The chunk that was handed over last, until the body is known to have taken it: its bytes,
    /// and whether it holds the end of an item.
    handed_over: Option<(usize, bool)>,
    /// The bytes that were taken since the last step.
    taken: u64,
    /// The time that the pump waited for the body since the last step.
    waited: Duration,
}

impl Paced {
    fn new(pace: Pace) -> Self {
        Self { pace, ends_item: false, handed_over: None, taken: 0, waited: Duration::ZERO }
    }

    /// The body has taken the chunk that was handed over last, after a wait that began at `since`.
    fn taken(&mut self, since: Instant) {
        self.waited += since.elapsed();
        let Some((bytes, ends_item)) = self.handed_over.take() else { return };
        self.taken += bytes as u64;
        if ends_item || self.taken >= self.pace.step_bytes {
            (self.taken, self.waited) = (0, Duration::ZERO);
        }
    }
}

impl Chunks {
    /// The longest that the next wait for the body may be, and what a longer one is cut for:
    /// `progress`, or what the pace of the route leaves if that is less.
    fn wait(&self) -> (Duration, Cut) {
        let left = self.pace.as_ref().map(|paced| paced.pace.wait.saturating_sub(paced.waited));
        match left {
            Some(left) if left <= self.progress => (left, Cut::BelowPace),
            _ => (self.progress, Cut::NoProgress),
        }
    }

    /// Hands the chunk to the body, which has then taken the chunk before it. The wait is for
    /// hyper, never for the producer.
    async fn hand_over(&mut self, last: bool) -> Result<(), Cut> {
        let chunk = Bytes::from(std::mem::take(&mut self.chunk));
        let bytes = chunk.len();
        let ((wait, cut), since) = (self.wait(), Instant::now());
        match timeout(wait, self.body.send((chunk, last))).await {
            Ok(Ok(())) => {
                if let Some(paced) = &mut self.pace {
                    paced.taken(since);
                    paced.handed_over = Some((bytes, std::mem::take(&mut paced.ends_item)));
                }
                Ok(())
            }
            Ok(Err(_)) => Err(Cut::BodyGone),
            Err(_) => Err(cut),
        }
    }

    /// Waits until the body has taken the chunk that was handed over last, under the same clocks.
    async fn taken(&mut self) -> Result<(), Cut> {
        let ((wait, cut), since) = (self.wait(), Instant::now());
        // The channel holds one chunk: it has room when the body has taken that chunk.
        match timeout(wait, self.body.reserve()).await {
            Ok(Ok(_)) => {
                if let Some(paced) = &mut self.pace {
                    paced.taken(since);
                }
                Ok(())
            }
            // The body has taken the chunk that ends the stream, or it counts its own end.
            Ok(Err(_)) => Err(Cut::BodyGone),
            Err(_) => Err(cut),
        }
    }

    /// Appends the length prefix of `item` and its bytes, handing over each chunk they fill.
    async fn write(&mut self, item: &[u8]) -> Result<(), Cut> {
        let prefix = item_prefix(item.len());
        let mut left = prefix.len() + item.len();
        for mut bytes in [&prefix[..], item] {
            while !bytes.is_empty() {
                let mut room = BODY_CHUNK_BYTES - self.chunk.len();
                // An item that ends in the next chunk leaves `MIN_CHUNK_BYTES` for it, so that its
                // end does not wait for the next item.
                if (room + 1..room + MIN_CHUNK_BYTES).contains(&left) {
                    room = left.saturating_sub(MIN_CHUNK_BYTES);
                }
                self.reserve(room.min(left));
                let take = room.min(bytes.len());
                self.chunk.extend_from_slice(&bytes[..take]);
                bytes = &bytes[take..];
                left -= take;
                if let Some(paced) = self.pace.as_mut().filter(|_| left == 0) {
                    paced.ends_item = true;
                }
                if take == room {
                    self.hand_over(false).await?;
                }
            }
        }
        Ok(())
    }

    /// Makes room for `more` bytes. The buffer grows by doubling, to at most `BODY_CHUNK_BYTES`.
    fn reserve(&mut self, more: usize) {
        let (length, capacity) = (self.chunk.len(), self.chunk.capacity());
        if capacity < length + more {
            let capacity = (length + more).max(2 * capacity).min(BODY_CHUNK_BYTES);
            self.chunk.reserve_exact(capacity - length);
        }
    }
}

/// What the pump of a reply holds: the items, and a copy of the place of the request. The fields
/// are dropped in this order, whether the pump ends or its task is aborted, so the items are
/// dropped before the copy of the place is.
struct Pump {
    source: Source,
    chunks: Chunks,
    pumping: Arc<Pumping>,
    place: Place,
}

impl Pump {
    /// Sends each item as its length prefix and then its bytes. Returns early, dropping the items,
    /// when a chunk waits longer than `progress` for the one before it to be taken, at an item
    /// above `max_item_bytes`, or when the body is gone. The wait is for the body to take a chunk,
    /// not for HTTP/2 to send it: the body holds one chunk and hyper another, so the clock runs
    /// about two chunks ahead of what has been sent.
    ///
    /// Every reply ends with a chunk that is marked as its end: the chunk with its last bytes, or
    /// an empty one where those went out before the source ended. That chunk is under the same
    /// clock: the pump ends when the body has taken it, so a reply is taken whole or it is cut.
    ///
    /// A reply whose route has a `pace` is also cut when it is taken below that (see [`Pace`]).
    ///
    /// A reply that is cut by either clock gives its place among those of all peers of the
    /// listener back here, when it is counted and its items are dropped (see [`Place`]).
    async fn run(mut self) {
        // `self` stays whole across the wait: its fields are dropped in their order.
        let fed = feed(&mut self.source, &mut self.chunks).await;
        // The cut is counted before the chunks are dropped: the body finds it when it finds that
        // the pump has ended.
        let by_a_clock = match fed {
            // The body has taken the end of the reply.
            Ok(()) => false,
            Err(Cut::NoProgress) => {
                self.pumping.cut(|counts| &counts.cut_no_progress, Some(NotRead::ReplyStalled));
                true
            }
            Err(Cut::BelowPace) => {
                self.pumping.cut(|counts| &counts.cut_below_pace, Some(NotRead::ReplySlow));
                true
            }
            // The handler made the item: the requester did nothing.
            Err(Cut::ItemTooLarge) => {
                self.pumping.cut(|counts| &counts.cut_item_too_large, None);
                false
            }
            // The body counts its own end.
            Err(Cut::BodyGone) => false,
        };
        let Self { source, chunks, pumping: _, place } = self;
        drop((source, chunks));
        if by_a_clock {
            place.give_back_of_listener();
        }
    }
}

/// Writes the items of `source` into chunks, and returns when the body has taken the last of them:
/// the one that is marked as the end of the reply, which is empty where the last bytes went out
/// before the source ended. Only the last chunk is shorter than `MIN_CHUNK_BYTES`:
/// fewer bytes are held back until the next item or the end of the source. The requester never gets
/// them if the producer then stalls for longer than `progress`: it gives up with `Deadline`.
async fn feed(source: &mut Source, chunks: &mut Chunks) -> Result<(), Cut> {
    loop {
        let item = match source.ready() {
            Some(item) => item,
            // A chunk that is not short does not wait for the producer.
            None => {
                if chunks.chunk.len() >= MIN_CHUNK_BYTES {
                    chunks.hand_over(false).await?;
                }
                source.next().await
            }
        };
        let Some(item) = item else { break };
        if item.len() as u64 > chunks.max_item_bytes {
            return Err(Cut::ItemTooLarge);
        }
        chunks.write(&item).await?;
    }
    // The source has ended, so the chunk ends the stream: with the last bytes of the reply, or
    // empty where the body has them already.
    chunks.hand_over(true).await?;
    chunks.taken().await
}

impl Body for ReplyBody {
    type Data = Bytes;
    type Error = ReplyCut;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, ReplyCut>>> {
        let Some(pumped) = &mut self.0 else { return Poll::Ready(None) };
        // The pump ends only when the body has taken the end of the reply, or at a cut: the reply
        // must not look complete.
        if pumped.chunks.is_closed() {
            return Poll::Ready(Some(Err(ReplyCut)));
        }
        Poll::Ready(match ready!(pumped.chunks.poll_recv(cx)) {
            Some((chunk, last)) => {
                if let Some(on_taken) = pumped.on_taken.as_mut().filter(|_| !chunk.is_empty()) {
                    on_taken(chunk.len());
                }
                // A reply is counted as cut or it ends whole, whichever comes first: the pump may
                // have counted the cut and not yet dropped the chunks.
                if last && pumped.pumping.cut.swap(true, Ordering::AcqRel) {
                    return Poll::Ready(Some(Err(ReplyCut)));
                }
                if last {
                    pumped.whole = true;
                    self.0 = None;
                }
                // An empty chunk is the end of a reply whose last bytes went out before it.
                (!chunk.is_empty()).then(|| Ok(Frame::data(chunk)))
            }
            None => Some(Err(ReplyCut)),
        })
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_none()
    }
}

/// The longest wait for each part of the body of a request to no route.
const UNROUTED_PROGRESS: Duration = Duration::from_secs(10);
/// A refused request has this much of its body read, if the body is that long.
const MIN_DISCARDED_BYTES: u64 = 1024 * 1024;

/// What the serving end of a connection of a link is told of the link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LinkState {
    /// It is being set up.
    Pending,
    Up,
    Ended,
}

/// What the requests of one connection are served with.
struct Served<I: Identity, H> {
    handler: Arc<H>,
    /// The state of the link of the connection. `None` for a connection without a link, whose
    /// requests are served from its ready exchange on.
    link: Option<watch::Receiver<LinkState>>,
    peer: Peer<I>,
    routes: &'static [&'static Route],
    /// The most that is read of the body of a refused request: the largest request body of the
    /// routes, and at least `MIN_DISCARDED_BYTES`.
    max_discarded_bytes: u64,
    /// The places of the requests to bulk routes in service: what bounds the replies that this
    /// end produces at once for a peer, whether or not the peer reads them or still wants them.
    bulk: Bulk,
    counts: Arc<LinkCounts>,
}

impl<I: Identity, H> Served<I, H> {
    /// Waits while the link is being set up. `GivenUp` if it has ended, or was not set up.
    async fn link_up(&self) -> Result<(), GivenUp> {
        let Some(mut link) = self.link.clone() else { return Ok(()) };
        let state = *link.wait_for(|state| *state != LinkState::Pending).await.map_err(|_| GivenUp)?;
        if state == LinkState::Up { Ok(()) } else { Err(GivenUp) }
    }

    /// The place of a request to `route` whose body has been read, counted as served: the handler
    /// is called next. A request to a bulk route that gets no place is refused as `Bulk::place`
    /// says, and `unanswered` then has its answer. `GivenUp` if the link has ended meanwhile.
    async fn admit(&self, route: &Route, unanswered: &mut Unanswered<'_>) -> Result<Place, NotServed> {
        let counts = &self.counts;
        // The streams of the connection bound the requests to control routes.
        let place = match route.class {
            Class::Control => Place::none(),
            Class::Bulk => match self.bulk.place().await {
                Ok(place) => {
                    unanswered.place = Some(place.clone());
                    place
                }
                Err(unplaced) => {
                    unanswered.answered();
                    match unplaced {
                        Unplaced::RateLimited => counts.rate_limited(),
                        Unplaced::OfPeer => counts.refused_for_place(),
                        Unplaced::OfListener => counts.refused_for_listener(),
                    }
                    return Err(NotServed::Refused(unplaced.refusal()));
                }
            },
        };
        // The link may have ended while the request was read or waited for its place.
        if !self.count_served_if_up() {
            unanswered.why = NotRead::LinkEnded;
            return Err(NotServed::GivenUp);
        }
        Ok(place)
    }

    /// Counts the request as served if the link is up, in one step under one borrow of the link's state: the
    /// link's end and the snapshot for its `Down` come after the count. `false` if the link is not up.
    fn count_served_if_up(&self) -> bool {
        let Some(link) = self.link.as_ref() else {
            self.counts.served();
            return true;
        };
        let state = link.borrow();
        if *state != LinkState::Up {
            return false;
        }
        self.counts.served();
        true
    }
}

/// Starts HTTP/2 on the end of a connection of a link that serves requests: `handler` answers the
/// requests to `routes`, while `link` says that the link is up. A request that arrives while the
/// link is being set up waits, with its body unread and without a place among the bulk requests.
/// The settings are checked first (`Invalid`), then the routes (`Invalid`: a path that a `Route`
/// may not have, or two routes with the same path), then the role (`WrongRole`: this end sends
/// requests).
///
/// The requests are served in no order, each by a task of its own: see `Handler`.
///
/// A request to no route, or with a body above its route's `max_request_bytes`, is refused once its
/// body has been read and dropped. The reading stops, and the refusal is sent, at the end of the
/// body, when it stalls, or at the chunk that passes the largest `max_request_bytes` of the routes
/// or 1 MiB, whichever is more. That count starts at the start of the body of a request to no
/// route and of a body whose stated length is above its route's limit, and otherwise where the
/// body passes its route's limit.
///
/// At most `Config::bulk_in_flight` requests of a peer to routes of `Class::Bulk` are in service at
/// once, over all its connections and links, each from the call of the handler until every copy of
/// its [`Place`] is dropped. The body of the reply has one until its end has been handed to HTTP/2
/// or the stream has been reset, the task that feeds the body has one until it has ended
/// and dropped the items it held, and the sender of a streamed reply has one: a reply that the peer
/// does not read stays in service, also once `progress` has cut it or its link has ended, and so
/// does one that nobody reads while its producer works. A reply that `progress` has cut, or the
/// `pace` of its route, keeps the place of its peer so, and gives back its place among the
/// `LinkConfig::max_bulk_in_service` of all peers of the listener at the cut. A further request
/// waits for up to a second and is then refused with `NoPlace`, without reaching the handler. The
/// peers of one IP have in service at most `Config::bulk_in_flight` for each of their links that
/// are up: a request beyond that is refused with `NoPlace` without the wait.
///
/// Of the places of all peers of the listener, `LinkConfig::bulk_kept_for_first` are kept for a
/// request whose peer holds no place among them. A request of a peer that holds one takes one of
/// the other places, and is refused with `NoPlace` after the same wait if none of those is free.
/// Whether its peer holds one is decided when the request comes: a request that came while its
/// peer had another in service takes one of the other places also after that other has ended.
///
/// A request to a bulk route that is not read to its end (see `LinkStats::not_read`) counts for
/// its peer and for the IP of its peer for `LinkConfig::unread_window`. While a peer has
/// `LinkConfig::max_unread` of them, or its IP as many for each of its links that are up, the
/// requests of the peer to bulk routes are refused with `RateLimited` and do not reach the
/// handler: one that arrives then is refused before it waits for a place, and one that waited is
/// refused when its place comes. A refused request is not counted. So at most `max_unread - 1 +
/// bulk_in_flight` requests of a peer reach the handler and are not read in an `unread_window`.
///
/// A request that had no place when it was counted (its body did not come, or it was dropped
/// before its place) counts only while its peer has fewer than `max_unread`: a peer at its limit
/// adds no more than its requests in service to what its IP has. The peer has room again as its
/// requests leave the window, each `unread_window` after it was counted: it stays refused while it
/// goes on sending requests that are counted, and is served an `unread_window` after it has
/// stopped. Its count outlives its links, and that of its IP the peers that left it. The limit of
/// an IP follows its links that are up, and a count stays for its window: after a link of an IP
/// has ended, its other peers can be refused until the counts of that link have left the window.
///
/// What becomes of the requests is counted in `counts`, and so are the frames received.
pub(crate) async fn start_link_server<S, I, H>(
    established: Established<S, I>,
    peer_ip: IpAddr,
    handler: Arc<H>,
    routes: &'static [&'static Route],
    config: &Config,
    link: watch::Receiver<LinkState>,
    counts: Arc<LinkCounts>,
) -> Result<Server, StartError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    I: Identity,
    H: Handler<I>,
{
    start(established, peer_ip, handler, routes, config, Some(link), counts).await
}

/// As `start_link_server`, for a connection without a link: every request reaches `handler`.
#[cfg(test)]
pub(crate) async fn start_server<S, I, H>(
    established: Established<S, I>,
    peer_ip: IpAddr,
    handler: Arc<H>,
    routes: &'static [&'static Route],
    config: &Config,
) -> Result<Server, StartError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    I: Identity,
    H: Handler<I>,
{
    start(established, peer_ip, handler, routes, config, None, Arc::default()).await
}

async fn start<S, I, H>(
    established: Established<S, I>,
    peer_ip: IpAddr,
    handler: Arc<H>,
    routes: &'static [&'static Route],
    config: &Config,
    link: Option<watch::Receiver<LinkState>>,
    counts: Arc<LinkCounts>,
) -> Result<Server, StartError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    I: Identity,
    H: Handler<I>,
{
    let peer = Peer {
        address: established.peer_address.clone(),
        listener_addr: SocketAddr::new(peer_ip, established.peer_listener_port),
    };
    config.check()?;
    let largest_body = routes.iter().map(|route| route.max_request_bytes).max().unwrap_or(0);
    let max_discarded_bytes = largest_body.max(MIN_DISCARDED_BYTES);
    let bulk = match &counts.listener {
        Some((listener, key)) => Bulk::OfPeer(listener.connect(*key)),
        None => Bulk::Own(Arc::new(Semaphore::new(config.bulk_in_flight as usize))),
    };
    let frames = counts.frames_serving.clone();
    let served = Arc::new(Served { handler, link, peer, routes, max_discarded_bytes, bulk, counts });
    start_serving(established, routes, config, frames, move |request| serve(served.clone(), request)).await
}

/// Why a request does not reach the handler.
enum NotServed {
    Refused(Refusal),
    /// It gets no response: its link has ended.
    GivenUp,
}

/// A request without a response yet. One to a bulk route that is dropped as such counts as not
/// read: its body stalled, its stream was reset or its connection ended, or its link ended.
struct Unanswered<'a> {
    counts: Option<&'a LinkCounts>,
    /// What it is counted for if it is dropped.
    why: NotRead,
    /// Its place among the requests in service, once it has one. This copy is dropped after the
    /// count: the place of a request that is counted is not given again before.
    place: Option<Place>,
}

impl<'a> Unanswered<'a> {
    fn of(counts: &'a LinkCounts, route: &Route) -> Self {
        Self { counts: (route.class == Class::Bulk).then_some(counts), why: NotRead::Dropped, place: None }
    }

    /// The response is decided: a refusal, or a reply, which counts its own end.
    fn answered(&mut self) {
        self.counts = None;
        self.place = None;
    }
}

impl Drop for Unanswered<'_> {
    fn drop(&mut self) {
        if let Some(counts) = self.counts {
            counts.not_read(self.why, self.place.is_some());
        }
    }
}

async fn serve<I: Identity, H: Handler<I>>(
    served: Arc<Served<I, H>>,
    request: Request<Incoming>,
) -> Result<Response<ReplyBody>, GivenUp> {
    served.link_up().await?;
    let route = served.routes.iter().copied().find(|route| is_post_to(&request, route.path));
    let mut incoming = request.into_body();
    let counts = &served.counts;
    // A refusal is counted when it is decided: the requester may reset the stream before it is
    // sent.
    let Some(route) = route else {
        count(&counts.refused_unknown_route);
        discard(&mut incoming, served.max_discarded_bytes, UNROUTED_PROGRESS).await;
        return Ok(refuse(Refusal::UnknownRoute));
    };
    let mut unanswered = Unanswered::of(&served.counts, route);
    let body = match read_body(&mut incoming, route.max_request_bytes, route.progress).await {
        Ok(body) => body,
        Err(Unread::TooLarge) => {
            unanswered.answered();
            count(&counts.refused_too_large);
            discard(&mut incoming, served.max_discarded_bytes, route.progress).await;
            return Ok(refuse(Refusal::TooLarge));
        }
        Err(Unread::Stalled) => {
            unanswered.why = NotRead::BodyStalled;
            count(&counts.given_up_unread);
            return Err(GivenUp);
        }
    };
    // hyper looks for a reset of the stream only when this future is pending. It drops the future
    // here if the requester has cancelled the request by now.
    yield_now().await;
    let place = match served.admit(route, &mut unanswered).await {
        Ok(place) => place,
        Err(NotServed::Refused(refusal)) => return Ok(refuse(refusal)),
        Err(NotServed::GivenUp) => return Err(GivenUp),
    };
    let Reply(reply, on_taken) = served.handler.handle(&served.peer, route, body, place.clone()).await;
    unanswered.answered();
    Ok(match reply {
        Err(refusal) => {
            count(counts.handler_refused(refusal));
            refuse(refusal)
        }
        Ok(Source::Items(items)) if items.as_slice().is_empty() => Response::new(ReplyBody::default()),
        Ok(source) => Response::new(ReplyBody::of_reply(source, route, place, counts.clone(), on_taken)),
    })
}

fn refuse(refusal: Refusal) -> Response<ReplyBody> {
    let status = StatusCode::from_u16(refusal.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    response(status, ReplyBody::default())
}

/// Why a request body was not read to its end.
#[derive(Debug, PartialEq, Eq)]
enum Unread {
    /// It is above the route's limit.
    TooLarge,
    /// No more of it arrived for `progress`, or the stream failed or was reset.
    Stalled,
}

/// Reads a request body of at most `max_bytes`, waiting at most `progress` for each part of it.
/// A body that came as one chunk is not copied; the chunks of any other are copied into one buffer
/// as they come, so that a body of many small chunks is not held as many chunks. The buffer is as
/// large as the body says it is, or else no larger than `max_bytes`.
async fn read_body<B: Body<Data = Bytes> + Unpin>(
    body: &mut B,
    max_bytes: u64,
    progress: Duration,
) -> Result<Bytes, Unread> {
    let (first, joined) = read_chunks(body, max_bytes, progress).await?;
    Ok(first.unwrap_or_else(|| joined.into()))
}

/// What `read_body` returns: the only chunk of the body, or else the buffer with its chunks.
async fn read_chunks<B: Body<Data = Bytes> + Unpin>(
    body: &mut B,
    max_bytes: u64,
    progress: Duration,
) -> Result<(Option<Bytes>, Vec<u8>), Unread> {
    let stated = body.size_hint();
    // A stated length above the limit is refused with none of the body read.
    if stated.lower() > max_bytes {
        return Err(Unread::TooLarge);
    }
    let stated = stated.exact().and_then(|length| usize::try_from(length).ok());
    let limit = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    let mut allowed = max_bytes;
    // The first chunk, until a second one comes.
    let mut first: Option<Bytes> = None;
    let mut joined = Vec::new();
    loop {
        match timeout(progress, body.frame()).await {
            Ok(Some(Ok(frame))) => {
                let Ok(chunk) = frame.into_data() else { continue };
                allowed = allowed.checked_sub(chunk.len() as u64).ok_or(Unread::TooLarge)?;
                if chunk.is_empty() {
                    continue;
                }
                match first.take() {
                    None if joined.is_empty() => first = Some(chunk),
                    held => {
                        let held = held.unwrap_or_default();
                        make_room(&mut joined, held.len() + chunk.len(), stated, limit);
                        joined.extend_from_slice(&held);
                        joined.extend_from_slice(&chunk);
                    }
                }
            }
            // hyper ends the body without an error when the peer resets the stream with NO_ERROR.
            Ok(None) if body.is_end_stream() => break,
            Ok(Some(Err(_))) | Ok(None) | Err(_) => return Err(Unread::Stalled),
        }
    }
    Ok((first, joined))
}

/// Makes room in `joined` for `more` bytes of a body that is at most `limit` bytes long: for the
/// whole body if `stated` is its length, and otherwise by doubling, to at most `limit`.
fn make_room(joined: &mut Vec<u8>, more: usize, stated: Option<usize>, limit: usize) {
    let (length, capacity) = (joined.len(), joined.capacity());
    let needed = length + more;
    if capacity < needed {
        // A body longer than it stated grows like one that stated nothing.
        let stated = stated.filter(|stated| *stated >= needed);
        let capacity = stated.unwrap_or_else(|| needed.max(2 * capacity).min(limit));
        joined.reserve_exact(capacity - length);
    }
}

/// Reads the rest of the body of a request that is refused, and keeps none of it. h2 resets a
/// stream by itself when a part of the request body arrives after the answer, and it ends the
/// connection when it has made too many such resets. Returns without the end of the body after
/// `max_bytes` more of it, or when nothing of it has arrived for `progress`.
async fn discard<B: Body<Data = Bytes> + Unpin>(body: &mut B, max_bytes: u64, progress: Duration) {
    let mut allowed = max_bytes;
    while !body.is_end_stream() {
        let Ok(Some(Ok(frame))) = timeout(progress, body.frame()).await else { return };
        let length = frame.data_ref().map_or(0, |chunk| chunk.len() as u64);
        let Some(left) = allowed.checked_sub(length) else { return };
        allowed = left;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        items::{ChunkedBody, ITEM_LENGTH_BYTES},
        test_helpers::{
            FakeIdentity,
            HandBody,
            LINK_BULK_WORK,
            WAIT,
            at_each_line_of,
            frames,
            logged,
            soon,
            tracked,
            until,
        },
    };

    use hyper::body::SizeHint;
    use std::{convert::Infallible, net::Ipv4Addr, pin::pin};
    use tokio::sync::watch;

    /// A streamed reply and its body. An item may have any length.
    fn streamed(progress: Duration) -> (ItemSender, ReplyBody) {
        streamed_with(progress, Place::none())
    }

    /// As `streamed`, for a reply that holds `place`.
    fn streamed_with(progress: Duration, place: Place) -> (ItemSender, ReplyBody) {
        let (sender, reply) = Reply::stream(place.clone());
        (sender, ReplyBody::pumped(reply.0.unwrap(), progress, u64::MAX, place, Arc::default(), false))
    }

    #[tokio::test]
    async fn reply_chunks_are_at_most_64_kib() {
        let item: Bytes = (0..200 * 1024).map(|i| i as u8).collect();
        let items = vec![item.clone(), Bytes::new(), Bytes::from_static(b"ab")];
        let items = Source::Items(items.into_iter());
        let mut body = ReplyBody::pumped(items, WAIT, u64::MAX, Place::none(), Arc::default(), false);
        let (bytes, largest) = frames(&mut body).await;

        let expected =
            [&(200u64 * 1024).to_le_bytes()[..], &item, &0u64.to_le_bytes(), &2u64.to_le_bytes(), b"ab"].concat();
        assert_eq!(bytes, expected);
        assert_eq!(largest, BODY_CHUNK_BYTES);
        assert_eq!(expected.len(), 200 * 1024 + 2 + 3 * ITEM_LENGTH_BYTES);
    }

    #[tokio::test]
    async fn only_the_last_chunk_is_short() {
        let sizes = [3, 300, 70_000, 3, 3, 70_000, 300, 0, BODY_CHUNK_BYTES - ITEM_LENGTH_BYTES, 300, 3];
        let items: Vec<Bytes> = sizes.iter().enumerate().map(|(index, size)| vec![index as u8; *size].into()).collect();
        let framed = items.iter().flat_map(|item| [&item_prefix(item.len())[..], item].concat()).collect::<Vec<_>>();

        // Items that are all ready, and items that come one at a time while the body is read.
        for one_at_a_time in [false, true] {
            let mut body = if one_at_a_time {
                let (sender, body) = streamed(WAIT);
                let items = items.clone();
                tokio::spawn(async move {
                    for item in items {
                        sender.send(item).await.unwrap();
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                });
                body
            } else {
                ReplyBody::pumped(
                    Source::Items(items.clone().into_iter()),
                    WAIT,
                    u64::MAX,
                    Place::none(),
                    Arc::default(),
                    false,
                )
            };

            let mut chunks = Vec::new();
            while let Some(frame) = soon(body.frame()).await {
                chunks.push(frame.unwrap().into_data().unwrap());
            }
            let sizes: Vec<usize> = chunks.iter().map(Bytes::len).collect();
            let (last, others) = sizes.split_last().unwrap();
            assert!(others.iter().all(|size| (MIN_CHUNK_BYTES..=BODY_CHUNK_BYTES).contains(size)), "{sizes:?}");
            assert!((1..=BODY_CHUNK_BYTES).contains(last), "{sizes:?}");
            assert!(chunks.concat() == framed);
            // The items that are all ready fill every chunk but the last.
            assert!(one_at_a_time || others.iter().all(|size| *size == BODY_CHUNK_BYTES), "{sizes:?}");
        }
    }

    #[tokio::test]
    async fn a_pump_that_dies_cuts_the_reply() {
        let (sender, mut body) = streamed(WAIT);
        let item = Bytes::from(vec![7; 300]);
        sender.send(item.clone()).await.unwrap();
        let chunk = soon(body.frame()).await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(chunk, [&item_prefix(300)[..], &item].concat());

        // The pump ends without having seen the end of the items.
        body.0.as_ref().unwrap().pump.abort();
        assert!(matches!(soon(body.frame()).await, Some(Err(ReplyCut))));
    }

    #[tokio::test]
    async fn an_unpolled_body_is_cut_after_progress() {
        let progress = Duration::from_millis(300);
        let (sender, mut body) = streamed(progress);

        // With nothing to send, no time is counted.
        tokio::time::sleep(2 * progress).await;
        let started = std::time::Instant::now();
        // The pump takes the first item and the channel the second; the third waits.
        let item = Bytes::from(vec![7; 3 * BODY_CHUNK_BYTES]);
        let mut sent = 0;
        while soon(sender.send(item.clone())).await.is_ok() {
            sent += 1;
        }
        assert_eq!(sent, 2);
        assert!(started.elapsed() >= progress * 4 / 5);

        // The body fails at its next poll, with the chunk it held dropped.
        assert!(matches!(soon(body.frame()).await, Some(Err(ReplyCut))));
    }

    #[tokio::test]
    async fn dropping_the_body_ends_the_producer() {
        let (sender, body) = streamed(WAIT);
        sender.send(Bytes::from_static(b"ab")).await.unwrap();
        drop(body);
        let ended = soon(async {
            loop {
                if sender.send(Bytes::from_static(b"ab")).await.is_err() {
                    break;
                }
            }
        });
        ended.await;
    }

    /// What an `on_taken` was called with.
    type Taken = Arc<Mutex<Vec<usize>>>;

    /// The body of `reply` to a request to `route`, and what its `on_taken` is called with.
    fn body_and_taken(reply: Reply, route: &Route) -> (ReplyBody, Taken) {
        let taken = Arc::new(Mutex::new(Vec::new()));
        let told = taken.clone();
        let Reply(source, on_taken) = reply.on_taken(move |bytes| told.lock().push(bytes));
        (ReplyBody::of_reply(source.unwrap(), route, Place::none(), Arc::default(), on_taken), taken)
    }

    #[tokio::test]
    async fn a_reply_tells_the_bytes_of_each_chunk_that_is_taken() {
        // Items that are all ready, items that come one at a time, and items that fill two chunks
        // to their last byte: such a reply ends after its last chunk, not with it.
        let items = vec![Bytes::from(vec![7; 1000]); 200];
        let (sender, streamed) = Reply::stream(Place::none());
        let produced = items.clone();
        tokio::spawn(async move {
            for item in produced {
                sender.send(item).await.unwrap();
            }
        });
        let two_chunks = vec![Bytes::from(vec![7; 512 - ITEM_LENGTH_BYTES]); 2 * BODY_CHUNK_BYTES / 512];
        let body_bytes = |items: &[Bytes]| items.iter().map(|item| ITEM_LENGTH_BYTES + item.len()).sum::<usize>();
        let (items_bytes, two_chunks_bytes) = (body_bytes(&items), body_bytes(&two_chunks));
        let replies =
            [(items_bytes, Reply::items(items)), (items_bytes, streamed), (two_chunks_bytes, Reply::items(two_chunks))];
        for (bytes, reply) in replies {
            let (mut body, taken) = body_and_taken(reply, &LINK_BULK_WORK);
            let first = soon(body.frame()).await.unwrap().unwrap().into_data().unwrap().len();
            assert_eq!(*taken.lock(), [first]);
            frames(&mut body).await;
            // A body that is polled after its end tells nothing more.
            assert!(soon(body.frame()).await.is_none() && soon(body.frame()).await.is_none());
            drop(body);
            let taken = taken.lock();
            assert!(taken.iter().sum::<usize>() == bytes && taken.iter().all(|bytes| *bytes > 0), "{:?}", *taken);
        }
    }

    /// A reply that is dropped before its end, as hyper drops the body of a stream that is reset,
    /// has told the chunks that were taken, and tells nothing more.
    #[tokio::test]
    async fn a_reply_that_is_cut_tells_the_chunks_that_were_taken() {
        let (mut body, taken) = body_and_taken(Reply::items(vec![Bytes::from(vec![7; 1000]); 200]), &LINK_BULK_WORK);
        let first = soon(body.frame()).await.unwrap().unwrap().into_data().unwrap().len();
        drop(body);
        assert_eq!(*taken.lock(), [first]);
    }

    /// How many peers and how many IPs the places keep.
    fn kept(serving: &Serving) -> (usize, usize) {
        let places = serving.places.lock();
        (places.peers.len(), places.ips.len())
    }

    /// The limits of a listener whose peers have four places each and `max_bulk_in_service`
    /// together.
    fn limits_with(max_bulk_in_service: u32) -> ServingLimits {
        ServingLimits {
            bulk_in_flight: 4,
            max_bulk_in_service,
            kept_for_first: 0,
            max_unread: 128,
            unread_window: WAIT,
        }
    }

    /// What the window of the peer `key` holds, and that of its IP.
    fn in_windows(serving: &Serving, key: SocketAddr) -> (usize, usize) {
        let places = serving.places.lock();
        let of_peer = places.peers.get(&key).map_or(0, |peer| peer.unread.len());
        (of_peer, places.ips.get(&key.ip()).map_or(0, |ip| ip.unread.len()))
    }

    /// Tests that the places keep nothing of a peer that has left: no connection, no link up and
    /// no place out, in whichever order the three ended.
    #[test]
    fn the_entry_of_a_peer_that_left_is_swept() {
        let limits = limits_with(8);
        let serving = Arc::new(Serving::new(limits));
        let with_places = Sizes { peers_with_places: 1, ips_with_places: 1, ..Sizes::default() };
        for n in 0..1_000u32 {
            // Two peers of each IP.
            let key = SocketAddr::new(Ipv4Addr::from_bits(0x0a00_0000 + n / 2).into(), 4000 + (n % 2) as u16);
            let counts = LinkCounts::of(serving.clone(), key);
            let bulk = serving.connect(key);
            counts.link_up();
            let of_listener = serving.of_all.clone().try_acquire_owned().unwrap();
            let of_peer = bulk.permits.clone().try_acquire_owned().unwrap();
            let place = serving.grant(serving.claim(key), of_peer, of_listener).unwrap();
            assert_eq!((kept(&serving), serving.sizes(), serving.counts().in_service), ((1, 1), with_places, 1));
            match n % 3 {
                0 => {
                    drop(bulk);
                    counts.link_ended();
                    // A place that is out keeps the peer and its IP.
                    assert_eq!((kept(&serving), serving.sizes()), ((1, 1), with_places));
                    drop(place);
                }
                1 => {
                    counts.link_ended();
                    drop(place);
                    assert_eq!(kept(&serving), (1, 0));
                    drop(bulk);
                }
                _ => {
                    drop(place);
                    drop(bulk);
                    assert_eq!(kept(&serving), (0, 1));
                    counts.link_ended();
                }
            }
            assert_eq!((kept(&serving), serving.sizes(), serving.counts().in_service), ((0, 0), Sizes::default(), 0));
        }
    }

    /// Tests the windows of the requests that were not read, of a peer and of its IP: what each
    /// takes, what leaves it and when, and that the limit of the IP follows its links that are up.
    #[test]
    fn the_windows_of_a_peer_and_of_its_ip_hold_at_most_their_limits() {
        let limits = ServingLimits { max_unread: 2, unread_window: Duration::from_secs(60), ..limits_with(8) };
        let serving = Arc::new(Serving::new(limits));
        let key = |port: u16| SocketAddr::from(([10, 0, 0, 1], port));
        let peer = key(4001);
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        // What the windows hold and the limit of the IP, if the window of the peer had room.
        let noted = |key, second, had_place| {
            let noted = serving.note_unread(key, at(second), had_place);
            noted.map(|noted| (noted.of_peer, noted.of_ip, noted.max_of_ip))
        };
        // Three links of the IP are up: it may have six.
        let links: Vec<_> = (4001..4004).map(|port| LinkCounts::of(serving.clone(), key(port))).collect();
        links.iter().for_each(LinkCounts::link_up);
        assert!(!serving.is_over(peer, at(0)));

        // A peer has two. Its entry is kept for them: it has no connection and no place.
        assert_eq!(noted(peer, 0, false), Some((1, 1, 6)));
        assert_eq!(noted(peer, 1, false), Some((2, 2, 6)));
        assert!(serving.is_over(peer, at(1)));
        assert!(!serving.is_over(key(4002), at(1)));
        let unread = Sizes { ips_with_places: 1, unread_peers: 1, unread_ips: 1, ..Sizes::default() };
        assert_eq!((kept(&serving), serving.sizes()), ((1, 1), unread));

        // At its limit, a request that had no place is counted in neither window.
        for second in 2..10 {
            assert_eq!(noted(peer, second, false), None);
            assert_eq!(in_windows(&serving, peer), (2, 2));
        }
        // So the peer has room again when its oldest leaves, whatever it sent meanwhile.
        assert!(serving.is_over(peer, at(59)));
        assert!(!serving.is_over(peer, at(60)));
        assert_eq!(in_windows(&serving, peer), (1, 1));

        // A request that had its place is counted in both, in place of the oldest of a full one.
        assert_eq!(noted(peer, 60, true), Some((2, 2, 6)));
        assert_eq!(noted(peer, 60, true), None);
        assert_eq!(in_windows(&serving, peer), (2, 3));
        // The request of second 1 has left the window of the peer.
        assert!(serving.is_over(peer, at(61)));
        assert!(serving.is_over(peer, at(119)));
        assert!(!serving.is_over(peer, at(120)));
        assert_eq!(in_windows(&serving, peer), (0, 0));

        // The window of the IP is full with what three peers have.
        for port in 4001..4004 {
            for of_peer in 1..=2 {
                let of_ip = 2 * (port as usize - 4001) + of_peer;
                assert_eq!(noted(key(port), 200, false), Some((of_peer, of_ip, 6)));
            }
        }
        // A peer of the IP that has none is refused.
        let fourth = key(4004);
        assert!(serving.is_over(fourth, at(200)));
        // A request of it that had no place is counted for the peer only, and one that had its
        // place for both.
        assert_eq!(noted(fourth, 201, false), Some((1, 6, 6)));
        assert_eq!(in_windows(&serving, fourth), (1, 6));
        assert_eq!(noted(fourth, 201, true), Some((2, 6, 6)));
        assert_eq!(in_windows(&serving, fourth), (2, 6));

        // A link ends: the IP may have four, and its window is as it was.
        links[0].link_ended();
        assert_eq!(noted(key(4005), 201, false), Some((1, 6, 4)));
        // The requests of second 200 have left: the IP has one, and the fourth peer two.
        assert!(!serving.is_over(key(4002), at(260)));
        assert!(serving.is_over(fourth, at(260)));
        assert_eq!(in_windows(&serving, fourth), (2, 1));
        assert!(!serving.is_over(fourth, at(261)));

        // A peer that is forgotten takes nothing from the window of its IP. Every peer is looked
        // at in second 320, so in second 365 only the one that is asked for.
        assert_eq!(noted(key(4006), 300, false), Some((1, 1, 4)));
        assert_eq!(noted(key(4007), 310, false), Some((1, 2, 4)));
        assert!(!serving.is_over(key(4005), at(320)));
        assert!(!serving.is_over(key(4006), at(365)));
        assert_eq!((kept(&serving).0, in_windows(&serving, key(4007))), (1, (1, 1)));

        // A peer and an IP are forgotten when nothing is kept for them.
        links[1..].iter().for_each(LinkCounts::link_ended);
        assert!(!serving.is_over(peer, at(400)));
        assert_eq!((kept(&serving), serving.sizes()), ((0, 0), Sizes::default()));
    }

    /// Tests that the peers and the IPs whose windows have emptied are forgotten without a look
    /// at each: once a window, at a look at any.
    #[test]
    fn the_peers_and_ips_with_an_empty_window_are_swept_once_a_window() {
        let limits = ServingLimits { max_unread: 2, unread_window: Duration::from_secs(60), ..limits_with(8) };
        let serving = Serving::new(limits);
        let key = |n: u8| SocketAddr::from(([10, 0, 0, n], 4001));
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        for n in 0..100 {
            serving.note_unread(key(n), at(1), n % 2 == 0);
        }
        let unread = Sizes { unread_peers: 100, unread_ips: 100, ..Sizes::default() };
        assert_eq!((kept(&serving), serving.sizes()), ((100, 100), unread));
        // The last sweep was at second 1.
        assert!(!serving.is_over(key(200), at(60)));
        assert_eq!((kept(&serving), serving.sizes()), ((100, 100), unread));
        assert!(!serving.is_over(key(200), at(61)));
        assert_eq!((kept(&serving), serving.sizes()), ((0, 0), Sizes::default()));
    }

    /// What the requests of the peer `key` on one connection of a link are served with, and the
    /// state of the link. No request reaches a handler.
    fn served_by_hand(serving: &Arc<Serving>, key: SocketAddr) -> (Served<FakeIdentity, ()>, watch::Sender<LinkState>) {
        let (state, link) = watch::channel(LinkState::Up);
        let counts = Arc::new(LinkCounts::of(serving.clone(), key));
        counts.link_up();
        let served = Served {
            handler: Arc::new(()),
            link: Some(link),
            peer: Peer { address: [1; 32], listener_addr: key },
            routes: &[],
            max_discarded_bytes: 0,
            bulk: Bulk::OfPeer(serving.connect(key)),
            counts,
        };
        (served, state)
    }

    /// A request whose link has ended when its place comes is not served: it gets no response and
    /// counts as not read, for that.
    #[tokio::test]
    async fn a_request_whose_link_ended_before_its_place_came_is_counted() {
        // No other test logs a line of this peer.
        let key = SocketAddr::from(([10, 9, 9, 9], 4009));
        assert!(logged(key).is_empty());
        let limits = limits_with(8);
        let serving = Arc::new(Serving::new(limits));
        let (served, state) = served_by_hand(&serving, key);
        let route = &LINK_BULK_WORK;

        // Four requests have the places of the peer.
        let mut places = Vec::new();
        for _ in 0..4 {
            places.push(admitted(&served).await);
        }
        // A fifth waits for one. The link ends, and then a place is free.
        let mut unanswered = Unanswered::of(&served.counts, route);
        {
            let mut fifth = pin!(served.admit(route, &mut unanswered));
            assert!(timeout(Duration::from_millis(50), &mut fifth).await.is_err());
            state.send_replace(LinkState::Ended);
            places.pop();
            assert!(matches!(soon(fifth).await, Err(NotServed::GivenUp)));
        }
        drop(unanswered);

        let (stats, of_listener) = (served.counts.stats(), serving.counts());
        assert_eq!((stats.served, stats.not_read, stats.refused_serving_limit), (4, 1, 0));
        assert_eq!((of_listener.served, of_listener.not_read, of_listener.in_service), (4, 1, 3));
        let line = "Counted a request of '10.9.9.9:4009' as not read (its link had ended): 1 of at most 128 of \
                    the peer, 1 of at most 128 of 10.9.9.9";
        assert_eq!(logged(key), [line]);
    }

    /// A request that is given up with its place is counted for its peer also when the window of
    /// the peer has filled meanwhile, and one that is given up without a place is not.
    #[tokio::test]
    async fn a_request_given_up_with_its_place_is_counted_in_a_full_window() {
        let limits = ServingLimits { max_unread: 1, ..limits_with(8) };
        let serving = Arc::new(Serving::new(limits));
        let key = SocketAddr::from(([10, 0, 0, 1], 4001));
        let (served, _state) = served_by_hand(&serving, key);
        let route = &LINK_BULK_WORK;
        let oldest = || serving.places.lock().peers[&key].unread.0.front().copied();

        let mut unanswered = Unanswered::of(&served.counts, route);
        let place = served.admit(route, &mut unanswered).await.ok().unwrap();
        // The window of the peer fills while the request is in service.
        let filled_at = Instant::now() - Duration::from_secs(1);
        assert!(serving.note_unread(key, filled_at, false).is_some());
        assert_eq!(oldest(), Some(filled_at));

        // The next request is refused, and one that is dropped before its place takes no time.
        let mut refused = Unanswered::of(&served.counts, route);
        assert!(matches!(served.admit(route, &mut refused).await, Err(NotServed::Refused(Refusal::RateLimited))));
        drop(refused);
        drop(Unanswered::of(&served.counts, route));
        assert_eq!((oldest(), serving.counts().not_read, serving.counts().rate_limited), (Some(filled_at), 1, 1));

        // The request in service is given up: it takes the place of the oldest.
        drop(unanswered);
        assert!(oldest().is_some_and(|oldest| oldest > filled_at));
        assert_eq!((in_windows(&serving, key), serving.counts().not_read), ((1, 1), 2));
        // The copy of the guard was the last but this one.
        assert_eq!(serving.counts().in_service, 1);
        drop(place);
        assert_eq!(serving.counts().in_service, 0);
    }

    /// A request that is given up with its place is counted before its place is free: the request
    /// that gets the place next finds the count. The line of the count is written between the two.
    #[tokio::test]
    async fn a_request_given_up_with_its_place_is_counted_before_its_place_is_free() {
        // No other test logs a line of this peer.
        let key = SocketAddr::from(([10, 9, 9, 8], 4008));
        let limits = limits_with(8);
        let serving = Arc::new(Serving::new(limits));
        let (served, _state) = served_by_hand(&serving, key);
        let route = &LINK_BULK_WORK;
        // As each line of the peer is written: the requests in service, and the places that are
        // free, of the peer and of the listener.
        let at_the_line = Arc::<Mutex<Vec<(u64, (usize, usize))>>>::default();
        at_each_line_of(key, {
            let (serving, at_the_line) = (serving.clone(), at_the_line.clone());
            let (of_peer, of_all) = (permits_of(&served).clone(), serving.of_all.clone());
            move || {
                let free = (of_peer.available_permits(), of_all.available_permits());
                at_the_line.lock().push((serving.counts().in_service, free));
            }
        });

        let mut unanswered = Unanswered::of(&served.counts, route);
        let place = served.admit(route, &mut unanswered).await.ok().unwrap();
        // As `serve()` drops a request: its own copy of the place, then the guard.
        drop(place);
        assert_eq!(serving.counts().in_service, 1);
        drop(unanswered);
        assert_eq!((serving.counts().in_service, serving.counts().not_read), (0, 1));
        assert_eq!(*at_the_line.lock(), [(1, (3, 7))]);
        assert_eq!(free(&served, &serving), (4, 8));
    }

    /// The permits of the peer of `served`.
    fn permits_of(served: &Served<FakeIdentity, ()>) -> &Arc<Semaphore> {
        let Bulk::OfPeer(peer) = &served.bulk else { unreachable!() };
        &peer.permits
    }

    /// The places that are free: of the peer of `served`, and of its listener.
    fn free(served: &Served<FakeIdentity, ()>, serving: &Serving) -> (usize, usize) {
        (permits_of(served).available_permits(), serving.of_all.available_permits())
    }

    /// The peer `n` of a listener: each has an IP of its own.
    fn key_of(n: u8) -> SocketAddr {
        SocketAddr::from(([10, 1, 0, n], 4001))
    }

    /// The place of one more request of `served` to a bulk route, which is admitted.
    async fn admitted(served: &Served<FakeIdentity, ()>) -> Place {
        let mut unanswered = Unanswered::of(&served.counts, &LINK_BULK_WORK);
        let place = served.admit(&LINK_BULK_WORK, &mut unanswered).await.ok().unwrap();
        unanswered.answered();
        place
    }

    /// The peers of a listener have `max_bulk_in_service` places together. A request that finds
    /// none of them in `PLACE_WAIT` is refused with `NoPlace`: it is counted apart from one that
    /// found no place of its peer, and not as not read. The next one is served when a place is
    /// given up, which frees the place of its peer and that of the listener together.
    #[tokio::test]
    async fn the_peers_of_a_listener_have_its_places_together() {
        let serving = Arc::new(Serving::new(limits_with(8)));
        // Nine peers, with one request each.
        let peers: Vec<_> = (1..=9).map(|n| served_by_hand(&serving, key_of(n))).collect();
        let mut places = Vec::new();
        for (served, _) in &peers[..8] {
            places.push(admitted(served).await);
        }
        let (ninth, _) = &peers[8];

        let asked_at = Instant::now();
        let mut refused = Unanswered::of(&ninth.counts, &LINK_BULK_WORK);
        let outcome = ninth.admit(&LINK_BULK_WORK, &mut refused).await;
        assert!(matches!(outcome, Err(NotServed::Refused(Refusal::NoPlace))));
        assert!(asked_at.elapsed() >= PLACE_WAIT);
        drop(refused);
        let counts = serving.counts();
        assert_eq!((counts.refused_for_listener, counts.refused_for_place, counts.not_read), (1, 0, 0));
        assert_eq!((counts.served, counts.in_service), (8, 8));
        assert_eq!(ninth.counts.stats().refused_serving_limit, 1);
        // The request that was refused has given back the place of its peer.
        assert_eq!(free(ninth, &serving), (4, 0));

        // A place is given up while the next request of the ninth peer waits: it is served.
        let mut unanswered = Unanswered::of(&ninth.counts, &LINK_BULK_WORK);
        {
            let mut waiting = pin!(ninth.admit(&LINK_BULK_WORK, &mut unanswered));
            assert!(timeout(Duration::from_millis(50), &mut waiting).await.is_err());
            places.pop();
            places.push(soon(waiting).await.ok().unwrap());
        }
        unanswered.answered();
        assert_eq!((serving.counts().in_service, free(ninth, &serving)), (8, (3, 0)));
        // Never more than eight were in service at once.
        assert_eq!(serving.take_most_in_service().of_all, 8);
        drop(places);
        assert_eq!((serving.counts().in_service, free(ninth, &serving)), (0, (4, 8)));
    }

    /// The limits of a listener with eight places for all peers, of which `kept_for_first` are
    /// kept for the first request in service of a peer.
    fn limits_keeping(kept_for_first: u32) -> ServingLimits {
        ServingLimits { kept_for_first, ..limits_with(8) }
    }

    /// A request of `served` to a bulk route, which is refused for want of a place among those of
    /// all peers, after the wait.
    async fn refused_for_listener(served: &Served<FakeIdentity, ()>) {
        let asked_at = Instant::now();
        let mut refused = Unanswered::of(&served.counts, &LINK_BULK_WORK);
        let outcome = served.admit(&LINK_BULK_WORK, &mut refused).await;
        assert!(matches!(outcome, Err(NotServed::Refused(Refusal::NoPlace))));
        assert!(asked_at.elapsed() >= PLACE_WAIT);
    }

    /// The place of one more request of `served`, which is admitted without a wait for a place.
    async fn admitted_at_once(served: &Served<FakeIdentity, ()>) -> Place {
        timeout(PLACE_WAIT / 4, admitted(served)).await.expect("the place was not free")
    }

    /// The requests of the peer `n` that hold a place of the listener or wait for one, and the
    /// later places that they have.
    fn of_listener(serving: &Serving, n: u8) -> (u32, u32) {
        let places = serving.places.lock();
        places.peers.get(&key_of(n)).map_or((0, 0), |peer| (peer.of_listener, peer.later))
    }

    /// Of the eight places of a listener four are kept for first requests. Two peers that ask
    /// for four each have six in service, a third and a fourth peer are served, and four peers
    /// fill the listener. The refusals are counted for the listener, and never more than eight
    /// are in service.
    #[tokio::test]
    async fn the_requests_of_a_peer_beyond_its_first_have_the_places_that_are_not_kept() {
        let serving = Arc::new(Serving::new(limits_keeping(4)));
        let peers: Vec<_> = (1..=5).map(|n| served_by_hand(&serving, key_of(n))).collect();
        let served = |n: usize| &peers[n - 1].0;
        let mut places = Vec::new();

        // The first peer has four in service: its first, and three of the four later places.
        for _ in 0..4 {
            places.push(admitted_at_once(served(1)).await);
        }
        // The second has its first and the fourth later place: its other two are refused.
        for _ in 0..2 {
            places.push(admitted_at_once(served(2)).await);
        }
        tokio::join!(refused_for_listener(served(2)), refused_for_listener(served(2)));
        let counts = serving.counts();
        assert_eq!((counts.in_service, counts.refused_for_listener, counts.refused_for_place), (6, 2, 0));
        assert_eq!((free(served(2), &serving), serving.of_later.available_permits()), ((2, 2), 0));
        assert_eq!((of_listener(&serving, 1), of_listener(&serving, 2)), ((4, 3), (2, 1)));

        // A third and a fourth peer are served, and the listener is full with four peers.
        for n in 3..=4 {
            places.push(admitted_at_once(served(n)).await);
            refused_for_listener(served(n)).await;
        }
        refused_for_listener(served(5)).await;
        let counts = serving.counts();
        assert_eq!((counts.in_service, counts.refused_for_listener, counts.refused_for_place), (8, 5, 0));
        assert_eq!((counts.served, counts.not_read), (8, 0));
        assert_eq!(serving.take_most_in_service(), MostInService { of_all: 8, of_a_peer: 4 });

        drop(places);
        assert_eq!((serving.counts().in_service, serving.of_all.available_permits()), (0, 8));
        assert_eq!(serving.of_later.available_permits(), 4);
        assert!((1..=5).all(|n| of_listener(&serving, n) == (0, 0)));
    }

    /// A peer alone has `bulk_in_flight` requests in service with three later places, whichever
    /// of its requests ends first: the next one is served at once.
    #[tokio::test]
    async fn a_peer_alone_has_its_places_whichever_of_its_requests_ends() {
        let serving = Arc::new(Serving::new(limits_keeping(5)));
        let (served, _link) = served_by_hand(&serving, key_of(1));
        let mut places = Vec::new();
        for _ in 0..4 {
            places.push(admitted_at_once(&served).await);
        }
        assert_eq!((of_listener(&serving, 1), serving.of_later.available_permits()), ((4, 3), 0));

        // The first of the four ends, then the last, then one between, and so on.
        for ended in [0, 3, 1, 0, 2, 3, 0, 0] {
            drop(places.remove(ended));
            assert_eq!((of_listener(&serving, 1), serving.of_later.available_permits()), ((3, 2), 1));
            places.push(admitted_at_once(&served).await);
            assert_eq!((of_listener(&serving, 1), serving.of_later.available_permits()), ((4, 3), 0));
        }
        assert_eq!(serving.take_most_in_service(), MostInService { of_all: 4, of_a_peer: 4 });
        drop(places);
        assert_eq!((of_listener(&serving, 1), serving.of_later.available_permits()), ((0, 0), 3));
    }

    /// A reply that gave its place of the listener back, as one that is cut does, holds no later
    /// place: another peer has it for its second request, while the place of the peer stays out.
    #[tokio::test]
    async fn a_place_of_the_listener_that_went_back_frees_a_later_place() {
        let serving = Arc::new(Serving::new(limits_keeping(5)));
        let (first, _first_link) = served_by_hand(&serving, key_of(1));
        let (second, _second_link) = served_by_hand(&serving, key_of(2));
        let mut cut = Vec::new();
        for _ in 0..4 {
            cut.push(admitted_at_once(&first).await);
        }
        // The first peer has the three later places: the second request of another is refused.
        let mut places = vec![admitted_at_once(&second).await];
        refused_for_listener(&second).await;

        cut[0].give_back_of_listener();
        cut[0].give_back_of_listener();
        assert_eq!((of_listener(&serving, 1), free(&first, &serving)), ((3, 2), (0, 4)));
        places.push(admitted_at_once(&second).await);
        // With all four cut, the first peer holds no place of the listener and its four own.
        for place in &cut {
            place.give_back_of_listener();
        }
        assert_eq!((of_listener(&serving, 1), free(&first, &serving)), ((0, 0), (0, 6)));
        assert_eq!((serving.counts().in_service, serving.of_later.available_permits()), (2, 2));
        assert_eq!(serving.take_most_in_service(), MostInService { of_all: 5, of_a_peer: 4 });
        drop(cut);
        assert_eq!((free(&first, &serving), serving.counts().in_service), ((4, 6), 2));
    }

    /// A request that took a later place and gets no place among those of all peers gives the
    /// later place back: when it is refused, and when it is dropped while it waits.
    #[tokio::test]
    async fn a_request_without_a_place_of_the_listener_keeps_no_later_place() {
        let serving = Arc::new(Serving::new(ServingLimits { kept_for_first: 1, ..limits_with(2) }));
        let (first, _first_link) = served_by_hand(&serving, key_of(1));
        let (second, _second_link) = served_by_hand(&serving, key_of(2));
        let _in_service = admitted_at_once(&first).await;
        let of_other = admitted_at_once(&second).await;
        assert_eq!((serving.of_all.available_permits(), serving.of_later.available_permits()), (0, 1));

        // A second request of the first peer takes the later place and waits for the other.
        refused_for_listener(&first).await;
        assert_eq!((of_listener(&serving, 1), serving.of_later.available_permits()), ((1, 0), 1));
        {
            let mut unanswered = Unanswered::of(&first.counts, &LINK_BULK_WORK);
            let mut dropped = pin!(first.admit(&LINK_BULK_WORK, &mut unanswered));
            assert!(timeout(Duration::from_millis(50), &mut dropped).await.is_err());
            assert_eq!((of_listener(&serving, 1), serving.of_later.available_permits()), ((2, 1), 0));
        }
        assert_eq!((of_listener(&serving, 1), serving.of_later.available_permits()), ((1, 0), 1));
        assert_eq!(free(&first, &serving), (3, 0));

        // The other place is free: the next request of the first peer has both.
        drop(of_other);
        let _later = admitted_at_once(&first).await;
        assert_eq!((of_listener(&serving, 1), serving.of_later.available_permits()), ((2, 1), 0));
    }

    /// Of two requests of a peer that come at once, one is its first: with every place kept for
    /// first requests, the other is refused.
    #[tokio::test]
    async fn two_requests_of_a_peer_at_once_are_not_both_its_first() {
        let serving = Arc::new(Serving::new(limits_keeping(8)));
        let (served, _link) = served_by_hand(&serving, key_of(1));
        let (_place, ()) = tokio::join!(admitted(&served), refused_for_listener(&served));
        let counts = serving.counts();
        assert_eq!((counts.in_service, counts.refused_for_listener, of_listener(&serving, 1)), (1, 1, (1, 0)));
    }

    /// A request that waits for a place of its peer takes none of the listener's meanwhile.
    #[tokio::test]
    async fn a_request_that_waits_for_a_place_of_its_peer_takes_none_of_the_listener() {
        let serving = Arc::new(Serving::new(limits_with(5)));
        let (first, _first_link) = served_by_hand(&serving, key_of(1));
        let (second, _second_link) = served_by_hand(&serving, key_of(2));
        let mut places = Vec::new();
        for _ in 0..4 {
            places.push(admitted(&first).await);
        }
        // A fifth request of the first peer waits for one of its four places.
        let mut unanswered = Unanswered::of(&first.counts, &LINK_BULK_WORK);
        let mut fifth = pin!(first.admit(&LINK_BULK_WORK, &mut unanswered));
        assert!(timeout(Duration::from_millis(50), &mut fifth).await.is_err());
        // The fifth place of the listener is free, and another peer gets it at once.
        assert_eq!(serving.of_all.available_permits(), 1);
        places.push(timeout(PLACE_WAIT / 4, admitted(&second)).await.expect("the place was not free"));
        assert_eq!(serving.counts().in_service, 5);

        // The request that waited is refused for the places of its peer.
        assert!(matches!(soon(fifth).await, Err(NotServed::Refused(Refusal::NoPlace))));
        let counts = serving.counts();
        assert_eq!((counts.refused_for_place, counts.refused_for_listener, counts.not_read), (1, 0, 0));
    }

    /// A request whose IP has as many in service as it may is refused when it has the place of
    /// its peer: it does not wait for a place of the listener.
    #[tokio::test]
    async fn a_request_whose_ip_has_no_place_does_not_wait_for_the_listener() {
        let serving = Arc::new(Serving::new(limits_with(4)));
        // Two peers of one IP. The first has four requests in service, and its link ends: the IP
        // has one link up and four places out, and the listener has no place free.
        let key = |port: u16| SocketAddr::from(([10, 1, 0, 1], port));
        let (first, _first_link) = served_by_hand(&serving, key(4001));
        let (second, _second_link) = served_by_hand(&serving, key(4002));
        let mut places = Vec::new();
        for _ in 0..4 {
            places.push(admitted(&first).await);
        }
        first.counts.link_ended();

        let asked_at = Instant::now();
        let mut unanswered = Unanswered::of(&second.counts, &LINK_BULK_WORK);
        let outcome = second.admit(&LINK_BULK_WORK, &mut unanswered).await;
        assert!(matches!(outcome, Err(NotServed::Refused(Refusal::NoPlace))));
        assert!(asked_at.elapsed() < PLACE_WAIT / 2);
        let counts = serving.counts();
        assert_eq!((counts.refused_for_place, counts.refused_for_listener, counts.not_read), (1, 0, 0));
        assert_eq!(free(&second, &serving), (4, 0));
    }

    /// A request whose window of requests not read filled while it waited for the place of its
    /// peer is refused when it has that place: it does not wait for a place of the listener.
    #[tokio::test]
    async fn a_request_whose_window_filled_does_not_wait_for_the_listener() {
        let serving = Arc::new(Serving::new(ServingLimits { max_unread: 1, ..limits_with(4) }));
        let key = key_of(1);
        let (served, _link) = served_by_hand(&serving, key);
        let _of_listener = serving.of_all.clone().try_acquire_many_owned(4).unwrap();
        let of_peer = permits_of(&served).clone().try_acquire_many_owned(4).unwrap();

        let asked_at = Instant::now();
        let mut unanswered = Unanswered::of(&served.counts, &LINK_BULK_WORK);
        let mut request = pin!(served.admit(&LINK_BULK_WORK, &mut unanswered));
        assert!(timeout(Duration::from_millis(50), &mut request).await.is_err());
        assert!(serving.note_unread(key, Instant::now(), false).is_some());
        drop(of_peer);
        assert!(matches!(soon(request).await, Err(NotServed::Refused(Refusal::RateLimited))));
        assert!(asked_at.elapsed() < PLACE_WAIT / 2);
        let counts = serving.counts();
        assert_eq!((counts.rate_limited, counts.refused_for_listener, counts.not_read), (1, 0, 0));
        assert_eq!(free(&served, &serving), (4, 0));
    }

    /// A request that has waited for the place of the listener is refused for want of a place of
    /// its IP if the IP may have no more in service by then. Its two places are free.
    #[tokio::test]
    async fn the_room_of_the_ip_is_asked_when_the_place_of_the_listener_comes() {
        let serving = Arc::new(Serving::new(limits_with(5)));
        // Two peers of one IP. The first has four requests in service.
        let key = |port: u16| SocketAddr::from(([10, 1, 0, 1], port));
        let (first, _first_link) = served_by_hand(&serving, key(4001));
        let (second, _second_link) = served_by_hand(&serving, key(4002));
        let mut places = Vec::new();
        for _ in 0..4 {
            places.push(admitted(&first).await);
        }
        let of_listener = serving.of_all.clone().try_acquire_owned().unwrap();

        // The IP has room for four more: the request has the place of its peer, and waits for one
        // of the listener.
        let mut unanswered = Unanswered::of(&second.counts, &LINK_BULK_WORK);
        let mut request = pin!(second.admit(&LINK_BULK_WORK, &mut unanswered));
        assert!(timeout(Duration::from_millis(50), &mut request).await.is_err());
        assert_eq!(free(&second, &serving), (3, 0));
        // A link of the IP ends, so the IP is full, and then a place of the listener is free.
        first.counts.link_ended();
        drop(of_listener);
        assert!(matches!(soon(request).await, Err(NotServed::Refused(Refusal::NoPlace))));

        let counts = serving.counts();
        assert_eq!((counts.refused_for_place, counts.refused_for_listener, counts.not_read), (1, 0, 0));
        assert_eq!((counts.in_service, free(&second, &serving)), (4, (4, 1)));
    }

    /// A request waits `PLACE_WAIT` in all for its two places: the wait for the place of the
    /// listener ends when that time has passed since the request came.
    #[tokio::test]
    async fn a_request_waits_for_its_two_places_under_one_deadline() {
        let serving = Arc::new(Serving::new(limits_with(4)));
        let (served, _link) = served_by_hand(&serving, key_of(1));
        // No place of the listener is free, and none of the peer for half the wait.
        let _of_listener = serving.of_all.clone().try_acquire_many_owned(4).unwrap();
        let of_peer = permits_of(&served).clone().try_acquire_many_owned(4).unwrap();

        let asked_at = Instant::now();
        let mut unanswered = Unanswered::of(&served.counts, &LINK_BULK_WORK);
        let mut request = pin!(served.admit(&LINK_BULK_WORK, &mut unanswered));
        assert!(timeout(PLACE_WAIT / 2, &mut request).await.is_err());
        drop(of_peer);
        assert!(matches!(soon(request).await, Err(NotServed::Refused(Refusal::NoPlace))));
        // A wait of its own for the second place would end after one and a half.
        let waited = asked_at.elapsed();
        assert!(waited >= PLACE_WAIT && waited < PLACE_WAIT * 7 / 5, "{waited:?}");
        let counts = serving.counts();
        assert_eq!((counts.refused_for_listener, counts.refused_for_place, counts.not_read), (1, 0, 0));
        assert_eq!(permits_of(&served).available_permits(), 4);
    }

    /// A request that has waited for the place of the listener is refused with `RateLimited` if
    /// the window of its peer has filled meanwhile. It is not counted as not read, and its two
    /// places are free.
    #[tokio::test]
    async fn the_limit_of_requests_not_read_is_asked_when_the_place_of_the_listener_comes() {
        let serving = Arc::new(Serving::new(ServingLimits { max_unread: 1, ..limits_with(4) }));
        let key = key_of(1);
        let (served, _link) = served_by_hand(&serving, key);
        let of_listener = serving.of_all.clone().try_acquire_many_owned(4).unwrap();

        // The request has the place of its peer, and waits for one of the listener.
        let mut unanswered = Unanswered::of(&served.counts, &LINK_BULK_WORK);
        let mut request = pin!(served.admit(&LINK_BULK_WORK, &mut unanswered));
        assert!(timeout(Duration::from_millis(50), &mut request).await.is_err());
        assert_eq!(free(&served, &serving), (3, 0));
        // The window of the peer fills, and then the places of the listener are free.
        assert!(serving.note_unread(key, Instant::now(), false).is_some());
        drop(of_listener);
        assert!(matches!(soon(request).await, Err(NotServed::Refused(Refusal::RateLimited))));

        let counts = serving.counts();
        assert_eq!((counts.rate_limited, counts.refused_for_listener, counts.refused_for_place), (1, 0, 0));
        assert_eq!((counts.not_read, counts.in_service, in_windows(&serving, key)), (0, 0, (1, 1)));
        assert_eq!(free(&served, &serving), (4, 4));
    }

    /// A request that both rules refuse when its place of the listener comes, a full window of
    /// requests not read and an IP with as many in service as it may, gets the answer of the
    /// window: `RateLimited`.
    #[tokio::test]
    async fn a_request_that_its_window_and_its_ip_refuse_is_rate_limited() {
        let serving = Arc::new(Serving::new(ServingLimits { max_unread: 1, ..limits_with(5) }));
        // Two peers of one IP. The first has four requests in service.
        let key = |port: u16| SocketAddr::from(([10, 1, 0, 1], port));
        let (first, _first_link) = served_by_hand(&serving, key(4001));
        let (second, _second_link) = served_by_hand(&serving, key(4002));
        let mut places = Vec::new();
        for _ in 0..4 {
            places.push(admitted(&first).await);
        }
        let of_listener = serving.of_all.clone().try_acquire_owned().unwrap();

        // The request has the place of its peer, and waits for one of the listener.
        let mut unanswered = Unanswered::of(&second.counts, &LINK_BULK_WORK);
        let mut request = pin!(second.admit(&LINK_BULK_WORK, &mut unanswered));
        assert!(timeout(Duration::from_millis(50), &mut request).await.is_err());
        assert_eq!(free(&second, &serving), (3, 0));
        // A link of the IP ends, so the IP is full, and the window of the peer fills. Then a
        // place of the listener is free.
        first.counts.link_ended();
        assert!(serving.note_unread(key(4002), Instant::now(), false).is_some());
        drop(of_listener);
        assert!(matches!(soon(request).await, Err(NotServed::Refused(Refusal::RateLimited))));

        let counts = serving.counts();
        assert_eq!((counts.rate_limited, counts.refused_for_place, counts.refused_for_listener), (1, 0, 0));
        assert_eq!((counts.in_service, free(&second, &serving)), (4, (4, 1)));
    }

    /// A place holds the counts of its listener until it is given back, and no longer: they are
    /// freed when a request that had a place has ended and its connection is dropped.
    #[tokio::test]
    async fn the_counts_of_a_listener_are_freed_after_a_request_had_a_place() {
        let serving = Arc::new(Serving::new(limits_with(8)));
        let (served, link) = served_by_hand(&serving, key_of(1));
        let place = admitted(&served).await;
        let weak = Arc::downgrade(&serving);
        drop((place, served, link, serving));
        assert_eq!(weak.strong_count(), 0);
    }

    #[tokio::test]
    async fn a_place_is_freed_where_the_reply_and_its_sender_have_ended() {
        let places = Arc::new(Semaphore::new(2));
        let place = || Place::of(places.clone().try_acquire_owned().unwrap(), None);
        let streamed = |progress| streamed_with(progress, place());
        /// Waits until the pump of `body` has ended.
        async fn pump_ended(body: &ReplyBody) {
            let pump = &body.0.as_ref().unwrap().pump;
            until(|| pump.is_finished()).await;
        }

        let held = streamed(WAIT);
        let (sender, body) = streamed(WAIT);
        assert_eq!(places.available_permits(), 0);

        // A body that is dropped leaves the place to the sender, which is told at its next `send`.
        drop(body);
        soon(sender.closed()).await;
        assert!(soon(sender.send(Bytes::new())).await.is_err());
        assert_eq!(places.available_permits(), 0);
        drop(sender);
        assert_eq!(places.available_permits(), 1);

        // A sender that is dropped leaves the place to the body and its pump: the pump waits
        // for its last chunk to be taken, and the place is free when it has ended.
        let (sender, mut body) = streamed(WAIT);
        sender.send(Bytes::from_static(b"ab")).await.unwrap();
        drop(sender);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!body.0.as_ref().unwrap().pump.is_finished());
        assert_eq!(places.available_permits(), 0);
        assert_eq!(frames(&mut body).await.0.len(), ITEM_LENGTH_BYTES + 2);
        until(|| places.available_permits() == 1).await;
        drop(body);
        assert_eq!(places.available_permits(), 1);

        // A reply that is cut keeps the place of its peer for as long as its body is kept, or its
        // sender.
        let (sender, unpolled) = streamed(Duration::from_millis(300));
        let item = Bytes::from(vec![7; 3 * BODY_CHUNK_BYTES]);
        while soon(sender.send(item.clone())).await.is_ok() {}
        pump_ended(&unpolled).await;
        drop(sender);
        assert_eq!(places.available_permits(), 0);
        drop(unpolled);
        assert_eq!(places.available_permits(), 1);

        // A sender whose reply never had a body keeps the place.
        let (sender, reply) = Reply::stream(place());
        drop(reply);
        assert_eq!(places.available_permits(), 0);
        drop(sender);
        assert_eq!(places.available_permits(), 1);

        // The place of a reply whose items are in memory is the body's and its pump's: it is free
        // when the body is dropped and the pump has ended.
        let items = Source::Items(vec![Bytes::from_static(b"ab")].into_iter());
        let body = ReplyBody::pumped(items, WAIT, u64::MAX, place(), Arc::default(), false);
        assert_eq!(places.available_permits(), 0);
        drop(body);
        until(|| places.available_permits() == 1).await;

        drop(held);
        until(|| places.available_permits() == 2).await;
    }

    /// A reply that is cut for want of progress gives its place among those of all peers of the
    /// listener back at the cut. The place of its peer stays while its body is kept, or its
    /// sender. The cut is counted before the place is free.
    #[tokio::test]
    async fn a_reply_that_is_cut_for_no_progress_gives_back_the_place_of_the_listener() {
        // No other test logs a line of this peer.
        let key = SocketAddr::from(([10, 9, 9, 7], 4007));
        let serving = Arc::new(Serving::new(limits_with(8)));
        let (served, _link) = served_by_hand(&serving, key);
        // As each line of the peer is written: the places that are free, of the peer and of the
        // listener.
        let at_the_line = Arc::<Mutex<Vec<(usize, usize)>>>::default();
        at_each_line_of(key, {
            let at_the_line = at_the_line.clone();
            let (of_peer, of_all) = (permits_of(&served).clone(), serving.of_all.clone());
            move || at_the_line.lock().push((of_peer.available_permits(), of_all.available_permits()))
        });

        let place = admitted(&served).await;
        let (sender, reply) = Reply::stream(place.clone());
        let (progress, counts) = (Duration::from_millis(300), served.counts.clone());
        let unpolled = ReplyBody::pumped(reply.0.unwrap(), progress, u64::MAX, place, counts, true);
        assert_eq!((free(&served, &serving), serving.counts().in_service), ((3, 7), 1));

        // The pump takes the first item and the channel the second; the third waits for the cut.
        let item = Bytes::from(vec![7; 3 * BODY_CHUNK_BYTES]);
        while soon(sender.send(item.clone())).await.is_ok() {}
        until(|| unpolled.0.as_ref().unwrap().pump.is_finished()).await;
        let stats = served.counts.stats();
        assert_eq!((stats.replies_cut_no_progress, stats.not_read), (1, 1));
        assert_eq!(*at_the_line.lock(), [(3, 7)]);
        // The place of the listener is back. The sender and the body have that of the peer.
        assert_eq!((free(&served, &serving), serving.counts().in_service), ((3, 8), 0));
        drop(sender);
        assert_eq!((free(&served, &serving), serving.counts().in_service), ((3, 8), 0));
        drop(unpolled);
        assert_eq!((free(&served, &serving), serving.counts().in_service), ((4, 8), 0));
        assert_eq!(serving.take_most_in_service(), MostInService { of_all: 1, of_a_peer: 1 });
    }

    /// The last chunk of a reply is under `progress` as every other chunk. A reply of two chunks
    /// whose first chunk was taken and whose second is not is cut: it is counted, its place among
    /// those of all peers of the listener is free, and the body fails at its next poll.
    #[tokio::test]
    async fn a_reply_whose_last_chunk_is_not_taken_is_cut() {
        let serving = Arc::new(Serving::new(limits_with(8)));
        let (served, _link) = served_by_hand(&serving, key_of(1));
        let (progress, counts) = (Duration::from_millis(300), served.counts.clone());

        // The two chunks of one item, which is in memory, and those of two items of a sender, with
        // the second chunk full and not: in each the pump has handed the last bytes over when
        // the first chunk has been taken.
        let full = BODY_CHUNK_BYTES - ITEM_LENGTH_BYTES;
        for (cuts, (streamed, sizes)) in
            [(false, &[full + 1000][..]), (true, &[full, 1000]), (true, &[full, full])].into_iter().enumerate()
        {
            let place = admitted(&served).await;
            let items: Vec<_> = sizes.iter().map(|size| Bytes::from(vec![7; *size])).collect();
            let source = if streamed {
                let (sender, reply) = Reply::stream(place.clone());
                tokio::spawn(async move {
                    for item in items {
                        sender.send(item).await.unwrap();
                    }
                });
                reply.0.unwrap()
            } else {
                Source::Items(items.into_iter())
            };
            let mut body = ReplyBody::pumped(source, progress, u64::MAX, place, counts.clone(), true);
            let first = soon(body.frame()).await.unwrap().unwrap().into_data().unwrap();
            assert_eq!(first.len(), BODY_CHUNK_BYTES);
            let taken_at = Instant::now();
            assert_eq!((free(&served, &serving), serving.counts().in_service), ((3, 7), 1));

            until(|| serving.of_all.available_permits() == 8).await;
            assert!(taken_at.elapsed() >= progress * 4 / 5);
            let stats = served.counts.stats();
            assert_eq!((stats.replies_cut_no_progress, stats.not_read), (cuts as u64 + 1, cuts as u64 + 1));
            assert_eq!((free(&served, &serving), serving.counts().in_service), ((3, 8), 0));
            assert!(matches!(soon(body.frame()).await, Some(Err(ReplyCut))));
            drop(body);
            assert_eq!(free(&served, &serving), (4, 8));
            // The cut is counted once: the drop of the body adds nothing.
            let stats = served.counts.stats();
            assert_eq!((stats.replies_cut_no_progress, stats.replies_cut_by_reset), (cuts as u64 + 1, 0));
        }
    }

    /// A reply of two chunks whose second chunk went out before the reply was known to have
    /// ended: one item that fills them to the byte, and the item of a sender that ends when both
    /// are taken. The body takes the two chunks, the last without the mark of the end.
    async fn two_chunks_taken(
        streamed: bool,
        place: Place,
        counts: Arc<LinkCounts>,
        progress: Duration,
    ) -> (ReplyBody, tokio::sync::oneshot::Sender<()>) {
        let full = BODY_CHUNK_BYTES - ITEM_LENGTH_BYTES;
        let (end, ended) = tokio::sync::oneshot::channel::<()>();
        let (source, second) = if streamed {
            let (sender, reply) = Reply::stream(place.clone());
            tokio::spawn(async move {
                sender.send(Bytes::from(vec![7; full + 1000])).await.unwrap();
                let _ = ended.await;
            });
            (reply.0.unwrap(), 1000)
        } else {
            (Source::Items(vec![Bytes::from(vec![7; full + BODY_CHUNK_BYTES])].into_iter()), BODY_CHUNK_BYTES)
        };
        let mut body = ReplyBody::pumped(source, progress, u64::MAX, place, counts, true);
        for bytes in [BODY_CHUNK_BYTES, second] {
            assert_eq!(soon(body.frame()).await.unwrap().unwrap().into_data().unwrap().len(), bytes);
            assert!(!body.is_end_stream());
        }
        (body, end)
    }

    /// The end of a reply is under `progress` as every chunk, also where the last bytes went out
    /// before the reply was known to have ended. A body that has taken all the bytes of such a
    /// reply and is not polled again is cut: it is counted, its place among those of all peers of
    /// the listener is free, and the body fails at its next poll.
    #[tokio::test]
    async fn a_reply_whose_end_is_not_taken_is_cut() {
        let serving = Arc::new(Serving::new(limits_with(8)));
        let (served, _link) = served_by_hand(&serving, key_of(1));
        let (progress, counts) = (Duration::from_millis(300), served.counts.clone());

        let mut seen = Vec::new();
        for streamed in [false, true] {
            let (mut body, end) = two_chunks_taken(streamed, admitted(&served).await, counts.clone(), progress).await;
            assert_eq!((free(&served, &serving), serving.counts().in_service), ((3, 7), 1));
            drop(end);

            // Well after the `progress` of the reply.
            tokio::time::sleep(3 * progress).await;
            let stats = served.counts.stats();
            let after_the_wait = (stats.replies_cut_no_progress, stats.not_read, free(&served, &serving));
            let failed = matches!(soon(body.frame()).await, Some(Err(ReplyCut)));
            drop(body);
            // The cut is counted once: the drop of the body adds nothing.
            seen.push((after_the_wait, serving.counts().in_service, failed, free(&served, &serving), cuts(&served)));
        }
        let cut = |n: u64| ((n, n, (3, 8)), 0, true, (4, 8), (n, 0, 0, n));
        assert_eq!(seen, [cut(1), cut(2)]);
    }

    /// A reply is counted as cut or it ends whole, never both. A body that finds the end of its
    /// reply after the cut was counted fails, and a cut after the body gave the end of its reply
    /// is not counted.
    #[tokio::test]
    async fn a_reply_is_not_both_cut_and_whole() {
        // The body of a reply whose pump has handed the end over, and what the pump holds.
        let by_hand = || {
            let (body, chunks) = mpsc::channel(1);
            let pumping = Arc::new(Pumping { is_bulk: true, ..Pumping::default() });
            body.try_send((Bytes::from_static(b"end"), true)).unwrap();
            let pump = tokio::spawn(async {});
            let pumped =
                Pumped { chunks, pumping: pumping.clone(), whole: false, on_taken: None, pump, _place: Place::none() };
            (ReplyBody(Some(pumped)), body, pumping)
        };
        let cuts =
            |pumping: &Pumping| (pumping.counts.stats().replies_cut_no_progress, pumping.counts.stats().not_read);

        // The pump counts the cut, and the body is polled before the pump drops the chunks.
        let (mut body, chunks, pumping) = by_hand();
        pumping.cut(|counts| &counts.cut_no_progress, Some(NotRead::ReplyStalled));
        assert!(matches!(soon(body.frame()).await, Some(Err(ReplyCut))));
        drop((body, chunks));
        assert_eq!(cuts(&pumping), (1, 1));

        // The body gives the end of the reply, and the pump's wait runs out after that.
        let (mut body, chunks, pumping) = by_hand();
        assert_eq!(soon(body.frame()).await.unwrap().unwrap().into_data().unwrap(), "end");
        assert!(body.is_end_stream());
        pumping.cut(|counts| &counts.cut_no_progress, Some(NotRead::ReplyStalled));
        drop((body, chunks));
        assert_eq!((cuts(&pumping), pumping.counts.stats().replies_cut_by_reset), ((0, 0), 0));
    }

    /// A body that is polled gets the end of such a reply after its last bytes. The reply is not
    /// cut, and its place is free when its end has been taken.
    #[tokio::test]
    async fn a_reply_whose_end_is_taken_after_its_last_bytes_is_whole() {
        let serving = Arc::new(Serving::new(limits_with(8)));
        let (served, _link) = served_by_hand(&serving, key_of(1));
        let (progress, counts) = (Duration::from_millis(300), served.counts.clone());

        for streamed in [false, true] {
            let (mut body, end) = two_chunks_taken(streamed, admitted(&served).await, counts.clone(), progress).await;
            drop(end);
            assert!(soon(body.frame()).await.is_none() && body.is_end_stream());
            until(|| free(&served, &serving) == (4, 8)).await;
            tokio::time::sleep(2 * progress).await;
            drop(body);
            assert_eq!((cuts(&served), serving.counts().in_service), ((0, 0, 0, 0), 0));
        }
    }

    /// The `progress` of the replies that have a pace: no reader of them waits that long.
    const PACED_PROGRESS: Duration = Duration::from_millis(600);

    /// The body of a reply of `source` to a request of `served` to a bulk route with `pace`, which
    /// has its place.
    async fn paced(served: &Served<FakeIdentity, ()>, source: Source, pace: Pace) -> ReplyBody {
        let (place, counts) = (admitted(served).await, served.counts.clone());
        ReplyBody::paced(source, PACED_PROGRESS, Some(pace), u64::MAX, place, counts, true)
    }

    /// Takes the chunks of `body`, one each `every`, to the end of the reply or to its cut. Returns
    /// the bytes taken, and whether the reply was whole.
    async fn taken_each(body: &mut ReplyBody, every: Duration) -> (usize, bool) {
        let mut bytes = 0;
        loop {
            match soon(body.frame()).await {
                Some(Ok(frame)) => bytes += frame.into_data().unwrap().len(),
                Some(Err(ReplyCut)) => return (bytes, false),
                None => return (bytes, true),
            }
            tokio::time::sleep(every).await;
        }
    }

    /// The cuts that `served` has counted: for want of progress, below the pace, and by a reset;
    /// and its requests not read.
    fn cuts(served: &Served<FakeIdentity, ()>) -> (u64, u64, u64, u64) {
        let stats = served.counts.stats();
        (stats.replies_cut_no_progress, stats.replies_cut_below_pace, stats.replies_cut_by_reset, stats.not_read)
    }

    /// A reply whose reader takes a chunk well within each `progress`, and neither the end of an
    /// item nor `step_bytes` within the `wait` of the pace, is cut after that wait. The cut is
    /// counted once, as below the pace, and the place of the listener is free.
    #[tokio::test]
    async fn a_reply_that_is_taken_below_the_pace_of_its_route_is_cut() {
        let serving = Arc::new(Serving::new(limits_with(8)));
        let (served, _link) = served_by_hand(&serving, key_of(1));
        let pace = Pace { wait: Duration::from_millis(1200), step_bytes: 16 * BODY_CHUNK_BYTES as u64 };

        // One item of 4 MiB, of which the reader takes 64 KiB each 150 ms: 8 chunks in a wait.
        let item = Source::Items(vec![Bytes::from(vec![7; 64 * BODY_CHUNK_BYTES])].into_iter());
        let mut body = paced(&served, item, pace).await;
        let started = Instant::now();
        let (bytes, whole) = taken_each(&mut body, Duration::from_millis(150)).await;
        let waited = started.elapsed();
        assert!(!whole && bytes < 16 * BODY_CHUNK_BYTES, "{bytes}");
        assert!((pace.wait * 4 / 5..pace.wait * 5 / 2).contains(&waited), "{waited:?}");
        assert_eq!(cuts(&served), (0, 1, 0, 1));
        assert_eq!((free(&served, &serving), serving.counts().in_service), ((3, 8), 0));
        drop(body);
        assert_eq!((cuts(&served), free(&served, &serving)), ((0, 1, 0, 1), (4, 8)));
    }

    /// A reply of which `step_bytes` are taken within each `wait` is not cut, over several waits.
    /// The same reader is cut on a route with a larger step.
    #[tokio::test]
    async fn a_reply_that_is_taken_at_the_pace_of_its_route_is_not_cut() {
        let serving = Arc::new(Serving::new(limits_with(8)));
        let (served, _link) = served_by_hand(&serving, key_of(1));
        let wait = Duration::from_millis(900);

        // One item of 2 MiB, of which the reader takes 64 KiB each 100 ms: 4 chunks in 400 ms.
        let size = 32 * BODY_CHUNK_BYTES - ITEM_LENGTH_BYTES;
        for (step_chunks, is_whole) in [(4, true), (16, false)] {
            let pace = Pace { wait, step_bytes: step_chunks * BODY_CHUNK_BYTES as u64 };
            let item = Source::Items(vec![Bytes::from(vec![7; size])].into_iter());
            let mut body = paced(&served, item, pace).await;
            let started = Instant::now();
            let (bytes, whole) = taken_each(&mut body, Duration::from_millis(100)).await;
            assert_eq!(whole, is_whole, "{step_chunks}");
            if whole {
                assert!(started.elapsed() >= 3 * wait);
                assert_eq!((bytes, cuts(&served)), (32 * BODY_CHUNK_BYTES, (0, 0, 0, 0)));
            }
        }
        assert_eq!(cuts(&served), (0, 1, 0, 1));
    }

    /// The end of an item that is taken is a step of the pace: a reply of items that end within
    /// each `wait` is not cut, at fewer bytes than `step_bytes` in a `wait`. The same bytes as one
    /// item are cut.
    #[tokio::test]
    async fn a_reply_whose_items_end_within_the_wait_of_its_pace_is_not_cut() {
        let serving = Arc::new(Serving::new(limits_with(8)));
        let (served, _link) = served_by_hand(&serving, key_of(1));
        let pace = Pace { wait: Duration::from_millis(900), step_bytes: 16 * BODY_CHUNK_BYTES as u64 };

        // 16 chunks, of which the reader takes one each 200 ms: as 8 items of two chunks, an item
        // ends each 400 ms.
        for (items, is_whole) in [(8, true), (1, false)] {
            let size = 16 * BODY_CHUNK_BYTES / items - ITEM_LENGTH_BYTES;
            let items = Source::Items(vec![Bytes::from(vec![7; size]); items].into_iter());
            let mut body = paced(&served, items, pace).await;
            let started = Instant::now();
            let (bytes, whole) = taken_each(&mut body, Duration::from_millis(200)).await;
            assert_eq!(whole, is_whole, "{bytes}");
            if whole {
                assert!(started.elapsed() >= 3 * pace.wait);
                assert_eq!((bytes, cuts(&served)), (16 * BODY_CHUNK_BYTES, (0, 0, 0, 0)));
            }
        }
        assert_eq!(cuts(&served), (0, 1, 0, 1));
    }

    /// The time in which a reply waits for the next item of its producer is not in the `wait` of
    /// the pace: a producer that takes longer than that for each item does not cut the reply.
    #[tokio::test]
    async fn the_wait_for_the_next_item_is_not_in_the_pace_of_a_reply() {
        let serving = Arc::new(Serving::new(limits_with(8)));
        let (served, _link) = served_by_hand(&serving, key_of(1));
        let pace = Pace { wait: Duration::from_millis(600), step_bytes: 64 * BODY_CHUNK_BYTES as u64 };

        // Two items of 6 chunks, each after 800 ms. The reader takes a chunk each 40 ms.
        let (sender, reply) = Reply::stream(Place::none());
        tokio::spawn(async move {
            for _ in 0..2 {
                tokio::time::sleep(Duration::from_millis(800)).await;
                sender.send(Bytes::from(vec![7; 6 * BODY_CHUNK_BYTES - ITEM_LENGTH_BYTES])).await.unwrap();
            }
        });
        let mut body = paced(&served, reply.0.unwrap(), pace).await;
        let (bytes, whole) = taken_each(&mut body, Duration::from_millis(40)).await;
        assert_eq!((bytes, whole, cuts(&served)), (12 * BODY_CHUNK_BYTES, true, (0, 0, 0, 0)));
    }

    /// An item that notes, as it is dropped, how many of `places` are free.
    struct Noting {
        bytes: Vec<u8>,
        places: Arc<Semaphore>,
        free_at_drop: Arc<Mutex<Vec<usize>>>,
    }

    impl AsRef<[u8]> for Noting {
        fn as_ref(&self) -> &[u8] {
            &self.bytes
        }
    }

    impl Drop for Noting {
        fn drop(&mut self) {
            self.free_at_drop.lock().push(self.places.available_permits());
        }
    }

    /// The place of a reply whose body is dropped early is free when the pump has ended and has
    /// dropped its items, and not before: no item is dropped with the place free.
    #[tokio::test]
    async fn a_place_is_not_free_before_the_items_of_its_reply_are_dropped() {
        let places = Arc::new(Semaphore::new(1));
        let free_at_drop = Arc::<Mutex<Vec<usize>>>::default();
        let item = || {
            let (places, free_at_drop) = (places.clone(), free_at_drop.clone());
            Bytes::from_owner(Noting { bytes: vec![7; 3 * BODY_CHUNK_BYTES], places, free_at_drop })
        };

        // Items that are in memory, and items of a sender, which is dropped. The pump holds the
        // first item: its first chunk is not taken.
        for streamed in [false, true] {
            let place = Place::of(places.clone().try_acquire_owned().unwrap(), None);
            let body = if streamed {
                let (sender, body) = streamed_with(WAIT, place);
                sender.send(item()).await.unwrap();
                sender.send(item()).await.unwrap();
                body
            } else {
                let items = Source::Items(vec![item(), item()].into_iter());
                ReplyBody::pumped(items, WAIT, u64::MAX, place, Arc::default(), false)
            };
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert_eq!((places.available_permits(), free_at_drop.lock().len()), (0, 0), "{streamed}");

            drop(body);
            until(|| places.available_permits() == 1).await;
            assert_eq!(std::mem::take(&mut *free_at_drop.lock()), [0, 0], "{streamed}");
        }
    }

    #[tokio::test]
    async fn request_body_is_limited_while_it_is_read() {
        // Two chunks, without a stated length.
        let chunks = || HandBody { chunks: vec![b"defgh", b"abc"], stalls: false };

        assert_eq!(read_body(&mut chunks(), 8, WAIT).await, Ok(Bytes::from_static(b"abcdefgh")));
        assert_eq!(read_body(&mut chunks(), 7, WAIT).await, Err(Unread::TooLarge));
        // A stated length is refused before the body is polled.
        let mut stated = ChunkedBody::new(Bytes::from_static(b"abcdefgh"));
        assert_eq!(read_body(&mut stated, 7, WAIT).await, Err(Unread::TooLarge));
        assert!(!stated.is_end_stream());
        assert_eq!(read_body(&mut ChunkedBody::default(), 0, WAIT).await, Ok(Bytes::new()));

        // Three chunks, and empty ones among them.
        let mut body = HandBody { chunks: vec![b"gh", b"", b"cdef", b"", b"ab", b""], stalls: false };
        assert_eq!(read_body(&mut body, 8, WAIT).await, Ok(Bytes::from_static(b"abcdefgh")));
    }

    #[tokio::test]
    async fn a_body_of_one_chunk_is_not_copied() {
        static CHUNK: &[u8] = b"abc";

        for chunks in [vec![CHUNK], vec![b"", CHUNK, b""]] {
            let body = read_body(&mut HandBody { chunks, stalls: false }, 3, WAIT).await.unwrap();
            assert_eq!((body.as_ptr(), body.len()), (CHUNK.as_ptr(), 3));
        }
    }

    /// A body of `left` bytes in chunks of at most `chunk_bytes`, each of which counts in `live`
    /// while anything holds it.
    struct TrackedChunks {
        left: usize,
        chunk_bytes: usize,
        /// The length it states, if any.
        stated: Option<usize>,
        live: Arc<watch::Sender<usize>>,
        /// The most chunks that were held at once.
        most_live: usize,
    }

    impl Body for TrackedChunks {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
            if self.left == 0 {
                return Poll::Ready(None);
            }
            let chunk = tracked(self.left.min(self.chunk_bytes), &self.live);
            self.left -= chunk.len();
            let live = *self.live.borrow();
            self.most_live = self.most_live.max(live);
            Poll::Ready(Some(Ok(Frame::data(chunk))))
        }

        fn is_end_stream(&self) -> bool {
            self.left == 0
        }

        fn size_hint(&self) -> SizeHint {
            self.stated.map_or_else(SizeHint::default, |stated| SizeHint::with_exact(stated as u64))
        }
    }

    #[tokio::test]
    async fn a_body_of_small_chunks_is_kept_in_one_buffer() {
        const CHUNKS: usize = 10_000;

        let live = Arc::new(watch::channel(0).0);
        let mut body = TrackedChunks { left: CHUNKS, chunk_bytes: 1, stated: None, live: live.clone(), most_live: 0 };
        let read = read_body(&mut body, CHUNKS as u64, WAIT).await.unwrap();
        // The first chunk is held until the second has come, and no chunk after that.
        assert_eq!((body.most_live, *live.borrow()), (2, 0));
        assert!(read == vec![7; CHUNKS]);
    }

    #[tokio::test]
    async fn a_copied_body_holds_no_more_than_its_limit() {
        const MIB: usize = 1024 * 1024;

        for length in [MIB + 1, 8 * MIB] {
            // A body at its limit that states no length, one below its limit that states its
            // length, and one at its limit that is longer than it states.
            for (stated, limit) in [(None, length), (Some(length), 2 * length), (Some(length / 2), length)] {
                let live = Arc::new(watch::channel(0).0);
                let mut body = TrackedChunks { left: length, chunk_bytes: 16_383, stated, live, most_live: 0 };
                let (first, joined) = read_chunks(&mut body, limit as u64, WAIT).await.unwrap();
                assert!(first.is_none() && joined == vec![7; length]);
                assert!(joined.capacity() <= length, "{} of {length}, stated: {stated:?}", joined.capacity());
            }
        }
    }

    #[tokio::test]
    async fn a_refused_body_is_discarded_within_its_bounds() {
        let chunks = |stalls| HandBody { chunks: vec![b"ij", b"defgh", b"abc"], stalls };

        // To its end.
        let mut body = chunks(false);
        soon(discard(&mut body, 10, WAIT)).await;
        assert!(body.is_end_stream());
        // A stated length does not stop the reading.
        let mut stated = ChunkedBody::new(Bytes::from(vec![7; 3 * BODY_CHUNK_BYTES]));
        soon(discard(&mut stated, 4 * BODY_CHUNK_BYTES as u64, WAIT)).await;
        assert!(stated.is_end_stream());

        // No further than the chunk that passes the limit.
        let mut body = chunks(false);
        soon(discard(&mut body, 7, WAIT)).await;
        assert_eq!(body.chunks, [&b"ij"[..]]);

        // Not for longer than `progress` without a chunk.
        let progress = Duration::from_millis(300);
        let (mut body, started) = (chunks(true), std::time::Instant::now());
        soon(discard(&mut body, 10, progress)).await;
        assert!(body.chunks.is_empty() && !body.is_end_stream());
        assert!((progress * 4 / 5..progress * 3).contains(&started.elapsed()), "{:?}", started.elapsed());
    }
}
