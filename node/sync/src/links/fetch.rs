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

//! Fetches blocks over a link for block sync.

use crate::links::route::{BLOCKS, ReplyStart, decode_block_item, decode_reply_start, encode_request};
use snarkos_node_router::messages::{BlockRequest, BlockResponseStatus};
use snarkos_node_sync_communication_service::BlockFetch;
use snarkos_node_transport::{Identity, Links, Refusal, RequestError, Response};
use snarkos_utilities::locks::parking_lot::Mutex;
use snarkvm::{
    console::{
        account::ComputeKeyCache,
        network::{ConsensusVersion, Network},
    },
    ledger::Block,
    utilities::{flatten_error, io_error},
};

use bytes::Bytes;
use futures::FutureExt;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt::Display,
    future::Future,
    io,
    marker::PhantomData,
    net::SocketAddr,
    ops::Range,
    panic::AssertUnwindSafe,
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    sync::{Semaphore, oneshot},
    time::{sleep, sleep_until, timeout},
};

// These numbers are starting points: expect them to change with measurements on real networks.

/// How long a task waits for its place among the requests in flight to the peer, and then for
/// each item of the reply: as long as block sync waits for the reply to a block request message.
///
/// The wait for an item starts again each time it ends without the item, if
/// [`ITEM_STEP_BYTES`] of the reply arrived in it and block sync still awaits a block of the
/// task. So a large item is waited for as long as it keeps arriving at that rate. The wait for
/// the first item of a reply does not start again.
pub const ITEM_WAIT: Duration = Duration::from_secs(60);

/// The bytes of a reply that must arrive in one [`ITEM_WAIT`] for the wait to start again: the
/// lowest rate at which an item may arrive, about 137 KiB a second. Up to [`IN_FLIGHT`] replies
/// of a peer share its link, and each has to keep this rate. A peer whose link did not carry
/// them so gets one request at a time afterwards (see [`SLOW_KEEP`]).
pub const ITEM_STEP_BYTES: u64 = 8 * 1024 * 1024;

/// How long a peer is not asked for blocks after a fetch from it that brought no block, or that
/// it let run out: over its link or by message (see [`BlockFetch::not_asked`]). The time holds
/// whatever the link of the peer does meanwhile. It is the first such time: the next is longer
/// if no block has come since (see `MAX_NO_BLOCK_WAIT`).
pub const NO_BLOCK_WAIT: Duration = Duration::from_secs(10);

/// The longest time a peer is not asked for blocks after a fetch from it that brought no block.
/// [`NO_BLOCK_WAIT`] doubles with each such time that begins while no block has come from the
/// peer, up to this. The fetcher remembers the count for [`SLOW_KEEP`] after the last of them,
/// whatever the link of the peer does.
pub const MAX_NO_BLOCK_WAIT: Duration = Duration::from_secs(320);

/// How long a peer is not asked for blocks after it answered that it does not have the blocks of
/// a request (`NotYet` or `Pruned`) that block sync still awaited: over its link or by message.
/// It is short: a peer at the tip says so of a block that it announced a moment early.
pub const NOT_YET_WAIT: Duration = Duration::from_secs(1);

/// How long a peer is not asked for blocks, over its link or by message, after it refused a
/// request for want of a place among those that it serves at once. The peer did not look at the
/// request, so this is no fetch that brought no block. The wait doubles with each that begins
/// while no block of a request sent since has come, up to [`MAX_NO_PLACE_WAIT`].
///
/// After the wait the peer gets one request at a time until a request that was sent since brings
/// a block. No request goes to the peer while a task for it runs, so the requests in flight to
/// it end before that one is sent.
pub const NO_PLACE_WAIT: Duration = Duration::from_secs(1);

/// The longest time a peer is not asked for blocks after it had no place for a request. It is
/// short beside [`MAX_NO_BLOCK_WAIT`]: such a refusal says that the peer serves others now, not
/// that it has nothing.
pub const MAX_NO_PLACE_WAIT: Duration = Duration::from_secs(8);

/// How long a peer is not asked for blocks, over its link or by message, after it refused a
/// request by its limit of requests (`RateLimited`). That is no fetch that brought no block
/// either. The wait doubles as [`NO_PLACE_WAIT`] does, up to [`MAX_NO_BLOCK_WAIT`], and the peer
/// gets one request at a time after it in the same way.
pub const RATE_LIMITED_WAIT: Duration = Duration::from_secs(10);

/// How long block sync leaves a peer alone that has its one request at a time in flight, before
/// it looks at the peer again.
const ONE_AT_A_TIME_LOOK: Duration = Duration::from_secs(1);

/// The most requests that the fetcher has in flight to one peer: as many bulk requests as a
/// connection carries at once by default. A task takes one of these places before it sends, so
/// it does not wait among the requests that the link has accepted.
const IN_FLIGHT: usize = 4;

/// The rate of a block that ends the one request at a time of a slow link (see [`SLOW_KEEP`]),
/// in multiples of the lowest rate of [`IN_FLIGHT`] fetches together: 8 MiB in 7.5 s.
const RATE_MARGIN: u64 = 2;

/// How long a peer gets one request at a time after the wait for an item of its reply ended
/// with less than [`ITEM_STEP_BYTES`] arrived: its link did not carry the fetches it had. A
/// block of at least that size which then arrives below the rate for [`IN_FLIGHT`] fetches
/// starts the time again, and one that arrives at that rate, of a request sent since, ends it.
/// Such a request is alone on the link, so the rate of its block is that of the link. The time
/// holds whatever the link of the peer does meanwhile.
pub const SLOW_KEEP: Duration = Duration::from_secs(10 * 60);

/// How long a peer is not asked again over its link for the block at a height, after it said
/// that the block is too large for the route. Block sync cannot go on without the block. So a
/// request for the height that is for that peer is held, by the task that has it, until this
/// time has passed, and then goes out over the link again: one request for the height to that
/// peer in this time. A request for another peer is not held: that peer is asked as for any
/// other block, and has a time of its own once it says the same. A request for a peer that has
/// no link and is not expected to get one is not held either: block sync sends it as a message.
pub const TOO_LARGE_WAIT: Duration = Duration::from_secs(10);

/// The most heights that the fetcher remembers as those of blocks too large for the route: more
/// than block sync has requests at a time. It forgets the lowest first. It forgets a height
/// otherwise only when a link brings its block, not when the ledger gets the block another way.
/// Of a height it remembers the peers that said so and whose time has not passed since.
const MAX_TOO_LARGE_HEIGHTS: usize = 1_024;

/// How long a task waits for the end of a reply whose items have all come. A reply whose end
/// takes longer is reset, which each end counts: its blocks are in, and nothing is released.
const END_WAIT: Duration = Duration::from_secs(1);

/// How often a task that waits for a link looks for it.
const LINK_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// The first item of a reply is logged at DEBUG when it comes later than this after its request
/// was made: the serving node reads the first block before it sends anything.
const LATE_FIRST_ITEM: Duration = Duration::from_secs(1);

/// The most causes of a failed request that its log line names.
const MAX_CAUSES: usize = 8;

/// The most bytes of the text of a failed request, with its causes, in its log line.
const MAX_CAUSES_BYTES: usize = 1_024;

/// Where a fetch task puts what it fetched: [`SyncSink`](super::sink::SyncSink) gives it to block
/// sync.
///
/// Each call names the `issue` of the block request that the task fetches for (see
/// [`BlockFetch::fetch`]). Block sync may remove that request, or issue one for the same blocks
/// again, while the task runs: a call then gives and releases nothing. What a `Pruned` or a
/// `NotYet` says of the peer may still be learnt, if the request is issued again as it arrives.
pub trait BlockSink<N: Network>: Send + Sync + 'static {
    /// Gives block sync one block that `peer_ip` served, with `version`, the peer's consensus
    /// version at the block's height, and `wire_bytes`, the length of the item that brought it.
    fn insert_block(
        &self,
        peer_ip: SocketAddr,
        issue: u64,
        block: Block<N>,
        version: ConsensusVersion,
        wire_bytes: u64,
    ) -> impl Future<Output = Inserted> + Send;

    /// Tells block sync that `peer_ip` does not serve `request`, with a `status` other than
    /// `Blocks`. This releases the requests of the range, as
    /// `BlockSync::insert_fetched_block_unavailable` does.
    fn block_unavailable(
        &self,
        peer_ip: SocketAddr,
        issue: u64,
        request: BlockRequest,
        status: BlockResponseStatus,
    ) -> impl Future<Output = ()> + Send;

    /// Releases the block requests to `peer_ip` in `heights`, as `BlockSync::release_block_requests`
    /// does.
    fn release(&self, peer_ip: SocketAddr, issue: u64, heights: Range<u32>) -> impl Future<Output = ()> + Send;

    /// Tells block sync that `peer_ip` let the fetch run out before it gave the blocks in
    /// `heights`. This releases every block request to the peer, and block sync stops asking it,
    /// as `BlockSync::fetch_ran_out` does.
    fn ran_out(&self, peer_ip: SocketAddr, issue: u64, heights: Range<u32>) -> impl Future<Output = ()> + Send;

    /// Whether block sync still awaits a block in `heights` from `peer_ip` for the request of
    /// `issue`.
    fn awaited(&self, peer_ip: SocketAddr, issue: u64, heights: Range<u32>) -> impl Future<Output = bool> + Send;

    /// Whether block sync has room for the block at `height` (see
    /// `BlockSync::has_room_for_fetched_block`). A task asks before it sends its request, and
    /// before it waits for each block of the reply.
    fn has_room(&self, height: u32) -> impl Future<Output = bool> + Send;
}

/// What block sync did with a block (see [`BlockSink::insert_block`]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Inserted {
    /// It took the block, and the rest of the reply is wanted.
    Continue,
    /// It did not take the block, which says nothing against the peer: the request for it is no
    /// longer the one the task fetches for, or the ledger has the block already. The task gives
    /// the reply up, and releases the heights after the block: block sync may still await those
    /// of this fetch when the one request left alone, for a block that came another way.
    Stop,
    /// It refused the block for another reason, which released every request to the peer. The
    /// task gives the reply up, and the peer is not asked for a while (see [`NO_BLOCK_WAIT`]).
    Refused,
    /// It had no room for the block, and dropped it (see [`BlockSink::has_room`]): the task had
    /// room when it asked, and other blocks came first. That says nothing against the peer. The
    /// task gives the reply up, and releases the heights from this block on.
    NoRoom,
}

/// What the end of a fetch says of its peer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum End {
    /// Nothing: block sync has what it expects of the fetch, the task did not ask, or the
    /// request failed for want of a link, of room on this node, or of a place on the peer (see
    /// [`NO_PLACE_WAIT`]).
    Quiet,
    /// The reply was not the blocks that were asked for: it was refused, short or invalid, or it
    /// failed. A fetch that ends so without a block brought no block.
    Short,
    /// Block sync refused a block of the reply. That counts as a fetch that brought no block,
    /// whatever it brought before.
    Refused,
    /// The peer let the fetch run out. An item of its reply had come, and then nothing at all in
    /// the `progress` of the route, or less than the reply has to bring in the time a task waits
    /// for an item (see [`ITEM_STEP_BYTES`]).
    RanOut,
}

impl End {
    /// What a request that failed with `error` says of the peer. `has_item` is whether an item of
    /// the reply had come.
    fn of(error: &RequestError, has_item: bool) -> Self {
        match error {
            // There was no link, no slot for the request on it, or no room for an item of the
            // reply in what this node lets replies hold. Each of these takes its time before it
            // fails or leaves no link to ask over, so the request can be planned again at once.
            RequestError::NoLink | RequestError::Busy | RequestError::Share | RequestError::Budget => Self::Quiet,
            // The peer did not look at the request: it may still work on requests that this node
            // gave up, or it counts those against its limit.
            RequestError::Refused(Refusal::NoPlace | Refusal::RateLimited) => Self::Quiet,
            // The peer sent an item, and then nothing for the `progress` of the route. Before
            // the first item, the same error does not tell a peer that is silent from one whose
            // answer waits behind other work, or behind the read of its first block.
            RequestError::Deadline if has_item => Self::RanOut,
            // Another refusal, a reply that is too large or malformed, a stream that was reset, a
            // request that cannot be sent: each can fail at once, so the peer is not asked again
            // at once.
            _ => Self::Short,
        }
    }
}

/// Called by the fetch tasks. None may block.
pub struct FetchHooks {
    /// The reply to a request that was sent over a link has begun.
    pub request: Box<dyn Fn() + Send + Sync>,
    /// Block sync took a block that came over a link.
    pub block: Box<dyn Fn() + Send + Sync>,
    /// Bytes of a block moved over the link of the peer at this address: block sync took the
    /// block, or `ITEM_STEP_BYTES` of it arrived in one wait for it (see `ITEM_WAIT`).
    pub moved: Box<dyn Fn(SocketAddr) + Send + Sync>,
}

impl Default for FetchHooks {
    fn default() -> Self {
        Self { request: Box::new(|| {}), block: Box::new(|| {}), moved: Box::new(|_| {}) }
    }
}

/// Fetches the block requests of block sync over links, each in a task of its own.
pub struct LinkBlockFetch<N: Network, I: Identity, S: BlockSink<N>> {
    shared: Arc<Shared<N, I, S>>,
    waits: Waits,
}

/// How long a fetch task waits.
#[derive(Copy, Clone)]
struct Waits {
    /// For a place among the requests in flight, and for each item (see [`ITEM_WAIT`]).
    item: Duration,
    /// The bytes that restart the wait for an item (see [`ITEM_STEP_BYTES`]).
    item_step: u64,
    /// After a fetch that brought no block, to ask the peer again (see [`NO_BLOCK_WAIT`]).
    no_block: Duration,
    /// At most, after fetches in a row that brought no block (see [`MAX_NO_BLOCK_WAIT`]), or
    /// requests in a row that the peer refused by its limit of requests.
    max_no_block: Duration,
    /// After a request that the peer had no place for, to ask it again (see [`NO_PLACE_WAIT`]).
    no_place: Duration,
    /// At most, after requests in a row that the peer had no place for (see
    /// [`MAX_NO_PLACE_WAIT`]).
    max_no_place: Duration,
    /// After a request that the peer refused by its limit of requests, to ask it again (see
    /// [`RATE_LIMITED_WAIT`]).
    rate_limited: Duration,
    /// To ask again for a block that a peer said is too large (see [`TOO_LARGE_WAIT`]).
    too_large: Duration,
    /// For which a peer whose link was too slow gets one request at a time, and for which the
    /// fetcher remembers a peer that brought no block (see [`SLOW_KEEP`]).
    slow_keep: Duration,
}

impl Waits {
    /// The first wait after a request that the peer had no place for, and the longest.
    fn for_a_place(&self) -> (Duration, Duration) {
        (self.no_place, self.max_no_place)
    }

    /// The first wait after a request that the peer refused by its limit of requests, and the
    /// longest.
    fn after_the_limit(&self) -> (Duration, Duration) {
        (self.rate_limited, self.max_no_block)
    }

    /// Whether a block of `bytes` whose item took `took` to arrive came at the rate at which
    /// each of [`IN_FLIGHT`] fetches would bring [`RATE_MARGIN`] steps of bytes in a wait for an
    /// item.
    fn is_the_rate_for_four(&self, bytes: u64, took: Duration) -> bool {
        let steps = IN_FLIGHT as u128 * u128::from(RATE_MARGIN) * u128::from(self.item_step);
        u128::from(bytes).saturating_mul(self.item.as_nanos()) >= steps.saturating_mul(took.as_nanos())
    }
}

impl Default for Waits {
    fn default() -> Self {
        Self {
            item: ITEM_WAIT,
            item_step: ITEM_STEP_BYTES,
            no_block: NO_BLOCK_WAIT,
            max_no_block: MAX_NO_BLOCK_WAIT,
            no_place: NO_PLACE_WAIT,
            max_no_place: MAX_NO_PLACE_WAIT,
            rate_limited: RATE_LIMITED_WAIT,
            too_large: TOO_LARGE_WAIT,
            slow_keep: SLOW_KEEP,
        }
    }
}

/// What the fetcher and its tasks share.
struct Shared<N: Network, I: Identity, S: BlockSink<N>> {
    links: Links<I>,
    sink: S,
    link_expected_until: Box<dyn Fn(SocketAddr) -> Option<Instant> + Send + Sync>,
    hooks: FetchHooks,
    /// The number of tasks that run.
    fetching: AtomicUsize,
    /// The peers that a task fetches from, and those that are not asked, or one request at a
    /// time, since a fetch that brought no block (see [`Fetching`]).
    peers: Mutex<HashMap<SocketAddr, PeerFetches>>,
    /// The heights of the blocks that a peer said are too large for the route, and for each the
    /// peers that said so, with when each may be asked for the block next over its link (see
    /// [`TOO_LARGE_WAIT`]). A height leaves when its block comes.
    too_large: Mutex<BTreeMap<u32, HashMap<SocketAddr, Instant>>>,
    _network: PhantomData<N>,
}

/// The fetches from one peer.
struct PeerFetches {
    /// The places of the requests in flight to the peer.
    places: Arc<Semaphore>,
    /// The issue of the block request of each task that runs.
    issues: Vec<u64>,
    /// How many of those tasks were taken for a block that is too large (see [`TOO_LARGE_WAIT`]).
    num_too_large: usize,
    /// When a fetch last brought no block or ran out, if no request that was sent since has
    /// brought a block.
    no_block_at: Option<Instant>,
    /// How many times in a row a time in which the peer is not asked has begun, with no block
    /// between them.
    num_no_block_waits: u32,
    /// When the peer last answered that it does not have the blocks of a request that block sync
    /// still awaited.
    not_yet_at: Option<Instant>,
    /// The requests that the peer refused for want of a place (see [`NO_PLACE_WAIT`]).
    no_place: Declined,
    /// The requests that the peer refused by its limit of requests (see [`RATE_LIMITED_WAIT`]).
    rate_limited: Declined,
    /// When the link of the peer was last too slow for the fetches it had, if no block has shown
    /// the rate for [`IN_FLIGHT`] of them since (see [`SLOW_KEEP`]).
    slow_at: Option<Instant>,
}

impl Default for PeerFetches {
    fn default() -> Self {
        let places = Arc::new(Semaphore::new(IN_FLIGHT));
        Self {
            places,
            issues: Vec::new(),
            num_too_large: 0,
            no_block_at: None,
            num_no_block_waits: 0,
            not_yet_at: None,
            no_place: Declined::default(),
            rate_limited: Declined::default(),
            slow_at: None,
        }
    }
}

impl PeerFetches {
    /// Until when the peer is not asked, if it is not asked now: the latest of these times. The
    /// first is the end of its wait after a fetch that brought no block (see
    /// [`Self::no_block_wait`]), and after that [`ONE_AT_A_TIME_LOOK`] from now while a task for
    /// the peer runs that was not taken for a block too large. The second is that same look
    /// while its link counts as too slow (see [`Self::is_slow`]). The third is
    /// [`Self::not_yet_until`]. The others are the end of each wait of [`Self::declined`], and
    /// after that wait the same look while such a task runs.
    fn not_asked_until(&self, waits: &Waits) -> Option<Instant> {
        let one_at_a_time = || (self.issues.len() > self.num_too_large).then(|| Instant::now() + ONE_AT_A_TIME_LOOK);
        let no_block_wait = self.no_block_wait(waits);
        let marked_until = self.no_block_at.and_then(|no_block_at| {
            if self.is_marked_within(no_block_wait) { Some(no_block_at + no_block_wait) } else { one_at_a_time() }
        });
        let slow_until = if self.is_slow(waits.slow_keep) { one_at_a_time() } else { None };
        let declined_until = self
            .declined(waits)
            .filter_map(|(_, wait_end)| if wait_end > Instant::now() { Some(wait_end) } else { one_at_a_time() });
        marked_until.max(slow_until).max(self.not_yet_until()).max(declined_until.max())
    }

    /// Whether the peer gets one request at a time because its link was too slow for the fetches
    /// it had, less than `slow_keep` ago (see [`SLOW_KEEP`]).
    fn is_slow(&self, slow_keep: Duration) -> bool {
        self.slow_at.is_some_and(|at| at.elapsed() < slow_keep)
    }

    /// How long the peer is not asked after a fetch that brought no block: `waits.no_block`,
    /// doubled for each time before this one that began with no block since, and at most
    /// `waits.max_no_block`.
    fn no_block_wait(&self, waits: &Waits) -> Duration {
        doubled(waits.no_block, self.num_no_block_waits, waits.max_no_block)
    }

    /// When the peer last had no place for a request, and when it last refused one by its limit
    /// of requests, if no request that was sent since has brought a block: each with the end of
    /// the wait that began then (see [`Declined::wait`]), which may have passed.
    fn declined(&self, waits: &Waits) -> impl Iterator<Item = (Instant, Instant)> {
        [(self.no_place, waits.for_a_place()), (self.rate_limited, waits.after_the_limit())]
            .into_iter()
            .filter_map(|(declined, (first, max))| declined.at.map(|at| (at, at + declined.wait(first, max))))
    }

    /// Whether the last fetch from the peer brought no block, less than `wait` ago.
    fn is_marked_within(&self, wait: Duration) -> bool {
        self.no_block_at.is_some_and(|at| at.elapsed() < wait)
    }

    /// Whether the peer is not asked whatever tasks it has: its last fetch brought no block less
    /// than its wait ago (see [`Self::no_block_wait`]), it answered less than [`NOT_YET_WAIT`]
    /// ago that it does not have the blocks of a request, or a wait of [`Self::declined`] has
    /// not passed.
    fn is_waited_for(&self, waits: &Waits) -> bool {
        self.is_marked_within(self.no_block_wait(waits))
            || self.not_yet_until().is_some()
            || self.declined(waits).any(|(_, wait_end)| wait_end > Instant::now())
    }

    /// Whether the fetcher remembers the peer: it has a task, or it is not asked as any other. A
    /// peer whose last fetch brought no block is remembered for `waits.slow_keep` whatever its
    /// link does, and after that for as long as `link_is_up`. One that answered that it does not
    /// have the blocks of a request is remembered for [`NOT_YET_WAIT`], and one whose link was
    /// too slow, or that declined a request (see [`Self::declined`]) and has brought no block
    /// since, for `waits.slow_keep`, whatever their link does.
    fn is_remembered(&self, waits: &Waits, link_is_up: impl FnOnce() -> bool) -> bool {
        !self.issues.is_empty()
            || self.is_waited_for(waits)
            || self.is_slow(waits.slow_keep)
            || self.is_marked_within(waits.slow_keep)
            || self.declined(waits).any(|(at, _)| at.elapsed() < waits.slow_keep)
            || (self.no_block_at.is_some() && link_is_up())
    }

    /// When [`NOT_YET_WAIT`] has passed since the peer last answered that it does not have the
    /// blocks of a request, if that is still to come.
    fn not_yet_until(&self) -> Option<Instant> {
        self.not_yet_at.map(|at| at + NOT_YET_WAIT).filter(|until| *until > Instant::now())
    }
}

/// The requests that a peer refused in one of the two ways that say nothing of the request: for
/// want of a place, or by its limit of requests.
#[derive(Clone, Copy, Default)]
struct Declined {
    /// When the peer last refused a request so, if no request that was sent since has brought a
    /// block.
    at: Option<Instant>,
    /// How many waits have begun with such a refusal in a row, with no block between them.
    num_waits: u32,
}

impl Declined {
    /// How long the peer is not asked after the refusal: `first`, doubled for each wait before
    /// this one that began with no block since, and at most `max`.
    fn wait(&self, first: Duration, max: Duration) -> Duration {
        doubled(first, self.num_waits, max)
    }

    /// Notes a refusal of a request that was sent at `sent_at`. Returns the wait that begins with
    /// it: `None` for a request that was sent before the last wait ended, which says nothing of
    /// the peer since.
    fn refused(&mut self, sent_at: Instant, first: Duration, max: Duration) -> Option<Duration> {
        if self.at.is_some_and(|at| sent_at <= at + self.wait(first, max)) {
            return None;
        }
        self.at = Some(Instant::now());
        self.num_waits = self.num_waits.saturating_add(1);
        Some(self.wait(first, max))
    }

    /// Notes a block of a request that was sent at `sent_at`. One of a request that was sent
    /// before the refusal says nothing of the peer since.
    fn block_came(&mut self, sent_at: Instant) {
        if self.at.is_some_and(|at| at < sent_at) {
            *self = Self::default();
        }
    }
}

/// `first`, doubled for each of `times` after the first, and at most `max`.
fn doubled(first: Duration, times: u32, max: Duration) -> Duration {
    first.saturating_mul(1 << times.saturating_sub(1).min(31)).min(max)
}

impl<N: Network, I: Identity, S: BlockSink<N>> LinkBlockFetch<N, I, S> {
    /// A fetcher over `links` that gives `sink` what it fetches.
    ///
    /// `link_expected_until` returns until when the link of a peer is expected to come up, by the
    /// peer's listener address: a time after it connected, if it is connected now and one end will
    /// open the link or may; `None` otherwise. A request for a peer without a link is taken, and
    /// waits for the link, only until that time.
    pub fn new(
        links: Links<I>,
        sink: S,
        link_expected_until: impl Fn(SocketAddr) -> Option<Instant> + Send + Sync + 'static,
        hooks: FetchHooks,
    ) -> Self {
        let shared = Shared {
            links,
            sink,
            link_expected_until: Box::new(link_expected_until),
            hooks,
            fetching: AtomicUsize::new(0),
            peers: Default::default(),
            too_large: Default::default(),
            _network: PhantomData,
        };
        Self { shared: Arc::new(shared), waits: Waits::default() }
    }

    /// The number of fetch tasks that run.
    #[cfg(test)]
    pub(crate) fn num_fetching(&self) -> usize {
        self.shared.fetching.load(Ordering::Relaxed)
    }
}

impl<N: Network, I: Identity, S: BlockSink<N>> BlockFetch for LinkBlockFetch<N, I, S> {
    /// Takes the request if the link to the peer is up, or if it is still expected to come up (see
    /// [`LinkBlockFetch::new`]): the task then waits for the link until that time has passed.
    ///
    /// A peer whose last fetch brought no block is not asked until [`NO_BLOCK_WAIT`] has passed,
    /// or twice the last such time if no block has come since (see [`MAX_NO_BLOCK_WAIT`]),
    /// whatever its link. It then gets one request at a time until a request that was sent since
    /// brings a block. A fetch brought no block if its task made its request and the reply gave
    /// block sync neither a block nor a `Pruned` or `NotYet` of the peer: it did not begin, or
    /// was refused in another way than the two below, empty or invalid, or it failed. A fetch
    /// that the peer let run out, or that brought a block which block sync refused, counts
    /// whatever it brought before. Once block sync awaits no block of the fetch, only a refused
    /// block counts, and a fetch that ends with its link down. A request that fails for want of
    /// a link, or of room on this node (`Busy`, `Share`, `Budget`), does not count: it is
    /// released, and planned again as any other.
    ///
    /// A peer whose link was too slow for the fetches it had gets one request at a time for
    /// [`SLOW_KEEP`], or until a block shows that the link carries [`IN_FLIGHT`] of them.
    ///
    /// A peer that answered `NotYet` or `Pruned` is not asked until [`NOT_YET_WAIT`] has passed,
    /// whatever its link, and then as any other peer.
    ///
    /// A peer that had no place for a request among those it serves at once is not asked until
    /// [`NO_PLACE_WAIT`] has passed, or twice the last such time if no block has come since (see
    /// [`MAX_NO_PLACE_WAIT`]), whatever its link. Nor is one that refused a request by its limit
    /// of requests, from [`RATE_LIMITED_WAIT`] on. After either wait the peer gets one request at
    /// a time until a request that was sent since brings a block.
    ///
    /// A request that is offered for a peer in one of these waits, or for one with a link that
    /// has its one request in flight, is taken and released at once: it does not go out as a
    /// message. So is one whose first block block sync has no room for (see
    /// [`BlockSink::has_room`]). Of any other request the peer is asked for the blocks before the
    /// first that has no room, and the rest is released when that reply ends.
    ///
    /// Takes every request for a block that its peer said is too large for the route, if the peer
    /// has a link or is expected to get one, whatever the last fetch of that peer. Its task
    /// releases the other heights at once, and asks for the block when [`TOO_LARGE_WAIT`] has
    /// passed since it was last asked for. Such a task is not the one at a time above. Block
    /// sync does not offer a request for a peer that [`Self::not_asked`] names, so the block is
    /// asked of such a peer only when it is asked as any other again. A request for a peer that
    /// has no link and is not expected to get one is dealt with as one for any other block.
    ///
    /// Returns `false` only for a range that is none, and for a peer that has no link, is not
    /// expected to get one, and is in none of these waits: block sync sends that request as a
    /// message, with all its heights. The block response that answers it holds at most 128 MiB as
    /// a message of the router (its `MAXIMUM_MESSAGE_SIZE`), and at most 256 MiB as an event of
    /// the gateway (its `MAX_EVENT_SIZE`).
    ///
    /// Called in a tokio runtime.
    fn fetch(&self, peer_ip: SocketAddr, start: u32, end: u32, issue: u64) -> bool {
        let Ok(request) = BlockRequest::new(start, end) else { return false };
        let has_link = self.shared.links.is_up(peer_ip) || !self.shared.link_wait(peer_ip).is_zero();
        if !has_link && !self.shared.is_waited_for(peer_ip, &self.waits) {
            return false;
        }
        // A block that the peer said is too large is held for it, if it has a link or one is
        // expected.
        let holds_too_large = has_link && self.shared.too_large_in(peer_ip, request).is_some();
        let Some((fetching, places)) = Fetching::new(&self.shared, peer_ip, issue, self.waits, holds_too_large) else {
            // The peer is not asked now. Block sync plans the request again, for a peer that is.
            let shared = self.shared.clone();
            tokio::spawn(async move { shared.sink.release(peer_ip, issue, start..end).await });
            return true;
        };
        tokio::spawn(
            async move { fetching.shared.fetch_or_release(peer_ip, issue, request, fetching.waits, places).await },
        );
        true
    }

    fn not_asked(&self) -> HashMap<SocketAddr, Instant> {
        let peers = self.shared.peers.lock();
        peers.iter().filter_map(|(peer_ip, peer)| Some((*peer_ip, peer.not_asked_until(&self.waits)?))).collect()
    }

    fn fetching(&self) -> HashSet<(SocketAddr, u64)> {
        let peers = self.shared.peers.lock();
        peers.iter().flat_map(|(peer_ip, peer)| peer.issues.iter().map(|issue| (*peer_ip, *issue))).collect()
    }
}

/// A fetch task, from when its request is taken until this is dropped, however the task ends:
/// the task counts as running, and block sync is told of its request (see
/// [`BlockFetch::fetching`]).
///
/// When it is dropped, the fetcher forgets the peers that it need not remember (see
/// [`PeerFetches::is_remembered`]).
struct Fetching<N: Network, I: Identity, S: BlockSink<N>> {
    shared: Arc<Shared<N, I, S>>,
    peer_ip: SocketAddr,
    issue: u64,
    waits: Waits,
    /// Whether the request was taken for a block that is too large.
    is_too_large: bool,
}

impl<N: Network, I: Identity, S: BlockSink<N>> Fetching<N, I, S> {
    /// Returns the task of the request of `issue` to `peer_ip`, and the places of the requests in
    /// flight to that peer. Returns `None` if the peer is not asked now (see
    /// [`PeerFetches::not_asked_until`]). A request that `is_too_large`, taken for a block that
    /// is too large, always has its task.
    fn new(
        shared: &Arc<Shared<N, I, S>>,
        peer_ip: SocketAddr,
        issue: u64,
        waits: Waits,
        is_too_large: bool,
    ) -> Option<(Self, Arc<Semaphore>)> {
        let places = {
            let mut peers = shared.peers.lock();
            if !is_too_large
                && let Some(peer) = peers.get(&peer_ip)
                && peer.not_asked_until(&waits).is_some()
            {
                return None;
            }
            let peer = peers.entry(peer_ip).or_default();
            peer.issues.push(issue);
            peer.num_too_large += usize::from(is_too_large);
            peer.places.clone()
        };
        shared.fetching.fetch_add(1, Ordering::Relaxed);
        Some((Self { shared: shared.clone(), peer_ip, issue, waits, is_too_large }, places))
    }
}

impl<N: Network, I: Identity, S: BlockSink<N>> Drop for Fetching<N, I, S> {
    fn drop(&mut self) {
        {
            let mut peers = self.shared.peers.lock();
            if let Some(peer) = peers.get_mut(&self.peer_ip)
                && let Some(index) = peer.issues.iter().position(|issue| *issue == self.issue)
            {
                peer.issues.swap_remove(index);
                peer.num_too_large -= usize::from(self.is_too_large);
            }
            let (links, waits) = (&self.shared.links, self.waits);
            peers.retain(|peer_ip, peer| peer.is_remembered(&waits, || links.is_up(*peer_ip)));
        }
        self.shared.fetching.fetch_sub(1, Ordering::Relaxed);
    }
}

impl<N: Network, I: Identity, S: BlockSink<N>> Shared<N, I, S> {
    /// Fetches the blocks of `request` from `peer_ip`, then releases the requests for those that
    /// block sync still expects of this fetch: also if the sink or a hook panics, which says
    /// nothing of the peer. If the peer let the fetch run out, block sync is told so in place of
    /// the release.
    async fn fetch_or_release(
        &self,
        peer_ip: SocketAddr,
        issue: u64,
        request: BlockRequest,
        waits: Waits,
        places: Arc<Semaphore>,
    ) {
        // The height after the last block that block sync took of this fetch.
        let not_taken = AtomicU32::new(request.start_height);
        let fetch = AssertUnwindSafe(async {
            let held = self.hold_too_large(peer_ip, issue, request, waits.too_large).await?;
            not_taken.store(held.start_height, Ordering::Relaxed);
            let (released_from, end) = self.fetch(peer_ip, issue, held, waits, places, &not_taken).await;
            Some((released_from..held.end_height, end))
        });
        let (heights, end) = match fetch.catch_unwind().await {
            Ok(Some(fetched)) => fetched,
            Ok(None) => return,
            // The task may have released some of these heights already, to hold the request for a
            // block too large: a second release of a height changes nothing.
            Err(_) => {
                let BlockRequest { start_height, end_height } = request;
                error!("The fetch of blocks {start_height}..{end_height} from '{peer_ip}' panicked");
                (not_taken.load(Ordering::Relaxed)..end_height, End::Quiet)
            }
        };
        match end {
            _ if heights.is_empty() => {}
            End::RanOut => self.sink.ran_out(peer_ip, issue, heights).await,
            End::Quiet | End::Short | End::Refused => self.sink.release(peer_ip, issue, heights).await,
        }
    }

    /// The lowest height in `request` of a block that `peer_ip` said is too large for the route,
    /// and when that peer may be asked for it next over its link.
    fn too_large_in(&self, peer_ip: SocketAddr, request: BlockRequest) -> Option<(u32, Instant)> {
        let too_large = self.too_large.lock();
        let mut heights = too_large.range(request.start_height..request.end_height);
        heights.find_map(|(height, peers)| peers.get(&peer_ip).map(|next_try| (*height, *next_try)))
    }

    /// Returns the request that the task of `request` goes on with: `request` itself, unless
    /// `peer_ip` said that one of its blocks is too large for the route.
    ///
    /// Then the other heights are released at once, and the task holds the request for that one
    /// height until the block may be asked for again. It holds no place among the requests in
    /// flight meanwhile. If block sync no longer awaits the block then, or if another task asks
    /// for it first and this one releases the height, the task has nothing to go on with: `None`.
    async fn hold_too_large(
        &self,
        peer_ip: SocketAddr,
        issue: u64,
        request: BlockRequest,
        wait: Duration,
    ) -> Option<BlockRequest> {
        let BlockRequest { start_height, end_height } = request;
        let Some((height, next_try)) = self.too_large_in(peer_ip, request) else { return Some(request) };
        for heights in [start_height..height, height + 1..end_height] {
            if !heights.is_empty() {
                self.sink.release(peer_ip, issue, heights).await;
            }
        }
        sleep_until(next_try.into()).await;
        // Block sync may have removed the request, or issued it again, meanwhile.
        if !self.sink.awaited(peer_ip, issue, height..height + 1).await {
            return None;
        }
        let is_taken = {
            let mut too_large = self.too_large.lock();
            let now = Instant::now();
            match too_large.get_mut(&height).and_then(|peers| peers.get_mut(&peer_ip)) {
                Some(next_try) if *next_try > now => false,
                // The time counts from here, whatever comes of the request.
                Some(next_try) => {
                    *next_try = now + wait;
                    true
                }
                // The block came meanwhile, or the height or what the peer said is forgotten.
                None => true,
            }
        };
        if !is_taken {
            self.sink.release(peer_ip, issue, height..height + 1).await;
            return None;
        }
        Some(BlockRequest { start_height: height, end_height: height + 1 })
    }

    /// Notes that `peer_ip` said the block at `height` is too large for the route: that peer is
    /// not asked for it again over its link before `wait` has passed. A peer whose time has
    /// passed is forgotten here. Logged once for a height, until its block comes.
    fn block_is_too_large(&self, peer_ip: SocketAddr, height: u32, wait: Duration) {
        let mut too_large = self.too_large.lock();
        let (now, is_new) = (Instant::now(), !too_large.contains_key(&height));
        let peers = too_large.entry(height).or_default();
        peers.retain(|_, next_try| *next_try > now);
        peers.insert(peer_ip, now + wait);
        if is_new {
            warn!(
                "Peer '{peer_ip}' cannot send block {height}: it is too large for the blocks route. \
                 Asking a peer that says so again over its link every {wait:?}, and not by message \
                 while it has a link or is expected to get one"
            );
            if too_large.len() > MAX_TOO_LARGE_HEIGHTS {
                too_large.pop_first();
            }
        }
    }

    /// Fetches the blocks of `request` from `peer_ip` and gives them to the sink one at a time.
    /// Returns the height from which block sync still expects blocks of this fetch, the end of
    /// the range if it expects none, and what the end of the fetch says of the peer.
    ///
    /// The task is the clock of its request: block sync does not time out a request whose task
    /// runs. Its waits are bounded: for the link (while the fetcher's `link_expected_until` says
    /// it is expected), for a place among the requests in flight to the peer (`waits.item`, 60
    /// s), for the start of the reply (the `progress` of the route, 10 s), and for each item
    /// (`waits.item`, or `progress` if nothing comes). So the first height of a request can be
    /// held for 135 to 145 s with nothing of its block. The wait for an item after the first
    /// starts again while `waits.item_step` bytes arrive in it (see [`ITEM_STEP_BYTES`]), and
    /// the clock starts again with each block. The decoding of a block and its insert have no
    /// bound of their own. The request for a block that is too large is held for up to
    /// [`TOO_LARGE_WAIT`] before all of these (see [`Self::hold_too_large`]).
    async fn fetch(
        &self,
        peer_ip: SocketAddr,
        issue: u64,
        request: BlockRequest,
        waits: Waits,
        places: Arc<Semaphore>,
        not_taken: &AtomicU32,
    ) -> (u32, End) {
        let BlockRequest { start_height, end_height } = request;
        if !self.link_comes_up(peer_ip).await {
            debug!("No link to '{peer_ip}' came up for blocks {start_height}..{end_height}");
            return (start_height, End::Quiet);
        }
        let Ok(Ok(_place)) = timeout(waits.item, places.acquire_owned()).await else {
            debug!("No request to '{peer_ip}' ended in {:?}, for blocks {start_height}..{end_height}", waits.item);
            return (start_height, End::Quiet);
        };
        // Block sync may have removed the request, or issued it again, in these waits: the task
        // then ends before it sends anything.
        if !self.sink.awaited(peer_ip, issue, start_height..end_height).await {
            trace!(
                "Block sync no longer awaits blocks {start_height}..{end_height} of request {issue} from '{peer_ip}'"
            );
            return (end_height, End::Quiet);
        }
        // Another fetch from the peer may have ended without a block in these waits, or with the
        // answer that the peer does not have its blocks.
        if self.is_waited_for(peer_ip, &waits) {
            trace!("Blocks {start_height}..{end_height} are not fetched from '{peer_ip}': it is not asked now");
            return (start_height, End::Quiet);
        }
        // The peer is asked for the blocks that block sync has room for: a block that would be
        // dropped is not sent for. Block sync plans the other heights again when it has room.
        let asked_end = self.end_of_room(start_height, end_height).await;
        if asked_end < end_height {
            trace!("Blocks {asked_end}..{end_height} are not asked of '{peer_ip}' for want of room in block sync");
        }
        if asked_end == start_height {
            return (start_height, End::Quiet);
        }
        let with_room = BlockRequest { start_height, end_height: asked_end };
        let (released_from, end) = self.request_blocks(peer_ip, issue, with_room, waits, not_taken).await;
        let what = match end {
            End::Quiet => None,
            End::Short => (released_from == start_height).then_some("brought no block"),
            End::Refused => Some("brought a block that block sync refused"),
            End::RanOut => Some("ran out"),
        };
        // A fetch that block sync no longer awaits says nothing of the peer now: its request was
        // released or issued again, or another peer brought its block. A refused block was awaited,
        // and a fetch that fails with its link marks its peer: the link is read as the fetch ends,
        // before block sync is asked.
        if let Some(what) = what
            && (end == End::Refused
                || !self.links.is_up(peer_ip)
                || self.sink.awaited(peer_ip, issue, released_from..end_height).await)
            && let Some(wait) = self.brought_no_block(peer_ip, &waits)
        {
            debug!(
                "Not asking '{peer_ip}' for blocks for {wait:?}: the fetch of blocks {start_height}..{end_height} {what}"
            );
        }
        (released_from, end)
    }

    /// The end of the heights from `start_height` on that block sync has room for now, at most
    /// `end_height`: `start_height` if it has room for none.
    ///
    /// Away from its bound on held blocks, block sync has room for every height: that is one
    /// question, for the last. At the bound it has room for the lowest heights only.
    async fn end_of_room(&self, start_height: u32, end_height: u32) -> u32 {
        if self.sink.has_room(end_height - 1).await {
            return end_height;
        }
        let mut end = start_height;
        while end < end_height - 1 && self.sink.has_room(end).await {
            end += 1;
        }
        end
    }

    /// Notes that a fetch from `peer_ip` brought no block, or ran out, now. Returns the time in
    /// which the peer is not asked, if one begins with that: `None` if one was running, which now
    /// starts again. Each time that begins while no block has come since the last doubles the
    /// wait (see [`PeerFetches::no_block_wait`]).
    fn brought_no_block(&self, peer_ip: SocketAddr, waits: &Waits) -> Option<Duration> {
        let mut peers = self.peers.lock();
        let peer = peers.get_mut(&peer_ip)?;
        let begins = !peer.is_marked_within(peer.no_block_wait(waits));
        peer.no_block_at = Some(Instant::now());
        if begins {
            peer.num_no_block_waits = peer.num_no_block_waits.saturating_add(1);
        }
        begins.then(|| peer.no_block_wait(waits))
    }

    /// Notes that `peer_ip` answered a request that was sent at `sent_at` with `refusal`. Returns
    /// the time in which the peer is not asked, if one begins with that (see
    /// [`Declined::refused`]): `None` also for a refusal other than for want of a place or by a
    /// limit of requests.
    fn declined(&self, peer_ip: SocketAddr, refusal: Refusal, sent_at: Instant, waits: &Waits) -> Option<Duration> {
        let (wait, why) = {
            let mut peers = self.peers.lock();
            let peer = peers.get_mut(&peer_ip)?;
            let (declined, (first, max), why) = match refusal {
                Refusal::NoPlace => {
                    (&mut peer.no_place, waits.for_a_place(), "it has no place for another request now")
                }
                Refusal::RateLimited => {
                    (&mut peer.rate_limited, waits.after_the_limit(), "it refused a request by its limit of requests")
                }
                _ => return None,
            };
            (declined.refused(sent_at, first, max)?, why)
        };
        debug!("Not asking '{peer_ip}' for blocks for {wait:?}: {why}");
        Some(wait)
    }

    /// Notes that block sync took the block at `height` from `peer_ip`, of a request that was
    /// sent at `sent_at`. Its item had `item_bytes` and took `took` to arrive.
    ///
    /// A block of a request that was sent before a fetch brought no block, or before the peer
    /// declined a request, says nothing of the peer since. For a peer whose link was too
    /// slow, the block starts the one request at a time again or ends it, by its rate (see
    /// [`SLOW_KEEP`]).
    fn block_came(
        &self,
        peer_ip: SocketAddr,
        height: u32,
        sent_at: Instant,
        item_bytes: u64,
        took: Duration,
        waits: Waits,
    ) {
        {
            let mut peers = self.peers.lock();
            let Some(peer) = peers.get_mut(&peer_ip) else { return };
            if peer.no_block_at.is_some_and(|at| at < sent_at) {
                peer.no_block_at = None;
                peer.num_no_block_waits = 0;
            }
            peer.no_place.block_came(sent_at);
            peer.rate_limited.block_came(sent_at);
            if item_bytes < waits.item_step || !peer.is_slow(waits.slow_keep) {
                return;
            }
            if !waits.is_the_rate_for_four(item_bytes, took) {
                peer.slow_at = Some(Instant::now());
                return;
            }
            if peer.slow_at.take_if(|at| *at < sent_at).is_none() {
                return;
            }
        }
        let kib_per_sec = u128::from(item_bytes) * 1_000_000_000 / took.as_nanos().max(1) / 1024;
        debug!("'{peer_ip}' is asked as any other again: block {height} came at {kib_per_sec} KiB/s");
    }

    /// Notes that the wait for an item from `peer_ip` ended with less than a step of its bytes
    /// arrived: its link was too slow for the fetches it had. The peer gets one request at a time
    /// from now on (see [`SLOW_KEEP`]).
    fn link_was_too_slow(&self, peer_ip: SocketAddr, slow_keep: Duration) {
        let begins = {
            let mut peers = self.peers.lock();
            let Some(peer) = peers.get_mut(&peer_ip) else { return };
            let begins = !peer.is_slow(slow_keep);
            peer.slow_at = Some(Instant::now());
            begins
        };
        if begins {
            debug!("One request at a time to '{peer_ip}': a fetch of its blocks ran out");
        }
    }

    /// Whether `peer_ip` is not asked whatever tasks it has (see [`PeerFetches::is_waited_for`]).
    fn is_waited_for(&self, peer_ip: SocketAddr, waits: &Waits) -> bool {
        self.peers.lock().get(&peer_ip).is_some_and(|peer| peer.is_waited_for(waits))
    }

    /// Asks `peer_ip` for the blocks of `request` and gives them to the sink one at a time, with
    /// the wait of [`Self::next_item`] for each item of the reply. Returns the height from which
    /// block sync still expects blocks of this fetch, the end of the range if it expects none, and
    /// what the end of the fetch says of the peer. `not_taken` follows the blocks that block sync
    /// takes.
    ///
    /// The reply is dropped when this returns: one that has not ended gives up its stream, and
    /// with it its place among the bulk requests of the peer.
    async fn request_blocks(
        &self,
        peer_ip: SocketAddr,
        issue: u64,
        request: BlockRequest,
        waits: Waits,
        not_taken: &AtomicU32,
    ) -> (u32, End) {
        let BlockRequest { start_height, end_height } = request;
        let invalid = |what: &dyn Display| warn_invalid_reply(peer_ip, request, what);

        let sent_at = Instant::now();
        let mut response = match self.links.request(peer_ip, &BLOCKS, encode_request(request)).await {
            Ok(response) => response,
            Err(error) => {
                log_request_error(peer_ip, request, &error);
                if let RequestError::Refused(refusal) = error {
                    self.declined(peer_ip, refusal, sent_at, &waits);
                }
                return (start_height, End::of(&error, false));
            }
        };
        (self.hooks.request)();

        let first = match self.next_item(&mut response, peer_ip, issue, start_height..end_height, false, waits).await {
            Ok(first) => first,
            Err(end) => return end,
        };
        let waited = sent_at.elapsed();
        if waited > LATE_FIRST_ITEM {
            debug!(
                "The first item of the reply for blocks {start_height}..{end_height} came from '{peer_ip}' after {:.1} s",
                waited.as_secs_f64()
            );
        }
        let reply_start = match first {
            Some(item) => decode_reply_start(&item),
            None => Err(io_error("the reply is empty")),
        };
        let status = match reply_start {
            Ok(ReplyStart::Status(status)) => status,
            // The peer has the block and cannot send it. That is no fetch without a block, and
            // the request is not planned again as any other (see `Self::hold_too_large`).
            Ok(ReplyStart::TooLarge { height }) if height == start_height => {
                self.block_is_too_large(peer_ip, height, waits.too_large);
                if has_another_item(response).await {
                    invalid(&"an item after the one of a block that is too large");
                }
                return (start_height, End::Quiet);
            }
            Ok(ReplyStart::TooLarge { height }) => {
                invalid(&format_args!("block {height}, which is not the first, is said to be too large"));
                return (start_height, End::Short);
            }
            Err(error) => {
                invalid(&error);
                return (start_height, End::Short);
            }
        };
        if status != BlockResponseStatus::Blocks {
            if let Err(error) = status.ensure_consistent_with(peer_ip, &request) {
                warn!("{}", flatten_error(error));
                return (start_height, End::Short);
            }
            // The reply to a request that block sync no longer awaits says nothing of the peer now.
            let is_awaited = self.sink.awaited(peer_ip, issue, start_height..start_height + 1).await;
            // The wait is in place before block sync is told, which releases the requests.
            if is_awaited && let Some(peer) = self.peers.lock().get_mut(&peer_ip) {
                peer.not_yet_at = Some(Instant::now());
            }
            self.sink.block_unavailable(peer_ip, issue, request, status).await;
            if has_another_item(response).await {
                invalid(&"an item after the status");
            }
            return (end_height, End::Quiet);
        }

        let mut cache = ComputeKeyCache::default();
        for height in start_height..end_height {
            // A task does not wait for a block that block sync would drop.
            if !self.sink.has_room(height).await {
                trace!(
                    "The reply with blocks {start_height}..{end_height} from '{peer_ip}' ends before block {height} for want of room in block sync"
                );
                return (height, End::Quiet);
            }
            let asked_at = Instant::now();
            let item = match self.next_item(&mut response, peer_ip, issue, height..end_height, true, waits).await {
                Ok(item) => item,
                Err(end) => return end,
            };
            // The peer ended the reply at its byte limit, or at a block it could not read.
            let Some(item) = item else { return (height, End::Short) };
            let (item_bytes, took) = (item.len() as u64, asked_at.elapsed());
            let (decoded, used_cache) = decode(item, cache).await;
            cache = used_cache;
            let Ok((version, block)) = decoded.inspect_err(|error| invalid(error)) else {
                return (height, End::Short);
            };
            if block.height() != height {
                invalid(&format_args!("block {} in place of block {height}", block.height()));
                return (height, End::Short);
            }
            match self.sink.insert_block(peer_ip, issue, block, version, item_bytes).await {
                Inserted::Continue => {
                    not_taken.store(height + 1, Ordering::Relaxed);
                    self.block_came(peer_ip, height, sent_at, item_bytes, took, waits);
                    if self.too_large.lock().remove(&height).is_some() {
                        info!("Block {height} came from '{peer_ip}': a peer had said that it is too large");
                    }
                    (self.hooks.block)();
                    (self.hooks.moved)(peer_ip)
                }
                // Block sync has answered for one height. The task releases the rest: that
                // changes nothing where the whole request is gone, or was issued again.
                Inserted::Stop => return (height + 1, End::Quiet),
                Inserted::Refused => return (height + 1, End::Refused),
                // Block sync dropped the block: its height is released with the rest.
                Inserted::NoRoom => {
                    trace!(
                        "The reply with blocks {start_height}..{end_height} from '{peer_ip}' ends at block {height} for want of room in block sync"
                    );
                    return (height, End::Quiet);
                }
            }
        }
        if has_another_item(response).await {
            invalid(&"an item after the last block");
        }
        (end_height, End::Quiet)
    }

    /// Returns the next item of a reply to the task of `issue`, or `None` at the end of the reply.
    /// `heights` are those that block sync still expects of the task, and `has_item` is whether
    /// an item of the reply has come: the next one is then the block at the first of `heights`.
    ///
    /// The item is waited for in windows of `waits.item`. A window that ends without it is
    /// followed by another if `waits.item_step` bytes of the reply arrived in it, and an item
    /// has come before. The task gives the reply up if less arrived, if the reply failed, or if
    /// block sync no longer awaits what the item brings at the end of a window: that block, or
    /// before an item has come any block in `heights`. It then logs why and returns the height
    /// from which the task releases, and what the end says of the peer. Where block sync no
    /// longer awaits a block, nothing is said, and the heights after that block are released:
    /// the blocks of a reply come in order, so they would wait for a block that nobody wants.
    async fn next_item(
        &self,
        response: &mut Response,
        peer_ip: SocketAddr,
        issue: u64,
        heights: Range<u32>,
        has_item: bool,
        waits: Waits,
    ) -> Result<Option<Bytes>, (u32, End)> {
        let Range { start, end } = heights;
        let received = response.received();
        let awaited = if has_item { start..start + 1 } else { start..end };
        let wanted = || self.sink.awaited(peer_ip, issue, awaited.clone());
        // The first item is a status of a few bytes: its wait never needs to start again. A
        // serving node sends it with the start of the first block.
        let step = if has_item { waits.item_step } else { u64::MAX };
        let on_step = || (self.hooks.moved)(peer_ip);
        match in_windows(response.next(), &received, waits.item, step, wanted, on_step).await {
            Windowed::Came(Ok(item)) => Ok(item),
            Windowed::Came(Err(error)) => {
                log_request_error(peer_ip, BlockRequest { start_height: start, end_height: end }, &error);
                Err((start, End::of(&error, has_item)))
            }
            Windowed::Unwanted => {
                trace!(
                    "Block sync no longer awaits blocks {}..{} of request {issue} from '{peer_ip}'",
                    awaited.start, awaited.end
                );
                Err((awaited.end, End::Quiet))
            }
            Windowed::Stopped => {
                if has_item {
                    debug!(
                        "No item of blocks {start}..{end} came from '{peer_ip}' in {:?}, nor {} bytes of one",
                        waits.item, waits.item_step
                    );
                    // The link gave this fetch less than the step, as it does when it carries
                    // more fetches than it has the rate for. A peer that is silent for the
                    // `progress` of the route does not end here.
                    self.link_was_too_slow(peer_ip, waits.slow_keep);
                } else {
                    debug!(
                        "The first item of the reply for blocks {start}..{end} did not come from '{peer_ip}' in {:?}",
                        waits.item
                    );
                }
                Err((start, End::of(&RequestError::Deadline, has_item)))
            }
        }
    }

    /// How long the link to `peer_ip` is still expected to come up: zero if it is not, or no longer.
    fn link_wait(&self, peer_ip: SocketAddr) -> Duration {
        let until = (self.link_expected_until)(peer_ip);
        until.map_or(Duration::ZERO, |until| until.saturating_duration_since(Instant::now()))
    }

    /// Waits until the link to `peer_ip` is up, until the time to which it is first found to be
    /// expected, and while it is expected at all: that of a peer that disconnects is not. Returns
    /// whether the link is up.
    async fn link_comes_up(&self, peer_ip: SocketAddr) -> bool {
        let mut deadline = None;
        loop {
            if self.links.is_up(peer_ip) {
                return true;
            }
            let Some(expected_until) = (self.link_expected_until)(peer_ip) else {
                return false;
            };
            let left = deadline.get_or_insert(expected_until).saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            sleep(left.min(LINK_POLL_INTERVAL)).await;
        }
    }
}

/// How a wait for an item ended (see [`in_windows`]).
#[derive(Debug, PartialEq, Eq)]
enum Windowed<T> {
    /// The item came.
    Came(T),
    /// The item is no longer wanted.
    Unwanted,
    /// Less than a step of bytes arrived in a window.
    Stopped,
}

/// Waits for `item` in windows of `window`, with `received` the count of the bytes that have
/// arrived for it. At the end of a window without the item, the wait is over if `wanted` says
/// that the item is not, or if less than `step` bytes arrived in the window. Otherwise `on_step`
/// is called and the next window begins.
async fn in_windows<T, W: Future<Output = bool>>(
    item: impl Future<Output = T>,
    received: &AtomicU64,
    window: Duration,
    step: u64,
    wanted: impl Fn() -> W,
    on_step: impl Fn(),
) -> Windowed<T> {
    let mut item = pin!(item);
    let mut counted = received.load(Ordering::Relaxed);
    loop {
        if let Ok(item) = timeout(window, item.as_mut()).await {
            return Windowed::Came(item);
        }
        if !wanted().await {
            return Windowed::Unwanted;
        }
        let arrived = received.load(Ordering::Relaxed);
        if arrived.saturating_sub(counted) < step {
            return Windowed::Stopped;
        }
        on_step();
        counted = arrived;
    }
}

/// Waits for the end of a reply whose items have all come, for at most [`END_WAIT`], and drops the
/// reply: one that has ended is dropped without a reset. Returns whether an item came in place of
/// the end, which makes the reply an invalid one.
async fn has_another_item(mut response: Response) -> bool {
    matches!(timeout(END_WAIT, response.next()).await, Ok(Ok(Some(_))))
}

fn warn_invalid_reply(peer_ip: SocketAddr, request: BlockRequest, what: &dyn Display) {
    let BlockRequest { start_height, end_height } = request;
    warn!("Peer '{peer_ip}' sent an invalid reply for blocks {start_height}..{end_height}: {what}")
}

/// Logs why a request for blocks got no reply, or not all of it: as a warning for `TooLarge` and
/// `Malformed`, which are the peer's doing.
fn log_request_error(peer_ip: SocketAddr, request: BlockRequest, error: &RequestError) {
    let BlockRequest { start_height, end_height } = request;
    match error {
        RequestError::TooLarge | RequestError::Malformed => warn_invalid_reply(peer_ip, request, error),
        _ => debug!(
            "Fetching blocks {start_height}..{end_height} from '{peer_ip}' over its link failed: {}",
            with_causes(error)
        ),
    }
}

/// The text of `error`, and after it the text of each cause of a failure of the link: of
/// [`MAX_CAUSES`] at most, and the whole cut to [`MAX_CAUSES_BYTES`]. Where hyper reports a stream
/// that was reset, or a connection that failed, the causes say which end did it, and with which
/// code.
fn with_causes(error: &RequestError) -> String {
    let mut text = error.to_string();
    let mut source = match error {
        RequestError::Link(error) => std::error::Error::source(error),
        _ => None,
    };
    for _ in 0..MAX_CAUSES {
        let Some(cause) = source else { break };
        text = format!("{text}: {cause}");
        source = cause.source();
    }
    text.truncate(text.floor_char_boundary(MAX_CAUSES_BYTES));
    text
}

type Decoded<N> = io::Result<(ConsensusVersion, Block<N>)>;

/// Decodes a block item on the rayon pool, with the compute keys that `cache` holds. Returns the
/// cache with the block. A panic in the decoding aborts the process, as every panic in a job that
/// is spawned on the rayon pool does.
async fn decode<N: Network>(item: Bytes, mut cache: ComputeKeyCache<N>) -> (Decoded<N>, ComputeKeyCache<N>) {
    let (sender, receiver) = oneshot::channel();
    rayon::spawn_fifo(move || {
        let decoded = decode_block_item(&item, &mut cache);
        let _ = sender.send((decoded, cache));
    });
    receiver.await.expect("the rayon pool runs every job")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        BlockSync,
        InsertBlockResponseError,
        block_sync::tests::{
            RecordingService,
            age_requests,
            expect_hash,
            failed_heights,
            floor_of,
            insert_requests_to,
            issue_at,
            lock_requests_until,
            max_total_block_requests,
            num_issues,
            outstanding_heights,
            response_heights,
            sample_sync_at_height,
            sample_sync_that_asks_after,
            sample_sync_with_ledger,
            sender_at,
            tip_cap_of,
        },
        links::{
            LINK_WAIT,
            blocks_handler::BlocksHandler,
            route::{
                MAX_REPLY_BLOCK_BYTES,
                ROUTES,
                decode_request,
                encode_block_item,
                encode_status,
                encode_too_large,
                test_helpers::*,
            },
            sink::SyncSink,
        },
    };
    use snarkos_node_bft_ledger_service::MockLedgerService;
    use snarkos_node_sync_communication_service::CommunicationService;
    use snarkos_node_transport::{Handler, ItemSender, Peer, Place, Refusal, Reply, RequestError, Route};

    use snarkvm::prelude::FromBytes;

    use std::{
        collections::{BTreeSet, VecDeque},
        future::pending,
        sync::{Mutex, atomic::AtomicBool},
    };
    use tokio::sync::{Semaphore, oneshot};

    type CurrentNetwork = snarkvm::prelude::MainnetV0;
    type Fetch = LinkBlockFetch<CurrentNetwork, TestIdentity, Arc<Recorder>>;

    /// The issue of the requests that the tests without block sync fetch for.
    const ISSUE: u64 = 7;

    /// The route of blocks on a node that sends no item above 64 KiB: it cuts a reply there.
    static SMALL_ITEMS: Route = Route { max_item_bytes: 64 * 1024, ..BLOCKS };
    static SMALL_ITEM_ROUTES: &[&Route] = &[&SMALL_ITEMS];

    /// An item at which a node with [`SMALL_ITEMS`] cuts its reply.
    fn item_that_cuts_the_reply() -> Bytes {
        Bytes::from(vec![0; SMALL_ITEMS.max_item_bytes as usize + 1])
    }

    /// The item of the block at `height`, with the consensus version of that height.
    fn block_item(height: u32) -> Bytes {
        encode_block_item(version_at(height), &block_at(height)).unwrap()
    }

    /// The `Blocks` status and the items of the blocks at `heights`.
    fn blocks(heights: impl IntoIterator<Item = u32>) -> Vec<Bytes> {
        let status = encode_status(BlockResponseStatus::Blocks);
        std::iter::once(status).chain(heights.into_iter().map(block_item)).collect()
    }

    /// What a canned handler answers.
    enum Canned {
        Refuse(Refusal),
        /// These items, and the end of the reply.
        Items(Vec<Bytes>),
        /// These items, and then nothing: the reply does not end.
        Stall(Vec<Bytes>),
    }

    /// Waits for a permit of `gate`, or until nobody reads the reply of `sender`: a producer that
    /// waited on would keep the place of its request.
    async fn opens(gate: &Semaphore, sender: &ItemSender) {
        tokio::select! {
            permit = gate.acquire() => permit.unwrap().forget(),
            _ = sender.closed() => {}
        }
    }

    /// Answers a request for `start..end` with what `.0(start, end)` returns.
    struct CannedHandler<F>(F);

    impl<F: Fn(u32, u32) -> Canned + Send + Sync + 'static> Handler<TestIdentity> for CannedHandler<F> {
        async fn handle(&self, _peer: &Peer<TestIdentity>, _route: &'static Route, body: Bytes, place: Place) -> Reply {
            let request = decode_request(&body).unwrap();
            match (self.0)(request.start_height, request.end_height) {
                Canned::Refuse(refusal) => Reply::refused(refusal),
                Canned::Items(items) => Reply::items(items),
                Canned::Stall(items) => {
                    let (sender, reply) = Reply::stream(place);
                    tokio::spawn(async move {
                        for item in items {
                            if sender.send(item).await.is_err() {
                                return;
                            }
                        }
                        sender.closed().await
                    });
                    reply
                }
            }
        }
    }

    /// A sink that records what it is given.
    #[derive(Default)]
    struct Recorder {
        /// The heights and versions of the blocks.
        inserted: Mutex<Vec<(u32, ConsensusVersion)>>,
        unavailable: Mutex<Vec<(BlockRequest, BlockResponseStatus)>>,
        /// The first and the last height of each range.
        released: Mutex<Vec<(u32, u32)>>,
        /// When each of those ranges was released.
        released_at: Mutex<Vec<Instant>>,
        /// The first and the last height of each range that a peer let run out.
        ran_out: Mutex<Vec<(u32, u32)>>,
        /// The height of the block at which `insert_block` panics.
        panic_at: Option<u32>,
        /// The address every call must name.
        peer_ip: Option<SocketAddr>,
        /// Whether it reports the requests as no longer awaited.
        gone: std::sync::atomic::AtomicBool,
        /// How often it was asked whether a request is still awaited.
        num_awaited: AtomicUsize,
        /// Whether that question panics.
        panic_when_asked: bool,
        /// The greatest height that it has room for, if it has not room for all.
        room_up_to: Option<u32>,
        /// How many times it has room when it is asked, if not every time, and how often it was
        /// asked.
        num_times_room: Option<usize>,
        num_room_asks: AtomicUsize,
        /// The height of the block that it has no room for when the block comes.
        dropped_at: Option<u32>,
        /// The length of the item of each block that it was given.
        wire_bytes: Mutex<Vec<u64>>,
        /// Whether it has room for a height, if that is not said by the fields above.
        room: Option<Box<dyn Fn(u32) -> bool + Send + Sync>>,
        /// What it asks each time it is told that a peer does not serve a range, if anything, and
        /// the answers.
        asks_when_unavailable: Mutex<Option<Box<dyn Fn() -> bool + Send>>>,
        answers_when_unavailable: Mutex<Vec<bool>>,
    }

    impl Recorder {
        fn check(&self, peer_ip: SocketAddr, issue: u64) {
            assert_eq!((self.peer_ip, issue), (Some(peer_ip), ISSUE));
        }

        fn inserted_heights(&self) -> Vec<u32> {
            self.inserted.lock().unwrap().iter().map(|(height, _)| *height).collect()
        }

        fn released(&self) -> Vec<(u32, u32)> {
            self.released.lock().unwrap().clone()
        }

        fn run_out(&self) -> Vec<(u32, u32)> {
            self.ran_out.lock().unwrap().clone()
        }
    }

    impl BlockSink<CurrentNetwork> for Arc<Recorder> {
        async fn insert_block(
            &self,
            peer_ip: SocketAddr,
            issue: u64,
            block: Block<CurrentNetwork>,
            version: ConsensusVersion,
            wire_bytes: u64,
        ) -> Inserted {
            self.check(peer_ip, issue);
            assert_ne!(self.panic_at, Some(block.height()), "the sink panics at this block");
            self.wire_bytes.lock().unwrap().push(wire_bytes);
            if self.dropped_at == Some(block.height()) {
                return Inserted::NoRoom;
            }
            self.inserted.lock().unwrap().push((block.height(), version));
            Inserted::Continue
        }

        async fn block_unavailable(
            &self,
            peer_ip: SocketAddr,
            issue: u64,
            request: BlockRequest,
            status: BlockResponseStatus,
        ) {
            self.check(peer_ip, issue);
            if let Some(ask) = &*self.asks_when_unavailable.lock().unwrap() {
                self.answers_when_unavailable.lock().unwrap().push(ask());
            }
            self.unavailable.lock().unwrap().push((request, status));
        }

        async fn release(&self, peer_ip: SocketAddr, issue: u64, heights: Range<u32>) {
            self.check(peer_ip, issue);
            self.released.lock().unwrap().push((heights.start, heights.end - 1));
            self.released_at.lock().unwrap().push(Instant::now());
        }

        async fn ran_out(&self, peer_ip: SocketAddr, issue: u64, heights: Range<u32>) {
            self.check(peer_ip, issue);
            self.ran_out.lock().unwrap().push((heights.start, heights.end - 1));
        }

        async fn awaited(&self, peer_ip: SocketAddr, issue: u64, _heights: Range<u32>) -> bool {
            self.check(peer_ip, issue);
            self.num_awaited.fetch_add(1, Ordering::Relaxed);
            assert!(!self.panic_when_asked, "the sink panics at this question");
            !self.gone.load(Ordering::Relaxed)
        }

        async fn has_room(&self, height: u32) -> bool {
            if let Some(room) = &self.room {
                return room(height);
            }
            let asked_before = self.num_room_asks.fetch_add(1, Ordering::Relaxed);
            self.room_up_to.is_none_or(|room_up_to| height <= room_up_to)
                && self.num_times_room.is_none_or(|times| asked_before < times)
        }
    }

    /// When the serving node connected, and for how long from then its link is expected, as the
    /// fetcher is told; and how many replies began and how many blocks block sync took, as the
    /// hooks counted them.
    #[derive(Default)]
    struct Seen {
        connected_since: Mutex<Option<Instant>>,
        link_wait: Mutex<Duration>,
        requests: AtomicUsize,
        blocks: AtomicUsize,
        /// The peers that the hook of what moved was called with.
        moved_from: Mutex<Vec<SocketAddr>>,
    }

    impl Seen {
        fn counts(&self) -> (usize, usize) {
            (self.requests.load(Ordering::Relaxed), self.blocks.load(Ordering::Relaxed))
        }

        /// Hooks that count in `self`.
        fn hooks(self: &Arc<Self>) -> FetchHooks {
            let (requests, blocks, moved) = (self.clone(), self.clone(), self.clone());
            FetchHooks {
                request: Box::new(move || {
                    requests.requests.fetch_add(1, Ordering::Relaxed);
                }),
                block: Box::new(move || {
                    blocks.blocks.fetch_add(1, Ordering::Relaxed);
                }),
                moved: Box::new(move |peer_ip| moved.moved_from.lock().unwrap().push(peer_ip)),
            }
        }
    }

    /// A node that serves what `canned` says, a node that fetches from it with a link wait of
    /// `link_wait`, and what the fetcher gives its sink and its hooks. The serving node counts as
    /// connected, and no link is open. The requesting node has one bulk request in flight.
    async fn nodes(
        canned: impl Fn(u32, u32) -> Canned + Send + Sync + 'static,
        link_wait: Duration,
    ) -> (TestNode, TestNode, Fetch, Arc<Recorder>, Arc<Seen>) {
        let serving = node(1, Arc::new(CannedHandler(canned)), 4).await;
        let requesting = node(2, Arc::new(Refuse), 1).await;
        let sink = Arc::new(Recorder { peer_ip: Some(serving.addr), ..Default::default() });
        let seen = Arc::new(Seen {
            connected_since: Mutex::new(Some(Instant::now())),
            link_wait: Mutex::new(link_wait),
            ..Default::default()
        });
        let (peer_ip, connected, hooks) = (serving.addr, seen.clone(), seen.hooks());
        let link_expected_until = move |peer: SocketAddr| {
            let (since, link_wait) = (*connected.connected_since.lock().unwrap(), *connected.link_wait.lock().unwrap());
            since.filter(|_| peer == peer_ip).map(|since| since + link_wait)
        };
        let fetch = LinkBlockFetch::new(requesting.links.clone(), sink.clone(), link_expected_until, hooks);
        (serving, requesting, fetch, sink, seen)
    }

    /// As [`nodes`], with the link up and the default link wait.
    async fn linked(
        canned: impl Fn(u32, u32) -> Canned + Send + Sync + 'static,
    ) -> (TestNode, TestNode, Fetch, Arc<Recorder>, Arc<Seen>) {
        let (serving, requesting, fetch, sink, seen) = nodes(canned, LINK_WAIT).await;
        link(&requesting, &serving, 1).await;
        (serving, requesting, fetch, sink, seen)
    }

    /// A node that serves with `handler`, a node that fetches from it over a link that carries
    /// four requests at once, and the sink of its fetcher: `sink` with the address of the serving
    /// node. With a `link_wait`, the serving node counts as one that has just connected, whenever
    /// the fetcher asks, and its link is expected for that long; without one, no link is expected.
    async fn linked_to<H: Handler<TestIdentity>>(
        handler: Arc<H>,
        sink: Recorder,
        link_wait: Option<Duration>,
    ) -> (TestNode, TestNode, Fetch, Arc<Recorder>) {
        let serving = node(1, handler, 4).await;
        let requesting = node(2, Arc::new(Refuse), 4).await;
        link(&requesting, &serving, 1).await;
        let sink = Arc::new(Recorder { peer_ip: Some(serving.addr), ..sink });
        let link_expected_until = move |_| link_wait.map(|link_wait| Instant::now() + link_wait);
        let fetch =
            LinkBlockFetch::new(requesting.links.clone(), sink.clone(), link_expected_until, FetchHooks::default());
        (serving, requesting, fetch, sink)
    }

    /// Tests the text of a failed request in its log line: a failure of the link is followed by
    /// its causes in order, and every other error is its own text.
    #[test]
    #[tracing_test::traced_test]
    fn a_failed_request_is_logged_with_its_causes() {
        let no_body = anyhow::anyhow!("the code").context("a reset").context("no body");
        let error = RequestError::Link(io::Error::other(no_body));
        assert_eq!(with_causes(&error), "the connection failed: no body: a reset: the code");
        let peer_ip = SocketAddr::from(([127, 0, 0, 1], 4130));
        log_request_error(peer_ip, BlockRequest::new(1, 6).unwrap(), &error);
        assert!(logs_contain(
            "Fetching blocks 1..6 from '127.0.0.1:4130' over its link failed: the connection failed: no body: a reset: the code"
        ));

        let no_cause = [RequestError::Deadline, RequestError::Link(io::ErrorKind::NotConnected.into())];
        for error in no_cause {
            assert_eq!(with_causes(&error), error.to_string());
        }
    }

    /// Tests the bounds of that text: it names eight causes at most, and it is cut to 1,024 bytes,
    /// before a character that would cross them.
    #[test]
    fn the_text_of_a_failed_request_names_eight_causes_and_is_cut_to_1024_bytes() {
        let of = |cause: anyhow::Error| with_causes(&RequestError::Link(io::Error::other(cause)));
        let ten_causes = (0..10).rev().fold(anyhow::anyhow!("c10"), |cause, n| cause.context(format!("c{n}")));
        assert_eq!(of(ten_causes), "the connection failed: c0: c1: c2: c3: c4: c5: c6: c7: c8");

        let start = "the connection failed: a body: ";
        assert_eq!(of(anyhow::anyhow!("x".repeat(16 * 1024)).context("a body")), format!("{start}{}", "x".repeat(993)));
        // The last character of two bytes would end at byte 1,025.
        assert_eq!(of(anyhow::anyhow!("é".repeat(8 * 1024)).context("a body")), format!("{start}{}", "é".repeat(496)));
    }

    /// Tests the text of a reply that the serving node cuts after its first block, on a link that
    /// stays up: it says that the stream was reset by the other end, and with which code.
    #[tokio::test]
    async fn a_reply_that_the_serving_end_cuts_names_the_end_that_reset_it() {
        let cut_after_a_block = |start, _| blocks([start]).into_iter().chain([item_that_cuts_the_reply()]).collect();
        let handler = GateHandler::with_items(|_| Some(2), cut_after_a_block);
        let gate = handler.gate.clone();
        let serving = node_with_routes(1, handler, 4, SMALL_ITEM_ROUTES).await;
        let requesting = node(2, Arc::new(Refuse), 4).await;
        link(&requesting, &serving, 1).await;

        let request = encode_request(BlockRequest::new(1, 6).unwrap());
        let mut response = requesting.links.request(serving.addr, &BLOCKS, request).await.unwrap();
        // The status and the block.
        for _ in 0..2 {
            assert!(matches!(response.next().await, Ok(Some(_))));
        }
        gate.add_permits(1);
        let error = response.next().await.unwrap_err();
        // The cause after the error's own text: h2's words for a reset by the other end, and the code.
        let text = with_causes(&error);
        let causes = text.strip_prefix(&error.to_string()).unwrap();
        assert!(causes.starts_with(": stream error received: "), "{text}");
        assert!(requesting.links.is_up(serving.addr));
        shut_down([&serving, &requesting]).await;
    }

    /// Fetches `start..end` from `serving`, and waits until the task has ended.
    async fn fetch_to_the_end(fetch: &Fetch, serving: &TestNode, start: u32, end: u32) {
        assert!(fetch.fetch(serving.addr, start, end, ISSUE));
        eventually(|| fetch.num_fetching() == 0).await;
    }

    /// Offers the fetcher `start..end` for `serving`, which is not asked now: the fetcher takes
    /// the request, so that it is not sent as a message, starts no task for it, and releases it.
    async fn offer_to_a_peer_not_asked(fetch: &Fetch, sink: &Recorder, serving: &TestNode, start: u32, end: u32) {
        let (released, fetching) = (sink.released().len(), fetch.num_fetching());
        assert!(fetch.fetch(serving.addr, start, end, ISSUE));
        assert!(fetch.num_fetching() <= fetching);
        eventually(|| sink.released()[released..].contains(&(start, end - 1))).await;
    }

    #[tokio::test]
    async fn a_whole_reply_is_inserted_block_by_block() {
        let (start, end) = (version_step() - 2, version_step() + 3);
        let (serving, requesting, fetch, sink, seen) = linked(|start, end| Canned::Items(blocks(start..end))).await;
        fetch_to_the_end(&fetch, &serving, start, end).await;

        let expected: Vec<_> = (start..end).map(|height| (height, version_at(height))).collect();
        assert_eq!(*sink.inserted.lock().unwrap(), expected);
        assert_ne!(version_at(start), version_at(end - 1));
        assert!(sink.released().is_empty() && sink.unavailable.lock().unwrap().is_empty());
        assert_eq!(seen.counts(), (1, 5));
        // Each block moved over the link of the peer that it came from.
        assert_eq!(*seen.moved_from.lock().unwrap(), [serving.addr; 5]);
        shut_down([&serving, &requesting]).await;
    }

    #[tokio::test]
    async fn the_rest_of_a_short_reply_is_released() {
        // The reply to a request that starts at height 11 has no block; any other has two.
        let canned = |start, _| Canned::Items(blocks(start..start + if start == 11 { 0 } else { 2 }));
        let (serving, requesting, fetch, sink, seen) = linked(canned).await;

        fetch_to_the_end(&fetch, &serving, 1, 6).await;
        assert_eq!(sink.inserted_heights(), [1, 2]);
        assert_eq!(sink.released(), [(3, 5)]);
        assert_eq!(seen.counts(), (1, 2));

        fetch_to_the_end(&fetch, &serving, 11, 16).await;
        assert_eq!(sink.inserted_heights(), [1, 2]);
        assert_eq!(sink.released(), [(3, 5), (11, 15)]);
        assert_eq!(seen.counts(), (2, 2));
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a reply with an invalid item is given up there, and the heights from it on are
    /// released.
    #[tokio::test]
    async fn an_invalid_reply_is_released() {
        let canned = |start, _| {
            let mut items = blocks([start, start + 1]);
            match start {
                // No item at all, and a status that is none.
                1 => items.clear(),
                11 => items[0] = Bytes::from_static(&[9]),
                // A block item in place of the status, and a status in place of a block.
                21 => drop(items.remove(0)),
                31 => items.push(encode_status(BlockResponseStatus::Blocks)),
                // A block cut short, and a block of another height.
                41 => items[2].truncate(100),
                51 => items[2] = block_item(start + 2),
                // A status that the request contradicts.
                61 => items = vec![encode_status(BlockResponseStatus::Pruned { oldest_retained: start })],
                71 => items = vec![encode_status(BlockResponseStatus::NotYet { latest_height: start + 4 })],
                _ => unreachable!(),
            }
            Canned::Items(items)
        };
        let (serving, requesting, fetch, sink, seen) = linked(canned).await;

        // By the start of each request: the blocks that block sync takes of its reply.
        for (start, taken) in [(1, 0), (11, 0), (21, 0), (31, 2), (41, 1), (51, 1), (61, 0), (71, 0)] {
            let (inserted, blocks) = (sink.inserted_heights().len(), seen.counts().1);
            fetch_to_the_end(&fetch, &serving, start, start + 5).await;
            assert_eq!(sink.inserted_heights()[inserted..], (start..start + taken).collect::<Vec<_>>(), "{start}");
            assert_eq!(seen.counts().1, blocks + taken as usize, "{start}");
            assert_eq!(sink.released().last(), Some(&(start + taken, start + 4)), "{start}");
            // A fetch without a block for block sync brought no block: the fetcher remembers the
            // peer for it. The test forgets it, for the next request to be taken.
            assert_eq!(fetch.shared.peers.lock().remove(&serving.addr).is_some(), taken == 0, "{start}");
        }
        assert_eq!(sink.released().len(), 8);
        assert!(sink.unavailable.lock().unwrap().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    #[tokio::test]
    async fn pruned_and_not_yet_go_to_block_unavailable() {
        let canned = |start, _| {
            let status = match start {
                1 => BlockResponseStatus::Pruned { oldest_retained: 4 },
                _ => BlockResponseStatus::NotYet { latest_height: start + 2 },
            };
            Canned::Items(vec![encode_status(status)])
        };
        let (serving, requesting, fetch, sink, seen) = linked(canned).await;
        fetch_to_the_end(&fetch, &serving, 1, 6).await;
        // The test forgets the answer, for the next request to be taken.
        assert!(fetch.shared.peers.lock().remove(&serving.addr).is_some());
        fetch_to_the_end(&fetch, &serving, 11, 16).await;

        let unavailable = [
            (BlockRequest::new(1, 6).unwrap(), BlockResponseStatus::Pruned { oldest_retained: 4 }),
            (BlockRequest::new(11, 16).unwrap(), BlockResponseStatus::NotYet { latest_height: 13 }),
        ];
        assert_eq!(*sink.unavailable.lock().unwrap(), unavailable);
        assert!(sink.released().is_empty() && sink.inserted_heights().is_empty());
        // A request that brought no block moved nothing.
        assert_eq!((seen.counts(), seen.moved_from.lock().unwrap().len()), ((2, 0), 0));
        // Neither fetch counts as one that brought no block.
        assert!(!fetch.shared.brought_no_block_within(serving.addr, Duration::MAX));
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a peer which answers that it does not have the blocks of a request is not
    /// asked for a short wait, over its link or as a message, and then as any other peer: with
    /// several requests at a time.
    #[tokio::test]
    async fn a_peer_that_answers_not_yet_is_not_asked_for_a_short_wait() {
        let canned =
            |start, _| Canned::Items(vec![encode_status(BlockResponseStatus::NotYet { latest_height: start })]);
        let (serving, requesting, fetch, sink, seen) = linked(canned).await;
        let answered = Instant::now();
        fetch_to_the_end(&fetch, &serving, 11, 16).await;

        let not_asked = fetch.not_asked();
        let until = not_asked[&serving.addr];
        assert!(not_asked.len() == 1 && until > answered + NOT_YET_WAIT && until <= Instant::now() + NOT_YET_WAIT);
        offer_to_a_peer_not_asked(&fetch, &sink, &serving, 11, 16).await;
        // The peer has no link, and did not just connect: it is not asked by message either.
        requesting.links.close(serving.addr);
        eventually(|| !requesting.links.is_up(serving.addr) && !serving.links.is_up(requesting.addr)).await;
        *seen.connected_since.lock().unwrap() = None;
        offer_to_a_peer_not_asked(&fetch, &sink, &serving, 11, 16).await;
        assert_eq!(seen.counts(), (1, 0));

        // The wait has passed.
        link(&requesting, &serving, 1).await;
        let earlier = Instant::now().checked_sub(NOT_YET_WAIT).unwrap();
        fetch.shared.peers.lock().get_mut(&serving.addr).unwrap().not_yet_at = Some(earlier);
        assert!(fetch.not_asked().is_empty());
        assert!(fetch.fetch(serving.addr, 11, 16, ISSUE) && fetch.fetch(serving.addr, 16, 21, ISSUE));
        assert_eq!(fetch.num_fetching(), 2);
        eventually(|| fetch.num_fetching() == 0).await;
        assert_eq!((seen.counts(), sink.unavailable.lock().unwrap().len()), ((3, 0), 3));
        assert!(!fetch.shared.brought_no_block_within(serving.addr, Duration::MAX));
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that the wait of a peer which answers that it does not have the blocks of a request
    /// is in place when block sync is told of the answer.
    #[tokio::test]
    async fn the_wait_of_a_peer_that_answers_not_yet_is_set_when_block_sync_is_told() {
        let canned =
            |start, _| Canned::Items(vec![encode_status(BlockResponseStatus::NotYet { latest_height: start })]);
        let (serving, requesting, fetch, sink, _seen) = linked(canned).await;
        let (shared, peer_ip) = (Arc::downgrade(&fetch.shared), serving.addr);
        let waits = move || {
            shared.upgrade().unwrap().peers.lock().get(&peer_ip).is_some_and(|peer| peer.not_yet_until().is_some())
        };
        *sink.asks_when_unavailable.lock().unwrap() = Some(Box::new(waits));

        fetch_to_the_end(&fetch, &serving, 11, 16).await;
        assert_eq!(*sink.answers_when_unavailable.lock().unwrap(), [true]);
        shut_down([&serving, &requesting]).await;
    }

    #[tokio::test]
    async fn a_refused_request_is_released() {
        let (serving, requesting, fetch, sink, seen) = linked(|_, _| Canned::Refuse(Refusal::CannotServe)).await;
        fetch_to_the_end(&fetch, &serving, 1, 6).await;
        assert_eq!(sink.released(), [(1, 5)]);
        assert_eq!(seen.counts(), (0, 0));
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a request for a peer that has just connected is taken before its link is up, and
    /// is sent when the link is.
    #[tokio::test]
    async fn a_link_that_comes_up_in_time_is_waited_for() {
        let canned = |start, end| Canned::Items(blocks(start..end));
        let (serving, requesting, fetch, sink, seen) = nodes(canned, Duration::from_secs(60)).await;

        assert!(fetch.fetch(serving.addr, 1, 6, ISSUE));
        sleep(2 * LINK_POLL_INTERVAL).await;
        assert_eq!((fetch.num_fetching(), seen.counts()), (1, (0, 0)));

        open(&requesting, &serving, 1);
        eventually(|| fetch.num_fetching() == 0).await;
        assert_eq!(sink.inserted_heights(), [1, 2, 3, 4, 5]);
        assert!(sink.released().is_empty());
        assert_eq!(seen.counts(), (1, 5));
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a request for a peer without a link whose link is not expected is not taken,
    /// from the first: block sync sends it as a message. Nothing waits for a link that no end opens.
    #[tokio::test]
    async fn a_request_for_a_peer_with_no_link_expected_is_not_taken() {
        let (serving, requesting, fetch, sink, seen) =
            nodes(|start, end| Canned::Items(blocks(start..end)), LINK_WAIT).await;
        *seen.connected_since.lock().unwrap() = None;

        assert!(!fetch.fetch(serving.addr, 1, 6, ISSUE));
        assert_eq!(fetch.num_fetching(), 0);
        assert!(fetch.not_asked().is_empty());
        assert!(sink.released().is_empty());

        // The link is up all the same, as one that the peer opened late: the request is taken.
        link(&requesting, &serving, 1).await;
        fetch_to_the_end(&fetch, &serving, 1, 6).await;
        assert_eq!(sink.inserted_heights(), [1, 2, 3, 4, 5]);
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a request that waits for a link is released when the wait has passed, and at
    /// once when the peer disconnects.
    #[tokio::test]
    async fn a_link_that_does_not_come_up_is_released() {
        let link_wait = Duration::from_millis(400);
        let canned = |start, end| Canned::Items(blocks(start..end));
        let (serving, requesting, fetch, sink, seen) = nodes(canned, link_wait).await;

        let connected_at = seen.connected_since.lock().unwrap().unwrap();
        assert!(fetch.fetch(serving.addr, 1, 6, ISSUE));
        sleep(link_wait / 2).await;
        assert!(sink.released().is_empty());
        eventually(|| fetch.num_fetching() == 0).await;
        assert!(connected_at.elapsed() >= link_wait);
        assert_eq!(sink.released(), [(1, 5)]);
        assert!(sink.run_out().is_empty());

        // The wait has passed: the next request is not taken. Nor is one for a peer that is not connected.
        assert!(!fetch.fetch(serving.addr, 1, 6, ISSUE));
        assert!(!fetch.fetch(requesting.addr, 1, 6, ISSUE));
        assert_eq!(fetch.num_fetching(), 0);

        // The peer connects again, and disconnects while a request waits for its link.
        *seen.connected_since.lock().unwrap() = Some(Instant::now());
        *seen.link_wait.lock().unwrap() = Duration::from_secs(60);
        assert!(fetch.fetch(serving.addr, 6, 11, ISSUE));
        sleep(2 * LINK_POLL_INTERVAL).await;
        assert_eq!(fetch.num_fetching(), 1);
        *seen.connected_since.lock().unwrap() = None;
        eventually(|| fetch.num_fetching() == 0).await;
        assert_eq!(sink.released(), [(1, 5), (6, 10)]);
        assert_eq!(seen.counts(), (0, 0));
        // A fetch that asked nothing does not count as one that brought no block.
        assert!(fetch.shared.peers.lock().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    /// What block sync refused of the blocks the fetcher gave it: the peer and the error.
    type Refused = Arc<Mutex<Vec<(SocketAddr, String)>>>;
    type SyncFetch = LinkBlockFetch<CurrentNetwork, TestIdentity, SyncSink<CurrentNetwork, Box<dyn OnRefused>>>;

    trait OnRefused: Fn(SocketAddr, InsertBlockResponseError<CurrentNetwork>) + Send + Sync {}
    impl<F: Fn(SocketAddr, InsertBlockResponseError<CurrentNetwork>) + Send + Sync> OnRefused for F {}

    /// Block sync over a link, as [`block_sync_over`] returns it.
    struct Synced {
        serving: TestNode,
        requesting: TestNode,
        fetch: Arc<SyncFetch>,
        sync: Arc<BlockSync<CurrentNetwork>>,
        /// The ledger of block sync.
        ledger: Arc<MockLedgerService<CurrentNetwork>>,
        refused: Refused,
        /// The replies that began and the blocks block sync took.
        seen: Arc<Seen>,
    }

    /// Block sync at height 1,000 with a fetcher, whose waits are `waits`, over a link to a node
    /// with `handler`. The link carries `bulk_in_flight` requests at once. Block sync knows that
    /// node as a peer at height 1,200: it has no hash for the blocks just above its own height,
    /// so it takes the blocks that the tests make.
    async fn block_sync_over<H: Handler<TestIdentity>>(handler: Arc<H>, bulk_in_flight: u32, waits: Waits) -> Synced {
        block_sync_of(sample_sync_with_ledger(1_000), handler, bulk_in_flight, waits).await
    }

    /// As [`block_sync_over`], for the block sync and ledger given.
    async fn block_sync_of<H: Handler<TestIdentity>>(
        (sync, ledger): (BlockSync<CurrentNetwork>, Arc<MockLedgerService<CurrentNetwork>>),
        handler: Arc<H>,
        bulk_in_flight: u32,
        waits: Waits,
    ) -> Synced {
        block_sync_with((sync, ledger), node(1, handler, 4).await, bulk_in_flight, waits).await
    }

    /// As [`block_sync_of`], over a link to `serving`, which is the node 1.
    async fn block_sync_with(
        (sync, ledger): (BlockSync<CurrentNetwork>, Arc<MockLedgerService<CurrentNetwork>>),
        serving: TestNode,
        bulk_in_flight: u32,
        waits: Waits,
    ) -> Synced {
        let requesting = node(2, Arc::new(Refuse), bulk_in_flight).await;
        link(&requesting, &serving, 1).await;

        let sync = Arc::new(sync);
        add_peer(&sync, &serving);
        let (fetch, refused, seen) = fetcher_of(&sync, &requesting, waits);
        Synced { serving, requesting, fetch, sync, ledger, refused, seen }
    }

    /// Gives `sync` a fetcher over the links of `requesting`, whose waits are `waits`. Returns it
    /// with the blocks that block sync refused, and what its hooks counted.
    fn fetcher_of(
        sync: &Arc<BlockSync<CurrentNetwork>>,
        requesting: &TestNode,
        waits: Waits,
    ) -> (Arc<SyncFetch>, Refused, Arc<Seen>) {
        let (refused, seen) = (Refused::default(), Arc::new(Seen::default()));
        let on_refused: Box<dyn OnRefused> = {
            let refused = refused.clone();
            Box::new(move |peer_ip, error| refused.lock().unwrap().push((peer_ip, error.to_string())))
        };
        let hooks = seen.hooks();
        let mut fetch = LinkBlockFetch::new(requesting.links.clone(), SyncSink::new(sync, on_refused), |_| None, hooks);
        fetch.waits = waits;
        let fetch = Arc::new(fetch);
        assert!(sync.set_block_fetch(fetch.clone()));
        (fetch, refused, seen)
    }

    /// As [`block_sync_over`], over a link each to two serving nodes with the two handlers:
    /// `serving` is the first, and the second is returned beside it. Block sync knows both as
    /// peers at height 1,200, and asks a second peer for the block it needs next after
    /// `second_ask_after`.
    async fn block_sync_over_two<A: Handler<TestIdentity>, B: Handler<TestIdentity>>(
        handlers: (Arc<A>, Arc<B>),
        waits: Waits,
        second_ask_after: Duration,
    ) -> (Synced, TestNode) {
        let sync = sample_sync_that_asks_after(1_000, second_ask_after);
        let synced = block_sync_of(sync, handlers.0, 4, waits).await;
        let second = node(3, handlers.1, 4).await;
        link(&synced.requesting, &second, 3).await;
        add_peer(&synced.sync, &second);
        (synced, second)
    }

    /// Tests the second ask over links. The first peer sends block 1,001 of its reply and then
    /// nothing, and its fetch does not run out. When block sync has needed block 1,002 for the
    /// time, a pass of the request loop asks the second peer for it, and that block completes
    /// the request. The task of the first peer ends at its window and releases the height after:
    /// nothing is held against that peer, and both stay peers.
    #[tokio::test]
    async fn a_height_held_by_a_slow_peer_comes_from_another_peer() {
        let stalls = Arc::new(CannedHandler(|start, _| Canned::Stall(blocks([start]))));
        let serves = Recorded::of_blocks();
        // Every window is followed by another while block sync awaits the block.
        let waits = Waits { item: Duration::from_millis(100), item_step: 0, ..Waits::default() };
        let (synced, second) = block_sync_over_two((stalls, serves.clone()), waits, 3 * waits.item).await;
        let Synced { serving: first, requesting, fetch, sync, ledger, refused, .. } = synced;
        let issue = insert_requests_to(&sync, first.addr, 1_001..1_004);
        assert!(fetch.fetch(first.addr, 1_001, 1_004, issue));
        eventually(|| response_heights(&sync) == [1_001]).await;
        // The ledger takes block 1,001.
        ledger.advance_height();
        sync.handle_block_request_timeouts();

        // The request loop asks at the end of each pass.
        eventually(|| {
            sync.ask_another_peer_for_the_next_height();
            sync.peek_next_block(1_002).is_some()
        })
        .await;
        let came_at = Instant::now();
        assert_eq!(sender_at(&sync, 1_002), Some(second.addr));
        assert_eq!(*serves.requests.lock().unwrap(), [(1_002, 1_003)]);

        eventually(|| fetch.num_fetching() == 0).await;
        assert!(came_at.elapsed() < BLOCKS.progress / 2, "{:?}", came_at.elapsed());
        assert_eq!((response_heights(&sync), failed_heights(&sync)), (vec![1_002], vec![1_003]));
        assert!(outstanding_heights(&sync).is_empty());
        assert!(refused.lock().unwrap().is_empty() && fetch.shared.peers.lock().is_empty());
        assert!([&first, &second].iter().all(|peer| sync.get_peer_heights().contains_key(&peer.addr)));
        shut_down([&first, &second, &requesting]).await;
    }

    /// Tests a first peer that has sent nothing of its reply when its first window ends, with and
    /// without a second ask, for a request of three heights and of one. The rule of the first
    /// item marks it in every case but one: after a second ask that brought the block, with no
    /// other height awaited from it, its task ends and nothing is held against the peer. So the
    /// second ask adds no mark.
    #[tokio::test]
    async fn a_first_peer_before_its_first_item_is_marked_as_without_the_second_ask() {
        for (end, with_ask) in [(1_004, false), (1_004, true), (1_002, false), (1_002, true)] {
            // Every reply of the first peer waits at a gate that never opens.
            let silent = GateHandler::new(|_| Some(0));
            let waits = Waits { item: Duration::from_millis(500), ..Waits::default() };
            let (synced, second) =
                block_sync_over_two((silent.clone(), Recorded::of_blocks()), waits, Duration::ZERO).await;
            let Synced { serving: first, requesting, fetch, sync, refused, .. } = synced;
            let issue = insert_requests_to(&sync, first.addr, 1_001..end);
            assert!(fetch.fetch(first.addr, 1_001, end, issue));
            eventually(|| silent.requests.lock().unwrap().len() == 1).await;
            let sent_at = Instant::now();
            if with_ask {
                assert!(sync.ask_another_peer_for_the_next_height().is_some());
                eventually(|| sender_at(&sync, 1_001) == Some(second.addr)).await;
                assert!(sent_at.elapsed() < waits.item / 2, "the block came late: {:?}", sent_at.elapsed());
            }
            eventually(|| fetch.num_fetching() == 0).await;
            let is_marked = fetch.shared.marked_at(first.addr).is_some();
            assert_eq!(is_marked, !(with_ask && end == 1_002), "1,001..{end}, a second ask: {with_ask}");
            assert!(refused.lock().unwrap().is_empty());
            assert!(sync.get_peer_heights().contains_key(&first.addr));
            shut_down([&first, &second, &requesting]).await;
        }
    }

    /// Tests a second peer whose block is not the one that the request expects: block sync
    /// refuses it as any wrong block, and the peer is not asked for the wait. The request is not
    /// complete: the task of the first peer goes on, and its block completes it.
    #[tokio::test]
    async fn a_wrong_block_from_the_second_peer_is_refused_as_any_wrong_block() {
        // The first peer sends its block after gate 0. The second sends another block of the height.
        let late = vec![Step::Items(blocks([])), Step::Gate(0), Step::Items(vec![block_item(1_001)])];
        let other =
            crate::block_sync::tests::sample_block(1_001, 2_004, None, &mut snarkvm::prelude::TestRng::fixed(1_001));
        let other = encode_block_item(version_at(1_001), &other).unwrap();
        let wrong = vec![Step::Items(vec![encode_status(BlockResponseStatus::Blocks), other])];
        let (late, wrong) = (Scripted::new(vec![late]), Scripted::new(vec![wrong]));
        let (synced, second) =
            block_sync_over_two((late.clone(), wrong.clone()), Waits::default(), Duration::ZERO).await;
        let Synced { serving: first, requesting, fetch, sync, refused, .. } = synced;
        let issue = insert_requests_to(&sync, first.addr, 1_001..1_002);
        expect_hash(&sync, 1_001, block_at(1_001).hash());
        assert!(fetch.fetch(first.addr, 1_001, 1_002, issue));
        eventually(|| late.requests().len() == 1).await;

        assert!(sync.ask_another_peer_for_the_next_height().is_some());
        eventually(|| fetch.num_fetching() == 1 && !refused.lock().unwrap().is_empty()).await;
        let refused = refused.lock().unwrap().clone();
        assert!(refused.len() == 1 && refused[0].0 == second.addr && refused[0].1.contains("Invalid block hash"));
        assert_eq!(wrong.requests(), [(1_001, 1_002)]);
        let not_asked_until = fetch.shared.marked_at(second.addr).unwrap() + NO_BLOCK_WAIT;
        assert_eq!(fetch.not_asked(), HashMap::from([(second.addr, not_asked_until)]));
        assert!(response_heights(&sync).is_empty() && outstanding_heights(&sync) == [1_001]);

        late.gates[0].add_permits(1);
        eventually(|| fetch.num_fetching() == 0).await;
        assert_eq!(sender_at(&sync, 1_001), Some(first.addr));
        assert!(sync.peek_next_block(1_001).is_some() && failed_heights(&sync).is_empty());
        shut_down([&first, &second, &requesting]).await;
    }

    /// As [`block_sync_over`], for a node that serves what `canned` says, with four requests at
    /// once and the waits of a node.
    async fn block_sync(
        canned: impl Fn(u32, u32) -> Canned + Send + Sync + 'static,
    ) -> (TestNode, TestNode, Arc<SyncFetch>, Arc<BlockSync<CurrentNetwork>>, Refused, Arc<Seen>) {
        let Synced { serving, requesting, fetch, sync, refused, seen, .. } =
            block_sync_over(Arc::new(CannedHandler(canned)), 4, Waits::default()).await;
        (serving, requesting, fetch, sync, refused, seen)
    }

    /// Tells block sync of the serving node as a peer at height 1,200.
    fn add_peer(sync: &BlockSync<CurrentNetwork>, serving: &TestNode) {
        let locators = crate::locators::test_helpers::sample_block_locators(1_200);
        sync.update_peer_locators(serving.addr, &locators, Some(0)).unwrap();
    }

    /// Tests that block sync asks again for the heights that a short reply did not bring, and for
    /// no other, until it holds the block of each.
    #[tokio::test]
    async fn block_sync_plans_the_rest_of_a_short_reply_again() {
        // A reply has two blocks at most.
        let (serving, requesting, fetch, sync, refused, seen) =
            block_sync(|start, end| Canned::Items(blocks(start..end.min(start + 2)))).await;
        let service = RecordingService::default();

        let issue = insert_requests_to(&sync, serving.addr, 1_001..1_006);
        assert!(fetch.fetch(serving.addr, 1_001, 1_006, issue));
        eventually(|| fetch.num_fetching() == 0).await;
        assert_eq!(response_heights(&sync), [1_001, 1_002]);
        assert_eq!(failed_heights(&sync), [1_003, 1_004, 1_005]);

        sync.try_issuing_block_requests(&service).await;
        eventually(|| fetch.num_fetching() == 0).await;
        assert_eq!(response_heights(&sync), [1_001, 1_002, 1_003, 1_004]);
        assert_eq!(failed_heights(&sync), [1_005]);

        sync.try_issuing_block_requests(&service).await;
        eventually(|| fetch.num_fetching() == 0).await;
        assert_eq!(response_heights(&sync), [1_001, 1_002, 1_003, 1_004, 1_005]);
        assert!(failed_heights(&sync).is_empty());

        assert_eq!(seen.counts(), (3, 5));
        assert!(service.sent.lock().unwrap().is_empty() && refused.lock().unwrap().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that the task stops at a block whose request is gone, and that neither it nor block
    /// sync then releases a request of the peer.
    #[tokio::test]
    async fn a_block_whose_request_is_gone_stops_the_task() {
        let (serving, requesting, fetch, sync, refused, seen) =
            block_sync(|start, end| Canned::Items(blocks(start..end))).await;

        // Block sync has no request for block 1,003.
        let issue = insert_requests_to(&sync, serving.addr, 1_001..1_003);
        insert_requests_to(&sync, serving.addr, 1_004..1_011);
        assert!(fetch.fetch(serving.addr, 1_001, 1_006, issue));
        eventually(|| fetch.num_fetching() == 0).await;

        assert_eq!(response_heights(&sync), [1_001, 1_002]);
        assert_eq!(outstanding_heights(&sync), (1_004..1_011).collect::<Vec<_>>());
        assert!(failed_heights(&sync).is_empty() && refused.lock().unwrap().is_empty());
        // The block that block sync did not take has not moved.
        assert_eq!((seen.counts(), seen.moved_from.lock().unwrap().len()), ((1, 2), 2));
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that the task stops at a block that block sync refuses, that the node is told, and
    /// that block sync has then released the peer's requests itself.
    #[tokio::test]
    async fn a_block_that_block_sync_refuses_stops_the_task() {
        // The reply does not go on after block 1,003: a task that waits for the next block ends
        // when the link gives the reply up.
        let (serving, requesting, fetch, sync, refused, seen) =
            block_sync(|start, _| Canned::Stall(blocks(start..start + 3))).await;

        // Block sync expects another block at height 1,003.
        let issue = insert_requests_to(&sync, serving.addr, 1_001..1_006);
        insert_requests_to(&sync, serving.addr, 1_006..1_011);
        expect_hash(&sync, 1_003, block_at(1_004).hash());
        let started = Instant::now();
        assert!(fetch.fetch(serving.addr, 1_001, 1_006, issue));
        eventually(|| fetch.num_fetching() == 0).await;
        assert!(started.elapsed() < BLOCKS.progress / 2, "{:?}", started.elapsed());

        let refused = refused.lock().unwrap().clone();
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert_eq!(refused[0].0, serving.addr);
        assert_eq!(response_heights(&sync), [1_001, 1_002]);
        assert!(outstanding_heights(&sync).is_empty());
        assert_eq!(failed_heights(&sync), (1_003..1_011).collect::<Vec<_>>());
        // The block that block sync refused has not moved.
        assert_eq!((seen.counts(), seen.moved_from.lock().unwrap().len()), ((1, 2), 2));
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that the task gives its reply up at a block whose request is gone: the one request
    /// that the link carries at a time is free for the next. It releases the rest of its own
    /// request, and nothing of the request that block sync issued for those blocks since.
    #[tokio::test]
    async fn a_request_that_is_gone_stops_the_task_and_frees_its_place() {
        // The reply to the request from height 1,001 never ends.
        let canned = |start, end| match start {
            1_001 => Canned::Stall(blocks([1_001, 1_002])),
            _ => Canned::Items(blocks(start..end)),
        };
        let Synced { serving, requesting, fetch, sync, refused, seen, .. } =
            block_sync_over(Arc::new(CannedHandler(canned)), 1, Waits::default()).await;
        // Of the first request block sync awaits block 1,001. It issued the rest again.
        let issue = insert_requests_to(&sync, serving.addr, 1_001..1_002);
        let next_issue = insert_requests_to(&sync, serving.addr, 1_002..1_006);

        // The task ends sooner than the stalled reply would fail.
        let started = Instant::now();
        assert!(fetch.fetch(serving.addr, 1_001, 1_006, issue));
        eventually(|| fetch.num_fetching() == 0).await;
        assert!(started.elapsed() < BLOCKS.progress / 2, "{:?}", started.elapsed());
        assert_eq!(response_heights(&sync), [1_001]);
        assert_eq!(outstanding_heights(&sync), [1_002, 1_003, 1_004, 1_005]);
        assert!(failed_heights(&sync).is_empty());
        assert_eq!(seen.counts(), (1, 1));

        let started = Instant::now();
        assert!(fetch.fetch(serving.addr, 1_002, 1_006, next_issue));
        eventually(|| fetch.num_fetching() == 0).await;
        assert!(started.elapsed() < BLOCKS.progress / 2, "{:?}", started.elapsed());
        assert_eq!(response_heights(&sync), [1_001, 1_002, 1_003, 1_004, 1_005]);
        assert!(failed_heights(&sync).is_empty() && refused.lock().unwrap().is_empty());
        assert_eq!(seen.counts(), (2, 5));
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that block sync requests the rest of a chunk again at once, and keeps the peer, when
    /// the ledger got the first block of the chunk another way and the request for that block
    /// left alone: while the reply was awaited, and before the task asked.
    #[tokio::test]
    async fn the_rest_of_a_request_is_released_when_its_first_block_came_another_way() {
        for asked_first in [true, false] {
            // The reply waits for the gate before its status.
            let handler = GateHandler::new(|_| Some(0));
            let Synced { serving, requesting, fetch, sync, ledger, refused, seen } =
                block_sync_over(handler.clone(), 4, Waits::default()).await;
            let asked = || handler.requests.lock().unwrap().clone();
            let issue = insert_requests_to(&sync, serving.addr, 1_001..1_006);
            if asked_first {
                assert!(fetch.fetch(serving.addr, 1_001, 1_006, issue));
                eventually(|| asked().len() == 1).await;
            }

            // The ledger gets block 1,001, and the request loop removes the request for it.
            ledger.advance_height();
            sync.handle_block_request_timeouts();
            assert_eq!(outstanding_heights(&sync), [1_002, 1_003, 1_004, 1_005]);
            if !asked_first {
                // Block sync still awaits a block of the request, so the task asks for all of it.
                assert!(fetch.fetch(serving.addr, 1_001, 1_006, issue));
            }

            // The reply comes, whole. The task stops at its first block.
            handler.gate.add_permits(1);
            eventually(|| fetch.num_fetching() == 0).await;
            assert_eq!(asked(), [(1_001, 1_006)], "{asked_first}");
            assert_eq!(failed_heights(&sync), [1_002, 1_003, 1_004, 1_005], "{asked_first}");
            assert!(outstanding_heights(&sync).is_empty() && response_heights(&sync).is_empty());
            assert!(sync.get_peer_heights().contains_key(&serving.addr));
            assert!(refused.lock().unwrap().is_empty() && fetch.shared.peers.lock().is_empty());
            assert_eq!(seen.counts(), (1, 0));
            shut_down([&serving, &requesting]).await;
        }
    }

    /// A handler whose replies wait: the reply to the first request sends two blocks and then
    /// waits for `first`, and every later reply waits for `later` before its status.
    struct Gated {
        first: Arc<Semaphore>,
        later: Arc<Semaphore>,
        /// The ranges of the requests, in the order they came.
        requests: Mutex<Vec<(u32, u32)>>,
    }

    impl Handler<TestIdentity> for Arc<Gated> {
        async fn handle(&self, _peer: &Peer<TestIdentity>, _route: &'static Route, body: Bytes, place: Place) -> Reply {
            let BlockRequest { start_height: start, end_height: end } = decode_request(&body).unwrap();
            let is_first = {
                let mut requests = self.requests.lock().unwrap();
                requests.push((start, end));
                requests.len() == 1
            };
            let gated = self.clone();
            let (sender, reply) = Reply::stream(place);
            tokio::spawn(async move {
                let mut items = blocks(start..end).into_iter();
                if is_first {
                    for item in items.by_ref().take(3) {
                        sender.send(item).await.unwrap();
                    }
                    opens(&gated.first, &sender).await;
                } else {
                    opens(&gated.later, &sender).await;
                }
                for item in items {
                    if sender.send(item).await.is_err() {
                        return;
                    }
                }
            });
            reply
        }
    }

    /// Tests that a task whose blocks were requested again, from the same peer, while it waits
    /// for the rest of its reply gives block sync nothing more and releases nothing: each block
    /// is taken once, from the tasks of the new requests, and no request of the peer is released.
    #[tokio::test]
    async fn a_task_whose_blocks_were_requested_again_gives_and_releases_nothing() {
        let gated = Arc::new(Gated {
            first: Arc::new(Semaphore::new(0)),
            later: Arc::new(Semaphore::new(0)),
            requests: Default::default(),
        });
        let serving = node(1, Arc::new(gated.clone()), 4).await;
        let requesting = node(2, Arc::new(Refuse), 4).await;
        link(&requesting, &serving, 1).await;
        let sync = Arc::new(sample_sync_at_height(1_000));
        add_peer(&sync, &serving);
        let seen = Arc::new(Seen::default());
        let blocks_taken = seen.clone();
        let hooks = FetchHooks {
            request: Box::new(|| {}),
            block: Box::new(move || {
                blocks_taken.blocks.fetch_add(1, Ordering::Relaxed);
            }),
            ..FetchHooks::default()
        };
        let on_refused = |peer_ip, error: InsertBlockResponseError<CurrentNetwork>| {
            panic!("block sync refused a block of '{peer_ip}': {error}")
        };
        let fetch = LinkBlockFetch::new(requesting.links.clone(), SyncSink::new(&sync, on_refused), |_| None, hooks);
        let fetch = Arc::new(fetch);
        assert!(sync.set_block_fetch(fetch.clone()));
        let service = RecordingService::default();

        // The first task takes two blocks of its five, and waits for the third.
        let issue = insert_requests_to(&sync, serving.addr, 1_001..1_006);
        insert_requests_to(&sync, serving.addr, 1_006..1_011);
        assert!(fetch.fetch(serving.addr, 1_001, 1_006, issue));
        eventually(|| response_heights(&sync) == [1_001, 1_002]).await;

        // The peer disconnects and connects again: block sync requests the blocks 1,003 to 1,010
        // again, from the same peer, and the new tasks wait for their replies.
        sync.remove_peer(&serving.addr);
        assert_eq!(failed_heights(&sync), (1_003..1_011).collect::<Vec<_>>());
        add_peer(&sync, &serving);
        sync.try_issuing_block_requests(&service).await;
        assert!(failed_heights(&sync).is_empty());
        assert_eq!(outstanding_heights(&sync), (1_003..1_011).collect::<Vec<_>>());
        eventually(|| gated.requests.lock().unwrap().len() == 3).await;
        assert_eq!(*gated.requests.lock().unwrap(), [(1_001, 1_006), (1_003, 1_008), (1_008, 1_011)]);
        assert_eq!(fetch.num_fetching(), 3);

        // The first task gets the rest of its reply: block sync takes none of it, and still awaits
        // every block of the new requests.
        gated.first.add_permits(1);
        eventually(|| fetch.num_fetching() == 2).await;
        assert_eq!(response_heights(&sync), [1_001, 1_002]);
        assert_eq!(outstanding_heights(&sync), (1_003..1_011).collect::<Vec<_>>());
        assert!(failed_heights(&sync).is_empty());
        assert_eq!(seen.counts().1, 2);

        // The new tasks bring each block once.
        gated.later.add_permits(2);
        eventually(|| fetch.num_fetching() == 0).await;
        assert_eq!(response_heights(&sync), (1_001..1_011).collect::<Vec<_>>());
        assert!(outstanding_heights(&sync).is_empty() && failed_heights(&sync).is_empty());
        assert_eq!(seen.counts().1, 10);
        assert!(service.sent.lock().unwrap().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a request for a range that is none is not taken.
    #[tokio::test]
    async fn an_empty_range_is_not_taken() {
        let (serving, requesting, fetch, _, _) = linked(|start, end| Canned::Items(blocks(start..end))).await;
        assert!(!fetch.fetch(serving.addr, 5, 5, ISSUE));
        assert!(!fetch.fetch(serving.addr, 0, 5, ISSUE));
        assert_eq!(fetch.num_fetching(), 0);
        shut_down([&serving, &requesting]).await;
    }

    /// Block sync at `height` with a fetcher over a link to a node with `handler`. Block sync
    /// knows that node as a peer whose tip is 1,100, so it plans the blocks up to that one, none
    /// of which it has a hash for.
    async fn block_sync_below_1_100<H: Handler<TestIdentity>>(
        height: u32,
        handler: Arc<H>,
        no_block_wait: Duration,
    ) -> (TestNode, TestNode, Arc<SyncFetch>, Arc<BlockSync<CurrentNetwork>>, Refused) {
        let serving = node(1, handler, 4).await;
        let requesting = node(2, Arc::new(Refuse), 4).await;
        link(&requesting, &serving, 1).await;

        let sync = Arc::new(sample_sync_at_height(height));
        add_peer(&sync, &serving);
        cap_tip(&sync, &serving, 1_100);

        let refused = Refused::default();
        let on_refused: Box<dyn OnRefused> = {
            let refused = refused.clone();
            Box::new(move |peer_ip, error| refused.lock().unwrap().push((peer_ip, error.to_string())))
        };
        let mut fetch = LinkBlockFetch::new(
            requesting.links.clone(),
            SyncSink::new(&sync, on_refused),
            |_| None,
            FetchHooks::default(),
        );
        fetch.waits.no_block = no_block_wait;
        let fetch = Arc::new(fetch);
        assert!(sync.set_block_fetch(fetch.clone()));
        (serving, requesting, fetch, sync, refused)
    }

    /// The heights up to 1,100 whose requests are to be issued again.
    fn failed_below_1_100(sync: &BlockSync<CurrentNetwork>) -> Vec<u32> {
        failed_heights(sync).into_iter().filter(|height| *height <= 1_100).collect()
    }

    /// A handler with a gate. `before_the_gate` says, by the start of a request, how many items of
    /// its reply are sent before the gate gives a permit: the rest and the end of the reply come
    /// after it. A reply for which it says `None` is whole. `items` are those of the reply to a
    /// request for a range.
    struct GateHandler {
        before_the_gate: fn(u32) -> Option<usize>,
        items: fn(u32, u32) -> Vec<Bytes>,
        gate: Arc<Semaphore>,
        /// The ranges of the requests, in the order they came.
        requests: Mutex<Vec<(u32, u32)>>,
    }

    impl GateHandler {
        /// A handler whose replies are the status and every block of the range.
        fn new(before_the_gate: fn(u32) -> Option<usize>) -> Arc<Self> {
            Self::with_items(before_the_gate, |start, end| blocks(start..end))
        }

        fn with_items(before_the_gate: fn(u32) -> Option<usize>, items: fn(u32, u32) -> Vec<Bytes>) -> Arc<Self> {
            Arc::new(Self { before_the_gate, items, gate: Arc::new(Semaphore::new(0)), requests: Default::default() })
        }
    }

    impl Handler<TestIdentity> for GateHandler {
        async fn handle(&self, _peer: &Peer<TestIdentity>, _route: &'static Route, body: Bytes, place: Place) -> Reply {
            let BlockRequest { start_height: start, end_height: end } = decode_request(&body).unwrap();
            self.requests.lock().unwrap().push((start, end));
            let items = (self.items)(start, end);
            let Some(before_the_gate) = (self.before_the_gate)(start) else {
                return Reply::items(items);
            };
            let (sender, reply) = Reply::stream(place);
            let gate = self.gate.clone();
            tokio::spawn(async move {
                let mut items = items.into_iter();
                for item in items.by_ref().take(before_the_gate) {
                    if sender.send(item).await.is_err() {
                        return;
                    }
                }
                opens(&gate, &sender).await;
                for item in items {
                    if sender.send(item).await.is_err() {
                        return;
                    }
                }
            });
            reply
        }
    }

    /// Tests that block sync does not time out the rest of a chunk whose task still reads its reply,
    /// although blocks of later chunks have come from the same peer since: the chunk is requested
    /// once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_chunk_that_is_still_read_is_not_timed_out() {
        // The reply to the first chunk waits at the gate after its status and two blocks.
        let handler = GateHandler::new(|start| (start == 1_051).then_some(3));
        let gate = handler.gate.clone();
        let (serving, requesting, fetch, sync, refused) =
            block_sync_below_1_100(1_050, handler.clone(), NO_BLOCK_WAIT).await;
        let service = RecordingService::unlimited();

        // Of ten chunks every block arrives but the last three of the first chunk.
        sync.try_issuing_block_requests(&service).await;
        eventually(|| response_heights(&sync).len() == 47 && fetch.num_fetching() == 1).await;

        // More than the request timeout passes. The peer has answered later requests since.
        age_requests(&sync, serving.addr, Duration::from_secs(61));
        sync.handle_block_request_timeouts();
        assert!(failed_below_1_100(&sync).is_empty());
        assert_eq!(outstanding_heights(&sync), [1_053, 1_054, 1_055]);
        // The next pass requests nothing.
        sync.try_issuing_block_requests(&service).await;
        assert_eq!(fetch.num_fetching(), 1);

        // The rest of the reply comes.
        gate.add_permits(1);
        eventually(|| fetch.num_fetching() == 0).await;
        assert_eq!(response_heights(&sync), (1_051..=1_100).collect::<Vec<_>>());
        let mut requests = handler.requests.lock().unwrap().clone();
        requests.sort();
        assert_eq!(requests, (1_051..1_100).step_by(5).map(|start| (start, start + 5)).collect::<Vec<_>>());
        assert!(refused.lock().unwrap().is_empty() && service.sent.lock().unwrap().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a reply that stops coming, inside the blocks or before them, is given up when
    /// too little of it has come in the item wait, sooner than the link gives it up. Inside the
    /// blocks the peer has let the fetch run out from there on. Before the first item it has
    /// not: the request is released, and the fetch brought no block.
    #[tokio::test]
    async fn a_reply_that_stops_coming_has_run_out_after_the_item_wait() {
        // From height 1: the status and two blocks, then nothing. From 11: the status, which the
        // serving node holds back for the next item, so nothing comes.
        let canned = |start, _| Canned::Stall(blocks(start..start + if start == 1 { 2 } else { 0 }));
        let (serving, requesting, mut fetch, sink, seen) = linked(canned).await;
        fetch.waits.item = Duration::from_millis(300);

        let started = Instant::now();
        fetch_to_the_end(&fetch, &serving, 1, 6).await;
        assert_eq!(sink.inserted_heights(), [1, 2]);
        assert_eq!(sink.run_out(), [(3, 5)]);
        // The peer is not asked for a while, although the fetch brought blocks: the test forgets
        // that, for the next request to be taken.
        assert!(fetch.shared.peers.lock().remove(&serving.addr).is_some());
        fetch_to_the_end(&fetch, &serving, 11, 16).await;
        assert_eq!((sink.run_out(), sink.released()), (vec![(3, 5)], vec![(11, 15)]));
        assert!(fetch.shared.brought_no_block_within(serving.addr, NO_BLOCK_WAIT));
        assert!(started.elapsed() < BLOCKS.progress / 2, "{:?}", started.elapsed());
        assert_eq!(seen.counts(), (2, 2));
        shut_down([&serving, &requesting]).await;
    }

    /// Waits in windows of 20 ms, with a step of 100 bytes, for an item that `at_window_end`
    /// may send: it is called with the number of each window that ends without the item, and
    /// with the count of the bytes that have arrived, and returns whether the item is wanted.
    /// Returns how the wait ended, how many windows ended without the item, and how many of
    /// them were told as ones in which a step arrived.
    async fn wait_in_windows(
        at_window_end: impl Fn(usize, &AtomicU64, &mut Option<oneshot::Sender<u8>>) -> bool,
    ) -> (Windowed<u8>, usize, usize) {
        let (window, received, windows) = (Duration::from_millis(20), AtomicU64::new(0), AtomicUsize::new(0));
        let steps = AtomicUsize::new(0);
        let on_step = || {
            steps.fetch_add(1, Ordering::Relaxed);
        };
        let (sender, item) = oneshot::channel();
        let sender = Mutex::new(Some(sender));
        let wanted = || {
            let ended = windows.fetch_add(1, Ordering::Relaxed) + 1;
            std::future::ready(at_window_end(ended, &received, &mut sender.lock().unwrap()))
        };
        let started = Instant::now();
        let ended = in_windows(async { item.await.unwrap() }, &received, window, 100, wanted, on_step).await;
        let windows = windows.load(Ordering::Relaxed);
        assert!(started.elapsed() >= window * windows as u32, "{windows} windows in {:?}", started.elapsed());
        (ended, windows, steps.load(Ordering::Relaxed))
    }

    /// Tests that the wait for an item starts again at the end of each window in which a step of
    /// bytes arrived, and that each such window is told: the item comes after ten windows.
    #[tokio::test]
    async fn an_item_that_keeps_arriving_is_waited_for() {
        let ended = wait_in_windows(|window, received, sender| {
            received.fetch_add(100, Ordering::Relaxed);
            if window == 10 {
                sender.take().unwrap().send(7).unwrap();
            }
            true
        });
        assert_eq!(ended.await, (Windowed::Came(7), 10, 10));
    }

    /// Tests that the wait for an item is over at the end of the first window in which less than
    /// a step of bytes arrived, and not before. That window is not told as one with a step.
    #[tokio::test]
    async fn an_item_that_arrives_below_the_step_has_run_out() {
        let ended = wait_in_windows(|window, received, _| {
            received.fetch_add(if window < 3 { 100 } else { 99 }, Ordering::Relaxed);
            true
        });
        assert_eq!(ended.await, (Windowed::Stopped, 3, 2));
        // Bytes that arrived in an earlier window do not count for a later one.
        let ended = wait_in_windows(|window, received, _| {
            received.fetch_add(if window == 1 { 250 } else { 0 }, Ordering::Relaxed);
            true
        });
        assert_eq!(ended.await, (Windowed::Stopped, 2, 1));
    }

    /// Tests that the wait for an item is over at the end of a window when the item is no
    /// longer wanted, although its bytes arrive: that window is not told as one with a step.
    #[tokio::test]
    async fn an_item_that_is_not_wanted_is_given_up_at_the_end_of_a_window() {
        let ended = wait_in_windows(|window, received, _| {
            received.fetch_add(100, Ordering::Relaxed);
            window < 2
        });
        assert_eq!(ended.await, (Windowed::Unwanted, 2, 1));
    }

    /// Tests that a task ends at the end of a window of its wait for a block when block sync no
    /// longer awaits its blocks: it releases the heights after that block, which changes nothing
    /// where they are gone, and its peer has not let the fetch run out.
    #[tokio::test]
    async fn a_task_whose_heights_are_gone_ends_at_the_window() {
        // The status and block 1, then nothing.
        let (serving, requesting, mut fetch, sink, _) = linked(|start, _| Canned::Stall(blocks([start]))).await;
        // Every window is followed by another while block sync awaits the blocks.
        fetch.waits = Waits { item: Duration::from_millis(100), item_step: 0, ..fetch.waits };

        let started = Instant::now();
        assert!(fetch.fetch(serving.addr, 1, 6, ISSUE));
        eventually(|| sink.inserted_heights() == [1]).await;
        sleep(3 * fetch.waits.item).await;
        assert_eq!(fetch.num_fetching(), 1);
        sink.gone.store(true, Ordering::Relaxed);
        eventually(|| fetch.num_fetching() == 0).await;
        assert!(started.elapsed() < BLOCKS.progress / 2, "{:?}", started.elapsed());
        assert_eq!((sink.released(), sink.run_out()), (vec![(3, 5)], vec![]));
        assert!(fetch.shared.peers.lock().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    /// Tests a task that waits for block 1,002 of the blocks 1,001 to 1,005 when the ledger gets
    /// that block another way: the task ends at the end of a window, although block sync still
    /// awaits the three blocks after it. They are released, and nothing is held against the peer.
    #[tokio::test]
    async fn a_task_ends_at_the_window_when_the_block_it_reads_came_another_way() {
        // The status and block 1,001, then nothing.
        let handler = Arc::new(CannedHandler(|start, _| Canned::Stall(blocks([start]))));
        // Every window is followed by another while block sync awaits the block.
        let waits = Waits { item: Duration::from_millis(100), item_step: 0, ..Waits::default() };
        let Synced { serving, requesting, fetch, sync, ledger, refused, .. } = block_sync_over(handler, 4, waits).await;
        let issue = insert_requests_to(&sync, serving.addr, 1_001..1_006);
        assert!(fetch.fetch(serving.addr, 1_001, 1_006, issue));
        eventually(|| response_heights(&sync) == [1_001]).await;
        sleep(3 * waits.item).await;
        assert_eq!(fetch.num_fetching(), 1);

        // The ledger gets the blocks 1,001 and 1,002, and the request loop removes their requests.
        (0..2).for_each(|_| ledger.advance_height());
        sync.handle_block_request_timeouts();
        assert_eq!(outstanding_heights(&sync), [1_003, 1_004, 1_005]);
        let removed_at = Instant::now();
        eventually(|| fetch.num_fetching() == 0).await;
        assert!(removed_at.elapsed() < BLOCKS.progress / 2, "{:?}", removed_at.elapsed());
        assert_eq!(failed_heights(&sync), [1_003, 1_004, 1_005]);
        assert!(outstanding_heights(&sync).is_empty() && sync.get_peer_heights().contains_key(&serving.addr));
        assert!(refused.lock().unwrap().is_empty() && fetch.shared.peers.lock().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    /// Tests the windows on the bytes of a real reply: an item far larger than the step, which
    /// takes more than one window to arrive over a link, is waited for. The task gets it whole:
    /// it is not a block, so the reply ends as an invalid one after block 1, and has not run out.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_large_item_that_keeps_arriving_over_a_link_is_waited_for() {
        const ITEM_BYTES: usize = 96 * 1024 * 1024;
        let canned = |start, _| {
            let mut items = blocks([start]);
            items.push(Bytes::from(vec![7u8; ITEM_BYTES]));
            Canned::Items(items)
        };
        let (serving, requesting, mut fetch, sink, seen) = linked(canned).await;
        fetch.waits = Waits { item: Duration::from_millis(20), item_step: 64 * 1024, ..fetch.waits };

        fetch_to_the_end(&fetch, &serving, 1, 6).await;
        // The sink is asked once before the request, and at the end of each window without an item.
        let windows = sink.num_awaited.load(Ordering::Relaxed) - 1;
        assert!(windows >= 1, "the item came within its first window: the test says nothing");
        // Bytes moved over the link of the peer with block 1, and in each of those windows.
        assert_eq!(*seen.moved_from.lock().unwrap(), vec![serving.addr; 1 + windows]);
        assert_eq!(sink.inserted_heights(), [1]);
        assert!(sink.run_out().is_empty(), "the peer let the fetch run out: {:?}", sink.run_out());
        assert_eq!(sink.released(), [(2, 5)]);
        // The fetch brought a block: nothing is held against the peer.
        assert!(!fetch.shared.brought_no_block_within(serving.addr, Duration::MAX));
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a reply which fails says nothing of its peer once block sync no longer awaits
    /// its blocks. The serving node cuts the reply before a block of it has come, on a link that
    /// stays up: the peer is marked if the request is still there, and not if it was released.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_error_of_a_fetch_that_is_no_longer_awaited_sets_no_mark() {
        for is_awaited in [true, false] {
            // The status, which waits for the next item, and after the gate the item of the cut.
            let cut = |_, _| vec![encode_status(BlockResponseStatus::Blocks), item_that_cuts_the_reply()];
            let handler = GateHandler::with_items(|_| Some(1), cut);
            let serving = node_with_routes(1, handler.clone(), 4, SMALL_ITEM_ROUTES).await;
            let Synced { serving, requesting, fetch, sync, refused, .. } =
                block_sync_with(sample_sync_with_ledger(1_000), serving, 4, Waits::default()).await;
            let issue = insert_requests_to(&sync, serving.addr, 1_001..1_006);
            assert!(fetch.fetch(serving.addr, 1_001, 1_006, issue));
            eventually(|| handler.requests.lock().unwrap().len() == 1).await;
            if !is_awaited {
                sync.release_block_requests(serving.addr, issue, 1_001..1_006);
            }

            handler.gate.add_permits(1);
            eventually(|| fetch.num_fetching() == 0).await;
            let stats = serving.links.link_stats(requesting.addr).unwrap();
            assert_eq!((stats.replies_cut_item_too_large, requesting.links.is_up(serving.addr)), (1, true));
            assert_eq!(fetch.shared.marked_at(serving.addr).is_some(), is_awaited);
            assert!(refused.lock().unwrap().is_empty() && sync.get_peer_heights().contains_key(&serving.addr));
            shut_down([&serving, &requesting]).await;
        }
    }

    /// Tests the same for a reply that stops after a block, which the link gives up at the
    /// `progress` of the route. Where block sync still awaits the next block, the peer has let
    /// the fetch run out: it is marked and removed. Where the rest of the request was released,
    /// it is neither.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_request_that_times_out_when_no_longer_awaited_sets_no_mark() {
        let times_out = |is_awaited: bool| async move {
            let (serving, requesting, fetch, sync, refused, _) =
                block_sync(|start, _| Canned::Stall(blocks([start]))).await;
            let issue = insert_requests_to(&sync, serving.addr, 1_001..1_006);
            let started = Instant::now();
            assert!(fetch.fetch(serving.addr, 1_001, 1_006, issue));
            eventually(|| response_heights(&sync) == [1_001]).await;
            if !is_awaited {
                sync.release_block_requests(serving.addr, issue, 1_002..1_006);
            }

            eventually(|| fetch.num_fetching() == 0).await;
            assert!(started.elapsed() >= BLOCKS.progress, "{:?}", started.elapsed());
            assert_eq!(fetch.shared.marked_at(serving.addr).is_some(), is_awaited);
            assert_eq!(sync.get_peer_heights().contains_key(&serving.addr), !is_awaited);
            assert!(refused.lock().unwrap().is_empty() && requesting.links.is_up(serving.addr));
            shut_down([&serving, &requesting]).await;
        };
        tokio::join!(times_out(true), times_out(false));
    }

    /// Tests that a peer which sends nothing for blocks that no other peer brings is marked at
    /// the end of each fetch, and that the time for which it is not asked doubles. Block sync
    /// awaits the blocks throughout, and asks no other way.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_silent_peer_whose_blocks_are_still_awaited_is_marked_and_its_wait_doubles() {
        const NO_BLOCK: Duration = Duration::from_secs(1);
        let waits = Waits { item: Duration::from_millis(100), no_block: NO_BLOCK, ..Waits::default() };
        let handler = Arc::new(CannedHandler(|_, _| Canned::Stall(vec![])));
        let Synced { serving, requesting, fetch, sync, refused, seen, .. } = block_sync_over(handler, 4, waits).await;
        // One chunk is all that block sync plans.
        cap_tip(&sync, &serving, 1_005);
        let service = RecordingService::unlimited();

        // The request loop runs while the test looks at the end of the first two fetches.
        let fetches = async {
            let mut marks = vec![];
            for (fetches, wait) in [(1, NO_BLOCK), (2, 2 * NO_BLOCK)] {
                eventually(|| seen.counts().0 == fetches && fetch.num_fetching() == 0).await;
                let marked_at = fetch.shared.marked_at(serving.addr).unwrap();
                assert_eq!(fetch.not_asked(), HashMap::from([(serving.addr, marked_at + wait)]));
                // The chunk is released, to be planned again.
                assert!(failed_heights(&sync).starts_with(&[1_001, 1_002, 1_003, 1_004, 1_005]));
                marks.push(marked_at);
            }
            marks
        };
        let marks = tokio::select! {
            marks = fetches => marks,
            _ = run_request_loop(&sync, &service, Duration::from_secs(60), || {}) => panic!("no two fetches ended"),
        };
        assert!(marks[1] >= marks[0] + NO_BLOCK, "{marks:?}");
        assert!(service.sent.lock().unwrap().is_empty() && refused.lock().unwrap().is_empty());
        assert!(sync.get_peer_heights().contains_key(&serving.addr) && requesting.links.is_up(serving.addr));
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a fetch which fails with its link marks its peer whether or not block sync
    /// still awaits its blocks, and that the mark outlives the link. The peer sends nothing, its
    /// link is closed, and block sync removes it, which releases its request: in the order of a
    /// node, where the task may find the request there or released, and in the other, where it
    /// finds it released.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_fetch_that_fails_with_its_link_marks_its_peer_whatever_block_sync_awaits() {
        for closes_first in [true, false] {
            let asked = Arc::new(AtomicUsize::new(0));
            let counted = asked.clone();
            let handler = Arc::new(CannedHandler(move |_, _| {
                counted.fetch_add(1, Ordering::Relaxed);
                Canned::Stall(vec![])
            }));
            let Synced { serving, requesting, fetch, sync, refused, .. } =
                block_sync_over(handler, 4, Waits::default()).await;
            let service = RecordingService::unlimited();
            let issue = insert_requests_to(&sync, serving.addr, 1_001..1_006);
            assert!(fetch.fetch(serving.addr, 1_001, 1_006, issue));
            eventually(|| asked.load(Ordering::Relaxed) == 1).await;

            if closes_first {
                requesting.links.close(serving.addr);
                sync.remove_peer(&serving.addr);
            } else {
                sync.remove_peer(&serving.addr);
                assert!(outstanding_heights(&sync).is_empty());
                requesting.links.close(serving.addr);
            }
            eventually(|| fetch.num_fetching() == 0).await;
            let marked_at = fetch.shared.marked_at(serving.addr).expect("the peer is marked");

            // The peer connects again: it is not asked before the wait has passed.
            link(&requesting, &serving, 1).await;
            add_peer(&sync, &serving);
            assert_eq!(fetch.not_asked(), HashMap::from([(serving.addr, marked_at + NO_BLOCK_WAIT)]));
            assert_eq!(sync.try_issuing_block_requests(&service).await, Some(marked_at + NO_BLOCK_WAIT));
            assert_eq!(asked.load(Ordering::Relaxed), 1);
            assert!(service.sent.lock().unwrap().is_empty() && refused.lock().unwrap().is_empty());
            shut_down([&serving, &requesting]).await;
        }
    }

    /// Tests that the wait for the first item of a reply does not start again: a first item that
    /// keeps arriving is given up at the end of its first window. That is a fetch which brought
    /// no block, and not one that the peer let run out.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_first_item_that_keeps_arriving_is_given_up_at_the_end_of_its_window() {
        const ITEM_BYTES: usize = 64 * 1024 * 1024;
        let (serving, requesting, mut fetch, sink, _) =
            linked(|_, _| Canned::Items(vec![Bytes::from(vec![7u8; ITEM_BYTES])])).await;
        fetch.waits = Waits { item: Duration::from_millis(5), item_step: 64 * 1024, ..fetch.waits };

        fetch_to_the_end(&fetch, &serving, 1, 6).await;
        // The sink is asked once before the request, at the end of each window without an item,
        // and once before the peer is marked.
        assert_eq!(sink.num_awaited.load(Ordering::Relaxed), 3);
        assert!(sink.inserted_heights().is_empty() && sink.run_out().is_empty());
        assert_eq!(sink.released(), [(1, 5)]);
        assert!(fetch.shared.brought_no_block_within(serving.addr, NO_BLOCK_WAIT));
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a reply which the link gives up, because nothing of it came for the `progress`
    /// of the route, counts as one that the peer let run out. A node waits longer for an item
    /// than that, so this is how the reply of a silent peer ends.
    #[tokio::test]
    async fn a_reply_that_the_link_gives_up_has_run_out() {
        const { assert!(BLOCKS.progress.as_secs() < ITEM_WAIT.as_secs()) };
        let (serving, requesting, fetch, sink, seen) = linked(|start, _| Canned::Stall(blocks([start]))).await;

        let started = Instant::now();
        fetch_to_the_end(&fetch, &serving, 1, 6).await;
        assert!(started.elapsed() >= BLOCKS.progress, "{:?}", started.elapsed());
        assert_eq!(sink.inserted_heights(), [1]);
        assert_eq!(sink.run_out(), [(2, 5)]);
        assert!(sink.released().is_empty());
        assert!(fetch.shared.brought_no_block_within(serving.addr, NO_BLOCK_WAIT));
        assert_eq!(seen.counts(), (1, 1));
        shut_down([&serving, &requesting]).await;
    }

    /// Tests what each failure of a request says of the peer. It let the fetch run out only at the
    /// `progress` of the route in a reply of which an item has come. The want of a link, of room
    /// on this node, or of a place on the peer, says nothing.
    #[test]
    fn only_a_reply_that_stops_has_run_out() {
        let errors = || {
            [
                RequestError::NoLink,
                RequestError::Busy,
                RequestError::Refused(Refusal::CannotServe),
                RequestError::Refused(Refusal::NoPlace),
                RequestError::Deadline,
                RequestError::Share,
                RequestError::Budget,
                RequestError::TooLarge,
                RequestError::Malformed,
                RequestError::Link(io::ErrorKind::ConnectionReset.into()),
                RequestError::Invalid(String::new()),
            ]
        };
        for error in errors() {
            let (before_an_item, after_an_item) = match error {
                RequestError::NoLink | RequestError::Busy | RequestError::Share | RequestError::Budget => {
                    (End::Quiet, End::Quiet)
                }
                RequestError::Deadline => (End::Short, End::RanOut),
                RequestError::Refused(Refusal::NoPlace) => (End::Quiet, End::Quiet),
                _ => (End::Short, End::Short),
            };
            assert_eq!((End::of(&error, false), End::of(&error, true)), (before_an_item, after_an_item), "{error}");
        }
    }

    /// Makes the tip that block sync knows of the serving node `tip`, in place of 1,200.
    fn cap_tip(sync: &BlockSync<CurrentNetwork>, serving: &TestNode, tip: u32) {
        insert_requests_to(sync, serving.addr, tip + 1..tip + 2);
        let not_yet = BlockResponseStatus::NotYet { latest_height: tip };
        sync.insert_block_unavailable(serving.addr, BlockRequest::new(tip + 1, tip + 6).unwrap(), not_yet);
    }

    /// Tests that block sync removes a peer that lets a fetch run out, although the peer gave a
    /// block of each of its replies, and that the peer then gets no block request for a while,
    /// over its link or as a message.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_peer_that_lets_a_fetch_run_out_is_removed_from_block_sync() {
        // Each reply is its status and its first block, and then nothing.
        let handler = Arc::new(CannedHandler(|start, _| Canned::Stall(blocks([start]))));
        let waits = Waits { item: Duration::from_millis(300), ..Waits::default() };
        let Synced { serving, requesting, fetch, sync, refused, seen, .. } = block_sync_over(handler, 4, waits).await;
        cap_tip(&sync, &serving, 1_020);
        let service = RecordingService::unlimited();

        // Block sync plans four chunks. The first reply that stops has the peer removed.
        sync.try_issuing_block_requests(&service).await;
        eventually(|| fetch.num_fetching() == 0).await;
        assert!(!sync.get_peer_heights().contains_key(&serving.addr));
        assert!(outstanding_heights(&sync).is_empty());
        let (requests, blocks) = seen.counts();
        assert!((1..=4).contains(&requests) && blocks <= requests, "{requests}, {blocks}");
        assert_eq!(response_heights(&sync).len(), blocks);
        assert!(service.sent.lock().unwrap().is_empty() && refused.lock().unwrap().is_empty());

        // The locators of the peer come again. Block sync requests nothing of it.
        add_peer(&sync, &serving);
        assert!(sync.try_issuing_block_requests(&service).await.is_some());
        assert!(service.sent.lock().unwrap().is_empty());
        assert_eq!((fetch.num_fetching(), seen.counts().0), (0, requests));
        shut_down([&serving, &requesting]).await;
    }

    /// The heights that a [`slow_handler`] has read.
    type Reads = Arc<Mutex<Vec<u32>>>;

    /// A serving handler over a ledger at 1,200 whose read of the block at a height takes the
    /// time that `slow` gives for it, and its reads.
    fn slow_handler(
        slow: impl Fn(u32) -> Duration + Send + Sync + 'static,
    ) -> (Arc<BlocksHandler<CurrentNetwork>>, Reads) {
        let reads = Reads::default();
        let get_block = {
            let reads = Arc::downgrade(&reads);
            move |height| {
                // A read ends early once the test has dropped the reads: its runtime waits for it.
                let until = Instant::now() + slow(height);
                while Instant::now() < until && reads.strong_count() > 0 {
                    std::thread::sleep(Duration::from_millis(10));
                }
                if let Some(reads) = reads.upgrade() {
                    reads.lock().unwrap().push(height);
                }
                Ok(block_at(height))
            }
        };
        let handler = BlocksHandler::for_test(1_200, None, MAX_REPLY_BLOCK_BYTES, BLOCKS.max_item_bytes, get_block);
        (Arc::new(handler), reads)
    }

    fn is_read(reads: &Reads, height: u32) -> bool {
        reads.lock().unwrap().contains(&height)
    }

    /// Block sync over a link to an honest node with the blocks up to 1,020, whose read of the
    /// block at `slow_height` takes longer than the `progress` of the route, and the service of
    /// its request loop. One pass has run and its tasks have ended, before that read has: the
    /// fetch of that block is given up and its peer is not asked for a while, with its link up.
    async fn sync_until_a_slow_read_is_given_up(slow_height: u32) -> (Synced, RecordingService) {
        let slow_for = BLOCKS.progress + Duration::from_secs(3);
        let (handler, reads) =
            slow_handler(move |height| if height == slow_height { slow_for } else { Duration::ZERO });
        let synced = block_sync_over(handler, 4, Waits::default()).await;
        let Synced { serving, requesting, fetch, sync, refused, .. } = &synced;
        cap_tip(sync, serving, 1_020);
        let service = RecordingService::unlimited();

        let started = Instant::now();
        sync.try_issuing_block_requests(&service).await;
        eventually(|| fetch.num_fetching() == 0).await;
        assert!(started.elapsed() < slow_for && !is_read(&reads, slow_height), "{:?}", started.elapsed());
        assert!(fetch.shared.brought_no_block_within(serving.addr, NO_BLOCK_WAIT));
        assert!(requesting.links.is_up(serving.addr) && refused.lock().unwrap().is_empty());
        (synced, service)
    }

    /// Tests an honest serving node whose read of the first block of a request takes longer than
    /// the `progress` of the route. The fetch brought no block, so the peer is not asked for a
    /// while: block sync keeps it, and the other replies bring their blocks.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_slow_read_of_the_first_block_marks_and_keeps_the_honest_peer() {
        let (Synced { serving, requesting, sync, .. }, service) = sync_until_a_slow_read_is_given_up(1_001).await;
        assert!(sync.get_peer_heights().contains_key(&serving.addr));
        assert_eq!(response_heights(&sync), (1_006..=1_020).collect::<Vec<_>>());
        assert!((1_001..=1_005).all(|height| failed_heights(&sync).contains(&height)));
        // The next pass waits for the peer, and sends no message.
        assert!(sync.try_issuing_block_requests(&service).await.is_some());
        assert!(service.sent.lock().unwrap().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    /// Tests an honest serving node whose read of a later block of a request takes longer than
    /// the `progress` of the route: it has let the fetch run out, and block sync removes it
    /// before the block is read. A serving node has to read each block after the first of a
    /// reply within `progress`: that is a limit of the route as it is.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_slow_read_of_a_later_block_removes_the_honest_peer() {
        let (Synced { serving, requesting, sync, .. }, service) = sync_until_a_slow_read_is_given_up(1_002).await;
        assert!(!sync.get_peer_heights().contains_key(&serving.addr));
        // Its locators come again: block sync waits for the peer, and sends no message.
        add_peer(&sync, &serving);
        assert!(sync.try_issuing_block_requests(&service).await.is_some());
        assert!(service.sent.lock().unwrap().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a fetch which runs out removes the peer under its other reply, which brings
    /// blocks, and that the task of that reply ends at the end of its window: it does not wait
    /// for the item that it is in.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_fetch_that_runs_out_ends_the_other_tasks_of_its_peer_within_a_window() {
        // The second block of the first chunk is not read within `progress`. The second chunk
        // brings two blocks in that time, the first within a window, and its third takes longer
        // than the test: the windows of the wait for it end a second before the first chunk runs
        // out, and three seconds after.
        let (handler, reads) = slow_handler(|height| match height {
            1_002 => BLOCKS.progress + Duration::from_secs(3),
            1_006 => Duration::from_secs(1),
            1_007 => Duration::from_secs(4),
            1_008 => Duration::from_secs(20),
            _ => Duration::ZERO,
        });
        // Every window is followed by another while block sync awaits the blocks.
        let window = Duration::from_secs(4);
        let waits = Waits { item: window, item_step: 0, ..Waits::default() };
        let Synced { serving, requesting, fetch, sync, .. } = block_sync_over(handler, 4, waits).await;
        cap_tip(&sync, &serving, 1_020);
        let service = RecordingService::unlimited();

        sync.try_issuing_block_requests(&service).await;
        eventually(|| !sync.get_peer_heights().contains_key(&serving.addr)).await;
        let (removed, had) = (Instant::now(), response_heights(&sync));
        assert!(had.contains(&1_006) && had.contains(&1_007) && !had.contains(&1_008), "{had:?}");
        // The task that ran out ends, and the task of the second chunk waits for block 1,008.
        eventually(|| fetch.num_fetching() == 1).await;
        eventually(|| fetch.num_fetching() == 0).await;
        assert!(removed.elapsed() < window + Duration::from_secs(1), "{:?}", removed.elapsed());
        assert!(!is_read(&reads, 1_008));
        assert!(!response_heights(&sync).contains(&1_008) && failed_heights(&sync).contains(&1_008));
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that the fetcher has four requests in flight to a peer at most, that a task which
    /// waits for one of these places longer than the item wait releases its request, and that a
    /// task whose request is gone when it gets its place sends nothing.
    #[tokio::test]
    async fn a_task_waits_for_its_place_before_it_sends() {
        assert_eq!(IN_FLIGHT, snarkos_node_transport::Config::default().bulk_in_flight as usize);
        // Every reply waits for the gate before its status.
        let handler = GateHandler::new(|_| Some(0));
        let gate = handler.gate.clone();
        let serving = node(1, handler.clone(), 8).await;
        let requesting = node(2, Arc::new(Refuse), 8).await;
        link(&requesting, &serving, 1).await;
        let sink = Arc::new(Recorder { peer_ip: Some(serving.addr), ..Default::default() });
        let mut fetch: Fetch =
            LinkBlockFetch::new(requesting.links.clone(), sink.clone(), |_| None, FetchHooks::default());

        // Six requests: the link would carry them all at once, and the fetcher sends four.
        for start in [1, 6, 11, 16, 21] {
            assert!(fetch.fetch(serving.addr, start, start + 5, ISSUE));
        }
        fetch.waits.item = Duration::from_millis(300);
        assert!(fetch.fetch(serving.addr, 26, 31, ISSUE));
        eventually(|| handler.requests.lock().unwrap().len() == 4).await;

        // The sixth gives up its wait for a place, and releases its request.
        eventually(|| fetch.num_fetching() == 5).await;
        assert_eq!((sink.released(), sink.run_out()), (vec![(26, 30)], vec![]));
        assert_eq!(handler.requests.lock().unwrap().len(), 4);
        // It asked nothing, so it does not count as a fetch that brought no block.
        assert!(!fetch.shared.brought_no_block_within(serving.addr, Duration::MAX));

        // Block sync gives the fifth request up. The four replies come: the fifth task gets its
        // place, and ends without a request and without a release.
        sink.gone.store(true, Ordering::Relaxed);
        gate.add_permits(4);
        eventually(|| fetch.num_fetching() == 0).await;
        let mut inserted = sink.inserted_heights();
        inserted.sort();
        assert_eq!(inserted, (1..21).collect::<Vec<_>>());
        assert_eq!(sink.released(), [(26, 30)]);
        let mut requests = handler.requests.lock().unwrap().clone();
        requests.sort();
        assert_eq!(requests, [(1, 6), (6, 11), (11, 16), (16, 21)]);
        shut_down([&serving, &requesting]).await;
    }

    /// Answers each request after `delay` with what `answer` says, and records its range.
    struct Recorded {
        delay: Duration,
        answer: fn(u32, u32) -> Canned,
        requests: Mutex<Vec<(u32, u32)>>,
    }

    impl Recorded {
        /// A handler that answers each request at once with its blocks.
        fn of_blocks() -> Arc<Self> {
            let answer = |start, end| Canned::Items(blocks(start..end));
            Arc::new(Self { delay: Duration::ZERO, answer, requests: Default::default() })
        }
    }

    impl Handler<TestIdentity> for Recorded {
        async fn handle(
            &self,
            _peer: &Peer<TestIdentity>,
            _route: &'static Route,
            body: Bytes,
            _place: Place,
        ) -> Reply {
            let request = decode_request(&body).unwrap();
            self.requests.lock().unwrap().push((request.start_height, request.end_height));
            sleep(self.delay).await;
            match (self.answer)(request.start_height, request.end_height) {
                Canned::Refuse(refusal) => Reply::refused(refusal),
                Canned::Items(items) => Reply::items(items),
                Canned::Stall(_) => unreachable!(),
            }
        }
    }

    /// Tests that a peer whose fetch brought no block gets no request until the wait has passed,
    /// then one at a time, and several again once a fetch has brought a block. The requests that
    /// are offered for it meanwhile are taken and released.
    #[tokio::test]
    async fn a_peer_that_brought_no_block_is_asked_again_after_the_wait_by_one_task() {
        // Every reply waits for the gate before its status.
        let handler = GateHandler::new(|_| Some(0));
        let gate = handler.gate.clone();
        let serving = node(1, handler.clone(), 4).await;
        let requesting = node(2, Arc::new(Refuse), 4).await;
        link(&requesting, &serving, 1).await;
        let sink = Arc::new(Recorder { peer_ip: Some(serving.addr), ..Default::default() });
        let mut fetch: Fetch =
            LinkBlockFetch::new(requesting.links.clone(), sink.clone(), |_| None, FetchHooks::default());
        let no_block_wait = Duration::from_secs(2);
        fetch.waits = Waits { item: Duration::from_millis(100), no_block: no_block_wait, ..fetch.waits };

        // No item of the first reply comes in the item wait. The next request gets no task.
        fetch_to_the_end(&fetch, &serving, 1, 6).await;
        assert_eq!(sink.released(), [(1, 5)]);
        fetch.waits.item = ITEM_WAIT;
        offer_to_a_peer_not_asked(&fetch, &sink, &serving, 1, 6).await;
        assert_eq!((fetch.num_fetching(), fetch.not_asked().len()), (0, 1));

        // After the wait one request gets a task, and no other while that task runs.
        sleep(no_block_wait).await;
        assert!(fetch.not_asked().is_empty());
        assert!(fetch.fetch(serving.addr, 1, 6, ISSUE));
        offer_to_a_peer_not_asked(&fetch, &sink, &serving, 6, 11).await;
        assert_eq!((fetch.num_fetching(), fetch.not_asked().len()), (1, 1));
        // The gate opens for this reply, which brings its blocks: the producer of the reply that
        // was given up has ended.
        gate.add_permits(1);
        eventually(|| fetch.num_fetching() == 0).await;
        assert_eq!((sink.inserted_heights(), gate.available_permits()), (vec![1, 2, 3, 4, 5], 0));

        // The next requests are taken together: both are with the peer before the gate opens.
        assert!(fetch.fetch(serving.addr, 6, 11, ISSUE));
        assert!(fetch.fetch(serving.addr, 11, 16, ISSUE));
        eventually(|| handler.requests.lock().unwrap().len() == 4).await;
        assert_eq!(fetch.num_fetching(), 2);
        gate.add_permits(2);
        eventually(|| fetch.num_fetching() == 0).await;
        assert_eq!((sink.run_out(), sink.released()), (vec![], vec![(1, 5), (1, 5), (6, 10)]));
        assert_eq!(handler.requests.lock().unwrap().len(), 4);
        assert!(fetch.shared.peers.lock().is_empty() && fetch.not_asked().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a block of a request that was sent before a fetch brought no block leaves the
    /// peer unasked: the first block of such a reply, and a later one.
    #[tokio::test]
    async fn a_block_of_a_request_sent_before_does_not_end_the_time_a_peer_is_not_asked() {
        // The reply from height 1 waits at the gate: before its status, or after two blocks.
        let before_the_gate: [fn(u32) -> Option<usize>; 2] =
            [|start| (start == 1).then_some(0), |start| (start == 1).then_some(3)];
        for before_the_gate in before_the_gate {
            // The reply from height 6 has no block.
            let handler = GateHandler::with_items(before_the_gate, |start, end| match start {
                6 => blocks([]),
                _ => blocks(start..end),
            });
            let serving = node(1, handler.clone(), 4).await;
            let requesting = node(2, Arc::new(Refuse), 4).await;
            link(&requesting, &serving, 1).await;
            let sink = Arc::new(Recorder { peer_ip: Some(serving.addr), ..Default::default() });
            let fetch: Fetch =
                LinkBlockFetch::new(requesting.links.clone(), sink.clone(), |_| None, FetchHooks::default());

            assert!(fetch.fetch(serving.addr, 1, 6, ISSUE));
            eventually(|| handler.requests.lock().unwrap().len() == 1).await;
            assert!(fetch.fetch(serving.addr, 6, 11, ISSUE));
            eventually(|| sink.released() == [(6, 10)] && fetch.num_fetching() == 1).await;
            offer_to_a_peer_not_asked(&fetch, &sink, &serving, 11, 16).await;

            // The rest of the first reply comes.
            handler.gate.add_permits(1);
            eventually(|| fetch.num_fetching() == 0).await;
            assert_eq!(sink.inserted_heights(), [1, 2, 3, 4, 5]);
            assert!(fetch.shared.brought_no_block_within(serving.addr, NO_BLOCK_WAIT));
            offer_to_a_peer_not_asked(&fetch, &sink, &serving, 11, 16).await;
            assert_eq!(handler.requests.lock().unwrap().len(), 2);
            shut_down([&serving, &requesting]).await;
        }
    }

    /// Tests that a peer whose fetch brought no block is not asked for the wait although its link
    /// ends and comes up again, and that the fetcher forgets the peer when the wait has passed
    /// and it has no link.
    #[tokio::test]
    async fn a_peer_is_not_asked_for_the_wait_whatever_its_link_does() {
        // The reply from height 1 does not come. The replies from 6 and from 16 have no block.
        let canned = |start, end| match start {
            1 => Canned::Stall(vec![]),
            6 | 16 => Canned::Items(blocks([])),
            _ => Canned::Items(blocks(start..end)),
        };
        let serving = node(1, Arc::new(CannedHandler(canned)), 4).await;
        let requesting = node(2, Arc::new(Refuse), 4).await;
        link(&requesting, &serving, 1).await;
        let sink = Arc::new(Recorder { peer_ip: Some(serving.addr), ..Default::default() });
        // The link of the peer counts as expected, so a request for it is taken while it has no link.
        let mut fetch: Fetch = LinkBlockFetch::new(
            requesting.links.clone(),
            sink.clone(),
            |_| Some(Instant::now() + Duration::from_millis(100)),
            FetchHooks::default(),
        );
        let no_block_wait = Duration::from_secs(2);
        fetch.waits.no_block = no_block_wait;

        // One request stays in flight. The next brings no block.
        assert!(fetch.fetch(serving.addr, 1, 6, ISSUE));
        assert!(fetch.fetch(serving.addr, 6, 11, ISSUE));
        eventually(|| sink.released() == [(6, 10)] && fetch.num_fetching() == 1).await;
        offer_to_a_peer_not_asked(&fetch, &sink, &serving, 11, 16).await;

        // The link ends, which ends the request in flight. The peer is not asked without its
        // link, nor when the link is up again.
        let ended = Instant::now();
        requesting.links.close(serving.addr);
        eventually(|| fetch.num_fetching() == 0 && !serving.links.is_up(requesting.addr)).await;
        offer_to_a_peer_not_asked(&fetch, &sink, &serving, 11, 16).await;
        link(&requesting, &serving, 1).await;
        offer_to_a_peer_not_asked(&fetch, &sink, &serving, 11, 16).await;
        assert!(ended.elapsed() < no_block_wait, "the wait passed in {:?}", ended.elapsed());

        // After the wait a request is taken, and brings its blocks.
        sleep(no_block_wait).await;
        assert!(fetch.fetch(serving.addr, 11, 16, ISSUE));
        eventually(|| fetch.num_fetching() == 0).await;
        assert_eq!(sink.inserted_heights(), [11, 12, 13, 14, 15]);
        assert!(fetch.shared.peers.lock().is_empty());

        // A fetch brings no block again. The wait passes, and the link ends.
        fetch_to_the_end(&fetch, &serving, 16, 21).await;
        sleep(no_block_wait).await;
        assert!(fetch.shared.peers.lock().contains_key(&serving.addr));
        requesting.links.close(serving.addr);
        eventually(|| !requesting.links.is_up(serving.addr)).await;
        // The next task for the peer waits for a link that does not come. When it ends, the
        // fetcher still remembers the peer: it forgets the peer at the end of a task once the
        // time for which it keeps a peer without a link has passed.
        fetch_to_the_end(&fetch, &serving, 21, 26).await;
        assert_eq!(sink.released().last(), Some(&(21, 25)));
        assert!(fetch.shared.peers.lock().contains_key(&serving.addr));
        fetch.waits.slow_keep = no_block_wait;
        fetch_to_the_end(&fetch, &serving, 21, 26).await;
        assert!(fetch.shared.peers.lock().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that the time in which a peer is not asked begins once: a fetch that brings no block
    /// within it starts it again, and one after it begins the next, which is twice as long.
    #[tokio::test]
    async fn the_time_a_peer_is_not_asked_begins_once() {
        let (serving, requesting, fetch, _, _) = linked(|_, _| Canned::Stall(vec![])).await;
        let wait = Duration::from_millis(200);
        let waits = Waits { no_block: wait, ..fetch.waits };
        let brought_no_block = || fetch.shared.brought_no_block(serving.addr, &waits);
        // Nothing is noted of a peer without a task.
        assert_eq!(brought_no_block(), None);
        assert!(fetch.fetch(serving.addr, 1, 6, ISSUE));
        assert_eq!(brought_no_block(), Some(wait));
        assert_eq!(brought_no_block(), None);
        sleep(wait / 2).await;
        assert_eq!(brought_no_block(), None);
        sleep(wait).await;
        assert!(!fetch.shared.brought_no_block_within(serving.addr, wait));
        assert_eq!(brought_no_block(), Some(2 * wait));
        shut_down([&serving, &requesting]).await;
    }

    /// The requests that a node got.
    type Requests = Arc<Mutex<Vec<(u32, u32)>>>;

    /// What a node answers whose block 3 is too large for the route, until `fits`. It notes its
    /// requests in `requests`.
    fn block_3_is_too_large(fits: Arc<AtomicBool>, requests: Requests) -> impl Fn(u32, u32) -> Canned {
        move |start, end| {
            requests.lock().unwrap().push((start, end));
            match (fits.load(Ordering::Relaxed), start) {
                (false, 3) => Canned::Items(vec![encode_too_large(3)]),
                (false, ..3) => Canned::Items(blocks(start..end.min(3))),
                _ => Canned::Items(blocks(start..end)),
            }
        }
    }

    fn too_large_heights<S: BlockSink<CurrentNetwork>>(
        fetch: &LinkBlockFetch<CurrentNetwork, TestIdentity, S>,
    ) -> Vec<u32> {
        fetch.shared.too_large.lock().keys().copied().collect()
    }

    /// The peers that the fetcher remembers to have said that the block at `height` is too large.
    fn too_large_peers(fetch: &SyncFetch, height: u32) -> Vec<SocketAddr> {
        let too_large = fetch.shared.too_large.lock();
        let mut peers: Vec<_> = too_large.get(&height).into_iter().flat_map(|peers| peers.keys().copied()).collect();
        peers.sort();
        peers
    }

    /// A handler that says of the first block of every request that it is too large for the route.
    fn says_too_large() -> Arc<Recorded> {
        let answer = |start, _| Canned::Items(vec![encode_too_large(start)]);
        Arc::new(Recorded { delay: Duration::ZERO, answer, requests: Default::default() })
    }

    /// When `peer_ip`, which said that the block at `height` is too large, may be asked for it
    /// next over its link.
    fn next_try_of<S: BlockSink<CurrentNetwork>>(
        fetch: &LinkBlockFetch<CurrentNetwork, TestIdentity, S>,
        height: u32,
        peer_ip: SocketAddr,
    ) -> Instant {
        fetch.shared.too_large.lock()[&height][&peer_ip]
    }

    /// Tests the requests for a block that the peer said is too large for the route. Each is
    /// taken, whatever the last fetch of the peer, if the peer has a link. Its other heights are
    /// released at once. The block is asked for alone, when the wait has passed since it was
    /// last asked for.
    #[tokio::test]
    async fn a_block_too_large_is_asked_for_alone_when_the_wait_has_passed() {
        let (requests, requested_at) = (Requests::default(), Arc::new(Mutex::new(Vec::new())));
        let canned = block_3_is_too_large(Default::default(), requests.clone());
        let canned = {
            let requested_at = requested_at.clone();
            move |start, end| {
                requested_at.lock().unwrap().push(Instant::now());
                canned(start, end)
            }
        };
        let (serving, requesting, mut fetch, sink, seen) = linked(canned).await;
        let wait = Duration::from_secs(1);
        fetch.waits.too_large = wait;
        let requests = move || requests.lock().unwrap().clone();
        // When the block may be asked for next.
        let next_try = || next_try_of(&fetch, 3, serving.addr);

        // The peer says so. That is no fetch without a block.
        fetch_to_the_end(&fetch, &serving, 3, 8).await;
        assert_eq!((sink.released(), too_large_heights(&fetch)), (vec![(3, 7)], vec![3]));
        assert!(fetch.shared.peers.lock().is_empty());

        // A request that holds the height: the block is asked for alone, when the wait has passed.
        fetch_to_the_end(&fetch, &serving, 1, 6).await;
        assert_eq!((requests(), &sink.released()[1..]), (vec![(3, 8), (3, 4)], &[(1, 2), (4, 5), (3, 3)][..]));
        let requested_at = requested_at.lock().unwrap().clone();
        assert!(requested_at[1] - requested_at[0] >= wait);
        assert!(fetch.shared.peers.lock().is_empty());

        // The last fetch from the peer brought no block: a request for the block gets its task
        // all the same, which releases it when the wait has passed.
        fetch.shared.mark(serving.addr, Instant::now());
        offer_to_a_peer_not_asked(&fetch, &sink, &serving, 16, 21).await;
        let (due, released) = (next_try(), sink.released().len());
        assert!(fetch.fetch(serving.addr, 3, 4, ISSUE));
        assert_eq!(fetch.num_fetching(), 1);
        eventually(|| fetch.num_fetching() == 0).await;
        assert!(Instant::now() >= due);
        assert_eq!((requests().len(), &sink.released()[released..]), (2, &[(3, 3)][..]));

        // The wait counts from the last task that could ask, although it did not.
        assert!(next_try() >= due + wait);

        // The peer has no link, did not just connect, and is asked as any other, also for the
        // block: no request is taken.
        requesting.links.close(serving.addr);
        eventually(|| !requesting.links.is_up(serving.addr) && !serving.links.is_up(requesting.addr)).await;
        *seen.connected_since.lock().unwrap() = None;
        fetch.shared.peers.lock().clear();
        assert!(!fetch.fetch(serving.addr, 16, 21, ISSUE));
        assert!(!fetch.fetch(serving.addr, 3, 8, ISSUE));
        assert_eq!((fetch.num_fetching(), too_large_heights(&fetch)), (0, vec![3]));
        assert!(sink.run_out().is_empty());

        // The link is up again. The heights around the block are released at once: here an hour
        // before the block may be asked for, by a task that holds the request for as long.
        link(&requesting, &serving, 1).await;
        fetch.shared.block_is_too_large(serving.addr, 3, Duration::from_secs(3_600));
        let released = sink.released().len();
        assert!(fetch.fetch(serving.addr, 1, 6, ISSUE));
        eventually(|| sink.released().len() == released + 2).await;
        assert_eq!((&sink.released()[released..], fetch.num_fetching()), (&[(1, 2), (4, 5)][..], 1));
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a task which holds a block too large is not the one request at a time of a peer
    /// whose last fetch brought no block: the peer gets that request beside it.
    #[tokio::test]
    async fn a_task_that_holds_a_block_too_large_is_not_the_one_request_at_a_time() {
        let (serving, requesting, mut fetch, sink, _) =
            linked(block_3_is_too_large(Default::default(), Default::default())).await;
        fetch.waits = Waits { too_large: Duration::from_secs(1), no_block: Duration::from_millis(50), ..fetch.waits };
        fetch_to_the_end(&fetch, &serving, 3, 4).await;

        // The last fetch from the peer brought no block, longer ago than the wait.
        fetch.shared.mark(serving.addr, Instant::now());
        sleep(Duration::from_millis(100)).await;
        assert!(fetch.fetch(serving.addr, 3, 4, ISSUE));
        assert!(fetch.not_asked().is_empty());
        assert!(fetch.fetch(serving.addr, 11, 16, ISSUE));
        offer_to_a_peer_not_asked(&fetch, &sink, &serving, 16, 21).await;
        eventually(|| sink.inserted_heights() == [11, 12, 13, 14, 15]).await;
        assert_eq!(fetch.num_fetching(), 1);
        eventually(|| fetch.num_fetching() == 0).await;
        assert!(fetch.shared.peers.lock().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that one of the tasks that hold a block too large asks for it when the wait has
    /// passed, and that the others release it.
    #[tokio::test]
    async fn one_task_asks_for_a_block_too_large() {
        let requests = Requests::default();
        let (serving, requesting, mut fetch, sink, _) =
            linked(block_3_is_too_large(Default::default(), requests.clone())).await;
        fetch.waits.too_large = Duration::from_millis(500);

        fetch_to_the_end(&fetch, &serving, 3, 4).await;
        for _ in 0..3 {
            assert!(fetch.fetch(serving.addr, 3, 4, ISSUE));
        }
        eventually(|| fetch.num_fetching() == 0).await;
        assert_eq!(*requests.lock().unwrap(), [(3, 4), (3, 4)]);
        assert_eq!(sink.released(), [(3, 3); 4]);
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a task which holds a block too large asks nothing if block sync no longer awaits
    /// the block when the wait has passed, and that the next task then asks at once.
    #[tokio::test]
    async fn a_held_request_that_is_gone_is_not_asked() {
        let requests = Requests::default();
        let (serving, requesting, mut fetch, sink, _) =
            linked(block_3_is_too_large(Default::default(), requests.clone())).await;
        let wait = Duration::from_secs(1);
        fetch.waits.too_large = wait;

        fetch_to_the_end(&fetch, &serving, 3, 4).await;
        let next_try = || next_try_of(&fetch, 3, serving.addr);
        let first_try = next_try();
        sink.gone.store(true, Ordering::Relaxed);
        fetch_to_the_end(&fetch, &serving, 3, 4).await;
        assert_eq!((requests.lock().unwrap().len(), sink.released()), (1, vec![(3, 3)]));
        // The task that did not ask left the time of the next try as it was, and that has passed:
        // the next task does not wait.
        assert!(next_try() == first_try && first_try <= Instant::now());

        sink.gone.store(false, Ordering::Relaxed);
        fetch_to_the_end(&fetch, &serving, 3, 4).await;
        assert_eq!((requests.lock().unwrap().len(), sink.released()), (2, vec![(3, 3); 2]));
        assert!(next_try() >= first_try + wait);
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that the fetcher forgets that a block is too large when the block comes: requests
    /// for it are then as any other.
    #[tokio::test]
    async fn a_block_that_comes_is_no_longer_too_large() {
        let (fits, requests) = (Arc::new(AtomicBool::new(false)), Requests::default());
        let (serving, requesting, mut fetch, sink, _) =
            linked(block_3_is_too_large(fits.clone(), requests.clone())).await;
        fetch.waits.too_large = Duration::from_millis(300);

        fetch_to_the_end(&fetch, &serving, 3, 8).await;
        assert_eq!(too_large_heights(&fetch), [3]);
        fits.store(true, Ordering::Relaxed);
        fetch_to_the_end(&fetch, &serving, 3, 8).await;
        assert_eq!((sink.inserted_heights(), sink.released()), (vec![3], vec![(3, 7), (4, 7)]));
        assert!(too_large_heights(&fetch).is_empty());

        fetch_to_the_end(&fetch, &serving, 1, 6).await;
        assert_eq!(sink.inserted_heights(), [3, 1, 2, 3, 4, 5]);
        assert_eq!(*requests.lock().unwrap(), [(3, 8), (3, 4), (1, 6)]);
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a reply which says a block other than the first of the request is too large is
    /// invalid: the fetch brought no block, and the fetcher remembers no height.
    #[tokio::test]
    async fn only_the_first_block_of_a_request_can_be_said_too_large() {
        for said in [4, 2, 8] {
            let (serving, requesting, fetch, sink, _) =
                linked(move |_, _| Canned::Items(vec![encode_too_large(said)])).await;
            fetch_to_the_end(&fetch, &serving, 3, 8).await;
            assert_eq!((sink.released(), too_large_heights(&fetch)), (vec![(3, 7)], vec![]), "{said}");
            assert!(fetch.shared.brought_no_block_within(serving.addr, NO_BLOCK_WAIT));
            shut_down([&serving, &requesting]).await;
        }
    }

    /// Tests that the fetcher remembers a bounded number of blocks as too large.
    #[tokio::test]
    async fn the_heights_of_blocks_too_large_are_bounded() {
        let (serving, requesting, fetch, _, _) = linked(|_, _| Canned::Refuse(Refusal::CannotServe)).await;
        for height in 1..=MAX_TOO_LARGE_HEIGHTS as u32 + 5 {
            fetch.shared.block_is_too_large(serving.addr, height, TOO_LARGE_WAIT);
        }
        let heights = too_large_heights(&fetch);
        assert_eq!((heights.len(), heights[0]), (MAX_TOO_LARGE_HEIGHTS, 6));
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that the fetcher remembers more heights than block sync has requests: a height that
    /// block sync asks for is not the lowest of more than that many, so it is not forgotten as it
    /// is noted.
    #[test]
    fn the_fetcher_remembers_more_heights_than_block_sync_requests() {
        assert!(MAX_TOO_LARGE_HEIGHTS > max_total_block_requests() as usize);
    }

    /// Tests that what a peer said of a block too large holds for that peer alone. Another peer
    /// with a link is asked for the block at once, and has a time of its own once it says the
    /// same: the height is remembered once, with both peers. Neither is asked again in its time,
    /// which is an hour here. A peer whose time has passed is forgotten when another says so.
    #[tokio::test]
    async fn a_block_too_large_is_held_for_the_peer_that_said_so_alone() {
        let (handlers, hour) = ((says_too_large(), says_too_large()), Duration::from_secs(3_600));
        let waits = Waits { too_large: hour, ..Waits::default() };
        let (synced, second) = block_sync_over_two((handlers.0.clone(), handlers.1.clone()), waits, hour).await;
        let Synced { serving: first, requesting, fetch, sync, .. } = synced;
        let asked = |handler: &Recorded| handler.requests.lock().unwrap().len();
        // Offers the fetcher a request for block 1,001 that is for the peer.
        let offer = |peer_ip| {
            let issue = insert_requests_to(&sync, peer_ip, 1_001..1_002);
            assert!(fetch.fetch(peer_ip, 1_001, 1_002, issue));
        };

        // The first peer says so, and its request is released.
        offer(first.addr);
        eventually(|| too_large_peers(&fetch, 1_001) == [first.addr] && outstanding_heights(&sync).is_empty()).await;

        // The second peer is asked at once, and says the same.
        offer(second.addr);
        eventually(|| asked(&handlers.1) == 1 && outstanding_heights(&sync).is_empty()).await;
        let mut both = vec![first.addr, second.addr];
        both.sort();
        assert_eq!((too_large_peers(&fetch, 1_001), too_large_heights(&fetch)), (both, vec![1_001]));

        // The task of a request for either peer holds it, and asks nothing. The request is offered
        // for each of them, under its one issue.
        let issue = insert_requests_to(&sync, first.addr, 1_001..1_002);
        for (tasks, peer_ip) in [(1, first.addr), (2, second.addr)] {
            assert!(fetch.fetch(peer_ip, 1_001, 1_002, issue));
            eventually(|| fetch.num_fetching() == tasks).await;
        }
        sleep(Duration::from_millis(200)).await;
        assert_eq!((asked(&handlers.0), asked(&handlers.1), fetch.num_fetching()), (1, 1, 2));

        let third = SocketAddr::from(([127, 0, 0, 1], 9));
        fetch.shared.block_is_too_large(third, 7, Duration::ZERO);
        fetch.shared.block_is_too_large(first.addr, 7, hour);
        assert_eq!(too_large_peers(&fetch, 7), [first.addr]);
        shut_down([&first, &second, &requesting]).await;
    }

    /// Tests block sync with links to two peers, of which the first says that block 1,001 is too
    /// large for the route and the second sends it. The passes of the request loop bring the
    /// block from the second peer, whichever of the two block sync gives the height, and the
    /// first peer is not asked for it again in its time, which is an hour here.
    #[tokio::test]
    async fn a_block_too_large_for_one_peer_comes_from_another() {
        let (says_so, serves) = (says_too_large(), Recorded::of_blocks());
        let waits = Waits { too_large: Duration::from_secs(3_600), ..Waits::default() };
        let second_ask_after = Duration::from_millis(100);
        let (synced, second) = block_sync_over_two((says_so.clone(), serves.clone()), waits, second_ask_after).await;
        let Synced { serving: first, requesting, fetch, sync, .. } = synced;
        cap_tip(&sync, &first, 1_001);
        cap_tip(&sync, &second, 1_001);
        let issue = insert_requests_to(&sync, first.addr, 1_001..1_002);
        assert!(fetch.fetch(first.addr, 1_001, 1_002, issue));
        eventually(|| too_large_peers(&fetch, 1_001) == [first.addr] && outstanding_heights(&sync).is_empty()).await;

        let (service, started) = (RecordingService::unlimited(), Instant::now());
        while response_heights(&sync) != [1_001] {
            assert!(started.elapsed() < Duration::from_secs(20), "block 1,001 did not come");
            sync.try_issuing_block_requests(&service).await;
            sync.ask_another_peer_for_the_next_height();
            sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(sender_at(&sync, 1_001), Some(second.addr));
        assert_eq!(says_so.requests.lock().unwrap().len(), 1);
        assert!(too_large_heights(&fetch).is_empty() && service.sent.lock().unwrap().is_empty());
        shut_down([&first, &second, &requesting]).await;
    }

    /// Tests that a task whose sink panics while it holds the request for a block too large
    /// releases the whole request: the heights around the block a second time.
    #[tokio::test]
    async fn a_sink_that_panics_in_the_hold_releases_the_request() {
        let handler = Arc::new(CannedHandler(|_, _| Canned::Refuse(Refusal::CannotServe)));
        let sink = Recorder { panic_when_asked: true, ..Default::default() };
        let (serving, requesting, mut fetch, sink) = linked_to(handler, sink, None).await;
        fetch.waits.too_large = Duration::from_millis(50);
        fetch.shared.block_is_too_large(serving.addr, 3, fetch.waits.too_large);

        fetch_to_the_end(&fetch, &serving, 1, 6).await;
        assert_eq!(sink.released(), [(1, 2), (4, 5), (1, 5)]);
        assert!(fetch.fetching().is_empty() && fetch.shared.peers.lock().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    /// Tests block sync against a peer whose block 1,003 is too large for the route, as the peer
    /// says. Nothing is sent as a message, the peer stays, and the blocks around that one come.
    /// Block sync issues the request for it once in each wait, and the peer gets it as often.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_block_too_large_for_the_route_is_asked_for_once_in_each_wait() {
        const LARGE: u32 = 1_003;
        let genesis = Block::<CurrentNetwork>::from_bytes_le(CurrentNetwork::genesis_bytes()).unwrap();
        let max_item_bytes = encode_block_item(version_at(LARGE), &genesis).unwrap().len() as u64 - 1;
        assert!((block_item(LARGE - 1).len() as u64) < max_item_bytes);
        let read = Arc::new(Mutex::new(Vec::new()));
        let get_block = {
            let read = read.clone();
            move |height| {
                read.lock().unwrap().push(height);
                Ok(if height == LARGE { genesis.clone() } else { block_at(height) })
            }
        };
        let handler = Arc::new(BlocksHandler::for_test(1_200, None, MAX_REPLY_BLOCK_BYTES, max_item_bytes, get_block));
        let wait = Duration::from_millis(500);
        let waits = Waits { too_large: wait, ..Waits::default() };
        let Synced { serving, requesting, fetch, sync, refused, .. } = block_sync_over(handler.clone(), 4, waits).await;
        cap_tip(&sync, &serving, 1_020);
        let service = RecordingService::unlimited();

        // The request loop of block sync runs for six waits.
        let (started, mut issues) = (Instant::now(), BTreeSet::new());
        while started.elapsed() < 6 * wait {
            sync.try_issuing_block_requests(&service).await;
            issues.extend(issue_at(&sync, LARGE));
            let _ = timeout(Duration::from_millis(10), sync.wait_for_peer_update()).await;
        }

        // The peer said so when it was first asked from that height, and once in each wait since.
        // Block sync issued the request as often, and once before that in the chunk from 1,001:
        // the test sees an issue only while its request is outstanding.
        let replies = handler.num_too_large_replies();
        let most = (started.elapsed().as_millis() / wait.as_millis()) as u64 + 2;
        assert!((3..=most).contains(&replies), "{replies} replies");
        assert!((3..=replies + 2).contains(&(issues.len() as u64)), "{} issues, {replies} replies", issues.len());
        assert_eq!(read.lock().unwrap().iter().filter(|height| **height == LARGE).count(), 1);
        // The other blocks came, and the fetcher holds the request for that one.
        let others: Vec<u32> = (1_001..=1_020).filter(|height| *height != LARGE).collect();
        assert_eq!(response_heights(&sync), others);
        let mut waiting: Vec<u32> = outstanding_heights(&sync).into_iter().chain(failed_heights(&sync)).collect();
        waiting.retain(|height| *height <= 1_020);
        assert_eq!(waiting, [LARGE]);
        assert_eq!(fetch.shared.too_large.lock().keys().copied().collect::<Vec<_>>(), [LARGE]);
        // Nothing went out as a message, and nothing is held against the peer.
        assert!(service.sent.lock().unwrap().is_empty() && refused.lock().unwrap().is_empty());
        assert!(sync.get_peer_heights().contains_key(&serving.addr) && requesting.links.is_up(serving.addr));
        assert!(!fetch.shared.brought_no_block_within(serving.addr, Duration::MAX));
        shut_down([&serving, &requesting]).await;
    }

    /// Runs the request loop of block sync as a node runs it, for `run`: a pass after each peer
    /// update, and when the time that the last pass returned has come. `before_pass` runs before
    /// each pass. Returns the number of passes.
    async fn run_request_loop(
        sync: &BlockSync<CurrentNetwork>,
        service: &RecordingService,
        run: Duration,
        before_pass: impl Fn(),
    ) -> usize {
        let (end, mut passes, mut next_request_slot) = (Instant::now() + run, 0, None);
        while Instant::now() < end {
            let deadline = next_request_slot.map_or(end, |slot: Instant| slot.min(end));
            let _ = tokio::time::timeout_at(deadline.into(), sync.wait_for_peer_update()).await;
            before_pass();
            next_request_slot = sync.try_issuing_block_requests(service).await;
            passes += 1;
        }
        passes
    }

    /// Runs the request loop of block sync as [`run_request_loop`] does, until `done` holds: for
    /// as long as [`eventually`] waits, so that a loaded machine has the time. Returns the number
    /// of passes that began.
    async fn run_request_loop_until(
        sync: &BlockSync<CurrentNetwork>,
        service: &RecordingService,
        done: impl Fn() -> bool,
    ) -> usize {
        let passes = AtomicUsize::new(0);
        let count = || {
            passes.fetch_add(1, Ordering::Relaxed);
        };
        tokio::select! {
            _ = run_request_loop(sync, service, Duration::from_secs(60), count) => {}
            _ = eventually(done) => {}
        }
        passes.load(Ordering::Relaxed)
    }

    /// Runs block sync for `run` against its one peer, which answers each request after 100 ms
    /// with `answer` and never with a block. The peer is not asked for 2 s after a fetch that
    /// brought no block. Returns how many requests the peer got over its link, how many chunks
    /// block sync issued, and how many passes its request loop made. No block request goes out
    /// as a message.
    async fn ask_a_peer_that_brings_no_block(
        answer: fn(u32, u32) -> Canned,
        run: Duration,
        before_pass: impl Fn(&BlockSync<CurrentNetwork>, &TestNode),
    ) -> (usize, u64, usize) {
        let handler = Arc::new(Recorded { delay: Duration::from_millis(100), answer, requests: Default::default() });
        let (serving, requesting, _fetch, sync, refused) =
            block_sync_below_1_100(1_050, handler.clone(), Duration::from_secs(2)).await;
        let service = RecordingService::unlimited();

        let issues = num_issues(&sync);
        let passes = run_request_loop(&sync, &service, run, || before_pass(&sync, &serving)).await;
        let asked = handler.requests.lock().unwrap().len();
        assert!(service.sent.lock().unwrap().is_empty() && refused.lock().unwrap().is_empty());
        assert!(sync.get_peer_heights().contains_key(&serving.addr));
        shut_down([&serving, &requesting]).await;
        (asked, num_issues(&sync) - issues, passes)
    }

    /// Tests the requests of block sync for a peer whose replies hold no block, or that refuses.
    /// No more go over the link than were in flight when the first ended, then one after each
    /// wait, and none goes out as a message. Block sync issues a chunk for the peer about as
    /// often, and its request loop does not spin while it waits for the peer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_peer_that_brings_no_block_is_asked_at_a_bounded_rate() {
        const RUN_SECS: usize = 9;
        let answers: [fn(u32, u32) -> Canned; 2] =
            [|_, _| Canned::Items(blocks([])), |_, _| Canned::Refuse(Refusal::CannotServe)];
        let run = Duration::from_secs(RUN_SECS as u64);
        let runs = answers.map(|answer| ask_a_peer_that_brings_no_block(answer, run, |_, _| {}));
        for (asked, issues, passes) in futures::future::join_all(runs).await {
            println!("asked {asked} times over the link; {issues} chunks issued; {passes} passes");
            // The requests in flight at the first answer, and one for each wait of 2 s.
            assert!((2..=IN_FLIGHT + RUN_SECS / 2 + 1).contains(&asked), "{asked} requests");
            // Ten chunks at first. Then, for each wait, the one that is taken, and one or two
            // that are offered as the wait ends or begins.
            assert!(issues <= 10 + 3 * (RUN_SECS as u64 / 2 + 1), "{issues} issues");
            assert!(passes <= 20 * (RUN_SECS / 2 + 1), "{passes} passes");
        }
    }

    /// Tests the requests of block sync for a peer that answers `NotYet` each time. Such a fetch
    /// is not held against the peer as one that brought no block: block sync lowers the tip that
    /// it takes the peer to have, and plans requests for it again when its block locators change.
    /// The peer is then asked after [`NOT_YET_WAIT`], with four requests at a time, however often
    /// its locators change. None goes out as a message.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_peer_that_answers_not_yet_is_asked_again_after_a_short_wait() {
        const RUN_SECS: usize = 3;
        let run = Duration::from_secs(RUN_SECS as u64);
        let answer = |start: u32, _: u32| {
            Canned::Items(vec![encode_status(BlockResponseStatus::NotYet { latest_height: start - 1 })])
        };
        // The locators of the peer change as soon as block sync has lowered its tip.
        let height = AtomicU32::new(1_200);
        let fresh_locators = |sync: &BlockSync<CurrentNetwork>, serving: &TestNode| {
            if tip_cap_of(sync, serving.addr).is_some() {
                let height = height.fetch_add(1, Ordering::Relaxed) + 1;
                let locators = crate::locators::test_helpers::sample_block_locators(height);
                sync.update_peer_locators(serving.addr, &locators, Some(0)).unwrap();
            }
        };
        let ((asked, issues, passes), same_locators) = tokio::join!(
            ask_a_peer_that_brings_no_block(answer, run, fresh_locators),
            ask_a_peer_that_brings_no_block(answer, run, |_, _| {})
        );
        println!("NotYet, same locators: asked, chunks issued and passes in {run:?}: {same_locators:?}");
        println!("NotYet, other locators each time: asked {asked} times; {issues} chunks issued; {passes} passes");
        // The requests in flight at the first answer.
        assert!((1..=IN_FLIGHT).contains(&same_locators.0), "{} requests", same_locators.0);
        // The requests in flight at the first answer, and as many after each wait of a second.
        let waits = RUN_SECS / NOT_YET_WAIT.as_secs() as usize;
        assert!((2 * IN_FLIGHT..=IN_FLIGHT * (waits + 1)).contains(&asked), "{asked} requests");
        assert!(passes <= 20 * (waits + 1), "{passes} passes");
    }

    /// Tests that the chunk for a peer that is not asked waits until the peer is asked again,
    /// with a service that has no block request limit: nothing is requested of the peer
    /// meanwhile, over its link or as a message, and then its blocks are fetched over the link.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn block_sync_defers_to_a_marked_peer_with_no_request_limit() {
        let handler = Recorded::of_blocks();
        let wait = Duration::from_millis(500);
        let (serving, requesting, fetch, sync, refused) = block_sync_below_1_100(1_050, handler.clone(), wait).await;
        let service = RecordingService::unlimited();
        let (marked_at, issues) = (fetch.shared.mark(serving.addr, Instant::now()), num_issues(&sync));

        // The pass issues nothing, and returns when the peer is asked again.
        assert_eq!(sync.try_issuing_block_requests(&service).await, Some(marked_at + wait));
        assert_eq!((num_issues(&sync), handler.requests.lock().unwrap().len()), (issues, 0));
        assert!((1_051..=1_055).all(|height| failed_heights(&sync).contains(&height)));

        let passes = run_request_loop_until(&sync, &service, || response_heights(&sync).len() == 50).await;
        assert_eq!(response_heights(&sync), (1_051..=1_100).collect::<Vec<_>>());
        assert!(passes <= 40, "{passes} passes");
        assert!(service.sent.lock().unwrap().is_empty() && refused.lock().unwrap().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    impl<N: Network, I: Identity, S: BlockSink<N>> Shared<N, I, S> {
        /// Whether the last fetch from `peer_ip` brought no block, less than `wait` ago.
        fn brought_no_block_within(&self, peer_ip: SocketAddr, wait: Duration) -> bool {
            self.peers.lock().get(&peer_ip).is_some_and(|peer| peer.is_marked_within(wait))
        }

        /// When the last fetch from `peer_ip` brought no block, if the fetcher remembers one.
        fn marked_at(&self, peer_ip: SocketAddr) -> Option<Instant> {
            self.peers.lock().get(&peer_ip).and_then(|peer| peer.no_block_at)
        }

        /// Notes that a fetch from `peer_ip` brought no block at `at`, and returns `at`.
        fn mark(&self, peer_ip: SocketAddr, at: Instant) -> Instant {
            self.peers.lock().entry(peer_ip).or_default().no_block_at = Some(at);
            at
        }

        /// Notes that `peer_ip` had no place for a request at `at`, for the seventh time in a row:
        /// it is not asked for the longest such wait. Returns the end of that wait.
        fn had_no_place_seven_times(&self, peer_ip: SocketAddr, at: Instant) -> Instant {
            self.set_no_place(peer_ip, at, 7);
            at + MAX_NO_PLACE_WAIT
        }

        /// Notes that `peer_ip` had no place for a request at `at`, for the `times`-th time in a
        /// row.
        fn set_no_place(&self, peer_ip: SocketAddr, at: Instant, times: u32) {
            let mut peers = self.peers.lock();
            let peer = peers.entry(peer_ip).or_default();
            peer.no_place = Declined { at: Some(at), num_waits: times };
        }

        /// When `peer_ip` last had no place for a request, and the count of its waits for that
        /// in a row: nothing and zero if the fetcher remembers none.
        fn no_place(&self, peer_ip: SocketAddr) -> (Option<Instant>, u32) {
            self.peers.lock().get(&peer_ip).map_or((None, 0), |peer| (peer.no_place.at, peer.no_place.num_waits))
        }

        /// Since when `peer_ip` gets one request at a time because its link was too slow, if the
        /// fetcher remembers that.
        fn slow_at(&self, peer_ip: SocketAddr) -> Option<Instant> {
            self.peers.lock().get(&peer_ip).and_then(|peer| peer.slow_at)
        }
    }

    /// Tests a request that block sync offers for a peer which is not asked, as it does when the
    /// fetch that brought no block ends between its choice of the peer and the offer. The
    /// fetcher takes the request and releases it: it is not sent, over the link or as a message,
    /// and the next pass waits for the peer.
    #[tokio::test]
    async fn a_request_offered_to_a_marked_peer_is_released_and_not_sent() {
        let handler = Recorded::of_blocks();
        let (serving, requesting, fetch, sync, _) = block_sync_below_1_100(1_095, handler.clone(), NO_BLOCK_WAIT).await;
        let service = RecordingService::unlimited();
        let issue = insert_requests_to(&sync, serving.addr, 1_096..1_101);
        let marked_at = fetch.shared.mark(serving.addr, Instant::now());

        assert!(fetch.fetch(serving.addr, 1_096, 1_101, issue));
        assert_eq!(fetch.num_fetching(), 0);
        eventually(|| failed_below_1_100(&sync) == [1_096, 1_097, 1_098, 1_099, 1_100]).await;
        assert!(outstanding_heights(&sync).is_empty());

        let issues = num_issues(&sync);
        assert_eq!(sync.try_issuing_block_requests(&service).await, Some(marked_at + NO_BLOCK_WAIT));
        assert_eq!(num_issues(&sync), issues);
        assert!(handler.requests.lock().unwrap().is_empty() && service.sent.lock().unwrap().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    /// Block sync at 1,095 with one peer whose tip is 1,100, so with one chunk to request, and a
    /// fetcher over a link to the peer that is closed. The peer has been connected for longer
    /// than a link is waited for.
    async fn block_sync_with_a_closed_link()
    -> (TestNode, TestNode, Arc<SyncFetch>, Arc<BlockSync<CurrentNetwork>>, Arc<Recorded>) {
        let handler = Recorded::of_blocks();
        let serving = node(1, handler.clone(), 4).await;
        let requesting = node(2, Arc::new(Refuse), 4).await;
        let sync = Arc::new(sample_sync_at_height(1_095));
        add_peer(&sync, &serving);
        cap_tip(&sync, &serving, 1_100);
        let on_refused: Box<dyn OnRefused> =
            Box::new(|peer_ip, error| panic!("refused a block of '{peer_ip}': {error}"));
        // The peer connected a while ago: its link is no longer expected.
        let expected_until = Instant::now().checked_sub(LINK_WAIT).unwrap();
        let fetch = Arc::new(LinkBlockFetch::new(
            requesting.links.clone(),
            SyncSink::new(&sync, on_refused),
            move |_| Some(expected_until),
            FetchHooks::default(),
        ));
        assert!(sync.set_block_fetch(fetch.clone()));
        (serving, requesting, fetch, sync, handler)
    }

    /// Tests that a peer which is not asked gets no block request as a message either when its
    /// link is down and its connection is up.
    #[tokio::test]
    async fn a_marked_peer_whose_link_is_down_is_not_asked_by_message() {
        let (serving, requesting, fetch, sync, handler) = block_sync_with_a_closed_link().await;
        let service = RecordingService::unlimited();
        let marked_at = fetch.shared.mark(serving.addr, Instant::now());
        assert_eq!(fetch.not_asked(), HashMap::from([(serving.addr, marked_at + NO_BLOCK_WAIT)]));

        assert_eq!(sync.try_issuing_block_requests(&service).await, Some(marked_at + NO_BLOCK_WAIT));
        assert!(service.sent.lock().unwrap().is_empty());
        // A request that is offered all the same is taken, and released.
        let issue = insert_requests_to(&sync, serving.addr, 1_096..1_101);
        assert!(fetch.fetch(serving.addr, 1_096, 1_101, issue));
        eventually(|| outstanding_heights(&sync).is_empty()).await;
        assert!(handler.requests.lock().unwrap().is_empty() && service.sent.lock().unwrap().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    /// As the test above, for a peer that had no place for a request.
    #[tokio::test]
    async fn a_peer_that_had_no_place_whose_link_is_down_is_not_asked_by_message() {
        let (serving, requesting, fetch, sync, handler) = block_sync_with_a_closed_link().await;
        let service = RecordingService::unlimited();
        let until = fetch.shared.had_no_place_seven_times(serving.addr, Instant::now());
        assert_eq!(fetch.not_asked(), HashMap::from([(serving.addr, until)]));

        assert_eq!(sync.try_issuing_block_requests(&service).await, Some(until));
        assert!(service.sent.lock().unwrap().is_empty());
        // A request that is offered all the same is taken, and released.
        let issue = insert_requests_to(&sync, serving.addr, 1_096..1_101);
        assert!(fetch.fetch(serving.addr, 1_096, 1_101, issue));
        eventually(|| outstanding_heights(&sync).is_empty()).await;
        assert!(handler.requests.lock().unwrap().is_empty() && service.sent.lock().unwrap().is_empty());
        assert_eq!(fetch.shared.marked_at(serving.addr), None);
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a peer with no link, which connected longer ago than a link is waited for and
    /// was not marked, is asked by message.
    #[tokio::test]
    async fn a_peer_without_a_link_is_asked_by_message() {
        let (serving, requesting, fetch, sync, handler) = block_sync_with_a_closed_link().await;
        let service = RecordingService::unlimited();
        assert!(fetch.not_asked().is_empty());
        assert!(!fetch.fetch(serving.addr, 1_096, 1_101, 0));

        assert_eq!(sync.try_issuing_block_requests(&service).await, None);
        assert_eq!(*service.sent.lock().unwrap(), [(serving.addr, 1_096, 1_101)]);
        assert!(handler.requests.lock().unwrap().is_empty() && fetch.num_fetching() == 0);

        // So is a peer whose mark is older than the wait.
        fetch.shared.mark(serving.addr, Instant::now().checked_sub(2 * NO_BLOCK_WAIT).unwrap());
        assert!(fetch.not_asked().is_empty());
        assert!(!fetch.fetch(serving.addr, 1_096, 1_101, 0));
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a request with a block which a peer said is too large for the route is not
    /// taken for a peer with no link that is expected to get none: the peer is asked by message.
    #[tokio::test]
    async fn a_block_too_large_is_asked_by_message_of_a_peer_without_a_link() {
        let (serving, requesting, fetch, sync, handler) = block_sync_with_a_closed_link().await;
        let service = RecordingService::unlimited();
        fetch.shared.block_is_too_large(serving.addr, 1_098, TOO_LARGE_WAIT);
        assert!(!fetch.fetch(serving.addr, 1_096, 1_101, 0));
        assert_eq!(fetch.num_fetching(), 0);

        assert_eq!(sync.try_issuing_block_requests(&service).await, None);
        assert_eq!(*service.sent.lock().unwrap(), [(serving.addr, 1_096, 1_101)]);
        assert!(handler.requests.lock().unwrap().is_empty() && fetch.num_fetching() == 0);
        // The height is still held for a peer with a link.
        assert_eq!(fetch.shared.too_large.lock().keys().copied().collect::<Vec<_>>(), [1_098]);
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that such a request for a peer with no link that is not asked for a while is taken
    /// and released at once, as one for any other block: no task holds it for the block.
    #[tokio::test]
    async fn a_block_too_large_is_not_held_for_a_marked_peer_without_a_link() {
        let (serving, requesting, fetch, sync, handler) = block_sync_with_a_closed_link().await;
        fetch.shared.mark(serving.addr, Instant::now());
        fetch.shared.block_is_too_large(serving.addr, 1_098, TOO_LARGE_WAIT);

        let issue = insert_requests_to(&sync, serving.addr, 1_096..1_101);
        assert!(fetch.fetch(serving.addr, 1_096, 1_101, issue));
        assert_eq!(fetch.num_fetching(), 0);
        eventually(|| outstanding_heights(&sync).is_empty()).await;
        assert!(handler.requests.lock().unwrap().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    /// Tests the one request at a time of a peer that is not asked for a while, when the link
    /// is closed under that request, as a node closes it when the connection ends. That fetch
    /// brought no block, so the time begins again, twice as long from the second on, and holds
    /// while the link is down. Every other request for the peer is taken and released meanwhile:
    /// none is left for a message.
    #[tokio::test]
    async fn a_link_closed_under_the_one_request_starts_the_time_again() {
        // No item of a reply comes.
        let (serving, requesting, mut fetch, sink, _) = linked(|_, _| Canned::Stall(vec![])).await;
        let wait = Duration::from_millis(600);
        fetch.waits.no_block = wait;

        // A fetch brought no block longer ago than the wait: the peer gets one request at a time.
        fetch.shared.mark(serving.addr, Instant::now().checked_sub(wait).unwrap());
        for round in 0..3 {
            assert!(fetch.fetch(serving.addr, 1, 6, ISSUE), "round {round}");
            assert_eq!(fetch.num_fetching(), 1);
            offer_to_a_peer_not_asked(&fetch, &sink, &serving, 6, 11).await;
            offer_to_a_peer_not_asked(&fetch, &sink, &serving, 11, 16).await;
            sleep(Duration::from_millis(100)).await;
            let (before, released) = (fetch.shared.marked_at(serving.addr), sink.released().len());
            requesting.links.close(serving.addr);
            eventually(|| fetch.num_fetching() == 0 && !serving.links.is_up(requesting.addr)).await;
            assert_eq!(sink.released()[released..], [(1, 5)], "round {round}");
            // The time began again, with the link down.
            assert!(fetch.shared.marked_at(serving.addr) > before);
            assert!(fetch.shared.brought_no_block_within(serving.addr, wait));
            offer_to_a_peer_not_asked(&fetch, &sink, &serving, 1, 6).await;
            // The link comes up again: within the wait nothing goes over it.
            link(&requesting, &serving, 1).await;
            offer_to_a_peer_not_asked(&fetch, &sink, &serving, 6, 11).await;
            // After the wait, which doubles each round, the peer is asked again, one request at
            // a time.
            assert!(!fetch.not_asked().is_empty());
            sleep(wait * (1 << round)).await;
            assert!(fetch.shared.peers.lock().contains_key(&serving.addr) && fetch.not_asked().is_empty());
        }
        assert!(sink.inserted_heights().is_empty() && sink.run_out().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a task for a peer whose link does not come up spends the try for a height that
    /// is remembered as too large, and asks nothing: the next task, for a peer whose link is up,
    /// waits the whole wait before it asks.
    #[tokio::test]
    async fn a_task_that_cannot_ask_spends_the_try_for_a_block_too_large() {
        let requests = Requests::default();
        let (serving, requesting, mut fetch, _, seen) =
            linked(block_3_is_too_large(Default::default(), requests.clone())).await;
        let wait = Duration::from_secs(2);
        fetch.waits.too_large = wait;
        fetch_to_the_end(&fetch, &serving, 3, 4).await;
        // The height may be asked for again.
        sleep(wait).await;
        // The peer has no link, and one is expected: its task takes the try. Then the link is no
        // longer expected, and the task asks nothing.
        requesting.links.close(serving.addr);
        eventually(|| !requesting.links.is_up(serving.addr) && !serving.links.is_up(requesting.addr)).await;
        *seen.connected_since.lock().unwrap() = Some(Instant::now());
        let offered = Instant::now();
        assert!(fetch.fetch(serving.addr, 3, 4, ISSUE));
        // The task takes the try: the wait for the next one counts from then.
        eventually(|| next_try_of(&fetch, 3, serving.addr) >= offered + wait).await;
        let due = next_try_of(&fetch, 3, serving.addr);
        *seen.connected_since.lock().unwrap() = None;
        eventually(|| fetch.num_fetching() == 0).await;
        // The task has ended before the next try is due, and it asked nothing.
        assert!(Instant::now() < due, "the task ended {:?} after the next try was due", due.elapsed());
        assert_eq!(requests.lock().unwrap().len(), 1);
        // The link is up again at once. The next task could ask now, and waits until the try is due.
        link(&requesting, &serving, 1).await;
        fetch_to_the_end(&fetch, &serving, 3, 4).await;
        assert_eq!(requests.lock().unwrap().len(), 2);
        assert!(Instant::now() >= due);
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that the first item of a reply which comes later than [`LATE_FIRST_ITEM`] after its
    /// request is logged once, whether it is the status of blocks or of none, and that one which
    /// comes sooner is not.
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn the_first_item_that_comes_late_is_logged() {
        // The replies to the requests from 1,001 and from 1,005 wait at the gate before their
        // first item. The one from 1,005 says that the peer does not have the blocks yet.
        let items = |start, end| match start {
            1_005 => vec![encode_status(BlockResponseStatus::NotYet { latest_height: 1_004 })],
            _ => blocks(start..end),
        };
        let handler = GateHandler::with_items(|start| (start != 1_003).then_some(0), items);
        let synced = block_sync_over(handler.clone(), 4, Waits::default()).await;
        let Synced { serving, requesting, fetch, sync, .. } = synced;
        let num_lines = |start: u32| {
            let reply = format!("The first item of the reply for blocks {start}..{}", start + 2);
            let line = format!("{reply} came from '{}' after ", serving.addr);
            let num_lines = std::cell::Cell::new(0);
            logs_assert(|lines: &[&str]| {
                num_lines.set(lines.iter().filter(|logged| logged.contains(&line)).count());
                Ok(())
            });
            num_lines.get()
        };

        for (start, is_late) in [(1_001, true), (1_003, false), (1_005, true)] {
            let issue = insert_requests_to(&sync, serving.addr, start..start + 2);
            let request = BlockRequest { start_height: start, end_height: start + 2 };
            let not_taken = AtomicU32::new(start);
            let reply = fetch.shared.request_blocks(serving.addr, issue, request, fetch.waits, &not_taken);
            let opens = async {
                if is_late {
                    sleep(LATE_FIRST_ITEM + Duration::from_millis(100)).await;
                    handler.gate.add_permits(1);
                }
            };
            let ((released_from, _), ()) = tokio::join!(reply, opens);
            assert_eq!(released_from, start + 2);
            assert_eq!(num_lines(start), usize::from(is_late), "the request from {start}");
        }
        shut_down([&serving, &requesting]).await;
    }

    /// One step of a scripted reply.
    enum Step {
        Items(Vec<Bytes>),
        /// Waits for a permit of the gate with this index.
        Gate(usize),
    }

    /// Answers its n-th request with the n-th of its plans: the reply ends after its last step.
    struct Scripted {
        plans: Mutex<VecDeque<Vec<Step>>>,
        gates: [Arc<Semaphore>; 2],
        requests: Mutex<Vec<(u32, u32)>>,
    }

    impl Scripted {
        fn new(plans: Vec<Vec<Step>>) -> Arc<Self> {
            let gates = [Arc::new(Semaphore::new(0)), Arc::new(Semaphore::new(0))];
            Arc::new(Self { plans: Mutex::new(plans.into()), gates, requests: Default::default() })
        }

        fn requests(&self) -> Vec<(u32, u32)> {
            self.requests.lock().unwrap().clone()
        }
    }

    impl Handler<TestIdentity> for Scripted {
        async fn handle(&self, _peer: &Peer<TestIdentity>, _route: &'static Route, body: Bytes, place: Place) -> Reply {
            let request = decode_request(&body).unwrap();
            self.requests.lock().unwrap().push((request.start_height, request.end_height));
            let plan = self.plans.lock().unwrap().pop_front().expect("a request without a plan");
            let gates = self.gates.clone();
            let (sender, reply) = Reply::stream(place);
            tokio::spawn(async move {
                for step in plan {
                    match step {
                        Step::Items(items) => {
                            for item in items {
                                if sender.send(item).await.is_err() {
                                    return;
                                }
                            }
                        }
                        Step::Gate(gate) => opens(&gates[gate], &sender).await,
                    }
                }
            });
            reply
        }
    }

    /// Tests a task whose request was issued again, and the task of the new issue for the same
    /// peer, in three orders of their replies: the older task changes nothing.
    #[tokio::test]
    async fn a_task_of_an_older_issue_changes_nothing_whichever_reply_comes_first() {
        let pruned = encode_status(BlockResponseStatus::Pruned { oldest_retained: 1_100 });
        // The first reply, after its gate 0, and the second, after its gate 1.
        let schedules = [
            // The new task brings its blocks first. Then the older one gets the rest of its reply.
            (blocks(1_001..1_003), (1_003..1_006).map(block_item).collect(), blocks(1_003..1_006), true),
            // The reply of the older task ends short while the new one waits.
            (blocks(1_001..1_003), vec![], blocks(1_003..1_006), false),
            // The reply of the older task is a `Pruned`.
            (vec![], vec![pruned], blocks(1_001..1_006), false),
        ];
        for (before_the_gate, older, new, new_comes_first) in schedules {
            let taken_before = before_the_gate.len().saturating_sub(1) as u32;
            let handler = Scripted::new(vec![
                vec![Step::Items(before_the_gate), Step::Gate(0), Step::Items(older)],
                vec![Step::Gate(1), Step::Items(new)],
            ]);
            let Synced { serving, requesting, fetch, sync, refused, seen, .. } =
                block_sync_over(handler.clone(), 4, Waits::default()).await;
            let service = RecordingService::default();
            let issue = insert_requests_to(&sync, serving.addr, 1_001..1_006);
            assert!(fetch.fetch(serving.addr, 1_001, 1_006, issue));
            eventually(|| handler.requests().len() == 1 && response_heights(&sync).len() as u32 == taken_before).await;

            // The peer goes and comes back: block sync issues the rest again.
            sync.remove_peer(&serving.addr);
            add_peer(&sync, &serving);
            sync.try_issuing_block_requests(&service).await;
            eventually(|| handler.requests().len() == 2).await;
            assert_eq!(handler.requests(), [(1_001, 1_006), (1_001 + taken_before, 1_006)]);
            assert_ne!(issue_at(&sync, 1_005), Some(issue));

            let outstanding: Vec<u32> = (1_001 + taken_before..1_006).collect();
            for gate in if new_comes_first { [1, 0] } else { [0, 1] } {
                if gate == 0 {
                    // The older task ends, and releases nothing. The new one is left if it waits.
                    handler.gates[0].add_permits(1);
                    eventually(|| fetch.num_fetching() == usize::from(!new_comes_first)).await;
                    if !new_comes_first {
                        assert_eq!(outstanding_heights(&sync), outstanding);
                    }
                    assert!(failed_heights(&sync).is_empty());
                    assert_eq!(floor_of(&sync, serving.addr), Some(0));
                    assert!(!fetch.shared.brought_no_block_within(serving.addr, Duration::MAX));
                } else {
                    // The new task brings its blocks and ends. The older one is left if it waits.
                    handler.gates[1].add_permits(1);
                    let tasks_left = usize::from(new_comes_first);
                    eventually(|| response_heights(&sync).len() == 5 && fetch.num_fetching() == tasks_left).await;
                }
            }
            eventually(|| fetch.num_fetching() == 0).await;
            assert_eq!(response_heights(&sync), [1_001, 1_002, 1_003, 1_004, 1_005]);
            assert!(outstanding_heights(&sync).is_empty() && failed_heights(&sync).is_empty());
            assert!(refused.lock().unwrap().is_empty() && service.sent.lock().unwrap().is_empty());
            assert_eq!(seen.counts().1, 5);
            assert!(fetch.shared.peers.lock().is_empty());
            shut_down([&serving, &requesting]).await;
        }
    }

    /// Tests that a reply which does not begin in the `progress` of the route is released, and
    /// that its peer is then not asked for a while. The peer has not let the fetch run out: its
    /// answer may wait behind other work.
    #[tokio::test]
    async fn a_reply_that_does_not_begin_is_released() {
        struct Never;
        impl Handler<TestIdentity> for Never {
            async fn handle(
                &self,
                _peer: &Peer<TestIdentity>,
                _route: &'static Route,
                _body: Bytes,
                _place: Place,
            ) -> Reply {
                pending().await
            }
        }
        let serving = node(1, Arc::new(Never), 4).await;
        let requesting = node(2, Arc::new(Refuse), 4).await;
        link(&requesting, &serving, 1).await;
        let sink = Arc::new(Recorder { peer_ip: Some(serving.addr), ..Default::default() });
        let fetch: Fetch = LinkBlockFetch::new(requesting.links.clone(), sink.clone(), |_| None, FetchHooks::default());

        let started = Instant::now();
        fetch_to_the_end(&fetch, &serving, 1, 6).await;
        assert!(started.elapsed() >= BLOCKS.progress, "{:?}", started.elapsed());
        assert_eq!((sink.released(), sink.run_out()), (vec![(1, 5)], vec![]));
        assert!(fetch.shared.brought_no_block_within(serving.addr, NO_BLOCK_WAIT));
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that tasks which panic give their places back: eight tasks whose block hook panics
    /// at their first block end without a wait for a place, and each releases the rest.
    #[tokio::test]
    async fn tasks_that_panic_give_their_places_back() {
        let serving = node(1, Arc::new(CannedHandler(|start, end| Canned::Items(blocks(start..end)))), 4).await;
        let requesting = node(2, Arc::new(Refuse), 4).await;
        link(&requesting, &serving, 1).await;
        let sink = Arc::new(Recorder { peer_ip: Some(serving.addr), ..Default::default() });
        let hooks = FetchHooks { block: Box::new(|| panic!("the block hook panics")), ..FetchHooks::default() };
        let fetch: Fetch = LinkBlockFetch::new(requesting.links.clone(), sink.clone(), |_| None, hooks);

        let started = Instant::now();
        for start in (1..41).step_by(5) {
            assert!(fetch.fetch(serving.addr, start, start + 5, ISSUE));
        }
        eventually(|| fetch.num_fetching() == 0).await;
        assert!(started.elapsed() < ITEM_WAIT / 4, "{:?}", started.elapsed());
        let mut released = sink.released();
        released.sort();
        assert_eq!(released, (1..41).step_by(5).map(|start| (start + 1, start + 4)).collect::<Vec<_>>());
        assert!(fetch.fetching().is_empty() && fetch.shared.peers.lock().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a task whose sink panics at every call, the release too, ends: block sync is no
    /// longer told of its request, its place goes to the next task, and the tasks after it run.
    #[tokio::test]
    async fn a_release_that_panics_ends_the_task() {
        let serving = node(1, Arc::new(CannedHandler(|start, end| Canned::Items(blocks(start..end)))), 4).await;
        let requesting = node(2, Arc::new(Refuse), 4).await;
        link(&requesting, &serving, 1).await;
        let sink = Arc::new(Recorder { peer_ip: Some(serving.addr), ..Default::default() });
        let fetch: Fetch = LinkBlockFetch::new(requesting.links.clone(), sink.clone(), |_| None, FetchHooks::default());

        // The sink panics at a call with another issue than `ISSUE`.
        for start in [1, 6, 11, 16, 21] {
            assert!(fetch.fetch(serving.addr, start, start + 5, ISSUE + 1));
        }
        for start in [26, 31, 36, 41] {
            assert!(fetch.fetch(serving.addr, start, start + 5, ISSUE));
        }
        let started = Instant::now();
        eventually(|| fetch.num_fetching() == 0).await;
        assert!(started.elapsed() < ITEM_WAIT / 4, "{:?}", started.elapsed());
        assert!(fetch.fetching().is_empty() && fetch.shared.peers.lock().is_empty());
        assert_eq!(sink.inserted_heights().len(), 20);
        assert!(sink.released().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    /// Tests replies whose blocks all come and whose end does not: each costs the end wait and a
    /// reset that the serving node counts. Nothing is released, the peer is asked as before, and
    /// the link stays.
    #[tokio::test]
    async fn a_reply_that_does_not_end_costs_a_reset() {
        const REPLIES: u32 = 3;
        let (serving, requesting, fetch, sink, seen) = linked(|start, end| Canned::Stall(blocks(start..end))).await;
        let started = Instant::now();
        for n in 0..REPLIES {
            fetch_to_the_end(&fetch, &serving, 1 + 5 * n, 6 + 5 * n).await;
        }
        assert!(started.elapsed() >= END_WAIT * REPLIES, "{:?}", started.elapsed());
        let resets = || serving.links.link_stats(requesting.addr).map(|stats| stats.replies_cut_by_reset);
        eventually(|| resets() == Some(u64::from(REPLIES))).await;
        assert_eq!(seen.counts(), (REPLIES as usize, 5 * REPLIES as usize));
        assert!(sink.released().is_empty() && sink.run_out().is_empty() && fetch.shared.peers.lock().is_empty());
        assert!(requesting.links.is_up(serving.addr) && serving.links.is_up(requesting.addr));
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a task releases the heights that block sync has not taken when its sink panics
    /// at a block, or one of its hooks, and that it gives up its place.
    #[tokio::test]
    async fn a_sink_or_a_hook_that_panics_releases_the_rest() {
        let serving = node(1, Arc::new(CannedHandler(|start, end| Canned::Items(blocks(start..end)))), 4).await;
        let requesting = node(2, Arc::new(Refuse), 4).await;
        link(&requesting, &serving, 1).await;
        let sink = Arc::new(Recorder { peer_ip: Some(serving.addr), panic_at: Some(3), ..Default::default() });
        // The request hook panics at its second call, the block hook at its fourth.
        let (requests, blocks) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let hooks = FetchHooks {
            request: Box::new(move || assert_ne!(requests.fetch_add(1, Ordering::Relaxed), 1)),
            block: Box::new(move || assert_ne!(blocks.fetch_add(1, Ordering::Relaxed), 3)),
            ..FetchHooks::default()
        };
        let fetch: Fetch = LinkBlockFetch::new(requesting.links.clone(), sink.clone(), |_| None, hooks);

        // The sink panics at block 3. The request hook panics. The block hook panics after block 12.
        for (start, released) in [(1, (3, 5)), (6, (6, 10)), (11, (13, 15))] {
            fetch_to_the_end(&fetch, &serving, start, start + 5).await;
            assert_eq!(sink.released().last(), Some(&released));
        }
        assert_eq!(sink.inserted_heights(), [1, 2, 11, 12]);
        // No task is left, with its place or in the list of block sync.
        assert!(fetch.fetching().is_empty() && fetch.shared.peers.lock().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that the sink of block sync panics when the insert panics on its blocking thread.
    #[tokio::test]
    async fn the_sink_of_block_sync_passes_on_a_panic_of_the_insert() {
        let sync = Arc::new(sample_sync_at_height(1_000));
        let peer_ip = SocketAddr::from(([127, 0, 0, 1], 4130));
        sync.update_peer_locators(peer_ip, &crate::locators::test_helpers::sample_block_locators(1_200), Some(0))
            .unwrap();
        // Block sync refuses block 1,001 for its hash, and the sink's callback panics.
        let issue = insert_requests_to(&sync, peer_ip, 1_001..1_006);
        expect_hash(&sync, 1_001, block_at(1_002).hash());
        let sink = SyncSink::new(&sync, |_, _| panic!("the callback panics"));

        let insert = async move { sink.insert_block(peer_ip, issue, block_at(1_001), version_at(1_001), 0).await };
        assert!(tokio::spawn(insert).await.unwrap_err().is_panic());
    }

    /// Tests what the sink of block sync says of a block that block sync drops for want of room:
    /// not that the block is no longer awaited, and not that it was refused. The block that
    /// block sync needs next is taken all the same.
    #[tokio::test]
    async fn the_sink_of_block_sync_says_that_a_block_was_dropped_for_want_of_room() {
        let sync = Arc::new(sample_sync_at_height(1_000));
        let peer_ip = SocketAddr::from(([127, 0, 0, 1], 4130));
        sync.update_peer_locators(peer_ip, &crate::locators::test_helpers::sample_block_locators(1_200), Some(0))
            .unwrap();
        let issue = insert_requests_to(&sync, peer_ip, 1_001..1_006);
        let sink = SyncSink::new(&sync, |peer_ip, error| panic!("refused a block of '{peer_ip}': {error}"));
        let insert =
            |height, wire_bytes| sink.insert_block(peer_ip, issue, block_at(height), version_at(height), wire_bytes);

        // One block with twice the bytes of the largest item is the fill of block sync.
        assert!(sink.has_room(1_003).await);
        assert_eq!(insert(1_002, 2 * BLOCKS.max_item_bytes).await, Inserted::Continue);
        assert!(sink.has_room(1_001).await && !sink.has_room(1_003).await);
        assert_eq!(insert(1_003, 1).await, Inserted::NoRoom);
        assert_eq!(insert(1_001, 1).await, Inserted::Continue);
        assert_eq!(response_heights(&sync), [1_001, 1_002]);
        assert_eq!(outstanding_heights(&sync), [1_003, 1_004, 1_005]);
        // The sink of a block sync that is gone has room: the task stops at its insert.
        drop(sync);
        assert!(sink.has_room(1_003).await);
        assert_eq!(insert(1_003, 1).await, Inserted::Stop);
    }

    /// Locks the requests of block sync for writing, and then waits for `go_on`, after which a
    /// fetch task asks block sync. Returns whether another task of the runtime, which sleeps a
    /// millisecond at a time, ran a hundred times after that while the requests were still locked.
    async fn others_run_while_the_requests_are_locked(
        sync: &Arc<BlockSync<CurrentNetwork>>,
        go_on: impl Future<Output = ()>,
    ) -> bool {
        let (ticks, goal) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(usize::MAX)));
        let ticker = ticks.clone();
        tokio::spawn(async move {
            loop {
                sleep(Duration::from_millis(1)).await;
                ticker.fetch_add(1, Ordering::Relaxed);
            }
        });
        let is_done = {
            let (ticks, goal) = (ticks.clone(), goal.clone());
            move || ticks.load(Ordering::Relaxed) >= goal.load(Ordering::Relaxed)
        };
        let unlocked = lock_requests_until(sync, is_done);
        go_on.await;
        goal.store(ticks.load(Ordering::Relaxed) + 100, Ordering::Relaxed);
        unlocked.await.unwrap()
    }

    /// Four fetch tasks of one peer ask block sync for room, each before the first block of its
    /// reply, while the requests of block sync are locked. The other tasks of the runtime go on
    /// running, and the tasks get their blocks once the requests are unlocked.
    async fn tasks_ask_for_room_while_the_requests_are_locked() {
        // Every reply waits for the gate before its status.
        let handler = GateHandler::new(|_| Some(0));
        let Synced { serving, requesting, sync, .. } = block_sync_over(handler.clone(), 4, Waits::default()).await;
        cap_tip(&sync, &serving, 1_020);
        sync.try_issuing_block_requests(&RecordingService::unlimited()).await;
        eventually(|| handler.requests.lock().unwrap().len() == 4).await;

        let go_on = async { handler.gate.add_permits(4) };
        assert!(others_run_while_the_requests_are_locked(&sync, go_on).await);
        eventually(|| response_heights(&sync).len() == 20).await;
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a fetch task which asks block sync for room does not wait for the requests of
    /// block sync on a worker of the runtime: this runtime has one.
    #[tokio::test]
    async fn a_task_that_asks_for_room_does_not_hold_the_one_worker() {
        tasks_ask_for_room_while_the_requests_are_locked().await;
    }

    /// Tests the same on a runtime with four workers: the four fetches in flight to one peer do
    /// not hold all four.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn four_tasks_that_ask_for_room_do_not_hold_four_workers() {
        tasks_ask_for_room_while_the_requests_are_locked().await;
    }

    /// Tests that a fetch task which asks whether block sync still awaits its request, here after
    /// it held the request for a block too large, does not wait for the requests of block sync on
    /// a worker of the runtime.
    #[tokio::test]
    async fn a_task_that_asks_whether_its_request_is_awaited_does_not_hold_its_worker() {
        let Synced { serving, requesting, fetch, sync, .. } =
            block_sync_over(Recorded::of_blocks(), 4, Waits::default()).await;
        cap_tip(&sync, &serving, 1_005);
        // The task releases the other heights at once, and asks at the next try of block 1,003.
        fetch.shared.block_is_too_large(serving.addr, 1_003, Duration::from_millis(300));
        let next_try = next_try_of(&fetch, 1_003, serving.addr);
        sync.try_issuing_block_requests(&RecordingService::unlimited()).await;
        eventually(|| outstanding_heights(&sync) == [1_003]).await;

        assert!(others_run_while_the_requests_are_locked(&sync, sleep_until(next_try.into())).await);
        eventually(|| response_heights(&sync) == [1_003]).await;
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that the sink of block sync, when it releases requests, does not wait for the requests
    /// of block sync on a worker of the runtime: this runtime has one.
    #[tokio::test]
    async fn the_sink_of_block_sync_releases_requests_off_the_one_worker() {
        let sync = Arc::new(sample_sync_at_height(1_000));
        let peer_ip = SocketAddr::from(([127, 0, 0, 1], 4130));
        sync.update_peer_locators(peer_ip, &crate::locators::test_helpers::sample_block_locators(1_200), Some(0))
            .unwrap();
        let issue = insert_requests_to(&sync, peer_ip, 1_001..1_006);
        let sink = SyncSink::new(&sync, |peer_ip, error| panic!("refused a block of '{peer_ip}': {error}"));

        let mut released = None;
        let release =
            async { released = Some(tokio::spawn(async move { sink.release(peer_ip, issue, 1_001..1_006).await })) };
        assert!(others_run_while_the_requests_are_locked(&sync, release).await);
        released.unwrap().await.unwrap();
        assert!(outstanding_heights(&sync).is_empty());
    }

    /// Tests the wait for the end of a reply after its last item: an end is no item, an item is
    /// one, and an end that does not come is waited for no longer than the end wait.
    #[tokio::test]
    async fn the_end_of_a_reply_is_awaited_for_the_end_wait() {
        // From height 1 the reply ends after its blocks. From 11 another item follows them. From
        // 21 nothing follows them, and the reply does not end.
        let canned = |start, end| match start {
            1 => Canned::Items(blocks(start..end)),
            11 => Canned::Items(blocks(start..end + 1)),
            _ => Canned::Stall(blocks(start..end)),
        };
        let (serving, requesting, fetch, sink, seen) = linked(canned).await;
        for (start, another) in [(1, false), (11, true), (21, false)] {
            let request = encode_request(BlockRequest::new(start, start + 5).unwrap());
            let mut response = requesting.links.request(serving.addr, &BLOCKS, request).await.unwrap();
            for _ in 0..6 {
                assert!(response.next().await.unwrap().is_some());
            }
            let started = Instant::now();
            assert_eq!(has_another_item(response).await, another, "{start}");
            assert_eq!(started.elapsed() >= END_WAIT, start == 21, "{start}: {:?}", started.elapsed());
        }

        // A task takes every block of each of these replies, and ends well before the link gives
        // up the reply that does not end.
        let started = Instant::now();
        for start in [1, 11, 21] {
            fetch_to_the_end(&fetch, &serving, start, start + 5).await;
        }
        assert!(started.elapsed() < BLOCKS.progress - 2 * END_WAIT, "{:?}", started.elapsed());
        assert_eq!(sink.inserted_heights(), (1..6).chain(11..16).chain(21..26).collect::<Vec<_>>());
        assert!(sink.released().is_empty());
        assert_eq!(seen.counts(), (3, 15));
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a reply whose link ends while its blocks come is released from the block that
    /// did not come.
    #[tokio::test]
    async fn a_reply_whose_link_ends_is_released() {
        let (serving, requesting, fetch, sink, seen) = linked(|_, _| Canned::Stall(blocks([1, 2]))).await;
        assert!(fetch.fetch(serving.addr, 1, 6, ISSUE));
        eventually(|| sink.inserted_heights() == [1, 2]).await;
        assert_eq!(fetch.num_fetching(), 1);

        requesting.links.close(serving.addr);
        eventually(|| fetch.num_fetching() == 0).await;
        assert_eq!((sink.released(), sink.run_out()), (vec![(3, 5)], vec![]));
        assert_eq!(seen.counts(), (1, 2));
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a task waits for the link of a peer for what is left of the link wait since the
    /// peer connected, not for the whole of it.
    #[tokio::test]
    async fn the_link_wait_counts_from_the_connection() {
        let link_wait = Duration::from_secs(60);
        let canned = |start, end| Canned::Items(blocks(start..end));
        let (serving, requesting, fetch, sink, seen) = nodes(canned, link_wait).await;
        // The peer connected half a second less than the link wait ago.
        *seen.connected_since.lock().unwrap() = Some(Instant::now() - link_wait + Duration::from_millis(500));

        let offered = Instant::now();
        assert!(fetch.fetch(serving.addr, 1, 6, ISSUE));
        eventually(|| fetch.num_fetching() == 0).await;
        assert!(offered.elapsed() < link_wait / 2, "{:?}", offered.elapsed());
        assert_eq!(sink.released(), [(1, 5)]);
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a task reads a reply to its end: the serving node counts no reply as cut when
    /// the end of the reply comes a moment after its last block.
    #[tokio::test]
    async fn a_reply_is_read_to_its_end() {
        // The reply waits at the gate after its status and its five blocks.
        let handler = GateHandler::new(|_| Some(6));
        let serving = node(1, handler.clone(), 4).await;
        let requesting = node(2, Arc::new(Refuse), 4).await;
        link(&requesting, &serving, 1).await;
        let sink = Arc::new(Recorder { peer_ip: Some(serving.addr), ..Default::default() });
        let fetch: Fetch = LinkBlockFetch::new(requesting.links.clone(), sink.clone(), |_| None, FetchHooks::default());

        assert!(fetch.fetch(serving.addr, 1, 6, ISSUE));
        eventually(|| sink.inserted_heights().len() == 5).await;
        handler.gate.add_permits(1);
        eventually(|| fetch.num_fetching() == 0).await;

        // A reset of the stream would reach the serving node in this time.
        sleep(Duration::from_millis(200)).await;
        let stats = serving.links.link_stats(requesting.addr).unwrap();
        assert_eq!((stats.served, stats.replies_cut_by_reset), (1, 0));
        assert!(sink.released().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a block which block sync refuses counts as a fetch that brought no block,
    /// although the fetch brought blocks before it: the peer is not asked until the wait has
    /// passed, and then for the blocks that are left.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_block_that_block_sync_refuses_marks_the_peer() {
        let handler = Recorded::of_blocks();
        let wait = Duration::from_millis(500);
        let (serving, requesting, fetch, sync, refused) = block_sync_below_1_100(1_095, handler.clone(), wait).await;
        let service = RecordingService::unlimited();
        let asked = || handler.requests.lock().unwrap().clone();

        // Block sync expects another block at height 1,098.
        let issue = insert_requests_to(&sync, serving.addr, 1_096..1_101);
        expect_hash(&sync, 1_098, block_at(1_099).hash());
        assert!(fetch.fetch(serving.addr, 1_096, 1_101, issue));
        eventually(|| fetch.num_fetching() == 0).await;
        assert_eq!(refused.lock().unwrap().len(), 1);
        assert_eq!(response_heights(&sync), [1_096, 1_097]);

        // The peer is not asked for the wait.
        let not_asked_until = fetch.shared.marked_at(serving.addr).unwrap() + wait;
        assert_eq!(fetch.not_asked(), HashMap::from([(serving.addr, not_asked_until)]));
        assert_eq!(sync.try_issuing_block_requests(&service).await, Some(not_asked_until));
        sleep(wait / 2).await;
        assert_eq!(sync.try_issuing_block_requests(&service).await, Some(not_asked_until));
        assert_eq!(asked(), [(1_096, 1_101)]);

        let fetched = || response_heights(&sync).len() == 5 && fetch.num_fetching() == 0;
        run_request_loop_until(&sync, &service, fetched).await;
        assert_eq!(asked(), [(1_096, 1_101), (1_098, 1_101)]);
        assert_eq!(response_heights(&sync), [1_096, 1_097, 1_098, 1_099, 1_100]);
        assert!(service.sent.lock().unwrap().is_empty() && fetch.shared.peers.lock().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that the block request limit of the peers does not pace a sync over a link: block
    /// sync fetches more chunks from one peer than the limit allows in its interval, and no pass
    /// of its request loop has to wait for a request. The one time that a pass returns is that
    /// of a second ask, which is an hour on here.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_link_sync_is_not_paced_by_the_request_limit() {
        const CHUNKS: usize = 260;
        const ASKS_AGAIN_AFTER: Duration = Duration::from_secs(3_600);
        let handler = Recorded::of_blocks();
        let sync = sample_sync_that_asks_after(1_000, ASKS_AGAIN_AFTER);
        let Synced { serving, requesting, fetch, sync, ledger, refused, seen } =
            block_sync_of(sync, handler.clone(), 4, Waits::default()).await;
        // The peer has the blocks of every chunk.
        let tip = 1_000 + 5 * CHUNKS as u32;
        let locators = crate::locators::test_helpers::sample_block_locators(tip + 200);
        sync.update_peer_locators(serving.addr, &locators, Some(0)).unwrap();
        cap_tip(&sync, &serving, tip);
        // The service has the block request limit of the router.
        let service = RecordingService::default();
        assert!(service.block_request_limit().unwrap().0 < CHUNKS);

        let (started, mut height) = (Instant::now(), 1_000);
        while seen.counts().1 < 5 * CHUNKS {
            assert!(started.elapsed() < Duration::from_secs(60), "{:?}", seen.counts());
            // The ledger takes the blocks that block sync holds.
            let held = response_heights(&sync);
            while held.contains(&(height + 1)) {
                ledger.advance_height();
                height += 1;
            }
            let next_pass = sync.try_issuing_block_requests(&service).await;
            assert!(next_pass.is_none_or(|at| at >= started + ASKS_AGAIN_AFTER), "{next_pass:?}");
            let _ = timeout(Duration::from_millis(100), sync.wait_for_peer_update()).await;
        }
        eventually(|| fetch.num_fetching() == 0).await;
        // Block sync does not cut every request at a multiple of five.
        let (requests, blocks) = seen.counts();
        assert!(requests >= CHUNKS && blocks == 5 * CHUNKS, "{requests} requests, {blocks} blocks");
        assert!(refused.lock().unwrap().is_empty() && service.sent.lock().unwrap().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a block which the ledger got another way, while block sync still awaits it of
    /// the fetch, says nothing against the peer: the task stops and releases the rest of its
    /// request, the node is told of the benign error, and the peer is asked as before.
    #[tokio::test]
    async fn a_block_that_the_ledger_already_has_does_not_mark_the_peer() {
        let handler = Recorded::of_blocks();
        let Synced { serving, requesting, fetch, sync, ledger, refused, seen } =
            block_sync_over(handler.clone(), 4, Waits::default()).await;
        let issue = insert_requests_to(&sync, serving.addr, 1_001..1_006);
        // The ledger gets block 1,001. The request loop has not run since.
        ledger.advance_height();
        assert!(fetch.fetch(serving.addr, 1_001, 1_006, issue));
        eventually(|| fetch.num_fetching() == 0).await;

        let refused = refused.lock().unwrap().clone();
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(refused[0].1.contains("already advanced"), "{refused:?}");
        // No fetch is held against the peer, so nothing says that it is not asked.
        assert!(fetch.shared.peers.lock().is_empty() && fetch.not_asked().is_empty());
        assert_eq!(failed_heights(&sync), [1_001, 1_002, 1_003, 1_004, 1_005]);
        assert!(outstanding_heights(&sync).is_empty() && response_heights(&sync).is_empty());
        assert!(sync.get_peer_heights().contains_key(&serving.addr));
        assert_eq!(seen.counts(), (1, 0));
        shut_down([&serving, &requesting]).await;
    }

    /// Runs the request loop of block sync until `done`, for at most `limit`. Returns whether
    /// `done` held.
    async fn drive(
        sync: &BlockSync<CurrentNetwork>,
        service: &RecordingService,
        limit: Duration,
        done: impl Fn() -> bool,
    ) -> bool {
        let start = Instant::now();
        while start.elapsed() < limit {
            if done() {
                return true;
            }
            sync.try_issuing_block_requests(service).await;
            let _ = timeout(Duration::from_millis(100), sync.wait_for_peer_update()).await;
        }
        done()
    }

    /// Tests what one block that block sync refuses costs while it fetches 20 chunks from the
    /// peer. Block sync releases every request to the peer and issues the chunks again. Of the
    /// tasks of the first issue, only those with a request in flight have asked: the others ask
    /// nothing when they get their place. So the peer gets at most four requests more than chunks.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_refused_block_costs_no_more_requests_than_were_in_flight() {
        const CHUNKS: usize = 20;
        let handler = Arc::new(Recorded {
            delay: Duration::from_millis(100),
            answer: |start, end| Canned::Items(blocks(start..end)),
            requests: Default::default(),
        });
        let (serving, requesting, fetch, sync, refused) =
            block_sync_below_1_100(1_000, handler.clone(), NO_BLOCK_WAIT).await;
        let service = RecordingService::unlimited();
        // The first pass requests most of the chunks.
        sync.try_issuing_block_requests(&service).await;
        assert!(fetch.num_fetching() > CHUNKS / 2);

        // A block response with a block that nobody asked for.
        assert!(sync.insert_block_responses(serving.addr, vec![block_at(2_000)], Some(version_at(2_000))).is_err());
        let synced = || response_heights(&sync).len() == 5 * CHUNKS;
        assert!(drive(&sync, &service, Duration::from_secs(60), synced).await);
        eventually(|| fetch.num_fetching() == 0).await;

        let requests = handler.requests.lock().unwrap().len();
        assert!((CHUNKS..=CHUNKS + IN_FLIGHT).contains(&requests), "{requests}");
        assert!(refused.lock().unwrap().is_empty() && service.sent.lock().unwrap().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    /// Tests the rate that ends the one request at a time of a peer whose link was too slow, at
    /// its edges: a block of 8 MiB in 7.5 s, which is four fetches at twice the step in a wait
    /// for an item.
    #[test]
    fn the_rate_for_four_is_eight_mib_in_seven_and_a_half_seconds() {
        const MIB: u64 = 1024 * 1024;
        let waits = Waits::default();
        let (edge, nanosecond) = (Duration::from_millis(7_500), Duration::from_nanos(1));
        assert!(waits.is_the_rate_for_four(8 * MIB, edge));
        assert!(!waits.is_the_rate_for_four(8 * MIB, edge + nanosecond));
        assert!(!waits.is_the_rate_for_four(8 * MIB - 1, edge));
        // The largest item, and one that took no time.
        assert!(waits.is_the_rate_for_four(1024 * MIB, 128 * edge));
        assert!(!waits.is_the_rate_for_four(1024 * MIB, 128 * edge + nanosecond));
        assert!(waits.is_the_rate_for_four(0, Duration::ZERO));
        // The rate follows the waits of the fetcher.
        let waits = Waits { item: Duration::from_secs(8), item_step: 1_000, ..waits };
        assert!(waits.is_the_rate_for_four(1_000, Duration::from_secs(1)));
        assert!(!waits.is_the_rate_for_four(999, Duration::from_secs(1)));
    }

    /// The item of a block at `height` that is a few times as large as [`block_item`]'s.
    fn large_block_item(height: u32) -> Bytes {
        let rng = &mut snarkvm::prelude::TestRng::fixed(u64::from(height));
        let block = crate::block_sync::tests::sample_block_with_aborted(height, u64::from(height), None, 64, rng);
        let item = encode_block_item(version_at(height), &block).unwrap();
        assert!(item.len() > 2 * block_item(height).len());
        item
    }

    /// The length of a [`large_block_item`]: as the step, only such a block shows a rate.
    fn large_block_step() -> u64 {
        large_block_item(1).len() as u64
    }

    /// The gate of a [`Scripted`] reply that these tests never open: the reply stays in flight.
    const NEVER: usize = 1;

    /// A reply of which no item comes.
    fn no_item() -> Vec<Step> {
        vec![Step::Gate(NEVER)]
    }

    /// A node that serves `plans`, after a first reply of block 1 and then nothing, and a fetcher
    /// over a link to it whose task has given that reply up at the end of a window: the link was
    /// too slow, the peer let the fetch run out, and the wait after that has passed. So the peer
    /// gets one request at a time. The peer counts as connected.
    async fn peer_with_a_slow_link(plans: Vec<Vec<Step>>) -> (Arc<Scripted>, TestNode, TestNode, Fetch, Arc<Recorder>) {
        let first = vec![Step::Items(blocks([1])), Step::Gate(NEVER)];
        let (handler, serving, requesting, mut fetch, sink) =
            peer_that_brings_no_block(std::iter::once(first).chain(plans).collect()).await;
        let no_block = Duration::from_millis(100);
        // No block of the tests is as large as the step.
        fetch.waits = Waits { item: Duration::from_millis(100), item_step: 1 << 20, no_block, ..fetch.waits };

        fetch_to_the_end(&fetch, &serving, 1, 6).await;
        assert_eq!((sink.inserted_heights(), sink.run_out()), (vec![1], vec![(2, 5)]));
        assert!(fetch.shared.slow_at(serving.addr).is_some());
        sleep(no_block).await;
        fetch.waits.item = ITEM_WAIT;
        (handler, serving, requesting, fetch, sink)
    }

    /// Offers the fetcher two requests for `serving`: it sends the first, whose reply stays in
    /// flight, and releases the second.
    async fn one_request_at_a_time(fetch: &Fetch, sink: &Recorder, handler: &Scripted, serving: &TestNode) {
        let (requests, fetching) = (handler.requests().len(), fetch.num_fetching());
        assert!(fetch.fetch(serving.addr, 101, 106, ISSUE));
        assert_eq!(fetch.num_fetching(), fetching + 1);
        offer_to_a_peer_not_asked(fetch, sink, serving, 106, 111).await;
        assert!(fetch.not_asked().contains_key(&serving.addr));
        eventually(|| handler.requests().len() == requests + 1).await;
        assert_eq!(handler.requests().last(), Some(&(101, 106)));
    }

    /// Tests the peer of a link that is too slow for several fetches. A fetch from it ends at a
    /// window with less than the step arrived. After the wait, a request brings three small
    /// blocks: they end the wait, and say nothing of the rate of the link. The peer still gets
    /// one request at a time.
    #[tokio::test]
    async fn after_a_run_out_small_blocks_do_not_end_the_one_request_at_a_time() {
        let plans = vec![vec![Step::Items(blocks(6..9))], no_item()];
        let (handler, serving, requesting, fetch, sink) = peer_with_a_slow_link(plans).await;

        fetch_to_the_end(&fetch, &serving, 6, 9).await;
        assert_eq!(sink.inserted_heights(), [1, 6, 7, 8]);
        assert!(!fetch.shared.brought_no_block_within(serving.addr, Duration::MAX));
        assert!(fetch.not_asked().is_empty());
        one_request_at_a_time(&fetch, &sink, &handler, &serving).await;
        assert_eq!(handler.requests(), [(1, 6), (6, 9), (101, 106)]);
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a block of at least the step which arrives at the rate for four fetches ends
    /// the one request at a time: the peer then gets four requests together.
    #[tokio::test]
    async fn an_item_at_the_rate_ends_it() {
        let large = vec![encode_status(BlockResponseStatus::Blocks), large_block_item(11)];
        let mut plans = vec![vec![Step::Items(blocks(6..9))], vec![Step::Items(large)]];
        plans.extend((0..4).map(|_| no_item()));
        let (handler, serving, requesting, mut fetch, sink) = peer_with_a_slow_link(plans).await;
        fetch_to_the_end(&fetch, &serving, 6, 9).await;
        assert!(fetch.shared.slow_at(serving.addr).is_some());

        // The block is the step, so it shows the rate if it arrives within an eighth of the wait
        // for an item: 7.5 s.
        fetch.waits.item_step = large_block_step();
        fetch_to_the_end(&fetch, &serving, 11, 12).await;
        assert_eq!(sink.inserted_heights(), [1, 6, 7, 8, 11]);
        assert_eq!(fetch.shared.slow_at(serving.addr), None);

        for start in [16, 21, 26, 31] {
            assert!(fetch.fetch(serving.addr, start, start + 5, ISSUE));
        }
        assert!(fetch.num_fetching() == 4 && fetch.not_asked().is_empty());
        eventually(|| handler.requests().len() == 7).await;
        assert_eq!((sink.released(), sink.run_out()), (vec![], vec![(2, 5)]));
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a block of at least the step which arrives below the rate for four fetches
    /// starts the time of the one request at a time again: the peer still gets one request at a
    /// time when the time has passed since the fetch that ran out.
    #[tokio::test]
    async fn an_item_below_the_rate_keeps_it() {
        // Block 6, which is small, and after gate 0 block 7, which is the step.
        let slow = vec![Step::Items(blocks([6])), Step::Gate(0), Step::Items(vec![large_block_item(7)])];
        let (handler, serving, requesting, mut fetch, sink) = peer_with_a_slow_link(vec![slow, no_item()]).await;
        let slow_keep = Duration::from_secs(4);
        // The block shows the rate if it arrives within 0.8 s, an eighth of the wait for an item.
        fetch.waits =
            Waits { item: Duration::from_millis(6_400), item_step: large_block_step(), slow_keep, ..fetch.waits };
        let first = fetch.shared.slow_at(serving.addr).unwrap();

        // The block arrives well over two seconds after the task began to wait for it.
        assert!(fetch.fetch(serving.addr, 6, 8, ISSUE));
        eventually(|| sink.inserted_heights() == [1, 6]).await;
        sleep_until((first + Duration::from_secs(3)).into()).await;
        handler.gates[0].add_permits(1);
        eventually(|| fetch.num_fetching() == 0).await;
        assert_eq!((sink.inserted_heights(), sink.run_out()), (vec![1, 6, 7], vec![(2, 5)]));
        assert!(fetch.shared.slow_at(serving.addr).unwrap() >= first + Duration::from_secs(3));

        // The time has passed since the fetch that ran out, and not since that block.
        sleep_until((first + slow_keep).into()).await;
        one_request_at_a_time(&fetch, &sink, &handler, &serving).await;
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a block at the rate does not end the one request at a time if its request was
    /// sent before the link was too slow: that request was not alone on the link.
    #[tokio::test]
    async fn a_block_of_a_request_sent_before_the_run_out_does_not_end_it() {
        // The first reply: block 6, and after gate 0 block 7, which is the step. The second:
        // block 1, and then nothing.
        let early = vec![Step::Items(blocks([6])), Step::Gate(0), Step::Items(vec![large_block_item(7)])];
        let stalls = vec![Step::Items(blocks([1])), Step::Gate(NEVER)];
        let (handler, serving, requesting, mut fetch, sink) = peer_that_brings_no_block(vec![early, stalls]).await;
        // The first task waits for block 7 as a node does: the block shows the rate if it arrives
        // within 7.5 s.
        fetch.waits = Waits { item: ITEM_WAIT, item_step: large_block_step(), ..fetch.waits };
        assert!(fetch.fetch(serving.addr, 6, 8, ISSUE));
        eventually(|| sink.inserted_heights() == [6]).await;

        // The second fetch ends at a window with less than the step arrived.
        fetch.waits = Waits { item: Duration::from_millis(100), item_step: 1 << 20, ..fetch.waits };
        assert!(fetch.fetch(serving.addr, 1, 6, ISSUE));
        eventually(|| fetch.num_fetching() == 1).await;
        assert_eq!(sink.run_out(), [(2, 5)]);
        let slow_at = fetch.shared.slow_at(serving.addr);
        assert!(slow_at.is_some());

        handler.gates[0].add_permits(1);
        eventually(|| fetch.num_fetching() == 0).await;
        assert_eq!(sink.inserted_heights(), [6, 1, 7]);
        assert_eq!(fetch.shared.slow_at(serving.addr), slow_at);
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a block of at least the step which arrives below the rate for four fetches
    /// starts nothing for a peer whose link was not too slow.
    #[tokio::test]
    async fn an_item_below_the_rate_does_not_start_it() {
        // Block 6, which is small, and after gate 0 block 7, which is the step.
        let slow = vec![Step::Items(blocks([6])), Step::Gate(0), Step::Items(vec![large_block_item(7)])];
        let (handler, serving, requesting, mut fetch, sink) = peer_that_brings_no_block(vec![slow]).await;
        // The block shows the rate if it arrives within a second, an eighth of the wait for an item.
        fetch.waits = Waits { item: Duration::from_secs(8), item_step: large_block_step(), ..fetch.waits };
        let late = Duration::from_millis(1_100);
        assert!(!fetch.waits.is_the_rate_for_four(large_block_step(), late));

        assert!(fetch.fetch(serving.addr, 6, 8, ISSUE));
        eventually(|| sink.inserted_heights() == [6]).await;
        sleep(late).await;
        handler.gates[0].add_permits(1);
        eventually(|| fetch.num_fetching() == 0).await;
        assert_eq!(sink.inserted_heights(), [6, 7]);
        assert_eq!(fetch.shared.slow_at(serving.addr), None);
        assert!(fetch.not_asked().is_empty() && fetch.shared.peers.lock().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a peer whose link was too slow gets one request at a time although its link
    /// ends and comes up again, and several again when the time has passed with no block that
    /// shows the rate.
    #[tokio::test]
    async fn it_outlasts_a_new_link_and_ends_by_time() {
        let mut plans = vec![vec![Step::Items(blocks(6..9))]];
        plans.extend((0..4).map(|_| no_item()));
        let (handler, serving, requesting, mut fetch, sink) = peer_with_a_slow_link(plans).await;
        // The small blocks end the wait after the fetch that ran out: nothing but the slow link
        // is held against the peer.
        fetch_to_the_end(&fetch, &serving, 6, 9).await;
        assert!(!fetch.shared.brought_no_block_within(serving.addr, Duration::MAX));

        // The link ends. A task for the peer waits for a link that does not come, and ends.
        requesting.links.close(serving.addr);
        eventually(|| !requesting.links.is_up(serving.addr) && !serving.links.is_up(requesting.addr)).await;
        fetch_to_the_end(&fetch, &serving, 11, 16).await;
        assert_eq!(sink.released(), [(11, 15)]);
        assert!(fetch.shared.slow_at(serving.addr).is_some());
        // The link is up again.
        link(&requesting, &serving, 1).await;
        one_request_at_a_time(&fetch, &sink, &handler, &serving).await;

        // The time passes: three more requests are sent beside the one in flight.
        fetch.waits.slow_keep = Duration::from_millis(50);
        sleep(Duration::from_millis(60)).await;
        assert!(fetch.not_asked().is_empty());
        for start in [16, 21, 26] {
            assert!(fetch.fetch(serving.addr, start, start + 5, ISSUE));
        }
        assert_eq!(fetch.num_fetching(), 4);
        eventually(|| handler.requests().len() == 6).await;
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a fetch which the peer let run out by silence, with nothing of the reply for
    /// the `progress` of the route, does not start the one request at a time of a slow link:
    /// after the wait and one small block the peer is asked as any other.
    #[tokio::test]
    async fn silence_after_an_item_does_not_start_it() {
        let handler = Scripted::new(vec![
            vec![Step::Items(blocks([1])), Step::Gate(NEVER)],
            vec![Step::Items(blocks([6]))],
            no_item(),
            no_item(),
        ]);
        let (serving, requesting, mut fetch, sink) = linked_to(handler.clone(), Recorder::default(), None).await;
        fetch.waits.no_block = Duration::from_millis(100);

        // The link gives the reply up before a window of the wait for block 2 has ended.
        fetch_to_the_end(&fetch, &serving, 1, 6).await;
        assert_eq!((sink.inserted_heights(), sink.run_out()), (vec![1], vec![(2, 5)]));
        assert!(fetch.shared.brought_no_block_within(serving.addr, Duration::MAX));
        assert_eq!(fetch.shared.slow_at(serving.addr), None);

        sleep(fetch.waits.no_block).await;
        fetch_to_the_end(&fetch, &serving, 6, 7).await;
        assert!(fetch.fetch(serving.addr, 11, 16, ISSUE) && fetch.fetch(serving.addr, 16, 21, ISSUE));
        assert!(fetch.num_fetching() == 2 && fetch.not_asked().is_empty());
        eventually(|| handler.requests().len() == 4).await;
        shut_down([&serving, &requesting]).await;
    }

    /// Tests a task whose block sync has room up to block 2 of the blocks 1 to 5: it asks the
    /// peer for the two and gives them, each with the length of its item. The rest is released,
    /// and nothing is held against the peer.
    #[tokio::test]
    async fn a_task_asks_for_the_blocks_there_is_room_for() {
        let (handler, sink) = (Recorded::of_blocks(), Recorder { room_up_to: Some(2), ..Default::default() });
        let (serving, requesting, fetch, sink) = linked_to(handler.clone(), sink, None).await;
        fetch_to_the_end(&fetch, &serving, 1, 6).await;
        assert_eq!((sink.inserted_heights(), sink.released()), (vec![1, 2], vec![(3, 5)]));
        assert_eq!(*sink.wire_bytes.lock().unwrap(), [block_item(1).len() as u64, block_item(2).len() as u64]);
        assert_eq!(*handler.requests.lock().unwrap(), [(1, 3)]);
        assert!(sink.run_out().is_empty() && fetch.shared.peers.lock().is_empty() && fetch.not_asked().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    /// Tests a task whose block sync has room for the blocks 1 to 5 when the request is sent and
    /// before the first two blocks, and none after: it gives the two blocks and gives the reply up
    /// before the third. The rest is released, and nothing is held against the peer.
    #[tokio::test]
    async fn a_task_ends_its_reply_before_a_block_there_is_no_room_for() {
        // Asked for the last height before the request, then before each block.
        let (handler, sink) = (Recorded::of_blocks(), Recorder { num_times_room: Some(3), ..Default::default() });
        let (serving, requesting, fetch, sink) = linked_to(handler.clone(), sink, None).await;
        fetch_to_the_end(&fetch, &serving, 1, 6).await;
        assert_eq!((sink.inserted_heights(), sink.released()), (vec![1, 2], vec![(3, 5)]));
        assert_eq!(*handler.requests.lock().unwrap(), [(1, 6)]);
        assert!(sink.run_out().is_empty() && fetch.shared.peers.lock().is_empty() && fetch.not_asked().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a task sends no request whose first block block sync has no room for: the
    /// request is released whole, and nothing is held against the peer.
    #[tokio::test]
    async fn a_task_does_not_send_a_request_there_is_no_room_for() {
        let (handler, sink) = (Recorded::of_blocks(), Recorder { room_up_to: Some(5), ..Default::default() });
        let (serving, requesting, fetch, sink) = linked_to(handler.clone(), sink, None).await;
        fetch_to_the_end(&fetch, &serving, 6, 11).await;
        assert_eq!((sink.inserted_heights(), sink.released()), (vec![], vec![(6, 10)]));
        assert!(handler.requests.lock().unwrap().is_empty());
        assert!(sink.run_out().is_empty() && fetch.shared.peers.lock().is_empty() && fetch.not_asked().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    /// Tests a task whose block 3 block sync drops for want of room, although it had room when
    /// the task asked: the task releases the heights from that block on, and nothing is held
    /// against the peer.
    #[tokio::test]
    async fn a_block_that_is_dropped_for_want_of_room_is_released_with_the_rest() {
        let sink = Recorder { dropped_at: Some(3), ..Default::default() };
        let (serving, requesting, fetch, sink) = linked_to(Recorded::of_blocks(), sink, None).await;
        fetch_to_the_end(&fetch, &serving, 1, 6).await;
        assert_eq!((sink.inserted_heights(), sink.released()), (vec![1, 2], vec![(3, 5)]));
        assert!(sink.run_out().is_empty() && fetch.shared.peers.lock().is_empty() && fetch.not_asked().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a task whose first block block sync has no room for holds nothing against the
    /// peer: whether block sync has no room when the task asks before the block, with the request
    /// sent, or drops the block when it comes.
    #[tokio::test]
    async fn no_room_for_the_first_block_of_a_reply_sets_no_mark() {
        // It has room when the task asks before it sends the request.
        let before_the_block = Recorder { num_times_room: Some(1), ..Default::default() };
        let at_the_insert = Recorder { dropped_at: Some(1), ..Default::default() };
        for sink in [before_the_block, at_the_insert] {
            let handler = Recorded::of_blocks();
            let (serving, requesting, fetch, sink) = linked_to(handler.clone(), sink, None).await;
            fetch_to_the_end(&fetch, &serving, 1, 6).await;
            assert_eq!((sink.inserted_heights(), sink.released()), (vec![], vec![(1, 5)]));
            assert_eq!(*handler.requests.lock().unwrap(), [(1, 6)]);
            assert!(sink.run_out().is_empty() && fetch.shared.peers.lock().is_empty() && fetch.not_asked().is_empty());
            shut_down([&serving, &requesting]).await;
        }
    }

    /// A node that gives no item of a reply unless the plan of the request has one, and a fetcher
    /// over a link to it that waits 50 ms for an item, and 200 ms, then twice that and so on,
    /// after a fetch that brought no block. The peer counts as connected.
    async fn peer_that_brings_no_block(
        plans: Vec<Vec<Step>>,
    ) -> (Arc<Scripted>, TestNode, TestNode, Fetch, Arc<Recorder>) {
        let handler = Scripted::new(plans);
        let link_wait = Some(Duration::from_millis(100));
        let (serving, requesting, mut fetch, sink) = linked_to(handler.clone(), Recorder::default(), link_wait).await;
        fetch.waits = Waits { item: Duration::from_millis(50), no_block: NO_BLOCK_BASE, ..fetch.waits };
        (handler, serving, requesting, fetch, sink)
    }

    /// The wait of a [`peer_that_brings_no_block`] after its first fetch without a block.
    const NO_BLOCK_BASE: Duration = Duration::from_millis(200);

    /// Fetches from `serving` as soon as it is asked again, with a fetch that brings no block.
    /// Returns for how long the peer is not asked after it.
    async fn fetch_no_block(fetch: &Fetch, serving: &TestNode) -> Duration {
        eventually(|| fetch.not_asked().is_empty()).await;
        let marked_at = fetch.shared.marked_at(serving.addr);
        fetch_to_the_end(fetch, serving, 1, 6).await;
        assert!(fetch.shared.marked_at(serving.addr) > marked_at);
        fetch.shared.peers.lock()[&serving.addr].no_block_wait(&fetch.waits)
    }

    /// Tests a peer that gives no item of any reply: it is asked again after a wait that doubles
    /// each time, so its requests are at least 200, 400 and 800 ms apart.
    #[tokio::test]
    async fn the_wait_doubles_while_no_block_comes() {
        // Notes when each request came, and begins a reply of which no item comes.
        let asked = Arc::new(Mutex::new(Vec::new()));
        let canned = {
            let asked = asked.clone();
            move |_, _| {
                asked.lock().unwrap().push(Instant::now());
                Canned::Stall(vec![])
            }
        };
        let (serving, requesting, mut fetch, sink) =
            linked_to(Arc::new(CannedHandler(canned)), Recorder::default(), None).await;
        fetch.waits = Waits { item: Duration::from_millis(50), no_block: NO_BLOCK_BASE, ..fetch.waits };

        for _ in 0..4 {
            fetch_no_block(&fetch, &serving).await;
        }
        let asked = asked.lock().unwrap().clone();
        let gaps: Vec<_> = asked.windows(2).map(|pair| pair[1] - pair[0]).collect();
        assert_eq!(gaps.len(), 3);
        for (gap, doublings) in gaps.iter().zip(0..) {
            assert!(*gap >= NO_BLOCK_BASE * (1 << doublings), "{gaps:?}");
        }
        assert!(sink.inserted_heights().is_empty() && sink.run_out().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a block of a request sent since ends the doubling: the next fetch that brings
    /// no block is followed by the first wait again. The fetcher has not forgotten the peer in
    /// between: the task of that block still runs.
    #[tokio::test]
    async fn a_block_ends_the_doubling() {
        // The third reply waits at gate 0 after two blocks.
        let with_blocks = vec![Step::Items(blocks(1..3)), Step::Gate(0)];
        let plans = vec![no_item(), no_item(), with_blocks, no_item()];
        let (handler, serving, requesting, mut fetch, sink) = peer_that_brings_no_block(plans).await;
        assert_eq!(fetch_no_block(&fetch, &serving).await, NO_BLOCK_BASE);
        assert_eq!(fetch_no_block(&fetch, &serving).await, 2 * NO_BLOCK_BASE);

        eventually(|| fetch.not_asked().is_empty()).await;
        let item_wait = std::mem::replace(&mut fetch.waits.item, ITEM_WAIT);
        assert!(fetch.fetch(serving.addr, 1, 6, ISSUE));
        eventually(|| sink.inserted_heights() == [1, 2]).await;
        assert_eq!(fetch.shared.marked_at(serving.addr), None);

        // A fetch beside that task brings no block.
        fetch.waits.item = item_wait;
        assert!(fetch.fetch(serving.addr, 11, 16, ISSUE));
        eventually(|| fetch.num_fetching() == 1 && fetch.shared.marked_at(serving.addr).is_some()).await;
        assert_eq!(fetch.shared.peers.lock()[&serving.addr].no_block_wait(&fetch.waits), NO_BLOCK_BASE);
        handler.gates[0].add_permits(1);
        eventually(|| fetch.num_fetching() == 0).await;
        assert!(sink.run_out().is_empty());
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that the fetcher remembers how often a peer brought no block although its link ends
    /// and comes up again after the wait: the next wait is twice the last.
    #[tokio::test]
    async fn the_doubling_outlasts_a_new_link() {
        let (_, serving, requesting, fetch, sink) =
            peer_that_brings_no_block(vec![no_item(), no_item(), no_item()]).await;
        assert_eq!(fetch_no_block(&fetch, &serving).await, NO_BLOCK_BASE);
        assert_eq!(fetch_no_block(&fetch, &serving).await, 2 * NO_BLOCK_BASE);

        // The wait passes and the link ends. A task for the peer waits for a link that does not
        // come, and ends.
        eventually(|| fetch.not_asked().is_empty()).await;
        requesting.links.close(serving.addr);
        eventually(|| !requesting.links.is_up(serving.addr) && !serving.links.is_up(requesting.addr)).await;
        let released = sink.released().len();
        fetch_to_the_end(&fetch, &serving, 11, 16).await;
        assert_eq!(sink.released()[released..], [(11, 15)]);
        // The link is up again.
        link(&requesting, &serving, 1).await;
        assert_eq!(fetch_no_block(&fetch, &serving).await, 4 * NO_BLOCK_BASE);
        shut_down([&serving, &requesting]).await;
    }

    /// Tests the wait after each of the fetches in a row that bring no block: it doubles from 10 s
    /// up to 320 s, and stays there.
    #[test]
    fn the_wait_stops_doubling_at_its_cap() {
        let wait_after = |waits: &Waits, num_no_block_waits| {
            PeerFetches { num_no_block_waits, ..Default::default() }.no_block_wait(waits).as_secs()
        };
        let waits = Waits::default();
        // A peer of which the tests noted a fetch by hand has the first wait.
        assert_eq!(wait_after(&waits, 0), 10);
        let secs: Vec<_> = (1..=8).map(|times| wait_after(&waits, times)).collect();
        assert_eq!(secs, [10, 20, 40, 80, 160, 320, 320, 320]);
        assert_eq!(wait_after(&waits, u32::MAX), 320);
        // The cap follows the waits of the fetcher, and may be other than a doubling.
        let waits = Waits { no_block: Duration::from_secs(2), max_no_block: Duration::from_secs(7), ..waits };
        assert_eq!((1..=4).map(|times| wait_after(&waits, times)).collect::<Vec<_>>(), [2, 4, 7, 7]);
    }

    /// Tests the caps of the waits of a peer that declines requests. After ten requests in a row
    /// that it had no place for, the peer is asked again within [`MAX_NO_PLACE_WAIT`]. After ten
    /// that it refused by its limit of requests, it is asked again within [`MAX_NO_BLOCK_WAIT`].
    #[tokio::test]
    async fn a_peer_that_had_no_place_ten_times_is_asked_again_within_eight_seconds() {
        let (serving, requesting, fetch, ..) = nodes(|start, end| Canned::Items(blocks(start..end)), LINK_WAIT).await;
        let (shared, waits, peer_ip) = (&fetch.shared, fetch.waits, serving.addr);
        assert_eq!((waits.max_no_place, waits.max_no_block), (Duration::from_secs(8), Duration::from_secs(320)));
        // The waits, in seconds, that begin with ten refusals in a row: each is of a request that
        // was sent after the wait before it ended.
        let waits_of = |refusal: Refusal| {
            let after_any_wait = Instant::now() + 2 * MAX_NO_BLOCK_WAIT;
            let wait = || shared.declined(peer_ip, refusal, after_any_wait, &waits).unwrap().as_secs();
            (0..10).map(|_| wait()).collect::<Vec<_>>()
        };
        let not_asked_until = || fetch.not_asked().get(&peer_ip).copied();
        let forget_the_peer = || *shared.peers.lock().entry(peer_ip).or_default() = PeerFetches::default();

        forget_the_peer();
        assert_eq!(waits_of(Refusal::RateLimited), [10, 20, 40, 80, 160, 320, 320, 320, 320, 320]);
        let refused_at = shared.peers.lock()[&peer_ip].rate_limited.at.unwrap();
        assert_eq!(not_asked_until(), Some(refused_at + MAX_NO_BLOCK_WAIT));

        forget_the_peer();
        assert_eq!(waits_of(Refusal::NoPlace), [1, 2, 4, 8, 8, 8, 8, 8, 8, 8]);
        let (refused_at, times) = shared.no_place(peer_ip);
        assert_eq!((times, not_asked_until()), (10, Some(refused_at.unwrap() + MAX_NO_PLACE_WAIT)));
        shut_down([&serving, &requesting]).await;
    }

    /// Tests a fetcher that gives four replies up for want of room in block sync, and asks the
    /// peer for the rest of each while the peer still reads for them: the peer has no place for
    /// the requests. That is no fetch that brought no block. The peer is not asked for a time
    /// that began before the heights were released, a request offered in it is not sent, and
    /// after it the peer serves the heights: one request first, and the others after its block.
    #[tokio::test]
    async fn a_peer_that_has_no_place_for_a_request_is_asked_again_after_its_wait() {
        // The first read of the second block of each reply waits until `reads_go_on`, or until
        // the test has ended.
        let (reads_go_on, read) = (Arc::new(AtomicBool::new(false)), Mutex::new(HashSet::new()));
        let test = Arc::new(());
        let get_block = {
            let (reads_go_on, test) = (reads_go_on.clone(), Arc::downgrade(&test));
            move |height: u32| {
                let is_first = height % 5 == 2 && read.lock().unwrap().insert(height);
                while is_first && !reads_go_on.load(Ordering::SeqCst) && test.strong_count() > 0 {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Ok(block_at(height))
            }
        };
        // A reply is full with its second block: the handler reads that block after the first.
        let full_at_bytes = (1..=20).map(|height| block_item(height).len() as u64).max().unwrap() + 1;
        let handler = Arc::new(BlocksHandler::for_test(100, None, full_at_bytes, BLOCKS.max_item_bytes, get_block));
        // Block sync has room for the first and the last block of each request: the request is
        // sent whole, and its reply is given up before the second block.
        let has_room = Arc::new(AtomicBool::new(false));
        let room = {
            let has_room = has_room.clone();
            move |height: u32| height % 5 <= 1 || has_room.load(Ordering::SeqCst)
        };
        let sink = Recorder { room: Some(Box::new(room)), ..Default::default() };
        let (serving, requesting, mut fetch, sink) = linked_to(handler.clone(), sink, None).await;
        let wait = Duration::from_secs(60);
        fetch.waits = Waits { no_place: wait, max_no_place: wait, ..fetch.waits };
        let stats = || serving.links.link_stats(requesting.addr).unwrap();
        let no_place_at = || fetch.shared.no_place(serving.addr).0;

        let rest = [(2, 5), (7, 10), (12, 15), (17, 20)];
        for (second, _) in rest {
            assert!(fetch.fetch(serving.addr, second - 1, second + 4, ISSUE));
        }
        eventually(|| rest.iter().all(|heights| sink.released().contains(heights))).await;
        assert_eq!((stats().served, handler.num_producing(), no_place_at()), (4, 4, None));

        // Block sync has room again, and the four reads go on.
        has_room.store(true, Ordering::SeqCst);
        for (first, last) in rest {
            assert!(fetch.fetch(serving.addr, first, last + 1, ISSUE));
        }
        eventually(|| sink.released().len() == 8).await;
        assert_eq!((stats().served, stats().refused_serving_limit), (4, 4));
        assert_eq!(fetch.shared.marked_at(serving.addr), None);
        let no_place_at = no_place_at().unwrap();
        assert!(sink.released_at.lock().unwrap()[4..].iter().all(|released_at| *released_at >= no_place_at));
        assert_eq!(fetch.not_asked().get(&serving.addr), Some(&(no_place_at + fetch.waits.no_place)));
        offer_to_a_peer_not_asked(&fetch, &sink, &serving, 2, 6).await;
        assert_eq!((stats().served, stats().refused_serving_limit), (4, 4));

        // The reads end and the wait has passed. Of the four ranges the peer is asked for one, and
        // a block of its reply ends the count of the waits. Then the peer serves the others.
        reads_go_on.store(true, Ordering::SeqCst);
        fetch.waits.no_place = Duration::ZERO;
        assert!(fetch.not_asked().is_empty());
        for (requests, served) in [(&rest[..], 5), (&rest[1..], 8)] {
            for (first, last) in requests {
                assert!(fetch.fetch(serving.addr, *first, last + 1, ISSUE));
            }
            eventually(|| fetch.num_fetching() == 0).await;
            assert_eq!((stats().served, fetch.shared.no_place(serving.addr)), (served, (None, 0)));
        }
        let mut inserted = sink.inserted_heights();
        inserted.sort_unstable();
        assert_eq!(inserted, [1, 2, 3, 6, 7, 8, 11, 12, 13, 16, 17, 18]);
        assert_eq!((stats().refused_serving_limit, fetch.shared.marked_at(serving.addr)), (4, None));
        shut_down([&serving, &requesting]).await;
    }

    /// Tests a peer that has no place for any request: it is not asked for a wait that doubles
    /// each time up to the cap, whatever number of requests found no place at once, and no fetch
    /// counts as one that brought no block. A request offered in a wait is not sent. A block ends
    /// the doubling.
    #[tokio::test]
    async fn the_wait_doubles_while_a_peer_has_no_place() {
        const BASE: Duration = Duration::from_secs(60);
        let serves = Arc::new(AtomicBool::new(false));
        let canned = {
            let serves = serves.clone();
            move |start, _| match serves.load(Ordering::SeqCst) {
                true => Canned::Items(blocks([start])),
                false => Canned::Refuse(Refusal::NoPlace),
            }
        };
        let (serving, requesting, mut fetch, sink) =
            linked_to(Arc::new(CannedHandler(canned)), Recorder::default(), None).await;
        fetch.waits = Waits { no_place: BASE, max_no_place: 2 * BASE, ..fetch.waits };
        let refused = || serving.links.link_stats(requesting.addr).unwrap().handler_refused.no_place;
        let wait = || fetch.shared.peers.lock()[&serving.addr].no_place.wait(BASE, 2 * BASE);
        // Moves the time at which the peer had no place back by its wait: the wait has passed.
        let pass_the_wait = || {
            let mut peers = fetch.shared.peers.lock();
            let peer = peers.get_mut(&serving.addr).unwrap();
            let passed = peer.no_place.wait(BASE, 2 * BASE) + Duration::from_millis(1);
            peer.no_place.at = Some(peer.no_place.at.unwrap().checked_sub(passed).unwrap());
        };

        for doublings in [1, 2, 2] {
            assert!(fetch.not_asked().is_empty());
            let refused_before = refused();
            for start in [1, 6, 11, 16] {
                assert!(fetch.fetch(serving.addr, start, start + 5, ISSUE));
            }
            eventually(|| fetch.num_fetching() == 0).await;
            assert!((1..=4).contains(&(refused() - refused_before)));
            let no_place_at = fetch.shared.no_place(serving.addr).0.unwrap();
            assert_eq!(fetch.not_asked().get(&serving.addr), Some(&(no_place_at + doublings * BASE)));
            // In the wait, a request is not sent.
            let refused_before = refused();
            offer_to_a_peer_not_asked(&fetch, &sink, &serving, 1, 6).await;
            assert_eq!(refused(), refused_before);
            pass_the_wait();
        }
        assert_eq!(fetch.shared.marked_at(serving.addr), None);
        assert!(sink.inserted_heights().is_empty() && sink.run_out().is_empty());

        // A block of a request sent since ends the doubling.
        assert!(fetch.not_asked().is_empty());
        serves.store(true, Ordering::SeqCst);
        assert!(fetch.fetch(serving.addr, 1, 6, ISSUE));
        eventually(|| sink.inserted_heights() == [1]).await;
        serves.store(false, Ordering::SeqCst);
        assert!(fetch.fetch(serving.addr, 6, 11, ISSUE));
        eventually(|| fetch.not_asked().contains_key(&serving.addr)).await;
        assert_eq!((wait(), fetch.shared.marked_at(serving.addr)), (BASE, None));
        eventually(|| fetch.num_fetching() == 0).await;
        shut_down([&serving, &requesting]).await;
    }

    /// Tests the rules of the count of a peer's waits for a place, by the time at which a request
    /// was sent. A refusal of a request sent before the last wait ended begins no wait. One of a
    /// request sent after it begins the next, twice as long, at the refusal. A block of a request
    /// sent before the last refusal leaves the count, and one of a request sent after it ends
    /// the count.
    #[tokio::test]
    async fn the_rules_of_the_count_of_waits_for_a_place() {
        const MS: Duration = Duration::from_millis(1);
        let (serving, requesting, fetch, ..) = linked(|start, end| Canned::Items(blocks(start..end))).await;
        let (shared, waits, peer_ip) = (&fetch.shared, fetch.waits, serving.addr);
        // The first wait, of 1 s, began 5 s ago.
        let at = Instant::now().checked_sub(Duration::from_secs(5)).unwrap();
        shared.set_no_place(peer_ip, at, 1);
        assert_eq!(shared.declined(peer_ip, Refusal::NoPlace, at + 900 * MS, &waits), None);
        assert_eq!(shared.no_place(peer_ip), (Some(at), 1));
        let before = Instant::now();
        assert_eq!(shared.declined(peer_ip, Refusal::NoPlace, at + 1_100 * MS, &waits), Some(2 * NO_PLACE_WAIT));
        let (second_at, times) = shared.no_place(peer_ip);
        assert!(second_at.unwrap() >= before && times == 2);

        shared.set_no_place(peer_ip, at, 3);
        shared.block_came(peer_ip, 1, at - MS, 100, MS, waits);
        assert_eq!(shared.no_place(peer_ip), (Some(at), 3));
        shared.block_came(peer_ip, 1, at + MS, 100, MS, waits);
        assert_eq!(shared.no_place(peer_ip), (None, 0));
        shut_down([&serving, &requesting]).await;
    }

    /// Refuses the request for the range that starts at `1 + 5 * n` for want of a place, once its
    /// `n`-th gate gives a permit.
    struct RefusesAtItsGate {
        gates: [Semaphore; 4],
        num_requests: AtomicUsize,
    }

    impl Handler<TestIdentity> for RefusesAtItsGate {
        async fn handle(
            &self,
            _peer: &Peer<TestIdentity>,
            _route: &'static Route,
            body: Bytes,
            _place: Place,
        ) -> Reply {
            let request = decode_request(&body).unwrap();
            self.num_requests.fetch_add(1, Ordering::SeqCst);
            self.gates[request.start_height as usize / 5].acquire().await.unwrap().forget();
            Reply::refused(Refusal::NoPlace)
        }
    }

    /// Tests four requests in flight that a peer refuses for want of a place one after the other,
    /// with the wait of a node. The first refusal begins the one wait, and a fifth task, which
    /// waited for its turn among the four, sends nothing in it. No other refusal begins a wait:
    /// not the last either, which comes after the wait, of a request sent before it ended. Until
    /// that request ends the peer is not asked, as it gets one request at a time. The count
    /// outlives the tasks that end after the wait: the next request that is refused begins a wait
    /// twice as long.
    #[tokio::test]
    async fn four_refused_together_begin_one_wait_and_a_task_that_waited_sends_nothing() {
        let gates = std::array::from_fn(|_| Semaphore::new(0));
        let handler = Arc::new(RefusesAtItsGate { gates, num_requests: Default::default() });
        let (serving, requesting, fetch, sink) = linked_to(handler.clone(), Recorder::default(), None).await;
        assert_eq!(fetch.waits.no_place, NO_PLACE_WAIT);
        let no_place = || fetch.shared.no_place(serving.addr);
        let num_requests = || handler.num_requests.load(Ordering::SeqCst);
        let are_released = |ranges: &[(u32, u32)]| ranges.iter().all(|range| sink.released().contains(range));

        for start in [1, 6, 11, 16] {
            assert!(fetch.fetch(serving.addr, start, start + 5, ISSUE));
        }
        // The four requests are with the peer, so the fifth task waits for its turn.
        eventually(|| num_requests() == 4).await;
        assert!(fetch.fetch(serving.addr, 21, 26, ISSUE));
        assert_eq!((fetch.num_fetching(), no_place()), (5, (None, 0)));

        // The first refusal begins the wait. The fifth task has its turn, and sends nothing.
        handler.gates[0].add_permits(1);
        eventually(|| are_released(&[(1, 5), (21, 25)])).await;
        let first_at = no_place().0.unwrap();
        assert_eq!((no_place().1, num_requests()), (1, 4));
        // Two refusals in the wait begin none.
        handler.gates[1].add_permits(1);
        handler.gates[2].add_permits(1);
        eventually(|| are_released(&[(6, 10), (11, 15)])).await;
        assert_eq!(no_place(), (Some(first_at), 1));

        // The wait ends, 1 s after it began. A request is in flight, so the peer is not asked.
        eventually(|| first_at.elapsed() >= NO_PLACE_WAIT).await;
        offer_to_a_peer_not_asked(&fetch, &sink, &serving, 26, 31).await;
        // The last refusal comes after the wait, of a request sent before it ended: no wait
        // begins. The last task ends, and the count stays.
        handler.gates[3].add_permits(1);
        eventually(|| fetch.num_fetching() == 0).await;
        assert_eq!((no_place(), fetch.not_asked().len(), num_requests()), ((Some(first_at), 1), 0, 4));
        let mut released = sink.released();
        released.sort_unstable();
        assert_eq!(released, [(1, 5), (6, 10), (11, 15), (16, 20), (21, 25), (26, 30)]);
        assert!(sink.run_out().is_empty());
        assert_eq!(fetch.shared.marked_at(serving.addr), None);

        // The next request that is refused begins the second wait, of 2 s.
        handler.gates[0].add_permits(1);
        assert!(fetch.fetch(serving.addr, 1, 6, ISSUE));
        eventually(|| fetch.num_fetching() == 0).await;
        let (second_at, times) = no_place();
        assert!(second_at.unwrap() > first_at && times == 2);
        assert_eq!(fetch.not_asked().get(&serving.addr), Some(&(second_at.unwrap() + 2 * NO_PLACE_WAIT)));
        assert_eq!(fetch.shared.marked_at(serving.addr), None);
        shut_down([&serving, &requesting]).await;
    }

    /// Offers the fetcher four ranges of five blocks for `serving`, the first from `first`.
    fn offer_four(fetch: &Fetch, serving: &TestNode, first: u32) {
        for start in (first..).step_by(5).take(4) {
            assert!(fetch.fetch(serving.addr, start, start + 5, ISSUE));
        }
    }

    /// Tests a peer that refuses requests by its limit of requests. No fetch counts as one that
    /// brought no block, the heights are released, and the peer is not asked for
    /// [`RATE_LIMITED_WAIT`]: a request offered in the wait is not sent. After the wait it gets
    /// one request of four, and the refusal of that begins a wait twice as long. A block of the
    /// one request after that wait ends the count.
    #[tokio::test]
    async fn a_rate_limited_peer_is_not_marked_and_not_asked_for_the_wait() {
        let serves = Arc::new(AtomicBool::new(false));
        let canned = {
            let serves = serves.clone();
            move |start, end| match serves.load(Ordering::SeqCst) {
                true => Canned::Items(blocks(start..end)),
                false => Canned::Refuse(Refusal::RateLimited),
            }
        };
        let (serving, requesting, fetch, sink) =
            linked_to(Arc::new(CannedHandler(canned)), Recorder::default(), None).await;
        assert_eq!(fetch.waits.rate_limited, RATE_LIMITED_WAIT);
        let refused = || serving.links.link_stats(requesting.addr).unwrap().handler_refused.rate_limited;
        let rate_limited = || {
            let peers = fetch.shared.peers.lock();
            peers.get(&serving.addr).map_or((None, 0), |peer| (peer.rate_limited.at, peer.rate_limited.num_waits))
        };
        // Moves the time at which the peer refused back by its wait: the wait has passed.
        let pass_the_wait = |wait: Duration| {
            let mut peers = fetch.shared.peers.lock();
            let at = &mut peers.get_mut(&serving.addr).unwrap().rate_limited.at;
            *at = Some(at.unwrap().checked_sub(wait + Duration::from_millis(1)).unwrap());
        };

        offer_four(&fetch, &serving, 1);
        eventually(|| fetch.num_fetching() == 0).await;
        let (at, times) = rate_limited();
        assert!(times == 1 && (1..=4).contains(&refused()));
        assert_eq!(fetch.not_asked(), HashMap::from([(serving.addr, at.unwrap() + RATE_LIMITED_WAIT)]));
        let mut released = sink.released();
        released.sort_unstable();
        assert_eq!(released, [(1, 5), (6, 10), (11, 15), (16, 20)]);
        assert!(sink.run_out().is_empty() && sink.inserted_heights().is_empty());
        assert_eq!((fetch.shared.marked_at(serving.addr), fetch.shared.no_place(serving.addr)), (None, (None, 0)));
        // In the wait, a request is not sent.
        let refused_before = refused();
        offer_to_a_peer_not_asked(&fetch, &sink, &serving, 1, 6).await;
        assert_eq!(refused(), refused_before);

        // The wait has passed: one request of four is sent, and its refusal begins the next wait.
        pass_the_wait(RATE_LIMITED_WAIT);
        assert!(fetch.not_asked().is_empty());
        offer_four(&fetch, &serving, 1);
        eventually(|| fetch.num_fetching() == 0).await;
        let (second_at, times) = rate_limited();
        assert_eq!((times, refused()), (2, refused_before + 1));
        assert_eq!(fetch.not_asked(), HashMap::from([(serving.addr, second_at.unwrap() + 2 * RATE_LIMITED_WAIT)]));
        assert_eq!(fetch.shared.marked_at(serving.addr), None);

        // The blocks of the one request after that wait end the count.
        pass_the_wait(2 * RATE_LIMITED_WAIT);
        serves.store(true, Ordering::SeqCst);
        offer_four(&fetch, &serving, 1);
        eventually(|| fetch.num_fetching() == 0).await;
        assert_eq!((sink.inserted_heights(), rate_limited()), (vec![1, 2, 3, 4, 5], (None, 0)));
        shut_down([&serving, &requesting]).await;
    }

    /// Tests a peer whose wait for a place has passed, with no block of a request sent since: it
    /// gets one request at a time. Of four requests that are offered, one is sent and the others
    /// are released. While that one is in flight the peer is not asked. Its blocks end that: the
    /// next four are all sent.
    #[tokio::test]
    async fn after_a_no_place_wait_the_peer_gets_one_request_at_a_time() {
        let handler = GateHandler::new(|_| Some(0));
        let (serving, requesting, fetch, sink) = linked_to(handler.clone(), Recorder::default(), None).await;
        let num_requests = || handler.requests.lock().unwrap().len();
        let at = Instant::now().checked_sub(Duration::from_secs(5)).unwrap();
        fetch.shared.set_no_place(serving.addr, at, 1);
        assert!(fetch.not_asked().is_empty());

        offer_four(&fetch, &serving, 1);
        eventually(|| sink.released().len() == 3 && num_requests() == 1).await;
        assert_eq!((fetch.num_fetching(), fetch.shared.no_place(serving.addr)), (1, (Some(at), 1)));
        assert!(fetch.not_asked().contains_key(&serving.addr));
        offer_to_a_peer_not_asked(&fetch, &sink, &serving, 21, 26).await;
        assert_eq!(num_requests(), 1);

        handler.gate.add_permits(1);
        eventually(|| fetch.num_fetching() == 0).await;
        assert_eq!((sink.inserted_heights(), fetch.shared.no_place(serving.addr)), (vec![1, 2, 3, 4, 5], (None, 0)));
        offer_four(&fetch, &serving, 6);
        eventually(|| num_requests() == 5).await;
        handler.gate.add_permits(4);
        eventually(|| fetch.num_fetching() == 0).await;
        assert_eq!((sink.inserted_heights().len(), fetch.shared.marked_at(serving.addr)), (25, None));
        shut_down([&serving, &requesting]).await;
    }

    /// Tests which block gives a peer its four requests again after it had no place for one. The
    /// blocks of a request that was sent before the refusal do not: the peer still gets one
    /// request of the four that are offered next. The blocks of that request do: the four after
    /// it are all sent.
    #[tokio::test]
    async fn a_block_of_a_later_request_gives_the_peer_its_four_again() {
        // The reply to the request for the first range waits at the gate.
        let handler = GateHandler::new(|start| (start == 1).then_some(0));
        let (serving, requesting, mut fetch, sink) = linked_to(handler.clone(), Recorder::default(), None).await;
        fetch.waits.no_place = Duration::ZERO;
        let num_requests = || handler.requests.lock().unwrap().len();

        assert!(fetch.fetch(serving.addr, 1, 6, ISSUE));
        eventually(|| num_requests() == 1).await;
        // The peer has no place for a request after that, and its wait passes at once.
        sleep(Duration::from_millis(2)).await;
        let at = Instant::now();
        fetch.shared.set_no_place(serving.addr, at, 1);
        handler.gate.add_permits(1);
        eventually(|| fetch.num_fetching() == 0).await;
        assert_eq!(
            (sink.inserted_heights(), fetch.shared.no_place(serving.addr)),
            (vec![1, 2, 3, 4, 5], (Some(at), 1))
        );

        offer_four(&fetch, &serving, 6);
        eventually(|| fetch.num_fetching() == 0).await;
        assert_eq!((num_requests(), sink.inserted_heights().len()), (2, 10));
        assert_eq!(fetch.shared.no_place(serving.addr), (None, 0));

        offer_four(&fetch, &serving, 11);
        eventually(|| fetch.num_fetching() == 0).await;
        assert_eq!((num_requests(), sink.inserted_heights().len()), (6, 30));
        shut_down([&serving, &requesting]).await;
    }

    /// Tests a peer that has no place for any request, with waits that pass: the requests that
    /// are offered first begin one wait, and after each wait the peer gets one request of four,
    /// whose refusal begins a wait twice as long.
    #[tokio::test]
    async fn the_no_place_wait_doubles_when_the_one_request_is_refused_again() {
        const BASE: Duration = Duration::from_millis(100);
        let (serving, requesting, mut fetch, sink, _) = linked(|_, _| Canned::Refuse(Refusal::NoPlace)).await;
        fetch.waits.no_place = BASE;
        let refused = || serving.links.link_stats(requesting.addr).unwrap().handler_refused.no_place;

        for times in 1..=4 {
            eventually(|| fetch.not_asked().is_empty()).await;
            let refused_before = refused();
            offer_four(&fetch, &serving, 1);
            eventually(|| fetch.num_fetching() == 0).await;
            let num_refused = refused() - refused_before;
            assert!(if times == 1 { (1..=4).contains(&num_refused) } else { num_refused == 1 });
            let (at, num_waits) = fetch.shared.no_place(serving.addr);
            assert_eq!(num_waits, times);
            assert_eq!(fetch.not_asked(), HashMap::from([(serving.addr, at.unwrap() + BASE * (1 << (times - 1)))]));
        }
        assert!(sink.inserted_heights().is_empty() && sink.run_out().is_empty());
        assert_eq!(fetch.shared.marked_at(serving.addr), None);
        shut_down([&serving, &requesting]).await;
    }

    /// Answers one request in four at once with its first block. Holds every other for `hold`,
    /// and then refuses it with `refusal`.
    struct OneInFour {
        refusal: Refusal,
        hold: Duration,
        num_requests: AtomicUsize,
    }

    impl Handler<TestIdentity> for OneInFour {
        async fn handle(
            &self,
            _peer: &Peer<TestIdentity>,
            _route: &'static Route,
            body: Bytes,
            _place: Place,
        ) -> Reply {
            let request = decode_request(&body).unwrap();
            if self.num_requests.fetch_add(1, Ordering::SeqCst).is_multiple_of(4) {
                return Reply::items(blocks([request.start_height]));
            }
            sleep(self.hold).await;
            Reply::refused(self.refusal)
        }
    }

    /// Offers a peer that is [`OneInFour`] a new range whenever it is asked and has fewer than
    /// four tasks, for `run`. The peer holds a request for 2 s, and the first wait after a fetch
    /// that brought no block is 2 s: a fifth of a node's times. The first wait after a refusal
    /// for want of a place is `no_place`. Returns the number of requests that the peer got.
    async fn requests_to_one_in_four(refusal: Refusal, no_place: Duration, run: Duration) -> usize {
        let hold = Duration::from_secs(2);
        let handler = Arc::new(OneInFour { refusal, hold, num_requests: Default::default() });
        let (serving, requesting, mut fetch, _sink) = linked_to(handler.clone(), Recorder::default(), None).await;
        fetch.waits = Waits { no_block: Duration::from_secs(2), no_place, ..fetch.waits };
        let (started, mut start) = (Instant::now(), 1);
        while started.elapsed() < run {
            if !fetch.not_asked().contains_key(&serving.addr) && fetch.num_fetching() < 4 {
                assert!(fetch.fetch(serving.addr, start, start + 5, ISSUE));
                start += 5;
            }
            sleep(Duration::from_millis(2)).await;
        }
        shut_down([&serving, &requesting]).await;
        handler.num_requests.load(Ordering::SeqCst)
    }

    /// Tests that a peer which has no place for requests is sent no more of them than a peer
    /// which cannot serve them, when the first wait after either answer is the same: at most the
    /// four that were in flight at the first refusal. The second peer is one whose fetches
    /// brought no block. Both get one request at a time after their wait.
    ///
    /// With the first wait of a node for a place, a tenth of the other, the first peer is sent
    /// more requests: fewer than three times as many.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_peer_without_a_place_is_asked_no_more_often_than_a_marked_peer() {
        let (wait, run) = (Duration::from_secs(2), Duration::from_secs(30));
        let (no_place, cannot_serve, with_the_wait_of_a_node) = tokio::join!(
            requests_to_one_in_four(Refusal::NoPlace, wait, run),
            requests_to_one_in_four(Refusal::CannotServe, wait, run),
            requests_to_one_in_four(Refusal::NoPlace, wait / 10, run),
        );
        assert!(cannot_serve >= 8, "{cannot_serve} requests");
        assert!(no_place <= cannot_serve + 4, "{no_place} requests against {cannot_serve}");
        assert!(
            with_the_wait_of_a_node < 3 * cannot_serve,
            "{with_the_wait_of_a_node} requests against {cannot_serve}"
        );
    }

    /// Tests a peer that serves three requests at once, each with its blocks after 1.5 s, over
    /// two rounds of four requests. One request of each round finds no place, and the wait that
    /// begins is the first both times: the one request after the first wait brought its blocks.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_wait_for_a_place_does_not_grow_while_the_one_request_brings_a_block() {
        let answer = |start, end| Canned::Items(blocks(start..end));
        let handler = Arc::new(Recorded { delay: Duration::from_millis(1_500), answer, requests: Default::default() });
        let serving = node(1, handler.clone(), 3).await;
        let requesting = node(2, Arc::new(Refuse), 4).await;
        link(&requesting, &serving, 1).await;
        let sink = Arc::new(Recorder { peer_ip: Some(serving.addr), ..Recorder::default() });
        let fetch = LinkBlockFetch::new(requesting.links.clone(), sink.clone(), |_| None, FetchHooks::default());
        assert_eq!(fetch.waits.no_place, NO_PLACE_WAIT);

        // Four ranges are offered whenever the peer is asked and no task runs, until two waits
        // have begun.
        let (started, mut start, mut waits) = (Instant::now(), 1, Vec::new());
        while waits.len() < 2 {
            assert!(started.elapsed() < Duration::from_secs(20));
            if fetch.not_asked().is_empty() && fetch.num_fetching() == 0 {
                for _ in 0..4 {
                    assert!(fetch.fetch(serving.addr, start, start + 5, ISSUE));
                    start += 5;
                }
            }
            if let (Some(at), num_waits) = fetch.shared.no_place(serving.addr)
                && waits.last() != Some(&(at, num_waits))
            {
                waits.push((at, num_waits));
            }
            sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(waits.iter().map(|(_, num_waits)| *num_waits).collect::<Vec<_>>(), [1, 1]);
        // The peer served three requests of each round, and the one between them.
        assert!(handler.requests.lock().unwrap().len() == 7 && sink.inserted_heights().len() >= 20);
        assert_eq!(fetch.shared.marked_at(serving.addr), None);
        shut_down([&serving, &requesting]).await;
    }

    /// Tests a fetcher whose block sync has room for the first block of each request only, as at
    /// its bound on held blocks, against the blocks handler of a node: it asks for that block
    /// alone, reads the reply whole, and the serving node counts no request as not read. So with
    /// blocks that the handler reads at once, and with blocks that take it time.
    #[tokio::test]
    async fn a_fetcher_with_room_for_one_block_leaves_no_request_unread() {
        for is_read_at_once in [true, false] {
            let num_reads = Arc::new(AtomicUsize::new(0));
            let firsts = || (1..=100).step_by(5);
            let made: HashMap<u32, _> = match is_read_at_once {
                true => firsts().map(|height| (height, block_at(height))).collect(),
                false => HashMap::new(),
            };
            let get_block = {
                let num_reads = num_reads.clone();
                move |height: u32| {
                    num_reads.fetch_add(1, Ordering::SeqCst);
                    Ok(made.get(&height).cloned().unwrap_or_else(|| block_at(height)))
                }
            };
            let handler =
                Arc::new(BlocksHandler::for_test(100, None, MAX_REPLY_BLOCK_BYTES, BLOCKS.max_item_bytes, get_block));
            let room = |height: u32| height % 5 == 1;
            let sink = Recorder { room: Some(Box::new(room)), ..Default::default() };
            let (serving, requesting, fetch, sink) = linked_to(handler.clone(), sink, None).await;

            // Twenty requests for five blocks each, four at a time.
            for round in 0..5 {
                offer_four(&fetch, &serving, 1 + 20 * round);
                eventually(|| fetch.num_fetching() == 0 && handler.num_producing() == 0).await;
            }
            let mut inserted = sink.inserted_heights();
            inserted.sort_unstable();
            assert_eq!(inserted, firsts().collect::<Vec<_>>(), "{is_read_at_once}");
            let released = sink.released();
            assert!(firsts().all(|first| released.contains(&(first + 1, first + 4))), "{released:?}");
            let stats = serving.links.link_stats(requesting.addr).unwrap();
            assert_eq!((stats.served, stats.not_read, stats.replies_cut_by_reset), (20, 0, 0), "{is_read_at_once}");
            assert_eq!((num_reads.load(Ordering::SeqCst), serving.links.serving().not_read), (20, 0));
            assert_eq!(fetch.shared.marked_at(serving.addr), None);
            shut_down([&serving, &requesting]).await;
        }
    }

    /// Tests a serving node's limit of requests not read against a fetcher, with the blocks
    /// handler of a node between them. The fetcher gives four replies up for want of room in
    /// block sync: as many as the serving node allows a peer in its window. The serving node
    /// refuses the next requests before its handler is called. Those fetches end quietly: the
    /// peer is not marked, the heights are released, the peer is not asked for the wait of the
    /// fetcher, and a request offered in it is not sent. After the wait and the window the peer
    /// gets one request of four, serves it, and then the others: every block comes.
    #[tokio::test]
    async fn a_fetcher_at_the_limit_of_requests_not_read_waits_and_is_served_again() {
        const WINDOW: Duration = Duration::from_secs(2);
        // The first read of the second block of each reply waits until `reads_go_on`, or until
        // the test has ended.
        let (reads_go_on, read) = (Arc::new(AtomicBool::new(false)), Mutex::new(HashSet::new()));
        let (num_reads, test) = (Arc::new(AtomicUsize::new(0)), Arc::new(()));
        let get_block = {
            let (reads_go_on, num_reads, test) = (reads_go_on.clone(), num_reads.clone(), Arc::downgrade(&test));
            move |height: u32| {
                num_reads.fetch_add(1, Ordering::SeqCst);
                let is_first = height % 5 == 2 && read.lock().unwrap().insert(height);
                while is_first && !reads_go_on.load(Ordering::SeqCst) && test.strong_count() > 0 {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Ok(block_at(height))
            }
        };
        let handler =
            Arc::new(BlocksHandler::for_test(100, None, MAX_REPLY_BLOCK_BYTES, BLOCKS.max_item_bytes, get_block));
        let serving = node_with(1, handler.clone(), ROUTES, |config| {
            (config.max_unread, config.unread_window) = (4, WINDOW);
        })
        .await;
        let requesting = node(2, Arc::new(Refuse), 4).await;
        link(&requesting, &serving, 1).await;
        // Block sync has room for the first and the last block of each request: the request is
        // sent whole, and its reply is given up before the second block.
        let has_room = Arc::new(AtomicBool::new(false));
        let room = {
            let has_room = has_room.clone();
            move |height: u32| height % 5 <= 1 || has_room.load(Ordering::SeqCst)
        };
        let sink = Arc::new(Recorder { peer_ip: Some(serving.addr), room: Some(Box::new(room)), ..Default::default() });
        let mut fetch = LinkBlockFetch::new(requesting.links.clone(), sink.clone(), |_| None, FetchHooks::default());
        fetch.waits.rate_limited = Duration::from_secs(60);
        let stats = || serving.links.link_stats(requesting.addr).unwrap();
        let rate_limited = || {
            let peers = fetch.shared.peers.lock();
            peers.get(&serving.addr).map_or((None, 0), |peer| (peer.rate_limited.at, peer.rate_limited.num_waits))
        };

        // Four replies are given up after their first block, while the handler reads the second.
        offer_four(&fetch, &serving, 1);
        eventually(|| stats().not_read == 4).await;
        let given_up_at = Instant::now();
        reads_go_on.store(true, Ordering::SeqCst);
        eventually(|| handler.num_producing() == 0 && fetch.num_fetching() == 0).await;
        assert_eq!((stats().served, stats().refused_rate_limit, sink.inserted_heights().len()), (4, 0, 4));
        let reads = num_reads.load(Ordering::SeqCst);

        // Block sync has room again. The serving node has every place free, and refuses the
        // requests by its limit: its handler is not called.
        has_room.store(true, Ordering::SeqCst);
        let rest = [(2, 5), (7, 10), (12, 15), (17, 20)];
        for (first, last) in rest {
            assert!(fetch.fetch(serving.addr, first, last + 1, ISSUE));
        }
        eventually(|| fetch.num_fetching() == 0).await;
        assert!(given_up_at.elapsed() < WINDOW);
        let refused = stats().refused_rate_limit;
        assert!((1..=4).contains(&refused) && serving.links.serving().rate_limited == refused);
        assert_eq!(
            (stats().served, stats().handler_refused.rate_limited, num_reads.load(Ordering::SeqCst)),
            (4, 0, reads)
        );
        assert!(rest.iter().all(|heights| sink.released().iter().filter(|released| *released == heights).count() == 2));
        assert!(sink.run_out().is_empty() && sink.inserted_heights().len() == 4);
        let (at, times) = rate_limited();
        assert_eq!((times, fetch.shared.marked_at(serving.addr)), (1, None));
        assert_eq!(fetch.not_asked(), HashMap::from([(serving.addr, at.unwrap() + fetch.waits.rate_limited)]));
        // In the wait, a request is not sent.
        offer_to_a_peer_not_asked(&fetch, &sink, &serving, 2, 6).await;
        assert_eq!(stats().refused_rate_limit, refused);

        // The window of the serving node and the wait of the fetcher have passed. Of the four
        // ranges the peer is asked for one, whose blocks end the count. Then it serves the others.
        sleep(WINDOW).await;
        fetch.waits.rate_limited = Duration::ZERO;
        assert!(fetch.not_asked().is_empty());
        for (requests, served) in [(&rest[..], 5), (&rest[1..], 8)] {
            for (first, last) in requests {
                assert!(fetch.fetch(serving.addr, *first, last + 1, ISSUE));
            }
            eventually(|| fetch.num_fetching() == 0).await;
            assert_eq!((stats().served, rate_limited()), (served, (None, 0)));
        }
        let mut inserted = sink.inserted_heights();
        inserted.sort_unstable();
        assert_eq!(inserted, (1..=20).collect::<Vec<_>>());
        assert_eq!((stats().refused_rate_limit, stats().not_read), (refused, 4));
        assert_eq!(fetch.shared.marked_at(serving.addr), None);
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a reply is full at the step of bytes of the wait for an item, as the route says.
    #[test]
    fn a_reply_is_full_at_the_step_of_the_wait_for_an_item() {
        assert_eq!(MAX_REPLY_BLOCK_BYTES, ITEM_STEP_BYTES);
    }
}
