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

//! Builds a listener's links and follows its connections.

use super::{
    LINK_WAIT,
    LinkOptions,
    admission::{PoolAdmission, links_with},
    blocks_handler::BlocksHandler,
    fetch::{FetchHooks, LinkBlockFetch},
    identity::AccountIdentity,
    moved::BlocksMoved,
    route::ROUTES,
    sink::SyncSink,
};
use crate::{BlockSync, InsertBlockResponseError};

use snarkos_account::Account;
use snarkos_node_bft_ledger_service::LedgerService;
use snarkos_node_network::{ConnectedPeer, PeerPoolHandling};
use snarkos_node_tcp::TlsSink;
use snarkos_node_transport::{
    Budget,
    Handler,
    Identity,
    LinkConfig,
    LinkEvent,
    Links,
    MostInService,
    Observer,
    Peer,
    Place,
    Refusal,
    Reply,
    Route,
    ServingCounts,
};
use snarkos_utilities::locks::parking_lot::Mutex;
use snarkvm::prelude::Network;

use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        OnceLock,
        Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{net::TcpStream, task::JoinHandle};

/// How long the dialer of a connection waits before it opens the link. The peer takes a link only
/// once it holds the connection, which is a moment after the dialer does.
pub const OPEN_DELAY: Duration = Duration::from_millis(250);

/// How long after a peer connected its link is still expected to come up, where the peer opens
/// the link: it dialed the connection. The peer opens it a moment after it connected, if it dials
/// links, which this node cannot know: so the wait is short, and a peer that opens none is asked by
/// message from then on. At zero such a peer is asked by message until its link is up. The number
/// is a starting point: expect it to change with measurements on real networks.
pub const PEER_LINK_WAIT: Duration = Duration::from_secs(1);

/// How often a listener logs how many of its peers have a link, and opens the links that are
/// missing.
const REPORT_INTERVAL: Duration = Duration::from_secs(10);

/// The most bytes of a reason that go into the log line of a link: of its end, of a setup that
/// failed, of a connection turned away. The reason can hold text that the peer sent.
const MAX_WHY_BYTES: usize = 1_024;

/// The settings of the links of a listener at `port`. A node in dev mode gives a loopback IP,
/// which every node of a local network has, numbers of its own for the connections in setup at
/// once and for the attempts in a window.
fn link_config(port: u16, max_peers: u32, is_dev: bool) -> LinkConfig {
    let mut config = LinkConfig::new(port, max_peers);
    if is_dev {
        config.max_setups_per_loopback_ip = Some(64);
        config.max_attempts_per_loopback_ip = Some(400);
    }
    config
}

/// What the serving ends of a listener's links counted between two reports (see [`ListenerLinks::on_report`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ServingReport {
    /// The listener: `[Router]`, or `[MemoryPool]` for the gateway.
    pub owner: &'static str,
    /// Requests that reached the handler since the last report.
    pub served: u64,
    /// Requests refused for want of a place of their peer or of its IP since the last report.
    pub refused_for_place: u64,
    /// Requests refused for want of a place among those of all peers since the last report.
    pub refused_for_listener: u64,
    /// Requests refused at the limit of requests not read since the last report.
    pub rate_limited: u64,
    /// Requests that were not read to their end since the last report.
    pub not_read: u64,
    /// Requests for blocks that are in service now: a sample at the report, not a peak.
    pub in_service: u64,
    /// The most requests for blocks that were in service at once since the last report.
    pub most_in_service: u64,
    /// The most of one peer.
    pub most_in_service_of_a_peer: u64,
}

/// Called with each report of a listener's links. Must not block.
pub type ServingHook = Box<dyn Fn(&ServingReport) + Send + Sync>;

/// The read of a block for a reply over a listener's links (see [`ListenerLinks::on_block_read`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockRead {
    /// The listener: `[Router]`, or `[MemoryPool]` for the gateway.
    pub owner: &'static str,
    /// Whether the block is the first of its reply: the requester waits for that read before it
    /// gets anything.
    pub is_first: bool,
    /// How long the read and the encoding of the block took.
    pub took: Duration,
}

/// Called with each read of a block for a reply. Must not block.
pub type BlockReadHook = Box<dyn Fn(&BlockRead) + Send + Sync>;

/// The handler of links that serve no route, as tests make them: a node's own links serve the
/// blocks route. The transport refuses a request to an unknown route itself, so this is not called.
pub struct NoRoutes;

impl<I: Identity> Handler<I> for NoRoutes {
    async fn handle(&self, _peer: &Peer<I>, _route: &'static Route, _body: Bytes, _place: Place) -> Reply {
        Reply::refused(Refusal::UnknownRoute)
    }
}

/// How many events a listener's links have told since they started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinkCounts {
    /// Links that came up and that this node dialed.
    pub up_dialed: u64,
    /// Links that came up and that the peer dialed.
    pub up_accepted: u64,
    /// Links that ended.
    pub down: u64,
    /// Connections, or links, that were not set up.
    pub setup_failed: u64,
    /// Inbound connections that were dropped unread.
    pub turned_away: u64,
    /// Replies that began to a block request sent over a link.
    pub block_requests: u64,
    /// Blocks that came over a link and that block sync took.
    pub blocks: u64,
    /// Replies of this node that said a block is too large for the blocks route.
    pub blocks_too_large: u64,
}

/// The counts behind `LinkCounts`.
#[derive(Default)]
struct Tally {
    up_dialed: AtomicU64,
    up_accepted: AtomicU64,
    down: AtomicU64,
    setup_failed: AtomicU64,
    turned_away: AtomicU64,
    block_requests: AtomicU64,
    blocks: AtomicU64,
    /// Every event, as it is printed for debugging.
    #[cfg(test)]
    told: Mutex<Vec<String>>,
}

impl Tally {
    fn counts(&self) -> LinkCounts {
        let read = |count: &AtomicU64| count.load(Ordering::Relaxed);
        LinkCounts {
            up_dialed: read(&self.up_dialed),
            up_accepted: read(&self.up_accepted),
            down: read(&self.down),
            setup_failed: read(&self.setup_failed),
            turned_away: read(&self.turned_away),
            block_requests: read(&self.block_requests),
            blocks: read(&self.blocks),
            // The handler of the blocks route counts these.
            blocks_too_large: 0,
        }
    }
}

/// Logs and counts what happens to the links of the listener of `owner`.
struct LinkLog {
    owner: &'static str,
    tally: Arc<Tally>,
    /// Whether the node dials links. On one that does not, the lines of a link are at DEBUG.
    dials: bool,
}

/// `why`, as it is printed for debugging, cut to at most `MAX_WHY_BYTES`.
fn cut_why(why: &dyn std::fmt::Debug) -> String {
    let mut why = format!("{why:?}");
    why.truncate(why.floor_char_boundary(MAX_WHY_BYTES));
    why
}

impl LinkLog {
    /// Logs the line of a link that came up or went down: at INFO if this node `dialed` the link
    /// or dials links at all.
    fn log(&self, dialed: bool, line: std::fmt::Arguments) {
        match dialed || self.dials {
            true => info!("{line}"),
            false => debug!("{line}"),
        }
    }
}

impl<N: Network> Observer<AccountIdentity<N>> for LinkLog {
    fn event(&self, event: LinkEvent<AccountIdentity<N>>) {
        let (owner, tally) = (self.owner, &self.tally);
        #[cfg(test)]
        tally.told.lock().push(format!("{event:?}"));
        let count = match &event {
            LinkEvent::Up { peer, dialed } => {
                let (listener_addr, address) = (peer.listener_addr, &peer.address);
                self.log(*dialed, format_args!("{owner} Link up with '{listener_addr}' ({address}), dialed: {dialed}"));
                if *dialed { &tally.up_dialed } else { &tally.up_accepted }
            }
            LinkEvent::Down { peer, dialed, why, .. } => {
                let (listener_addr, address, why) = (peer.listener_addr, &peer.address, cut_why(why));
                self.log(
                    *dialed,
                    format_args!("{owner} Link down with '{listener_addr}' ({address}), dialed: {dialed}, why: {why}"),
                );
                &tally.down
            }
            LinkEvent::SetupFailed { ip, listener_addr, dialed, why } => {
                let peer = listener_addr.map_or_else(|| ip.to_string(), |addr| addr.to_string());
                debug!("{owner} Link setup failed with '{peer}', dialed: {dialed}, why: {}", cut_why(why));
                &tally.setup_failed
            }
            LinkEvent::TurnedAway { ip, why } => {
                debug!("{owner} Link turned away from '{ip}', why: {}", cut_why(why));
                &tally.turned_away
            }
            _ => return,
        };
        count.fetch_add(1, Ordering::Relaxed);
    }
}

/// Hands the TLS connections of a listener to its links, until the links are shut down.
///
/// The listener keeps its sink for good, and the links hold the listener through their admission:
/// the sink gives the links up at their shutdown, so that the listener can be freed.
struct LinkSink<N: Network> {
    owner: &'static str,
    links: Mutex<Option<Links<AccountIdentity<N>>>>,
}

impl<N: Network> LinkSink<N> {
    /// Lets go of the links: connections are dropped from then on.
    fn empty(&self) {
        // Dropped without the lock.
        let links = self.links.lock().take();
        drop(links);
    }
}

impl<N: Network> TlsSink for LinkSink<N> {
    fn accept(&self, stream: TcpStream, addr: SocketAddr) {
        // Taken out of the lock: the links ask the admission, which reads the pool.
        let links = self.links.lock().clone();
        match links {
            Some(links) => links.accept(stream, addr),
            None => debug!("{} Dropping the TLS connection from '{addr}': the links are shut down", self.owner),
        }
    }
}

/// The links of one listener of a node: of its router, or of its gateway. Cheap to clone; clones
/// are the links of the same listener. They hold the listener, so a listener that reaches its own
/// links keeps a [`WeakListenerLinks`], and what holds the links gives them up when the listener
/// shuts down.
///
/// The node makes this when it makes the listener, starts it once the listener is enabled, and
/// calls `on_connect` and `on_disconnect` from the listener's callbacks of the same names. Of the
/// two ends of a connection, the one that dialed it opens the link.
///
/// A link goes by the address at which the pool holds its peer: the address that this node dialed,
/// or the IP of a peer that dialed with the port that its handshake stated. The port that a dialed
/// peer states is not used: behind a port mapping it is not the port that reaches the peer.
pub struct ListenerLinks<N: Network, P: PeerPoolHandling<N>> {
    inner: Arc<Inner<N, P>>,
}

impl<N: Network, P: PeerPoolHandling<N>> Clone for ListenerLinks<N, P> {
    fn clone(&self) -> Self {
        Self { inner: self.inner.clone() }
    }
}

impl<N: Network, P: PeerPoolHandling<N>> ListenerLinks<N, P> {
    /// A handle that does not keep the links.
    pub fn downgrade(&self) -> WeakListenerLinks<N, P> {
        WeakListenerLinks { inner: Arc::downgrade(&self.inner) }
    }
}

/// A handle to the links of a listener that does not keep them: the one of the listener itself,
/// which the links hold.
pub struct WeakListenerLinks<N: Network, P: PeerPoolHandling<N>> {
    inner: Weak<Inner<N, P>>,
}

impl<N: Network, P: PeerPoolHandling<N>> WeakListenerLinks<N, P> {
    /// The links, while a [`ListenerLinks`] of them is left.
    pub fn upgrade(&self) -> Option<ListenerLinks<N, P>> {
        self.inner.upgrade().map(|inner| ListenerLinks { inner })
    }
}

struct Inner<N: Network, P: PeerPoolHandling<N>> {
    pool: P,
    options: LinkOptions,
    tally: Arc<Tally>,
    /// Set by `start`.
    started: OnceLock<Started<N>>,
    /// Held while a link is opened, from the check that its peer is connected, and while one is
    /// closed. A link that is opened for a peer just as it disconnects is thus closed afterwards.
    order: Mutex<()>,
    /// The time between two reports.
    report_every: Duration,
    /// Called with each report, if it is set.
    on_report: OnceLock<ServingHook>,
    /// Called with each read of a block for a reply, if it is set.
    on_block_read: Arc<OnceLock<BlockReadHook>>,
    /// When bytes of a block last moved over the link of each peer.
    moved: Arc<BlocksMoved>,
}

struct Started<N: Network> {
    links: Links<AccountIdentity<N>>,
    /// What the listener hands its TLS connections to.
    sink: Arc<LinkSink<N>>,
    /// The IP that links are dialed from: the one the listener is bound to, if it is bound to one.
    local_ip: Option<IpAddr>,
    /// The task that logs how many peers have a link, and opens the links that are missing.
    report: JoinHandle<()>,
    /// The handler of the blocks route, if the links serve it.
    blocks_handler: Option<Arc<BlocksHandler<N>>>,
}

impl<N: Network, P: PeerPoolHandling<N>> Drop for Inner<N, P> {
    fn drop(&mut self) {
        if let Some(started) = self.started.get() {
            started.report.abort();
            started.sink.empty();
        }
    }
}

impl<N: Network, P: PeerPoolHandling<N> + Clone + Send + Sync + 'static> ListenerLinks<N, P> {
    /// The links of the listener with `pool`, not started yet. A node whose build does not
    /// advertise links makes none (see [`super::advertises_links`]): it then builds nothing and its
    /// callbacks have nothing to call.
    pub fn new(options: LinkOptions, pool: P) -> Self {
        let (tally, started, order) = (Arc::default(), OnceLock::new(), Mutex::new(()));
        let (report_every, on_report, on_block_read) = (REPORT_INTERVAL, OnceLock::new(), Arc::default());
        let moved = Arc::default();
        let inner = Inner { pool, options, tally, started, order, report_every, on_report, on_block_read, moved };
        Self { inner: Arc::new(inner) }
    }

    /// Sets the time between two reports, in place of [`REPORT_INTERVAL`]. Call it before `start`.
    #[cfg(test)]
    fn with_report_interval(mut self, report_every: Duration) -> Self {
        // No clone exists yet: the caller passes the value that `new` returned.
        Arc::get_mut(&mut self.inner).unwrap().report_every = report_every;
        self
    }

    /// Starts the links (see [`Self::start`]) with the blocks route, served from `ledger`: a node
    /// with links serves blocks over them, whatever its options.
    pub fn start_serving(
        &self,
        account: Account<N>,
        ledger: Arc<dyn LedgerService<N>>,
        budget: Budget,
        max_peers: u32,
    ) -> Result<()> {
        self.serve_blocks(account, Arc::new(BlocksHandler::new(ledger)), budget, max_peers)
    }

    /// Starts the links with the blocks route, served by `handler`, whose count the links report.
    fn serve_blocks(
        &self,
        account: Account<N>,
        handler: Arc<BlocksHandler<N>>,
        budget: Budget,
        max_peers: u32,
    ) -> Result<()> {
        let on_block_read = self.inner.on_block_read.clone();
        handler.on_read(Box::new(move |is_first, took| {
            if let Some(hook) = on_block_read.get() {
                hook(&BlockRead { owner: P::OWNER, is_first, took });
            }
        }));
        let moved = self.inner.moved.clone();
        handler.on_moved(Box::new(move |peer_ip| moved.served_to(peer_ip, Instant::now())));
        self.start_with(account, handler.clone(), ROUTES, budget, max_peers, Some(handler))
    }

    /// Builds the links and registers them for the TLS connections of the listener, which must be
    /// enabled: its port goes into the hellos. `budget` is the node's one budget, `max_peers` the
    /// most peers the listener keeps. In dev mode, where every node of a local network has the
    /// loopback IP, the limits of that IP are those of a whole network.
    ///
    /// Fails if it is called twice or before the listener is enabled.
    ///
    /// # Panics
    ///
    /// If the listener already has a sink for its TLS connections.
    pub fn start<H: Handler<AccountIdentity<N>>>(
        &self,
        account: Account<N>,
        handler: Arc<H>,
        routes: &'static [&'static Route],
        budget: Budget,
        max_peers: u32,
    ) -> Result<()> {
        self.start_with(account, handler, routes, budget, max_peers, None)
    }

    fn start_with<H: Handler<AccountIdentity<N>>>(
        &self,
        account: Account<N>,
        handler: Arc<H>,
        routes: &'static [&'static Route],
        budget: Budget,
        max_peers: u32,
        blocks_handler: Option<Arc<BlocksHandler<N>>>,
    ) -> Result<()> {
        let inner = &self.inner;
        ensure!(inner.started.get().is_none(), "{} The links are already started", P::OWNER);
        let tcp = inner.pool.tcp();
        let listener_addr =
            tcp.listening_addr().with_context(|| format!("{} The listener is not enabled", P::OWNER))?;

        let config = link_config(listener_addr.port(), max_peers, inner.pool.is_dev());
        let identity = Arc::new(AccountIdentity::new(account));
        let admission = Arc::new(PoolAdmission::new(inner.pool.clone()));
        let observer = Arc::new(LinkLog { owner: P::OWNER, tally: inner.tally.clone(), dials: inner.options.dial() });
        let links = Links::new(identity, admission, handler, routes, observer, budget, config)?;

        let sink = Arc::new(LinkSink { owner: P::OWNER, links: Mutex::new(Some(links.clone())) });
        tcp.set_tls_sink(sink.clone());
        // The task holds the links only while it reports: it ends with their last handle.
        let report = tokio::spawn(report(Arc::downgrade(inner), inner.report_every));
        let local_ip = tcp.config().listener_ip.filter(|ip| !ip.is_unspecified());
        if let Err(started) = inner.started.set(Started { links, sink, local_ip, report, blocks_handler }) {
            started.report.abort();
        }
        // A node that only takes links says nothing at INFO until it has one.
        match inner.options.dial() {
            true => info!("{} Started the links of the listener at '{listener_addr}'", P::OWNER),
            false => debug!("{} Started the links of the listener at '{listener_addr}'", P::OWNER),
        }
        Ok(())
    }

    /// Makes `sync` fetch blocks over the links, once they are started, if the options turn that
    /// on; does nothing otherwise. Block sync then offers each block request to the links first:
    /// they take it if the link to the peer is up, or if the peer connected a moment ago and is
    /// one that gets a link. A peer whose last fetch brought no block gets no block request for a
    /// while, over its link or as a message, and the links take every request for a block that a
    /// peer said is too large for the route if its peer has a link or is expected to get one (see
    /// `LinkBlockFetch`).
    ///
    /// `refused` is called with the peer and the error when block sync refuses a fetched block:
    /// the node does there what it does about a block response that block sync refuses. `hooks`
    /// are called as well as the links' own counts.
    ///
    /// Fails if the links are not started, or if `sync` already has a fetcher.
    pub fn fetch_blocks<F>(&self, sync: &Arc<BlockSync<N>>, refused: F, hooks: FetchHooks) -> Result<()>
    where
        F: Fn(SocketAddr, InsertBlockResponseError<N>) + Send + Sync + 'static,
    {
        if !self.inner.options.fetch_blocks() {
            return Ok(());
        }
        let links = self.links().with_context(|| format!("{} The links are not started", P::OWNER))?.clone();
        let (requests, blocks, moved) = (self.inner.tally.clone(), self.inner.tally.clone(), self.inner.moved.clone());
        let hooks = FetchHooks {
            request: Box::new(move || {
                requests.block_requests.fetch_add(1, Ordering::Relaxed);
                (hooks.request)();
            }),
            block: Box::new(move || {
                blocks.blocks.fetch_add(1, Ordering::Relaxed);
                (hooks.block)();
            }),
            moved: Box::new(move |peer_ip| {
                moved.fetched_from(peer_ip, Instant::now());
                (hooks.moved)(peer_ip);
            }),
        };
        let pool = self.clone();
        let link_expected_until = move |listener_addr| pool.link_expected_until(listener_addr);
        let fetch = LinkBlockFetch::new(links, SyncSink::new(sync, refused), link_expected_until, hooks);
        ensure!(sync.set_block_fetch(Arc::new(fetch)), "{} Block sync already has a fetcher", P::OWNER);
        info!("{} Blocks are fetched over links", P::OWNER);
        Ok(())
    }

    /// Until when the link of the peer that the pool holds at `peer_ip` is expected to come up, if
    /// the peer is connected and is one that this node keeps a link to (see `links_with`).
    ///
    /// The end that dialed the connection opens the link. Where this node did, the link is expected
    /// for `LINK_WAIT` after the peer connected, if this node dials links, and not at all if it
    /// does not. Where the peer did, the link is expected for `PEER_LINK_WAIT`: the peer opens it
    /// only if it dials links, which it does not say.
    pub fn link_expected_until(&self, peer_ip: SocketAddr) -> Option<Instant> {
        let pool = &self.inner.pool;
        let peer = pool.get_connected_peer(peer_ip).filter(|peer| links_with(pool.node_type(), peer))?;
        // A connection that this node dialed is with the address at which the pool holds the peer
        // (see `dialed_peer`).
        let link_wait = match peer.connected_addr == peer_ip {
            true => self.inner.options.dial().then_some(LINK_WAIT)?,
            false => PEER_LINK_WAIT,
        };
        // The pool sets `first_seen` once, when the handshake has made the peer a connected one.
        Some(peer.first_seen + link_wait)
    }

    /// Opens a link to the peer of the new connection with `peer_addr`, if this node dials links,
    /// dialed the connection, and the peer is one that gets a link. Waits `OPEN_DELAY` first, and
    /// opens nothing if the connection has ended by then. A connection made before `start` gets
    /// its link if `start` has returned by the end of the wait, and at a later report otherwise.
    ///
    /// Returns at once on a node that does not dial links, and for a peer that gets none.
    pub async fn on_connect(&self, peer_addr: SocketAddr) {
        if self.dialed_peer(peer_addr).is_none() {
            return;
        }
        tokio::time::sleep(OPEN_DELAY).await;
        if let Some(started) = self.inner.started.get() {
            let _order = self.inner.order.lock();
            self.open_due(started, peer_addr);
        }
    }

    /// Closes the link to the peer that the pool holds at `peer_ip`, in either role. The listener
    /// calls this when the peer's connection has ended, after it has demoted the peer in its pool.
    ///
    /// If this node has dialed the peer again by then, the close ends the link of the new
    /// connection, which is then opened again.
    pub fn on_disconnect(&self, peer_ip: SocketAddr) {
        if let Some(started) = self.inner.started.get() {
            let _order = self.inner.order.lock();
            started.links.close(peer_ip);
            self.open_due(started, peer_ip);
        }
        // After the close: only a task of the link that has not ended yet notes the peer again.
        self.inner.moved.forget(peer_ip);
    }

    /// Whether this node syncs with the peer that the pool holds at `peer_ip` over its link: bytes
    /// of a block moved over the link within [`SYNCING_WINDOW`], to the peer, or from it while
    /// this node is not synced, as `is_block_synced` says. A block that ended counts, and each
    /// step of one on its way (see [`FetchHooks::moved`] and `MovedHook`): a request counts for
    /// nothing until then. The listener asks this for the peers that it may disconnect from to
    /// make room.
    ///
    /// [`SYNCING_WINDOW`]: super::SYNCING_WINDOW
    pub fn is_syncing_with(&self, peer_ip: SocketAddr, is_block_synced: bool) -> bool {
        self.inner.moved.is_syncing(peer_ip, is_block_synced, Instant::now())
    }

    /// Opens the link of every connected peer that is due one and has none open: one whose open
    /// was missed, or whose dialing this node's admission ended. A node that does not dial links
    /// has none to open.
    fn open_missed(&self) {
        let Some(started) = self.inner.started.get().filter(|_| self.inner.options.dial()) else {
            return;
        };
        for peer_ip in eligible_peers(&self.inner.pool) {
            let _order = self.inner.order.lock();
            self.open_due(started, peer_ip);
        }
    }

    /// Opens the link to the peer that the pool holds at `peer_ip`, if this node dials links, dialed
    /// the peer's connection at least `OPEN_DELAY` ago, and the peer is one that gets a link: the
    /// callback of a newer connection opens its link itself. Does nothing for a peer whose link is
    /// open, or after `shutdown`. Call it with `order` held.
    fn open_due(&self, started: &Started<N>, peer_ip: SocketAddr) {
        if let Some(peer) = self.dialed_peer(peer_ip).filter(|peer| peer.first_seen.elapsed() >= OPEN_DELAY) {
            started.links.open(peer_ip, peer.aleo_addr, started.local_ip);
        }
    }

    /// Ends every link for good, and the task that logs them. The listener drops the TLS
    /// connections that it is given after this, and no longer holds the links: once the listener
    /// is shut down as well, it is freed with its last handle.
    pub async fn shutdown(&self) {
        if let Some(started) = self.inner.started.get() {
            started.report.abort();
            started.sink.empty();
            started.links.shutdown().await;
        }
    }

    /// The options that these links were made with.
    pub fn options(&self) -> LinkOptions {
        self.inner.options
    }

    /// The links, once `start` has built them.
    pub fn links(&self) -> Option<&Links<AccountIdentity<N>>> {
        self.inner.started.get().map(|started| &started.links)
    }

    /// How many events the links have told, and how many blocks their handler found too large.
    pub fn counts(&self) -> LinkCounts {
        let handler = self.inner.started.get().and_then(|started| started.blocks_handler.as_ref());
        let blocks_too_large = handler.map_or(0, |handler| handler.num_too_large_replies());
        LinkCounts { blocks_too_large, ..self.inner.tally.counts() }
    }

    /// What the serving ends of the links have counted since they started, and how many requests
    /// for blocks they have in service now. All zero before `start`.
    pub fn serving(&self) -> ServingCounts {
        self.links().map(Links::serving).unwrap_or_default()
    }

    /// The most requests for blocks that the serving ends had in service at once since the last
    /// call (see `Links::take_most_in_service`): the report of these links is its one caller.
    fn take_most_in_service(&self) -> MostInService {
        self.links().map(Links::take_most_in_service).unwrap_or_default()
    }

    /// Has `hook` called with each report of these links, every `REPORT_INTERVAL`: the node feeds
    /// its metrics there. The first hook stays.
    pub fn on_report(&self, hook: ServingHook) {
        let _ = self.inner.on_report.set(hook);
    }

    /// Has `hook` called with each read of a block for a reply over these links, when the read has
    /// ended: the node feeds its metrics there. The first hook stays.
    pub fn on_block_read(&self, hook: BlockReadHook) {
        let _ = self.inner.on_block_read.set(hook);
    }

    /// How many of the connected peers that get a link have one that is up, and how many such
    /// peers there are.
    pub fn up_of_eligible(&self) -> (usize, usize) {
        let Some(links) = self.links() else {
            return (0, 0);
        };
        let eligible = eligible_peers(&self.inner.pool);
        let up = eligible.iter().filter(|peer_ip| links.is_up(**peer_ip)).count();
        (up, eligible.len())
    }

    /// The connected peer whose connection is with `peer_addr`, if this node dials links, dialed
    /// the connection, and the peer is one that it keeps a link to (see `links_with`): the peer
    /// that this node opens a link to.
    ///
    /// A connection that this node dialed is with the address that it dialed, at which the pool
    /// holds the peer. One that the peer dialed comes from a port of its system's choice. A peer
    /// that dials from the port of its own listener is thus taken for one that this node dialed:
    /// both ends then dial the link, each refuses the other's, and the peer gets no link.
    fn dialed_peer(&self, peer_addr: SocketAddr) -> Option<ConnectedPeer<N>> {
        if !self.inner.options.dial() {
            return None;
        }
        let pool = &self.inner.pool;
        pool.get_connected_peer(peer_addr)
            .filter(|peer| peer.connected_addr == peer_addr && links_with(pool.node_type(), peer))
    }
}

/// The addresses at which `pool` holds the connected peers that get a link.
fn eligible_peers<N: Network, P: PeerPoolHandling<N>>(pool: &P) -> Vec<SocketAddr> {
    let own = pool.node_type();
    let links_with = |peer: &ConnectedPeer<N>| links_with(own, peer);
    let peers = pool.peer_pool().read();
    peers.iter().filter(|(_, peer)| peer.as_connected().is_some_and(links_with)).map(|(addr, _)| *addr).collect()
}

/// The line that says how many peers have a link. Its fields keep their names and their order: a
/// new one goes at the end.
fn report_line(
    owner: &str,
    (up, eligible): (usize, usize),
    counts: LinkCounts,
    serving: ServingCounts,
    most: MostInService,
) -> String {
    let LinkCounts {
        up_dialed,
        up_accepted,
        down,
        setup_failed,
        turned_away,
        block_requests,
        blocks,
        blocks_too_large,
    } = counts;
    let ServingCounts { served, refused_for_place, refused_for_listener, rate_limited, not_read, .. } = serving;
    let MostInService { of_all, of_a_peer, .. } = most;
    format!(
        "links: {up} up of {eligible} eligible connected peers of {owner} (came up: {}, went down: {down}, failed \
         setups: {setup_failed}, turned away: {turned_away}, block requests: {block_requests}, blocks: {blocks}, too \
         large replies: {blocks_too_large}, served: {served}, refused for a place: {refused_for_place}, rate \
         limited: {rate_limited}, not read: {not_read}, most in service: {of_all}, most in service of a peer: \
         {of_a_peer}, refused for a place of all peers: {refused_for_listener})",
        up_dialed + up_accepted
    )
}

/// What `now` counts above `before`, and `most`, for the hook of the reports.
fn serving_report(
    owner: &'static str,
    before: ServingCounts,
    now: ServingCounts,
    most: MostInService,
) -> ServingReport {
    ServingReport {
        owner,
        served: now.served.saturating_sub(before.served),
        refused_for_place: now.refused_for_place.saturating_sub(before.refused_for_place),
        refused_for_listener: now.refused_for_listener.saturating_sub(before.refused_for_listener),
        rate_limited: now.rate_limited.saturating_sub(before.rate_limited),
        not_read: now.not_read.saturating_sub(before.not_read),
        in_service: now.in_service,
        most_in_service: most.of_all,
        most_in_service_of_a_peer: most.of_a_peer,
    }
}

/// The level of each report line of a listener: INFO on a node that dials links. On one that does
/// not, INFO once a link of its listener has come up, and then only for a line that differs from
/// the last one at INFO; DEBUG otherwise. So a node that only takes links repeats nothing at INFO.
#[derive(Default)]
struct ReportLevel {
    last_at_info: Option<String>,
}

impl ReportLevel {
    /// Whether `line` is logged at INFO, on a listener whose links came up `came_up` times, of a
    /// node that `dials` links or does not.
    fn is_info(&mut self, dials: bool, came_up: u64, line: &str) -> bool {
        let is_info = dials || (came_up > 0 && self.last_at_info.as_deref() != Some(line));
        if is_info && !dials {
            self.last_at_info = Some(line.to_owned());
        }
        is_info
    }
}

/// Logs at every interval how many peers of the listener have a link (see [`ReportLevel`]), calls
/// the hook of the reports, then opens the links that are missing. Ends when the last handle of
/// the links is dropped.
async fn report<N, P>(links: Weak<Inner<N, P>>, every: Duration)
where
    N: Network,
    P: PeerPoolHandling<N> + Clone + Send + Sync + 'static,
{
    let mut level = ReportLevel::default();
    let mut reported = ServingCounts::default();
    loop {
        tokio::time::sleep(every).await;
        let Some(inner) = links.upgrade() else {
            return;
        };
        let links = ListenerLinks { inner };
        let (counts, serving, most) = (links.counts(), links.serving(), links.take_most_in_service());
        let line = report_line(P::OWNER, links.up_of_eligible(), counts, serving, most);
        match level.is_info(links.inner.options.dial(), counts.up_dialed + counts.up_accepted, &line) {
            true => info!("{line}"),
            false => debug!("{line}"),
        }
        if let Some(hook) = links.inner.on_report.get() {
            hook(&serving_report(P::OWNER, reported, serving, most));
        }
        reported = serving;
        links.open_missed();
    }
}

#[cfg(test)]
mod tests {
    use super::{
        super::admission::test_helpers::{
            CurrentNetwork,
            LINK_VERSION,
            client,
            client_without_links,
            connect,
            disconnect,
            eventually,
            holds,
            router,
            start,
        },
        *,
    };

    use super::super::route::{
        BLOCKS,
        BUDGET_BYTES,
        MAX_ITEM_BYTES,
        MAX_REPLY_BLOCK_BYTES,
        ReplyStart,
        decode_reply_start,
    };

    use snarkos_node_bft_ledger_service::MockLedgerService;
    use snarkos_node_network::NodeType;
    use snarkos_node_router::{
        Router,
        test_helpers::{TestRouter, router_at_version, sample_account},
    };
    use snarkos_node_tcp::P2P;
    use snarkos_node_transport::{Admission, EndReason, LinkEnd, RequestError, Role, SetupError, SetupFailure};
    use snarkos_utilities::NodeDataDir;
    use snarkvm::{
        ledger::{block::Block, committee::test_helpers::sample_committee},
        prelude::{FromBytes, TestRng},
    };

    use futures::FutureExt;
    use std::{
        future::Future,
        net::{Ipv4Addr, Ipv6Addr},
        pin::pin,
    };
    use tokio::net::TcpListener;

    type CurrentIdentity = AccountIdentity<CurrentNetwork>;
    type CurrentLinks = ListenerLinks<CurrentNetwork, TestRouter<CurrentNetwork>>;

    /// A wait that a link has time to come up in, also when its first dial comes before the peer
    /// holds the connection: on a router that costs 12 s.
    const SOON: Duration = Duration::from_secs(15);
    /// Longer than the longest wait before the first redial of a link.
    const PAST_A_REDIAL: Duration = Duration::from_millis(3_500);
    /// The options of a node that dials links and serves no route.
    const DIALS: LinkOptions = LinkOptions::new(true, false);

    fn account(router: &TestRouter<CurrentNetwork>) -> Account<CurrentNetwork> {
        Account::try_from(router.private_key()).unwrap()
    }

    /// The links of `router`, not started.
    fn links_of(router: &TestRouter<CurrentNetwork>) -> CurrentLinks {
        ListenerLinks::new(DIALS, router.clone())
    }

    /// The started links of `router`, whose listener is enabled.
    fn started_links(router: &TestRouter<CurrentNetwork>) -> CurrentLinks {
        let links = links_of(router);
        links.start(account(router), Arc::new(NoRoutes), &[], Budget::default(), 4).unwrap();
        links
    }

    /// The address of the connection of `router` with `peer`: what `router`'s callback for a new
    /// connection is given.
    fn connection_addr(router: &TestRouter<CurrentNetwork>, peer: &TestRouter<CurrentNetwork>) -> SocketAddr {
        router.resolve_to_ambiguous(peer.local_ip()).unwrap()
    }

    fn is_up(links: &CurrentLinks, peer: &TestRouter<CurrentNetwork>) -> bool {
        links.links().unwrap().is_up(peer.local_ip())
    }

    fn told(links: &CurrentLinks) -> Vec<String> {
        links.inner.tally.told.lock().clone()
    }

    /// Runs the callback for the new connection at both of its ends, as the two nodes do.
    async fn on_connect_at_both_ends(
        (dialer, dialer_links): (&TestRouter<CurrentNetwork>, &CurrentLinks),
        (acceptor, acceptor_links): (&TestRouter<CurrentNetwork>, &CurrentLinks),
    ) {
        let at_dialer = dialer_links.on_connect(connection_addr(dialer, acceptor));
        let at_acceptor = acceptor_links.on_connect(connection_addr(acceptor, dialer));
        futures::join!(at_dialer, at_acceptor);
    }

    /// Admits every peer: the admission of a node that dials whom it likes.
    struct AdmitsAll;

    impl Admission<CurrentIdentity> for AdmitsAll {
        fn admit_ip(&self, _ip: IpAddr) -> bool {
            true
        }

        fn admit_peer(&self, _listener_addr: SocketAddr, _address: &<CurrentIdentity as Identity>::Address) -> bool {
            true
        }
    }

    /// Keeps what it is told, as it is printed for debugging.
    #[derive(Debug, Default)]
    struct Told(Mutex<Vec<String>>);

    impl Observer<CurrentIdentity> for Told {
        fn event(&self, event: LinkEvent<CurrentIdentity>) {
            self.0.lock().push(format!("{event:?}"));
        }
    }

    #[tokio::test]
    async fn links_do_not_start_before_the_listener_or_twice() {
        let router = client(4, &mut TestRng::default()).await;
        let links = links_of(&router);
        let start_links = || links.start(account(&router), Arc::new(NoRoutes), &[], Budget::default(), 4);

        assert!(start_links().is_err());
        assert!(links.links().is_none());
        // The callbacks do nothing before the start.
        links.on_disconnect(SocketAddr::from(([127, 0, 0, 1], 1)));
        links.shutdown().await;

        start(&router).await;
        start_links().unwrap();
        assert!(start_links().is_err());
        assert_eq!(links.up_of_eligible(), (0, 0));
        links.shutdown().await;
    }

    /// The whole life of a link between two routers: the dialer of the connection opens it, both
    /// ends see it come up once, a node without a connection gets none, and the disconnect ends it
    /// for good.
    #[tokio::test]
    async fn the_dialer_of_a_connection_opens_its_link_and_the_disconnect_closes_it() {
        let rng = &mut TestRng::default();
        let (dialer, acceptor, stranger) = (client(4, rng).await, client(4, rng).await, client(4, rng).await);
        for router in [&dialer, &acceptor, &stranger] {
            start(router).await;
        }
        let (dialer_links, acceptor_links) = (started_links(&dialer), started_links(&acceptor));
        let (dialer_addr, acceptor_addr) = (dialer.local_ip(), acceptor.local_ip());

        connect(&dialer, &acceptor).await;

        // The rule that names the dialer: its connection is with the peer's listener address, and
        // the acceptor's is not.
        let at_dialer = connection_addr(&dialer, &acceptor);
        let at_acceptor = connection_addr(&acceptor, &dialer);
        assert_eq!(at_dialer, acceptor_addr);
        assert_eq!(dialer.resolve_to_listener(at_dialer), Some(at_dialer));
        assert_ne!(at_acceptor, dialer_addr);
        assert_eq!(acceptor.resolve_to_listener(at_acceptor), Some(dialer_addr));
        assert!(dialer_links.dialed_peer(at_dialer).is_some());
        assert!(acceptor_links.dialed_peer(at_acceptor).is_none());
        assert!(acceptor_links.dialed_peer(dialer_addr).is_none());

        on_connect_at_both_ends((&dialer, &dialer_links), (&acceptor, &acceptor_links)).await;
        // The callback opened the link: no report did it in its place.
        assert_eq!((num_dialed(&dialer_links), num_dialed(&acceptor_links)), (1, 0));

        // Both ends have the link, and are told of it once: the dialer as dialed.
        let dialer_up = LinkCounts { up_dialed: 1, ..LinkCounts::default() };
        let acceptor_up = LinkCounts { up_accepted: 1, ..LinkCounts::default() };
        eventually(SOON, "the link is up at both ends", || {
            is_up(&dialer_links, &acceptor) && is_up(&acceptor_links, &dialer)
        })
        .await;
        eventually(SOON, "both ends are told", || {
            ups_and_downs(&dialer_links) == dialer_up && ups_and_downs(&acceptor_links) == acceptor_up
        })
        .await;
        assert_eq!(dialer_links.links().unwrap().gauges().dialed, 1);
        assert_eq!(acceptor_links.links().unwrap().gauges().dialed, 0);
        assert_eq!(dialer_links.up_of_eligible(), (1, 1));
        assert_eq!(acceptor_links.up_of_eligible(), (1, 1));
        let line = report_line(
            "[Router]",
            dialer_links.up_of_eligible(),
            dialer_links.counts(),
            dialer_links.serving(),
            Default::default(),
        );
        assert!(line.starts_with("links: 1 up of 1 eligible connected peers"), "{line}");

        // A second callback for the same connection changes nothing.
        on_connect_at_both_ends((&dialer, &dialer_links), (&acceptor, &acceptor_links)).await;

        // A node that the acceptor has no connection with dials a link to it, and gets none. Its
        // connection is handed to the links, as it comes from the IP of a connected peer.
        let told_stranger = Arc::new(Told::default());
        let stranger_links = Links::new(
            Arc::new(AccountIdentity::new(account(&stranger))),
            Arc::new(AdmitsAll),
            Arc::new(NoRoutes),
            &[],
            told_stranger.clone(),
            Budget::default(),
            LinkConfig::new(stranger.local_ip().port(), 4),
        )
        .unwrap();
        stranger_links.open(acceptor_addr, acceptor.address(), None);
        eventually(SOON, "the acceptor refuses the stranger", || {
            told(&acceptor_links).iter().any(|event| {
                event.starts_with("SetupFailed") && event.contains("dialed: false") && event.contains("NotAdmitted")
            })
        })
        .await;
        eventually(SOON, "the stranger is told", || !told_stranger.0.lock().is_empty()).await;
        stranger_links.shutdown().await;
        assert!(!is_up(&acceptor_links, &stranger));
        assert!(told_stranger.0.lock().iter().all(|event| event.starts_with("SetupFailed")), "{told_stranger:?}");
        assert_eq!(acceptor_links.counts().up_accepted, 1);
        assert_eq!(acceptor_links.up_of_eligible(), (1, 1));
        let failed = (dialer_links.counts().setup_failed, acceptor_links.counts().setup_failed);

        // The connection ends: each end closes the link once its pool has demoted the peer.
        disconnect(&dialer, &acceptor).await;
        dialer_links.on_disconnect(acceptor_addr);
        assert_eq!(num_dialed(&dialer_links), 0);
        acceptor_links.on_disconnect(dialer_addr);
        let dialer_down = LinkCounts { down: 1, ..dialer_up };
        let acceptor_down = LinkCounts { down: 1, ..acceptor_up };
        eventually(SOON, "both ends are told of the end", || {
            ups_and_downs(&dialer_links) == dialer_down && ups_and_downs(&acceptor_links) == acceptor_down
        })
        .await;
        assert!(!is_up(&dialer_links, &acceptor) && !is_up(&acceptor_links, &dialer));

        // The dialer does not dial again: no setup fails, and no link comes up.
        tokio::time::sleep(PAST_A_REDIAL).await;
        assert_eq!((ups_and_downs(&dialer_links), ups_and_downs(&acceptor_links)), (dialer_down, acceptor_down));
        assert_eq!((dialer_links.counts().setup_failed, acceptor_links.counts().setup_failed), failed);
        for links in [&dialer_links, &acceptor_links] {
            let gauges = links.links().unwrap().gauges();
            assert_eq!((gauges.dialed, gauges.links_up, gauges.connections), (0, 0, 0), "{gauges:?}");
            assert_eq!(links.up_of_eligible(), (0, 0));
        }

        // A new connection the other way round gets a link that the other end dials.
        connect(&acceptor, &dialer).await;
        on_connect_at_both_ends((&acceptor, &acceptor_links), (&dialer, &dialer_links)).await;
        eventually(SOON, "the second link is up at both ends", || {
            is_up(&dialer_links, &acceptor) && is_up(&acceptor_links, &dialer)
        })
        .await;
        assert_eq!(acceptor_links.links().unwrap().gauges().dialed, 1);
        assert_eq!(dialer_links.links().unwrap().gauges().dialed, 0);

        dialer_links.shutdown().await;
        acceptor_links.shutdown().await;
    }

    /// The listener keeps its sink for good, and the links hold the router through their
    /// admission: the sink lets go of the links at their shutdown, or when their last handle is
    /// dropped.
    #[tokio::test]
    async fn a_router_is_freed_after_its_links_and_itself_are_shut_down() {
        for shut_down in [true, false] {
            let rng = &mut TestRng::default();
            let (router, peer) = (client(4, rng).await, client(4, rng).await);
            start(&router).await;
            start(&peer).await;
            let (router_links, peer_links) = (started_links(&router), started_links(&peer));
            connect(&router, &peer).await;
            on_connect_at_both_ends((&router, &router_links), (&peer, &peer_links)).await;
            let up = || is_up(&router_links, &peer) && is_up(&peer_links, &router);
            eventually(SOON, "the link is up at both ends", up).await;

            let links = router_links.links().unwrap().clone();
            if shut_down {
                router_links.shutdown().await;
                assert_eq!((links.gauges().live, links.gauges().links_up), (0, 0));
                // The links are shut down, not only closed: nothing opens a link again.
                router_links.on_connect(connection_addr(&router, &peer)).await;
                router_links.on_disconnect(peer.local_ip());
                router_links.open_missed();
                assert_eq!(links.gauges().dialed, 0);
            }
            router.shut_down().await;

            let inner = Arc::downgrade(&**router);
            drop((router, router_links, links));
            eventually(SOON, "the router is freed", || inner.strong_count() == 0).await;
            peer_links.shutdown().await;
        }
    }

    /// The listener hands its TLS connections to the sink after the shutdown of the links too.
    #[tokio::test]
    async fn a_tls_connection_after_the_shutdown_is_dropped() {
        use tokio::io::AsyncReadExt;

        let rng = &mut TestRng::default();
        let (router, peer, stranger) = (client(4, rng).await, client(4, rng).await, client(4, rng).await);
        for router in [&router, &peer, &stranger] {
            start(router).await;
        }
        let router_links = started_links(&router);
        // The listener waits for the first bytes of a connection from the IP of a connected peer.
        connect(&peer, &router).await;
        router_links.shutdown().await;

        // The sink drops a connection that it is given.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut dialed = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (accepted, addr) = listener.accept().await.unwrap();
        router_links.inner.started.get().unwrap().sink.accept(accepted, addr);
        assert_eq!(dialed.read(&mut [0; 1]).await.unwrap(), 0);

        // A link that is dialed to the listener is not set up, and the listener goes on.
        let told_stranger = Arc::new(Told::default());
        let stranger_links = Links::new(
            Arc::new(AccountIdentity::new(account(&stranger))),
            Arc::new(AdmitsAll),
            Arc::new(NoRoutes),
            &[],
            told_stranger.clone(),
            Budget::default(),
            LinkConfig::new(stranger.local_ip().port(), 4),
        )
        .unwrap();
        stranger_links.open(router.local_ip(), router.address(), None);
        eventually(SOON, "the stranger is told", || !told_stranger.0.lock().is_empty()).await;
        stranger_links.shutdown().await;
        assert!(told_stranger.0.lock().iter().all(|event| event.starts_with("SetupFailed")), "{told_stranger:?}");
        assert_eq!(router_links.counts(), LinkCounts::default());
        assert!(router.is_connected(peer.local_ip()));
        connect(&stranger, &router).await;
    }

    /// Forwards the connections of a new loopback port to `to`, as a port mapping does. Returns
    /// the address of that port.
    async fn forward_to(to: SocketAddr) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let from = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut inbound, _)) = listener.accept().await {
                tokio::spawn(async move {
                    if let Ok(mut outbound) = TcpStream::connect(to).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                    }
                });
            }
        });
        from
    }

    /// The pool holds a peer that this node dialed at the address it dialed, and the peer's
    /// handshake states the port of its listener, which a port mapping makes another.
    #[tokio::test]
    async fn a_peer_dialed_at_another_port_than_it_states_gets_its_link() {
        let rng = &mut TestRng::default();
        let (dialer, acceptor) = (client(4, rng).await, client(4, rng).await);
        start(&dialer).await;
        start(&acceptor).await;
        let (dialer_links, acceptor_links) = (started_links(&dialer), started_links(&acceptor));
        let mapped = forward_to(acceptor.local_ip()).await;

        dialer.connect(mapped).expect("the dial was refused").await.unwrap().unwrap();
        let connected = || holds(&dialer, mapped) && holds(&acceptor, dialer.local_ip());
        eventually(SOON, "both routers are connected", connected).await;
        let stated = dialer.get_connected_peer(mapped).unwrap().listener_addr;
        assert_eq!(stated, acceptor.local_ip());
        assert_ne!(stated, mapped);

        dialer_links.on_connect(mapped).await;
        eventually(SOON, "the link is up at both ends", || {
            dialer_links.links().unwrap().is_up(mapped) && is_up(&acceptor_links, &dialer)
        })
        .await;
        assert!(!dialer_links.links().unwrap().is_up(stated));
        assert_eq!((dialer_links.up_of_eligible(), acceptor_links.up_of_eligible()), ((1, 1), (1, 1)));
        assert_eq!((dialer_links.counts().setup_failed, acceptor_links.counts().setup_failed), (0, 0));

        // The disconnect closes the link at the same address.
        assert!(dialer.disconnect(mapped).await.unwrap());
        eventually(SOON, "the dialer has demoted the peer", || !dialer.is_connected(mapped)).await;
        dialer_links.on_disconnect(mapped);
        assert_eq!(dialer_links.links().unwrap().gauges().dialed, 0);
        eventually(SOON, "the dialer is told of the end", || dialer_links.counts().down == 1).await;

        dialer_links.shutdown().await;
        acceptor_links.shutdown().await;
    }

    /// A port that no listener has on an IPv4 address. A system may give a listener on every address
    /// a port that another listener has on an IPv4 address, and that one then gets the IPv4
    /// connections.
    fn port_free_for_ipv4() -> u16 {
        let free =
            |ip: Ipv4Addr, port| std::net::TcpListener::bind((ip, port)).and_then(|listener| listener.local_addr());
        let port = (0..16).find_map(|_| {
            let port = free(Ipv4Addr::LOCALHOST, 0).unwrap().port();
            free(Ipv4Addr::UNSPECIFIED, port).is_ok().then_some(port)
        });
        port.expect("no port is free on the IPv4 addresses")
    }

    /// A client router in dev mode whose listener is bound to every address, IPv6 and IPv4.
    async fn client_on_every_address(rng: &mut TestRng) -> TestRouter<CurrentNetwork> {
        let ledger = Arc::new(MockLedgerService::new(sample_committee(rng)));
        let node_ip = SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port_free_for_ipv4());
        let data_dir = NodeDataDir::new_test(None);
        let account = sample_account(rng);
        let router =
            Router::new(node_ip, NodeType::Client, account, ledger, &[], 4, false, data_dir, true, LINK_VERSION);
        router.await.unwrap().into()
    }

    /// A listener on `[::]` sees an IPv4 peer at a mapped address, which is how its pool holds the
    /// peer. The links go by the IPv4 address.
    #[tokio::test]
    async fn an_ipv4_peer_of_a_listener_on_every_address_gets_its_link() {
        let rng = &mut TestRng::default();
        let (acceptor, dialer) = (client_on_every_address(rng).await, client(4, rng).await);
        start(&acceptor).await;
        start(&dialer).await;
        let (acceptor_links, dialer_links) = (started_links(&acceptor), started_links(&dialer));
        let acceptor_addr =
            SocketAddr::new(Ipv4Addr::LOCALHOST.into(), acceptor.tcp().listening_addr().unwrap().port());
        let mapped = |addr: SocketAddr| SocketAddr::new(Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(), addr.port());

        // The dialer's link: the acceptor admits a peer that its pool holds at a mapped address.
        dialer.connect(acceptor_addr).expect("the dial was refused").await.unwrap().unwrap();
        let dialer_at_acceptor = mapped(dialer.local_ip());
        let connected = || holds(&dialer, acceptor_addr) && holds(&acceptor, dialer_at_acceptor);
        eventually(SOON, "both routers are connected", connected).await;
        dialer_links.on_connect(acceptor_addr).await;
        let up = || dialer_links.links().unwrap().is_up(acceptor_addr) && is_up(&acceptor_links, &dialer);
        eventually(SOON, "the link is up at both ends", up).await;
        assert_eq!((dialer_links.up_of_eligible(), acceptor_links.up_of_eligible()), ((1, 1), (1, 1)));
        assert_eq!((dialer_links.counts().setup_failed, acceptor_links.counts().setup_failed), (0, 0));

        assert!(dialer.disconnect(acceptor_addr).await.unwrap());
        let disconnected = || !dialer.is_connected(acceptor_addr) && !acceptor.is_connected(dialer_at_acceptor);
        eventually(SOON, "both routers are disconnected", disconnected).await;
        dialer_links.on_disconnect(acceptor_addr);
        acceptor_links.on_disconnect(dialer_at_acceptor);
        eventually(SOON, "the link is down at both ends", || {
            !dialer_links.links().unwrap().is_up(acceptor_addr) && !is_up(&acceptor_links, &dialer)
        })
        .await;

        // A node that dialed a mapped address holds the peer at it, and admits its own dial.
        let dialer_addr = mapped(dialer.local_ip());
        acceptor.connect(dialer_addr).expect("the dial was refused").await.unwrap().unwrap();
        let connected = || {
            holds(&acceptor, dialer_addr)
                && dialer.number_of_connected_peers() == 1
                && dialer.tcp().num_connected() == 1
        };
        eventually(SOON, "both routers are connected again", connected).await;
        acceptor_links.on_connect(dialer_addr).await;
        let up = || is_up(&acceptor_links, &dialer) && dialer_links.links().unwrap().is_up(acceptor_addr);
        eventually(SOON, "the second link is up at both ends", up).await;
        assert_eq!(acceptor_links.links().unwrap().gauges().dialed, 1);
        assert_eq!((dialer_links.up_of_eligible(), acceptor_links.up_of_eligible()), ((1, 1), (1, 1)));
        assert_eq!((dialer_links.counts().setup_failed, acceptor_links.counts().setup_failed), (0, 0));

        dialer_links.shutdown().await;
        acceptor_links.shutdown().await;
    }

    /// The links that came up and went down, without the setups that failed.
    fn ups_and_downs(links: &CurrentLinks) -> LinkCounts {
        LinkCounts { setup_failed: 0, turned_away: 0, ..links.counts() }
    }

    fn num_dialed(links: &CurrentLinks) -> usize {
        links.links().unwrap().gauges().dialed
    }

    /// Makes the connection of `router` with `peer` one made `ago`, or one made just now.
    fn set_connected(router: &TestRouter<CurrentNetwork>, peer: &TestRouter<CurrentNetwork>, ago: Option<Duration>) {
        let since = match ago {
            Some(ago) => Instant::now().checked_sub(ago).unwrap(),
            // No time has passed since a moment that is still to come.
            None => Instant::now() + Duration::from_secs(3600),
        };
        assert!(router.update_connected_peer(&peer.local_ip(), |peer| peer.first_seen = since));
    }

    /// The listener's callback for a connection that ended can run after this node has dialed the
    /// peer again and opened the link of the new connection: its close ends that link. The peer
    /// dials no link on a connection that it accepted, so this node opens the link again.
    #[tokio::test]
    async fn a_link_that_the_close_for_an_older_connection_ended_is_opened_again() {
        let rng = &mut TestRng::default();
        let (first, second) = (client(4, rng).await, client(4, rng).await);
        start(&first).await;
        start(&second).await;
        let (first_links, second_links) = (started_links(&first), started_links(&second));
        let up = || is_up(&first_links, &second) && is_up(&second_links, &first);

        // The older connection, which the first router dialed, ends. The second router has demoted
        // its peer, and its callback is still to run.
        connect(&first, &second).await;
        on_connect_at_both_ends((&first, &first_links), (&second, &second_links)).await;
        eventually(SOON, "the first link is up at both ends", up).await;
        disconnect(&first, &second).await;
        first_links.on_disconnect(second.local_ip());
        eventually(SOON, "the first link is down at both ends", || !up()).await;

        // The second router dials its peer again, and opens the link.
        connect(&second, &first).await;
        on_connect_at_both_ends((&second, &second_links), (&first, &first_links)).await;
        eventually(SOON, "the second link is up at both ends", up).await;

        // The callback for the older connection runs.
        second_links.on_disconnect(first.local_ip());
        assert_eq!(num_dialed(&second_links), 1);
        let reopened = LinkCounts { up_dialed: 2, up_accepted: 1, down: 2, ..LinkCounts::default() };
        eventually(SOON, "the link is up again", || up() && ups_and_downs(&second_links) == reopened).await;
        assert_eq!(second_links.up_of_eligible(), (1, 1));

        first_links.shutdown().await;
        second_links.shutdown().await;
    }

    /// A node that does not dial links opens none for a peer that it dialed: its callback for the
    /// new connection returns at once, without its wait, and neither the close of a link nor a
    /// report opens one.
    #[tokio::test]
    async fn a_node_without_the_dial_flag_opens_nothing_and_does_not_sleep() {
        let rng = &mut TestRng::default();
        let (dialer, acceptor) = (client(4, rng).await, client(4, rng).await);
        start(&dialer).await;
        start(&acceptor).await;
        let dialer_links = ListenerLinks::new(LinkOptions::default(), dialer.clone());
        dialer_links.start(account(&dialer), Arc::new(NoRoutes), &[], Budget::default(), 4).unwrap();
        let acceptor_links = started_links(&acceptor);
        connect(&dialer, &acceptor).await;
        // With the dial flag the peer is one that this node opens a link to.
        assert!(links_of(&dialer).dialed_peer(connection_addr(&dialer, &acceptor)).is_some());

        // The callback is done when it is first polled.
        assert!(dialer_links.on_connect(connection_addr(&dialer, &acceptor)).now_or_never().is_some());
        acceptor_links.on_connect(connection_addr(&acceptor, &dialer)).await;
        assert_eq!((num_dialed(&dialer_links), num_dialed(&acceptor_links)), (0, 0));

        // The connection is old enough for the close of a link and for a report to open its link.
        set_connected(&dialer, &acceptor, Some(OPEN_DELAY));
        dialer_links.on_disconnect(acceptor.local_ip());
        dialer_links.open_missed();
        assert_eq!(num_dialed(&dialer_links), 0);
        assert_eq!(dialer_links.counts(), LinkCounts::default());
        // The peer is counted as one that gets a link, which is not up.
        assert_eq!(dialer_links.up_of_eligible(), (0, 1));

        dialer_links.shutdown().await;
        acceptor_links.shutdown().await;
    }

    /// The close of a link opens none for a peer that dialed its connection, whose own end opens
    /// the link, nor for a connection younger than the wait of `on_connect`, which is still to
    /// open it. Neither does a report.
    #[tokio::test]
    async fn only_a_peer_that_this_node_dialed_a_while_ago_is_due_a_link() {
        let rng = &mut TestRng::default();
        let (dialer, acceptor) = (client(4, rng).await, client(4, rng).await);
        start(&dialer).await;
        start(&acceptor).await;
        let (dialer_links, acceptor_links) = (started_links(&dialer), started_links(&acceptor));
        let (dialer_addr, acceptor_addr) = (dialer.local_ip(), acceptor.local_ip());
        connect(&dialer, &acceptor).await;

        // The acceptor did not dial the connection, however old it is.
        set_connected(&acceptor, &dialer, Some(OPEN_DELAY));
        acceptor_links.on_disconnect(dialer_addr);
        acceptor_links.open_missed();
        assert_eq!(num_dialed(&acceptor_links), 0);

        // The dialer's connection is new.
        set_connected(&dialer, &acceptor, None);
        dialer_links.on_disconnect(acceptor_addr);
        dialer_links.open_missed();
        assert_eq!(num_dialed(&dialer_links), 0);

        // It is old enough: the callback that closes also opens.
        set_connected(&dialer, &acceptor, Some(OPEN_DELAY));
        dialer_links.on_disconnect(acceptor_addr);
        assert_eq!(num_dialed(&dialer_links), 1);
        eventually(SOON, "the link is up at both ends", || {
            is_up(&dialer_links, &acceptor) && is_up(&acceptor_links, &dialer)
        })
        .await;
        assert_eq!((num_dialed(&dialer_links), num_dialed(&acceptor_links)), (1, 0));

        dialer_links.shutdown().await;
        acceptor_links.shutdown().await;
    }

    /// A report opens the link of a peer that is due one and has none, and leaves a link that is
    /// open as it is.
    #[tokio::test]
    async fn a_missed_link_is_opened_at_the_next_report() {
        let report_every = Duration::from_millis(200);
        let rng = &mut TestRng::default();
        let (dialer, acceptor) = (client(4, rng).await, client(4, rng).await);
        start(&dialer).await;
        start(&acceptor).await;
        let dialer_links = links_of(&dialer).with_report_interval(report_every);
        dialer_links.start(account(&dialer), Arc::new(NoRoutes), &[], Budget::default(), 4).unwrap();
        let acceptor_links = started_links(&acceptor);
        let up = || is_up(&dialer_links, &acceptor) && is_up(&acceptor_links, &dialer);

        // The dialer's callback for the connection does not run: its open is missed.
        connect(&dialer, &acceptor).await;
        let came_up = LinkCounts { up_dialed: 1, ..LinkCounts::default() };
        eventually(SOON, "the link is up at both ends", || up() && ups_and_downs(&dialer_links) == came_up).await;

        // Further reports change nothing.
        let counts = (dialer_links.counts(), acceptor_links.counts());
        tokio::time::sleep(5 * report_every).await;
        assert_eq!((dialer_links.counts(), acceptor_links.counts()), counts);
        assert_eq!((ups_and_downs(&dialer_links), num_dialed(&dialer_links)), (came_up, 1));
        assert_eq!(ups_and_downs(&acceptor_links), LinkCounts { up_accepted: 1, ..LinkCounts::default() });

        // The dialing of the link ends while the connection stays, as when the node's own admission
        // refuses a dial.
        dialer_links.links().unwrap().close(acceptor.local_ip());
        let came_up_again = LinkCounts { up_dialed: 2, down: 1, ..LinkCounts::default() };
        eventually(SOON, "the link is up again", || up() && ups_and_downs(&dialer_links) == came_up_again).await;

        dialer_links.shutdown().await;
        acceptor_links.shutdown().await;
    }

    /// A peer of a type that gets no link cannot make the node set a TLS connection up: one from
    /// its IP is dropped unread.
    #[tokio::test]
    async fn a_connection_from_the_ip_of_a_peer_that_gets_no_link_is_turned_away() {
        let rng = &mut TestRng::default();
        let (node, peer, stranger) =
            (client(4, rng).await, router(NodeType::Prover, 4, rng).await, client(4, rng).await);
        for router in [&node, &peer, &stranger] {
            start(router).await;
        }
        let node_links = started_links(&node);
        // The listener waits for the first bytes of a connection from the IP of a connected peer.
        connect(&peer, &node).await;
        // The prover's version says that it accepts links: its type is what gets it none.
        assert!(node.get_connected_peer(peer.local_ip()).unwrap().accepts_links);

        let told_stranger = Arc::new(Told::default());
        let stranger_links = Links::new(
            Arc::new(AccountIdentity::new(account(&stranger))),
            Arc::new(AdmitsAll),
            Arc::new(NoRoutes),
            &[],
            told_stranger.clone(),
            Budget::default(),
            LinkConfig::new(stranger.local_ip().port(), 4),
        )
        .unwrap();
        stranger_links.open(node.local_ip(), node.address(), None);
        eventually(SOON, "the node turns the connection away", || node_links.counts().turned_away >= 1).await;
        eventually(SOON, "the stranger is told", || !told_stranger.0.lock().is_empty()).await;
        stranger_links.shutdown().await;
        assert!(told(&node_links).iter().all(|event| event.starts_with("TurnedAway") && event.contains("NotAdmitted")));
        assert_eq!(node_links.counts().setup_failed, 0);
        node_links.shutdown().await;
    }

    /// Hands `router`'s links a connection from a loopback address, as the listener does with a
    /// TLS connection. Returns the other end of it.
    async fn hand_over(links: &CurrentLinks, listener: &TcpListener) -> TcpStream {
        let dialed = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (accepted, addr) = listener.accept().await.unwrap();
        links.inner.started.get().unwrap().sink.accept(accepted, addr);
        dialed
    }

    /// The two numbers that a node in dev mode gives a loopback IP, and no other node.
    #[test]
    fn a_dev_node_gives_loopback_numbers_of_its_own() {
        let numbers = |config: LinkConfig| (config.max_setups_per_loopback_ip, config.max_attempts_per_loopback_ip);
        assert_eq!(numbers(link_config(4130, 10, true)), (Some(64), Some(400)));
        assert_eq!(numbers(link_config(4130, 10, false)), (None, None));
    }

    /// Every node of a local network has the loopback IP, so a node in dev mode, and only such a
    /// node, lets that IP have more connections in setup than a node lets an IP have.
    #[tokio::test]
    async fn only_a_node_in_dev_mode_sets_up_more_connections_of_a_loopback_ip_at_once() {
        // What a node outside dev mode lets one IP have: connections whose hello is not verified.
        let max_setups = 4;
        let rng = &mut TestRng::default();
        for is_dev in [true, false] {
            let node = router_at_version(LINK_VERSION, NodeType::Client, 0, 4, &[], false, is_dev, rng).await;
            let peer = client(4, rng).await;
            start(&node).await;
            start(&peer).await;
            let links = started_links(&node);
            // The IP of a connected peer is admitted.
            connect(&peer, &node).await;
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();

            let mut waiting = Vec::new();
            for _ in 0..max_setups + 2 {
                waiting.push(hand_over(&links, &listener).await);
            }
            let turned_away = told(&links).iter().filter(|event| event.contains("TooManyFromIp")).count();
            assert_eq!(turned_away, if is_dev { 0 } else { 2 });
            assert_eq!(links.counts().turned_away, if is_dev { 0 } else { 2 });
            drop(waiting);
            links.shutdown().await;
        }
    }

    /// The serving node counts each reply that says a block is too large for the route, and its
    /// line prints the count after the fields it had. The hook of the block reads, set before the
    /// start, is given the one read with the listener.
    #[tokio::test]
    async fn a_reply_that_a_block_is_too_large_for_the_route_is_counted() {
        let rng = &mut TestRng::default();
        let (dialer, acceptor) = (client(4, rng).await, client(4, rng).await);
        start(&dialer).await;
        start(&acceptor).await;
        // An item limit that no block is within.
        let genesis = Block::<CurrentNetwork>::from_bytes_le(CurrentNetwork::genesis_bytes()).unwrap();
        let get_block = move |_height| Ok(genesis.clone());
        let handler = Arc::new(BlocksHandler::for_test(100, None, MAX_REPLY_BLOCK_BYTES, 0, get_block));
        let acceptor_links = ListenerLinks::new(LinkOptions::new(true, true), acceptor.clone());
        let reads = Arc::new(Mutex::new(Vec::new()));
        let read = reads.clone();
        acceptor_links
            .on_block_read(Box::new(move |block_read| read.lock().push((block_read.owner, block_read.is_first))));
        acceptor_links.serve_blocks(account(&acceptor), handler, Budget::new(BUDGET_BYTES), 4).unwrap();
        // A request for the route needs a budget whose share holds one of its items.
        let dialer_links = links_of(&dialer);
        dialer_links.start(account(&dialer), Arc::new(NoRoutes), &[], Budget::new(BUDGET_BYTES), 4).unwrap();
        connect(&dialer, &acceptor).await;
        dialer_links.on_connect(connection_addr(&dialer, &acceptor)).await;
        eventually(SOON, "the link is up at both ends", || {
            is_up(&dialer_links, &acceptor) && is_up(&acceptor_links, &dialer)
        })
        .await;
        let line = |links: &CurrentLinks| {
            report_line("[Router]", links.up_of_eligible(), links.counts(), links.serving(), Default::default())
        };
        assert!(
            line(&acceptor_links).contains(", block requests: 0, blocks: 0, too large replies: 0, served: 0, "),
            "{}",
            line(&acceptor_links)
        );

        for replies in 1..=2 {
            let body = [1u32.to_le_bytes(), 6u32.to_le_bytes()].concat();
            let links = dialer_links.links().unwrap();
            let mut response = links.request(acceptor.local_ip(), &BLOCKS, body.into()).await.unwrap();
            let start = decode_reply_start(&response.next().await.unwrap().unwrap()).unwrap();
            assert_eq!(start, ReplyStart::TooLarge { height: 1 });
            assert_eq!(
                (acceptor_links.counts().blocks_too_large, dialer_links.counts().blocks_too_large),
                (replies, 0)
            );
        }
        assert!(
            line(&acceptor_links).contains(", blocks: 0, too large replies: 2, served: 2, "),
            "{}",
            line(&acceptor_links)
        );
        let counted = LinkCounts { up_accepted: 1, blocks_too_large: 2, ..LinkCounts::default() };
        assert_eq!(ups_and_downs(&acceptor_links), counted);
        // The block was read once: the second reply came without a read.
        assert_eq!(*reads.lock(), [("[TestRouter]", true)]);

        dialer_links.shutdown().await;
        acceptor_links.shutdown().await;
    }

    /// The serving node syncs with a peer once a block of a reply to the peer is taken, and until
    /// the peer disconnects: not after a request that is answered without a block. The
    /// requesting node, whose block sync took no block, syncs with nobody.
    #[tokio::test]
    async fn a_peer_that_was_sent_a_block_is_synced_with() {
        let rng = &mut TestRng::default();
        let (dialer, acceptor) = (client(4, rng).await, client(4, rng).await);
        start(&dialer).await;
        start(&acceptor).await;
        let genesis = Block::<CurrentNetwork>::from_bytes_le(CurrentNetwork::genesis_bytes()).unwrap();
        let get_block = move |_height| Ok(genesis.clone());
        let handler = Arc::new(BlocksHandler::for_test(100, None, MAX_REPLY_BLOCK_BYTES, MAX_ITEM_BYTES, get_block));
        let acceptor_links = ListenerLinks::new(LinkOptions::new(true, true), acceptor.clone());
        acceptor_links.serve_blocks(account(&acceptor), handler, Budget::new(BUDGET_BYTES), 4).unwrap();
        let dialer_links = links_of(&dialer);
        dialer_links.start(account(&dialer), Arc::new(NoRoutes), &[], Budget::new(BUDGET_BYTES), 4).unwrap();
        connect(&dialer, &acceptor).await;
        dialer_links.on_connect(connection_addr(&dialer, &acceptor)).await;
        eventually(SOON, "the link is up at both ends", || {
            is_up(&dialer_links, &acceptor) && is_up(&acceptor_links, &dialer)
        })
        .await;
        // Whether the acceptor syncs with the dialer, if it is synced itself and if it is not.
        let syncing =
            || [true, false].map(|is_block_synced| acceptor_links.is_syncing_with(dialer.local_ip(), is_block_synced));
        assert_eq!(syncing(), [false, false]);

        // The reply to a request for the blocks `start..end`, read to its end: how many items it had.
        let read_reply = async |start: u32, end: u32| {
            let body = [start.to_le_bytes(), end.to_le_bytes()].concat();
            let links = dialer_links.links().unwrap();
            let mut response = links.request(acceptor.local_ip(), &BLOCKS, body.into()).await.unwrap();
            let mut items = 0;
            while response.next().await.unwrap().is_some() {
                items += 1;
            }
            items
        };
        // A request above the latest height is answered with one status item.
        assert_eq!(read_reply(200, 201).await, 1);
        assert_eq!((acceptor_links.serving().served, syncing()), (1, [false, false]));

        // A status item and two blocks.
        assert_eq!(read_reply(1, 3).await, 3);
        eventually(SOON, "the acceptor syncs with the dialer", || syncing() == [true, true]).await;
        assert!(!dialer_links.is_syncing_with(acceptor.local_ip(), false));

        // The peer is forgotten when it disconnects.
        acceptor_links.on_disconnect(dialer.local_ip());
        assert_eq!(syncing(), [false, false]);

        dialer_links.shutdown().await;
        acceptor_links.shutdown().await;
    }

    /// A gate that the reads of a test handler wait at. It opens when this is dropped, so that no
    /// blocking thread outlives a test that fails.
    struct Gate(Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>);

    impl Gate {
        /// The gate, closed, and the wait at it.
        fn closed() -> (Self, impl Fn() + Send + Sync + 'static) {
            let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
            let at_gate = gate.clone();
            let wait = move || {
                let (is_open, opened) = &*at_gate;
                drop(opened.wait_while(is_open.lock().unwrap(), |is_open| !*is_open));
            };
            (Self(gate), wait)
        }
    }

    impl Drop for Gate {
        fn drop(&mut self) {
            *self.0.0.lock().unwrap() = true;
            self.0.1.notify_all();
        }
    }

    /// Tests the six fields at the end of the report line: what the serving ends of the links
    /// counted, with a link up and after it has ended, and the most requests that they had in
    /// service at once since the line before.
    #[tokio::test]
    async fn the_report_line_carries_the_serving_counts() {
        let rng = &mut TestRng::default();
        let (dialer, acceptor) = (client(4, rng).await, client(4, rng).await);
        start(&dialer).await;
        start(&acceptor).await;
        // The reads of the handler wait while the gate is closed.
        let genesis = Block::<CurrentNetwork>::from_bytes_le(CurrentNetwork::genesis_bytes()).unwrap();
        let (gate, wait_at_gate) = Gate::closed();
        let get_block = move |_height| {
            wait_at_gate();
            Ok(genesis.clone())
        };
        let handler = Arc::new(BlocksHandler::for_test(100, None, MAX_REPLY_BLOCK_BYTES, MAX_ITEM_BYTES, get_block));
        let acceptor_links = ListenerLinks::new(LinkOptions::new(true, true), acceptor.clone());
        acceptor_links.serve_blocks(account(&acceptor), handler, Budget::new(BUDGET_BYTES), 4).unwrap();
        connect(&dialer, &acceptor).await;
        // The requesting end sends more requests for blocks at once than a node's own links do.
        let mut config = LinkConfig::new(dialer.local_ip().port(), 4);
        config.connection.bulk_in_flight = 8;
        let requesting = Links::new(
            Arc::new(AccountIdentity::new(account(&dialer))),
            Arc::new(AdmitsAll),
            Arc::new(NoRoutes),
            &[],
            Arc::new(Told::default()),
            Budget::new(BUDGET_BYTES),
            config,
        )
        .unwrap();
        requesting.open(acceptor.local_ip(), acceptor.address(), None);
        eventually(SOON, "the link is up", || requesting.is_up(acceptor.local_ip()) && is_up(&acceptor_links, &dialer))
            .await;
        // As the report makes it: each line takes the most in service.
        let line = |links: &CurrentLinks| {
            let (serving, most) = (links.serving(), links.take_most_in_service());
            report_line("[Router]", links.up_of_eligible(), links.counts(), serving, most)
        };
        let ends_with = |counts: &str, most: u32| {
            let line = line(&acceptor_links);
            let most = format!("most in service: {most}, most in service of a peer: {most}");
            let end = format!(", too large replies: 0, {counts}, {most}, refused for a place of all peers: 0)");
            assert!(line.ends_with(&end), "{line}");
        };
        ends_with("served: 0, refused for a place: 0, rate limited: 0, not read: 0", 0);

        // Four requests take the places of the peer, and a fifth is refused for want of one.
        let body = || Bytes::from([1u32.to_le_bytes(), 2u32.to_le_bytes()].concat());
        let mut replies = Vec::new();
        for _ in 0..4 {
            replies.push(requesting.request(acceptor.local_ip(), &BLOCKS, body()).await.unwrap());
        }
        assert_eq!(acceptor_links.serving().in_service, 4);
        let fifth = requesting.request(acceptor.local_ip(), &BLOCKS, body()).await;
        assert!(matches!(fifth, Err(RequestError::Refused(Refusal::NoPlace))), "{:?}", fifth.err());
        ends_with("served: 4, refused for a place: 1, rate limited: 0, not read: 0", 4);
        // The four stay in service: the next line has them too.
        ends_with("served: 4, refused for a place: 1, rate limited: 0, not read: 0", 4);

        // The four are read to their end, and the link ends: the counts stay. The four were in
        // service after the line before, and none after the next.
        drop(gate);
        for mut reply in replies {
            while reply.next().await.unwrap().is_some() {}
        }
        eventually(SOON, "no request is in service", || acceptor_links.serving().in_service == 0).await;
        ends_with("served: 4, refused for a place: 1, rate limited: 0, not read: 0", 4);
        requesting.shutdown().await;
        eventually(SOON, "the link is down", || ups_and_downs(&acceptor_links).down == 1).await;
        ends_with("served: 4, refused for a place: 1, rate limited: 0, not read: 0", 0);

        // The requests refused for want of a place among those of all peers have the last field.
        let mut serving = acceptor_links.serving();
        serving.refused_for_listener = 3;
        let line = report_line("[Router]", (0, 0), Default::default(), serving, Default::default());
        let end = "most in service: 0, most in service of a peer: 0, refused for a place of all peers: 3)";
        assert!(line.ends_with(end), "{line}");

        acceptor_links.shutdown().await;
    }

    /// Tests the level of the lines of a link that the peer dialed: DEBUG on a node that does not
    /// dial links, INFO on one that does; and that a long reason for the end is cut.
    #[test]
    #[tracing_test::traced_test]
    fn an_accepted_link_logs_nothing_at_info_on_a_node_that_does_not_dial() {
        let rng = &mut TestRng::default();
        let address = Account::<CurrentNetwork>::new(rng).unwrap().address();
        let peer = |port| Peer::<CurrentIdentity> { address, listener_addr: SocketAddr::from(([127, 0, 0, 1], port)) };
        let events = |port, dialed| {
            let why =
                LinkEnd::Connection { role: Role::Forward, reason: EndReason::PeerProtocolError("é".repeat(2_000)) };
            let down = LinkEvent::Down { peer: peer(port), dialed, why, stats: Box::default() };
            [LinkEvent::Up { peer: peer(port), dialed }, down]
        };
        let log = |dials| LinkLog { owner: "[Router]", tally: Arc::default(), dials };
        // (the node dials, the link was dialed by it, the port that names the case)
        for (dials, dialed, port) in [(false, false, 4001), (false, true, 4002), (true, false, 4003)] {
            for event in events(port, dialed) {
                Observer::<CurrentIdentity>::event(&log(dials), event);
            }
        }
        logs_assert(|lines: &[&str]| {
            for (port, level) in [(4001, "DEBUG"), (4002, " INFO"), (4003, " INFO")] {
                let of_link: Vec<_> = lines.iter().filter(|line| line.contains(&format!("127.0.0.1:{port}"))).collect();
                let has =
                    |what: &str| of_link.iter().filter(|line| line.contains(what) && line.contains(level)).count();
                if (has("Link up"), has("Link down"), of_link.len()) != (1, 1, 2) {
                    return Err(format!("the lines of the link of port {port} are not at{level}: {of_link:?}"));
                }
                // The reason is cut at a character.
                let why = of_link.iter().find_map(|line| line.split("why: ").nth(1)).unwrap_or_default();
                if why.len() > MAX_WHY_BYTES || !why.ends_with('é') {
                    return Err(format!("the reason of port {port} has {} bytes", why.len()));
                }
            }
            Ok(())
        });
    }

    /// Tests that a long reason for a setup that failed is cut in its line.
    #[test]
    #[tracing_test::traced_test]
    fn the_reason_of_a_failed_setup_is_cut_in_its_line() {
        let listener_addr = SocketAddr::from(([127, 0, 0, 1], 4011));
        let why = SetupFailure::Setup(SetupError::Tls("é".repeat(2_000)));
        let event =
            LinkEvent::SetupFailed { ip: listener_addr.ip(), listener_addr: Some(listener_addr), dialed: false, why };
        let log = LinkLog { owner: "[Router]", tally: Arc::default(), dials: false };
        Observer::<CurrentIdentity>::event(&log, event);
        logs_assert(|lines: &[&str]| {
            let of_setup = lines.iter().filter(|line| line.contains("Link setup failed with '127.0.0.1:4011'"));
            let whys: Vec<_> = of_setup.filter_map(|line| line.split("why: ").nth(1)).collect();
            let bytes: Vec<_> = whys.iter().map(|why| why.len()).collect();
            match whys[..] {
                // The reason is cut at a character.
                [why] if why.len() <= MAX_WHY_BYTES && why.ends_with('é') => Ok(()),
                _ => Err(format!("the reasons have {bytes:?} bytes")),
            }
        });
    }

    /// Tests the level of the report line: a node that does not dial links logs it at INFO once a
    /// link has come up, and again only when the line has changed; a node that dials, always.
    #[test]
    fn the_links_line_is_silent_while_nothing_changes() {
        let mut level = ReportLevel::default();
        // No link has come up.
        assert!(!level.is_info(false, 0, "a"));
        assert!(!level.is_info(false, 0, "b"));
        let levels: Vec<_> = [(1, "b"), (1, "b"), (1, "c"), (1, "c"), (1, "b"), (2, "b")]
            .into_iter()
            .map(|(came_up, line)| level.is_info(false, came_up, line))
            .collect();
        assert_eq!(levels, [true, false, true, false, true, false]);

        assert!((0..3).all(|_| ReportLevel::default().is_info(true, 0, "a")));
    }

    /// Tests what the hook of the reports is given: the change of each count, the requests in
    /// service as they are, and the most in service as they were taken.
    #[test]
    fn the_hook_of_the_reports_is_given_the_change() {
        let mut before = ServingCounts::default();
        (before.served, before.refused_for_place, before.rate_limited, before.not_read, before.in_service) =
            (10, 2, 3, 4, 5);
        before.refused_for_listener = 6;
        let mut now = before;
        (now.served, now.refused_for_place, now.rate_limited, now.not_read, now.in_service) = (17, 3, 5, 8, 2);
        now.refused_for_listener = 9;
        let report = ServingReport {
            owner: "[MemoryPool]",
            served: 7,
            refused_for_place: 1,
            refused_for_listener: 3,
            rate_limited: 2,
            not_read: 4,
            in_service: 2,
            most_in_service: 6,
            most_in_service_of_a_peer: 4,
        };
        let mut most = MostInService::default();
        (most.of_all, most.of_a_peer) = (6, 4);
        assert_eq!(serving_report("[MemoryPool]", before, now, most), report);
        assert_eq!(serving_report("[MemoryPool]", now, now, MostInService::default()), ServingReport {
            owner: "[MemoryPool]",
            in_service: 2,
            ..Default::default()
        });
    }

    /// Polls `future` once, so that it has begun its first wait.
    async fn begin(future: std::pin::Pin<&mut impl Future<Output = ()>>) {
        assert!(futures::poll!(future).is_pending());
    }

    #[tokio::test]
    async fn a_connection_made_before_the_start_gets_its_link() {
        let rng = &mut TestRng::default();
        let (dialer, acceptor) = (client(4, rng).await, client(4, rng).await);
        start(&dialer).await;
        start(&acceptor).await;
        let (dialer_links, acceptor_links) = (links_of(&dialer), started_links(&acceptor));

        connect(&dialer, &acceptor).await;
        let mut on_connect = pin!(dialer_links.on_connect(connection_addr(&dialer, &acceptor)));
        begin(on_connect.as_mut()).await;
        dialer_links.start(account(&dialer), Arc::new(NoRoutes), &[], Budget::default(), 4).unwrap();
        on_connect.await;

        eventually(SOON, "the link is up at both ends", || {
            is_up(&dialer_links, &acceptor) && is_up(&acceptor_links, &dialer)
        })
        .await;
        dialer_links.shutdown().await;
        acceptor_links.shutdown().await;
    }

    #[tokio::test]
    async fn a_connection_that_ends_during_the_wait_gets_no_link() {
        let rng = &mut TestRng::default();
        let (dialer, acceptor) = (client(4, rng).await, client(4, rng).await);
        start(&dialer).await;
        start(&acceptor).await;
        let (dialer_links, acceptor_links) = (started_links(&dialer), started_links(&acceptor));

        connect(&dialer, &acceptor).await;
        let mut on_connect = pin!(dialer_links.on_connect(connection_addr(&dialer, &acceptor)));
        begin(on_connect.as_mut()).await;
        disconnect(&dialer, &acceptor).await;
        dialer_links.on_disconnect(acceptor.local_ip());
        on_connect.await;

        assert_eq!(dialer_links.links().unwrap().gauges().dialed, 0);
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(dialer_links.counts(), LinkCounts::default());
        assert_eq!(acceptor_links.counts(), LinkCounts::default());
        dialer_links.shutdown().await;
        acceptor_links.shutdown().await;
    }

    /// A node opens no link to a peer whose version says that it accepts none, and counts no such
    /// peer as one that gets a link: not in its callback for the new connection, and not when the
    /// connection is old enough for the close of a link or a report to open one.
    #[tokio::test]
    async fn no_link_is_dialed_to_a_peer_that_does_not_accept_one() {
        let rng = &mut TestRng::default();
        let (dialer, acceptor) = (client(4, rng).await, client_without_links(4, rng).await);
        start(&dialer).await;
        start(&acceptor).await;
        let dialer_links = started_links(&dialer);
        connect(&dialer, &acceptor).await;
        assert!(!dialer.get_connected_peer(acceptor.local_ip()).unwrap().accepts_links);
        // The peer of a build below the link version takes the node for what it is.
        assert!(acceptor.get_connected_peer(dialer.local_ip()).unwrap().accepts_links);

        let acceptor_tcp = acceptor.tcp().clone();
        let num_connections = move || acceptor_tcp.num_connected() + acceptor_tcp.num_connecting();
        assert_eq!(num_connections(), 1);
        assert!(dialer_links.dialed_peer(connection_addr(&dialer, &acceptor)).is_none());
        dialer_links.on_connect(connection_addr(&dialer, &acceptor)).await;
        set_connected(&dialer, &acceptor, Some(OPEN_DELAY));
        dialer_links.on_disconnect(acceptor.local_ip());
        dialer_links.open_missed();
        assert_eq!(num_dialed(&dialer_links), 0);
        assert_eq!(dialer_links.up_of_eligible(), (0, 0));
        assert_eq!(dialer_links.link_expected_until(acceptor.local_ip()), None);

        // Nothing came to the peer's listener, and nothing failed.
        tokio::time::sleep(OPEN_DELAY).await;
        assert_eq!(num_connections(), 1);
        assert_eq!(dialer_links.counts(), LinkCounts::default());
        dialer_links.shutdown().await;
    }

    /// A link is expected only where an end can open it, for a time from the connect: for the long
    /// wait where this node opens it, for the short one where the peer may, and not at all for a
    /// peer that this node dialed if it dials no links, for a peer that accepts none or is of a
    /// type that gets none, or for one that is not connected.
    #[tokio::test]
    async fn the_link_is_expected_only_where_it_can_come() {
        let rng = &mut TestRng::default();
        let (dialer, acceptor) = (client(4, rng).await, client(4, rng).await);
        let (old, prover) = (client_without_links(4, rng).await, router(NodeType::Prover, 4, rng).await);
        for router in [&dialer, &acceptor, &old, &prover] {
            start(router).await;
        }
        let no_dial = |router: &TestRouter<CurrentNetwork>| ListenerLinks::new(LinkOptions::default(), router.clone());
        let connected_at = |router: &TestRouter<CurrentNetwork>, peer: &TestRouter<CurrentNetwork>| {
            router.get_connected_peer(peer.local_ip()).unwrap().first_seen
        };
        let (dialer_addr, acceptor_addr) = (dialer.local_ip(), acceptor.local_ip());
        assert_eq!(links_of(&dialer).link_expected_until(acceptor_addr), None);

        // Two nodes that accept links.
        connect(&dialer, &acceptor).await;
        let at_dialer = Some(connected_at(&dialer, &acceptor) + LINK_WAIT);
        assert_eq!(links_of(&dialer).link_expected_until(acceptor_addr), at_dialer);
        assert_eq!(no_dial(&dialer).link_expected_until(acceptor_addr), None);
        let at_acceptor = Some(connected_at(&acceptor, &dialer) + PEER_LINK_WAIT);
        assert_eq!(links_of(&acceptor).link_expected_until(dialer_addr), at_acceptor);
        assert_eq!(no_dial(&acceptor).link_expected_until(dialer_addr), at_acceptor);

        // A peer that accepts no links, as the dialer of the connection and as its acceptor; and a
        // prover, whose version says that it accepts links.
        connect(&dialer, &old).await;
        connect(&old, &acceptor).await;
        connect(&dialer, &prover).await;
        assert_eq!(links_of(&dialer).link_expected_until(old.local_ip()), None);
        assert_eq!(links_of(&acceptor).link_expected_until(old.local_ip()), None);
        assert_eq!(links_of(&dialer).link_expected_until(prover.local_ip()), None);

        disconnect(&dialer, &acceptor).await;
        assert_eq!(links_of(&dialer).link_expected_until(acceptor_addr), None);
        assert_eq!(links_of(&acceptor).link_expected_until(dialer_addr), None);
    }

    /// A node takes no link from a peer whose version says that it accepts none: a TLS connection
    /// from its IP is dropped unread, as one from the IP of a peer of a type that gets no link.
    #[tokio::test]
    async fn a_link_from_a_peer_that_does_not_accept_links_is_turned_away() {
        let rng = &mut TestRng::default();
        let (node, peer) = (client(4, rng).await, client_without_links(4, rng).await);
        start(&node).await;
        start(&peer).await;
        let node_links = started_links(&node);
        connect(&peer, &node).await;
        assert!(!node.get_connected_peer(peer.local_ip()).unwrap().accepts_links);

        // The peer dials a link all the same, as itself.
        let told_peer = Arc::new(Told::default());
        let peer_links = Links::new(
            Arc::new(AccountIdentity::new(account(&peer))),
            Arc::new(AdmitsAll),
            Arc::new(NoRoutes),
            &[],
            told_peer.clone(),
            Budget::default(),
            LinkConfig::new(peer.local_ip().port(), 4),
        )
        .unwrap();
        peer_links.open(node.local_ip(), node.address(), None);
        eventually(SOON, "the node turns the connection away", || node_links.counts().turned_away >= 1).await;
        eventually(SOON, "the peer is told", || !told_peer.0.lock().is_empty()).await;
        peer_links.shutdown().await;
        assert!(told(&node_links).iter().all(|event| event.starts_with("TurnedAway") && event.contains("NotAdmitted")));
        assert_eq!(node_links.counts().setup_failed, 0);
        assert_eq!(node_links.up_of_eligible(), (0, 0));
        node_links.shutdown().await;
    }

    /// A peer of another type than a client or a validator gets no link, and validators get none on
    /// their routers.
    #[tokio::test]
    async fn peers_of_a_type_that_gets_no_link_are_not_dialed() {
        let rng = &mut TestRng::default();
        let node = client(4, rng).await;
        let (peer, bootstrap) =
            (router(NodeType::Prover, 4, rng).await, router(NodeType::BootstrapClient, 4, rng).await);
        let (first, second) = (router(NodeType::Validator, 4, rng).await, router(NodeType::Validator, 4, rng).await);
        for router in [&node, &peer, &bootstrap, &first, &second] {
            start(router).await;
        }
        let (node_links, first_links) = (started_links(&node), started_links(&first));

        // A client with a prover and a bootstrap client; two validators on their routers.
        connect(&node, &peer).await;
        connect(&node, &bootstrap).await;
        first.add_trusted_peer(second.local_ip());
        second.add_trusted_peer(first.local_ip());
        connect(&first, &second).await;
        assert_eq!(first.get_connected_peer(second.local_ip()).unwrap().node_type, NodeType::Validator);
        // Each peer's version says that it accepts links.
        for (router, peer) in [(&node, &peer), (&node, &bootstrap), (&first, &second)] {
            assert!(router.get_connected_peer(peer.local_ip()).unwrap().accepts_links);
        }

        node_links.on_connect(connection_addr(&node, &peer)).await;
        node_links.on_connect(connection_addr(&node, &bootstrap)).await;
        first_links.on_connect(connection_addr(&first, &second)).await;
        for links in [&node_links, &first_links] {
            assert_eq!(links.links().unwrap().gauges().dialed, 0);
            assert_eq!(links.up_of_eligible(), (0, 0));
            links.shutdown().await;
        }
    }
}
