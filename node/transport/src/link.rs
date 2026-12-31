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

//! Links: two connections between two nodes, dialed and kept up by one of them.

use crate::{
    Admission,
    Budget,
    Config,
    EndReason,
    Established,
    Handler,
    Identity,
    LinkStats,
    Peer,
    RequestError,
    Requester,
    Response,
    Role,
    Route,
    Server,
    Setup,
    SetupError,
    StartError,
    TlsConfigs,
    route::{check_item_limits, check_routes},
    serve::{LinkCounts, LinkState, MostInService, Serving, ServingCounts, ServingLimits, Sizes, start_link_server},
    setup::{accept, dial},
    sockets::Tcp,
    start_requester,
};

use snarkos_utilities::locks::parking_lot::{Mutex, MutexGuard};

use bytes::Bytes;
use std::{
    collections::{HashMap, VecDeque},
    fmt,
    future::{Future, poll_fn},
    hash::Hash,
    io,
    mem,
    net::{IpAddr, SocketAddr},
    panic::{AssertUnwindSafe, catch_unwind},
    pin::{Pin, pin},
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
    net::TcpStream,
    runtime::Handle,
    sync::{oneshot, watch},
    time::{Instant, sleep, sleep_until, timeout},
};

#[cfg(test)]
mod tests;

/// The settings of the links of one listener of a node.
///
/// The socket of every connection of a link has `TCP_NODELAY` set. On Linux it also has
/// `TCP_USER_TIMEOUT` and `TCP_NOTSENT_LOWAT`, from `user_timeout` and `notsent_lowat`. Elsewhere
/// these two are not set: what bounds data that the peer does not acknowledge is then the
/// keep-alive of the connection and the limit on its pending writes, both by
/// `Config::keep_alive_timeout`.
#[derive(Debug, Clone)]
pub struct LinkConfig {
    /// The settings of every connection.
    pub connection: Config,
    /// The port of the listener these links belong to, sent in this node's hellos.
    pub listener_port: u16,
    /// The time limit for connecting a socket.
    pub connect_timeout: Duration,
    /// From the hand-over or the dial of an attempt's first connection until its link is up.
    pub setup_deadline: Duration,
    /// The wait before a link is dialed again after one failure. Every redial waits at least
    /// this long.
    pub redial_min: Duration,
    /// The longest wait before a link is dialed again, but for its random part. A link that
    /// lasted this long is not a failure.
    pub redial_max: Duration,
    /// The most inbound connections of one IP whose hello is not verified yet.
    pub max_setups_per_ip: u32,
    /// The number that takes the place of `max_setups_per_ip` for a loopback IP, if it is set:
    /// every node of a network on one host has that IP.
    pub max_setups_per_loopback_ip: Option<u32>,
    /// The most inbound connections of one peer with a verified hello whose place is not given
    /// back yet: those of an attempt, and those of a link that waits for the one before it.
    pub max_setups_per_peer: u32,
    /// The most inbound connections of one IP that are taken in any `attempt_window`. A peer
    /// that keeps to the pace of `open` sends at most six in ten seconds.
    pub max_attempts_per_ip: u32,
    /// The number that takes the place of `max_attempts_per_ip` for a loopback IP, if it is set.
    pub max_attempts_per_loopback_ip: Option<u32>,
    /// The time that `max_attempts_per_ip` counts over.
    pub attempt_window: Duration,
    /// An inbound connection is turned away while these links hold this many connections, dialed
    /// or accepted. The connections that this node dials are counted and never refused. By
    /// default six for each peer that the listener allows.
    pub max_connections: u32,
    /// How long sent bytes may go unacknowledged before the socket fails (Linux only).
    pub user_timeout: Duration,
    /// The most unsent bytes the socket takes (Linux only).
    pub notsent_lowat: u32,
    /// The most requests to bulk routes that the serving ends of these links have in service at
    /// once, of all peers together: at least the `bulk_in_flight` of `connection`. A request that
    /// finds no place among them is refused with `NoPlace`. The number is a starting point: expect
    /// it to change with measurements on real networks.
    pub max_bulk_in_service: u32,
    /// How many of `max_bulk_in_service` are kept for a request to a bulk route whose peer holds
    /// none of them: the requests in service of a peer beyond its first have the others
    /// together, and one that finds none of those free is refused with `NoPlace`. Whether its
    /// peer holds one is decided when the request comes: a request that came while its peer had
    /// another in service takes one of the others also after that other has ended. At most
    /// `max_bulk_in_service`. A peer alone has in service at most one more than are not kept, and
    /// at most its `bulk_in_flight`. With the defaults, a peer alone has four, and the requests
    /// of at least four peers are in service when all eight places are taken.
    pub bulk_kept_for_first: u32,
    /// The most requests to bulk routes that count for one peer as not read to their end in any
    /// `unread_window` (see `LinkStats::not_read`), and for one IP that many for each of its links
    /// that are up. While a peer or its IP has as many, the requests of the peer to bulk routes
    /// are refused with `RateLimited`, also those that waited for their place meanwhile. Those
    /// that had their place by then may still end unread: at most `max_unread - 1 +
    /// bulk_in_flight` requests of a peer reach the handler and are not read in an
    /// `unread_window`, and of the peers of an IP fewer than `max_unread + bulk_in_flight` for
    /// each link that the IP had up at once in that time. The limit of an IP follows its links
    /// that are up, and a count stays for its window: after a link of an IP has ended, its other
    /// peers can be refused until the counts of that link have left the window.
    pub max_unread: u32,
    /// The time that `max_unread` counts over.
    pub unread_window: Duration,
}

impl LinkConfig {
    /// The default settings for a listener on `listener_port` that allows `max_peers` peers.
    pub fn new(listener_port: u16, max_peers: u32) -> Self {
        Self {
            connection: Config::default(),
            listener_port,
            connect_timeout: Duration::from_secs(3),
            setup_deadline: Duration::from_secs(10),
            redial_min: Duration::from_secs(2),
            redial_max: Duration::from_secs(30),
            max_setups_per_ip: 4,
            max_setups_per_loopback_ip: None,
            max_setups_per_peer: 4,
            max_attempts_per_ip: 24,
            max_attempts_per_loopback_ip: None,
            attempt_window: Duration::from_secs(10),
            max_connections: max_peers.saturating_mul(6),
            user_timeout: Duration::from_secs(20),
            notsent_lowat: 128 * 1024,
            max_bulk_in_service: 8,
            bulk_kept_for_first: 4,
            max_unread: 128,
            unread_window: Duration::from_secs(60),
        }
    }

    /// The most inbound connections of `ip` whose hello is not verified yet, and the most that
    /// are taken in an `attempt_window`: for a loopback IP the numbers of its own that are set.
    fn max_per_ip(&self, ip: IpAddr) -> (u32, u32) {
        let or = |of_loopback: Option<u32>, of_an_ip| of_loopback.filter(|_| ip.is_loopback()).unwrap_or(of_an_ip);
        let max_setups = or(self.max_setups_per_loopback_ip, self.max_setups_per_ip);
        (max_setups, or(self.max_attempts_per_loopback_ip, self.max_attempts_per_ip))
    }

    /// Fails for settings that links cannot run with: a duration of zero or above one hour, a
    /// `user_timeout` below 1 ms, a cap below the two connections of a link, and what
    /// `connection` cannot run with.
    fn check(&self) -> Result<(), StartError> {
        self.connection.check()?;
        let durations = [
            ("connect_timeout", self.connect_timeout),
            ("setup_deadline", self.setup_deadline),
            ("redial_min", self.redial_min),
            ("redial_max", self.redial_max),
            ("user_timeout", self.user_timeout),
            ("attempt_window", self.attempt_window),
            ("unread_window", self.unread_window),
        ];
        for (field, duration) in durations {
            if duration.is_zero() {
                return Err(StartError::Invalid(format!("`{field}` is 0")));
            }
            if duration > Config::MAX_DURATION {
                return Err(StartError::Invalid(format!("`{field}` is above one hour")));
            }
        }
        // The socket takes it in whole milliseconds, and 0 there is no timeout.
        let invalid = if self.user_timeout < Duration::from_millis(1) {
            "`user_timeout` is below 1 ms"
        } else if self.redial_min > self.redial_max {
            "`redial_min` is above `redial_max`"
        } else if self.max_setups_per_ip < 2 {
            "`max_setups_per_ip` is below 2"
        } else if self.max_setups_per_loopback_ip.is_some_and(|max| max < 2) {
            "`max_setups_per_loopback_ip` is below 2"
        } else if self.max_setups_per_peer < 2 {
            "`max_setups_per_peer` is below 2"
        } else if self.max_attempts_per_ip < 2 {
            "`max_attempts_per_ip` is below 2"
        } else if self.max_attempts_per_loopback_ip.is_some_and(|max| max < 2) {
            "`max_attempts_per_loopback_ip` is below 2"
        } else if self.max_connections < 2 {
            "`max_connections` is below 2"
        } else if self.notsent_lowat == 0 {
            "`notsent_lowat` is 0"
        } else if self.max_bulk_in_service < self.connection.bulk_in_flight {
            "`max_bulk_in_service` is below `bulk_in_flight`"
        } else if self.bulk_kept_for_first > self.max_bulk_in_service {
            "`bulk_kept_for_first` is above `max_bulk_in_service`"
        } else if self.max_unread == 0 {
            "`max_unread` is 0"
        } else {
            return Ok(());
        };
        Err(StartError::Invalid(invalid.into()))
    }

    /// The wait before the dial that follows `failures` failures in a row: `redial_min`, doubled
    /// for each failure after the first, at most `redial_max`, and up to a quarter more, as
    /// `random` says.
    fn redial_delay(&self, failures: u32, random: u8) -> Duration {
        let doublings = failures.saturating_sub(1).min(31);
        let delay = self.redial_min.saturating_mul(1 << doublings).min(self.redial_max);
        delay + delay / 4 * u32::from(random) / u32::from(u8::MAX)
    }
}

/// Told what happens to links. The node decides what follows; the transport bans nobody. An
/// observer that holds a `Links` keeps the links alive until `shutdown`, and so does a handler,
/// an admission or a connector that holds one.
pub trait Observer<I: Identity>: Send + Sync + 'static {
    /// Called in the task that saw the event, with none of the transport's locks held. Must not
    /// block. The events of one peer are told link by link, each `Up` followed by its `Down`. A link
    /// is up, and its requests reach the handler, before its `Up` is told: by as long as the observer
    /// takes with the events of the link before it. A request that was found up just before its link
    /// ended may reach the handler just after the `Down` of that link is told; it is counted in that
    /// `Down`.
    ///
    /// A panic in the task of a setup or of a link, this call included, is told once, with
    /// `Panicked`: as the `Down` of the link if its `Up` call had begun and its `Down` call had
    /// not, and as a `SetupFailed` otherwise. Nothing is told of a panic in the call for a `Down`
    /// or for a `SetupFailed`.
    fn event(&self, event: LinkEvent<I>);
}

/// What happened to a link, or to a connection that was meant for one.
#[non_exhaustive]
pub enum LinkEvent<I: Identity> {
    /// An inbound connection was dropped at hand-over, unread.
    TurnedAway {
        /// The IP it came from.
        ip: IpAddr,
        /// Why it was dropped.
        why: TurnedAway,
    },
    /// A connection, or the link it was for, was not set up.
    SetupFailed {
        /// The IP of the peer.
        ip: IpAddr,
        /// The listener address of the peer: known to the dialer, and to the acceptor once the
        /// hello is verified.
        listener_addr: Option<SocketAddr>,
        /// Whether this node dialed.
        dialed: bool,
        /// Why the setup failed.
        why: SetupFailure,
    },
    /// A link is up.
    Up {
        /// The peer of the link.
        peer: Peer<I>,
        /// Whether this node dialed it.
        dialed: bool,
    },
    /// A link that was up has ended.
    Down {
        /// The peer of the link.
        peer: Peer<I>,
        /// Whether this node dialed it.
        dialed: bool,
        /// Why it ended.
        why: LinkEnd,
        /// What the link had counted when it ended. A reply in service at the end is in `served`.
        /// It is in `replies_cut_by_reset` too, and a request whose body was being read is in
        /// `given_up_unread`, only if its connection ended before the counts were read: sometimes
        /// when a connection ended by itself or the link's task panicked, never at a `close`, a
        /// replacement or a shutdown.
        stats: Box<LinkStats>,
    },
}

impl<I: Identity> fmt::Debug for LinkEvent<I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TurnedAway { ip, why } => f.debug_struct("TurnedAway").field("ip", ip).field("why", why).finish(),
            Self::SetupFailed { ip, listener_addr, dialed, why } => f
                .debug_struct("SetupFailed")
                .field("ip", ip)
                .field("listener_addr", listener_addr)
                .field("dialed", dialed)
                .field("why", why)
                .finish(),
            Self::Up { peer, dialed } => f.debug_struct("Up").field("peer", peer).field("dialed", dialed).finish(),
            Self::Down { peer, dialed, why, stats } => f
                .debug_struct("Down")
                .field("peer", peer)
                .field("dialed", dialed)
                .field("why", why)
                .field("stats", stats)
                .finish(),
        }
    }
}

/// Why an inbound connection was dropped at hand-over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TurnedAway {
    /// The node's admission does not admit the IP.
    NotAdmitted,
    /// As many connections of the IP wait for their hello to be verified as may.
    TooManyFromIp,
    /// As many connections of the IP were taken in the last `attempt_window` as may.
    TooManyAttempts,
    /// The links hold as many connections as they may.
    TooManyConnections,
    /// The links are shut down.
    ShutDown,
}

/// Why a connection, or the link it was for, was not set up. What `Setup` and `Start` hold is for
/// logs only: a text of no closed set, or a number that the peer chose. `label` gives the failure
/// from a closed set.
#[derive(Debug)]
#[non_exhaustive]
pub enum SetupFailure {
    /// The dialer could not bind or connect its socket, or set an option of it.
    Connect(io::ErrorKind),
    /// An option of an accepted socket could not be set: the connection was dropped.
    Socket(io::ErrorKind),
    /// TLS or a hello failed: `NotAdmitted` and `UnexpectedAddress` are among these.
    Setup(SetupError),
    /// HTTP/2 did not start.
    Start(StartError),
    /// The link was not up within `LinkConfig::setup_deadline`, whichever step ran out of time.
    Timeout,
    /// A newer attempt of the peer took the place of this one.
    Unpaired,
    /// The connection, or the link it was for, cannot be beside what the peer's listener address
    /// already has: a connection that waits with this link id and role, or with this link id and
    /// another address; a third connection with a link id that is already paired; an attempt or
    /// a link of another address; or a link with this id.
    Conflict,
    /// The peer is one that this node dials.
    PeerIsDialed,
    /// As many connections of the peer are being set up as may: this one was dropped.
    TooManyFromPeer,
    /// `close` or `shutdown` came during the setup.
    Closed,
    /// This node could not make the random bytes of a link id.
    Random,
    /// The task of the setup panicked, or the admission did when the connection was taken.
    Panicked,
}

impl SetupFailure {
    /// The failure as one of a closed set of names, for the label of a metric. A timeout of the
    /// setup or of the start of HTTP/2 is `timeout`, like `Timeout`.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Connect(_) => "connect",
            Self::Socket(_) => "socket",
            Self::Setup(setup) => match setup {
                SetupError::Timeout => "timeout",
                SetupError::Io(_) => "setup_io",
                SetupError::Tls(_) => "setup_tls",
                SetupError::Alpn => "setup_alpn",
                SetupError::HelloTooLarge(_) => "setup_hello_too_large",
                SetupError::HelloMalformed(_) => "setup_hello_malformed",
                SetupError::HelloVersion(_) => "setup_hello_version",
                SetupError::BadSignature => "setup_bad_signature",
                SetupError::RoleMismatch => "setup_role_mismatch",
                SetupError::LinkIdMismatch => "setup_link_id_mismatch",
                SetupError::UnexpectedAddress => "setup_unexpected_address",
                SetupError::NotAdmitted => "setup_not_admitted",
            },
            Self::Start(start) => match start {
                StartError::Timeout => "timeout",
                StartError::WrongRole => "start_wrong_role",
                StartError::Failed(_) => "start_failed",
                StartError::Invalid(_) => "start_invalid",
            },
            Self::Timeout => "timeout",
            Self::Unpaired => "unpaired",
            Self::Conflict => "conflict",
            Self::PeerIsDialed => "peer_is_dialed",
            Self::TooManyFromPeer => "too_many_from_peer",
            Self::Closed => "closed",
            Self::Random => "random",
            Self::Panicked => "panicked",
        }
    }
}

/// Why a link that was up ended.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LinkEnd {
    /// `close` or `shutdown`.
    Closed,
    /// A newer link that the peer dialed took its place when it came up.
    Replaced,
    /// One of its connections ended, which ends the other.
    Connection {
        /// The connection that ended first.
        role: Role,
        /// Why that connection ended.
        reason: EndReason,
    },
    /// The task of the link panicked.
    Panicked,
}

impl LinkEnd {
    /// The end as one of a closed set of names, for the label of a metric: `closed`, `replaced`,
    /// `panicked`, or for a connection `EndReason::label` of its reason.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Replaced => "replaced",
            Self::Connection { reason, .. } => reason.label(),
            Self::Panicked => "panicked",
        }
    }
}

/// Makes the outbound streams of links.
pub trait Connector: Send + Sync + 'static {
    /// A stream to a peer.
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// Connects to `peer`, from `local_ip` if it is given.
    fn connect(
        &self,
        peer: SocketAddr,
        local_ip: Option<IpAddr>,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send;
}

/// The stream of a connection of a link.
type Stream<C> = Counted<<C as Connector>::Stream>;

/// How many connections the links hold, and how many of each IP and of each peer are being set up.
struct Tally {
    counts: Mutex<Counts>,
    /// How many tasks of the links run, plus how many streams they hold.
    live: watch::Sender<usize>,
}

impl Default for Tally {
    fn default() -> Self {
        Self { counts: Mutex::default(), live: watch::channel(0).0 }
    }
}

#[derive(Default)]
struct Counts {
    /// The inbound connections whose hello is not verified yet, by canonical IP. No entry is zero.
    setups: HashMap<IpAddr, u32>,
    /// The inbound connections with a verified hello whose place is not given back yet, by peer.
    /// No entry is zero.
    of_peers: HashMap<SocketAddr, u32>,
    /// The connections in setup or in a link, dialed or accepted.
    connections: u32,
    /// When the inbound connections of each IP were taken, for those of the last
    /// `attempt_window`: at most `max_attempts_per_ip` of an IP. Only IPs that the admission
    /// admits come here, and an IP leaves at the first sweep after its window: this holds as
    /// many IPs as `Admission::admit_ip` admits in two windows, and nothing else bounds it.
    taken: HashMap<IpAddr, VecDeque<Instant>>,
    /// When the IPs of `taken` were last swept: once a window.
    swept: Option<Instant>,
}

impl Tally {
    /// Nothing else is locked or called with this held.
    fn counts(&self) -> MutexGuard<'_, Counts> {
        self.counts.lock()
    }

    /// Counts an inbound connection of `ip`, if the rate of its IP and both caps allow one more:
    /// the checks and the counting are one step. One that is turned away counts nowhere.
    fn admit(self: &Arc<Self>, ip: IpAddr, config: &LinkConfig) -> Result<(Place, Held), TurnedAway> {
        let (max_setups, max_attempts) = config.max_per_ip(ip);
        let mut counts = self.counts();
        // The time is read with the lock held: every time in `taken` is at or before it.
        let now = Instant::now();
        let is_recent = |taken: &Instant| now.duration_since(*taken) < config.attempt_window;
        if !counts.swept.as_ref().is_some_and(is_recent) {
            counts.taken.retain(|_, taken| taken.back().is_some_and(is_recent));
            counts.swept = Some(now);
        }
        if let Some(taken) = counts.taken.get_mut(&ip) {
            while taken.front().is_some_and(|taken| !is_recent(taken)) {
                taken.pop_front();
            }
            if taken.len() >= max_attempts as usize {
                return Err(TurnedAway::TooManyAttempts);
            }
        }
        if counts.setups.get(&ip).is_some_and(|setups| *setups >= max_setups) {
            return Err(TurnedAway::TooManyFromIp);
        }
        if counts.connections >= config.max_connections {
            return Err(TurnedAway::TooManyConnections);
        }
        counts.taken.entry(ip).or_default().push_back(now);
        *counts.setups.entry(ip).or_default() += 1;
        counts.connections += 1;
        drop(counts);
        self.live.send_modify(|live| *live += 1);
        Ok((Place { tally: self.clone(), ip, peer: OnceLock::new() }, Held(self.clone())))
    }

    /// Counts a connection that this node dials.
    fn hold(self: &Arc<Self>) -> Held {
        self.counts().connections += 1;
        self.live.send_modify(|live| *live += 1);
        Held(self.clone())
    }
}

/// Gives back one place of `of`.
fn give_back<K: Eq + Hash>(places: &mut HashMap<K, u32>, of: &K) {
    if let Some(taken) = places.get_mut(of) {
        *taken -= 1;
        if *taken == 0 {
            places.remove(of);
        }
    }
}

/// The place of an inbound connection that is being set up: among those of its IP until its
/// hello is verified, and among those of its peer after. It is given back when this is dropped:
/// when the link is up, or with the connection.
struct Place {
    tally: Arc<Tally>,
    ip: IpAddr,
    /// The peer, once the place is among its own.
    peer: OnceLock<SocketAddr>,
}

impl Place {
    /// Moves the place from those of its IP to those of the peer `key`, in one step. False if the
    /// peer has `max` already: the place stays where it is.
    fn to_peer(&self, key: SocketAddr, max: u32) -> bool {
        let mut counts = self.tally.counts();
        if self.peer.get().is_some() {
            return true;
        }
        if counts.of_peers.get(&key).is_some_and(|places| *places >= max) {
            return false;
        }
        *counts.of_peers.entry(key).or_default() += 1;
        give_back(&mut counts.setups, &self.ip);
        let _ = self.peer.set(key);
        true
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut counts = self.tally.counts();
        match self.peer.get() {
            Some(key) => give_back(&mut counts.of_peers, key),
            None => give_back(&mut counts.setups, &self.ip),
        }
    }
}

/// Counts a connection among those the links hold, until its stream is dropped.
struct Held(Arc<Tally>);

impl Drop for Held {
    fn drop(&mut self) {
        self.0.counts().connections -= 1;
        self.0.live.send_modify(|live| *live -= 1);
    }
}

/// A stream that is counted until it is dropped, wherever that happens.
pub struct Counted<S> {
    io: S,
    _held: Held,
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
}

/// Starts the serving end of a connection with the node's handler, which is given the requests
/// while the link of the connection is up, and the counts of the link. The handler's type ends
/// here.
type Serve<I, C> = Arc<
    dyn Fn(
            Established<Stream<C>, I>,
            IpAddr,
            watch::Receiver<LinkState>,
            Arc<LinkCounts>,
        ) -> Pin<Box<dyn Future<Output = Result<Server, StartError>> + Send>>
        + Send
        + Sync,
>;

/// Why a setup or a link is told to end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stopping {
    /// `close` or `shutdown`.
    Closed,
    /// A newer attempt of the peer took its place.
    Unpaired,
    /// This node dials the peer.
    Dialed,
    /// A newer link of the peer took its place.
    Replaced,
}

impl SetupFailure {
    fn of_setup(error: SetupError) -> Self {
        match error {
            SetupError::Timeout => Self::Timeout,
            error => Self::Setup(error),
        }
    }
}

impl From<StartError> for SetupFailure {
    fn from(error: StartError) -> Self {
        match error {
            StartError::Timeout => Self::Timeout,
            error => Self::Start(error),
        }
    }
}

impl From<Stopping> for SetupFailure {
    fn from(stopping: Stopping) -> Self {
        match stopping {
            Stopping::Closed => Self::Closed,
            Stopping::Unpaired | Stopping::Replaced => Self::Unpaired,
            Stopping::Dialed => Self::PeerIsDialed,
        }
    }
}

/// Tells the task of a setup, or of a link, to end. Only the first call counts.
#[derive(Clone)]
struct Stop(watch::Sender<Option<Stopping>>);

/// The task's end of a `Stop`.
struct Stopped(watch::Receiver<Option<Stopping>>);

impl Stop {
    fn new() -> (Self, Stopped) {
        let (stop, stopped) = watch::channel(None);
        (Self(stop), Stopped(stopped))
    }

    fn stop(&self, why: Stopping) {
        self.0.send_if_modified(|stopping| {
            let first = stopping.is_none();
            if first {
                *stopping = Some(why);
            }
            first
        });
    }

    fn stopping(&self) -> Option<Stopping> {
        *self.0.borrow()
    }
}

impl Stopped {
    /// Resolves once the task is told to end.
    async fn wait(&mut self) -> Stopping {
        // Without a `Stop` nobody is left to tell.
        self.0.wait_for(Option::is_some).await.ok().and_then(|stopping| *stopping).unwrap_or(Stopping::Closed)
    }
}

/// Runs `work` until it is done, the task is told to end, or `deadline` passes, which is a
/// `Timeout`. Being told to end wins.
async fn race<T>(work: impl Future<Output = T>, stopped: &mut Stopped, deadline: Instant) -> Result<T, SetupFailure> {
    let mut work = pin!(work);
    let mut stopped = pin!(stopped.wait());
    let mut late = pin!(sleep_until(deadline));
    poll_fn(|cx| {
        if let Poll::Ready(why) = stopped.as_mut().poll(cx) {
            return Poll::Ready(Err(why.into()));
        }
        if let Poll::Ready(done) = work.as_mut().poll(cx) {
            return Poll::Ready(Ok(done));
        }
        late.as_mut().poll(cx).map(|()| Err(SetupFailure::Timeout))
    })
    .await
}

/// Waits for `delay`. False if the task is told to end first.
async fn paused(delay: Duration, stopped: &mut Stopped) -> bool {
    let mut delay = pin!(sleep(delay));
    let mut stopped = pin!(stopped.wait());
    poll_fn(|cx| match stopped.as_mut().poll(cx) {
        Poll::Ready(_) => Poll::Ready(false),
        Poll::Pending => delay.as_mut().poll(cx).map(|()| true),
    })
    .await
}

/// Runs `work`. `None` if it panics: it is dropped then.
async fn unwound<T>(work: impl Future<Output = T>) -> Option<T> {
    let mut work = pin!(work);
    poll_fn(|cx| match catch_unwind(AssertUnwindSafe(|| work.as_mut().poll(cx))) {
        Ok(poll) => poll.map(Some),
        Err(_) => Poll::Ready(None),
    })
    .await
}

/// A random byte, or zero if there is none to be had.
fn random_byte() -> u8 {
    let mut byte = [0];
    let _ = aws_lc_rs::rand::fill(&mut byte);
    byte[0]
}

/// Runs both to their ends, or until either fails: the other is then dropped.
async fn try_both<A, B, E>(
    a: impl Future<Output = Result<A, E>>,
    b: impl Future<Output = Result<B, E>>,
) -> Result<(A, B), E> {
    let mut a = pin!(a);
    let mut b = pin!(b);
    let (mut a_done, mut b_done) = (None, None);
    poll_fn(|cx| {
        if a_done.is_none()
            && let Poll::Ready(done) = a.as_mut().poll(cx)
        {
            a_done = Some(done?);
        }
        if b_done.is_none()
            && let Poll::Ready(done) = b.as_mut().poll(cx)
        {
            b_done = Some(done?);
        }
        match (a_done.take(), b_done.take()) {
            (Some(a), Some(b)) => Poll::Ready(Ok((a, b))),
            done => {
                (a_done, b_done) = done;
                Poll::Pending
            }
        }
    })
    .await
}

/// A peer's listener address with the IP in canonical form: the key of its links.
fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

/// The failed setup of a link with the peer `key`.
fn setup_failed<I: Identity>(key: SocketAddr, dialed: bool, why: SetupFailure) -> LinkEvent<I> {
    LinkEvent::SetupFailed { ip: key.ip(), listener_addr: Some(key), dialed, why }
}

/// A connection that this node accepted and whose hello is verified, on its way to its partner.
struct Half<I: Identity, C: Connector> {
    established: Established<Stream<C>, I>,
    /// When the attempt that this connection started must have its link up.
    deadline: Instant,
    place: Place,
}

/// A link that this node accepts and that is being set up.
struct Attempt<I: Identity, C: Connector> {
    /// The id of the task that drives it.
    id: u64,
    stop: Stop,
    address: I::Address,
    link_id: [u8; 16],
    /// The role of the connection that waits for its partner, and where the partner goes. `None`
    /// once the two are paired.
    waiting: Option<(Role, oneshot::Sender<Half<I, C>>)>,
}

/// What `open` was called with, and the task that dials the peer until `close`.
struct Dialer<I: Identity> {
    /// The id of the task.
    id: u64,
    stop: Stop,
    expected: I::Address,
    local_ip: Option<IpAddr>,
}

/// A link that is up.
struct Up<I: Identity> {
    /// The id of the task that watches it.
    id: u64,
    stop: Stop,
    address: I::Address,
    link_id: [u8; 16],
    dialed: bool,
    /// The connection this end sends requests on.
    requester: Requester,
    /// Tells the serving connection whether the link is up: a request is found up from the commit
    /// of the link until it is marked as ended. A request found up just before the end may still
    /// reach the handler just after it.
    serving: watch::Sender<LinkState>,
    /// What the link counts.
    counts: Arc<LinkCounts>,
}

impl<I: Identity> Up<I> {
    /// Marks the link as up. It is counted first: a request of the link can then ask for a place.
    fn start(&self) {
        self.counts.link_up();
        self.serving.send_replace(LinkState::Up);
    }

    /// Marks the link as ended.
    fn end(&self) {
        if self.serving.send_replace(LinkState::Ended) == LinkState::Up {
            self.counts.link_ended();
        }
    }
}

/// The links of one peer: at most one that is up, beside at most one that this node accepts and
/// that is in setup, which takes the place of the one that is up when it comes up. A link leaves
/// these when it ends, before its `Down` is told.
struct PeerLinks<I: Identity, C: Connector> {
    /// Set while this node dials the peer: nothing inbound is taken then.
    dialer: Option<Dialer<I>>,
    up: Option<Up<I>>,
    setup: Option<Attempt<I, C>>,
    /// The inbound connections whose hello is verified and that have not joined the links yet,
    /// by the ids of their tasks: `close` ends these too.
    admitted: Vec<(u64, Stop)>,
    /// True once the task of the last link that came up has told its events and ended its
    /// connections: the events of the next link are told after that.
    told: Option<watch::Receiver<bool>>,
}

impl<I: Identity, C: Connector> PeerLinks<I, C> {
    /// Ends the dialing of the peer, what is being set up and the link that is up. An inbound
    /// setup is told to end for `inbound`. What was taken out is returned, to be dropped without
    /// the lock.
    fn clear(&mut self, inbound: Stopping) -> Cleared<I, C> {
        let dialer = self.dialer.take().inspect(|dialer| dialer.stop.stop(Stopping::Closed));
        let attempt = self.setup.take().inspect(|attempt| attempt.stop.stop(inbound));
        for (_, stop) in self.admitted.drain(..) {
            stop.stop(inbound);
        }
        let up = self.up.take().inspect(|up| {
            up.end();
            up.stop.stop(Stopping::Closed);
        });
        (dialer, attempt, up)
    }

    /// Whether nothing of the peer is left.
    fn is_empty(&self) -> bool {
        let told = self.told.as_ref().is_none_or(|told| *told.borrow());
        self.dialer.is_none() && self.up.is_none() && self.setup.is_none() && self.admitted.is_empty() && told
    }
}

impl<I: Identity, C: Connector> Default for PeerLinks<I, C> {
    fn default() -> Self {
        Self { dialer: None, up: None, setup: None, admitted: Vec::new(), told: None }
    }
}

/// What `PeerLinks::clear` took out of the links of a peer.
type Cleared<I, C> = (Option<Dialer<I>>, Option<Attempt<I, C>>, Option<Up<I>>);

struct State<I: Identity, C: Connector> {
    peers: HashMap<SocketAddr, PeerLinks<I, C>>,
    /// Every task of a setup or of a link, by its id.
    tasks: HashMap<u64, Stop>,
    /// `None` after the shutdown: nothing is set up or served from then on.
    serve: Option<Serve<I, C>>,
}

impl<I: Identity, C: Connector> State<I, C> {
    /// Enters a task, which is about to be spawned. False if the links are shut down.
    fn enter(&mut self, task: &Task<I, C>) -> bool {
        let serves = self.serve.is_some();
        if serves {
            self.tasks.insert(task.id, task.stop.clone());
        }
        serves
    }

    /// Forgets the peer `key` if nothing of it is left.
    fn tidy(&mut self, key: SocketAddr) {
        if self.peers.get(&key).is_some_and(PeerLinks::is_empty) {
            self.peers.remove(&key);
        }
    }
}

/// What a connection that joins the links of its peer is told.
enum Joined<I: Identity, C: Connector> {
    /// It waits for its partner, which will come here.
    Waits(oneshot::Receiver<Half<I, C>>),
    /// Its partner waits: it goes there.
    Partner(oneshot::Sender<Half<I, C>>),
    Refused(SetupFailure),
}

struct Inner<I: Identity, C: Connector> {
    setup: Setup<I>,
    config: LinkConfig,
    /// The node's budget, which every connection charges.
    budget: Budget,
    observer: Arc<dyn Observer<I>>,
    admission: Arc<dyn Admission<I>>,
    connector: C,
    tally: Arc<Tally>,
    /// What the serving ends of the links count together.
    serving: Arc<Serving>,
    /// The id of the next task.
    next_id: AtomicU64,
    state: Mutex<State<I, C>>,
}

/// The links of one listener of a node. Cheap to clone; clones are one set of links. When the
/// last clone is dropped, every setup and link ends as by `shutdown`.
pub struct Links<I: Identity, C: Connector = Tcp> {
    inner: Arc<Inner<I, C>>,
    _alive: Arc<Alive<I, C>>,
}

impl<I: Identity, C: Connector> Clone for Links<I, C> {
    fn clone(&self) -> Self {
        Self { inner: self.inner.clone(), _alive: self._alive.clone() }
    }
}

/// Held by every `Links`, and by no task: ends everything when the last one is dropped.
struct Alive<I: Identity, C: Connector>(Arc<Inner<I, C>>);

impl<I: Identity, C: Connector> Drop for Alive<I, C> {
    fn drop(&mut self) {
        self.0.stop_all();
    }
}

/// A task of a setup or of a link, from before it is spawned until it has ended. Dropping it
/// locks the state of the links: it is made before a section of that lock, never in one.
struct Task<I: Identity, C: Connector> {
    inner: Arc<Inner<I, C>>,
    id: u64,
    stop: Stop,
}

impl<I: Identity, C: Connector> Task<I, C> {
    /// A task that is not entered yet, and its end of the stop.
    fn new(inner: &Arc<Inner<I, C>>) -> (Self, Stopped) {
        let (stop, stopped) = Stop::new();
        let id = inner.next_id.fetch_add(1, Ordering::Relaxed);
        inner.tally.live.send_modify(|live| *live += 1);
        (Self { inner: inner.clone(), id, stop }, stopped)
    }
}

impl<I: Identity, C: Connector> Drop for Task<I, C> {
    fn drop(&mut self) {
        self.inner.state().tasks.remove(&self.id);
        self.inner.tally.live.send_modify(|live| *live -= 1);
    }
}

impl<I: Identity> Links<I> {
    /// Links over TCP. `budget` is the node's: every `Links` of a node is given a clone of the same
    /// one, and every connection charges it. `StartError::Invalid` for settings or routes that cannot
    /// be used; nothing is spawned then. A route of `Class::Bulk` cannot be used if its
    /// `max_item_bytes` is above its `max_response_bytes` less the 8 bytes of a length, or above the
    /// share that a connection has of `budget`, whether the node sends requests to the route or only
    /// serves it.
    pub fn new<A: Admission<I>, H: Handler<I>>(
        identity: Arc<I>,
        admission: Arc<A>,
        handler: Arc<H>,
        routes: &'static [&'static Route],
        observer: Arc<dyn Observer<I>>,
        budget: Budget,
        config: LinkConfig,
    ) -> Result<Self, StartError> {
        let connector = Tcp::new(&config);
        Self::with_connector(identity, admission, handler, routes, observer, budget, config, connector)
    }

    /// Takes an inbound connection from a shared listener, with its bytes unread. Returns at
    /// once: a connection that the admission or a cap turns away is dropped unread, and any other
    /// is set up in a task of its own. A panic of the admission in this call drops the connection
    /// and is told as a `SetupFailed` with `Panicked`; one of the observer is dropped.
    ///
    /// A node whose listener tells link connections from others by their first bytes hands them
    /// over with an adapter, which is all it needs of this crate there. In snarkOS the adapter
    /// implements the `TlsSink` of `snarkos-node-tcp`, and `NodeIdentity` stands for the node's
    /// identity:
    ///
    /// ```text
    /// struct LinkSink(Links<NodeIdentity>);
    ///
    /// impl TlsSink for LinkSink {
    ///     fn accept(&self, stream: TcpStream, addr: SocketAddr) {
    ///         self.0.accept(stream, addr)
    ///     }
    /// }
    /// ```
    ///
    /// # Panics
    ///
    /// Outside a tokio runtime: nothing of the connection is counted then.
    pub fn accept(&self, stream: TcpStream, addr: SocketAddr) {
        self.take(stream, addr, |stream| self.inner.connector.prepare(stream));
    }

    #[cfg(test)]
    pub(crate) fn connector(&self) -> &Tcp {
        &self.inner.connector
    }
}

impl<I: Identity, C: Connector> Links<I, C> {
    /// Links whose outbound streams `connector` makes: see `new`.
    #[expect(clippy::too_many_arguments)]
    pub(crate) fn with_connector<A: Admission<I>, H: Handler<I>>(
        identity: Arc<I>,
        admission: Arc<A>,
        handler: Arc<H>,
        routes: &'static [&'static Route],
        observer: Arc<dyn Observer<I>>,
        budget: Budget,
        config: LinkConfig,
        connector: C,
    ) -> Result<Self, StartError> {
        config.check()?;
        check_routes(routes)?;
        check_item_limits(routes, budget.share_bytes())?;
        let tls = TlsConfigs::generate().map_err(|error| StartError::Failed(error.to_string()))?;
        let setup = Setup { identity, tls, listener_port: config.listener_port, deadline: config.setup_deadline };
        let connection = config.connection.clone();
        let serve: Serve<I, C> = Arc::new(move |established, peer_ip, link, counts| {
            let (handler, connection) = (handler.clone(), connection.clone());
            Box::pin(async move {
                start_link_server(established, peer_ip, handler, routes, &connection, link, counts).await
            })
        });
        let state = Mutex::new(State { peers: HashMap::new(), tasks: HashMap::new(), serve: Some(serve) });
        let limits = ServingLimits {
            bulk_in_flight: config.connection.bulk_in_flight,
            max_bulk_in_service: config.max_bulk_in_service,
            kept_for_first: config.bulk_kept_for_first,
            max_unread: config.max_unread,
            unread_window: config.unread_window,
        };
        let serving = Arc::new(Serving::new(limits));
        let (tally, next_id) = (Arc::default(), AtomicU64::new(0));
        let inner = Inner { setup, config, budget, observer, admission, connector, tally, serving, next_id, state };
        let inner = Arc::new(inner);
        Ok(Self { inner: inner.clone(), _alive: Arc::new(Alive(inner)) })
    }

    /// Keeps a link to `peer` (its listener address), dialed from `local_ip` if it is given,
    /// until `close`. The node calls this when the peer is ready to accept the link: the first
    /// dial is made at once. Whenever the link is not up and not being set up, it is dialed
    /// again after a wait: `redial_min` after one failure, doubled for each further one up to
    /// `redial_max`, with up to a quarter more at random. A failure is an attempt that did not
    /// come up, or a link that ended less than `redial_max` after it came up. The pace holds from
    /// one `open` to its `close`; across a `close` and another `open` it is the node's.
    ///
    /// This node is the dialer for the peer from then on: an inbound link of the peer is ended
    /// (`Down` with `Closed`), one in setup is dropped (`PeerIsDialed`), and none is taken until
    /// `close`. The admission is asked before every dial; a no ends the dialing as `close` does
    /// and is told once, as `SetupFailed` with `Setup(NotAdmitted)`.
    ///
    /// Nothing happens for a peer that is open with the same arguments, or after `shutdown`; with
    /// other arguments this is `close` and then `open`. A peer stays open until its dialing has
    /// ended, so an `open` that comes while a refusal by the admission is ending the dialing does
    /// nothing. A panic of the connector, the admission or the observer in an attempt is a failure
    /// of the attempt, and is told.
    ///
    /// The scope id of an IPv6 `peer` is dropped, for the dial too: an address that is reached
    /// only with one is not reached.
    ///
    /// # Panics
    ///
    /// Outside a tokio runtime: the peer is not open then.
    pub fn open(&self, peer: SocketAddr, expected: I::Address, local_ip: Option<IpAddr>) {
        let runtime = Handle::current();
        let key = canonical(peer);
        let local_ip = local_ip.map(|ip| ip.to_canonical());
        if let Some((task, stopped, ended)) = self.inner.dialing(key, &expected, local_ip) {
            runtime.spawn(async move { task.dials(key, expected, local_ip, stopped).await });
            // What the peer had is dropped here, without the lock, and after the spawn: the peer
            // is dialed if a drop panics.
            drop(ended);
        }
    }

    /// Ends the link to `peer`, in either role, what is being set up of one, and the dialing
    /// that `open` began: when this returns no link to the peer is up, and none comes up from a
    /// connection whose hello was verified before, or from a dial that had started. It does not
    /// find an inbound connection whose hello is not verified yet: the node stops admitting the
    /// peer before it calls this, and the admission then refuses that connection. The `Up` of a
    /// link that came up just before this was called can be told after this returns; its `Down`
    /// follows. A later `open`, or a later inbound link, is not held up by what this ended.
    pub fn close(&self, peer: SocketAddr) {
        let ended = self.inner.edit(canonical(peer), |links| links.clear(Stopping::Closed));
        // What the peer had is dropped here, without the lock.
        drop(ended);
    }

    /// Ends every setup and every link, for good: a later `open` does nothing and a later inbound
    /// connection is turned away. Returns when every task of a setup or of a link has ended and
    /// every stream is dropped; the observer is not called by a task after that. It does not wait
    /// for the futures of the handler, which are dropped soon after. The `Up` of a link that came
    /// up just before can be told after this began; its `Down` follows.
    pub async fn shutdown(&self) {
        self.inner.stop_all();
        let mut live = self.inner.tally.live.subscribe();
        let _ = live.wait_for(|live| *live == 0).await;
    }

    /// Whether a link to `peer` is up.
    pub fn is_up(&self, peer: SocketAddr) -> bool {
        self.inner.state().peers.get(&canonical(peer)).is_some_and(|links| links.up.is_some())
    }

    /// Sends a request on the link to `peer`. `NoLink` at once unless a link to it is up: a
    /// request never waits for a link. Cancelling is for the exception: each cancelled request
    /// costs both ends bookkeeping for the reset, and a caller that drops hundreds a second loses
    /// the link.
    pub async fn request(
        &self,
        peer: SocketAddr,
        route: &'static Route,
        body: Bytes,
    ) -> Result<Response, RequestError> {
        let requester = {
            let state = self.inner.state();
            let up = state.peers.get(&canonical(peer)).and_then(|links| links.up.as_ref());
            up.map(|up| up.requester.clone()).ok_or(RequestError::NoLink)?
        };
        requester.request(route, body).await
    }

    /// What the link to `peer` has counted: its serving end since the link came up, and the
    /// frames received since its connections started. `None` unless a link to it is up. The
    /// `Down` of the link carries the counts at its end. At a replacement this tells the counts
    /// of the new link shortly before the `Down` of the old one is told, so a sum per peer of the
    /// `Down`s and this can dip for a moment.
    pub fn link_stats(&self, peer: SocketAddr) -> Option<LinkStats> {
        let state = self.inner.state();
        let up = state.peers.get(&canonical(peer)).and_then(|links| links.up.as_ref());
        // Read with the lock held: a count that this tells is in what the `Down` tells.
        up.map(|up| up.counts.stats())
    }

    /// What the serving ends of every link have counted since these links started, the links that
    /// have ended among them, and how many requests to bulk routes are in service now. A count
    /// never goes back.
    pub fn serving(&self) -> ServingCounts {
        self.inner.serving.counts()
    }

    /// The most requests to bulk routes that the serving ends had in service at once since the
    /// last call. They start again at what is in service now: for one caller, at its interval.
    pub fn take_most_in_service(&self) -> MostInService {
        self.inner.serving.take_most_in_service()
    }

    /// What the links hold now.
    pub fn gauges(&self) -> Gauges {
        self.inner.gauges()
    }

    /// The budget every connection of these links charges.
    pub fn budget(&self) -> &Budget {
        &self.inner.budget
    }

    /// Takes an inbound connection from `addr`, as `accept` does.
    #[cfg(test)]
    pub(crate) fn hand_over(&self, stream: <C as Connector>::Stream, addr: SocketAddr) {
        self.take(stream, addr, |_| Ok(()));
    }

    /// Takes an inbound connection from `addr`, unless the admission or a cap turns it away.
    /// `prepare` is called for a connection that is taken, before anything is read from it.
    fn take(
        &self,
        stream: <C as Connector>::Stream,
        addr: SocketAddr,
        prepare: impl FnOnce(&<C as Connector>::Stream) -> io::Result<()>,
    ) {
        // Outside a runtime this panics, before the connection is counted.
        let runtime = Handle::current();
        let inner = &self.inner;
        let ip = addr.ip().to_canonical();
        let taken = match inner.admit(ip) {
            Ok(taken) => taken,
            Err(event) => {
                drop(stream);
                return inner.tell_caught(event);
            }
        };
        if let Err(error) = prepare(&stream) {
            drop((stream, taken));
            let why = SetupFailure::Socket(error.kind());
            return inner.tell_caught(LinkEvent::SetupFailed { ip, listener_addr: None, dialed: false, why });
        }
        let ((place, held), (task, stopped)) = taken;
        let deadline = Instant::now() + inner.config.setup_deadline;
        let stream = Counted { io: stream, _held: held };
        runtime.spawn(async move { task.accepted(stream, ip, deadline, place, stopped).await });
    }

    /// How many inbound connections of `ip` wait for their hello to be verified.
    #[cfg(test)]
    pub(crate) fn setups(&self, ip: IpAddr) -> u32 {
        self.inner.tally.counts().setups.get(&ip).copied().unwrap_or(0)
    }

    /// How many places the peer `key` has for inbound connections with a verified hello.
    #[cfg(test)]
    pub(crate) fn places(&self, key: SocketAddr) -> u32 {
        self.inner.tally.counts().of_peers.get(&key).copied().unwrap_or(0)
    }

    /// How many IPs the rate of attempts keeps a count of.
    #[cfg(test)]
    pub(crate) fn rated_ips(&self) -> usize {
        self.inner.tally.counts().taken.len()
    }

    /// How many connections the links hold.
    #[cfg(test)]
    pub(crate) fn connections(&self) -> u32 {
        self.inner.tally.counts().connections
    }

    /// The gauges of links that hold nothing. `rated_ips`, `unread_peers` and `unread_ips` are as
    /// they are now: each falls at a sweep after a window.
    #[cfg(test)]
    pub(crate) fn at_rest(&self) -> Gauges {
        let budget_bytes = self.inner.budget.total_bytes();
        let Sizes { unread_peers, unread_ips, .. } = self.inner.serving.sizes();
        Gauges { budget_bytes, rated_ips: self.rated_ips(), unread_peers, unread_ips, ..Gauges::default() }
    }
}

/// What the links hold now. When no peer is dialed, every setup and every link has ended and no
/// request to a bulk route is in service, every field but `rated_ips`, `unread_peers`, `unread_ips`
/// and the two of the budget is zero.
///
/// Each is a sum over all peers and names none of them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Gauges {
    /// The peers that are dialed, or that have a link, a setup or an admitted connection:
    /// `links_up` counts only those with a link that is up.
    pub peers: usize,
    /// The peers that this node dials: `open` was called for them, and `close` was not, and the
    /// admission has not refused them.
    pub dialed: usize,
    /// The links that are up.
    pub links_up: usize,
    /// The tasks of setups and links.
    pub tasks: usize,
    /// The connections that the links hold, in setup and in links, dialed and accepted. An
    /// inbound connection is taken only while this is below `LinkConfig::max_connections`.
    pub connections: u32,
    /// The IPs with an inbound connection whose hello is not verified yet.
    pub ips_in_setup: usize,
    /// The peers with a place for an inbound connection whose hello is verified.
    pub peers_in_setup: usize,
    /// The tasks that run, plus the streams they hold: `connections` counts only the streams.
    /// `shutdown` returns when this is zero.
    pub live: usize,
    /// The bytes of the node's budget that are taken: what items are charged for, and what an item
    /// that waits for more already holds. Zero when no reply to a bulk route is being read or is
    /// left unread.
    pub budget_bytes_in_use: u64,
    /// The node's budget.
    pub budget_bytes: u64,
    /// The IPs whose inbound connections the rate of attempts counts. Only IPs that the
    /// admission admits come here, and an IP leaves at the first sweep after its window, so this
    /// is bounded by the IPs that the admission admits in two `attempt_window`s, and it does not
    /// fall while no connection is taken.
    pub rated_ips: usize,
    /// The peers with a serving connection, or with a request to a bulk route in service: one of
    /// an ended link stays in service until every copy of its `Place` is dropped.
    pub peers_with_places: usize,
    /// The IPs with a link that is up, or with a request to a bulk route in service.
    pub ips_with_places: usize,
    /// The peers with a request to a bulk route that counts as not read in the last
    /// `LinkConfig::unread_window`, whether or not they still have a link. A peer leaves at the
    /// first look at it or sweep after its window, so this does not fall while no request comes.
    pub unread_peers: usize,
    /// The IPs with such a request, which leave as the peers do.
    pub unread_ips: usize,
}

/// Asks the node's admission for `setup::accept`, and keeps what the hello said.
struct Gate<I: Identity, C: Connector> {
    inner: Arc<Inner<I, C>>,
    /// The task of the connection.
    id: u64,
    stop: Stop,
    /// The listener address of the peer, once its hello is verified.
    listener_addr: Arc<OnceLock<SocketAddr>>,
    /// The place of the connection.
    place: Place,
    /// Set if the peer was admitted and had as many places as it may.
    over: AtomicBool,
}

impl<I: Identity, C: Connector> Admission<I> for Gate<I, C> {
    // The IP was asked about at the hand-over.
    fn admit_ip(&self, _ip: IpAddr) -> bool {
        true
    }

    fn admit_peer(&self, listener_addr: SocketAddr, address: &I::Address) -> bool {
        let _ = self.listener_addr.set(listener_addr);
        // From here on `close` ends the setup, whatever the admission answers.
        let admitted = self.inner.admitting(listener_addr, self.id, &self.stop)
            && self.inner.admission.admit_peer(listener_addr, address)
            && self.stop.stopping().is_none();
        // The place is the peer's before this node answers the hello.
        let placed = admitted && self.place.to_peer(listener_addr, self.inner.config.max_setups_per_peer);
        self.over.store(admitted && !placed, Ordering::Relaxed);
        placed
    }
}

/// What `Gate::admit_peer` noted of a connection among the links of its peer. Dropping this takes
/// it back, however the task of the connection ends.
struct Noted<'a, I: Identity, C: Connector> {
    inner: &'a Inner<I, C>,
    /// The task of the connection.
    id: u64,
    listener_addr: Arc<OnceLock<SocketAddr>>,
}

impl<I: Identity, C: Connector> Drop for Noted<'_, I, C> {
    fn drop(&mut self) {
        if let Some(listener_addr) = self.listener_addr.get() {
            self.inner.withdraw(*listener_addr, self.id);
        }
    }
}

/// The connection of a link that counts as the one that ended first, with its reason, once either
/// has ended. If both have ended, it is the one that the peer did not close: a peer closes a
/// connection when the other one of its link has ended. Otherwise it is the forward connection.
fn first_ended(forward: Poll<EndReason>, reverse: Poll<EndReason>) -> Option<(Role, EndReason)> {
    match (forward, reverse) {
        (Poll::Ready(EndReason::PeerClosed), Poll::Ready(reason)) if reason != EndReason::PeerClosed => {
            Some((Role::Reverse, reason))
        }
        (Poll::Ready(reason), _) => Some((Role::Forward, reason)),
        (_, Poll::Ready(reason)) => Some((Role::Reverse, reason)),
        (Poll::Pending, Poll::Pending) => None,
    }
}

/// Closes both connections of a link and waits until they have ended.
async fn end(requester: &Requester, server: &Server) {
    requester.close();
    server.close();
    requester.closed().await;
    server.closed().await;
}

impl<I: Identity, C: Connector> Inner<I, C> {
    /// Takes the lock of the state and then that of the tally, one after the other.
    fn gauges(&self) -> Gauges {
        let (peers, dialed, links_up, tasks) = {
            let state = self.state();
            let (mut dialed, mut links_up) = (0, 0);
            for links in state.peers.values() {
                dialed += usize::from(links.dialer.is_some());
                links_up += usize::from(links.up.is_some());
            }
            (state.peers.len(), dialed, links_up, state.tasks.len())
        };
        let (connections, ips_in_setup, peers_in_setup, rated_ips) = {
            let counts = self.tally.counts();
            (counts.connections, counts.setups.len(), counts.of_peers.len(), counts.taken.len())
        };
        let live = *self.tally.live.borrow();
        let budget_bytes = self.budget.total_bytes();
        let budget_bytes_in_use = budget_bytes.saturating_sub(self.budget.available_bytes());
        let Sizes { peers_with_places, ips_with_places, unread_peers, unread_ips } = self.serving.sizes();
        Gauges {
            peers,
            dialed,
            links_up,
            tasks,
            connections,
            ips_in_setup,
            peers_in_setup,
            live,
            budget_bytes_in_use,
            budget_bytes,
            rated_ips,
            peers_with_places,
            ips_with_places,
            unread_peers,
            unread_ips,
        }
    }

    /// No call to the observer or to the admission is made with this held. Nothing whose drop
    /// takes this lock, or that of the tally, is made or dropped with it held, or is a local that
    /// is declared after the guard: what unwinds lets go of the lock first. The lock of the places
    /// (`Serving`) is taken with this held, where a link comes up and where it is marked as ended:
    /// nothing is taken with that one held.
    fn state(&self) -> MutexGuard<'_, State<I, C>> {
        self.state.lock()
    }

    fn tell(&self, event: LinkEvent<I>) {
        self.observer.event(event);
    }

    /// Tells an event outside the task of a setup or of a link: a panic of the observer in this
    /// call is dropped.
    fn tell_caught(&self, event: LinkEvent<I>) {
        let _ = catch_unwind(AssertUnwindSafe(|| self.tell(event)));
    }

    /// Counts an inbound connection of `ip` and enters its task, or says what is told of the
    /// connection instead. A panic of the admission is a failed setup.
    fn admit(self: &Arc<Self>, ip: IpAddr) -> Result<Taken<I, C>, LinkEvent<I>> {
        let turned_away = |why| LinkEvent::TurnedAway { ip, why };
        if self.state().serve.is_none() {
            return Err(turned_away(TurnedAway::ShutDown));
        }
        match catch_unwind(AssertUnwindSafe(|| self.admission.admit_ip(ip))) {
            Ok(true) => {}
            Ok(false) => return Err(turned_away(TurnedAway::NotAdmitted)),
            Err(_) => {
                let why = SetupFailure::Panicked;
                return Err(LinkEvent::SetupFailed { ip, listener_addr: None, dialed: false, why });
            }
        }
        let taken = self.tally.admit(ip, &self.config).map_err(turned_away)?;
        let task = self.enlist().ok_or_else(|| turned_away(TurnedAway::ShutDown))?;
        Ok((taken, task))
    }

    /// Tells the end of an attempt, or of its link: a `SetupFailed` or a `Down`. Nothing is owed
    /// for a panic in this call.
    fn tell_end(&self, course: &mut Course<'_, I, C>, event: LinkEvent<I>) {
        course.owed = Owed::Nothing;
        self.tell(event);
        course.owed = Owed::SetupFailed;
    }

    /// Tells what is owed for a panic in an attempt, or in its link, after taking the link out of
    /// the links of its peer and closing the connection that the node's requests are on. A panic
    /// of the observer in this call is dropped.
    fn panicked(&self, course: &mut Course<'_, I, C>, ip: IpAddr, dialed: bool) {
        if let Some(linked) = &course.linked {
            drop(self.unlink(linked.key, linked.id));
            linked.requester.close();
        }
        let event = match mem::replace(&mut course.owed, Owed::Nothing) {
            Owed::SetupFailed => {
                let listener_addr = course.listener_addr.get().copied();
                LinkEvent::SetupFailed { ip, listener_addr, dialed, why: SetupFailure::Panicked }
            }
            Owed::Down(peer, counts) => {
                let stats = Box::new(counts.stats());
                LinkEvent::Down { peer, dialed, why: LinkEnd::Panicked, stats }
            }
            Owed::Nothing => return,
        };
        self.tell_caught(event);
    }

    /// Changes the links of the peer `key`, if it has any, and forgets the peer if nothing of it
    /// is left. What `change` returns is dropped by the caller, without the lock.
    fn edit<T>(&self, key: SocketAddr, change: impl FnOnce(&mut PeerLinks<I, C>) -> T) -> Option<T> {
        let mut state = self.state();
        let changed = state.peers.get_mut(&key).map(change);
        state.tidy(key);
        changed
    }

    /// Ends every setup and link, and lets none begin or come up.
    fn stop_all(&self) {
        // Dropped without the lock: the handler may be dropped with `serve`, and may call back.
        let (serve, ended): (_, Vec<Up<I>>);
        {
            let mut state = self.state();
            // Lets go of the handler. hyper holds the futures that it is in.
            serve = state.serve.take();
            ended = state.peers.values_mut().filter_map(|links| links.up.take()).collect();
            ended.iter().for_each(Up::end);
            for stop in state.tasks.values() {
                stop.stop(Stopping::Closed);
            }
        }
        drop((serve, ended));
    }

    /// Starts the serving end of a connection of the link whose state `link` tells and whose
    /// counts are `counts`, unless the links are shut down.
    async fn serve(
        &self,
        established: Established<Stream<C>, I>,
        peer_ip: IpAddr,
        link: watch::Receiver<LinkState>,
        counts: Arc<LinkCounts>,
    ) -> Result<Server, SetupFailure> {
        let serve = self.state().serve.clone().ok_or(SetupFailure::Closed)?;
        let start = serve(established, peer_ip, link, counts);
        drop(serve);
        start.await.map_err(SetupFailure::from)
    }

    /// Starts the requesting end of a connection of the link whose counts are `counts`.
    async fn requester(
        &self,
        established: Established<Stream<C>, I>,
        counts: &LinkCounts,
    ) -> Result<Requester, SetupFailure> {
        let frames = counts.frames_requesting.clone();
        let start = start_requester(established, &self.config.connection, &self.budget, frames);
        start.await.map_err(SetupFailure::from)
    }

    /// Makes and enters a task, which is about to be spawned, unless the links are shut down.
    fn enlist(self: &Arc<Self>) -> Option<(Task<I, C>, Stopped)> {
        let (task, stopped) = Task::new(self);
        let entered = self.state().enter(&task);
        entered.then_some((task, stopped))
    }

    /// Makes this node the dialer of the peer `key`, and enters the task that dials, unless the
    /// peer is being dialed with the same arguments or the links are shut down. What the peer had
    /// is ended, and returned, to be dropped without the lock.
    fn dialing(
        self: &Arc<Self>,
        key: SocketAddr,
        expected: &I::Address,
        local_ip: Option<IpAddr>,
    ) -> Option<Dials<I, C>> {
        let same = |dialer: &Dialer<I>| dialer.expected == *expected && dialer.local_ip == local_ip;
        let changes_nothing = |state: &State<I, C>| {
            state.serve.is_none() || state.peers.get(&key).is_some_and(|links| links.dialer.as_ref().is_some_and(same))
        };
        // Nothing is made for a call that changes nothing.
        if changes_nothing(&self.state()) {
            return None;
        }
        // Made before the lock is taken: dropped after it.
        let ((task, stopped), expected) = (Task::new(self), expected.clone());
        let mut state = self.state();
        if changes_nothing(&state) || !state.enter(&task) {
            return None;
        }
        let links = state.peers.entry(key).or_default();
        let ended = links.clear(Stopping::Dialed);
        links.dialer = Some(Dialer { id: task.id, stop: task.stop.clone(), expected, local_ip });
        drop(state);
        Some((task, stopped, ended))
    }

    /// Ends the dialing of the peer `key` by the task `id`, if it is still the one that dials.
    fn retire(&self, key: SocketAddr, id: u64) {
        drop(self.edit(key, |links| links.dialer.take_if(|dialer| dialer.id == id)));
    }

    /// Notes that the hello of the connection of the task `id` is verified, and that it is of
    /// the peer `key`. False if the task is told to end, or if this node dials the peer: the
    /// task is then told to end for that.
    fn admitting(&self, key: SocketAddr, id: u64, stop: &Stop) -> bool {
        let mut state = self.state();
        if state.peers.get(&key).is_some_and(|links| links.dialer.is_some()) {
            stop.stop(Stopping::Dialed);
        }
        let goes_on = stop.stopping().is_none();
        if goes_on {
            state.peers.entry(key).or_default().admitted.push((id, stop.clone()));
        }
        goes_on
    }

    /// Takes back what `admitting` noted.
    fn withdraw(&self, key: SocketAddr, id: u64) {
        self.edit(key, |links| links.admitted.retain(|(admitted, _)| *admitted != id));
    }

    /// Enters a connection with a verified hello among the links of its peer. A connection that
    /// brings a new link id takes the place of an older attempt of the peer: of the same listener
    /// address and the same address.
    fn join(
        &self,
        key: SocketAddr,
        id: u64,
        stop: &Stop,
        address: &I::Address,
        link_id: [u8; 16],
        role: Role,
    ) -> Joined<I, C> {
        let mut state = self.state();
        let links = state.peers.entry(key).or_default();
        links.admitted.retain(|(admitted, _)| *admitted != id);
        // `close` and `open` have told every connection that was admitted to end.
        if let Some(why) = stop.stopping() {
            state.tidy(key);
            return Joined::Refused(why.into());
        }
        if links.up.as_ref().is_some_and(|up| up.link_id == link_id || up.address != *address) {
            return Joined::Refused(SetupFailure::Conflict);
        }
        if let Some(pairing) = links.setup.as_mut().filter(|pairing| pairing.link_id == link_id) {
            return match pairing.waiting.take() {
                Some((waiting, partner)) if waiting != role && pairing.address == *address => Joined::Partner(partner),
                // The one that waits stays.
                waiting => {
                    pairing.waiting = waiting;
                    Joined::Refused(SetupFailure::Conflict)
                }
            };
        }
        if let Some(older) = &links.setup {
            if older.address != *address {
                return Joined::Refused(SetupFailure::Conflict);
            }
            older.stop.stop(Stopping::Unpaired);
        }
        let (partner, waits) = oneshot::channel();
        let waiting = Some((role, partner));
        links.setup = Some(Attempt { id, stop: stop.clone(), address: address.clone(), link_id, waiting });
        Joined::Waits(waits)
    }

    /// Takes the attempt `id` out of the links of the peer `key`, if it is still there.
    fn leave(&self, key: SocketAddr, id: u64) {
        drop(self.edit(key, |links| links.setup.take_if(|attempt| attempt.id == id)));
    }

    /// Makes `up` the link of the peer `key` that is up, if it is still wanted: a link that this
    /// node dialed while the task `up.id` is the one that dials the peer, and one that it
    /// accepted while its attempt is the peer's. Never once the links are shut down. A link that
    /// the peer dialed takes the place of the one that was up, which is ended in the same step.
    /// `told` will say when the events of this link are told; what is returned says so of the
    /// link before, and holds the link whose place was taken, to be dropped without the lock.
    fn commit(&self, key: SocketAddr, up: Up<I>, told: watch::Receiver<bool>) -> Result<Before<I>, SetupFailure> {
        let mut state = self.state();
        let shut_down = state.serve.is_none();
        let is_wanted = |links: &&mut PeerLinks<I, C>| {
            if up.dialed {
                links.dialer.as_ref().is_some_and(|dialer| dialer.id == up.id)
            } else {
                links.setup.as_ref().is_some_and(|attempt| attempt.id == up.id)
            }
        };
        // `close`, another `open`, or a newer attempt, took it out.
        let Some(links) = state.peers.get_mut(&key).filter(is_wanted) else {
            return Err(up.stop.stopping().unwrap_or(Stopping::Closed).into());
        };
        if !up.dialed {
            links.setup = None;
        }
        if shut_down {
            state.tidy(key);
            return Err(SetupFailure::Closed);
        }
        // A dialer has one link at a time, and a link is replaced by one of the same address.
        if links.up.as_ref().is_some_and(|older| up.dialed || older.address != up.address) {
            return Err(SetupFailure::Conflict);
        }
        let replaced = links.up.take().inspect(|older| {
            older.end();
            older.stop.stop(Stopping::Replaced);
        });
        up.start();
        links.up = Some(up);
        Ok(Before { told: links.told.replace(told), replaced })
    }

    /// Takes the link `id` out of the links of the peer `key`, as one that ended for `why`.
    /// If it was taken out before, that is why it ended: a newer link took its place, or it was
    /// closed.
    fn ending(&self, key: SocketAddr, id: u64, stop: &Stop, why: LinkEnd) -> LinkEnd {
        match self.unlink(key, id) {
            Some(_ended) => why,
            None if stop.stopping() == Some(Stopping::Replaced) => LinkEnd::Replaced,
            None => LinkEnd::Closed,
        }
    }

    /// Takes the link `id` out of the links of the peer `key`, if it is still there, and marks
    /// it as ended. It is returned, to be dropped without the lock.
    fn unlink(&self, key: SocketAddr, id: u64) -> Option<Up<I>> {
        self.edit(key, |links| links.up.take_if(|up| up.id == id).inspect(Up::end)).flatten()
    }

    /// Waits for the partner of `first`, then starts HTTP/2 on both connections, all by the
    /// deadline of the one that was handed over first.
    async fn paired(
        &self,
        ip: IpAddr,
        first: Half<I, C>,
        partner: oneshot::Receiver<Half<I, C>>,
        link: watch::Receiver<LinkState>,
        counts: Arc<LinkCounts>,
        stopped: &mut Stopped,
    ) -> Result<(Requester, Server, [Place; 2]), SetupFailure> {
        // No partner comes once the attempt is taken out of the links of the peer.
        let second = race(partner, stopped, first.deadline).await?.map_err(|_| SetupFailure::Unpaired)?;
        let deadline = first.deadline.min(second.deadline);
        // The two keep their places until the link is up.
        let places = [first.place, second.place];
        let (forward, reverse) = match first.established.role {
            Role::Forward => (first.established, second.established),
            Role::Reverse => (second.established, first.established),
        };
        // The dialer sends its requests on the forward connection.
        let requester = self.requester(reverse, &counts);
        let starts = try_both(self.serve(forward, ip, link, counts.clone()), requester);
        let (server, requester) = race(starts, stopped, deadline).await??;
        Ok((requester, server, places))
    }

    /// Dials the forward connection, then the reverse one with the same new link id, then starts
    /// HTTP/2 on both.
    async fn dial_link(
        &self,
        peer: SocketAddr,
        expected: &I::Address,
        local_ip: Option<IpAddr>,
        link: watch::Receiver<LinkState>,
        counts: Arc<LinkCounts>,
    ) -> Result<([u8; 16], Requester, Server), SetupFailure> {
        let mut link_id = [0; 16];
        aws_lc_rs::rand::fill(&mut link_id).map_err(|_| SetupFailure::Random)?;
        let forward = self.dial_one(peer, expected, local_ip, Role::Forward, link_id).await?;
        let mut reverse = self.dial_one(peer, expected, local_ip, Role::Reverse, link_id).await?;
        // The handler is given the address that was dialed, whatever port the hello states.
        reverse.peer_listener_port = peer.port();
        let serve = self.serve(reverse, peer.ip(), link, counts.clone());
        let (requester, server) = try_both(self.requester(forward, &counts), serve).await?;
        Ok((link_id, requester, server))
    }

    /// One attempt of `task` to dial a link to the peer `key`, and the link until it has ended,
    /// if it comes up. The admission is asked first.
    async fn attempt<'a>(
        &'a self,
        task: &Task<I, C>,
        key: SocketAddr,
        expected: &I::Address,
        local_ip: Option<IpAddr>,
        stopped: &mut Stopped,
        course: &mut Course<'a, I, C>,
    ) -> Attempted {
        let (id, stop) = (task.id, &task.stop);
        let failed = |why| setup_failed(key, true, why);
        let admitted = self.admission.admit_peer(key, expected);
        // The admission may have closed the links to the peer: nothing is dialed then.
        if let Some(why) = stop.stopping() {
            self.tell_end(course, failed(why.into()));
            return Attempted::Failed;
        }
        if !admitted {
            return Attempted::Refused;
        }
        let deadline = Instant::now() + self.config.setup_deadline;
        let (serving, link) = watch::channel(LinkState::Pending);
        let counts = Arc::new(LinkCounts::of(self.serving.clone(), key));
        let dial = self.dial_link(key, expected, local_ip, link, counts.clone());
        match race(dial, stopped, deadline).await.flatten() {
            Ok((link_id, requester, server)) => {
                let peer = Peer { address: expected.clone(), listener_addr: key };
                let (stop, address) = (stop.clone(), expected.clone());
                let up = Up { id, stop, address, link_id, dialed: true, requester, serving, counts };
                let lasted = self.run(peer, up, server, stopped, Vec::new(), course).await;
                lasted.map_or(Attempted::Failed, Attempted::Up)
            }
            Err(why) => {
                self.tell_end(course, failed(why));
                Attempted::Failed
            }
        }
    }

    /// Connects and sets up one connection of a link.
    async fn dial_one(
        &self,
        peer: SocketAddr,
        expected: &I::Address,
        local_ip: Option<IpAddr>,
        role: Role,
        link_id: [u8; 16],
    ) -> Result<Established<Stream<C>, I>, SetupFailure> {
        let held = self.tally.hold();
        let stream = match timeout(self.config.connect_timeout, self.connector.connect(peer, local_ip)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => return Err(SetupFailure::Connect(error.kind())),
            Err(_) => return Err(SetupFailure::Connect(io::ErrorKind::TimedOut)),
        };
        let stream = Counted { io: stream, _held: held };
        dial(&self.setup, stream, role, link_id, expected).await.map_err(SetupFailure::of_setup)
    }

    /// Brings the link up, watches it until one of its connections ends or it is told to end, and
    /// then ends both connections. The reason is that of the connection that ended first. The
    /// link leaves the links of its peer when it ends, before its `Down` is told.
    /// Returns how long the link was up, or `None` if it did not come up.
    async fn run<'a>(
        &'a self,
        peer: Peer<I>,
        up: Up<I>,
        server: Server,
        stopped: &mut Stopped,
        places: Vec<Place>,
        course: &mut Course<'a, I, C>,
    ) -> Option<Duration> {
        let (key, id, dialed, requester) = (peer.listener_addr, up.id, up.dialed, up.requester.clone());
        let (stop, counts) = (up.stop.clone(), up.counts.clone());
        let (told, is_told) = watch::channel(false);
        let Before { told: before, replaced } = match self.commit(key, up, is_told) {
            Ok(before) => before,
            Err(why) => {
                end(&requester, &server).await;
                self.tell_end(course, setup_failed(key, dialed, why));
                return None;
            }
        };
        let came_up = Instant::now();
        course.linked = Some(Linked { inner: self, key, id, told, requester: requester.clone() });
        // The events of a peer are told link by link: those of the link before come first. This
        // link is up meanwhile.
        if let Some(mut before) = before {
            let _ = before.wait_for(|told| *told).await;
        }
        // The connections of the link before have ended: the places of this one go back.
        drop(places);
        let up = LinkEvent::Up { peer: peer.clone(), dialed };
        course.owed = Owed::Down(peer.clone(), counts.clone());
        self.tell(up);
        // The link whose place was taken is dropped here: without the lock, and where a panic of
        // its drop is told as the `Down` of this link.
        drop(replaced);

        let why = {
            let mut requester = pin!(requester.closed());
            let mut server = pin!(server.closed());
            let mut stopped = pin!(stopped.wait());
            poll_fn(|cx| {
                let (of_requester, of_server) = (requester.as_mut().poll(cx), server.as_mut().poll(cx));
                // The dialer sends its requests on the forward connection.
                let (forward, reverse) = if dialed { (of_requester, of_server) } else { (of_server, of_requester) };
                match first_ended(forward, reverse) {
                    Some((role, reason)) => Poll::Ready(LinkEnd::Connection { role, reason }),
                    None => stopped.as_mut().poll(cx).map(|_| LinkEnd::Closed),
                }
            })
            .await
        };
        let why = self.ending(key, id, &stop, why);
        // The link has left the links of its peer: `link_stats` told no count that this lacks.
        let stats = Box::new(counts.stats());
        requester.close();
        server.close();
        self.tell_end(course, LinkEvent::Down { peer, dialed, why, stats });
        end(&requester, &server).await;
        course.linked = None;
        Some(came_up.elapsed())
    }
}

/// The place of an inbound connection and what it counts as, and the task that was entered for it.
type Taken<I, C> = ((Place, Held), (Task<I, C>, Stopped));

/// The task that was entered to dial a peer, and what the peer had.
type Dials<I, C> = (Task<I, C>, Stopped, Cleared<I, C>);

/// What a link that comes up is told of the link of its peer before it.
struct Before<I: Identity> {
    /// Says when the events of that link are told and its connections have ended.
    told: Option<watch::Receiver<bool>>,
    /// That link, if this one took its place.
    replaced: Option<Up<I>>,
}

/// What became of an attempt of a dialer.
enum Attempted {
    /// The admission does not admit the peer.
    Refused,
    /// No link came up.
    Failed,
    /// A link came up, and ended after this long.
    Up(Duration),
}

/// What the observer is told if the task of an attempt, or of its link, panics.
enum Owed<I: Identity> {
    /// A failed setup.
    SetupFailed,
    /// The `Down` of the link to this peer, with these counts: its `Up` call has begun, and its
    /// `Down` call has not.
    Down(Peer<I>, Arc<LinkCounts>),
    /// Nothing: the observer is in its call for a `SetupFailed` or for the `Down` of the link.
    Nothing,
}

/// What a task keeps of an attempt and of its link outside the future whose panic it catches, to
/// tell the panic.
struct Course<'a, I: Identity, C: Connector> {
    /// The listener address of the peer, once it is known.
    listener_addr: Arc<OnceLock<SocketAddr>>,
    /// The link, from its commit until its events are told.
    linked: Option<Linked<'a, I, C>>,
    owed: Owed<I>,
}

impl<I: Identity, C: Connector> Course<'_, I, C> {
    /// Of an attempt whose peer has the listener address `listener_addr`, if that is known.
    fn new(listener_addr: Option<SocketAddr>) -> Self {
        let listener_addr = Arc::new(listener_addr.map_or_else(OnceLock::new, OnceLock::from));
        Self { listener_addr, linked: None, owed: Owed::SetupFailed }
    }
}

/// A link attempt among the links of its peer. Dropping this takes it out when its setup fails
/// after the join. It is not there for a panic: from the join to the commit nothing of the node
/// runs but the `clone` of an address.
struct Attempting<'a, I: Identity, C: Connector> {
    inner: &'a Inner<I, C>,
    key: SocketAddr,
    id: u64,
}

impl<I: Identity, C: Connector> Drop for Attempting<'_, I, C> {
    fn drop(&mut self) {
        self.inner.leave(self.key, self.id);
    }
}

/// A link that is up, or was. Dropping this says that its events are told, and takes the link out
/// of the links of its peer if it is still there.
struct Linked<'a, I: Identity, C: Connector> {
    inner: &'a Inner<I, C>,
    key: SocketAddr,
    id: u64,
    told: watch::Sender<bool>,
    /// The connection that the requests of this node are on: closed if the task panics.
    requester: Requester,
}

impl<I: Identity, C: Connector> Drop for Linked<'_, I, C> {
    fn drop(&mut self) {
        self.told.send_replace(true);
        drop(self.inner.unlink(self.key, self.id));
    }
}

/// The dialing of a peer by a task. Dropping this ends it, however the task ends.
struct Dialing<'a, I: Identity, C: Connector> {
    inner: &'a Inner<I, C>,
    key: SocketAddr,
    id: u64,
}

impl<I: Identity, C: Connector> Drop for Dialing<'_, I, C> {
    fn drop(&mut self) {
        self.inner.retire(self.key, self.id);
    }
}

impl<I: Identity, C: Connector> Task<I, C> {
    /// The task of an inbound connection. A panic in it is told, and ends it.
    async fn accepted(&self, stream: Stream<C>, ip: IpAddr, deadline: Instant, place: Place, mut stopped: Stopped) {
        let mut course = Course::new(None);
        if unwound(self.inbound(stream, ip, deadline, place, &mut stopped, &mut course)).await.is_none() {
            self.inner.panicked(&mut course, ip, false);
        }
    }

    /// An inbound connection: its setup, and then either it goes to the partner that waits for
    /// it, or it waits for its partner and this task sets up and watches the link.
    async fn inbound<'a>(
        &'a self,
        stream: Stream<C>,
        ip: IpAddr,
        deadline: Instant,
        place: Place,
        stopped: &mut Stopped,
        course: &mut Course<'a, I, C>,
    ) {
        let (inner, id, stop) = (&self.inner, self.id, &self.stop);
        let listener_addr = course.listener_addr.clone();
        let noted = Noted { inner, id, listener_addr: listener_addr.clone() };
        let gate = Gate { inner: inner.clone(), id, stop: stop.clone(), listener_addr, place, over: false.into() };
        let setup = race(accept(&inner.setup, stream, ip, &gate), stopped, deadline).await;
        let Gate { listener_addr, place, over, .. } = gate;
        let listener_addr = listener_addr.get().copied();
        let failed = |why| LinkEvent::SetupFailed { ip, listener_addr, dialed: false, why };
        // Being told to end counts, whatever became of the setup.
        let setup = match stop.stopping() {
            Some(why) => Err(why.into()),
            None if over.into_inner() => Err(SetupFailure::TooManyFromPeer),
            None => setup.and_then(|setup| setup.map_err(SetupFailure::of_setup)),
        };
        let established = match setup {
            Ok(established) => established,
            Err(why) => {
                drop((place, noted));
                return inner.tell_end(course, failed(why));
            }
        };
        let key = SocketAddr::new(ip, established.peer_listener_port);
        let peer: Peer<I> = Peer { address: established.peer_address.clone(), listener_addr: key };
        let (link_id, role) = (established.link_id, established.role);
        let half = Half { established, deadline, place };
        let partner = match inner.join(key, id, stop, &peer.address, link_id, role) {
            Joined::Waits(partner) => partner,
            Joined::Partner(waiting) => {
                // An attempt that has just ended drops the connection: its task reports the end.
                let _ = waiting.send(half);
                return;
            }
            Joined::Refused(why) => return inner.tell_end(course, failed(why)),
        };
        let attempting = Attempting { inner, key, id };
        let (serving, link) = watch::channel(LinkState::Pending);
        let counts = Arc::new(LinkCounts::of(inner.serving.clone(), key));
        match inner.paired(ip, half, partner, link, counts.clone(), stopped).await {
            Ok((requester, server, places)) => {
                let (stop, address) = (stop.clone(), peer.address.clone());
                let up = Up { id, stop, address, link_id, dialed: false, requester, serving, counts };
                inner.run(peer, up, server, stopped, places.into(), course).await;
            }
            Err(why) => {
                drop(attempting);
                inner.tell_end(course, failed(why));
            }
        }
    }

    /// The task that dials the peer `key` from `open` until `close`: an attempt, the link while
    /// it is up, and a wait, again and again. A panic in an attempt, or while the link is up, is
    /// told, and is a failure of the attempt.
    async fn dials(&self, key: SocketAddr, expected: I::Address, local_ip: Option<IpAddr>, mut stopped: Stopped) {
        let (inner, id) = (&self.inner, self.id);
        let dialing = Dialing { inner, key, id };
        let mut failures = 0u32;
        loop {
            let mut course = Course::new(Some(key));
            let attempted = unwound(inner.attempt(self, key, &expected, local_ip, &mut stopped, &mut course)).await;
            if attempted.is_none() {
                inner.panicked(&mut course, key.ip(), true);
            }
            // The events of the link are told: those of the next one may follow.
            drop(course);
            match attempted {
                Some(Attempted::Refused) => {
                    // The next `open` dials: the dialing has ended before this is told.
                    drop(dialing);
                    let why = SetupFailure::Setup(SetupError::NotAdmitted);
                    return inner.tell(setup_failed(key, true, why));
                }
                Some(Attempted::Up(lasted)) if lasted >= inner.config.redial_max => failures = 1,
                Some(Attempted::Up(_) | Attempted::Failed) | None => failures = failures.saturating_add(1),
            }
            let delay = inner.config.redial_delay(failures, random_byte());
            if !paused(delay, &mut stopped).await {
                return;
            }
        }
    }
}
