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

use crate::locators::BlockLocators;
use snarkos_node_router::Router;
use snarkos_utilities::locks::parking_lot::Mutex;
use snarkvm::prelude::Network;

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{sync::Notify, time::timeout};

/// What the ping logic tracks for a peer it pings.
struct PeerPingState {
    /// The time at which the peer is pinged again at the latest.
    next_ping: Instant,
    /// Whether the peer has yet to answer its last ping with a Pong.
    awaiting_pong: bool,
}

/// Decides which peers to ping, and when.
///
/// A peer enters the schedule with its first ping. From then on it is pinged:
/// - on a new block, if it has answered its last ping with a Pong, and
/// - one ping interval after its last ping, whether or not it has answered.
///
/// A peer that does not answer therefore gets one ping per interval, however often blocks arrive,
/// and a peer that missed a ping, or whose Pong was lost, still gets the next one.
///
/// A peer leaves the schedule when a ping to it fails to send, as it does for a disconnected peer.
struct PingSchedule {
    /// The longest time between two pings to a peer.
    ping_interval: Duration,
    peers: HashMap<SocketAddr, PeerPingState>,
}

impl PingSchedule {
    fn new(ping_interval: Duration) -> Self {
        Self { ping_interval, peers: Default::default() }
    }

    /// Records that a ping was sent to the peer at `now`.
    fn on_ping_sent(&mut self, peer_ip: SocketAddr, now: Instant) {
        self.peers.insert(peer_ip, PeerPingState { next_ping: now + self.ping_interval, awaiting_pong: true });
    }

    /// Records that the peer sent a Pong at `now`. A peer that is not in the schedule enters it.
    fn on_pong_received(&mut self, peer_ip: SocketAddr, now: Instant) {
        let next_ping = now + self.ping_interval;
        self.peers
            .entry(peer_ip)
            .and_modify(|peer| peer.awaiting_pong = false)
            .or_insert(PeerPingState { next_ping, awaiting_pong: false });
    }

    /// Pings the peers that are due a ping at `now`. `new_block` tells whether a block arrived since
    /// the last round. `send_ping` sends a ping to the given peer and returns whether it was sent.
    fn ping_round(&mut self, now: Instant, new_block: bool, mut send_ping: impl FnMut(SocketAddr) -> bool) {
        let due: Vec<SocketAddr> = self
            .peers
            .iter()
            .filter(|(_, peer)| peer.next_ping <= now || (new_block && !peer.awaiting_pong))
            .map(|(peer_ip, _)| *peer_ip)
            .collect();

        for peer_ip in due {
            if send_ping(peer_ip) {
                self.on_ping_sent(peer_ip, now);
            } else {
                self.peers.remove(&peer_ip);
            }
        }
    }

    /// Returns the earliest time at which a peer is due a ping without a new block.
    fn next_time(&self) -> Option<Instant> {
        self.peers.values().map(|peer| peer.next_ping).min()
    }
}

/// Internal state of the ping logic
///
/// TODO (kaimast): maybe keep track of the last ping too, to not trigger spam detection?
struct PingInner<N: Network> {
    /// The peers to ping, and when.
    schedule: PingSchedule,
    /// The most recent block locators.
    /// (or None if this node does not offer block sync)
    block_locators: Option<BlockLocators<N>>,
}

/// Manages sending Ping messages to all connected peers.
pub struct Ping<N: Network> {
    router: Router<N>,
    inner: Arc<Mutex<PingInner<N>>>,
    notify: Arc<Notify>,
}

impl<N: Network> Ping<N> {
    /// The longest time between two pings to a connected peer.
    const MAX_PING_INTERVAL: Duration = Duration::from_secs(20);

    /// Create a new instance of the ping logic.
    /// There should only be one per node.
    ///
    /// # Usage
    /// Initialize this with the most up-to-date block locators and call
    /// update_block_locators, whenever a new block is received/created.
    pub fn new(router: Router<N>, block_locators: BlockLocators<N>) -> Self {
        Self::start(router, Some(block_locators), Self::MAX_PING_INTERVAL)
    }

    /// Same as [`Self::new`] but for nodes that peers cannot sync from
    /// such as provers.
    pub fn new_nosync(router: Router<N>) -> Self {
        Self::start(router, None, Self::MAX_PING_INTERVAL)
    }

    /// Starts the ping task, which pings each peer at least once per `ping_interval`.
    fn start(router: Router<N>, block_locators: Option<BlockLocators<N>>, ping_interval: Duration) -> Self {
        let notify = Arc::new(Notify::default());
        let inner = Arc::new(Mutex::new(PingInner { schedule: PingSchedule::new(ping_interval), block_locators }));

        {
            let inner = inner.clone();
            let router_ = router.clone();
            let notify = notify.clone();

            router.spawn(async move {
                Self::ping_task(&inner, &router_, &notify).await;
            });
        }

        Self { inner, router, notify }
    }

    /// Notify the ping logic that we received a Pong response.
    pub fn on_pong_received(&self, peer_ip: SocketAddr) {
        // The ping task needs no wake-up: a Pong does not make a ping due earlier than the task
        // already waits for.
        self.inner.lock().schedule.on_pong_received(peer_ip, Instant::now());
    }

    /// Notify the ping logic that a new peer connected.
    pub fn on_peer_connected(&self, peer_ip: SocketAddr) {
        let oldest_retained = self.router.oldest_retained_height();
        // Hold the lock from the send until the ping is recorded. The peer's Pong then finds the peer
        // in the schedule, however fast it arrives.
        let mut inner = self.inner.lock();

        // Send the first ping.
        let locators = inner.block_locators.clone();
        if self.router.send_ping(peer_ip, locators, oldest_retained) {
            inner.schedule.on_ping_sent(peer_ip, Instant::now());
        } else {
            warn!("Peer {peer_ip} connected and immediately disconnected?");
        }
    }

    /// Notify the ping logic that new blocks were created or synced.
    pub fn update_block_locators(&self, locators: BlockLocators<N>) {
        self.inner.lock().block_locators = Some(locators);

        // wake up the ping task
        self.notify.notify_one();
    }

    /// Background task that periodically sends out new ping messages.
    async fn ping_task(inner: &Mutex<PingInner<N>>, router: &Router<N>, notify: &Notify) {
        let mut new_block = false;

        loop {
            if router.ledger().is_stopped() {
                break;
            }

            // Do not hold the lock while waiting.
            let sleep_time = {
                let oldest_retained = router.oldest_retained_height();
                let mut inner = inner.lock();
                let PingInner { schedule, block_locators } = &mut *inner;
                let now = Instant::now();

                schedule.ping_round(now, new_block, |peer_ip| {
                    let sent = router.send_ping(peer_ip, block_locators.clone(), oldest_retained);
                    if !sent {
                        trace!("Failed to send ping to peer {peer_ip}. Disconnected.");
                    }
                    sent
                });
                new_block = false;

                // Figure out how long to sleep.
                match schedule.next_time() {
                    Some(time) => time.saturating_duration_since(now),
                    None => schedule.ping_interval,
                }
            };

            // wait to be woke up, either by timer or notify
            if timeout(sleep_time, notify.notified()).await.is_ok() {
                // If the timer is not expired, it means we got woken up by a new block.
                new_block = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::locators::test_helpers::sample_block_locators;
    use snarkos_node_network::PeerPoolHandling;
    use snarkos_node_router::test_helpers::{TestRouter, client};
    use snarkos_node_tcp::{
        P2P,
        protocols::{Handshake, Reading, Writing},
    };
    use snarkvm::prelude::{MainnetV0 as CurrentNetwork, TestRng};

    const INTERVAL: Duration = Duration::from_secs(20);

    fn peer(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    /// Runs a round in which every ping is sent, and returns the pinged peers in order of address.
    fn pinged(schedule: &mut PingSchedule, now: Instant, new_block: bool) -> Vec<SocketAddr> {
        let mut pinged = Vec::new();
        schedule.ping_round(now, new_block, |peer_ip| {
            pinged.push(peer_ip);
            true
        });
        pinged.sort();
        pinged
    }

    #[test]
    fn schedule_pings_silent_peer_once_per_interval_despite_new_blocks() {
        let start = Instant::now();
        let mut schedule = PingSchedule::new(INTERVAL);
        schedule.on_ping_sent(peer(1), start);

        // New blocks do not ping a peer that has not answered.
        for millis in 1..100 {
            assert!(pinged(&mut schedule, start + Duration::from_millis(millis), true).is_empty());
        }
        assert!(pinged(&mut schedule, start + INTERVAL - Duration::from_millis(1), false).is_empty());

        // The interval does, each time it passes.
        assert_eq!(pinged(&mut schedule, start + INTERVAL, false), vec![peer(1)]);
        assert!(pinged(&mut schedule, start + INTERVAL + Duration::from_millis(1), true).is_empty());
        assert_eq!(schedule.next_time(), Some(start + 2 * INTERVAL));
        assert_eq!(pinged(&mut schedule, start + 2 * INTERVAL, true), vec![peer(1)]);
        assert_eq!(pinged(&mut schedule, start + 3 * INTERVAL, false), vec![peer(1)]);
    }

    #[test]
    fn schedule_pings_answering_peer_once_per_pong_on_new_blocks() {
        let start = Instant::now();
        let at = |millis| start + Duration::from_millis(millis);
        let mut schedule = PingSchedule::new(INTERVAL);
        schedule.on_ping_sent(peer(1), start);
        schedule.on_pong_received(peer(1), at(10));

        // Without a new block, the answer alone triggers no ping.
        assert!(pinged(&mut schedule, at(20), false).is_empty());

        // The first new block after the Pong pings the peer. Later blocks wait for the next Pong.
        assert_eq!(pinged(&mut schedule, at(30), true), vec![peer(1)]);
        assert!(pinged(&mut schedule, at(40), true).is_empty());
        assert!(pinged(&mut schedule, at(50), true).is_empty());
        schedule.on_pong_received(peer(1), at(60));
        assert_eq!(pinged(&mut schedule, at(70), true), vec![peer(1)]);
    }

    #[test]
    fn schedule_pings_answering_peer_one_interval_after_its_last_ping() {
        let start = Instant::now();
        let mut schedule = PingSchedule::new(INTERVAL);
        schedule.on_ping_sent(peer(1), start);
        schedule.on_pong_received(peer(1), start + Duration::from_secs(5));

        assert_eq!(schedule.next_time(), Some(start + INTERVAL));
        assert!(pinged(&mut schedule, start + INTERVAL - Duration::from_millis(1), false).is_empty());
        assert_eq!(pinged(&mut schedule, start + INTERVAL, false), vec![peer(1)]);
    }

    #[test]
    fn schedule_drops_peer_when_its_ping_fails_to_send() {
        let start = Instant::now();
        let mut schedule = PingSchedule::new(INTERVAL);
        schedule.on_ping_sent(peer(1), start);
        schedule.on_ping_sent(peer(2), start);

        // The ping to peer 1 fails to send.
        schedule.ping_round(start + INTERVAL, false, |peer_ip| peer_ip != peer(1));

        assert_eq!(schedule.next_time(), Some(start + 2 * INTERVAL));
        assert_eq!(pinged(&mut schedule, start + 2 * INTERVAL, true), vec![peer(2)]);
    }

    #[test]
    fn schedule_adds_unscheduled_peer_on_its_pong() {
        let start = Instant::now();
        let mut schedule = PingSchedule::new(INTERVAL);
        schedule.on_pong_received(peer(1), start);

        assert_eq!(schedule.next_time(), Some(start + INTERVAL));
        assert_eq!(pinged(&mut schedule, start + Duration::from_millis(1), true), vec![peer(1)]);
    }

    #[test]
    fn schedule_pings_all_peers_due_at_the_same_instant() {
        let start = Instant::now();
        let mut schedule = PingSchedule::new(INTERVAL);
        schedule.on_ping_sent(peer(1), start);
        schedule.on_ping_sent(peer(2), start);
        schedule.on_ping_sent(peer(3), start + Duration::from_secs(1));

        assert_eq!(schedule.next_time(), Some(start + INTERVAL));
        assert_eq!(pinged(&mut schedule, start + INTERVAL, false), vec![peer(1), peer(2)]);
        assert_eq!(schedule.next_time(), Some(start + INTERVAL + Duration::from_secs(1)));
    }

    /// How long a test waits for a peer to receive a ping.
    const RECEIVE_TIMEOUT: Duration = Duration::from_secs(30);

    /// A node that runs the ping logic, connected to a peer that counts the pings it receives. The
    /// peer never sends a Pong; a test reports one to the ping logic to stand in for it.
    struct PingedPeer {
        ping: Ping<CurrentNetwork>,
        _node: TestRouter<CurrentNetwork>,
        peer: TestRouter<CurrentNetwork>,
        peer_ip: SocketAddr,
    }

    impl PingedPeer {
        async fn new(ping_interval: Duration) -> Self {
            let mut rng = TestRng::default();
            let node = client(0, 2, &mut rng).await;
            let peer = client(0, 2, &mut rng).await;
            for router in [&node, &peer] {
                router.enable_handshake().await;
                router.enable_reading().await;
                router.enable_writing().await;
                router.tcp().enable_listener().await.unwrap();
            }

            // The peer dials, so that its handshake is complete before the node sends the first ping.
            let peer_ip = peer.local_ip();
            peer.connect(node.local_ip()).expect("the peer refused to dial").await.unwrap().unwrap();
            let connected = async {
                while !node.is_connected(peer_ip) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            timeout(RECEIVE_TIMEOUT, connected).await.expect("the node did not connect to the peer");

            let ping = Ping::start((*node).clone(), None, ping_interval);
            Self { ping, _node: node, peer, peer_ip }
        }

        /// Returns the number of pings the peer has received. The node sends it nothing else.
        fn num_received(&self) -> u64 {
            self.peer.tcp().stats().received().0
        }

        /// Waits until the peer has received at least `count` pings.
        async fn received(&self, count: u64) {
            let received = async {
                while self.num_received() < count {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            if timeout(RECEIVE_TIMEOUT, received).await.is_err() {
                panic!("the peer received {} of {count} pings", self.num_received());
            }
        }

        /// Reports new blocks to the ping logic, spaced so that the ping task wakes for each.
        async fn new_blocks(&self, count: u32) {
            for height in 1..=count {
                self.ping.update_block_locators(sample_block_locators(height));
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    }

    #[tokio::test]
    async fn peer_that_never_pongs_is_pinged_again_each_interval() {
        let test = PingedPeer::new(Duration::from_millis(200)).await;

        test.ping.on_peer_connected(test.peer_ip);
        test.received(1).await;
        test.received(4).await;
    }

    #[tokio::test]
    async fn new_blocks_ping_peer_only_after_its_pong() {
        // With an interval this long, only new blocks cause pings after the first one.
        let test = PingedPeer::new(Duration::from_secs(3600)).await;

        test.ping.on_peer_connected(test.peer_ip);
        test.received(1).await;

        // The peer has not answered, so new blocks do not ping it.
        test.new_blocks(20).await;
        assert_eq!(test.num_received(), 1);

        // Each Pong lets one new block ping the peer. The pings arrive in the order sent, so a ping
        // for any other block would have arrived first and show in the count.
        for expected in 2..=4 {
            test.ping.on_pong_received(test.peer_ip);
            test.new_blocks(20).await;
            test.received(expected).await;
            assert_eq!(test.num_received(), expected);
        }
    }
}
