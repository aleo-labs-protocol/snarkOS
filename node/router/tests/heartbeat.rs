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

mod common;
use common::*;

use snarkos_node_network::PeerPoolHandling;
use snarkos_node_router::{
    Heartbeat,
    Outbound,
    Router,
    Routing,
    messages::{Message, MessageCodec},
};
use snarkos_node_tcp::{
    ConnectionSide,
    P2P,
    protocols::{Handshake, OnConnect, Writing},
};
use snarkvm::prelude::{MainnetV0 as Network, TestRng};

use async_trait::async_trait;
use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpListener, TcpStream},
    time::sleep,
};

#[derive(Clone)]
struct HeartbeatTest {
    router: TestRouter<Network>,
    /// The peer that the node says it syncs with by other means than block messages.
    syncing_with: Option<SocketAddr>,
    /// For how long after a peer connected the node says that it is newly connected.
    new_for: Duration,
}

impl P2P for HeartbeatTest {
    fn tcp(&self) -> &snarkos_node_tcp::Tcp {
        self.router.tcp()
    }
}

#[async_trait]
impl Writing for HeartbeatTest {
    type Codec = MessageCodec<Network>;
    type Message = Message<Network>;

    fn codec(&self, _addr: SocketAddr, _side: ConnectionSide) -> Self::Codec {
        Default::default()
    }
}

impl Outbound<Network> for HeartbeatTest {
    fn router(&self) -> &Router<Network> {
        &self.router
    }

    fn is_block_synced(&self) -> bool {
        true
    }

    fn num_blocks_behind(&self) -> Option<u32> {
        None
    }

    fn get_sync_speed(&self) -> f64 {
        0.0
    }
}

impl Heartbeat<Network> for HeartbeatTest {
    // This number does not actually affect any of the test, because
    // we only test get_removable_peers so far.
    const MAXIMUM_NUMBER_OF_PEERS: usize = 2;

    fn is_syncing_with(&self, peer_ip: SocketAddr, is_block_synced: bool) -> bool {
        // The node is asked with its own sync state.
        assert_eq!(is_block_synced, self.is_block_synced());
        self.syncing_with == Some(peer_ip)
    }

    fn is_newly_connected(&self, connected_at: Instant) -> bool {
        connected_at.elapsed() < self.new_for
    }
}

/// Initiate connection to peer and wait until it is fully established
async fn connect_to(router: &TestRouter<Network>, other: &TestRouter<Network>) {
    let success = router.connect(other.local_ip()).unwrap().await.unwrap().is_ok();
    assert!(success, "Connection failed");

    while !router.is_connected(other.local_ip()) {
        sleep(Duration::from_millis(10)).await;
    }
    while !other.is_connected(router.local_ip()) {
        sleep(Duration::from_millis(10)).await;
    }
}

/// Checks that clients are ordered before nodes and that ordering is based on when a peer was last seen.
#[tokio::test]
async fn peer_priority_ordering() {
    let mut rng = TestRng::default();

    let router = client(0, 10, &mut rng).await;
    router.enable_listener().await;
    router.enable_handshake().await;
    router.enable_on_connect().await;

    let validator_peer1 = validator(0, 5, &[router.local_ip()], false, &mut rng).await;
    validator_peer1.enable_listener().await;
    validator_peer1.enable_handshake().await;

    let validator_peer2 = validator(0, 5, &[router.local_ip()], false, &mut rng).await;
    validator_peer2.enable_listener().await;
    validator_peer2.enable_handshake().await;

    let client_peer = client(0, 5, &mut rng).await;
    client_peer.enable_listener().await;
    client_peer.enable_handshake().await;

    connect_to(&router, &validator_peer1).await;
    connect_to(&router, &client_peer).await;
    connect_to(&router, &validator_peer2).await;

    // Update last seen to affect priority.
    router.update_last_seen_for_connected_peer(validator_peer1.local_ip());
    tokio::time::sleep(Duration::from_millis(500)).await;
    router.update_last_seen_for_connected_peer(validator_peer2.local_ip());

    let heartbeat = HeartbeatTest { router, syncing_with: None, new_for: Duration::ZERO };

    let removable_peers = heartbeat.get_removable_peers();

    // Ensure connections were established.
    assert_eq!(heartbeat.router().get_connected_peers().len(), 3);

    // There are no trusted or bootstrap peers, so everything should be removable.
    assert_eq!(removable_peers.len(), 3);

    let mut removable_peers = removable_peers.into_iter();

    // Client should be lowest priority.
    assert_eq!(removable_peers.next().unwrap().listener_addr, client_peer.local_ip());

    // Validator 1 has lower priority now because it was seen last.
    assert_eq!(removable_peers.next().unwrap().listener_addr, validator_peer1.local_ip());

    // Validator 2 has highest priority.
    assert_eq!(removable_peers.next().unwrap().listener_addr, validator_peer2.local_ip());

    // Update last seen again to check that priorities get updated correctly.
    heartbeat.router.update_last_seen_for_connected_peer(validator_peer1.local_ip());

    // Validator 1 must have higher priority now.
    let mut removable_peers = heartbeat.get_removable_peers().into_iter();
    assert_eq!(removable_peers.next().unwrap().listener_addr, client_peer.local_ip());
    assert_eq!(removable_peers.next().unwrap().listener_addr, validator_peer2.local_ip());
    assert_eq!(removable_peers.next().unwrap().listener_addr, validator_peer1.local_ip());
}

/// Checks that trusted peers are never marked as removable.
#[tokio::test]
async fn peer_priority_trusted_peers() {
    let mut rng = TestRng::default();

    let validator_peer = validator(0, 5, &[], false, &mut rng).await;
    validator_peer.enable_listener().await;
    validator_peer.enable_handshake().await;

    let client_peer = client(0, 5, &mut rng).await;
    client_peer.enable_listener().await;
    client_peer.enable_handshake().await;

    let validator_peer_2 = validator(0, 5, &[validator_peer.local_ip(), client_peer.local_ip()], false, &mut rng).await;
    validator_peer_2.enable_listener().await;
    validator_peer_2.enable_handshake().await;
    validator_peer_2.enable_on_connect().await;

    connect_to(&client_peer, &validator_peer_2).await;
    connect_to(&validator_peer, &validator_peer_2).await;

    let heartbeat = HeartbeatTest { router: validator_peer_2, syncing_with: None, new_for: Duration::ZERO };

    let removable_peers = heartbeat.get_removable_peers();

    // Ensure connections were established.
    assert_eq!(heartbeat.router().get_connected_peers().len(), 2);
    // All peers are trusted and cannot be removed.
    assert_eq!(removable_peers.len(), 0);
}

/// Checks that a peer that the node says it syncs with is not marked as removable.
#[tokio::test]
async fn peer_priority_syncing_peers() {
    let mut rng = TestRng::default();

    let router = client(0, 10, &mut rng).await;
    router.enable_listener().await;
    router.enable_handshake().await;
    router.enable_on_connect().await;

    let client_peer1 = client(0, 5, &mut rng).await;
    client_peer1.enable_listener().await;
    client_peer1.enable_handshake().await;

    let client_peer2 = client(0, 5, &mut rng).await;
    client_peer2.enable_listener().await;
    client_peer2.enable_handshake().await;

    connect_to(&router, &client_peer1).await;
    connect_to(&router, &client_peer2).await;

    let mut heartbeat = HeartbeatTest { router, syncing_with: None, new_for: Duration::ZERO };
    let removable = |heartbeat: &HeartbeatTest| -> Vec<_> {
        let mut peers: Vec<_> = heartbeat.get_removable_peers().iter().map(|peer| peer.listener_addr).collect();
        peers.sort();
        peers
    };

    // The node syncs with no peer, so both are removable.
    let mut both = vec![client_peer1.local_ip(), client_peer2.local_ip()];
    both.sort();
    assert_eq!(removable(&heartbeat), both);

    // The peer that the node syncs with is not removable; the other one still is.
    heartbeat.syncing_with = Some(client_peer1.local_ip());
    assert_eq!(removable(&heartbeat), [client_peer2.local_ip()]);
}

/// Forwards the connections of a new loopback port to `to`, as a port mapping does. Returns the
/// address of that port.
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

/// Checks that the node is asked whether it syncs with a peer at the address that the peer pool
/// holds the peer at: for a peer that the node dialed, the address it dialed, also when the peer
/// states another port.
#[tokio::test]
async fn peer_priority_syncing_peer_dialed_at_another_port_than_it_states() {
    let mut rng = TestRng::default();

    let router = client(0, 10, &mut rng).await;
    router.enable_listener().await;
    router.enable_handshake().await;
    router.enable_on_connect().await;

    let client_peer = client(0, 5, &mut rng).await;
    client_peer.enable_listener().await;
    client_peer.enable_handshake().await;

    let dialed = forward_to(client_peer.local_ip()).await;
    assert!(router.connect(dialed).unwrap().await.unwrap().is_ok(), "Connection failed");
    while !(router.is_connected(dialed) && client_peer.is_connected(router.local_ip())) {
        sleep(Duration::from_millis(10)).await;
    }
    let stated = router.get_connected_peer(dialed).unwrap().listener_addr;
    assert_eq!(stated, client_peer.local_ip());
    assert_ne!(stated, dialed);

    let mut heartbeat = HeartbeatTest { router, syncing_with: None, new_for: Duration::ZERO };
    let removable = |heartbeat: &HeartbeatTest| -> Vec<_> {
        heartbeat.get_removable_peers().iter().map(|peer| peer.listener_addr).collect()
    };

    // The node syncs with no peer, so the peer is removable.
    assert_eq!(removable(&heartbeat), [stated]);

    // The node syncs with the peer at the address it dialed: the peer is not removable.
    heartbeat.syncing_with = Some(dialed);
    assert_eq!(removable(&heartbeat), []);
}

/// Checks that a peer that the node says is newly connected is not marked as removable: the node
/// is asked with the time at which each peer connected.
#[tokio::test]
async fn peer_priority_newly_connected_peers() {
    const HOUR: Duration = Duration::from_secs(60 * 60);
    let mut rng = TestRng::default();

    let router = client(0, 10, &mut rng).await;
    router.enable_listener().await;
    router.enable_handshake().await;
    router.enable_on_connect().await;

    let client_peer1 = client(0, 5, &mut rng).await;
    client_peer1.enable_listener().await;
    client_peer1.enable_handshake().await;

    let client_peer2 = client(0, 5, &mut rng).await;
    client_peer2.enable_listener().await;
    client_peer2.enable_handshake().await;

    connect_to(&router, &client_peer1).await;
    connect_to(&router, &client_peer2).await;

    let mut heartbeat = HeartbeatTest { router, syncing_with: None, new_for: Duration::ZERO };
    let removable = |heartbeat: &HeartbeatTest| -> Vec<_> {
        let mut peers: Vec<_> = heartbeat.get_removable_peers().iter().map(|peer| peer.listener_addr).collect();
        peers.sort();
        peers
    };

    // No peer is newly connected to this node, so both are removable.
    let mut both = vec![client_peer1.local_ip(), client_peer2.local_ip()];
    both.sort();
    assert_eq!(removable(&heartbeat), both);

    // Both connected within the hour: neither is removable.
    heartbeat.new_for = HOUR;
    assert_eq!(removable(&heartbeat), []);

    // The peer that connected over an hour ago is removable; the other one still is not.
    assert!(heartbeat.router.update_connected_peer(&client_peer1.local_ip(), |peer| peer.first_seen -= 2 * HOUR));
    assert_eq!(removable(&heartbeat), [client_peer1.local_ip()]);
}
