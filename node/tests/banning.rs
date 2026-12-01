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
#![recursion_limit = "256"]

#[allow(dead_code)]
mod common;
use common::{
    locators,
    node,
    test_peer::{TestPeer, connect_peer},
};

use snarkos_node_network::{NodeType, PeerPoolHandling};
use snarkos_node_router::{
    Inbound,
    Outbound,
    messages::{Message, Ping},
};
use snarkos_node_tcp::P2P;

use deadline::deadline;
use pea2pea::protocols::Writing;
use std::time::Duration;

/// The tip the peer advertises.
const TIP: u32 = 12;

/// Tests that a client that bans a connected peer keeps no peer pool, resolver, or block sync entry
/// for it.
#[tokio::test]
async fn client_ban_removes_peer() {
    let node = node::client().await;
    let peer = TestPeer::client().await;
    let node_addr = connect_peer(node.router(), &peer).await;
    let peer_ip = peer.listening_addr().await;
    let connected_addr = node.tcp().connected_addrs()[0];

    let ping = Ping::new(NodeType::Client, Some(locators(TIP)), Some(0));
    peer.unicast(node_addr, Message::Ping(ping)).unwrap();
    let node_clone = node.clone();
    deadline!(Duration::from_secs(5), move || node_clone.num_blocks_behind() == Some(TIP));

    node.router().ip_ban_peer(peer_ip, None);
    let node_clone = node.clone();
    deadline!(Duration::from_secs(5), move || node_clone.tcp().num_connected() == 0);

    assert!(node.router().is_ip_banned(peer_ip.ip()));
    assert!(node.router().get_peers().iter().all(|peer| peer.listener_addr() != peer_ip));
    assert_eq!(node.router().resolve_to_listener(connected_addr), None);
    assert_eq!(node.num_blocks_behind(), None);
}

/// Tests that a client does not keep the block locators of a `Ping` it handles after it banned
/// the peer, before the connection closes.
#[tokio::test]
async fn client_ignores_locators_after_ban() {
    let node = node::client().await;
    let peer = TestPeer::client().await;
    connect_peer(node.router(), &peer).await;
    let peer_ip = peer.listening_addr().await;

    // The disconnect that the ban starts cannot run before this task yields.
    node.router().ip_ban_peer(peer_ip, None);
    assert!(node.router().is_ip_banned(peer_ip.ip()));
    assert!(node.ping(peer_ip, Ping::new(NodeType::Client, Some(locators(TIP)), Some(0))));
    assert_eq!(node.num_blocks_behind(), None);
}

/// Tests that a client does not keep the block locators of a `Ping` it handles after the peer's
/// disconnect removed the peer from block sync.
#[tokio::test]
async fn client_ignores_locators_after_disconnect() {
    let node = node::client().await;
    let peer = TestPeer::client().await;
    connect_peer(node.router(), &peer).await;
    let peer_ip = peer.listening_addr().await;

    assert!(node.router().disconnect(peer_ip).await.unwrap());
    assert_eq!(node.router().number_of_connected_peers(), 0);
    assert!(node.ping(peer_ip, Ping::new(NodeType::Client, Some(locators(TIP)), Some(0))));
    assert_eq!(node.num_blocks_behind(), None);
}
