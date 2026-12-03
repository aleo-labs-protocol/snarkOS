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

#[allow(dead_code)]
mod common;
use common::{
    locators,
    node::*,
    test_peer::{TestPeer, connect_peer},
};

use snarkos_node_network::{NodeType, PeerPoolHandling};
use snarkos_node_router::{Inbound, Outbound, messages::Ping};
use snarkos_node_tcp::P2P;

use deadline::deadline;
use std::time::Duration;

/// The tip that the peer advertises.
const TIP: u32 = 12;

/// Tests that a client removes a peer it bans from block sync, including the block locators of a
/// `Ping` it handles after the ban, before the connection closes.
// On a current-thread runtime, the disconnect task that the ban spawns does not run before the
// test yields.
#[tokio::test(flavor = "current_thread")]
async fn client_ban_removes_peer_from_block_sync() {
    let node = client().await;
    let peer = TestPeer::client().await;
    connect_peer(node.router(), &peer).await;
    let peer_ip = peer.listening_addr().await;

    node.router().ip_ban_peer(peer_ip, None);
    assert!(node.router().is_ip_banned(peer_ip.ip()));
    assert!(node.ping(peer_ip, Ping::new(NodeType::Client, Some(locators(TIP)), Some(0))));
    assert_eq!(node.num_blocks_behind(), Some(TIP));

    let node_clone = node.clone();
    deadline!(Duration::from_secs(5), move || node_clone.tcp().num_connected() == 0);
    assert_eq!(node.num_blocks_behind(), None);
}
