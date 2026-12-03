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
use snarkos_node_tcp::{
    P2P,
    protocols::{Disconnect, Handshake},
};
use snarkvm::prelude::TestRng;

use deadline::deadline;
use std::time::Duration;

/// Connects two clients, has `node0` ban `node1`, and checks that `node0` keeps no trace of
/// the connection.
async fn ban_connected_peer(node0_initiates: bool) {
    let mut rng = TestRng::default();

    // Create 2 client routers.
    let node0 = non_dev_client(0, 1, &mut rng).await;
    let node1 = non_dev_client(0, 1, &mut rng).await;

    // Start listening on both sides.
    node0.tcp().enable_listener().await.unwrap();
    node1.tcp().enable_listener().await.unwrap();
    // Enable handshake protocol in order to populate the peer pool.
    node0.enable_handshake().await;
    node1.enable_handshake().await;
    // Enable the disconnect protocol, whose callback removes the banned peer from the peer pool
    // and the resolver.
    node0.enable_disconnect().await;
    node1.enable_disconnect().await;

    if node0_initiates {
        let _ = node0.connect(node1.local_ip()).unwrap().await;
    } else {
        let _ = node1.connect(node0.local_ip()).unwrap().await;
    }

    // Ensure that everyone is fully connected. A handshake marks the peer connected before the TCP
    // stack holds the connection, so wait for both.
    let (node0_, node1_) = (node0.clone(), node1.clone());
    deadline!(Duration::from_secs(5), move || node0_.number_of_connected_peers() == 1
        && node1_.number_of_connected_peers() == 1
        && node0_.tcp().num_connected() == 1
        && node1_.tcp().num_connected() == 1);
    let node1_addr = node1.local_ip();
    let node1_connected_addr = node0.tcp().connected_addrs()[0];
    assert_eq!(node0.resolve_to_listener(node1_connected_addr), Some(node1_addr));
    assert!(node0.is_connected_address(node1.address()));

    // Make node0 ban node1, and wait for the associated disconnect.
    node0.ip_ban_peer(node1_addr, None);
    let node0_ = node0.clone();
    deadline!(Duration::from_secs(5), move || node0_.tcp().num_connected() == 0);

    // Ensure that node0 is fully disconnected from node1; node1 may not be aware
    // of it yet, so don't check it.
    assert!(node0.is_ip_banned(node1_addr.ip()));
    assert_eq!(node0.number_of_peers(), 0);
    assert_eq!(node0.resolve_to_listener(node1_connected_addr), None);
    assert!(!node0.is_connected_address(node1.address()));

    // Once the ban expires, node0 can connect to node1 again. node1 does not read from the
    // connection, so it does not notice the disconnect on its own.
    assert!(node0.connect(node1_addr).is_err());
    let _ = node1.disconnect(node0.local_ip()).await;
    node0.tcp().banned_peers().remove_old_bans(0);
    node0.connect(node1_addr).unwrap().await.unwrap().unwrap();
    let node0_ = node0.clone();
    deadline!(Duration::from_secs(5), move || node0_.is_connected(node1_addr));
}

#[tokio::test]
async fn ban_connection_responder() {
    ban_connected_peer(true).await;
}

#[tokio::test]
async fn ban_connection_initiator() {
    ban_connected_peer(false).await;
}
