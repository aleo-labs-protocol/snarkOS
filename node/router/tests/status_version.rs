// Copyright (c) 2019-2027 Provable Inc.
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

use snarkos_node_network::{ConnectionMode, NodeType, Peer, PeerPoolHandling};
use snarkos_node_router::messages::Message;
use snarkos_node_tcp::{P2P, protocols::Handshake};
use snarkvm::{prelude::MainnetV0 as CurrentNetwork, utilities::TestRng};

use core::time::Duration;
use deadline::deadline;
use std::net::SocketAddr;

/// Tests that only peers connected at `STATUS_MESSAGE_VERSION` or above receive status replies
/// and `Ping` floors.
#[tokio::test]
async fn status_replies_need_the_status_message_version() {
    let rng = &mut TestRng::default();
    let router = client(0, 10, rng).await;
    let status_version = Message::<CurrentNetwork>::STATUS_MESSAGE_VERSION;

    let connect = |port: u16, version: u32| {
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let mut peer = Peer::new_connecting(addr, false);
        peer.upgrade_to_connected(
            addr,
            port,
            router.address(),
            NodeType::Client,
            version,
            None,
            ConnectionMode::Router,
            false,
        );
        router.peer_pool().write().insert(addr, peer);
        addr
    };
    let old_peer = connect(4001, status_version - 1);
    let new_peer = connect(4002, status_version);

    assert!(!router.supports_status_replies(old_peer));
    assert!(router.supports_status_replies(new_peer));
    assert!(!router.supports_status_replies(SocketAddr::from(([127, 0, 0, 1], 4003))));
}

/// Tests that a router sends the message version it was given in its handshake, as the dialer and
/// as the acceptor of a connection: not the latest version of the build.
#[tokio::test]
async fn a_router_sends_the_message_version_it_was_given() {
    let rng = &mut TestRng::default();
    let build = Message::<CurrentNetwork>::latest_message_version();
    let (dialer_version, acceptor_version) = (build + 1, build + 2);
    let dialer = router_at_version(dialer_version, NodeType::Client, 0, 2, &[], false, true, rng).await;
    let acceptor = router_at_version(acceptor_version, NodeType::Client, 0, 2, &[], false, true, rng).await;
    assert_eq!((dialer.message_version(), acceptor.message_version()), (dialer_version, acceptor_version));
    for router in [&dialer, &acceptor] {
        router.enable_handshake().await;
        router.tcp().enable_listener().await.unwrap();
    }
    let (dialer_addr, acceptor_addr) = (dialer.local_ip(), acceptor.local_ip());

    dialer.connect(acceptor_addr).unwrap().await.unwrap().unwrap();
    let (dialer_, acceptor_) = (dialer.clone(), acceptor.clone());
    deadline!(Duration::from_secs(5), move || dialer_.is_connected(acceptor_addr)
        && acceptor_.is_connected(dialer_addr));

    assert_eq!(acceptor.get_connected_peer(dialer_addr).unwrap().version, dialer_version);
    assert_eq!(dialer.get_connected_peer(acceptor_addr).unwrap().version, acceptor_version);
}

/// Tests that a router takes a peer for one that accepts links from the message version of its
/// handshake: at `LINK_MESSAGE_VERSION` and above, and not below.
#[tokio::test]
async fn a_peer_at_the_link_version_accepts_links_and_one_below_does_not() {
    let rng = &mut TestRng::default();
    let link_version = Message::<CurrentNetwork>::LINK_MESSAGE_VERSION;
    let node = client(0, 4, rng).await;
    node.enable_handshake().await;
    node.tcp().enable_listener().await.unwrap();

    for (version, accepts_links) in [(link_version - 1, false), (link_version, true), (link_version + 1, true)] {
        let peer = router_at_version(version, NodeType::Client, 0, 2, &[], false, true, rng).await;
        peer.enable_handshake().await;
        peer.tcp().enable_listener().await.unwrap();
        let (node_addr, peer_addr) = (node.local_ip(), peer.local_ip());
        peer.connect(node_addr).unwrap().await.unwrap().unwrap();
        let (node_, peer_) = (node.clone(), peer.clone());
        deadline!(Duration::from_secs(5), move || node_.is_connected(peer_addr) && peer_.is_connected(node_addr));

        let held = node.get_connected_peer(peer_addr).unwrap();
        assert_eq!((held.version, held.accepts_links), (version, accepts_links));
        // The node is of a test build, whose version is below the link version.
        assert!(!peer.get_connected_peer(node_addr).unwrap().accepts_links);
    }
}
