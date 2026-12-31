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

use snarkos_node_network::{Peer, PeerPoolHandling};
use snarkos_node_router::messages::{ChallengeResponse, DisconnectReason, Message, MessageCodec};
use snarkos_node_tcp::{
    ConnectError,
    P2P,
    protocols::{Disconnect, Handshake, OnConnect},
};
use snarkvm::{
    ledger::narwhal::Data,
    prelude::{MainnetV0 as CurrentNetwork, TestRng},
};

use core::time::Duration;
use deadline::deadline;
use futures_util::{SinkExt, TryStreamExt};
use std::time::Instant;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy, copy_bidirectional},
    net::{TcpListener, TcpStream},
};
use tokio_util::codec::Framed;

#[tokio::test]
async fn test_connect_without_handshake() {
    let mut rng = TestRng::default();

    // Create 2 routers.
    let node0 = validator(0, 2, &[], true, &mut rng).await;
    let node1 = client(0, 2, &mut rng).await;
    assert_eq!(node0.number_of_connected_peers(), 0);
    assert_eq!(node1.number_of_connected_peers(), 0);

    // Start listening.
    node0.tcp().enable_listener().await.unwrap();
    node1.tcp().enable_listener().await.unwrap();

    {
        // Connect node0 to node1.
        let _ = node0.connect(node1.local_ip());
        // Sleep briefly.
        tokio::time::sleep(Duration::from_millis(100)).await;

        print_tcp!(node0);
        print_tcp!(node1);

        assert_eq!(node0.tcp().num_connected(), 1);
        assert_eq!(node0.tcp().num_connecting(), 0);
        assert_eq!(node1.tcp().num_connected(), 1);
        assert_eq!(node1.tcp().num_connecting(), 0);
    }
    {
        // Connect node0 from node1 again.
        let _ = node0.connect(node1.local_ip());
        // Sleep briefly.
        tokio::time::sleep(Duration::from_millis(100)).await;

        print_tcp!(node0);
        print_tcp!(node1);

        assert_eq!(node0.tcp().num_connected(), 1);
        assert_eq!(node0.tcp().num_connecting(), 0);
        assert_eq!(node1.tcp().num_connected(), 1);
        assert_eq!(node1.tcp().num_connecting(), 0);
    }
    {
        // Connect node1 from node0.
        let _ = node1.connect(node0.local_ip());
        // Sleep briefly.
        tokio::time::sleep(Duration::from_millis(100)).await;

        print_tcp!(node0);
        print_tcp!(node1);

        assert_eq!(node0.tcp().num_connected(), 2); // node0 has no way of deduping the connection.
        assert_eq!(node0.tcp().num_connecting(), 0);
        assert_eq!(node1.tcp().num_connected(), 2); // node1 has no way of deduping the connection.
        assert_eq!(node1.tcp().num_connecting(), 0);
    }
}

#[tokio::test]
async fn test_connect_with_handshake() {
    let mut rng = TestRng::default();

    // Create 2 routers.
    let node0 = validator(0, 2, &[], true, &mut rng).await;
    let node1 = client(0, 2, &mut rng).await;
    assert_eq!(node0.number_of_connected_peers(), 0);
    assert_eq!(node1.number_of_connected_peers(), 0);

    // Enable handshake protocol.
    node0.enable_handshake().await;
    node1.enable_handshake().await;

    // Enable on_connect protocol.
    node0.enable_on_connect().await;
    node1.enable_on_connect().await;

    // Start listening.
    node0.tcp().enable_listener().await.unwrap();
    node1.tcp().enable_listener().await.unwrap();

    {
        // Connect node0 to node1.
        let _ = node0.connect(node1.local_ip());
        // Await for node1 to be connected.
        let node0_ip = node0.local_ip();
        let node1_ = node1.clone();
        deadline!(Duration::from_secs(5), move || { node1_.is_connected(node0_ip) });

        print_tcp!(node0);
        print_tcp!(node1);

        // Check the TCP level.
        assert_eq!(node0.tcp().num_connected(), 1);
        assert_eq!(node0.tcp().num_connecting(), 0);
        assert_eq!(node1.tcp().num_connected(), 1);
        assert_eq!(node1.tcp().num_connecting(), 0);

        // Check the router level.
        assert_eq!(node0.number_of_connected_peers(), 1);
        assert_eq!(node1.number_of_connected_peers(), 1);
    }
    {
        // Connect node0 to node1 again.
        let _ = node0.connect(node1.local_ip());
        // Await for node1 to be connected.
        let node0_ip = node0.local_ip();
        let node1_ = node1.clone();
        deadline!(Duration::from_secs(5), move || { node1_.is_connected(node0_ip) });

        print_tcp!(node0);
        print_tcp!(node1);

        // Check the TCP level.
        assert_eq!(node0.tcp().num_connected(), 1);
        assert_eq!(node0.tcp().num_connecting(), 0);
        assert_eq!(node1.tcp().num_connected(), 1);
        assert_eq!(node1.tcp().num_connecting(), 0);

        // Check the router level.
        assert_eq!(node0.number_of_connected_peers(), 1);
        assert_eq!(node1.number_of_connected_peers(), 1);
    }
    {
        // Connect node1 to node0.
        let _ = node1.connect(node0.local_ip());
        // Await for node0 to be connected.
        let node1_ip = node1.local_ip();
        let node0_ = node0.clone();
        deadline!(Duration::from_secs(5), move || { node0_.is_connected(node1_ip) });

        print_tcp!(node0);
        print_tcp!(node1);

        // Check the TCP level.
        assert_eq!(node0.tcp().num_connected(), 1);
        assert_eq!(node0.tcp().num_connecting(), 0);
        assert_eq!(node1.tcp().num_connected(), 1);
        assert_eq!(node1.tcp().num_connecting(), 0);

        // Check the router level.
        assert_eq!(node0.number_of_connected_peers(), 1);
        assert_eq!(node1.number_of_connected_peers(), 1);
    }
}

#[tokio::test]
async fn test_validator_connection() {
    let mut rng = TestRng::default();

    // Create first router and start listening.
    let node0 = validator(0, 2, &[], false, &mut rng).await;
    assert_eq!(node0.number_of_connected_peers(), 0);
    node0.enable_handshake().await;
    node0.enable_on_connect().await;
    node0.enable_disconnect().await;
    node0.tcp().enable_listener().await.unwrap();

    // Get the local IP address from the first router.
    let addr0 = node0.local_ip();

    // Create second router, trusting the first router, and start listening.
    let node1 = validator(0, 2, &[addr0], false, &mut rng).await;
    assert_eq!(node1.number_of_connected_peers(), 0);
    node1.enable_handshake().await;
    node1.enable_on_connect().await;
    node1.enable_disconnect().await;
    node1.tcp().enable_listener().await.unwrap();

    {
        // Connect node0 to node1.
        let _ = node0.connect(node1.local_ip());
        // Await for node1 to be connected.
        let node0_ip = node0.local_ip();
        let node1_ = node1.clone();
        deadline!(Duration::from_secs(5), move || { node1_.is_connected(node0_ip) });

        print_tcp!(node0);
        print_tcp!(node1);

        // Check the TCP level - connection was accepted.
        assert_eq!(node0.tcp().num_connected(), 1);
        assert_eq!(node1.tcp().num_connected(), 1);

        // Check the router level - connection was accepted.
        assert_eq!(node0.number_of_connected_peers(), 1);
        assert_eq!(node1.number_of_connected_peers(), 1);

        // Disconnect the nodes.
        node0.disconnect(node1.local_ip());
        node1.disconnect(node0.local_ip());

        // Await for node1 and node0 to be disconnected.
        let node1_ = node1.clone();
        let node0_ = node0.clone();
        deadline!(Duration::from_secs(5), move || {
            !node1_.is_connected(node0_.local_ip()) && !node0_.is_connected(node1_.local_ip())
        });

        // Connect node1 to node0.
        let res = node1.connect(node0.local_ip()).unwrap().await.unwrap();

        assert!(
            matches!(res, Err(ConnectError::Other { .. })),
            "Connection was accepted or incorrect error was returned"
        );

        assert!(res.unwrap_err().to_string().contains("no external peers allowed"));

        // Check the TCP level - connection was not accepted.
        assert_eq!(node0.tcp().num_connected(), 0);
        assert_eq!(node1.tcp().num_connected(), 0);

        // Check the router level - connection was not accepted.
        assert_eq!(node0.number_of_connected_peers(), 0);
        assert_eq!(node1.number_of_connected_peers(), 0);
    }
}

#[ignore]
#[tokio::test]
async fn test_connect_simultaneously_with_handshake() {
    let mut rng = TestRng::default();

    // Create 2 routers.
    let node0 = validator(0, 2, &[], true, &mut rng).await;
    let node1 = client(0, 2, &mut rng).await;
    assert_eq!(node0.number_of_connected_peers(), 0);
    assert_eq!(node1.number_of_connected_peers(), 0);

    // Enable handshake protocol.
    node0.enable_handshake().await;
    node1.enable_handshake().await;

    {
        // Connect node0 to node1.
        let _ = node0.connect(node1.local_ip());
        // Connect node1 to node0.
        let _ = node1.connect(node0.local_ip());
        // Sleep briefly.
        tokio::time::sleep(Duration::from_millis(100)).await;

        print_tcp!(node0);
        print_tcp!(node1);

        // Check the TCP level.
        assert_eq!(node0.tcp().num_connected(), 1);
        assert_eq!(node0.tcp().num_connecting(), 0);
        assert_eq!(node1.tcp().num_connected(), 1);
        assert_eq!(node1.tcp().num_connecting(), 0);

        // Check the router level.
        assert_eq!(node0.number_of_connected_peers(), 1);
        assert_eq!(node1.number_of_connected_peers(), 1);
    }
}

/// Behind a NAT or on an unspecified listening address, a node does not know its public address.
/// A forwarder in front of its listener stands in for that address.
#[tokio::test]
async fn test_no_second_dial_to_itself() {
    let mut rng = TestRng::default();
    let node = client(0, 10, &mut rng).await;
    node.enable_handshake().await;
    node.tcp().enable_listener().await.unwrap();

    let forwarder = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (public_addr, target) = (forwarder.local_addr().unwrap(), node.local_ip());
    tokio::spawn(async move {
        while let Ok((mut inbound, _)) = forwarder.accept().await {
            let mut outbound = TcpStream::connect(target).await.unwrap();
            let _ = copy_bidirectional(&mut inbound, &mut outbound).await;
        }
    });

    node.add_trusted_peer(public_addr);
    assert!(node.connect(public_addr).unwrap().await.unwrap().is_err());

    assert!(matches!(node.connect(public_addr), Err(ConnectError::SelfConnect { .. })));

    // Once the record of that has run out, the node dials the address again, and records it again.
    if let Some(Peer::Candidate(peer)) = node.peer_pool().write().get_mut(&public_addr) {
        peer.self_dial.as_mut().unwrap().until = Instant::now();
    }
    assert!(node.connect(public_addr).unwrap().await.unwrap().is_err());
    assert!(matches!(node.connect(public_addr), Err(ConnectError::SelfConnect { .. })));
}

/// The reply of a node that dialed itself can be lost, as the node resets the connection behind it.
#[tokio::test]
async fn test_no_second_dial_to_itself_after_lost_reply() {
    let mut rng = TestRng::default();
    let node = client(0, 10, &mut rng).await;
    node.enable_handshake().await;
    node.tcp().enable_listener().await.unwrap();

    // Forward the request to the node, and reset the dialing connection in place of the reply.
    let forwarder = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (public_addr, target) = (forwarder.local_addr().unwrap(), node.local_ip());
    tokio::spawn(async move {
        let (mut inbound, _) = forwarder.accept().await.unwrap();
        inbound.set_zero_linger().unwrap();
        let mut outbound = TcpStream::connect(target).await.unwrap();
        let (mut replies, mut requests) = outbound.split();
        tokio::select! {
            _ = copy(&mut inbound, &mut requests) => {}
            _ = replies.read_u8() => {}
        }
    });

    node.add_trusted_peer(public_addr);
    let error = node.connect(public_addr).unwrap().await.unwrap().unwrap_err();
    assert!(matches!(error, ConnectError::IoError(_)), "the reply was not lost: {error}");

    assert!(matches!(node.connect(public_addr), Err(ConnectError::SelfConnect { .. })));
}

/// Anyone who sees a node's challenge request can send it back to the node. That must not keep the
/// node from dialing a peer that answers.
#[tokio::test]
async fn test_replayed_request_does_not_stop_dials() {
    let mut rng = TestRng::default();
    let node = client(0, 10, &mut rng).await;
    node.enable_handshake().await;
    node.tcp().enable_listener().await.unwrap();

    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    node.add_trusted_peer(peer_addr);
    let dial = node.connect(peer_addr).unwrap();

    // Read the request's frame, which starts with the length of its body.
    let (mut dialed, _) = peer.accept().await.unwrap();
    let body_size = dialed.read_u32_le().await.unwrap();
    let mut request = body_size.to_le_bytes().to_vec();
    (&mut dialed).take(body_size as u64).read_to_end(&mut request).await.unwrap();

    // Send it back over another connection, and wait for the reply.
    let mut replay = TcpStream::connect(node.local_ip()).await.unwrap();
    replay.write_all(&request).await.unwrap();
    replay.read_u8().await.unwrap();

    // The peer turns the node away.
    let mut dialed = Framed::new(dialed, MessageCodec::<CurrentNetwork>::handshake());
    dialed.send(Message::Disconnect(DisconnectReason::TooManyPeers.into())).await.unwrap();
    assert!(dial.await.unwrap().is_err());

    assert!(node.connect(peer_addr).is_ok());
}

/// Only the first answer to a dial can come from the node itself. Later in the handshake, "self
/// connect" is a reason to disconnect like any other.
#[tokio::test]
async fn test_self_connect_reason_after_challenge_response() {
    let mut rng = TestRng::default();
    let node = client(0, 10, &mut rng).await;
    node.enable_handshake().await;
    node.tcp().enable_listener().await.unwrap();

    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dial = node.connect(peer.local_addr().unwrap()).unwrap();
    let mut dialed = Framed::new(peer.accept().await.unwrap().0, MessageCodec::<CurrentNetwork>::handshake());
    dialed.try_next().await.unwrap().unwrap();

    // The node has not verified the response when it reads the next message.
    let signature = sample_account(&mut rng).sign_bytes(&[], &mut rng).unwrap();
    let response = ChallengeResponse {
        genesis_header: *sample_genesis_block().header(),
        restrictions_id: sample_restrictions_id(),
        signature: Data::Object(signature),
        nonce: 0,
        validator_signature: None,
    };
    dialed.send(Message::ChallengeResponse(response)).await.unwrap();
    dialed.send(Message::Disconnect(DisconnectReason::SelfConnect.into())).await.unwrap();

    let error = dial.await.unwrap().unwrap_err();
    assert!(error.to_string().ends_with("disconnected with reason \"self connect\""), "{error}");
}
