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

//! A peer may send its first message directly behind its last handshake message, so that both
//! reach the node in one read. These tests check that the node still receives that message.

mod common;
use common::*;

use snarkos_account::Account;
use snarkos_node_network::{NodeType, PeerPoolHandling};
use snarkos_node_router::messages::{ChallengeRequest, ChallengeResponse, Message, MessageCodec, PeerRequest, Ping};
use snarkos_node_tcp::{
    P2P,
    protocols::{Disconnect, Handshake, OnConnect, Reading, Writing},
};
use snarkvm::{
    ledger::narwhal::Data,
    prelude::{MainnetV0 as CurrentNetwork, TestRng, block::Header},
};

use core::time::Duration;
use futures_util::{SinkExt, TryStreamExt};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_util::{
    bytes::BytesMut,
    codec::{Encoder, Framed},
};

/// How long the peer waits for a message from the node.
const READ_TIMEOUT: Duration = Duration::from_secs(10);

/// A peer that speaks the router protocol over a bare socket, so that a test decides which
/// messages share a write.
struct RawPeer {
    framed: Framed<TcpStream, MessageCodec<CurrentNetwork>>,
    account: Account<CurrentNetwork>,
    rng: TestRng,
}

impl RawPeer {
    fn new(stream: TcpStream, mut rng: TestRng) -> Self {
        let account = sample_account(&mut rng);
        Self { framed: Framed::new(stream, MessageCodec::handshake()), account, rng }
    }

    /// Returns this peer's challenge request, with `listener_port` as its listening port.
    fn challenge_request(&self, listener_port: u16) -> Message<CurrentNetwork> {
        let nonce = 7;
        Message::ChallengeRequest(ChallengeRequest::new(
            listener_port,
            NodeType::Client,
            self.account.address(),
            nonce,
            None,
        ))
    }

    /// Returns this peer's challenge response to a challenge request with the given nonce.
    fn challenge_response(&mut self, request_nonce: u64) -> Message<CurrentNetwork> {
        let nonce = 11u64;
        let data = [request_nonce.to_le_bytes(), nonce.to_le_bytes()].concat();
        let signature = self.account.sign_bytes(&data, &mut self.rng).unwrap();
        Message::ChallengeResponse(ChallengeResponse {
            validator_signature: None,
            genesis_header: genesis_header(),
            restrictions_id: sample_restrictions_id(),
            signature: Data::Object(signature),
            nonce,
        })
    }

    /// Sends the given messages to the node in a single write.
    async fn send_in_one_write(&mut self, messages: impl IntoIterator<Item = Message<CurrentNetwork>>) {
        let mut codec = MessageCodec::<CurrentNetwork>::default();
        let mut bytes = BytesMut::new();
        for message in messages {
            // The encoder frames everything in its destination, so each message gets a buffer of its own.
            let mut frame = BytesMut::new();
            codec.encode(message, &mut frame).unwrap();
            bytes.extend_from_slice(&frame);
        }
        let stream = self.framed.get_mut();
        stream.write_all(&bytes).await.unwrap();
        stream.flush().await.unwrap();
    }

    /// Returns the next message from the node.
    async fn receive(&mut self) -> Message<CurrentNetwork> {
        timeout(READ_TIMEOUT, self.framed.try_next())
            .await
            .expect("the node sent nothing in time")
            .expect("the connection failed")
            .expect("the node closed the connection")
    }

    /// Sends a `PeerRequest` and waits for the node's `PeerResponse`. The node answers in the order
    /// it reads, so once the response is here the node has read everything sent before the request.
    async fn exchange_peer_request(&mut self) {
        self.framed.send(Message::PeerRequest(PeerRequest)).await.unwrap();
        let response = self.receive().await;
        assert!(matches!(response, Message::PeerResponse(..)), "expected a peer response, got '{}'", response.name());
    }
}

fn genesis_header() -> Header<CurrentNetwork> {
    *sample_genesis_block::<CurrentNetwork>().header()
}

/// Returns a client router with the protocols a connection needs, listening on a random port.
async fn listening_client(rng: &mut TestRng) -> TestRouter<CurrentNetwork> {
    let node = client(0, 2, rng).await;
    node.enable_handshake().await;
    node.enable_reading().await;
    node.enable_writing().await;
    node.enable_disconnect().await;
    node.enable_on_connect().await;
    node.tcp().enable_listener().await.unwrap();
    node
}

/// Returns a `Ping` as a client sends it when it has no block locators.
fn ping() -> Message<CurrentNetwork> {
    Message::Ping(Ping::new(NodeType::Client, None, None))
}

/// The peer dials the node. It sends its `ChallengeResponse`, the last message of the handshake,
/// and a `Ping` in one write, as a node does whose first ping follows its handshake closely.
#[tokio::test]
async fn test_responder_receives_message_behind_handshake() {
    let mut rng = TestRng::default();
    let node = listening_client(&mut rng).await;

    let stream = TcpStream::connect(node.local_ip()).await.unwrap();
    let listener_port = stream.local_addr().unwrap().port();
    let mut peer = RawPeer::new(stream, rng);

    // Step 1: the peer sends its challenge request.
    let request = peer.challenge_request(listener_port);
    peer.framed.send(request).await.unwrap();

    // Step 2: the node answers with its challenge response and its own challenge request.
    assert!(matches!(peer.receive().await, Message::ChallengeResponse(..)));
    let Message::ChallengeRequest(node_request) = peer.receive().await else {
        panic!("expected the node's challenge request");
    };

    // Step 3: the peer sends its challenge response, with a ping directly behind it.
    let response = peer.challenge_response(node_request.nonce);
    peer.send_in_one_write([response, ping()]).await;

    peer.exchange_peer_request().await;

    // The node has read the ping and the peer request.
    assert_eq!(node.tcp().stats().received().0, 2, "the node lost the message sent behind the handshake");
}

/// The node dials the peer. The peer sends its `ChallengeResponse`, its `ChallengeRequest`, the last
/// message the node reads in the handshake, and a `Ping` in one write.
///
/// A snarkOS node sends nothing more until it has the dialer's `ChallengeResponse`, so only a peer
/// that does not wait for it sends this.
#[tokio::test]
async fn test_initiator_receives_message_behind_handshake() {
    let mut rng = TestRng::default();
    let node = listening_client(&mut rng).await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let _dial = node.connect(listener_addr).expect("the node refused to dial the peer");
    let (stream, _) = timeout(READ_TIMEOUT, listener.accept()).await.expect("the node did not dial").unwrap();
    let mut peer = RawPeer::new(stream, rng);

    // Step 1: the node sends its challenge request.
    let Message::ChallengeRequest(node_request) = peer.receive().await else {
        panic!("expected the node's challenge request");
    };

    // Step 2: the peer answers with its challenge response and its own challenge request, with a
    // ping directly behind them.
    let response = peer.challenge_response(node_request.nonce);
    let request = peer.challenge_request(listener_addr.port());
    peer.send_in_one_write([response, request, ping()]).await;

    // Step 3: the node sends its challenge response.
    assert!(matches!(peer.receive().await, Message::ChallengeResponse(..)));

    peer.exchange_peer_request().await;

    // The node has read the ping and the peer request.
    assert_eq!(node.tcp().stats().received().0, 2, "the node lost the message sent behind the handshake");
}
