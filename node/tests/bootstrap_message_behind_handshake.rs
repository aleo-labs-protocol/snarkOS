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

//! A router peer may send its first message directly behind its last handshake message, so that
//! both reach the bootstrap client in one read. This test checks that the bootstrap client still
//! receives that message.

#[allow(dead_code)]
mod common;

use crate::common::{sample_account, sample_genesis_block};
use snarkos_node::{
    BootstrapClient,
    network::NodeType,
    router::messages::{ChallengeRequest, ChallengeResponse, Message, MessageCodec, PeerRequest},
    tcp::P2P,
};
use snarkvm::{
    ledger::narwhal::Data,
    prelude::{MainnetV0 as CurrentNetwork, TestRng},
};

use std::{net::SocketAddr, time::Duration};

use bytes::BytesMut;
use futures_util::{SinkExt, TryStreamExt};
use tokio::{io::AsyncWriteExt, net::TcpStream, time::timeout};
use tokio_util::codec::{Encoder, Framed};

/// How long the peer waits for a message from the bootstrap client.
const READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Spawns a bootstrap client in development mode, so that its committee lookup stays local.
async fn new_test_bootstrap_client() -> BootstrapClient<CurrentNetwork> {
    let rng = &mut TestRng::default();
    let listener_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let genesis = sample_genesis_block();

    BootstrapClient::new(listener_addr, sample_account(rng), *genesis.header(), genesis.hash(), Some(0)).await.unwrap()
}

/// Returns the next message from the bootstrap client. `expected` names that message in the panic
/// that reports that none came.
async fn receive(
    framed: &mut Framed<TcpStream, MessageCodec<CurrentNetwork>>,
    expected: &str,
) -> Message<CurrentNetwork> {
    timeout(READ_TIMEOUT, framed.try_next())
        .await
        .unwrap_or_else(|_| panic!("the bootstrap client did not send {expected} in time"))
        .expect("the connection failed")
        .unwrap_or_else(|| panic!("the bootstrap client closed the connection before {expected}"))
}

/// The peer dials the bootstrap client. It sends its `ChallengeResponse`, the last message of the
/// handshake, and a `PeerRequest` in one write, as a client does whose `PeerRequest` follows its
/// handshake closely.
#[tokio::test(flavor = "multi_thread")]
async fn a_bootstrap_client_answers_a_peer_request_sent_behind_the_handshake() {
    let client = new_test_bootstrap_client().await;
    let mut rng = TestRng::default();
    let account = sample_account(&mut rng);

    let client_addr = SocketAddr::from(([127, 0, 0, 1], client.tcp().listening_addr().unwrap().port()));
    let stream = TcpStream::connect(client_addr).await.unwrap();
    let listener_port = stream.local_addr().unwrap().port();
    let mut framed = Framed::new(stream, MessageCodec::<CurrentNetwork>::handshake());

    // Step 1: the peer sends its challenge request.
    let request = ChallengeRequest::new(listener_port, NodeType::Client, account.address(), 7, None);
    framed.send(Message::ChallengeRequest(request)).await.unwrap();

    // Step 2: the bootstrap client answers with its challenge response and its own challenge request.
    let Message::ChallengeResponse(client_response) = receive(&mut framed, "its challenge response").await else {
        panic!("expected the bootstrap client's challenge response");
    };
    let Message::ChallengeRequest(client_request) = receive(&mut framed, "its challenge request").await else {
        panic!("expected the bootstrap client's challenge request");
    };

    // Step 3: the peer sends its challenge response, with a peer request directly behind it.
    let nonce = 11u64;
    let data = [client_request.nonce.to_le_bytes(), nonce.to_le_bytes()].concat();
    let response = Message::ChallengeResponse(ChallengeResponse {
        genesis_header: client_response.genesis_header,
        restrictions_id: client_response.restrictions_id,
        signature: Data::Object(account.sign_bytes(&data, &mut rng).unwrap()),
        nonce,
    });
    let mut codec = MessageCodec::<CurrentNetwork>::default();
    let mut bytes = BytesMut::new();
    for message in [response, Message::PeerRequest(PeerRequest)] {
        // The encoder frames everything in its destination, so each message gets a buffer of its own.
        let mut frame = BytesMut::new();
        codec.encode(message, &mut frame).unwrap();
        bytes.extend_from_slice(&frame);
    }
    let stream = framed.get_mut();
    stream.write_all(&bytes).await.unwrap();
    stream.flush().await.unwrap();

    let answer = receive(&mut framed, "a peer response").await;
    assert!(matches!(answer, Message::PeerResponse(..)), "expected a peer response, got {answer:?}");
}
