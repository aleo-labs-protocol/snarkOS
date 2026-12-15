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

use snarkos_node_bft_ledger_service::MockLedgerService;
use snarkos_node_network::{NodeType, PeerPoolHandling};
use snarkos_node_router::{
    Inbound,
    Router,
    messages::{Message, PuzzleRequest, PuzzleResponse, UnconfirmedSolution},
};
use snarkos_utilities::NodeDataDir;
use snarkvm::{ledger::narwhal::Data, prelude::MainnetV0 as CurrentNetwork, utilities::TestRng};

use bytes::Bytes;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};

/// Where the ledger of a node is, relative to the retirement of the prover puzzle.
#[derive(Clone, Copy)]
enum Height {
    /// More than `SOLUTION_CUTOFF_MARGIN` blocks before V25.
    BeforeSolutionCutoff,
    /// In the last `SOLUTION_CUTOFF_MARGIN` blocks before V25.
    FromSolutionCutoff,
    /// At V25 or later.
    FromV25,
}

/// Initializes a client router, with one resolvable peer, whose ledger reports the given height.
async fn client(height: Height, rng: &mut TestRng) -> (TestRouter<CurrentNetwork>, SocketAddr) {
    let committee = snarkvm::ledger::committee::test_helpers::sample_committee(rng);
    let ledger_service = MockLedgerService::new(committee);
    let ledger_service = Arc::new(match height {
        Height::BeforeSolutionCutoff => ledger_service,
        Height::FromSolutionCutoff => ledger_service.with_solution_cutoff_reached(),
        Height::FromV25 => ledger_service.with_retired_puzzle(),
    });
    let router: TestRouter<CurrentNetwork> = Router::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        NodeType::Client,
        sample_account(rng),
        ledger_service,
        &[],
        10,
        false,
        NodeDataDir::new_test(None),
        true,
    )
    .await
    .expect("couldn't create router")
    .into();

    // `inbound` drops a message from a peer it cannot resolve.
    let peer_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4130);
    router.resolver().write().insert_peer(peer_addr, peer_addr, None);
    (router, peer_addr)
}

/// A puzzle response that this node never requested.
fn unrequested_puzzle_response() -> Message<CurrentNetwork> {
    let block = sample_genesis_block::<CurrentNetwork>();
    Message::PuzzleResponse(PuzzleResponse { epoch_hash: block.hash(), block_header: Data::Object(*block.header()) })
}

/// An unconfirmed solution whose bytes do not deserialize.
fn malformed_unconfirmed_solution() -> Message<CurrentNetwork> {
    Message::UnconfirmedSolution(UnconfirmedSolution {
        solution_id: 1u64.into(),
        solution: Data::Buffer(Bytes::from(vec![0u8; 16])),
    })
}

/// The number of puzzle requests that exceeds the per-interval limit.
const EXCESSIVE_PUZZLE_REQUESTS: usize =
    <TestRouter<CurrentNetwork> as Inbound<CurrentNetwork>>::MAXIMUM_PUZZLE_REQUESTS_PER_INTERVAL + 1;

#[tokio::test]
async fn puzzle_messages_violate_the_protocol_before_the_solution_cutoff() {
    let rng = &mut TestRng::default();
    let (router, peer_addr) = client(Height::BeforeSolutionCutoff, rng).await;

    assert!(router.inbound(peer_addr, unrequested_puzzle_response()).await.is_err());
    assert!(router.inbound(peer_addr, malformed_unconfirmed_solution()).await.is_err());
    for _ in 1..EXCESSIVE_PUZZLE_REQUESTS {
        assert!(router.inbound(peer_addr, Message::PuzzleRequest(PuzzleRequest)).await.unwrap());
    }
    assert!(router.inbound(peer_addr, Message::PuzzleRequest(PuzzleRequest)).await.is_err());
}

/// The messages are dropped before any handler sees them: each of these would otherwise end the
/// connection, as it does before the solution cutoff.
#[tokio::test]
async fn puzzle_messages_are_dropped_from_the_solution_cutoff() {
    let rng = &mut TestRng::default();

    // The messages are dropped from the solution cutoff, 100 blocks before V25, and from V25.
    for height in [Height::FromSolutionCutoff, Height::FromV25] {
        let (router, peer_addr) = client(height, rng).await;

        // Each message is dropped, and the connection stays active.
        assert!(router.inbound(peer_addr, unrequested_puzzle_response()).await.unwrap());
        assert!(router.inbound(peer_addr, malformed_unconfirmed_solution()).await.unwrap());
        for _ in 0..EXCESSIVE_PUZZLE_REQUESTS {
            assert!(router.inbound(peer_addr, Message::PuzzleRequest(PuzzleRequest)).await.unwrap());
        }
    }
}
