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

use snarkos_node::Client;
use snarkos_node_network::{NodeType, PeerPoolHandling};
use snarkos_node_router::{
    Inbound,
    Outbound,
    messages::{BlockRequest, BlockResponse, DataBlocks, Message, Ping},
};
use snarkos_node_sync::locators::BlockLocators;
use snarkos_node_tcp::P2P;
use snarkvm::{
    ledger::{
        CheckBlockError,
        block::{Block, Header, Metadata, Ratifications, Transactions},
        narwhal::{BatchCertificate, BatchHeader, Subdag},
    },
    prelude::{
        ConsensusVersion,
        Field,
        FromBytes,
        MainnetV0 as CurrentNetwork,
        Network,
        PrivateKey,
        TestRng,
        ToBytes,
        Zero,
        store::helpers::memory::ConsensusMemory,
    },
};

use deadline::deadline;
use indexmap::{IndexSet, indexset};
use pea2pea::protocols::Writing;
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

/// Returns a block at height 1 that links to the genesis block: a Quorum block whose subdag is one
/// certificate in `certificate_round` from keys outside the committee, or a Beacon block signed by a
/// fresh key. The block goes through the block response encoding, so it passes the checks a peer's
/// block passes on arrival.
fn sample_block_at_1(certificate_round: Option<u64>, rng: &mut TestRng) -> Block<CurrentNetwork> {
    let genesis = common::sample_genesis_block();
    let g = genesis.header();
    let subdag = certificate_round.map(|round| {
        let previous_certificate_ids = indexset![Field::<CurrentNetwork>::from_u32(1)];
        let author = PrivateKey::new(rng).unwrap();
        let batch_header =
            BatchHeader::new(&author, round, 0, Field::from_u32(1), IndexSet::new(), previous_certificate_ids, rng)
                .unwrap();
        let signature = PrivateKey::new(rng).unwrap().sign(&[batch_header.batch_id()], rng).unwrap();
        let certificate = BatchCertificate::from(batch_header, indexset![signature]).unwrap();
        Subdag::from([(round, indexset![certificate])].into()).unwrap()
    });
    let metadata = Metadata::new(
        CurrentNetwork::ID,
        2,
        1,
        g.cumulative_weight(),
        g.cumulative_proof_target(),
        g.coinbase_target(),
        g.proof_target(),
        g.last_coinbase_target(),
        g.last_coinbase_timestamp(),
        g.timestamp() + 1,
    )
    .unwrap();
    let one = Field::<CurrentNetwork>::from_u32(1);
    let subdag_root = subdag.as_ref().map_or(Field::zero(), |subdag| subdag.to_subdag_root().unwrap());
    let header = Header::from(one.into(), one, one, one, g.solutions_root(), subdag_root, None, metadata).unwrap();
    let (ratifications, solutions) = (Ratifications::try_from(vec![]).unwrap(), genesis.solutions().clone());
    let transactions = Transactions::from(&[]);
    let block = match subdag {
        Some(subdag) => {
            Block::new_quorum(genesis.hash(), header, subdag, ratifications, solutions, vec![], transactions, vec![])
        }
        None => {
            let private_key = PrivateKey::new(rng).unwrap();
            let (aborted_solutions, aborted_transactions) = (vec![], vec![]);
            Block::new_beacon(
                &private_key,
                genesis.hash(),
                header,
                ratifications,
                solutions,
                aborted_solutions,
                transactions,
                aborted_transactions,
                rng,
            )
        }
    }
    .unwrap();
    let bytes = DataBlocks(vec![block]).to_bytes_le().unwrap();
    DataBlocks::<CurrentNetwork>::read_le(&bytes[..]).unwrap().0.pop().unwrap()
}

/// Connects a peer to the client that advertises `block` as its tip at height 1, and sends `block`
/// when the client requests it. Returns the peer.
async fn serve_block_at_1(
    node: &Client<CurrentNetwork, ConsensusMemory<CurrentNetwork>>,
    block: Block<CurrentNetwork>,
) -> TestPeer {
    let peer = TestPeer::client().await;
    let node_addr = connect_peer(node.router(), &peer).await;

    let genesis_hash = common::sample_genesis_block().hash();
    let recents = [(0, genesis_hash), (1, block.hash())].into_iter().collect();
    let locators = BlockLocators::new(recents, [(0, genesis_hash)].into_iter().collect()).unwrap();
    peer.unicast(node_addr, Message::Ping(Ping::new(NodeType::Client, Some(locators), Some(0)))).unwrap();

    let request = BlockRequest { start_height: 1, end_height: 2 };
    let peer_clone = peer.clone();
    deadline!(Duration::from_secs(10), move || peer_clone
        .received_messages()
        .iter()
        .any(|message| matches!(message, Message::BlockRequest(r) if *r == request)));
    let response = BlockResponse::new(request, DataBlocks(vec![block]), ConsensusVersion::V1);
    peer.unicast(node_addr, Message::BlockResponse(response)).unwrap();
    peer
}

/// Tests that a client bans the peer that sends an invalid block, and that its ledger does not
/// advance: a Quorum block whose certificate does not meet quorum, and a Beacon block after genesis.
#[tokio::test]
async fn client_bans_sender_of_invalid_block() {
    for certificate_round in [Some(2), None] {
        let node = client().await;
        let block = sample_block_at_1(certificate_round, &mut TestRng::default());
        let error = node.ledger().check_block_subdag(block.clone(), &[]).unwrap_err();
        match certificate_round {
            Some(_) => assert!(matches!(error, CheckBlockError::SubdagQuorumNotMet { round: 2, .. }), "{error:?}"),
            None => assert!(matches!(error, CheckBlockError::NotQuorumBlock), "{error:?}"),
        }
        let peer = serve_block_at_1(&node, block).await;
        let peer_ip = peer.listening_addr().await;

        let node_clone = node.clone();
        deadline!(Duration::from_secs(10), move || node_clone.router().is_ip_banned(peer_ip.ip()));
        let node_clone = node.clone();
        deadline!(Duration::from_secs(5), move || node_clone.tcp().num_connected() == 0);
        assert_eq!(node.ledger().latest_height(), 0);
    }
}

/// Tests that a client does not ban the peer that sends a block whose check the ledger cannot
/// complete: the ledger holds no committee lookback for the round of the block's certificate. The
/// client removes the peer from block sync and stays connected to it.
#[tokio::test]
async fn client_does_not_ban_sender_of_block_with_unknown_committee() {
    let node = client().await;
    let block = sample_block_at_1(Some(1_000), &mut TestRng::default());
    let error = node.ledger().check_block_subdag(block.clone(), &[]).unwrap_err();
    assert!(matches!(error, CheckBlockError::Other(_)), "{error:?}");
    assert!(format!("{error:?}").contains("No committee lookback for round 1000"), "{error:?}");
    let peer = serve_block_at_1(&node, block).await;
    let peer_ip = peer.listening_addr().await;

    // Block sync forgets the peer and its locators when the check of the block fails.
    let node_clone = node.clone();
    deadline!(Duration::from_secs(10), move || node_clone.num_blocks_behind().is_none());
    assert!(!node.router().is_ip_banned(peer_ip.ip()));
    assert_eq!(node.tcp().num_connected(), 1);
    assert_eq!(node.ledger().latest_height(), 0);
}
