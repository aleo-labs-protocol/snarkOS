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
    node::{LINK_VERSION, build_version, client_on, validator_at},
    test_peer::{TestPeer, connect_peer, sample_genesis_block},
};

use snarkos_account::Account;
use snarkos_node::{
    Client,
    NodeInterface,
    Validator,
    sync::links::{LinkCounts, LinkOptions, NEW_PEER_GRACE, advertises_links},
};
use snarkos_node_network::{NodeType, PeerPoolHandling};
use snarkos_node_router::{BLOCK_REQUEST_INTERVAL_IN_SECS, Heartbeat, MINIMUM_NUMBER_OF_PEERS, Outbound, Router};
use snarkvm::{
    ledger::test_helpers::chain_builder::TestChainBuilder,
    prelude::{
        Ledger,
        MainnetV0 as CurrentNetwork,
        TestRng,
        block::{Block, Header},
        store::{
            ConsensusStorage,
            StorageMode,
            helpers::{memory::ConsensusMemory, rocksdb::ConsensusDB},
        },
    },
};

use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};
use tempfile::{TempDir, tempdir};

/// The height of the ledger that is served: more than block sync requests in one pass.
const TIP: u32 = 300;

/// The longest a client may take to sync to `TIP`. Within this time the serving node remembers
/// every block request message that it got.
const SYNC_LIMIT: Duration = Duration::from_secs(BLOCK_REQUEST_INTERVAL_IN_SECS as u64 - 15);

/// Builds a ledger at `storage_mode` and advances it to `TIP` with quorum blocks: block sync takes
/// no beacon block after the genesis block. Returns its genesis block.
fn sample_ledger(storage_mode: StorageMode) -> Block<CurrentNetwork> {
    let rng = &mut TestRng::default();
    let mut builder = TestChainBuilder::<CurrentNetwork>::new_with_quorum_size(4, rng).unwrap();
    let blocks = builder.generate_blocks(TIP as usize, rng).unwrap();
    let genesis = builder.genesis_block().clone();
    let ledger = Ledger::<CurrentNetwork, ConsensusDB<_>>::load(genesis.clone(), storage_mode).unwrap();
    for block in &blocks {
        ledger.advance_to_next_block(block).unwrap();
    }
    assert_eq!(ledger.latest_height(), TIP);
    genesis
}

type Serving = Client<CurrentNetwork, ConsensusDB<CurrentNetwork>>;
type Syncing = Client<CurrentNetwork, ConsensusMemory<CurrentNetwork>>;

/// The message version that a node sends, and its link options.
type Node = (u32, LinkOptions);

/// A node that advertises links and has no flag: it takes the links of its peers.
const NO_FLAG: Node = (LINK_VERSION, LinkOptions::new(false, false));
/// A node that advertises links and dials them.
const DIALS: Node = (LINK_VERSION, common::node::DIALS);
/// A node that advertises links, dials them, and syncs over them.
const DIALS_AND_SYNCS: Node = (LINK_VERSION, LinkOptions::new(true, true));

/// A client with a ledger at `TIP` and a client with an empty ledger, which has just dialed the
/// first. The directories hold their files.
async fn serving_and_syncing(serving: Node, syncing: Node) -> (Serving, Syncing, [TempDir; 2]) {
    let (serving, syncing, dirs) = serving_and_syncing_apart(serving, syncing).await;
    syncing.router().connect(serving.router().local_ip()).unwrap().await.unwrap().unwrap();
    (serving, syncing, dirs)
}

/// A client with a ledger at `TIP` and a client with an empty ledger, not connected. The directories
/// hold their files.
async fn serving_and_syncing_apart(serving: Node, syncing: Node) -> (Serving, Syncing, [TempDir; 2]) {
    // Logs to read a run by: `LINK_SYNC_LOG=snarkos_node_sync=debug`, for one.
    if let Ok(filter) = std::env::var("LINK_SYNC_LOG") {
        let filter = tracing_subscriber::EnvFilter::new(filter);
        let _ = tracing_subscriber::fmt().with_env_filter(filter).with_target(true).try_init();
    }
    let rng = &mut TestRng::default();
    let dirs = [tempdir().unwrap(), tempdir().unwrap()];
    let storage_mode = StorageMode::new_test(None);
    let genesis = {
        let storage_mode = storage_mode.clone();
        tokio::task::spawn_blocking(move || sample_ledger(storage_mode)).await.unwrap()
    };
    let (account, dir, (version, options)) = (Account::new(rng).unwrap(), dirs[0].path(), serving);
    let serving: Serving = client_on(account, genesis.clone(), storage_mode, dir, version, options).await;
    assert_eq!(serving.ledger().latest_height(), TIP);
    let (account, dir, (version, options)) = (Account::new(rng).unwrap(), dirs[1].path(), syncing);
    let syncing: Syncing = client_on(account, genesis, StorageMode::new_test(None), dir, version, options).await;
    assert_eq!(syncing.ledger().latest_height(), 0);
    (serving, syncing, dirs)
}

/// What the links of `syncing` counted, if it has links.
fn link_counts(syncing: &Syncing) -> LinkCounts {
    syncing.links().map(|links| links.counts()).unwrap_or_default()
}

/// Whether `serving` got a block request message from `syncing`, within the time for which it
/// remembers one.
fn got_block_request(serving: &Serving, syncing: &Syncing) -> bool {
    serving.router().cache().contains_inbound_block_request(&syncing.router().local_ip())
}

/// A client with a ledger at `TIP` and a client with an empty ledger: the second connects to the
/// first and syncs to `TIP`. Returns the time it took, the block requests and blocks its links
/// counted, and whether the first got a block request message from it.
async fn sync_to_tip(serving: Node, syncing: Node) -> (Duration, (u64, u64), bool) {
    let nodes = (serving, syncing);
    let (serving, syncing, _dirs) = serving_and_syncing(serving, syncing).await;
    to_tip(nodes, serving, syncing).await
}

/// Waits until `syncing`, which has just connected with `serving`, is at `TIP`, and shuts both
/// down. `nodes` is what the two were made from. Returns as [`sync_to_tip`] does.
async fn to_tip(nodes: (Node, Node), serving: Serving, syncing: Syncing) -> (Duration, (u64, u64), bool) {
    let started = Instant::now();
    let (message_version, options) = nodes.1;
    let syncs_over_links = advertises_links::<CurrentNetwork>(message_version) && options.fetch_blocks();
    let synced = async {
        while syncing.ledger().latest_height() < TIP {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    if tokio::time::timeout(SYNC_LIMIT, synced).await.is_err() {
        panic!("the client is at block {} of {TIP} after {SYNC_LIMIT:?}", syncing.ledger().latest_height());
    }
    let took = started.elapsed();
    assert_eq!(syncing.ledger().latest_hash(), serving.ledger().latest_hash());

    // A block is counted once block sync has taken it: a moment after, for the last one.
    if syncs_over_links {
        let counted = async {
            while link_counts(&syncing).blocks < u64::from(TIP) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let _ = tokio::time::timeout(Duration::from_secs(5), counted).await;
    }
    let counts = link_counts(&syncing);
    let got_block_request = got_block_request(&serving, &syncing);
    println!(
        "synced {TIP} blocks with {nodes:?} in {} ms (link block requests: {}, link blocks: {}, block request \
         messages: {got_block_request})",
        took.as_millis(),
        counts.block_requests,
        counts.blocks
    );
    syncing.shut_down().await;
    serving.shut_down().await;
    (took, (counts.block_requests, counts.blocks), got_block_request)
}

/// With blocks fetched over links, a client syncs every block over its link: the link's counters
/// read each block once, and the peer gets no block request message.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_syncs_over_its_link() {
    let (_, (block_requests, blocks), got_block_request) = sync_to_tip(DIALS_AND_SYNCS, DIALS_AND_SYNCS).await;
    assert_eq!(blocks, u64::from(TIP));
    // A reply brings five blocks at most.
    assert!(block_requests >= u64::from(TIP) / 5, "{block_requests}");
    assert!(!got_block_request);
}

/// A client that does not sync over links syncs with block request messages, whatever its link
/// and whatever its peer serves.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_syncs_with_messages_without_the_sync_flag() {
    for serving in [DIALS, DIALS_AND_SYNCS] {
        let (_, counts, got_block_request) = sync_to_tip(serving, DIALS).await;
        assert_eq!(counts, (0, 0));
        assert!(got_block_request);
    }
}

/// Clients of a build that does not advertise links sync with block request messages, whatever
/// their flags.
#[tokio::test(flavor = "multi_thread")]
async fn clients_below_the_link_version_sync_with_messages() {
    let below = (build_version(), LinkOptions::new(true, true));
    assert!(below.0 < LINK_VERSION);
    let (_, counts, got_block_request) = sync_to_tip(below, below).await;
    assert_eq!(counts, (0, 0));
    assert!(got_block_request);
}

/// A client that dials links and syncs over them syncs every block over its link to a peer that
/// it dialed, whatever the peer's flags: a node with links serves blocks over them. The peer gets
/// no block request message.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_syncs_over_the_link_of_a_peer_with_no_flag() {
    for serving in [NO_FLAG, DIALS] {
        let (_, (block_requests, blocks), got_block_request) = sync_to_tip(serving, DIALS_AND_SYNCS).await;
        assert_eq!(blocks, u64::from(TIP));
        assert!(block_requests >= u64::from(TIP) / 5, "{block_requests}");
        assert!(!got_block_request);
    }
}

/// A client that syncs over links syncs with block request messages from a peer whose version says
/// that it accepts no links: no link is expected, so no request waits for one.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_syncs_with_messages_from_a_peer_that_does_not_accept_links() {
    let below = (build_version(), LinkOptions::new(true, true));
    assert!(below.0 < LINK_VERSION);
    let (serving, syncing, _dirs) = serving_and_syncing(below, DIALS_AND_SYNCS).await;
    let serving_addr = serving.router().local_ip();
    assert!(!syncing.router().get_connected_peer(serving_addr).unwrap().accepts_links);
    assert_eq!(syncing.links().unwrap().link_expected_until(serving_addr), None);

    let (_, counts, got_block_request) = to_tip((below, DIALS_AND_SYNCS), serving, syncing).await;
    assert_eq!(counts, (0, 0));
    assert!(got_block_request);
}

/// A client that syncs over links syncs with block request messages from a peer with no flag that
/// dialed it: that peer opens no link, and the client opens none on a connection that it accepted.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_syncs_with_messages_from_a_peer_with_no_flag_that_dialed_it() {
    let (serving, syncing, _dirs) = serving_and_syncing_apart(NO_FLAG, DIALS_AND_SYNCS).await;
    serving.router().connect(syncing.router().local_ip()).unwrap().await.unwrap().unwrap();

    let (_, counts, got_block_request) = to_tip((NO_FLAG, DIALS_AND_SYNCS), serving, syncing).await;
    assert_eq!(counts, (0, 0));
    assert!(got_block_request);
}

/// Connects `router` to as many peers as its minimum number of peers, and trusts them: with one
/// more peer the node is above its minimum, and that peer is the only one it may remove. The
/// peers are of a chain with the header `genesis`.
async fn trusted_peers(router: &Router<CurrentNetwork>, genesis: Header<CurrentNetwork>) -> Vec<TestPeer> {
    let rng = &mut TestRng::default();
    let mut peers = Vec::new();
    for _ in 0..MINIMUM_NUMBER_OF_PEERS {
        let account = Account::new(rng).unwrap();
        let peer = TestPeer::with_genesis(NodeType::Client, account, build_version(), genesis).await;
        connect_peer(router, &peer).await;
        router.add_trusted_peer(peer.listening_addr().await);
        peers.push(peer);
    }
    peers
}

/// Waits until `condition` holds, for at most `SYNC_LIMIT`.
async fn within_the_limit(what: &str, condition: impl Fn() -> bool) {
    let wait = async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    if tokio::time::timeout(SYNC_LIMIT, wait).await.is_err() {
        panic!("not within {SYNC_LIMIT:?}: {what}");
    }
}

/// The peers that the refresh of `node` may remove.
fn removable<C: ConsensusStorage<CurrentNetwork>>(node: &Client<CurrentNetwork, C>) -> Vec<SocketAddr> {
    node.get_removable_peers().iter().map(|peer| peer.listener_addr).collect()
}

/// Sets the time at which `router` connected to the peer at `peer_addr` back by `by`.
fn connected_earlier(router: &Router<CurrentNetwork>, peer_addr: SocketAddr, by: Duration) {
    assert!(router.update_connected_peer(&peer_addr, |peer| peer.first_seen -= by));
}

/// The periodic refresh of peers has no peer to remove while blocks move over its link, at
/// either end, each above its minimum number of peers, while a client syncs to `TIP`: the link
/// stays up. Once the client is synced, its refresh removes the peer that it synced from. Each
/// end has been connected to the other for `NEW_PEER_GRACE`, as far as it knows.
///
/// The serving end is checked in every look. The syncing end is checked in the looks in which
/// the client was not synced, and a run may have none of them.
#[tokio::test(flavor = "multi_thread")]
async fn the_refresh_removes_no_peer_while_blocks_move_over_its_link() {
    let (serving, syncing, _dirs) = serving_and_syncing_apart(DIALS_AND_SYNCS, DIALS_AND_SYNCS).await;
    let genesis = *serving.ledger().get_block(0).unwrap().header();
    let _peers = (trusted_peers(serving.router(), genesis).await, trusted_peers(syncing.router(), genesis).await);
    let (serving_addr, syncing_addr) = (serving.router().local_ip(), syncing.router().local_ip());
    syncing.router().connect(serving_addr).unwrap().await.unwrap().unwrap();

    // A block has moved at each end, and no link is asked: block 1 was taken at the serving end
    // before it came, and by block sync before it took block 2, which is of the same reply.
    let serving_links = serving.links().unwrap();
    within_the_limit("the client has block 2", || syncing.ledger().latest_height() >= 2).await;
    connected_earlier(serving.router(), syncing_addr, NEW_PEER_GRACE);
    connected_earlier(syncing.router(), serving_addr, NEW_PEER_GRACE);
    let above_the_minimum =
        |router: &Router<CurrentNetwork>| router.number_of_connected_peers() > MINIMUM_NUMBER_OF_PEERS;
    assert!(above_the_minimum(serving.router()) && above_the_minimum(syncing.router()));

    // The refresh has no peer to remove at the serving end, whether the client is synced or not:
    // bytes of a block moved to the client within `SYNCING_WINDOW`. Until the client is synced it
    // has none at the syncing end either. Each end trusts its other peers, so the peer of the sync
    // is the one that the refresh would remove. The refresh itself runs at the serving end only:
    // the client may turn synced between a look at it and the call, and its refresh then removes
    // the peer. It runs once at least, with the look in which the client is first seen synced.
    let started = Instant::now();
    let (mut refreshes, mut looks_while_syncing) = (0, 0);
    loop {
        // The client is judged where it was not synced before and after the read.
        let was_synced = syncing.is_block_synced();
        let may_remove = (removable(&serving), removable(&syncing));
        let is_synced = was_synced || syncing.is_block_synced();
        assert!(started.elapsed() < SYNC_LIMIT, "the client is at block {}", syncing.ledger().latest_height());
        assert_eq!(may_remove.0, vec![], "at the serving end");
        if !is_synced {
            assert_eq!(may_remove.1, vec![], "at the syncing end");
            looks_while_syncing += 1;
        }
        serving.remove_oldest_connected_peer();
        refreshes += 1;
        if is_synced {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    println!("the refresh ran {refreshes} times, {looks_while_syncing} of them while the client synced");
    // The serving node still syncs with the client.
    assert_eq!(removable(&serving), vec![]);
    assert!(serving.router().is_connected(syncing_addr) && syncing.router().is_connected(serving_addr));
    assert!(above_the_minimum(serving.router()) && above_the_minimum(syncing.router()));
    assert_eq!((serving_links.counts().down, link_counts(&syncing).down), (0, 0));
    assert!(!got_block_request(&serving, &syncing));

    // The client is synced: the peer that it took its blocks from is removable again, and the
    // refresh removes it.
    within_the_limit("the client is at the tip", || syncing.ledger().latest_height() == TIP).await;
    assert_eq!(removable(&syncing), [serving_addr]);
    syncing.remove_oldest_connected_peer();
    within_the_limit("the refresh removed the peer", || !syncing.router().is_connected(serving_addr)).await;

    syncing.shut_down().await;
    serving.shut_down().await;
}

/// A client with `links` or with none, above its minimum number of peers, and the one of its
/// peers that it does not trust, which has just connected: no link to that peer opens, and no
/// block moves. The directory holds the files of the client, which shuts down with peers.
async fn client_and_new_peer(
    links: bool,
) -> (Client<CurrentNetwork, ConsensusMemory<CurrentNetwork>>, SocketAddr, Vec<TestPeer>, TempDir) {
    let (rng, dir) = (&mut TestRng::default(), tempdir().unwrap());
    let (version, options) = if links { DIALS } else { (build_version(), LinkOptions::default()) };
    let (account, storage_mode) = (Account::new(rng).unwrap(), StorageMode::new_test(None));
    let node = client_on(account, sample_genesis_block(), storage_mode, dir.path(), version, options).await;
    assert_eq!(node.links().is_some(), links);
    let genesis = *sample_genesis_block().header();
    let mut peers = trusted_peers(node.router(), genesis).await;
    let peer = TestPeer::with_genesis(NodeType::Client, Account::new(rng).unwrap(), build_version(), genesis).await;
    connect_peer(node.router(), &peer).await;
    let peer_addr = peer.listening_addr().await;
    peers.push(peer);
    assert!(node.router().number_of_connected_peers() > MINIMUM_NUMBER_OF_PEERS);
    (node, peer_addr, peers, dir)
}

/// A connection younger than `NEW_PEER_GRACE` is not removable on a node with links. The state is
/// set, not an order of events: a connection made a moment ago, no link to the peer, no block
/// moved, and the removal pass of the refresh called.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_younger_than_the_grace_is_not_removable_on_a_node_with_links() {
    let (node, peer_addr, _peers, _dir) = client_and_new_peer(true).await;
    assert_eq!(removable(&node), []);
    node.remove_oldest_connected_peer();
    assert!(node.router().is_connected(peer_addr));
    assert!(node.router().number_of_connected_peers() > MINIMUM_NUMBER_OF_PEERS);
    assert_eq!(node.links().unwrap().counts(), LinkCounts::default());
    node.shut_down().await;
}

/// A connection as old as `NEW_PEER_GRACE`, with no block moved, is removable on a node with
/// links, and the removal pass of the refresh takes it: not one that is younger.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_as_old_as_the_grace_is_removable_on_a_node_with_links() {
    const SHORT_OF_IT: Duration = Duration::from_secs(20);
    let (node, peer_addr, _peers, _dir) = client_and_new_peer(true).await;
    connected_earlier(node.router(), peer_addr, NEW_PEER_GRACE - SHORT_OF_IT);
    assert_eq!(removable(&node), []);

    connected_earlier(node.router(), peer_addr, SHORT_OF_IT);
    assert_eq!(removable(&node), [peer_addr]);
    node.remove_oldest_connected_peer();
    within_the_limit("the refresh removed the peer", || !node.router().is_connected(peer_addr)).await;
    node.shut_down().await;
}

/// A node with no links keeps no peer for having just connected: the connection is removable.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_with_no_links_keeps_no_peer_for_having_just_connected() {
    let (node, peer_addr, _peers, _dir) = client_and_new_peer(false).await;
    assert_eq!(removable(&node), [peer_addr]);
    node.remove_oldest_connected_peer();
    within_the_limit("the refresh removed the peer", || !node.router().is_connected(peer_addr)).await;
    node.shut_down().await;
}

/// A validator answers the refresh from the links of its router: it syncs with a client once
/// blocks went to the client over their link, and a peer is newly connected to it for
/// `NEW_PEER_GRACE`.
#[tokio::test(flavor = "multi_thread")]
async fn a_validator_syncs_with_a_client_that_fetches_blocks_from_it() {
    let (rng, dirs) = (&mut TestRng::default(), [tempdir().unwrap(), tempdir().unwrap()]);
    let storage_mode = StorageMode::new_test(None);
    let genesis = {
        let storage_mode = storage_mode.clone();
        tokio::task::spawn_blocking(move || sample_ledger(storage_mode)).await.unwrap()
    };
    let serving: Validator<CurrentNetwork, ConsensusDB<CurrentNetwork>> =
        validator_at(genesis.clone(), storage_mode, dirs[0].path(), LINK_VERSION, DIALS.1).await;
    assert_eq!(serving.ledger().latest_height(), TIP);
    let (account, (version, options)) = (Account::new(rng).unwrap(), DIALS_AND_SYNCS);
    let syncing: Syncing =
        client_on(account, genesis, StorageMode::new_test(None), dirs[1].path(), version, options).await;
    let (serving_addr, syncing_addr) = (serving.router().local_ip(), syncing.router().local_ip());
    assert!(!serving.is_syncing_with(syncing_addr, true));
    assert!(serving.is_newly_connected(Instant::now()));
    assert!(!serving.is_newly_connected(Instant::now() - NEW_PEER_GRACE));

    // The router of a validator takes trusted peers only, and dials them itself: either end may
    // dial the connection that holds.
    serving.router().add_trusted_peer(syncing_addr);
    within_the_limit("the client and the validator are connected", || {
        if let Ok(connecting) = syncing.router().connect(serving_addr) {
            tokio::spawn(connecting);
        }
        syncing.router().is_connected(serving_addr) && serving.router().is_connected(syncing_addr)
    })
    .await;
    within_the_limit("the validator syncs with the client", || serving.is_syncing_with(syncing_addr, true)).await;
    assert!(link_counts(&syncing).up_dialed + link_counts(&syncing).up_accepted > 0);

    syncing.shut_down().await;
    serving.shut_down().await;
}
