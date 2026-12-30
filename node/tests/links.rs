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
    node::{
        DIALS,
        LINK_VERSION,
        build_version,
        client,
        client_on,
        linked_client,
        linked_validator,
        validator,
        validator_on,
    },
    test_peer::{sample_account, sample_genesis_block},
};

use snarkos_account::Account;
use snarkos_node::{
    Client,
    Node,
    NodeInterface,
    rest::RestVerificationLimits,
    sync::links::{
        AccountIdentity,
        LinkCounts,
        LinkOptions,
        NoRoutes,
        route::{BLOCKS, decode_status, encode_request},
    },
};
use snarkos_node_network::PeerPoolHandling;
use snarkos_node_router::{
    Heartbeat,
    messages::{BlockRequest, BlockResponseStatus},
};
use snarkos_node_tcp::P2P;
use snarkos_node_transport::{
    Admission,
    Class,
    Handler,
    Identity,
    LinkConfig,
    LinkEvent,
    Links,
    Observer,
    Peer,
    Place,
    Reply,
    Route,
};
use snarkos_utilities::{NodeDataDir, SignalHandler};
use snarkvm::prelude::{
    MainnetV0 as CurrentNetwork,
    TestRng,
    store::{
        StorageMode,
        helpers::{memory::ConsensusMemory, rocksdb::ConsensusDB},
    },
};

use bytes::Bytes;
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tempfile::tempdir;
use tokio::net::TcpListener;

type TestClient = Client<CurrentNetwork, ConsensusMemory<CurrentNetwork>>;

/// A wait that a link has time to come up in, also when its first dial comes before the peer
/// holds the connection: on a router that costs 12 s.
const SOON: Duration = Duration::from_secs(15);
/// A wait in which the callback for a new connection opens its link: shorter than the time to the
/// links' first report, which opens a link that is missing.
const BEFORE_A_REPORT: Duration = Duration::from_secs(5);
/// Longer than the longest wait before the first redial of a link.
const PAST_A_REDIAL: Duration = Duration::from_millis(3_500);
/// Four times the wait after which the callback for a new connection opens its link.
const PAST_THE_OPEN: Duration = Duration::from_secs(1);

/// Waits until `condition` holds, for at most `limit`.
async fn eventually(limit: Duration, what: &str, condition: impl Fn() -> bool) {
    let wait = async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    if tokio::time::timeout(limit, wait).await.is_err() {
        panic!("not within {limit:?}: {what}");
    }
}

/// The links that came up and went down, without the setups that failed.
fn ups_and_downs(counts: LinkCounts) -> LinkCounts {
    LinkCounts { setup_failed: 0, turned_away: 0, ..counts }
}

/// The links that came up and went down at `node`. A first dial that came before the peer held
/// the connection is a failed setup, and is not counted here.
fn counts(node: &TestClient) -> LinkCounts {
    ups_and_downs(node.links().unwrap().counts())
}

fn num_failed(node: &TestClient) -> u64 {
    node.links().unwrap().counts().setup_failed
}

fn is_up(node: &TestClient, peer: &TestClient) -> bool {
    node.links().unwrap().links().unwrap().is_up(peer.router().local_ip())
}

fn num_dialed(node: &TestClient) -> usize {
    node.links().unwrap().links().unwrap().gauges().dialed
}

/// Nodes of a build that does not advertise links build none, whatever their flags, and their
/// listeners have nothing to hand a TLS connection to: one from the IP of a connected peer is read
/// as any other connection, and dropped.
#[tokio::test]
async fn a_node_below_the_link_version_builds_no_links() {
    let (client, validator) = (client().await, validator().await);
    assert!(client.links().is_none());
    assert!(validator.links().is_none());
    assert!(validator.gateway_links().is_none());

    let (below, flags) = (LINK_VERSION - 1, LinkOptions::new(true, true));
    let (node_dir, peer_dir, rng) = (tempdir().unwrap(), tempdir().unwrap(), &mut TestRng::default());
    let (account, storage) = (Account::new(rng).unwrap(), StorageMode::new_test(None));
    let node: TestClient = client_on(account, sample_genesis_block(), storage, node_dir.path(), below, flags).await;
    assert!(node.links().is_none());
    let validator_dir = tempdir().unwrap();
    let flagged_validator = validator_on(validator_dir.path(), below, flags).await;
    assert!(flagged_validator.links().is_none() && flagged_validator.gateway_links().is_none());
    // A node with no links keeps no peer for having just connected.
    assert!(!node.is_newly_connected(Instant::now()) && !flagged_validator.is_newly_connected(Instant::now()));
    flagged_validator.shut_down().await;

    // A peer that dials links connects. Then a link is dialed to the node from the peer's IP.
    let peer = linked_client(Account::new(rng).unwrap(), peer_dir.path()).await;
    let (node_addr, peer_addr) = (node.router().local_ip(), peer.router().local_ip());
    peer.router().connect(node_addr).unwrap().await.unwrap().unwrap();
    eventually(SOON, "the node holds the peer", || node.router().is_connected(peer_addr)).await;
    let told = Arc::new(Told::default());
    let identity = Arc::new(AccountIdentity::new(Account::new(rng).unwrap()));
    let (admission, handler, config) = (Arc::new(AdmitsAll), Arc::new(NoRoutes), LinkConfig::new(0, 4));
    let dialer = Links::new(identity, admission, handler, &[], told.clone(), Default::default(), config).unwrap();
    dialer.open(node_addr, node.router().address(), None);
    eventually(SOON, "the setup of the link failed", || {
        told.0.lock().unwrap().iter().any(|event| event.contains("SetupFailed"))
    })
    .await;
    assert!(!dialer.is_up(node_addr));
    assert!(told.0.lock().unwrap().iter().all(|event| !event.contains("Up")), "{told:?}");
    // The peer's connection is as it was.
    assert!(node.router().is_connected(peer_addr) && peer.router().is_connected(node_addr));

    dialer.shutdown().await;
    for node in [node, peer] {
        node.shut_down().await;
    }
}

/// A node that advertises links and has no flag takes the link of a peer that dialed it, and
/// dials none itself: not to a peer that it dialed, and not after a disconnect.
#[tokio::test]
async fn a_node_with_no_flag_accepts_a_link_and_dials_none() {
    let dirs = [tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap()];
    let no_flag = LinkOptions::default();

    // A peer that dials links connects to the node: the link comes up, dialed by the peer.
    let (dialer, node) = linked_pair(DIALS, no_flag, [dirs[0].path(), dirs[1].path()]).await;
    eventually(SOON, "both ends are told", || counts(&dialer).up_dialed == 1 && counts(&node).up_accepted == 1).await;
    assert_eq!((num_dialed(&dialer), num_dialed(&node)), (1, 0));
    assert_eq!(node.links().unwrap().up_of_eligible(), (1, 1));
    // The node's callback for the end of the connection opens nothing either.
    assert!(dialer.router().disconnect(node.router().local_ip()).await.unwrap());
    eventually(SOON, "both ends are told of the end", || counts(&dialer).down == 1 && counts(&node).down == 1).await;
    assert_eq!(num_dialed(&node), 0);
    dialer.shut_down().await;
    node.shut_down().await;

    // The node connects to a peer that dials links: neither end dialed a connection that it may
    // open a link for, and the node's callback for the new connection opens nothing.
    let rng = &mut TestRng::default();
    let mut client = |options, dir| {
        let (account, storage) = (Account::new(rng).unwrap(), StorageMode::new_test(None));
        client_on(account, sample_genesis_block(), storage, dir, LINK_VERSION, options)
    };
    let (node, peer): (TestClient, TestClient) =
        (client(no_flag, dirs[2].path()).await, client(DIALS, dirs[3].path()).await);
    let (node_addr, peer_addr) = (node.router().local_ip(), peer.router().local_ip());
    node.router().connect(peer_addr).unwrap().await.unwrap().unwrap();
    eventually(SOON, "the peer holds the node", || peer.router().is_connected(node_addr)).await;
    tokio::time::sleep(PAST_THE_OPEN).await;
    assert_eq!((num_dialed(&node), num_dialed(&peer)), (0, 0));
    assert_eq!((counts(&node), counts(&peer)), (LinkCounts::default(), LinkCounts::default()));
    assert_eq!((num_failed(&node), num_failed(&peer)), (0, 0));
    node.shut_down().await;
    peer.shut_down().await;
}

/// A node that is made as the CLI makes it sends the message version of the build, and so has no
/// links in a build that does not advertise them, whatever its flags.
#[tokio::test]
async fn a_node_made_as_the_cli_makes_it_sends_the_version_of_the_build() {
    let node = Node::<CurrentNetwork>::new_client(
        "127.0.0.1:0".parse().unwrap(),
        None,
        10,
        RestVerificationLimits::max::<CurrentNetwork, ConsensusDB<CurrentNetwork>>(),
        None,  // No history compatibility mode.
        false, // Do not write JSON history.
        vec![],
        false, // Not archival.
        false, // Do not accept reduced history coverage.
        Default::default(),
        Account::new(&mut TestRng::default()).unwrap(),
        &[],
        sample_genesis_block(),
        None, // No CDN.
        StorageMode::new_test(None),
        NodeDataDir::new_test(None),
        false,
        None, // No checkpoints.
        None,
        LinkOptions::new(true, true),
        SignalHandler::new(None),
    )
    .await
    .unwrap();
    let Node::Client(client) = &node else { panic!("not a client") };
    assert!(build_version() < LINK_VERSION);
    assert_eq!(client.router().message_version(), build_version());
    assert!(client.links().is_none());
    node.shut_down().await;
}

/// As the test above, for a validator: neither its router nor its gateway has links.
#[tokio::test]
async fn a_validator_made_as_the_cli_makes_it_sends_the_version_of_the_build() {
    let data_dir = tempdir().unwrap();
    let node = Node::<CurrentNetwork>::new_validator(
        "127.0.0.1:0".parse().unwrap(),
        Some("127.0.0.1:0".parse().unwrap()),
        None,
        10,
        RestVerificationLimits::max::<CurrentNetwork, ConsensusDB<CurrentNetwork>>(),
        None,  // No history compatibility mode.
        false, // Do not write JSON history.
        false, // Do not accept reduced history coverage.
        Default::default(),
        sample_account(),
        &[],
        &[],
        sample_genesis_block(),
        None, // No CDN.
        StorageMode::new_test(None),
        NodeDataDir::new(data_dir.path().into()),
        false,
        None, // No checkpoints.
        false,
        None,
        LinkOptions::new(true, true),
        None,
        1, // Leave the batch spend limit unchanged.
        SignalHandler::new(None),
    )
    .await
    .unwrap();
    let Node::Validator(validator) = &node else { panic!("not a validator") };
    assert!(build_version() < LINK_VERSION);
    assert_eq!(validator.router().message_version(), build_version());
    assert!(validator.links().is_none() && validator.gateway_links().is_none());
    node.shut_down().await;
}

/// A validator starts the links of its router and of its gateway, each with the options of the
/// node, and its shutdown ends both.
#[tokio::test]
async fn a_validator_starts_the_links_of_its_router_and_of_its_gateway() {
    let data_dir = tempdir().unwrap();
    let validator = linked_validator(data_dir.path()).await;
    assert_eq!((validator.links().unwrap().options(), validator.gateway_links().unwrap().options()), (DIALS, DIALS));
    let router_links = validator.links().unwrap().links().unwrap().clone();
    let gateway_links = validator.gateway_links().unwrap().links().unwrap().clone();
    assert_eq!(validator.links().unwrap().up_of_eligible(), (0, 0));
    assert_eq!(validator.gateway_links().unwrap().up_of_eligible(), (0, 0));

    validator.shut_down().await;
    assert_eq!((router_links.gauges().live, gateway_links.gauges().live), (0, 0));
    assert!(validator.gateway_links().is_none());
    // The links are shut down: they open no link again.
    let peer_addr = "127.0.0.1:1".parse().unwrap();
    for links in [router_links, gateway_links] {
        links.open(peer_addr, validator.router().address(), None);
        assert_eq!(links.gauges().dialed, 0);
    }
}

/// A client and a validator that connect over the validator's router get a link through their
/// own callbacks, dialed by the end that dialed the connection, and the validator's gateway has
/// no part in it.
#[tokio::test]
async fn a_client_and_a_validator_link_over_the_router() {
    let (client_dir, validator_dir) = (tempdir().unwrap(), tempdir().unwrap());
    let client = linked_client(Account::new(&mut TestRng::default()).unwrap(), client_dir.path()).await;
    let validator = linked_validator(validator_dir.path()).await;
    let (client_addr, validator_addr) = (client.router().local_ip(), validator.router().local_ip());
    let (client_links, validator_links) = (client.links().unwrap(), validator.links().unwrap());

    // The router of a validator takes trusted peers only, and dials them itself: either end may
    // dial the connection that holds.
    validator.router().add_trusted_peer(client_addr);
    let connected = || client.router().is_connected(validator_addr) && validator.router().is_connected(client_addr);
    for _ in 0..20 {
        if connected() {
            break;
        }
        if let Ok(connecting) = client.router().connect(validator_addr) {
            let _ = connecting.await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(connected());
    let client_dialed = client.router().resolve_to_ambiguous(validator_addr) == Some(validator_addr);
    assert_ne!(client_dialed, validator.router().resolve_to_ambiguous(client_addr) == Some(client_addr));

    let up =
        |dialed: bool| LinkCounts { up_dialed: dialed.into(), up_accepted: (!dialed).into(), ..Default::default() };
    eventually(SOON, "the link is up at both ends", || {
        client_links.links().unwrap().is_up(validator_addr) && validator_links.links().unwrap().is_up(client_addr)
    })
    .await;
    eventually(SOON, "both ends are told", || {
        ups_and_downs(client_links.counts()) == up(client_dialed)
            && ups_and_downs(validator_links.counts()) == up(!client_dialed)
    })
    .await;
    let dialed = (client_links.links().unwrap().gauges().dialed, validator_links.links().unwrap().gauges().dialed);
    assert_eq!(dialed, (client_dialed.into(), (!client_dialed).into()));
    assert_eq!(validator_links.up_of_eligible(), (1, 1));
    assert_eq!(validator.gateway_links().unwrap().counts(), LinkCounts::default());

    // The validator ends the connection: both ends close the link.
    assert!(validator.router().disconnect(client_addr).await.unwrap());
    eventually(SOON, "both ends are told of the end", || {
        ups_and_downs(client_links.counts()).down == 1 && ups_and_downs(validator_links.counts()).down == 1
    })
    .await;

    client.shut_down().await;
    validator.shut_down().await;
}

/// A validator dials a client that it trusts, and its own callbacks open the link and close it.
#[tokio::test]
async fn a_validator_opens_and_closes_the_link_of_a_client_that_it_dialed() {
    let (client_dir, validator_dir) = (tempdir().unwrap(), tempdir().unwrap());
    let client = linked_client(Account::new(&mut TestRng::default()).unwrap(), client_dir.path()).await;
    let validator = linked_validator(validator_dir.path()).await;
    let (client_addr, validator_addr) = (client.router().local_ip(), validator.router().local_ip());
    let (client_links, validator_links) = (client.links().unwrap(), validator.links().unwrap());

    // The client does not know the validator, and so does not dial it.
    validator.router().add_trusted_peer(client_addr);
    validator.router().connect(client_addr).unwrap().await.unwrap().unwrap();
    let connected = || client.router().is_connected(validator_addr) && validator.router().is_connected(client_addr);
    eventually(SOON, "the nodes are connected", connected).await;
    assert_eq!(validator.router().resolve_to_ambiguous(client_addr), Some(client_addr));
    eventually(BEFORE_A_REPORT, "the validator's callback opens the link", || {
        validator_links.links().unwrap().gauges().dialed == 1
    })
    .await;

    eventually(SOON, "the link is up at both ends", || {
        client_links.links().unwrap().is_up(validator_addr) && validator_links.links().unwrap().is_up(client_addr)
    })
    .await;
    let validator_up = LinkCounts { up_dialed: 1, ..LinkCounts::default() };
    eventually(SOON, "the validator is told", || ups_and_downs(validator_links.counts()) == validator_up).await;
    let dialed = (validator_links.links().unwrap().gauges().dialed, client_links.links().unwrap().gauges().dialed);
    assert_eq!(dialed, (1, 0));
    let validator_failed = validator_links.counts().setup_failed;

    // The client leaves for good, so that the validator cannot connect to it again.
    client.shut_down().await;
    let validator_down = LinkCounts { down: 1, ..validator_up };
    eventually(SOON, "the validator is told of the end", || {
        ups_and_downs(validator_links.counts()) == validator_down && !validator.router().is_connected(client_addr)
    })
    .await;
    // The validator's callback closed the link: no redial is left for its admission to refuse.
    tokio::time::sleep(PAST_A_REDIAL).await;
    assert_eq!(validator_links.links().unwrap().gauges().dialed, 0);
    assert_eq!(validator_links.counts().setup_failed, validator_failed);
    assert_eq!(ups_and_downs(validator_links.counts()), validator_down);

    validator.shut_down().await;
}

type CurrentIdentity = AccountIdentity<CurrentNetwork>;

/// Admits every peer: the admission of a node that dials whom it likes.
struct AdmitsAll;

impl Admission<CurrentIdentity> for AdmitsAll {
    fn admit_ip(&self, _ip: IpAddr) -> bool {
        true
    }

    fn admit_peer(&self, _listener_addr: SocketAddr, _address: &<CurrentIdentity as Identity>::Address) -> bool {
        true
    }
}

struct Unobserved;

/// Keeps what it is told, as it is printed for debugging.
#[derive(Debug, Default)]
struct Told(std::sync::Mutex<Vec<String>>);

impl Observer<CurrentIdentity> for Told {
    fn event(&self, event: LinkEvent<CurrentIdentity>) {
        self.0.lock().unwrap().push(format!("{event:?}"));
    }
}

impl Observer<CurrentIdentity> for Unobserved {
    fn event(&self, _event: LinkEvent<CurrentIdentity>) {}
}

/// More than the window of a stream: the item does not arrive unless its reader goes on.
const LARGE_ITEM_BYTES: u64 = 8 * 1024 * 1024;

static LARGE_ITEM: Route = Route {
    path: "/v1/large-item",
    class: Class::Bulk,
    max_wait: Duration::from_secs(10),
    deadline: None,
    progress: Duration::from_secs(10),
    pace: None,
    max_request_bytes: 0,
    max_response_bytes: LARGE_ITEM_BYTES + 64,
    max_item_bytes: LARGE_ITEM_BYTES,
};

struct ServesALargeItem;

impl Handler<CurrentIdentity> for ServesALargeItem {
    async fn handle(
        &self,
        _peer: &Peer<CurrentIdentity>,
        _route: &'static Route,
        _body: Bytes,
        _place: Place,
    ) -> Reply {
        Reply::items(vec![Bytes::from(vec![0; LARGE_ITEM_BYTES as usize])])
    }
}

/// What the items in assembly on a validator's router and on its gateway hold comes out of one
/// budget: a node has one, not one per listener.
#[tokio::test]
async fn the_router_and_the_gateway_of_a_validator_share_one_budget() {
    let (validator_dir, client_dir) = (tempdir().unwrap(), tempdir().unwrap());
    let validator = linked_validator(validator_dir.path()).await;
    let client = linked_client(Account::new(&mut TestRng::default()).unwrap(), client_dir.path()).await;
    let router_links = validator.links().unwrap().links().unwrap().clone();
    let gateway_links = validator.gateway_links().unwrap().links().unwrap().clone();
    let client_links = client.links().unwrap().links().unwrap().clone();
    let in_use = |links: &Links<CurrentIdentity>| links.gauges().budget_bytes_in_use;
    assert_eq!((in_use(&router_links), in_use(&gateway_links), in_use(&client_links)), (0, 0, 0));

    // A reply is read into the budget of the validator's router: other links with that budget
    // read it from a peer that serves a large item.
    let rng = &mut TestRng::default();
    let (reader_account, server_account) = (Account::new(rng).unwrap(), Account::new(rng).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let links_of = |account, handler_routes: &'static [&'static Route], budget, port| {
        let identity = Arc::new(AccountIdentity::new(account));
        let handler = Arc::new(ServesALargeItem);
        Links::new(
            identity,
            Arc::new(AdmitsAll),
            handler,
            handler_routes,
            Arc::new(Unobserved),
            budget,
            LinkConfig::new(port, 4),
        )
        .unwrap()
    };
    static SERVED: [&Route; 1] = [&LARGE_ITEM];
    let server = links_of(server_account.clone(), &SERVED, Default::default(), server_addr.port());
    let reader = links_of(reader_account, &[], router_links.budget().clone(), 0);
    reader.open(server_addr, server_account.address(), None);
    // A link is two connections.
    for _ in 0..2 {
        let (stream, addr) = listener.accept().await.unwrap();
        server.accept(stream, addr);
    }
    eventually(SOON, "the link to the server is up", || reader.is_up(server_addr)).await;

    // The reader stops in the middle of the item: the reply keeps what the item is charged.
    let mut response = reader.request(server_addr, &LARGE_ITEM, Bytes::new()).await.unwrap();
    let deadline = tokio::time::Instant::now() + SOON;
    while in_use(&router_links) == 0 {
        assert!(tokio::time::Instant::now() < deadline, "no part of the item came within {SOON:?}");
        let read = tokio::time::timeout(Duration::from_millis(1), response.next()).await;
        assert!(read.is_err(), "the whole item came at once: {read:?}");
    }
    assert_eq!(in_use(&router_links), LARGE_ITEM_BYTES);
    assert_eq!(in_use(&gateway_links), LARGE_ITEM_BYTES);
    assert_eq!(in_use(&client_links), 0);

    drop(response);
    eventually(SOON, "the budget is free", || in_use(&router_links) == 0 && in_use(&gateway_links) == 0).await;
    reader.shutdown().await;
    server.shutdown().await;
    validator.shut_down().await;
    client.shut_down().await;
}

/// Two clients whose own callbacks open and close the link: the one that dialed the connection
/// dials the link.
#[tokio::test]
async fn two_clients_link_when_they_connect_and_unlink_when_they_disconnect() {
    let rng = &mut TestRng::default();
    let (dialer_dir, acceptor_dir) = (tempdir().unwrap(), tempdir().unwrap());
    let dialer = linked_client(Account::new(rng).unwrap(), dialer_dir.path()).await;
    let acceptor = linked_client(Account::new(rng).unwrap(), acceptor_dir.path()).await;
    let (dialer_addr, acceptor_addr) = (dialer.router().local_ip(), acceptor.router().local_ip());

    dialer.router().connect(acceptor_addr).unwrap().await.unwrap().unwrap();
    eventually(BEFORE_A_REPORT, "the dialer's callback opens the link", || num_dialed(&dialer) == 1).await;

    let dialer_up = LinkCounts { up_dialed: 1, ..LinkCounts::default() };
    let acceptor_up = LinkCounts { up_accepted: 1, ..LinkCounts::default() };
    eventually(SOON, "the link is up at both ends", || is_up(&dialer, &acceptor) && is_up(&acceptor, &dialer)).await;
    eventually(SOON, "both ends are told", || counts(&dialer) == dialer_up && counts(&acceptor) == acceptor_up).await;
    assert_eq!((num_dialed(&dialer), num_dialed(&acceptor)), (1, 0));
    assert_eq!(dialer.links().unwrap().up_of_eligible(), (1, 1));
    assert_eq!(acceptor.links().unwrap().up_of_eligible(), (1, 1));

    // The rule that names the dialer: its connection is with the peer's listener address.
    let at_dialer = dialer.router().resolve_to_ambiguous(acceptor_addr).unwrap();
    let at_acceptor = acceptor.router().resolve_to_ambiguous(dialer_addr).unwrap();
    assert_eq!(dialer.router().resolve_to_listener(at_dialer), Some(at_dialer));
    assert_ne!(acceptor.router().resolve_to_listener(at_acceptor), Some(at_acceptor));

    // The link stays as it is.
    tokio::time::sleep(PAST_A_REDIAL).await;
    assert_eq!((counts(&dialer), counts(&acceptor)), (dialer_up, acceptor_up));
    let dialer_failed = num_failed(&dialer);

    // The acceptor ends the connection: both ends close the link, and the dialer does not dial again.
    assert!(acceptor.router().disconnect(dialer_addr).await.unwrap());
    let dialer_down = LinkCounts { down: 1, ..dialer_up };
    let acceptor_down = LinkCounts { down: 1, ..acceptor_up };
    eventually(SOON, "both ends are told of the end", || {
        counts(&dialer) == dialer_down && counts(&acceptor) == acceptor_down
    })
    .await;
    assert!(!is_up(&dialer, &acceptor) && !is_up(&acceptor, &dialer));
    assert!(!dialer.router().is_connected(acceptor_addr) && !acceptor.router().is_connected(dialer_addr));
    tokio::time::sleep(PAST_A_REDIAL).await;
    assert_eq!((counts(&dialer), counts(&acceptor)), (dialer_down, acceptor_down));
    assert_eq!((num_dialed(&dialer), num_dialed(&acceptor)), (0, 0));
    // The dialer's callback closed the link: no redial was left for its admission to refuse.
    assert_eq!(num_failed(&dialer), dialer_failed);

    // The nodes shut down with their links, which open no link again.
    dialer.shut_down().await;
    acceptor.shut_down().await;
    assert_eq!(dialer.tcp().num_connected(), 0);
    dialer.links().unwrap().links().unwrap().open(acceptor_addr, acceptor.router().address(), None);
    assert_eq!(num_dialed(&dialer), 0);
}

/// A peer that a client bans loses its link at both ends, and gets no new one, also with a new
/// connection. The clients are not in dev mode, in which a node bans nobody.
#[tokio::test]
async fn a_banned_peer_loses_its_link_and_gets_no_new_one() {
    let (dialer_dir, acceptor_dir) = (tempdir().unwrap(), tempdir().unwrap());
    let (dialer, acceptor) = linked_pair(DIALS, DIALS, [dialer_dir.path(), acceptor_dir.path()]).await;
    let (dialer_addr, acceptor_addr) = (dialer.router().local_ip(), acceptor.router().local_ip());
    assert!(!dialer.router().is_dev() && !acceptor.router().is_dev());
    let dialer_up = LinkCounts { up_dialed: 1, ..LinkCounts::default() };
    let acceptor_up = LinkCounts { up_accepted: 1, ..LinkCounts::default() };
    eventually(SOON, "both ends are told", || counts(&dialer) == dialer_up && counts(&acceptor) == acceptor_up).await;

    // The acceptor bans the dialer: the connection ends, and both ends close the link.
    acceptor.router().ip_ban_peer(dialer_addr, None);
    assert!(acceptor.router().is_ip_banned(dialer_addr.ip()));
    let dialer_down = LinkCounts { down: 1, ..dialer_up };
    let acceptor_down = LinkCounts { down: 1, ..acceptor_up };
    eventually(SOON, "both ends are told of the end", || {
        counts(&dialer) == dialer_down && counts(&acceptor) == acceptor_down
    })
    .await;
    assert!(!is_up(&dialer, &acceptor) && !is_up(&acceptor, &dialer));
    eventually(SOON, "the connection ended", || {
        !dialer.router().is_connected(acceptor_addr) && !acceptor.router().is_connected(dialer_addr)
    })
    .await;

    // The banned peer connects again: a router built with `test-helpers` takes the connection.
    // Its callback dials the link. The listener of the acceptor hands nothing from a banned IP to
    // the links: the link is not set up, and the links of the acceptor count nothing.
    tokio::time::sleep(PAST_THE_OPEN).await;
    let (acceptor_counts, dialer_failed) = (acceptor.links().unwrap().counts(), num_failed(&dialer));
    dialer.router().connect(acceptor_addr).unwrap().await.unwrap().unwrap();
    let connected = || dialer.router().is_connected(acceptor_addr) && acceptor.router().is_connected(dialer_addr);
    eventually(SOON, "the peers are connected again", connected).await;
    eventually(SOON, "the setup of the link fails", || num_failed(&dialer) > dialer_failed).await;
    tokio::time::sleep(PAST_A_REDIAL).await;
    assert!(connected() && acceptor.router().is_ip_banned(dialer_addr.ip()));
    assert!(!is_up(&dialer, &acceptor) && !is_up(&acceptor, &dialer));
    assert_eq!(acceptor.links().unwrap().counts(), acceptor_counts);
    assert_eq!(counts(&dialer), dialer_down);

    dialer.shut_down().await;
    acceptor.shut_down().await;
}

/// A client that dials a peer again as soon as the peer has left keeps a link on the new
/// connection, whether its callback for the end of the old connection runs before the new link
/// is opened or after.
#[tokio::test]
async fn a_peer_that_is_dialed_again_as_it_leaves_has_its_link() {
    let rng = &mut TestRng::default();
    let (first_dir, second_dir) = (tempdir().unwrap(), tempdir().unwrap());
    let first = linked_client(Account::new(rng).unwrap(), first_dir.path()).await;
    let second = linked_client(Account::new(rng).unwrap(), second_dir.path()).await;
    let (first_addr, second_addr) = (first.router().local_ip(), second.router().local_ip());
    let up = || is_up(&first, &second) && is_up(&second, &first);

    second.router().connect(first_addr).unwrap().await.unwrap().unwrap();
    eventually(SOON, "the link is up at both ends", up).await;

    // The second client ends the connection, and the first dials it as soon as its pool has let
    // go of the peer.
    let ending = second.router().disconnect(first_addr);
    eventually(SOON, "the first client has demoted its peer", || !first.router().is_connected(second_addr)).await;
    first.router().connect(second_addr).unwrap().await.unwrap().unwrap();
    assert!(ending.await.unwrap());

    // Past the callbacks for the old connection, and past the redial of a link that one of them ended.
    tokio::time::sleep(PAST_A_REDIAL).await;
    let connected = || first.router().is_connected(second_addr) && second.router().is_connected(first_addr);
    eventually(SOON, "the clients are connected with their link up", || connected() && up()).await;
    assert_eq!((num_dialed(&first), num_dialed(&second)), (1, 0));

    first.shut_down().await;
    second.shut_down().await;
}

/// Two clients that advertise links, the first with the link options `dialer` and the second with
/// `acceptor`, connected, with their link up. Returns the one that dialed, then the other.
async fn linked_pair(
    dialer: LinkOptions,
    acceptor: LinkOptions,
    dirs: [&std::path::Path; 2],
) -> (TestClient, TestClient) {
    let rng = &mut TestRng::default();
    let genesis = sample_genesis_block();
    let mut client = |options, dir, genesis| {
        client_on(Account::new(rng).unwrap(), genesis, StorageMode::new_test(None), dir, LINK_VERSION, options)
    };
    let dialer = client(dialer, dirs[0], genesis.clone()).await;
    let acceptor = client(acceptor, dirs[1], genesis).await;
    dialer.router().connect(acceptor.router().local_ip()).unwrap().await.unwrap().unwrap();
    eventually(SOON, "the link is up at both ends", || is_up(&dialer, &acceptor) && is_up(&acceptor, &dialer)).await;
    (dialer, acceptor)
}

/// A node with links serves the blocks route on them, whatever its options: one with no flag as
/// one that fetches blocks over its links.
#[tokio::test]
async fn a_node_with_no_flag_serves_the_blocks_route() {
    let body = || encode_request(BlockRequest::new(1, 6).unwrap());
    let dirs = [tempdir().unwrap(), tempdir().unwrap()];
    let (fetches, no_flag) = (LinkOptions::new(true, true), LinkOptions::default());

    // The peer is at its genesis block: it has none of the blocks, and says so.
    let (dialer, acceptor) = linked_pair(fetches, no_flag, [dirs[0].path(), dirs[1].path()]).await;
    for (node, peer) in [(&dialer, &acceptor), (&acceptor, &dialer)] {
        let links = node.links().unwrap().links().unwrap();
        let mut response = links.request(peer.router().local_ip(), &BLOCKS, body()).await.unwrap();
        let status = decode_status(&response.next().await.unwrap().unwrap()).unwrap();
        assert_eq!(status, BlockResponseStatus::NotYet { latest_height: 0 });
        assert!(response.next().await.unwrap().is_none());
    }
    dialer.shut_down().await;
    acceptor.shut_down().await;
}
