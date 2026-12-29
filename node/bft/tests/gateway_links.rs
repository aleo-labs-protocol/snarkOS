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

//! End-to-end tests for the links between gateways.

#[allow(dead_code)]
mod common;

use crate::common::{
    CurrentNetwork,
    TranslucentLedgerService,
    primary::{CurrentLedger, shared_test_committee},
    utils::{sample_ledger, sample_storage},
};
use snarkos_account::Account;
use snarkos_node_bft::{Gateway, helpers::init_primary_channels};
use snarkos_node_bft_ledger_service::LedgerService;
use snarkos_node_network::{ConnectionMode, PeerPoolHandling, bootstrap_peers};
use snarkos_node_sync::{
    BlockSync,
    communication_service::CommunicationService,
    links::{AccountIdentity, LinkCounts, LinkOptions, NO_BLOCK_WAIT, NoRoutes, route::BUDGET_BYTES},
    locators::BlockLocators,
};
use snarkos_node_tcp::P2P;
use snarkos_node_transport::{Admission, Budget, Identity, LinkConfig, LinkEvent, Links, Observer};
use snarkos_utilities::{NodeDataDir, SimpleStoppable};
use snarkvm::{
    ledger::test_helpers::chain_builder::TestChainBuilder,
    prelude::{TestRng, store::StorageMode},
};

use rand::RngExt;
use std::{
    io,
    net::{IpAddr, SocketAddr, TcpListener},
    sync::{
        Arc,
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tempfile::TempDir;
use tokio::{sync::oneshot, task};

type CurrentIdentity = AccountIdentity<CurrentNetwork>;

/// The size of the committee the test gateways belong to; a committee needs at least three members.
const COMMITTEE_SIZE: u16 = 4;
/// A wait that a link has time to come up in.
const SOON: Duration = Duration::from_secs(5);
/// Longer than the longest wait before the first redial of a link, and shorter than the time
/// between two heartbeats of a gateway, which dial a validator that left.
const PAST_A_REDIAL: Duration = Duration::from_millis(3_500);
/// The gateway of a build that does not advertise links: its links are not enabled.
const NO_LINKS: Option<LinkOptions> = None;
/// The options of a gateway that dials links.
const DIALS: Option<LinkOptions> = Some(LinkOptions::new(true, false));
/// The options of a gateway that dials links and fetches blocks over them.
const DIALS_AND_FETCHES: Option<LinkOptions> = Some(LinkOptions::new(true, true));

/// Builds `n` running gateways of one committee, each with links with the options of `links`, if
/// any (see [`new_test_gateways_with`]).
async fn new_test_gateways(
    n: usize,
    links: Option<LinkOptions>,
    rng: &mut TestRng,
) -> (Vec<Account<CurrentNetwork>>, Vec<Gateway<CurrentNetwork>>, TempDir) {
    new_test_gateways_with(&vec![links; n], rng).await
}

/// Builds a running gateway for each of `links`, of one committee, on loopback ports of the
/// system's choice, along with the accounts of the committee and the directory the gateways keep
/// their files in: one that shuts down with peers writes them there. Each has links with its
/// options, if any.
async fn new_test_gateways_with(
    links: &[Option<LinkOptions>],
    rng: &mut TestRng,
) -> (Vec<Account<CurrentNetwork>>, Vec<Gateway<CurrentNetwork>>, TempDir) {
    let (accounts, committee) = shared_test_committee(COMMITTEE_SIZE, rng);
    let accounts_ = accounts.clone();
    let mut rng_ = TestRng::fixed(rng.random());
    let ledger = task::spawn_blocking(move || sample_ledger(&accounts_, &committee, &mut rng_)).await.unwrap();

    let data_dir = tempfile::tempdir().unwrap();
    let mut gateways = Vec::with_capacity(links.len());
    for (index, (account, links)) in accounts.iter().zip(links).enumerate() {
        let (storage, ip) = (sample_storage(ledger.clone()), Some(SocketAddr::from(([127, 0, 0, 1], 0))));
        let gateway_dir = data_dir.path().join(index.to_string());
        std::fs::create_dir(&gateway_dir).unwrap();
        let gateway =
            Gateway::new(account.clone(), storage, ledger.clone(), ip, &[], false, NodeDataDir::new(gateway_dir), None)
                .unwrap();
        if let Some(options) = links {
            gateway.enable_links(*options, Budget::new(BUDGET_BYTES));
        }
        // The receiver is dropped: these tests run the gateway alone.
        let (primary_tx, _primary_rx) = init_primary_channels();
        gateway.run(primary_tx, [].into(), None).await.unwrap();
        gateways.push(gateway);
    }
    (accounts, gateways, data_dir)
}

/// A gateway that dials links and shares `budget`, not run yet, along with the directory that it
/// keeps its files in.
async fn gateway_not_run(budget: Budget) -> (Gateway<CurrentNetwork>, TempDir) {
    let rng = &mut TestRng::default();
    let (accounts, committee) = shared_test_committee(COMMITTEE_SIZE, rng);
    let accounts_ = accounts.clone();
    let mut rng_ = TestRng::fixed(rng.random());
    let ledger = task::spawn_blocking(move || sample_ledger(&accounts_, &committee, &mut rng_)).await.unwrap();
    let data_dir = tempfile::tempdir().unwrap();
    let (storage, ip) = (sample_storage(ledger.clone()), Some(SocketAddr::from(([127, 0, 0, 1], 0))));
    let node_data_dir = NodeDataDir::new(data_dir.path().into());
    let gateway = Gateway::new(accounts[0].clone(), storage, ledger, ip, &[], false, node_data_dir, None).unwrap();
    gateway.enable_links(DIALS.unwrap(), budget);
    (gateway, data_dir)
}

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

fn links(gateway: &Gateway<CurrentNetwork>) -> Links<CurrentIdentity> {
    gateway.links().unwrap().links().unwrap().clone()
}

fn counts(gateway: &Gateway<CurrentNetwork>) -> LinkCounts {
    gateway.links().unwrap().counts()
}

/// The links that came up and went down, without the setups that failed.
fn ups_and_downs(gateway: &Gateway<CurrentNetwork>) -> LinkCounts {
    LinkCounts { setup_failed: 0, turned_away: 0, ..counts(gateway) }
}

fn is_up(gateway: &Gateway<CurrentNetwork>, peer: &Gateway<CurrentNetwork>) -> bool {
    links(gateway).is_up(peer.local_ip())
}

fn are_connected(first: &Gateway<CurrentNetwork>, second: &Gateway<CurrentNetwork>) -> bool {
    first.is_connected(second.local_ip()) && second.is_connected(first.local_ip())
}

/// The connections of `gateway` and those that are being set up with it, without its own dial of
/// a bootstrap peer: the heartbeat of a gateway dials one, the first time a second after `run`.
fn connections_without_bootstrap(gateway: &Gateway<CurrentNetwork>) -> usize {
    let bootstrap = bootstrap_peers::<CurrentNetwork>(false);
    let connecting = gateway.tcp().connecting_addrs().into_iter().filter(|addr| !bootstrap.contains(addr)).count();
    gateway.tcp().num_connected() + connecting
}

/// Whether `gateway` dialed its connection with `peer`, by the rule that the links go by: the
/// connection is with the peer's listener address.
fn dialed_connection(gateway: &Gateway<CurrentNetwork>, peer: &Gateway<CurrentNetwork>) -> bool {
    let connection_addr = gateway.resolve_to_ambiguous(peer.local_ip()).unwrap();
    assert_eq!(gateway.resolve_to_listener(&connection_addr), Some(peer.local_ip()));
    connection_addr == peer.local_ip()
}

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

/// Keeps what it is told, as it is printed for debugging.
#[derive(Debug, Default)]
struct Told(Mutex<Vec<String>>);

impl Told {
    fn events(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

impl Observer<CurrentIdentity> for Told {
    fn event(&self, event: LinkEvent<CurrentIdentity>) {
        self.0.lock().unwrap().push(format!("{event:?}"));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_whose_links_are_not_enabled_makes_none() {
    let (_accounts, gateways, _data_dir) = new_test_gateways(2, NO_LINKS, &mut TestRng::default()).await;
    let (dialer, acceptor) = (&gateways[0], &gateways[1]);
    assert!(dialer.links().is_none() && acceptor.links().is_none());

    dialer.tcp().connect(acceptor.local_ip()).await.unwrap();
    eventually(SOON, "the gateways are connected", || are_connected(dialer, acceptor)).await;
    assert!(dialer.links().is_none() && acceptor.links().is_none());
}

/// A gateway whose links do not start does not run: `run` returns the error. Here the budget is too
/// small for links that serve the blocks route. The gateway is shut down by then: its links are
/// given up, and it is freed with its last handle.
#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_whose_links_do_not_start_returns_the_error() {
    let (gateway, _data_dir) = gateway_not_run(Budget::default()).await;
    let (primary_tx, _primary_rx) = init_primary_channels();
    let error = gateway.run(primary_tx, [].into(), None).await.unwrap_err();
    assert!(format!("{error:#}").starts_with("Failed to start the links of the gateway: "), "{error:#}");
    assert!(gateway.links().is_none());

    let inner = Arc::downgrade(&gateway);
    drop(gateway);
    eventually(SOON, "the gateway is freed", || inner.strong_count() == 0).await;
}

/// A gateway that dials links opens none to a validator whose handshake had no `links` key, as
/// that of a build that does not advertise links: nothing comes to that validator's listener, and
/// the validator is not counted as one that gets a link.
#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_dials_no_link_to_a_validator_without_the_key() {
    let (_accounts, gateways, _data_dir) = new_test_gateways_with(&[DIALS, NO_LINKS], &mut TestRng::default()).await;
    let (dialer, acceptor) = (&gateways[0], &gateways[1]);

    dialer.tcp().connect(acceptor.local_ip()).await.unwrap();
    eventually(SOON, "the gateways are connected", || are_connected(dialer, acceptor)).await;
    assert!(dialed_connection(dialer, acceptor));
    assert!(!dialer.get_connected_peer(acceptor.local_ip()).unwrap().accepts_links);
    assert!(acceptor.get_connected_peer(dialer.local_ip()).unwrap().accepts_links);

    // Past the wait of the callback for the new connection.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(links(dialer).gauges().dialed, 0);
    assert_eq!(counts(dialer), LinkCounts::default());
    assert_eq!(dialer.links().unwrap().up_of_eligible(), (0, 0));
    assert_eq!(connections_without_bootstrap(acceptor), 1);
}

/// The whole life of a link between two gateways, through their own callbacks: the dialer of the
/// connection opens it, both ends see it come up once, a validator without a connection gets
/// none, and the disconnect ends it for good.
#[tokio::test(flavor = "multi_thread")]
async fn the_dialer_of_a_connection_opens_its_link_and_the_disconnect_closes_it() {
    let (accounts, gateways, _data_dir) = new_test_gateways(2, DIALS, &mut TestRng::default()).await;
    let (dialer, acceptor) = (&gateways[0], &gateways[1]);
    let (dialer_addr, acceptor_addr) = (dialer.local_ip(), acceptor.local_ip());

    dialer.tcp().connect(acceptor_addr).await.unwrap();

    let dialer_up = LinkCounts { up_dialed: 1, ..LinkCounts::default() };
    let acceptor_up = LinkCounts { up_accepted: 1, ..LinkCounts::default() };
    eventually(SOON, "the link is up at both ends", || is_up(dialer, acceptor) && is_up(acceptor, dialer)).await;
    // A first dial that came before the acceptor held the connection is a failed setup: not counted here.
    eventually(SOON, "both ends are told", || {
        ups_and_downs(dialer) == dialer_up && ups_and_downs(acceptor) == acceptor_up
    })
    .await;
    assert_eq!((links(dialer).gauges().dialed, links(acceptor).gauges().dialed), (1, 0));
    assert!(dialed_connection(dialer, acceptor));
    assert!(!dialed_connection(acceptor, dialer));
    assert_eq!(dialer.links().unwrap().up_of_eligible(), (1, 1));
    assert_eq!(acceptor.links().unwrap().up_of_eligible(), (1, 1));

    // The link stays as it is.
    tokio::time::sleep(PAST_A_REDIAL).await;
    assert_eq!((ups_and_downs(dialer), ups_and_downs(acceptor)), (dialer_up, acceptor_up));
    let dialer_failed = counts(dialer).setup_failed;

    // A member of the committee that the acceptor has no connection with dials a link to it, and
    // gets none. Its connection is handed to the links, as it comes from the IP of a connected peer.
    let stranger = &accounts[2];
    // Holds the port that the stranger says it listens on.
    let stranger_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let stranger_addr = stranger_listener.local_addr().unwrap();
    let told_stranger = Arc::new(Told::default());
    let stranger_links = Links::new(
        Arc::new(AccountIdentity::new(stranger.clone())),
        Arc::new(AdmitsAll),
        Arc::new(NoRoutes),
        &[],
        told_stranger.clone(),
        Budget::default(),
        LinkConfig::new(stranger_addr.port(), 4),
    )
    .unwrap();
    stranger_links.open(acceptor_addr, accounts[1].address(), None);
    eventually(SOON, "the acceptor refuses the stranger", || counts(acceptor).setup_failed >= 1).await;
    eventually(SOON, "the stranger is told", || !told_stranger.events().is_empty()).await;
    stranger_links.shutdown().await;
    assert!(!links(acceptor).is_up(stranger_addr));
    assert!(told_stranger.events().iter().all(|event| event.starts_with("SetupFailed")), "{told_stranger:?}");
    assert_eq!(ups_and_downs(acceptor), acceptor_up);
    assert_eq!(acceptor.links().unwrap().up_of_eligible(), (1, 1));

    // The acceptor ends the connection: both ends close the link, and the dialer does not dial again.
    assert!(acceptor.disconnect(dialer_addr).await.unwrap());
    let dialer_down = LinkCounts { down: 1, ..dialer_up };
    let acceptor_down = LinkCounts { down: 1, ..acceptor_up };
    eventually(SOON, "both ends are told of the end", || {
        ups_and_downs(dialer) == dialer_down && ups_and_downs(acceptor) == acceptor_down
    })
    .await;
    assert!(!is_up(dialer, acceptor) && !is_up(acceptor, dialer));
    tokio::time::sleep(PAST_A_REDIAL).await;
    assert!(!are_connected(dialer, acceptor), "a heartbeat connected the gateways again: the test took too long");
    assert_eq!((ups_and_downs(dialer), ups_and_downs(acceptor)), (dialer_down, acceptor_down));
    assert_eq!((links(dialer).gauges().dialed, links(acceptor).gauges().dialed), (0, 0));
    // The dialer's callback closed the link: no redial was left for its admission to refuse.
    assert_eq!(counts(dialer).setup_failed, dialer_failed);

    // The gateways shut down with their links.
    let dialer_links = links(dialer);
    dialer.shut_down().await;
    acceptor.shut_down().await;
    assert_eq!(dialer_links.gauges().live, 0);
}

/// Two validators that dial each other at the same moment end with one connection, and so with
/// one link, which the dialer of that connection dialed.
#[tokio::test(flavor = "multi_thread")]
async fn two_gateways_that_connect_at_once_get_one_link() {
    let (_accounts, gateways, _data_dir) = new_test_gateways(2, DIALS, &mut TestRng::default()).await;
    let (first, second) = (&gateways[0], &gateways[1]);
    let (first_addr, second_addr) = (first.local_ip(), second.local_ip());

    // Either dial may lose to the other, and both may: the first dials until one holds.
    let _ = tokio::join!(first.tcp().connect(second_addr), second.tcp().connect(first_addr));
    for _ in 0..20 {
        if are_connected(first, second) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        if !first.is_connected(second_addr) && !second.is_connected(first_addr) {
            let _ = first.tcp().connect(second_addr).await;
        }
    }
    assert!(are_connected(first, second));
    // A handshake marks its peer as connected a moment before the TCP stack holds the connection.
    eventually(SOON, "each TCP stack holds the one connection", || {
        (first.tcp().num_connected(), second.tcp().num_connected()) == (1, 1)
    })
    .await;

    eventually(SOON, "the link is up at both ends", || is_up(first, second) && is_up(second, first)).await;
    let first_dialed = dialed_connection(first, second);
    assert_ne!(first_dialed, dialed_connection(second, first));
    let up =
        |dialed: bool| LinkCounts { up_dialed: dialed.into(), up_accepted: (!dialed).into(), ..Default::default() };
    eventually(SOON, "both ends are told", || {
        ups_and_downs(first) == up(first_dialed) && ups_and_downs(second) == up(!first_dialed)
    })
    .await;

    // The one link stays.
    tokio::time::sleep(PAST_A_REDIAL).await;
    assert_eq!((ups_and_downs(first), ups_and_downs(second)), (up(first_dialed), up(!first_dialed)));
    assert_eq!(links(first).gauges().dialed + links(second).gauges().dialed, 1);
    assert_eq!((links(first).gauges().links_up, links(second).gauges().links_up), (1, 1));

    first.shut_down().await;
    second.shut_down().await;
}

/// Links with the key of `account` that dial whom they are told, and what they are told.
fn dialing_links(account: &Account<CurrentNetwork>) -> (Links<CurrentIdentity>, Arc<Told>) {
    let told = Arc::new(Told::default());
    let identity = Arc::new(AccountIdentity::new(account.clone()));
    let (admission, handler, config) = (Arc::new(AdmitsAll), Arc::new(NoRoutes), LinkConfig::new(0, 4));
    let links = Links::new(identity, admission, handler, &[], told.clone(), Budget::default(), config).unwrap();
    (links, told)
}

/// The links that `gateway` did not set up or turned away.
fn num_refused(gateway: &Gateway<CurrentNetwork>) -> u64 {
    let counts = counts(gateway);
    counts.setup_failed + counts.turned_away
}

/// The connection attempts that a gateway lets an IP make in ten seconds, as the gateway's own
/// `MAX_CONNECTION_ATTEMPTS` and `CONNECTION_ATTEMPTS_SINCE_SECS`, which are private.
const MAX_CONNECTION_ATTEMPTS: usize = 10;
const CONNECTION_ATTEMPTS_WINDOW: Duration = Duration::from_secs(10);
const LOOPBACK: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

/// A validator that a gateway bans loses its link at both ends, and gets no new one: of a link
/// that is dialed from its IP with its key nothing reaches the links of the gateway, and the
/// gateway refuses its connection. Another validator at that IP keeps its connection and its link.
/// The gateways are not in dev mode, in which a gateway bans nobody.
#[tokio::test(flavor = "multi_thread")]
async fn a_banned_validator_loses_its_link_and_gets_no_new_one() {
    let (accounts, gateways, _data_dir) = new_test_gateways(3, DIALS, &mut TestRng::default()).await;
    let (banned, acceptor, other) = (&gateways[0], &gateways[1], &gateways[2]);
    let (banned_addr, acceptor_addr) = (banned.local_ip(), acceptor.local_ip());
    assert!(gateways.iter().all(|gateway| !gateway.is_dev()));

    for dialer in [banned, other] {
        dialer.tcp().connect(acceptor_addr).await.unwrap();
        eventually(SOON, "the link is up at both ends", || is_up(dialer, acceptor) && is_up(acceptor, dialer)).await;
    }
    let up = LinkCounts { up_accepted: 2, ..LinkCounts::default() };
    eventually(SOON, "the acceptor is told of both links", || ups_and_downs(acceptor) == up).await;

    // A link that a validator with no connection dials reaches the links of the acceptor, which
    // do not set it up.
    let refused = num_refused(acceptor);
    let (stranger, _told) = dialing_links(&accounts[3]);
    stranger.open(acceptor_addr, accounts[1].address(), None);
    eventually(SOON, "the acceptor's links refuse the link", || num_refused(acceptor) > refused).await;
    stranger.shutdown().await;

    // The acceptor bans the validator: the connection ends, and both ends close the link.
    acceptor.ip_ban_peer(banned_addr, None);
    assert!(acceptor.is_ip_banned(banned_addr.ip()));
    eventually(SOON, "both ends are told of the end", || {
        ups_and_downs(acceptor) == LinkCounts { down: 1, ..up } && ups_and_downs(banned).down == 1
    })
    .await;
    assert!(!is_up(banned, acceptor) && !is_up(acceptor, banned) && !are_connected(banned, acceptor));
    assert!(is_up(other, acceptor) && is_up(acceptor, other) && are_connected(other, acceptor));

    // A link is dialed to the acceptor from the banned IP, with the key of the banned validator:
    // it is not set up, and nothing of it reaches the links of the acceptor.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let acceptor_counts = counts(acceptor);
    let (dialer, told) = dialing_links(&accounts[0]);
    dialer.open(acceptor_addr, accounts[1].address(), None);
    eventually(SOON, "the dialer is told", || !told.events().is_empty()).await;
    tokio::time::sleep(PAST_A_REDIAL).await;
    dialer.shutdown().await;
    assert!(told.events().iter().all(|event| event.starts_with("SetupFailed")), "{told:?}");
    assert_eq!(counts(acceptor), acceptor_counts);
    assert!(!is_up(acceptor, banned));

    // The gateway refuses the connection of the banned validator.
    let _ = banned.tcp().connect(acceptor_addr).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!are_connected(banned, acceptor) && !is_up(banned, acceptor) && !is_up(acceptor, banned));
    assert_eq!(counts(acceptor), acceptor_counts);
    assert!(is_up(other, acceptor) && is_up(acceptor, other) && are_connected(other, acceptor));

    for gateway in &gateways {
        gateway.shut_down().await;
    }
}

/// A link that is dialed to a gateway from an IP with no connection is to the gateway a
/// connection as any other, whether the gateway has links or not: it adds to the connection
/// attempts of its IP. The gateways are not in dev mode, in which a gateway counts no attempts.
#[tokio::test(flavor = "multi_thread")]
async fn a_link_dialed_from_an_ip_with_no_connection_is_a_connection_attempt() {
    let (accounts, gateways, _data_dir) = new_test_gateways_with(&[NO_LINKS, DIALS], &mut TestRng::default()).await;
    for (gateway, account) in gateways.iter().zip(&accounts) {
        assert!(!gateway.is_dev());
        let started = Instant::now();
        // As many connections as the IP may attempt: it is not banned.
        for _ in 0..MAX_CONNECTION_ATTEMPTS {
            drop(tokio::net::TcpStream::connect(gateway.local_ip()).await.unwrap());
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!gateway.is_ip_banned(LOOPBACK));

        // One link is dialed to the gateway: it is not set up, and the IP is over its attempts.
        let (dialer, told) = dialing_links(&accounts[2]);
        dialer.open(gateway.local_ip(), account.address(), None);
        eventually(SOON, "the IP is banned", || gateway.is_ip_banned(LOOPBACK)).await;
        assert!(started.elapsed() < CONNECTION_ATTEMPTS_WINDOW);
        eventually(SOON, "the dialer is told", || !told.events().is_empty()).await;
        dialer.shutdown().await;
        assert!(told.events().iter().all(|event| event.starts_with("SetupFailed")), "{told:?}");
    }
    for gateway in &gateways {
        gateway.shut_down().await;
    }
}

/// A link that is dialed to a gateway from the IP of a connected validator is handed to the
/// links of the gateway, which refuse one from a validator with no connection. The connected
/// validator keeps its connection and its link.
#[tokio::test(flavor = "multi_thread")]
async fn a_link_dialed_from_the_ip_of_a_connected_validator_goes_to_the_links() {
    let (accounts, gateways, _data_dir) = new_test_gateways(2, DIALS, &mut TestRng::default()).await;
    let (dialer, acceptor) = (&gateways[0], &gateways[1]);
    assert!(!acceptor.is_dev());
    let started = Instant::now();
    dialer.tcp().connect(acceptor.local_ip()).await.unwrap();
    eventually(SOON, "the link is up at both ends", || is_up(dialer, acceptor) && is_up(acceptor, dialer)).await;

    for _ in 0..=MAX_CONNECTION_ATTEMPTS {
        let refused = num_refused(acceptor);
        let (stranger, _told) = dialing_links(&accounts[2]);
        stranger.open(acceptor.local_ip(), accounts[1].address(), None);
        eventually(SOON, "the acceptor's links refuse the link", || num_refused(acceptor) > refused).await;
        stranger.shutdown().await;
    }
    assert!(started.elapsed() < CONNECTION_ATTEMPTS_WINDOW);
    assert!(!acceptor.is_ip_banned(LOOPBACK));
    assert!(is_up(dialer, acceptor) && is_up(acceptor, dialer) && are_connected(dialer, acceptor));

    for gateway in &gateways {
        gateway.shut_down().await;
    }
}

/// The links hold the gateway while it runs, and a task of the gateway holds the links. The task
/// ends at the shutdown, and the listener's sink lets go of the links, so the gateway is freed with
/// its last handle.
#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_is_freed_after_its_shutdown() {
    let (accounts, gateways, _data_dir) = new_test_gateways(2, DIALS, &mut TestRng::default()).await;
    let (dialer, acceptor) = (&gateways[0], &gateways[1]);
    let acceptor_addr = acceptor.local_ip();
    dialer.tcp().connect(acceptor_addr).await.unwrap();
    eventually(SOON, "the link is up at both ends", || is_up(dialer, acceptor) && is_up(acceptor, dialer)).await;

    let (dialer_links, acceptor_links) = (links(dialer), links(acceptor));
    dialer.shut_down().await;
    acceptor.shut_down().await;
    assert!(dialer.links().is_none() && acceptor.links().is_none());
    // The links are shut down, not only closed: they open no link again.
    assert_eq!((dialer_links.gauges().live, acceptor_links.gauges().live), (0, 0));
    dialer_links.open(acceptor_addr, accounts[1].address(), None);
    assert_eq!(dialer_links.gauges().dialed, 0);

    let inner: Vec<_> = gateways.iter().map(|gateway| Arc::downgrade(gateway)).collect();
    drop((gateways, dialer_links, acceptor_links));
    eventually(SOON, "the gateways are freed", || inner.iter().all(|inner| inner.strong_count() == 0)).await;
}

/// A gateway that is told to keep links holds nothing of itself before it runs.
#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_that_never_runs_is_freed_with_its_last_handle() {
    let (gateway, _data_dir) = gateway_not_run(Budget::default()).await;
    assert!(gateway.links().is_none());

    let inner = Arc::downgrade(&gateway);
    drop(gateway);
    assert_eq!(inner.strong_count(), 0);
}

/// The gateway as block sync sends with it, counting the block requests that it is given to send.
struct CountingGateway {
    gateway: Gateway<CurrentNetwork>,
    sent: AtomicUsize,
}

#[async_trait::async_trait]
impl CommunicationService for CountingGateway {
    type Message = <Gateway<CurrentNetwork> as CommunicationService>::Message;

    fn prepare_block_request(start: u32, end: u32) -> Self::Message {
        Gateway::<CurrentNetwork>::prepare_block_request(start, end)
    }

    fn block_request_limit(&self) -> Option<(usize, Duration)> {
        self.gateway.block_request_limit()
    }

    async fn send(&self, peer_ip: SocketAddr, message: Self::Message) -> Option<oneshot::Receiver<io::Result<()>>> {
        self.sent.fetch_add(1, Ordering::Relaxed);
        CommunicationService::send(&self.gateway, peer_ip, message).await
    }
}

/// The height of the ledger of the gateway that is ahead: three block requests.
const TIP: u32 = 12;

/// A gateway that is behind, with its block sync, the ledger of the gateways that are ahead, and
/// those gateways.
type Behind = (
    Gateway<CurrentNetwork>,
    Arc<BlockSync<CurrentNetwork>>,
    Arc<dyn LedgerService<CurrentNetwork>>,
    Vec<Gateway<CurrentNetwork>>,
);

/// What the ledger of a peer holds.
enum Holds {
    /// The genesis block.
    Genesis,
    /// The blocks up to `TIP`.
    Tip,
    /// The blocks up to `TIP`, of which each read fails.
    TipUnread,
}

/// A gateway with the link options `links` whose ledger is at the genesis block, and one gateway
/// for each options in `ahead`, whose ledger is at `TIP`. Each of these is connected to the first,
/// with its link up if the gateway that dialed the connection dials links and the other has links.
/// The first has a block sync, which knows no peer yet.
async fn gateways_behind_and_ahead(links: Option<LinkOptions>, ahead: &[Option<LinkOptions>]) -> Behind {
    let peers: Vec<_> = ahead.iter().map(|options| (Holds::Tip, *options)).collect();
    gateways_behind_and(links, &peers).await
}

/// As [`gateways_behind_and_ahead`], for peers whose ledgers hold what `peers` says. The ledger of
/// the gateways that are ahead is returned whether or not one of them has it.
async fn gateways_behind_and(links: Option<LinkOptions>, peers: &[(Holds, Option<LinkOptions>)]) -> Behind {
    let rng = &mut TestRng::default();
    let (accounts, committee) = shared_test_committee(COMMITTEE_SIZE, rng);
    let accounts_ = accounts.clone();
    let mut rng_ = TestRng::fixed(rng.random());
    let (behind_ledger, ahead_ledger, unread) = task::spawn_blocking(move || {
        let rng = &mut rng_;
        let behind_ledger = sample_ledger(&accounts_, &committee, rng);
        let genesis = behind_ledger.get_block(0).unwrap();
        let private_keys = accounts_.iter().map(|account| *account.private_key()).collect();
        let mut builder = TestChainBuilder::from_genesis(private_keys, genesis.clone()).unwrap();
        let blocks = builder.generate_blocks(TIP as usize, rng).unwrap();
        let ledger = CurrentLedger::load(genesis, StorageMode::new_test(None)).unwrap();
        for block in &blocks {
            ledger.advance_to_next_block(block).unwrap();
        }
        let unread = TranslucentLedgerService::new(ledger.clone(), SimpleStoppable::new()).with_failing_block_reads();
        let ahead_ledger = TranslucentLedgerService::new(ledger, SimpleStoppable::new());
        (behind_ledger, Arc::new(ahead_ledger), Arc::new(unread))
    })
    .await
    .unwrap();
    assert_eq!((behind_ledger.latest_block_height(), ahead_ledger.latest_block_height()), (0, TIP));

    let data_dir = tempfile::tempdir().unwrap();
    let block_sync = Arc::new(BlockSync::new(behind_ledger.clone(), ConnectionMode::Gateway));
    let mut gateways = Vec::with_capacity(1 + peers.len());
    for (index, (holds, links)) in [(Holds::Genesis, links)].iter().chain(peers).enumerate() {
        let ledger = match holds {
            Holds::Genesis => behind_ledger.clone(),
            Holds::Tip => ahead_ledger.clone(),
            Holds::TipUnread => unread.clone(),
        };
        let (storage, ip) = (sample_storage(ledger.clone()), Some(SocketAddr::from(([127, 0, 0, 1], 0))));
        let gateway_dir = data_dir.path().join(index.to_string());
        std::fs::create_dir(&gateway_dir).unwrap();
        let account = accounts[index].clone();
        let gateway =
            Gateway::new(account, storage, ledger, ip, &[], false, NodeDataDir::new(gateway_dir), None).unwrap();
        if let Some(options) = links {
            gateway.enable_links(*options, Budget::new(BUDGET_BYTES));
        }
        if index == 0 {
            gateway.fetch_blocks_for(&block_sync);
        }
        let (primary_tx, _primary_rx) = init_primary_channels();
        gateway.run(primary_tx, [].into(), None).await.unwrap();
        gateways.push(gateway);
    }
    let behind = gateways.remove(0);

    // A gateway that is ahead dials if it dials links: the other fetches over a link that it
    // accepted. The gateway that is behind dials one that does not.
    let dials = |options: &Option<LinkOptions>| options.is_some_and(|options| options.dial());
    for (gateway, (_, options)) in gateways.iter().zip(peers) {
        let (dialer, acceptor) = if dials(options) { (gateway, &behind) } else { (&behind, gateway) };
        let (dialer_options, acceptor_options) = if dials(options) { (options, &links) } else { (&links, options) };
        dialer.tcp().connect(acceptor.local_ip()).await.unwrap();
        eventually(SOON, "the gateways are connected", || are_connected(dialer, acceptor)).await;
        assert!(dialed_connection(dialer, acceptor));
        if dials(dialer_options) && acceptor_options.is_some() {
            eventually(SOON, "the link is up at both ends", || is_up(&behind, gateway) && is_up(gateway, &behind))
                .await;
        }
    }
    // The gateways are left running: those that are ahead serve until the test ends.
    (behind, block_sync, ahead_ledger, gateways)
}

/// The block locators of a gateway that is ahead, as block sync learns them from the peer's ping.
fn locators_at_the_tip(ahead_ledger: &Arc<dyn LedgerService<CurrentNetwork>>) -> BlockLocators<CurrentNetwork> {
    BlockSync::new(ahead_ledger.clone(), ConnectionMode::Gateway).get_block_locators().unwrap()
}

/// Two connected gateways, the first with the link options `links` and the second with `ahead`:
/// the ledger of the first is at the genesis block and that of the second at `TIP`. The first has
/// a block sync that knows the second's height and issues its block requests once. Returns the
/// first gateway, its block sync, the ledger of the second, and how many block requests block
/// sync gave the gateway to send.
async fn gateway_behind(
    links: Option<LinkOptions>,
    ahead: Option<LinkOptions>,
) -> (Gateway<CurrentNetwork>, Arc<BlockSync<CurrentNetwork>>, Arc<dyn LedgerService<CurrentNetwork>>, usize) {
    let (behind, block_sync, ahead_ledger, ahead) = gateways_behind_and_ahead(links, &[ahead]).await;
    block_sync.update_peer_locators(ahead[0].local_ip(), &locators_at_the_tip(&ahead_ledger), None).unwrap();
    let communication = CountingGateway { gateway: behind.clone(), sent: AtomicUsize::new(0) };
    block_sync.try_issuing_block_requests(&communication).await;
    let sent = communication.sent.load(Ordering::Relaxed);
    (behind, block_sync, ahead_ledger, sent)
}

/// With blocks fetched over links, the block sync of a gateway that is behind gets every block
/// over the gateway's link, and gives the gateway no block request to send.
#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_that_is_behind_fetches_blocks_over_its_link() {
    let (behind, block_sync, ahead_ledger, sent) = gateway_behind(DIALS_AND_FETCHES, DIALS_AND_FETCHES).await;
    assert_eq!(sent, 0);

    eventually(SOON, "block sync has every block", || {
        (1..=TIP).all(|height| block_sync.peek_next_block(height).is_some())
    })
    .await;
    for height in 1..=TIP {
        let block = block_sync.peek_next_block(height).unwrap();
        assert_eq!(block.hash(), ahead_ledger.get_block(height).unwrap().hash());
    }
    // A block is counted once block sync has taken it.
    eventually(SOON, "the links counted every block", || counts(&behind).blocks == u64::from(TIP)).await;
    assert_eq!(counts(&behind).block_requests, 3);
    assert_eq!(block_sync.num_outstanding_block_requests(), 0);
}

/// Without the option to fetch blocks over links, block sync gives the gateway its block requests
/// to send, whatever its link and whatever its peer serves.
#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_sends_block_requests_without_the_sync_flag() {
    for ahead in [DIALS, DIALS_AND_FETCHES] {
        let (behind, _block_sync, _ahead_ledger, sent) = gateway_behind(DIALS, ahead).await;
        assert_eq!(sent, 3);
        let counts = counts(&behind);
        assert_eq!((counts.up_accepted, counts.block_requests, counts.blocks), (1, 0, 0));
    }
}

/// A gateway that fetches blocks over links gives its block requests to send to a validator whose
/// handshake had no `links` key: no link is expected, so no request waits for one.
#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_sends_block_requests_to_a_validator_that_does_not_accept_links() {
    let (behind, _block_sync, _ahead_ledger, sent) = gateway_behind(DIALS_AND_FETCHES, NO_LINKS).await;
    assert_eq!(sent, 3);
    assert_eq!(counts(&behind), LinkCounts::default());
    assert_eq!(links(&behind).gauges().dialed, 0);
}

/// A gateway that fetches blocks over links gets every block over its link to a validator with no
/// flag that it dialed, and gives the gateway no block request to send: a gateway with links
/// serves blocks over them, whatever its options.
#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_syncs_over_the_link_of_a_validator_with_no_flag() {
    let no_flag = Some(LinkOptions::default());
    let (behind, block_sync, _ahead_ledger, sent) = gateway_behind(DIALS_AND_FETCHES, no_flag).await;
    assert_eq!(sent, 0);

    eventually(SOON, "block sync has every block", || {
        (1..=TIP).all(|height| block_sync.peek_next_block(height).is_some())
    })
    .await;
    eventually(SOON, "the links counted every block", || counts(&behind).blocks == u64::from(TIP)).await;
    let counts = counts(&behind);
    assert_eq!((counts.up_dialed, counts.block_requests), (1, 3));
}

/// A peer that answers that it does not have the blocks yet gets no block request for a while, over
/// its link or as a message: block sync fetches the chunks from another peer.
#[tokio::test(flavor = "multi_thread")]
async fn the_chunks_of_a_peer_that_answers_not_yet_go_to_another_peer() {
    // The ledger of the first peer is at the genesis block, whatever block sync is told of it.
    let peers = [(Holds::Genesis, DIALS_AND_FETCHES), (Holds::Tip, DIALS_AND_FETCHES)];
    let (behind, block_sync, ahead_ledger, peers) = gateways_behind_and(DIALS_AND_FETCHES, &peers).await;
    let (without_blocks, serving) = (&peers[0], &peers[1]);
    let asked = || links(without_blocks).link_stats(behind.local_ip()).map_or(0, |stats| stats.served);
    let locators = locators_at_the_tip(&ahead_ledger);
    let communication = CountingGateway { gateway: behind.clone(), sent: AtomicUsize::new(0) };

    // Block sync knows that peer alone, and asks it over its link.
    block_sync.update_peer_locators(without_blocks.local_ip(), &locators, None).unwrap();
    block_sync.try_issuing_block_requests(&communication).await;
    eventually(SOON, "the peer answered and the requests were released", || {
        asked() > 0 && block_sync.num_outstanding_block_requests() == 0
    })
    .await;

    // It learns of the other peer. Its request loop runs as a node runs it.
    block_sync.update_peer_locators(serving.local_ip(), &locators, None).unwrap();
    run_request_loop_to_the_tip(&block_sync, &communication).await;

    // Every block came over the link of the other peer in three requests. The first peer was
    // asked for each chunk once at most, and no request went as a message.
    eventually(SOON, "the links counted every block", || counts(&behind).blocks == u64::from(TIP)).await;
    assert!((1..=3).contains(&asked()), "{}", asked());
    assert_eq!(counts(&behind).block_requests, 3 + asked());
    assert_eq!(communication.sent.load(Ordering::Relaxed), 0);
}

/// Runs the request loop of `block_sync` as a node runs it, until block sync has every block up
/// to `TIP`.
async fn run_request_loop_to_the_tip(block_sync: &BlockSync<CurrentNetwork>, communication: &CountingGateway) {
    let has_every_block = || (1..=TIP).all(|height| block_sync.peek_next_block(height).is_some());
    let (end, mut next_request_slot) = (Instant::now() + SOON, None);
    while !has_every_block() {
        assert!(Instant::now() < end, "block sync has not every block within {SOON:?}");
        let deadline = next_request_slot.map_or(end, |slot: Instant| slot.min(end));
        let _ = tokio::time::timeout_at(deadline.into(), block_sync.wait_for_peer_update()).await;
        next_request_slot = block_sync.try_issuing_block_requests(communication).await;
    }
}

/// A peer whose replies bring no block is not asked again for the wait after such a fetch, over
/// its link or as a message: a pass that knows no other peer waits for it, and block sync fetches
/// the chunks from another peer when it knows one.
#[tokio::test(flavor = "multi_thread")]
async fn the_chunks_of_a_peer_that_brings_no_block_go_to_another_peer() {
    // The first peer says that it is at the tip, and its reads fail: each reply ends before a block.
    let peers = [(Holds::TipUnread, DIALS_AND_FETCHES), (Holds::Tip, DIALS_AND_FETCHES)];
    let (behind, block_sync, ahead_ledger, peers) = gateways_behind_and(DIALS_AND_FETCHES, &peers).await;
    let (without_blocks, serving) = (&peers[0], &peers[1]);
    let asked = || links(without_blocks).link_stats(behind.local_ip()).map_or(0, |stats| stats.served);
    let locators = locators_at_the_tip(&ahead_ledger);
    let communication = CountingGateway { gateway: behind.clone(), sent: AtomicUsize::new(0) };

    // Block sync knows that peer alone, and asks it over its link.
    block_sync.update_peer_locators(without_blocks.local_ip(), &locators, None).unwrap();
    let first_pass = Instant::now();
    block_sync.try_issuing_block_requests(&communication).await;
    eventually(SOON, "the peer answered and the requests were released", || {
        asked() > 0 && block_sync.num_outstanding_block_requests() == 0
    })
    .await;
    let asked_at_first = asked();
    assert!((1..=3).contains(&asked_at_first), "{asked_at_first}");

    // The next pass asks nobody: it waits until the peer is asked again.
    let next_request_slot = block_sync.try_issuing_block_requests(&communication).await;
    let not_before = first_pass + NO_BLOCK_WAIT;
    assert!(next_request_slot.is_some_and(|slot| slot >= not_before), "{next_request_slot:?}, {not_before:?}");
    assert_eq!((block_sync.num_outstanding_block_requests(), asked()), (0, asked_at_first));

    // Block sync learns of the other peer, and has every block from it before that time.
    block_sync.update_peer_locators(serving.local_ip(), &locators, None).unwrap();
    run_request_loop_to_the_tip(&block_sync, &communication).await;
    assert!(Instant::now() < not_before, "the blocks came too late for this test to tell who was asked");
    eventually(SOON, "the links counted every block", || counts(&behind).blocks == u64::from(TIP)).await;
    assert_eq!((asked(), counts(&behind).block_requests), (asked_at_first, 3 + asked_at_first));
    assert_eq!(communication.sent.load(Ordering::Relaxed), 0);
}
