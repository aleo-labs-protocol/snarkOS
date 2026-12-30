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

//! The admission of a listener's peer pool.

use super::identity::AccountIdentity;

use snarkos_node_network::{ConnectedPeer, ConnectionMode, NodeType, Peer, PeerPoolHandling};
use snarkos_node_transport::Admission;
use snarkvm::prelude::{Address, Network};

use std::net::{IpAddr, SocketAddr};

/// Whether a node of type `own` keeps a link to a peer of type `peer` that is connected to it in
/// `mode`: a client to clients and validators, a validator to clients on its router and to
/// validators on its gateway. Both ends of a connection answer alike.
pub fn gets_link(mode: ConnectionMode, own: NodeType, peer: NodeType) -> bool {
    use NodeType::{Client, Validator};
    match mode {
        ConnectionMode::Router => matches!((own, peer), (Client, Client) | (Client, Validator) | (Validator, Client)),
        ConnectionMode::Gateway => own == Validator && peer == Validator,
    }
}

/// Whether a node of type `own` keeps a link to the connected `peer`: the peer said in its handshake
/// that it accepts links, and is of a type that gets one (see [`gets_link`]). A link is opened only
/// to such a peer, and taken only from one.
pub fn links_with<N: Network>(own: NodeType, peer: &ConnectedPeer<N>) -> bool {
    peer.accepts_links && gets_link(peer.connection_mode, own, peer.node_type)
}

/// Admits the links of the peers that a listener's pool holds as connected.
///
/// A peer is in the pool as connected only after the listener's handshake has accepted it, and
/// the listener demotes it before it tells of the disconnect, so this stops admitting a peer
/// before its link is closed.
pub struct PoolAdmission<P>(P);

impl<P> PoolAdmission<P> {
    /// The admission of the listener with `pool`.
    pub fn new(pool: P) -> Self {
        Self(pool)
    }
}

impl<N: Network, P: PeerPoolHandling<N> + Send + Sync + 'static> Admission<AccountIdentity<N>> for PoolAdmission<P> {
    /// Whether a connection of the listener is with a peer at `ip` that this node keeps a link to
    /// (see [`links_with`]), and `ip` is not banned. Another peer thus cannot make the node set a
    /// connection up.
    fn admit_ip(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        // The ban list holds an IP in the form it was banned in.
        let mapped = match ip {
            IpAddr::V4(ip) => IpAddr::V6(ip.to_ipv6_mapped()),
            IpAddr::V6(_) => ip,
        };
        let (pool, tcp) = (&self.0, self.0.tcp());
        if tcp.banned_peers().is_ip_banned(&ip) || tcp.banned_peers().is_ip_banned(&mapped) {
            return false;
        }
        // From the listener's connections, of which there are few: the pool also holds every
        // candidate. The two locks are taken one after the other.
        let connections = tcp.connected_addrs().into_iter().filter(|addr| addr.ip().to_canonical() == ip);
        let peers: Vec<_> = {
            let resolver = pool.resolver().read();
            connections.filter_map(|addr| resolver.get_listener(addr)).collect()
        };
        let own = pool.node_type();
        let held = pool.peer_pool().read();
        peers
            .iter()
            .filter_map(|peer_ip| held.get(peer_ip).and_then(Peer::as_connected))
            .any(|peer| links_with(own, peer))
    }

    /// Whether the pool holds a connected peer at `listener_addr` with `address` that this node
    /// keeps a link to (see [`links_with`]).
    fn admit_peer(&self, listener_addr: SocketAddr, address: &Address<N>) -> bool {
        let own = self.0.node_type();
        // The pool holds a peer at its address in the form the connection had: a listener on
        // `[::]` sees an IPv4 peer at a mapped address.
        let mapped = match listener_addr.ip() {
            IpAddr::V4(ip) => Some(SocketAddr::new(ip.to_ipv6_mapped().into(), listener_addr.port())),
            IpAddr::V6(_) => None,
        };
        let pool = self.0.peer_pool().read();
        let held = [Some(listener_addr), mapped].into_iter().flatten().filter_map(|addr| pool.get(&addr));
        held.filter_map(Peer::as_connected).any(|peer| peer.aleo_addr == *address && links_with(own, peer))
    }
}

#[cfg(test)]
pub(crate) mod test_helpers {
    pub(crate) use crate::links::route::test_helpers::eventually_within as eventually;

    use snarkos_node_network::{NodeType, PeerPoolHandling};
    use snarkos_node_router::{
        messages::Message,
        test_helpers::{TestRouter, router_at_version},
    };
    use snarkos_node_tcp::{
        P2P,
        protocols::{Disconnect, Handshake, Reading, Writing},
    };
    use snarkvm::prelude::{MainnetV0, TestRng};

    use std::{net::SocketAddr, time::Duration};

    pub(crate) type CurrentNetwork = MainnetV0;

    /// The message version of the routers below: its sender accepts links. The version of a test
    /// build is lower.
    pub(crate) const LINK_VERSION: u32 = Message::<CurrentNetwork>::LINK_MESSAGE_VERSION;

    /// A router of `node_type` in dev mode that sends `LINK_VERSION`.
    pub(crate) async fn router(node_type: NodeType, max_peers: u16, rng: &mut TestRng) -> TestRouter<CurrentNetwork> {
        router_at_version(LINK_VERSION, node_type, 0, max_peers, &[], false, true, rng).await
    }

    /// A client router that sends `LINK_VERSION`, on a port of the system's choice.
    pub(crate) async fn client(max_peers: u16, rng: &mut TestRng) -> TestRouter<CurrentNetwork> {
        router(NodeType::Client, max_peers, rng).await
    }

    /// A client router of a build that does not accept links: it sends the version below
    /// `LINK_VERSION`.
    pub(crate) async fn client_without_links(max_peers: u16, rng: &mut TestRng) -> TestRouter<CurrentNetwork> {
        router_at_version(LINK_VERSION - 1, NodeType::Client, 0, max_peers, &[], false, true, rng).await
    }

    /// Enables the protocols and the listener of `router`, on a port of the system's choice.
    pub(crate) async fn start(router: &TestRouter<CurrentNetwork>) {
        router.enable_handshake().await;
        router.enable_reading().await;
        router.enable_writing().await;
        router.enable_disconnect().await;
        router.tcp().enable_listener().await.unwrap();
    }

    /// Whether `router` holds the peer at `peer_ip` as connected, and its TCP stack the connection:
    /// a handshake marks its peer as connected a moment before the stack holds the connection, and
    /// until then the IP is not admitted.
    pub(crate) fn holds(router: &TestRouter<CurrentNetwork>, peer_ip: SocketAddr) -> bool {
        let connection = router.resolve_to_ambiguous(peer_ip);
        router.is_connected(peer_ip) && connection.is_some_and(|addr| router.tcp().is_connected(addr))
    }

    /// Connects `dialer` to `acceptor`, and returns once each holds the other as connected.
    pub(crate) async fn connect(dialer: &TestRouter<CurrentNetwork>, acceptor: &TestRouter<CurrentNetwork>) {
        let (dialer_addr, acceptor_addr) = (dialer.local_ip(), acceptor.local_ip());
        dialer.connect(acceptor_addr).expect("the dial was refused").await.unwrap().unwrap();
        let connected = || holds(dialer, acceptor_addr) && holds(acceptor, dialer_addr);
        eventually(Duration::from_secs(10), "both routers are connected", connected).await;
    }

    /// Ends the connection of `router` to `peer`, and returns once neither holds the other as
    /// connected.
    pub(crate) async fn disconnect(router: &TestRouter<CurrentNetwork>, peer: &TestRouter<CurrentNetwork>) {
        let (router_addr, peer_addr) = (router.local_ip(), peer.local_ip());
        assert!(router.disconnect(peer_addr).await.unwrap());
        let disconnected = || !router.is_connected(peer_addr) && !peer.is_connected(router_addr);
        eventually(Duration::from_secs(10), "both routers are disconnected", disconnected).await;
    }
}

#[cfg(test)]
mod tests {
    use super::{
        test_helpers::{CurrentNetwork, client, client_without_links, connect, disconnect, router, start},
        *,
    };

    use snarkos_node_router::test_helpers::TestRouter;
    use snarkos_node_tcp::P2P;
    use snarkvm::prelude::TestRng;

    use std::net::Ipv4Addr;

    const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    const MAPPED_LOCALHOST: IpAddr = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());

    fn admission(router: &TestRouter<CurrentNetwork>) -> PoolAdmission<TestRouter<CurrentNetwork>> {
        PoolAdmission::new(router.clone())
    }

    #[test]
    fn links_go_to_clients_and_between_validators_on_the_gateway() {
        use ConnectionMode::{Gateway, Router};
        use NodeType::{BootstrapClient, Client, Prover, Validator};
        let types = [Client, Prover, Validator, BootstrapClient];
        for (own, peer) in types.into_iter().flat_map(|own| types.map(|peer| (own, peer))) {
            let on_router = matches!((own, peer), (Client, Client) | (Client, Validator) | (Validator, Client));
            assert_eq!(gets_link(Router, own, peer), on_router, "{own:?} to {peer:?} on the router");
            assert_eq!(gets_link(Router, own, peer), gets_link(Router, peer, own));
            let on_gateway = own == Validator && peer == Validator;
            assert_eq!(gets_link(Gateway, own, peer), on_gateway, "{own:?} to {peer:?} on the gateway");
        }
    }

    /// A peer whose version says that it accepts no links is not admitted, and neither is its IP:
    /// a node of a build below the link version, whatever its type.
    #[tokio::test]
    async fn a_connected_peer_that_does_not_accept_links_is_not_admitted() {
        let rng = &mut TestRng::default();
        let (node, peer) = (client(4, rng).await, client_without_links(4, rng).await);
        start(&node).await;
        start(&peer).await;
        connect(&peer, &node).await;

        let held = node.get_connected_peer(peer.local_ip()).unwrap();
        assert!(!held.accepts_links && gets_link(held.connection_mode, node.node_type(), held.node_type));
        assert!(!links_with(node.node_type(), &held));
        assert!(!admission(&node).admit_peer(peer.local_ip(), &peer.address()));
        assert!(!admission(&node).admit_ip(LOCALHOST));
    }

    #[tokio::test]
    async fn a_connected_peer_is_admitted_at_its_listener_address_with_its_address() {
        let rng = &mut TestRng::default();
        let (dialer, acceptor, stranger) = (client(4, rng).await, client(4, rng).await, client(4, rng).await);
        for router in [&dialer, &acceptor, &stranger] {
            start(router).await;
        }
        let (dialer_addr, acceptor_addr) = (dialer.local_ip(), acceptor.local_ip());
        let ends = [(&dialer, acceptor_addr, &acceptor), (&acceptor, dialer_addr, &dialer)];

        // Nothing is admitted before a connection.
        for (router, peer_addr, peer) in ends {
            assert!(!admission(router).admit_ip(LOCALHOST));
            assert!(!admission(router).admit_peer(peer_addr, &peer.address()));
        }

        connect(&dialer, &acceptor).await;

        for (router, peer_addr, peer) in ends {
            let admission = admission(router);
            assert!(admission.admit_ip(LOCALHOST));
            assert!(admission.admit_ip(MAPPED_LOCALHOST));
            assert!(!admission.admit_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))));
            assert!(admission.admit_peer(peer_addr, &peer.address()));
            // Another address at the peer's listener address.
            assert!(!admission.admit_peer(peer_addr, &stranger.address()));
            assert!(!admission.admit_peer(peer_addr, &router.address()));
            // The peer's address at another listener address.
            assert!(!admission.admit_peer(stranger.local_ip(), &peer.address()));
        }
        // The acceptor admits the dialer at the port of its listener, not at the port it dialed from.
        let connected_addr = acceptor.resolve_to_ambiguous(dialer_addr).unwrap();
        assert_ne!(connected_addr, dialer_addr);
        assert!(!admission(&acceptor).admit_peer(connected_addr, &dialer.address()));

        // A banned IP is not admitted, in whichever form it was banned.
        for banned in [LOCALHOST, MAPPED_LOCALHOST] {
            dialer.tcp().banned_peers().update_ip_ban(banned);
            assert!(!admission(&dialer).admit_ip(LOCALHOST));
            dialer.tcp().banned_peers().remove_old_bans(0);
            assert!(admission(&dialer).admit_ip(LOCALHOST));
        }

        // Nothing is admitted once the peer is demoted.
        disconnect(&dialer, &acceptor).await;
        for (router, peer_addr, peer) in ends {
            assert!(!admission(router).admit_ip(LOCALHOST));
            assert!(!admission(router).admit_peer(peer_addr, &peer.address()));
        }
    }

    /// A listener on `[::]` sees an IPv4 peer at a mapped address; the links ask with the IPv4
    /// address.
    #[tokio::test]
    async fn a_peer_that_the_pool_holds_at_a_mapped_address_is_admitted() {
        let rng = &mut TestRng::default();
        let (node, peer) = (client(4, rng).await, client(4, rng).await);
        let (held_at, connected_addr) =
            (SocketAddr::new(MAPPED_LOCALHOST, 4130), SocketAddr::new(MAPPED_LOCALHOST, 50_000));
        let mut held = Peer::new_connecting(held_at, false);
        held.upgrade_to_connected(
            connected_addr,
            4130,
            peer.address(),
            NodeType::Client,
            0,
            None,
            ConnectionMode::Router,
            true,
        );
        node.peer_pool().write().insert(held_at, held);

        let admission = admission(&node);
        assert!(admission.admit_peer(SocketAddr::new(LOCALHOST, 4130), &peer.address()));
        assert!(!admission.admit_peer(SocketAddr::new(LOCALHOST, 4130), &node.address()));
        assert!(!admission.admit_peer(SocketAddr::new(LOCALHOST, 4131), &peer.address()));
    }

    /// A peer of another type than a client or a validator gets no link, whatever version it sends.
    #[tokio::test]
    async fn a_connected_prover_is_not_admitted() {
        let rng = &mut TestRng::default();
        let (node, peer, other) = (client(4, rng).await, router(NodeType::Prover, 4, rng).await, client(4, rng).await);
        let bootstrap = router(NodeType::BootstrapClient, 4, rng).await;
        for router in [&node, &peer, &other, &bootstrap] {
            start(router).await;
        }
        connect(&peer, &node).await;
        connect(&bootstrap, &node).await;

        for peer in [&peer, &bootstrap] {
            assert!(node.get_connected_peer(peer.local_ip()).unwrap().accepts_links);
            assert!(!admission(&node).admit_peer(peer.local_ip(), &peer.address()));
            assert!(!admission(peer).admit_peer(node.local_ip(), &node.address()));
        }
        // Nor is its IP, at either end: a connection from it is not set up.
        assert!(!admission(&node).admit_ip(LOCALHOST));
        assert!(!admission(&peer).admit_ip(LOCALHOST));

        // The IP is admitted once a peer that gets a link is at it.
        connect(&other, &node).await;
        assert!(admission(&node).admit_ip(LOCALHOST));
        assert!(!admission(&peer).admit_ip(LOCALHOST));
    }
}
