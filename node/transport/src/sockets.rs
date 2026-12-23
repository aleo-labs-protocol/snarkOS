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

//! The TCP streams of links and the options of their sockets.

use crate::{LinkConfig, link::Connector};

use socket2::SockRef;
use std::{
    io,
    net::{IpAddr, SocketAddr},
};
use tokio::net::{TcpSocket, TcpStream};

/// What the socket of every connection of a link is given before TLS: `TCP_NODELAY`, and on
/// Linux `TCP_USER_TIMEOUT` and `TCP_NOTSENT_LOWAT`. Linger stays as the system has it.
struct SocketOptions {
    #[cfg(target_os = "linux")]
    user_timeout: std::time::Duration,
    #[cfg(target_os = "linux")]
    notsent_lowat: u32,
}

impl SocketOptions {
    #[cfg(target_os = "linux")]
    fn of(config: &LinkConfig) -> Self {
        Self { user_timeout: config.user_timeout, notsent_lowat: config.notsent_lowat }
    }

    #[cfg(not(target_os = "linux"))]
    fn of(_config: &LinkConfig) -> Self {
        Self {}
    }

    /// Sets the options. Fails if one of them cannot be set.
    fn set(&self, socket: SockRef<'_>) -> io::Result<()> {
        socket.set_tcp_nodelay(true)?;
        #[cfg(target_os = "linux")]
        {
            socket.set_tcp_user_timeout(Some(self.user_timeout))?;
            socket.set_tcp_notsent_lowat(self.notsent_lowat)?;
        }
        Ok(())
    }
}

/// Makes the outbound streams of links over TCP.
pub struct Tcp {
    options: SocketOptions,
}

impl Tcp {
    pub(crate) fn new(config: &LinkConfig) -> Self {
        Self { options: SocketOptions::of(config) }
    }

    /// Gives an accepted socket its options.
    pub(crate) fn prepare(&self, stream: &TcpStream) -> io::Result<()> {
        self.options.set(SockRef::from(stream))
    }
}

impl Connector for Tcp {
    type Stream = TcpStream;

    /// Connects from `local_ip` if it is given, and fails if the socket cannot be bound to it.
    async fn connect(&self, peer: SocketAddr, local_ip: Option<IpAddr>) -> io::Result<TcpStream> {
        let socket = if peer.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
        if let Some(local_ip) = local_ip {
            socket.bind(SocketAddr::new(local_ip, 0))?;
        }
        self.options.set(SockRef::from(&socket))?;
        socket.connect(peer).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Budget,
        LinkEvent,
        Links,
        SetupFailure,
        test_helpers::{AdmitOnly, FakeIdentity, LINK_ECHO, LINK_ROUTES, LinkHandler, Seen, fake, is_up, soon},
    };

    use bytes::Bytes;
    use std::{net::Ipv4Addr, sync::Arc, time::Duration};
    use tokio::{io::AsyncReadExt, net::TcpListener};

    const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    /// A node over TCP: its links, with the settings `config`, what it has seen and its handler.
    struct TcpNode {
        links: Links<FakeIdentity>,
        seen: Arc<Seen>,
        handler: Arc<LinkHandler>,
    }

    fn tcp_node(n: u8, config: LinkConfig) -> TcpNode {
        let (seen, handler) = (Arc::new(Seen::default()), Arc::new(LinkHandler::default()));
        let admission = Arc::new(AdmitOnly((1..=9).map(|n| [n; 32]).collect()));
        let links =
            Links::new(fake(n), admission, handler.clone(), LINK_ROUTES, seen.clone(), Budget::default(), config)
                .unwrap();
        TcpNode { links, seen, handler }
    }

    /// A listener on a port of the loopback interface that the system chooses.
    async fn listener() -> (TcpListener, SocketAddr) {
        let listener = TcpListener::bind((LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        (listener, addr)
    }

    /// Hands every connection of `listener` to `links`, as the adapter of a node does.
    fn hand_over(listener: TcpListener, links: Links<FakeIdentity>) {
        tokio::spawn(async move {
            while let Ok((stream, addr)) = listener.accept().await {
                links.accept(stream, addr);
            }
        });
    }

    #[tokio::test]
    async fn the_dialers_first_bytes_are_a_client_hello() {
        let (listener, addr) = listener().await;
        let a = tcp_node(1, LinkConfig::new(4001, 21));
        a.links.open(addr, [2; 32], None);
        let (mut stream, _) = soon(listener.accept()).await.unwrap();
        let mut first = [0; 3];
        soon(stream.read_exact(&mut first)).await.unwrap();
        // A TLS handshake record, with the version that every TLS 1.3 client states.
        assert_eq!(first, [0x16, 0x03, 0x01]);
        soon(a.links.shutdown()).await;
    }

    #[tokio::test]
    async fn link_sockets_have_their_options() {
        let config =
            LinkConfig { user_timeout: Duration::from_secs(7), notsent_lowat: 32 * 1024, ..LinkConfig::new(4002, 21) };
        let check = |socket: SockRef<'_>| {
            assert!(socket.tcp_nodelay().unwrap());
            assert_eq!(socket.linger().unwrap(), None);
            #[cfg(target_os = "linux")]
            {
                assert_eq!(socket.tcp_user_timeout().unwrap(), Some(Duration::from_secs(7)));
                assert_eq!(socket.tcp_notsent_lowat().unwrap(), 32 * 1024);
            }
        };

        // A socket that the connector of the links dials.
        let (listener, addr) = listener().await;
        let b = tcp_node(2, config);
        let dialed = soon(b.links.connector().connect(addr, None)).await.unwrap();
        check(SockRef::from(&dialed));

        // A socket that the links accept: what is read is a second handle of that socket.
        let (accepted, from) = soon(listener.accept()).await.unwrap();
        let handle = SockRef::from(&accepted).try_clone().unwrap();
        assert!(!handle.tcp_nodelay().unwrap());
        b.links.accept(accepted, from);
        check(SockRef::from(&handle));
        soon(b.links.shutdown()).await;
    }

    #[tokio::test]
    async fn the_dial_leaves_from_the_given_ip() {
        let (listener, addr) = listener().await;
        let a = tcp_node(1, LinkConfig::new(4001, 21));
        let locals: &[IpAddr] = if cfg!(target_os = "linux") {
            &[LOCALHOST, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))]
        } else {
            &[LOCALHOST]
        };
        for local_ip in locals {
            a.links.open(addr, [2; 32], Some(*local_ip));
            let (_stream, from) = soon(listener.accept()).await.unwrap();
            assert_eq!(from.ip(), *local_ip);
            a.links.close(addr);
        }

        // An IP that this host does not have: nothing is dialed from another one.
        let failed = a.seen.len();
        a.links.open(addr, [2; 32], Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));
        let unbound = |event: &LinkEvent<FakeIdentity>| {
            let why = match event {
                LinkEvent::SetupFailed { dialed: true, why, .. } => Some(why),
                _ => None,
            };
            matches!(why, Some(SetupFailure::Connect(io::ErrorKind::AddrNotAvailable)))
        };
        a.seen.wait(1, unbound).await;
        assert!(tokio::time::timeout(Duration::from_millis(500), listener.accept()).await.is_err());
        assert!(a.seen.len() > failed);
        soon(a.links.shutdown()).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn peers_of_one_ip_link_at_once() {
        let (accepting, addr) = listener().await;
        let acceptor = tcp_node(5, LinkConfig::new(addr.port(), 21));
        hand_over(accepting, acceptor.links.clone());
        // Four nodes of this host, each with a listener port of its own.
        let mut dialers = Vec::new();
        for n in 1..=4 {
            let (own, own_addr) = listener().await;
            dialers.push((tcp_node(n, LinkConfig::new(own_addr.port(), 21)), own));
        }
        for (dialer, _) in &dialers {
            dialer.links.open(addr, [5; 32], Some(LOCALHOST));
        }
        acceptor.seen.wait(4, is_up).await;
        // No connection was turned away, and no attempt failed.
        assert_eq!(acceptor.seen.len(), 4, "{}", acceptor.seen.text());
        for (dialer, _) in &dialers {
            dialer.seen.wait(1, is_up).await;
            assert_eq!(dialer.seen.len(), 1, "{}", dialer.seen.text());
            soon(dialer.links.shutdown()).await;
        }
        soon(acceptor.links.shutdown()).await;
        assert_eq!(acceptor.links.gauges(), acceptor.links.at_rest());
    }

    #[tokio::test]
    async fn a_link_over_tcp_carries_requests_both_ways() {
        let ((listener_a, addr_a), (listener_b, addr_b)) = (listener().await, listener().await);
        let a = tcp_node(1, LinkConfig::new(addr_a.port(), 21));
        let b = tcp_node(2, LinkConfig::new(addr_b.port(), 21));
        hand_over(listener_a, a.links.clone());
        hand_over(listener_b, b.links.clone());

        a.links.open(addr_b, [2; 32], Some(LOCALHOST));
        a.seen.wait(1, is_up).await;
        b.seen.wait(1, is_up).await;
        for (from, to, served) in [(&a, addr_b, &b), (&b, addr_a, &a)] {
            let echo = async { from.links.request(to, &LINK_ECHO, Bytes::from_static(b"ping")).await?.collect().await };
            assert_eq!(soon(echo).await.unwrap(), [&b"ping"[..]]);
            assert_eq!(served.handler.calls.lock().unwrap().len(), 1);
        }
        soon(a.links.shutdown()).await;
        soon(b.links.shutdown()).await;
    }
}
