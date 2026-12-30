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

//! Sets up one connection: TLS 1.3, then a hello from each end, within a deadline.

use crate::{
    Admission,
    Identity,
    Role,
    TlsConfigs,
    hello::{self, Hello, Who},
    tls::{self, EXPORTER_BYTES},
};

use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    task::spawn_blocking,
    time::timeout,
};
use tokio_rustls::TlsStream;

/// What one node needs to set up connections.
pub(crate) struct Setup<I: Identity> {
    /// Signs this node's hellos.
    pub identity: Arc<I>,
    /// The TLS configurations.
    pub tls: TlsConfigs,
    /// This node's listener port, sent in its hello.
    pub listener_port: u16,
    /// The time limit for TLS and both hellos together.
    pub deadline: Duration,
}

/// A connection whose peer this end has authenticated.
pub(crate) struct Established<S, I: Identity> {
    /// The encrypted stream, ready for the protocol above it.
    pub stream: TlsStream<S>,
    /// Which end sends requests on it.
    pub role: Role,
    /// The id of the link it belongs to.
    pub link_id: [u8; 16],
    /// The peer's verified address.
    pub peer_address: I::Address,
    /// The listener port the peer stated.
    pub peer_listener_port: u16,
    /// Whether this end dialed.
    pub dialed: bool,
}

impl<S, I: Identity> Established<S, I> {
    /// Whether this end is the HTTP/2 client.
    pub fn sends_requests(&self) -> bool {
        (self.role == Role::Forward) == self.dialed
    }
}

/// Why a connection was not set up.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SetupError {
    /// The setup did not finish within the deadline.
    #[error("the setup timed out")]
    Timeout,
    /// The connection failed.
    #[error("IO: {0}")]
    Io(io::Error),
    /// TLS failed, during the handshake or after it, or could not be configured.
    #[error("TLS: {0}")]
    Tls(String),
    /// The peer did not negotiate the link protocol.
    #[error("the peer did not negotiate the link protocol")]
    Alpn,
    /// A hello of this many bytes is above `MAX_HELLO_BYTES`.
    #[error("a hello of {0} bytes is too large")]
    HelloTooLarge(usize),
    /// The hello cannot be parsed.
    #[error("malformed hello: {0}")]
    HelloMalformed(&'static str),
    /// The hello has a version this node does not accept.
    #[error("hello version {0} is not accepted")]
    HelloVersion(u16),
    /// The hello's signature is not its sender's signature for this connection and direction.
    #[error("the hello's signature is invalid")]
    BadSignature,
    /// The acceptor answered with another role than the dialer chose.
    #[error("the acceptor answered with another role")]
    RoleMismatch,
    /// The acceptor answered with another link id than the dialer chose.
    #[error("the acceptor answered with another link id")]
    LinkIdMismatch,
    /// The acceptor proved another address than the one the dialer expected.
    #[error("the acceptor is not the expected peer")]
    UnexpectedAddress,
    /// This node's admission refused the dialer.
    #[error("the peer is not admitted")]
    NotAdmitted,
}

/// `tokio-rustls` reports a TLS failure as an IO error that wraps it.
impl From<io::Error> for SetupError {
    fn from(error: io::Error) -> Self {
        match error.get_ref().and_then(|inner| inner.downcast_ref::<rustls::Error>()) {
            Some(tls) => Self::Tls(tls.to_string()),
            None => Self::Io(error),
        }
    }
}

/// Sets up a connection this node dialed. Fails unless the peer proves `expected`.
pub(crate) async fn dial<S, I>(
    setup: &Setup<I>,
    io: S,
    role: Role,
    link_id: [u8; 16],
    expected: &I::Address,
) -> Result<Established<S, I>, SetupError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    I: Identity,
{
    within(setup.deadline, async {
        let mut stream = tls::connect(&setup.tls, io).await?;
        let exporter = tls::exporter(stream.get_ref().1)?;

        send_hello(setup, &mut stream, Who::Dialer, exporter, role, link_id).await?;
        let hello = receive_hello::<_, I>(&mut stream, Who::Acceptor, exporter).await?;

        if hello.role != role {
            return Err(SetupError::RoleMismatch);
        }
        if hello.link_id != link_id {
            return Err(SetupError::LinkIdMismatch);
        }
        if hello.address != *expected {
            return Err(SetupError::UnexpectedAddress);
        }
        Ok(established(stream.into(), hello, true))
    })
    .await
}

/// Sets up a connection this node accepted from `peer_ip`.
pub(crate) async fn accept<S, I, A>(
    setup: &Setup<I>,
    io: S,
    peer_ip: IpAddr,
    admission: &A,
) -> Result<Established<S, I>, SetupError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    I: Identity,
    A: Admission<I>,
{
    within(setup.deadline, async {
        let mut stream = tls::accept(&setup.tls, io).await?;
        let exporter = tls::exporter(stream.get_ref().1)?;

        let hello = receive_hello::<_, I>(&mut stream, Who::Dialer, exporter).await?;
        // This node signs nothing for a peer it does not admit.
        if !admission.admit_peer(SocketAddr::new(peer_ip, hello.listener_port), &hello.address) {
            return Err(SetupError::NotAdmitted);
        }
        send_hello(setup, &mut stream, Who::Acceptor, exporter, hello.role, hello.link_id).await?;

        Ok(established(stream.into(), hello, false))
    })
    .await
}

/// Runs `setup` under the one deadline that covers every step of it.
async fn within<T>(deadline: Duration, setup: impl Future<Output = Result<T, SetupError>>) -> Result<T, SetupError> {
    timeout(deadline, setup).await.unwrap_or(Err(SetupError::Timeout))
}

/// Signs this node's hello on a blocking thread and sends it.
async fn send_hello<S, I>(
    setup: &Setup<I>,
    stream: &mut S,
    who: Who,
    exporter: [u8; EXPORTER_BYTES],
    role: Role,
    link_id: [u8; 16],
) -> Result<(), SetupError>
where
    S: AsyncWrite + Unpin,
    I: Identity,
{
    let (identity, listener_port) = (setup.identity.clone(), setup.listener_port);
    let hello = blocking(move || hello::encode(&*identity, who, &exporter, role, link_id, listener_port)).await?;
    hello::write_hello(stream, &hello).await
}

/// Reads the peer's hello and verifies it on a blocking thread.
async fn receive_hello<S, I>(
    stream: &mut S,
    who: Who,
    exporter: [u8; EXPORTER_BYTES],
) -> Result<Hello<I::Address>, SetupError>
where
    S: AsyncRead + Unpin,
    I: Identity,
{
    let bytes = hello::read_hello(stream).await?;
    blocking(move || hello::decode::<I>(&bytes, who, &exporter)).await?
}

async fn blocking<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Result<T, SetupError> {
    spawn_blocking(work).await.map_err(|error| SetupError::Io(io::Error::other(error.to_string())))
}

fn established<S, I: Identity>(stream: TlsStream<S>, hello: Hello<I::Address>, dialed: bool) -> Established<S, I> {
    Established {
        stream,
        role: hello.role,
        link_id: hello.link_id,
        peer_address: hello.address,
        peer_listener_port: hello.listener_port,
        dialed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_helpers::{AdmitOnly, FakeIdentity, IP, LINK, assert_data_flows_both_ways, fake, setup};

    use snarkos_utilities::locks::parking_lot::Mutex;

    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio_rustls::server;

    type Outcome = Result<Established<DuplexStream, FakeIdentity>, SetupError>;

    /// The address of `fake(2)`, the acceptor in these tests.
    const ACCEPTOR: [u8; 32] = [2; 32];

    /// As `setup`, with a deadline short enough to wait out.
    fn hasty(n: u8, deadline: Duration) -> Setup<FakeIdentity> {
        Setup { deadline, ..setup(n) }
    }

    /// Admits `fake(1)`, the dialer in these tests.
    fn admit_dialer() -> AdmitOnly {
        AdmitOnly(vec![[1; 32]])
    }

    /// `fake(1)` dials, expecting `expected`; `fake(2)` accepts and asks `admission`.
    async fn connect(role: Role, expected: &[u8; 32], admission: &impl Admission<FakeIdentity>) -> (Outcome, Outcome) {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (d, s) = (setup(1), setup(2));
        tokio::join!(dial(&d, a, role, LINK, expected), accept(&s, b, IP, admission))
    }

    /// An acceptor driven by hand: TLS, then the dialer's hello, which it verifies. It sends nothing.
    async fn accept_by_hand(
        setup: &Setup<FakeIdentity>,
        io: DuplexStream,
    ) -> (server::TlsStream<DuplexStream>, [u8; EXPORTER_BYTES], Hello<[u8; 32]>) {
        let mut stream = tls::accept(&setup.tls, io).await.unwrap();
        let exporter = tls::exporter(stream.get_ref().1).unwrap();
        let hello = receive_hello::<_, FakeIdentity>(&mut stream, Who::Dialer, exporter).await.unwrap();
        (stream, exporter, hello)
    }

    #[tokio::test]
    async fn both_roles_establish() {
        for role in [Role::Forward, Role::Reverse] {
            let (dialed, accepted) = connect(role, &ACCEPTOR, &admit_dialer()).await;
            let (dialed, accepted) = (dialed.unwrap(), accepted.unwrap());
            assert_eq!((dialed.role, accepted.role), (role, role));
            assert_eq!((dialed.link_id, accepted.link_id), ([9; 16], [9; 16]));
            assert_eq!(dialed.peer_address, fake(2).address());
            assert_eq!(accepted.peer_address, fake(1).address());
            assert_eq!((dialed.peer_listener_port, accepted.peer_listener_port), (4002, 4001));
            assert_eq!((dialed.dialed, accepted.dialed), (true, false));
        }
    }

    #[tokio::test]
    async fn established_stream_carries_data() {
        let (dialed, accepted) = connect(Role::Forward, &ACCEPTOR, &admit_dialer()).await;
        assert_data_flows_both_ways(&mut dialed.unwrap().stream, &mut accepted.unwrap().stream).await;
    }

    #[tokio::test]
    async fn dialer_refuses_an_unexpected_address() {
        let (dialed, _accepted) = connect(Role::Forward, &[3; 32], &admit_dialer()).await;
        assert!(matches!(dialed, Err(SetupError::UnexpectedAddress)));
    }

    #[tokio::test]
    async fn refused_peer_gets_no_hello() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (d, s) = (setup(1), setup(2));
        let admit = AdmitOnly(vec![]);
        // The dialer by hand: TLS, its hello, then everything the acceptor sends until it hangs up.
        let dialer = async {
            let mut stream = tls::connect(&d.tls, a).await.unwrap();
            let exporter = tls::exporter(stream.get_ref().1).unwrap();
            send_hello(&d, &mut stream, Who::Dialer, exporter, Role::Forward, LINK).await.unwrap();
            let mut received = Vec::new();
            let _ = stream.read_to_end(&mut received).await;
            received
        };
        let (accepted, received) = tokio::join!(accept(&s, b, IP, &admit), dialer);
        assert!(matches!(accepted, Err(SetupError::NotAdmitted)));
        assert!(received.is_empty());
    }

    #[tokio::test]
    async fn admission_sees_the_peer_listener_address() {
        struct Recorder(Mutex<Vec<(SocketAddr, [u8; 32])>>);
        impl Admission<FakeIdentity> for Recorder {
            fn admit_ip(&self, _ip: IpAddr) -> bool {
                true
            }

            fn admit_peer(&self, listener_addr: SocketAddr, address: &[u8; 32]) -> bool {
                self.0.lock().push((listener_addr, *address));
                true
            }
        }

        let recorder = Recorder(Mutex::new(Vec::new()));
        let (dialed, accepted) = connect(Role::Forward, &ACCEPTOR, &recorder).await;
        assert!(dialed.is_ok() && accepted.is_ok());
        assert_eq!(*recorder.0.lock(), vec![(SocketAddr::new(IP, 4001), fake(1).address())]);
    }

    #[tokio::test]
    async fn silent_before_tls_times_out() {
        // The other end of each stream stays open and writes nothing.
        let (a, _silent_acceptor) = tokio::io::duplex(64 * 1024);
        let (_silent_dialer, b) = tokio::io::duplex(64 * 1024);
        let deadline = Duration::from_millis(200);
        let (d, s, admit) = (hasty(1, deadline), hasty(2, deadline), admit_dialer());
        let started = Instant::now();
        let (dialed, accepted) = tokio::join!(dial(&d, a, Role::Forward, LINK, &ACCEPTOR), accept(&s, b, IP, &admit));
        assert!(matches!(dialed, Err(SetupError::Timeout)));
        assert!(matches!(accepted, Err(SetupError::Timeout)));
        assert!((Duration::from_millis(150)..Duration::from_secs(2)).contains(&started.elapsed()));
    }

    #[tokio::test]
    async fn silent_after_tls_times_out() {
        // `accept` faces a dialer that completes TLS and sends no hello; `dial` faces an acceptor that
        // completes TLS, reads the dialer's hello and never answers. Both silent ends stay open. The
        // deadline leaves time for the steps before the silence.
        let (a1, b1) = tokio::io::duplex(64 * 1024);
        let (a2, b2) = tokio::io::duplex(64 * 1024);
        let deadline = Duration::from_secs(1);
        let (d, s, admit) = (hasty(1, deadline), hasty(2, deadline), admit_dialer());
        let started = Instant::now();
        let (accepted, silent_dialer, dialed, _silent_acceptor) = tokio::join!(
            accept(&s, b1, IP, &admit),
            tls::connect(&d.tls, a1),
            dial(&d, a2, Role::Forward, LINK, &ACCEPTOR),
            accept_by_hand(&s, b2),
        );
        assert!(silent_dialer.is_ok());
        assert!(matches!(accepted, Err(SetupError::Timeout)));
        assert!(matches!(dialed, Err(SetupError::Timeout)));
        assert!((Duration::from_millis(900)..Duration::from_secs(5)).contains(&started.elapsed()));
    }

    #[tokio::test]
    async fn acceptor_echo_must_match() {
        // An acceptor that signs a valid hello with `role` and `link_id`, whatever the dialer sent.
        async fn answer(role: Role, link_id: [u8; 16]) -> Outcome {
            let (a, b) = tokio::io::duplex(64 * 1024);
            let (d, s) = (setup(1), setup(2));
            let acceptor = async {
                let (mut stream, exporter, _hello) = accept_by_hand(&s, b).await;
                send_hello(&s, &mut stream, Who::Acceptor, exporter, role, link_id).await.unwrap();
                stream
            };
            tokio::join!(dial(&d, a, Role::Forward, LINK, &ACCEPTOR), acceptor).0
        }

        assert!(answer(Role::Forward, LINK).await.is_ok());
        assert!(matches!(answer(Role::Reverse, LINK).await, Err(SetupError::RoleMismatch)));
        assert!(matches!(answer(Role::Forward, [8; 16]).await, Err(SetupError::LinkIdMismatch)));
    }

    #[tokio::test]
    async fn garbage_instead_of_tls_fails() {
        let (mut a, b) = tokio::io::duplex(64 * 1024);
        a.write_all(&[0u8; 64]).await.unwrap();
        let started = Instant::now();
        let accepted = accept(&setup(2), b, IP, &admit_dialer()).await;
        assert!(matches!(accepted, Err(SetupError::Tls(_))));
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}
