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

use crate::{
    ConnectionMode,
    NodeType,
    PeerPoolHandling,
    Router,
    messages::{
        ChallengeRequest,
        ChallengeResponse,
        Disconnect,
        DisconnectReason,
        FRAME_LENGTH_PREFIX_SIZE,
        Message,
        MessageCodec,
        MessageTrait,
        frame_body_size,
    },
};
use snarkos_node_network::{ConnectingPeerGuard, get_repo_commit_hash, log_repo_sha_comparison};
use snarkos_node_tcp::{ConnectError, ConnectionSide, P2P, Tcp};
use snarkvm::{
    ledger::narwhal::Data,
    prelude::{Address, ConsensusVersion, Field, Network, block::Header},
};

use anyhow::{Result, anyhow};
use futures::TryStreamExt;

use std::{io, net::SocketAddr};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use tokio_util::{
    bytes::BytesMut,
    codec::{Decoder, Encoder},
};

impl<N: Network> P2P for Router<N> {
    /// Returns a reference to the TCP instance.
    fn tcp(&self) -> &Tcp {
        &self.tcp
    }
}

/// A macro unwrapping the expected handshake message or returning an error for unexpected messages.
#[macro_export]
macro_rules! expect_message {
    ($msg_ty:path, $framed:expr, $peer_addr:expr) => {{
        match $framed.try_next().await? {
            // Received the expected message, proceed.
            Some($msg_ty(data)) => {
                trace!("Received '{}' from '{}'", data.name(), $peer_addr);
                data
            }
            // Received a disconnect message, abort.
            Some(Message::Disconnect($crate::messages::Disconnect { reason })) => {
                return Err(ConnectError::other(format!("'{}' disconnected with reason \"{reason}\"", $peer_addr)));
            }
            // Received an unexpected message, abort.
            Some(ty) => {
                return Err(ConnectError::other(format!(
                    "'{}' did not follow the handshake protocol: received {:?} instead of {}",
                    $peer_addr,
                    ty.name(),
                    stringify!($msg_ty),
                )));
            }
            // Received nothing.
            None => return Err(ConnectError::IoError(io::ErrorKind::BrokenPipe.into())),
        }
    }};
}

/// A codec that a [`HandshakeStream`] can decode with.
///
/// Each of its frames starts with a little-endian length prefix of [`FRAME_LENGTH_PREFIX_SIZE`]
/// bytes, which gives the size of the frame's body. Its decoder may take a whole frame and return
/// nothing, if it does not handle that kind of message.
pub trait HandshakeCodec: Decoder<Error = io::Error> {
    /// Returns the largest size in bytes that this codec accepts for the body of a frame.
    fn max_frame_length(&self) -> usize;
}

impl<N: Network> HandshakeCodec for MessageCodec<N> {
    fn max_frame_length(&self) -> usize {
        MessageCodec::max_frame_length(self)
    }
}

/// A connection's stream for the duration of the handshake.
///
/// The connection's reader takes over the stream after the handshake, with a buffer of its own. A
/// peer may send its first message directly behind its last handshake message, and bytes that the
/// handshake read beyond that message would be lost to the reader. This type therefore reads each
/// message exactly, where a `Framed` reads whatever the socket holds.
pub struct HandshakeStream<'a, C> {
    stream: &'a mut TcpStream,
    codec: C,
    /// The bytes that were taken from the stream before this type got it, and that no message has
    /// used yet.
    read_ahead: BytesMut,
}

impl<'a, C: HandshakeCodec> HandshakeStream<'a, C> {
    pub fn new(stream: &'a mut TcpStream, codec: C) -> Self {
        Self::with_read_ahead(stream, codec, &[])
    }

    /// Returns a handshake stream for a connection whose first bytes were already taken from
    /// `stream`, as protocol detection does. `read_ahead` holds those bytes, and the peer's
    /// messages are read from them before they are read from `stream`.
    ///
    /// Hazard: bytes of `read_ahead` beyond the last message that the handshake reads are lost.
    pub fn with_read_ahead(stream: &'a mut TcpStream, codec: C, read_ahead: &[u8]) -> Self {
        Self { stream, codec, read_ahead: BytesMut::from(read_ahead) }
    }

    pub async fn send<M>(&mut self, message: M) -> io::Result<()>
    where
        C: Encoder<M, Error = io::Error>,
    {
        let mut frame = BytesMut::new();
        self.codec.encode(message, &mut frame)?;
        self.stream.write_all(&frame).await?;
        self.stream.flush().await
    }

    /// Returns the next message from the peer, or `None` if the peer closed the connection before
    /// the first byte of one. Reads the message's frame from the stream, and not a byte beyond it.
    /// Skips each frame that the codec takes without returning a message.
    pub async fn try_next(&mut self) -> io::Result<Option<C::Item>> {
        while let Some(mut frame) = self.read_frame().await? {
            match self.codec.decode(&mut frame)? {
                Some(message) => return Ok(Some(message)),
                None if frame.is_empty() => continue,
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "the handshake message's frame is incomplete",
                    ));
                }
            }
        }
        Ok(None)
    }

    /// Returns the peer's next frame with its length prefix, or `None` if the peer closed the
    /// connection before the first byte of one.
    async fn read_frame(&mut self) -> io::Result<Option<BytesMut>> {
        let mut length_prefix = [0u8; FRAME_LENGTH_PREFIX_SIZE];
        let mut num_read = self.take_read_ahead(&mut length_prefix);
        while num_read < length_prefix.len() {
            match self.stream.read(&mut length_prefix[num_read..]).await? {
                0 if num_read == 0 => return Ok(None),
                0 => return Err(io::ErrorKind::UnexpectedEof.into()),
                n => num_read += n,
            }
        }

        // The peer chooses this size and is not authenticated yet, so it is checked before it sizes
        // an allocation.
        let body_size = frame_body_size(length_prefix);
        if body_size > self.codec.max_frame_length() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the handshake message is too large ({body_size} bytes)"),
            ));
        }

        let mut frame = BytesMut::zeroed(FRAME_LENGTH_PREFIX_SIZE + body_size);
        let (frame_length_prefix, body) = frame.split_at_mut(FRAME_LENGTH_PREFIX_SIZE);
        frame_length_prefix.copy_from_slice(&length_prefix);
        let num_taken = self.take_read_ahead(body);
        self.stream.read_exact(&mut body[num_taken..]).await?;

        Ok(Some(frame))
    }

    /// Moves bytes from the front of `read_ahead` to the front of `buffer`, as many as both allow.
    /// Returns their number.
    fn take_read_ahead(&mut self, buffer: &mut [u8]) -> usize {
        let num_taken = buffer.len().min(self.read_ahead.len());
        buffer[..num_taken].copy_from_slice(&self.read_ahead.split_to(num_taken));
        num_taken
    }
}

/// Send the given message to the peer.
async fn send<N: Network>(
    stream: &mut HandshakeStream<'_, MessageCodec<N>>,
    peer_addr: SocketAddr,
    message: Message<N>,
) -> io::Result<()> {
    trace!("Sending '{}' to '{peer_addr}'", message.name());
    stream.send(message).await
}

impl<N: Network> Router<N> {
    /// Executes the handshake protocol.
    pub async fn handshake<'a>(
        &'a self,
        peer_addr: SocketAddr,
        stream: &'a mut TcpStream,
        peer_side: ConnectionSide,
        genesis_header: Header<N>,
        restrictions_id: Field<N>,
    ) -> Result<ChallengeRequest<N>, ConnectError> {
        if peer_side == ConnectionSide::Initiator {
            debug!("Received a connection request from '{peer_addr}'");
        } else {
            debug!("Shaking hands with '{peer_addr}'...");
        }

        // Check (or impose) IP-level bans.
        #[cfg(not(feature = "test-helpers"))]
        if !self.is_dev() && peer_side == ConnectionSide::Initiator {
            // If the IP is already banned reject the connection.
            if self.is_ip_banned(peer_addr.ip()) {
                trace!("Rejected a connection request from banned IP '{}'", peer_addr.ip());
                return Err(ConnectError::other(anyhow!("'{}' is a banned IP address", peer_addr.ip())));
            }

            let num_attempts =
                self.cache.insert_inbound_connection(peer_addr.ip(), Router::<N>::CONNECTION_ATTEMPTS_SINCE_SECS);

            debug!("Number of connection attempts from '{}': {}", peer_addr.ip(), num_attempts);
            if num_attempts > Router::<N>::MAX_CONNECTION_ATTEMPTS {
                self.update_ip_ban(peer_addr.ip());
                trace!("Rejected a consecutive connection request from IP '{}'", peer_addr.ip());
                return Err(ConnectError::other(anyhow!("'{}' appears to be spamming connections", peer_addr.ip())));
            }
        }

        let handshake_result = match peer_side {
            ConnectionSide::Responder => {
                self.handshake_inner_initiator(peer_addr, stream, genesis_header, restrictions_id).await
            }
            ConnectionSide::Initiator => {
                self.handshake_inner_responder(peer_addr, stream, genesis_header, restrictions_id).await
            }
        };

        // On failure, the handshake has already returned any peer it marked as connecting to the
        // candidates.
        let (peer_request, connecting) = handshake_result?;
        if let Some(peer) = self.peer_pool.write().get_mut(&connecting.listener_addr()) {
            self.resolver.write().insert_peer(peer.listener_addr(), peer_addr, Some(peer_request.address));
            peer.upgrade_to_connected(
                peer_addr,
                peer_request.listener_port,
                peer_request.address,
                peer_request.node_type,
                peer_request.version,
                peer_request.snarkos_sha,
                ConnectionMode::Router,
            );
        }
        // The connecting peer takes the peer pool's lock when dropped.
        drop(connecting);

        #[cfg(feature = "metrics")]
        self.update_metrics();

        Ok(peer_request)
    }

    /// The connection initiator side of the handshake.
    async fn handshake_inner_initiator<'a>(
        &'a self,
        peer_addr: SocketAddr,
        stream: &'a mut TcpStream,
        genesis_header: Header<N>,
        restrictions_id: Field<N>,
    ) -> Result<(ChallengeRequest<N>, ConnectingPeerGuard<'a, N>), ConnectError> {
        // Introduce the peer into the peer pool.
        // If we are connecting, the peer and listener address are identical.
        let connecting = self.add_connecting_peer(peer_addr)?;

        // Construct the stream.
        let mut stream = HandshakeStream::new(stream, MessageCodec::handshake());

        // Determine the snarkOS SHA to send to the peer.
        let current_block_height = self.ledger.latest_block_height();
        let consensus_version = N::CONSENSUS_VERSION(current_block_height).unwrap();
        let snarkos_sha = match (consensus_version >= ConsensusVersion::V12, get_repo_commit_hash()) {
            (true, Some(sha)) => Some(sha),
            _ => None,
        };

        /* Step 1: Send the challenge request. */

        // Sample a random nonce.
        let our_nonce: u64 = rand::random();
        self.set_dial_id(peer_addr, &our_nonce.to_le_bytes());
        // Send a challenge request to the peer.
        let our_request =
            ChallengeRequest::new(self.local_ip().port(), self.node_type, self.address(), our_nonce, snarkos_sha);
        send(&mut stream, peer_addr, Message::ChallengeRequest(our_request)).await?;

        /* Step 2: Receive the peer's challenge response followed by the challenge request. */

        // Listen for the challenge response message. If this node dialed itself, its responder side
        // sends a disconnect message that says so instead.
        let peer_response: Result<_, ConnectError> = async {
            match stream.try_next().await? {
                Some(Message::Disconnect(Disconnect { reason: DisconnectReason::SelfConnect })) => {
                    Err(ConnectError::SelfConnect { address: peer_addr })
                }
                // The macro reads the message from a stream.
                message => {
                    let mut message = futures::stream::iter(message.map(Ok::<_, io::Error>));
                    Ok(expect_message!(Message::ChallengeResponse, message, peer_addr))
                }
            }
        }
        .await;
        self.check_first_answer(peer_addr, &peer_response);
        let peer_response = peer_response?;
        // Listen for the challenge request message.
        let peer_request = expect_message!(Message::ChallengeRequest, stream, peer_addr);

        // Verify the challenge response. If a disconnect reason was returned, send the disconnect message and abort.
        if let Some(reason) = self
            .verify_challenge_response(
                peer_addr,
                peer_request.address,
                peer_request.node_type,
                peer_response,
                genesis_header,
                restrictions_id,
                our_nonce,
            )
            .await
        {
            send(&mut stream, peer_addr, reason.into()).await?;
            return Err(reason.into_connect_error(peer_addr));
        }

        // Verify the challenge request. If a disconnect reason was returned, send the disconnect message and abort.
        if let Some(reason) = self.verify_challenge_request(peer_addr, &peer_request) {
            send(&mut stream, peer_addr, reason.into()).await?;
            return Err(reason.into_connect_error(peer_addr));
        }

        /* Step 3: Send the challenge response. */

        let response_nonce: u64 = rand::random();
        let data = [peer_request.nonce.to_le_bytes(), response_nonce.to_le_bytes()].concat();
        // Sign the counterparty nonce.
        let Ok(our_signature) = self.account.sign_bytes(&data, &mut rand::rng()) else {
            return Err(ConnectError::other(anyhow!("Failed to sign the challenge request nonce")));
        };
        // Send the challenge response.
        let our_response = ChallengeResponse {
            genesis_header,
            restrictions_id,
            signature: Data::Object(our_signature),
            nonce: response_nonce,
        };
        send(&mut stream, peer_addr, Message::ChallengeResponse(our_response)).await?;

        Ok((peer_request, connecting))
    }

    /// The connection responder side of the handshake.
    async fn handshake_inner_responder<'a>(
        &'a self,
        peer_addr: SocketAddr,
        stream: &'a mut TcpStream,
        genesis_header: Header<N>,
        restrictions_id: Field<N>,
    ) -> Result<(ChallengeRequest<N>, ConnectingPeerGuard<'a, N>), ConnectError> {
        // Construct the stream.
        let mut stream = HandshakeStream::new(stream, MessageCodec::handshake());

        /* Step 1: Receive the challenge request. */

        // Wait for the challenge request message.
        let peer_request = expect_message!(Message::ChallengeRequest, stream, peer_addr);

        // Determine the snarkOS SHA to send to the peer.
        let current_block_height = self.ledger.latest_block_height();
        let consensus_version = N::CONSENSUS_VERSION(current_block_height).unwrap();
        let snarkos_sha = match (consensus_version >= ConsensusVersion::V12, get_repo_commit_hash()) {
            (true, Some(sha)) => Some(sha),
            _ => None,
        };

        // Obtain the peer's listening address.
        let listener_addr = SocketAddr::new(peer_addr.ip(), peer_request.listener_port);

        // If this node sent the request, it may have dialed itself. The Aleo address alone does not
        // show that, as several clients may share an account. The initiator side decides, and does not
        // depend on this reply, which may get lost.
        if peer_request.address == self.address() && self.take_dial_id(&peer_request.nonce.to_le_bytes()) {
            let _ = send(&mut stream, peer_addr, DisconnectReason::SelfConnect.into()).await;
            return Err(DisconnectReason::SelfConnect.into_connect_error(peer_addr));
        }

        // Knowing the peer's listening address, ensure it is allowed to connect.
        if let Err(reason) = self.ensure_peer_is_allowed(listener_addr) {
            send(&mut stream, peer_addr, reason.into()).await?;
            return Err(reason.into_connect_error(listener_addr));
        }

        // Introduce the peer into the peer pool.
        let connecting = self.add_connecting_peer(listener_addr)?;

        // Verify the challenge request. If a disconnect reason was returned, send the disconnect message and abort.
        if let Some(reason) = self.verify_challenge_request(peer_addr, &peer_request) {
            send(&mut stream, peer_addr, reason.into()).await?;
            return Err(reason.into_connect_error(peer_addr));
        }

        /* Step 2: Send the challenge response followed by own challenge request. */

        // Sign the counterparty nonce.
        let response_nonce: u64 = rand::random();
        let data = [peer_request.nonce.to_le_bytes(), response_nonce.to_le_bytes()].concat();
        let Ok(our_signature) = self.account.sign_bytes(&data, &mut rand::rng()) else {
            return Err(ConnectError::Other(
                anyhow!("Failed to sign the challenge request nonce from '{peer_addr}'").into(),
            ));
        };
        // Send the challenge response.
        let our_response = ChallengeResponse {
            genesis_header,
            restrictions_id,
            signature: Data::Object(our_signature),
            nonce: response_nonce,
        };
        send(&mut stream, peer_addr, Message::ChallengeResponse(our_response)).await?;

        // Sample a random nonce.
        let our_nonce: u64 = rand::random();
        // Send the challenge request.
        let our_request =
            ChallengeRequest::new(self.local_ip().port(), self.node_type, self.address(), our_nonce, snarkos_sha);
        send(&mut stream, peer_addr, Message::ChallengeRequest(our_request)).await?;

        /* Step 3: Receive the challenge response. */

        // Wait for the challenge response message.
        let peer_response = expect_message!(Message::ChallengeResponse, stream, peer_addr);

        // Verify the challenge response. If a disconnect reason was returned, send the disconnect message and abort.
        if let Some(reason) = self
            .verify_challenge_response(
                peer_addr,
                peer_request.address,
                peer_request.node_type,
                peer_response,
                genesis_header,
                restrictions_id,
                our_nonce,
            )
            .await
        {
            send(&mut stream, peer_addr, reason.into()).await?;
            Err(reason.into_connect_error(peer_addr))
        } else {
            Ok((peer_request, connecting))
        }
    }

    /// Ensure the peer is allowed to connect.
    fn ensure_peer_is_allowed(&self, listener_addr: SocketAddr) -> Result<(), DisconnectReason> {
        // Ensure that it's not a self-connect attempt.
        if self.is_local_ip(listener_addr) {
            return Err(DisconnectReason::SelfConnect);
        }
        // As a validator, only accept connections from trusted peers and bootstrap nodes.
        if self.node_type() == NodeType::Validator
            && !self.is_trusted(listener_addr)
            && !crate::bootstrap_peers::<N>(self.is_dev()).contains(&listener_addr)
        {
            return Err(DisconnectReason::NoExternalPeersAllowed);
        }
        // If the node is in trusted peers only mode, ensure the peer is explicitly trusted.
        if self.trusted_peers_only() && !self.is_trusted(listener_addr) {
            return Err(DisconnectReason::NoExternalPeersAllowed);
        }

        Ok(())
    }

    /// Verifies the given challenge request. Returns a disconnect reason if the request is invalid.
    fn verify_challenge_request(
        &self,
        peer_addr: SocketAddr,
        message: &ChallengeRequest<N>,
    ) -> Option<DisconnectReason> {
        // Retrieve the components of the challenge request.
        let &ChallengeRequest { version, listener_port: _, node_type, address, nonce: _, ref snarkos_sha } = message;
        log_repo_sha_comparison(peer_addr, snarkos_sha, Self::OWNER);

        // Ensure the message protocol version is not outdated.
        if !self.is_valid_message_version(version) {
            warn!("Dropping '{peer_addr}' on version {version} (outdated)");
            return Some(DisconnectReason::OutdatedClientVersion);
        }

        // Ensure there are no validators connected with the given Aleo address.
        if self.node_type() == NodeType::Validator
            && node_type == NodeType::Validator
            && self.is_connected_address(address)
        {
            warn!("Dropping '{peer_addr}' for being already connected ({address})");
            return Some(DisconnectReason::NoReasonGiven);
        }

        None
    }

    /// Verifies the given challenge response. Returns a disconnect reason if the response is invalid.
    #[allow(clippy::too_many_arguments)]
    async fn verify_challenge_response(
        &self,
        peer_addr: SocketAddr,
        peer_address: Address<N>,
        peer_node_type: NodeType,
        response: ChallengeResponse<N>,
        expected_genesis_header: Header<N>,
        expected_restrictions_id: Field<N>,
        expected_nonce: u64,
    ) -> Option<DisconnectReason> {
        // Retrieve the components of the challenge response.
        let ChallengeResponse { genesis_header, restrictions_id, signature, nonce } = response;

        // Verify the challenge response, by checking that the block header matches.
        if genesis_header != expected_genesis_header {
            warn!("Handshake with '{peer_addr}' failed (incorrect block header)");
            return Some(DisconnectReason::InvalidChallengeResponse);
        }
        // Verify the restrictions ID.
        if !peer_node_type.is_prover() && !self.node_type.is_prover() && restrictions_id != expected_restrictions_id {
            warn!("Handshake with '{peer_addr}' failed (incorrect restrictions ID)");
            return Some(DisconnectReason::InvalidChallengeResponse);
        }
        // Perform the deferred non-blocking deserialization of the signature.
        let Ok(signature) = signature.deserialize().await else {
            warn!("Handshake with '{peer_addr}' failed (cannot deserialize the signature)");
            return Some(DisconnectReason::InvalidChallengeResponse);
        };
        // Verify the signature.
        if !signature.verify_bytes(&peer_address, &[expected_nonce.to_le_bytes(), nonce.to_le_bytes()].concat()) {
            warn!("Handshake with '{peer_addr}' failed (invalid signature)");
            return Some(DisconnectReason::InvalidChallengeResponse);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::messages::PeerRequest;
    use snarkvm::prelude::MainnetV0 as CurrentNetwork;

    use std::time::Duration;
    use tokio::{net::TcpListener, time::timeout};

    /// How long a test waits for the handshake stream to return.
    const READ_TIMEOUT: Duration = Duration::from_secs(10);

    /// Returns the two ends of a connection: the one the handshake reads, and the peer's.
    async fn connection() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        (stream, peer)
    }

    /// Returns the next message on the given stream, as the handshake reads it.
    async fn try_next(stream: &mut TcpStream) -> io::Result<Option<Message<CurrentNetwork>>> {
        let mut stream = HandshakeStream::new(stream, MessageCodec::<CurrentNetwork>::handshake());
        timeout(READ_TIMEOUT, stream.try_next()).await.expect("the handshake stream did not return")
    }

    fn encoded(message: Message<CurrentNetwork>) -> BytesMut {
        let mut frame = BytesMut::new();
        MessageCodec::<CurrentNetwork>::handshake().encode(message, &mut frame).unwrap();
        frame
    }

    /// A codec that does not handle `PeerRequest`.
    struct NoPeerRequestCodec(MessageCodec<CurrentNetwork>);

    impl Decoder for NoPeerRequestCodec {
        type Error = io::Error;
        type Item = Message<CurrentNetwork>;

        fn decode(&mut self, source: &mut BytesMut) -> io::Result<Option<Self::Item>> {
            Ok(self.0.decode(source)?.filter(|message| !matches!(message, Message::PeerRequest(..))))
        }
    }

    impl HandshakeCodec for NoPeerRequestCodec {
        fn max_frame_length(&self) -> usize {
            self.0.max_frame_length()
        }
    }

    #[tokio::test]
    async fn handshake_stream_leaves_bytes_behind_a_message_on_the_stream() {
        let (mut stream, mut peer) = connection().await;
        let mut bytes = encoded(Message::PeerRequest(PeerRequest));
        bytes.extend_from_slice(b"behind");
        peer.write_all(&bytes).await.unwrap();

        assert!(matches!(try_next(&mut stream).await, Ok(Some(Message::PeerRequest(..)))));

        let mut behind = [0u8; 6];
        timeout(READ_TIMEOUT, stream.read_exact(&mut behind)).await.unwrap().unwrap();
        assert_eq!(&behind, b"behind");
    }

    /// The bytes that were read ahead end at every position in two messages: inside a length prefix,
    /// inside a body, and at the end of a frame.
    #[tokio::test]
    async fn handshake_stream_reads_the_bytes_read_ahead_before_the_stream() {
        let mut bytes = encoded(Message::PeerRequest(PeerRequest));
        bytes.extend_from_slice(&encoded(Message::from(DisconnectReason::NoReasonGiven)));
        let num_message_bytes = bytes.len();
        bytes.extend_from_slice(b"behind");

        for num_read_ahead in 0..=num_message_bytes {
            let (mut stream, mut peer) = connection().await;
            let (read_ahead, on_the_stream) = bytes.split_at(num_read_ahead);
            peer.write_all(on_the_stream).await.unwrap();

            let codec = MessageCodec::<CurrentNetwork>::handshake();
            let mut handshake_stream = HandshakeStream::with_read_ahead(&mut stream, codec, read_ahead);
            let first = timeout(READ_TIMEOUT, handshake_stream.try_next()).await.unwrap();
            assert!(matches!(first, Ok(Some(Message::PeerRequest(..)))), "{num_read_ahead} bytes read ahead");
            let second = timeout(READ_TIMEOUT, handshake_stream.try_next()).await.unwrap();
            assert!(matches!(second, Ok(Some(Message::Disconnect(..)))), "{num_read_ahead} bytes read ahead");

            let mut behind = [0u8; 6];
            timeout(READ_TIMEOUT, stream.read_exact(&mut behind)).await.unwrap().unwrap();
            assert_eq!(&behind, b"behind", "{num_read_ahead} bytes read ahead");
        }
    }

    #[tokio::test]
    async fn handshake_stream_skips_a_message_that_its_codec_does_not_handle() {
        let (mut stream, mut peer) = connection().await;
        let mut bytes = encoded(Message::PeerRequest(PeerRequest));
        bytes.extend_from_slice(&encoded(Message::from(DisconnectReason::NoReasonGiven)));
        bytes.extend_from_slice(b"behind");
        peer.write_all(&bytes).await.unwrap();

        let codec = NoPeerRequestCodec(MessageCodec::handshake());
        let mut handshake_stream = HandshakeStream::new(&mut stream, codec);
        let message = timeout(READ_TIMEOUT, handshake_stream.try_next()).await.unwrap();
        assert!(matches!(message, Ok(Some(Message::Disconnect(..)))));

        let mut behind = [0u8; 6];
        timeout(READ_TIMEOUT, stream.read_exact(&mut behind)).await.unwrap().unwrap();
        assert_eq!(&behind, b"behind");
    }

    #[tokio::test]
    async fn handshake_stream_reads_a_message_that_arrives_in_pieces() {
        let (mut stream, mut peer) = connection().await;
        let frame = encoded(Message::PeerRequest(PeerRequest));

        let read = tokio::spawn(async move { try_next(&mut stream).await });
        for byte in frame {
            peer.write_all(&[byte]).await.unwrap();
            peer.flush().await.unwrap();
            tokio::task::yield_now().await;
        }

        assert!(matches!(read.await.unwrap(), Ok(Some(Message::PeerRequest(..)))));
    }

    /// The peer sends only the length prefix and keeps the connection open, so a stream that waited
    /// for the frame's body would not return.
    #[tokio::test]
    async fn handshake_stream_rejects_an_oversized_frame_at_its_length_prefix() {
        let limit = MessageCodec::<CurrentNetwork>::handshake().max_frame_length();

        for body_size in [limit as u32 + 1, u32::MAX] {
            let (mut stream, mut peer) = connection().await;
            peer.write_all(&body_size.to_le_bytes()).await.unwrap();

            let error = try_next(&mut stream).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }
    }

    #[tokio::test]
    async fn handshake_stream_rejects_a_frame_without_a_body() {
        let (mut stream, mut peer) = connection().await;
        peer.write_all(&0u32.to_le_bytes()).await.unwrap();

        let error = try_next(&mut stream).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn handshake_stream_returns_none_when_the_peer_closes_between_messages() {
        let (mut stream, peer) = connection().await;
        drop(peer);

        assert!(matches!(try_next(&mut stream).await, Ok(None)));
    }

    #[tokio::test]
    async fn handshake_stream_fails_when_the_peer_closes_inside_the_length_prefix() {
        let (mut stream, mut peer) = connection().await;
        peer.write_all(&[1, 0]).await.unwrap();
        peer.shutdown().await.unwrap();
        drop(peer);

        let error = try_next(&mut stream).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn handshake_stream_fails_when_the_peer_closes_inside_the_body() {
        let (mut stream, mut peer) = connection().await;
        let frame = encoded(Message::PeerRequest(PeerRequest));
        peer.write_all(&frame[..frame.len() - 1]).await.unwrap();
        peer.shutdown().await.unwrap();
        drop(peer);

        let error = try_next(&mut stream).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }
}
