// Copyright (c) 2019-2027 Provable Inc.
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

//! End-to-end tests for the gateway's Noise handshake.

#[allow(dead_code)]
mod common;

use crate::common::{
    CurrentNetwork,
    TranslucentLedgerService,
    primary::shared_test_committee,
    utils::{sample_gateway, sample_ledger, sample_storage},
};
use snarkos_account::Account;
use snarkos_node_bft::{
    Gateway,
    Transport,
    helpers::{PrimaryReceiver, SyncReceiver, init_primary_channels, init_sync_channels},
};
use snarkos_node_bft_events::{
    BlockRequest,
    BlockResponse,
    BlockResponseStatus,
    ConsensusSchedule,
    DisconnectReason,
    Event,
    EventCodec,
    HANDSHAKE_DOMAIN,
    HandshakeHint,
    HandshakeTrailer,
    InitiatorInfo,
    PeerInfo,
    ResponderInfo,
    ResponderProof,
    ValidatorsRequest,
    decode_responder_info,
    encode_initiator_info,
    encode_responder_info,
};
use snarkos_node_network::{
    Peer,
    PeerPoolHandling,
    noise::{
        HandshakeProtocol,
        NoiseSession,
        PendingSession,
        Role,
        binding_message,
        detect_handshake_protocol,
        write_noise_magic,
    },
};
use snarkos_node_sync::links::{LinkOptions, route::BUDGET_BYTES};
use snarkos_node_tcp::{ConnectError, P2P, protocols::Handshake};
use snarkos_node_transport::Budget;
use snarkvm::{
    ledger::{narwhal::Data, store::helpers::memory::ConsensusMemory},
    prelude::{FromBytes, TestRng, ToBytes},
};

use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use deadline::deadline;
use futures::{SinkExt, TryStreamExt};
use rand::RngExt;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy, copy_bidirectional},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task,
    time::timeout,
};
use tokio_util::codec::Framed;

/// The address to dial a test gateway on.
///
/// The gateways listen on `0.0.0.0` here, which `Tcp::connect` treats as a self-connect when the
/// target's IP matches its own, so the loopback address has to be spelled out.
fn dial_addr(gateway: &Gateway<CurrentNetwork>) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], gateway.local_ip().port()))
}

/// The size of the committee the test gateways belong to; a committee needs at least three members.
const COMMITTEE_SIZE: u16 = 4;

/// Builds `n` running gateways drawn from a single committee, along with all of its accounts.
async fn new_test_gateways(
    n: usize,
    rng: &mut TestRng,
) -> (Vec<Account<CurrentNetwork>>, Vec<Gateway<CurrentNetwork>>) {
    let (accounts, committee) = shared_test_committee(COMMITTEE_SIZE, rng);
    let accounts_ = accounts.clone();
    let mut rng_ = TestRng::fixed(rng.random());
    let ledger = task::spawn_blocking(move || sample_ledger(&accounts_, &committee, &mut rng_)).await.unwrap();

    let mut gateways = Vec::with_capacity(n);
    for account in accounts.iter().take(n) {
        gateways.push(run_test_gateway(account.clone(), ledger.clone()).await);
    }

    (accounts, gateways)
}

/// Builds and runs a gateway for `account` on the given ledger.
async fn run_test_gateway(
    account: Account<CurrentNetwork>,
    ledger: Arc<TranslucentLedgerService<CurrentNetwork, ConsensusMemory<CurrentNetwork>>>,
) -> Gateway<CurrentNetwork> {
    run_test_gateway_with(account, ledger, false).await
}

/// Builds and runs a gateway for `account` on the given ledger. If `accepts_links`, its links are
/// enabled, with the options of a gateway that dials none.
async fn run_test_gateway_with(
    account: Account<CurrentNetwork>,
    ledger: Arc<TranslucentLedgerService<CurrentNetwork, ConsensusMemory<CurrentNetwork>>>,
    accepts_links: bool,
) -> Gateway<CurrentNetwork> {
    let storage = sample_storage(ledger.clone());
    let gateway = sample_gateway(account, storage, ledger);
    if accepts_links {
        gateway.enable_links(LinkOptions::default(), Budget::new(BUDGET_BYTES));
    }

    // Set up primary channels; the rx is discarded as these tests exercise the gateway alone.
    let (primary_tx, _primary_rx) = init_primary_channels();
    gateway.run(primary_tx, [].into(), None).await.unwrap();

    gateway
}

#[tokio::test(flavor = "multi_thread")]
async fn two_gateways_complete_a_noise_handshake() {
    let mut rng = TestRng::default();
    let (accounts, gateways) = new_test_gateways(2, &mut rng).await;
    let (gateway_a, gateway_b) = (gateways[0].clone(), gateways[1].clone());

    gateway_a.tcp().connect(dial_addr(&gateway_b)).await.unwrap();

    // Both sides must have authenticated the other's Aleo address, not merely completed a TCP
    // connection.
    let (a, b) = (gateway_a.clone(), gateway_b.clone());
    let (addr_a, addr_b) = (accounts[0].address(), accounts[1].address());
    deadline!(Duration::from_secs(5), move || {
        a.connected_addresses().contains(&addr_b) && b.connected_addresses().contains(&addr_a)
    });
}

/// Each end of a handshake learns whether the other accepts links, in either role: a gateway whose
/// links are enabled says that it does, and the pool of its peer holds the answer.
#[tokio::test(flavor = "multi_thread")]
async fn each_end_learns_the_others_answer() {
    let mut rng = TestRng::default();
    let (accounts, committee) = shared_test_committee(COMMITTEE_SIZE, &mut rng);
    let accounts_ = accounts.clone();
    let mut rng_ = TestRng::fixed(rng.random());
    let ledger = task::spawn_blocking(move || sample_ledger(&accounts_, &committee, &mut rng_)).await.unwrap();
    // The first two gateways accept links, and the last two do not.
    let mut gateways = Vec::new();
    for (index, account) in accounts.iter().enumerate() {
        gateways.push(run_test_gateway_with(account.clone(), ledger.clone(), index < 2).await);
    }
    let accepts_links = |index: usize| index < 2;
    let held = |gateway: usize, peer: usize| {
        let peers = gateways[gateway].get_connected_peers();
        peers.into_iter().find(|held| held.aleo_addr == accounts[peer].address()).map(|held| held.accepts_links)
    };

    // The initiator and the responder: both accept, neither does, and each one alone.
    for (initiator, responder) in [(0, 1), (2, 3), (0, 2), (3, 1)] {
        gateways[initiator].tcp().connect(dial_addr(&gateways[responder])).await.unwrap();
        let (first, second) = (gateways[initiator].clone(), gateways[responder].clone());
        let (first_address, second_address) = (accounts[initiator].address(), accounts[responder].address());
        deadline!(Duration::from_secs(5), move || {
            first.connected_addresses().contains(&second_address)
                && second.connected_addresses().contains(&first_address)
        });
        assert_eq!(held(initiator, responder), Some(accepts_links(responder)), "{initiator} of {responder}");
        assert_eq!(held(responder, initiator), Some(accepts_links(initiator)), "{responder} of {initiator}");
    }
}

/// The handshake hands a bare stream back to the connection, where [`Reading`] builds an event codec
/// of its own. A `ValidatorsRequest` is always answered, so a response proves the handover left the
/// stream exactly where that codec expects to start.
#[tokio::test(flavor = "multi_thread")]
async fn a_noise_handshake_leaves_the_connection_usable() {
    let mut rng = TestRng::default();
    // One gateway, so that the committee member we authenticate as has no node of its own running.
    let (accounts, gateways) = new_test_gateways(1, &mut rng).await;
    let gateway = gateways[0].clone();
    let peer = accounts[1].clone();

    let sign = honest_signer(peer.clone());
    let (verdict, mut stream) = handshake_with_gateway(&gateway, &peer, 4140, sign).await.unwrap();
    assert!(matches!(verdict, ResponderProof::Accepted { .. }), "the handshake should have been accepted");

    // Now speak events over the same stream, through a codec built from scratch as `Reading` does.
    let mut framed = Framed::new(&mut stream, EventCodec::<CurrentNetwork>::default());
    framed.send(Event::ValidatorsRequest(ValidatorsRequest)).await.unwrap();

    // The gateway solicits validators of its own accord too, so anything arriving ahead of the answer
    // is skipped.
    let answered = timeout(Duration::from_secs(5), async {
        while let Some(event) = framed.try_next().await.unwrap() {
            if matches!(event, Event::ValidatorsResponse(_)) {
                return true;
            }
        }
        false
    })
    .await
    .expect("the gateway did not answer in time");

    assert!(answered, "the gateway closed the connection instead of answering");
    assert!(gateway.connected_addresses().contains(&peer.address()));
}

/// Relays a Noise handshake between a victim that dials `listener` and a `target` it believes it is
/// talking to.
///
/// The attacker terminates a Noise session on each side and forwards the decrypted payloads
/// verbatim. Each side signs its own session's handshake hash, and the two sessions cannot have
/// the same one, so the handshake is rejected.
async fn relay_noise_handshake(listener: TcpListener, target: SocketAddr) -> io::Result<()> {
    let (mut victim_stream, _) = listener.accept().await?;

    // The victim announced the Noise handshake; consume the marker and answer as the responder.
    let (protocol, _) = detect_handshake_protocol(&mut victim_stream).await?;
    assert_eq!(protocol, HandshakeProtocol::Noise);
    let mut from_victim = NoiseSession::new(victim_stream, Role::Responder)?;

    // Open a second, entirely independent session to the target.
    let mut target_stream = TcpStream::connect(target).await?;
    write_noise_magic(&mut target_stream).await?;
    let mut to_target = NoiseSession::new(target_stream, Role::Initiator)?;

    // Forward each payload from one session into the other.
    let hint = from_victim.recv().await?;
    to_target.send(&hint).await?;

    let responder_info = to_target.recv().await?;
    from_victim.send(&responder_info).await?;

    let initiator_info = from_victim.recv().await?;
    to_target.send(&initiator_info).await?;

    let mut to_target = to_target.into_transport_mode()?;
    let mut from_victim = from_victim.into_transport_mode()?;

    let verdict = to_target.recv().await?;
    from_victim.send(&verdict).await?;

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_relayed_noise_handshake_is_rejected() {
    let mut rng = TestRng::default();
    let (accounts, gateways) = new_test_gateways(2, &mut rng).await;
    let (gateway_a, gateway_b) = (gateways[0].clone(), gateways[1].clone());

    // Put the attacker between the two gateways.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = listener.local_addr().unwrap();
    let target = dial_addr(&gateway_b);
    let relay = task::spawn(async move { relay_noise_handshake(listener, target).await });

    // The victim dials the attacker, believing it to be a validator.
    assert!(gateway_a.tcp().connect(relay_addr).await.is_err(), "the relayed handshake should have been rejected");

    // Neither side may end up considering the other a peer.
    assert!(!gateway_a.connected_addresses().contains(&accounts[1].address()));
    assert!(!gateway_b.connected_addresses().contains(&accounts[0].address()));

    relay.abort();
}

/// Behind a NAT or on an unspecified listening address, a gateway does not know its public address.
/// A forwarder in front of its listener stands in for that address.
#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_that_reached_itself_does_not_dial_the_address_again() {
    let mut rng = TestRng::default();
    let (_accounts, gateways) = new_test_gateways(1, &mut rng).await;
    let gateway = gateways[0].clone();

    let forwarder = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (public_addr, target) = (forwarder.local_addr().unwrap(), dial_addr(&gateway));
    task::spawn(async move {
        while let Ok((mut inbound, _)) = forwarder.accept().await {
            let mut outbound = TcpStream::connect(target).await.unwrap();
            let _ = copy_bidirectional(&mut inbound, &mut outbound).await;
        }
    });

    gateway.add_trusted_peer(public_addr);
    assert!(gateway.connect(public_addr).unwrap().await.unwrap().is_err());

    assert!(matches!(gateway.connect(public_addr), Err(ConnectError::SelfConnect { .. })));
}

/// A gateway that accepts links says so in its reply to a first message of its own, and reads that
/// reply as it reads one without the answer: it does not dial the address again.
#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_that_accepts_links_and_reached_itself_does_not_dial_the_address_again() {
    let mut rng = TestRng::default();
    let (accounts, committee) = shared_test_committee(COMMITTEE_SIZE, &mut rng);
    let accounts_ = accounts.clone();
    let mut rng_ = TestRng::fixed(rng.random());
    let ledger = task::spawn_blocking(move || sample_ledger(&accounts_, &committee, &mut rng_)).await.unwrap();
    let gateway = run_test_gateway_with(accounts[0].clone(), ledger, true).await;

    let forwarder = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (public_addr, target) = (forwarder.local_addr().unwrap(), dial_addr(&gateway));
    task::spawn(async move {
        while let Ok((mut inbound, _)) = forwarder.accept().await {
            let mut outbound = TcpStream::connect(target).await.unwrap();
            let _ = copy_bidirectional(&mut inbound, &mut outbound).await;
        }
    });

    gateway.add_trusted_peer(public_addr);
    assert!(gateway.connect(public_addr).unwrap().await.unwrap().is_err());

    assert!(matches!(gateway.connect(public_addr), Err(ConnectError::SelfConnect { .. })));
}

/// The reply of a gateway that dialed itself can be lost, as the gateway resets the connection behind
/// it.
#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_that_reached_itself_does_not_depend_on_its_reply() {
    let mut rng = TestRng::default();
    let (_accounts, gateways) = new_test_gateways(1, &mut rng).await;
    let gateway = gateways[0].clone();

    // Forward the first message to the gateway, and reset the dialing connection in place of the
    // reply.
    let forwarder = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (public_addr, target) = (forwarder.local_addr().unwrap(), dial_addr(&gateway));
    task::spawn(async move {
        let (mut inbound, _) = forwarder.accept().await.unwrap();
        inbound.set_zero_linger().unwrap();
        let mut outbound = TcpStream::connect(target).await.unwrap();
        let (mut replies, mut requests) = outbound.split();
        tokio::select! {
            _ = copy(&mut inbound, &mut requests) => {}
            _ = replies.read_u8() => {}
        }
    });

    gateway.add_trusted_peer(public_addr);
    let error = gateway.connect(public_addr).unwrap().await.unwrap().unwrap_err();
    assert!(matches!(error, ConnectError::IoError(_)), "the reply was not lost: {error}");

    assert!(matches!(gateway.connect(public_addr), Err(ConnectError::SelfConnect { .. })));
}

/// Anyone who sees a gateway's first message can send it back to the gateway. That must not keep the
/// gateway from dialing a peer that answers.
#[tokio::test(flavor = "multi_thread")]
async fn a_replayed_first_message_does_not_stop_dials() {
    let mut rng = TestRng::default();
    let (accounts, gateways) = new_test_gateways(1, &mut rng).await;
    let gateway = gateways[0].clone();

    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    gateway.add_trusted_peer(peer_addr);
    let dial = gateway.connect(peer_addr).unwrap();

    let (mut dialed, _) = peer.accept().await.unwrap();
    detect_handshake_protocol(&mut dialed).await.unwrap();
    let pending = PendingSession::accept(dialed).await.unwrap();

    // Send the message back over another connection, and wait for the reply.
    let mut replay = TcpStream::connect(dial_addr(&gateway)).await.unwrap();
    write_noise_magic(&mut replay).await.unwrap();
    replay.write_u32_le(pending.first_message().len() as u32).await.unwrap();
    replay.write_all(pending.first_message()).await.unwrap();
    replay.read_u8().await.unwrap();

    // The peer answers, and closes the connection.
    let restrictions_id = gateway.ledger().latest_restrictions_id();
    let info = PeerInfo::<CurrentNetwork>::new(peer_addr.port(), accounts[1].address(), restrictions_id, None);
    let schedule = ConsensusSchedule::of::<CurrentNetwork>();
    let answer = encode_responder_info(info.version, info, schedule, genesis_hash(&gateway), false).unwrap();
    let mut noise = pending.into_session().unwrap();
    noise.send(&answer).await.unwrap();
    noise.recv().await.unwrap();
    drop(noise);
    assert!(dial.await.unwrap().is_err());

    assert!(gateway.connect(peer_addr).is_ok());
}

/// The hint is a claim, so stating the gateway's own address in it must not get an answer.
#[tokio::test(flavor = "multi_thread")]
async fn an_initiator_that_claims_the_gateways_address_gets_no_reply() {
    let mut rng = TestRng::default();
    let (accounts, gateways) = new_test_gateways(1, &mut rng).await;
    let gateway = gateways[0].clone();

    let mut stream = TcpStream::connect(dial_addr(&gateway)).await.unwrap();
    write_noise_magic(&mut stream).await.unwrap();
    let mut noise = NoiseSession::new(stream, Role::Initiator).unwrap();

    let version = Event::<CurrentNetwork>::VERSION;
    let hint = HandshakeHint { version, listener_port: 4130, address: accounts[0].address() };
    noise.send(&hint.to_bytes_le().unwrap()).await.unwrap();

    assert!(noise.recv().await.is_err());
}

/// Returns a signature producer that proves the ownership of `account` honestly.
fn honest_signer(account: Account<CurrentNetwork>) -> impl Fn(&[u8]) -> Vec<u8> {
    move |binding| account.sign_bytes(binding, &mut rand::rng()).unwrap().to_bytes_le().unwrap()
}

/// Returns the little-endian bytes of the hash of the gateway's genesis block.
fn genesis_hash(gateway: &Gateway<CurrentNetwork>) -> [u8; 32] {
    gateway.ledger().get_block_hash(0).unwrap().to_bytes_le().unwrap().try_into().unwrap()
}

/// Returns the trailer of a peer that shares the gateway's genesis block.
fn trailer_for(gateway: &Gateway<CurrentNetwork>) -> HandshakeTrailer {
    HandshakeTrailer::new(ConsensusSchedule::of::<CurrentNetwork>(), genesis_hash(gateway))
}

/// Drives a Noise handshake against a gateway by hand, up to and including the verdict, and hands the
/// stream back so that a test can carry on speaking events over it.
///
/// The signature over the binding is produced by `sign`, so that a test can decide whether to
/// authenticate honestly or not. It announces the current event version, this build's schedule and
/// the gateway's genesis hash.
async fn handshake_with_gateway(
    gateway: &Gateway<CurrentNetwork>,
    account: &Account<CurrentNetwork>,
    listener_port: u16,
    sign: impl Fn(&[u8]) -> Vec<u8>,
) -> io::Result<(ResponderProof<CurrentNetwork>, TcpStream)> {
    let version = Event::<CurrentNetwork>::VERSION;
    handshake_with_gateway_sending(dial_addr(gateway), account, listener_port, version, trailer_for(gateway), sign)
        .await
}

/// Drives a Noise handshake like [`handshake_with_gateway`], announcing the event `version` and
/// sending `trailer` in the third message, in the encoding a peer at that version sends. The gateway's
/// second message must state its own version and carry what a peer at `version` requires.
///
/// A peer at [`HandshakeTrailer::CBOR_VERSION`] or above must be given a trailer with every field.
async fn handshake_with_gateway_sending(
    gateway_addr: SocketAddr,
    account: &Account<CurrentNetwork>,
    listener_port: u16,
    version: u32,
    trailer: HandshakeTrailer,
    sign: impl Fn(&[u8]) -> Vec<u8>,
) -> io::Result<(ResponderProof<CurrentNetwork>, TcpStream)> {
    let mut stream = TcpStream::connect(gateway_addr).await?;
    write_noise_magic(&mut stream).await?;
    let mut noise = NoiseSession::new(stream, Role::Initiator)?;

    // Message 1: the cleartext hint.
    let hint = HandshakeHint { version, listener_port, address: account.address() };
    noise.send(&hint.to_bytes_le().unwrap()).await?;

    // Message 2: the gateway's metadata, which tells us the restrictions ID it expects back.
    let ResponderInfo { info: peer_info, trailer: peer_trailer } =
        decode_responder_info(version, gateway_addr, &noise.recv().await?).unwrap();
    assert_eq!(peer_info.version, Event::<CurrentNetwork>::VERSION);
    assert_eq!(peer_trailer.schedule, Some(ConsensusSchedule::of::<CurrentNetwork>()));
    assert_eq!(peer_trailer.genesis_hash.map(|hash| hash.len()), Some(32));

    // Message 3: our metadata, and whatever `sign` decides to offer as proof.
    let binding = binding_message(HANDSHAKE_DOMAIN, Role::Initiator, &noise.handshake_hash()?);
    let mut our_info = PeerInfo::new(listener_port, account.address(), peer_info.restrictions_id, None);
    our_info.version = version;
    let signature = Data::Buffer(sign(&binding).into());
    let genesis_hash = trailer.genesis_hash.as_deref().and_then(|hash| <[u8; 32]>::try_from(hash).ok());
    let our_message = match trailer.schedule.clone().zip(genesis_hash) {
        Some((schedule, genesis_hash)) => {
            encode_initiator_info(peer_info.version, our_info, schedule, genesis_hash, false, signature).unwrap()
        }
        // Only the original layout can carry a trailer that lacks a field or holds a malformed one.
        None => InitiatorInfo { info: our_info, signature, trailer }.to_bytes_le().unwrap(),
    };
    noise.send(&our_message).await?;

    // Message 4: the verdict.
    let mut noise = noise.into_transport_mode()?;
    let verdict = ResponderProof::from_bytes_le(&noise.recv().await?).unwrap();

    Ok((verdict, noise.into_inner()))
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unauthorized_validator_is_dropped_before_the_responder_replies() {
    let mut rng = TestRng::default();
    let (_accounts, gateways) = new_test_gateways(1, &mut rng).await;
    let gateway = gateways[0].clone();

    // An account that is not a member of the gateway's committee.
    let outsider = Account::<CurrentNetwork>::new(&mut rng).unwrap();

    let mut stream = TcpStream::connect(dial_addr(&gateway)).await.unwrap();
    write_noise_magic(&mut stream).await.unwrap();
    let mut noise = NoiseSession::new(stream, Role::Initiator).unwrap();

    let version = snarkos_node_bft_events::Event::<CurrentNetwork>::VERSION;
    let hint = HandshakeHint { version, listener_port: 4130, address: outsider.address() };
    noise.send(&hint.to_bytes_le().unwrap()).await.unwrap();

    // The committee check runs against the hint, so the gateway hangs up rather than answering.
    // Never receiving a second message is what proves it spent no Diffie-Hellman on this peer.
    assert!(noise.recv().await.is_err(), "the gateway should not have replied to a non-committee peer");
    assert!(!gateway.connected_addresses().contains(&outsider.address()));

    // And the failure must actually abort the connection. A peer rejected this early never reaches
    // the peer pool, so the handshake result is the only thing standing between it and a live
    // connection with a reader attached.
    let gateway_clone = gateway.clone();
    deadline!(Duration::from_secs(5), move || gateway_clone.tcp().num_connected() == 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_committee_member_that_cannot_prove_its_identity_is_rejected() {
    let mut rng = TestRng::default();
    let (accounts, gateways) = new_test_gateways(2, &mut rng).await;
    let gateway = gateways[0].clone();

    // Claim the Aleo address of a genuine committee member, which is public knowledge, but sign
    // with a key we actually own.
    let impostor = Account::<CurrentNetwork>::new(&mut rng).unwrap();
    let sign = move |binding: &[u8]| impostor.sign_bytes(binding, &mut rand::rng()).unwrap().to_bytes_le().unwrap();

    let (verdict, _stream) = handshake_with_gateway(&gateway, &accounts[1], 4131, sign).await.unwrap();

    assert_eq!(verdict, ResponderProof::Rejected { reason: DisconnectReason::InvalidChallengeResponse });
    assert!(!gateway.connected_addresses().contains(&accounts[1].address()));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_contradicted_handshake_hint_is_rejected() {
    let mut rng = TestRng::default();
    let (accounts, gateways) = new_test_gateways(2, &mut rng).await;
    let gateway = gateways[0].clone();
    let peer = accounts[1].clone();

    let mut stream = TcpStream::connect(dial_addr(&gateway)).await.unwrap();
    write_noise_magic(&mut stream).await.unwrap();
    let mut noise = NoiseSession::new(stream, Role::Initiator).unwrap();

    let version = snarkos_node_bft_events::Event::<CurrentNetwork>::VERSION;

    // Claim one listening port in the cleartext hint...
    let hint = HandshakeHint { version, listener_port: 4132, address: peer.address() };
    noise.send(&hint.to_bytes_le().unwrap()).await.unwrap();
    let ResponderInfo { info: peer_info, .. } =
        decode_responder_info(version, dial_addr(&gateway), &noise.recv().await.unwrap()).unwrap();

    // ...and a different one in the authenticated payload. The hint is what the gateway ran its
    // early checks against, so disagreeing with it must not be a way to slip past them.
    let binding = binding_message(HANDSHAKE_DOMAIN, Role::Initiator, &noise.handshake_hash().unwrap());
    let signature = Data::Object(peer.sign_bytes(&binding, &mut rand::rng()).unwrap());
    let our_info = PeerInfo::new(4133, peer.address(), peer_info.restrictions_id, None);
    let schedule = ConsensusSchedule::of::<CurrentNetwork>();
    let our_message =
        encode_initiator_info(peer_info.version, our_info, schedule, genesis_hash(&gateway), false, signature).unwrap();
    noise.send(&our_message).await.unwrap();

    let mut noise = noise.into_transport_mode().unwrap();
    let verdict = ResponderProof::<CurrentNetwork>::from_bytes_le(&noise.recv().await.unwrap()).unwrap();

    assert_eq!(verdict, ResponderProof::Rejected { reason: DisconnectReason::ProtocolViolation });
}

#[tokio::test(flavor = "multi_thread")]
async fn an_initiator_cannot_be_checked_as_one_validator_and_admitted_as_another() {
    let mut rng = TestRng::default();
    let (accounts, gateways) = new_test_gateways(2, &mut rng).await;
    let gateway = gateways[0].clone();

    // Pass the early checks as one committee member...
    let claimed = accounts[1].clone();
    // ...then authenticate, correctly and verifiably, as a different one.
    let actual = accounts[2].clone();

    let mut stream = TcpStream::connect(dial_addr(&gateway)).await.unwrap();
    write_noise_magic(&mut stream).await.unwrap();
    let mut noise = NoiseSession::new(stream, Role::Initiator).unwrap();

    let version = snarkos_node_bft_events::Event::<CurrentNetwork>::VERSION;
    let hint = HandshakeHint { version, listener_port: 4134, address: claimed.address() };
    noise.send(&hint.to_bytes_le().unwrap()).await.unwrap();
    let ResponderInfo { info: peer_info, .. } =
        decode_responder_info(version, dial_addr(&gateway), &noise.recv().await.unwrap()).unwrap();

    let binding = binding_message(HANDSHAKE_DOMAIN, Role::Initiator, &noise.handshake_hash().unwrap());
    let signature = Data::Object(actual.sign_bytes(&binding, &mut rand::rng()).unwrap());
    let our_info = PeerInfo::new(4134, actual.address(), peer_info.restrictions_id, None);
    let schedule = ConsensusSchedule::of::<CurrentNetwork>();
    let our_message =
        encode_initiator_info(peer_info.version, our_info, schedule, genesis_hash(&gateway), false, signature).unwrap();
    noise.send(&our_message).await.unwrap();

    // The signature is perfectly valid for `actual`; what must fail is that the gateway ran its
    // early checks against `claimed`.
    let mut noise = noise.into_transport_mode().unwrap();
    let verdict = ResponderProof::<CurrentNetwork>::from_bytes_le(&noise.recv().await.unwrap()).unwrap();

    assert_eq!(verdict, ResponderProof::Rejected { reason: DisconnectReason::ProtocolViolation });
    assert!(!gateway.connected_addresses().contains(&actual.address()));
}

/// The gateway discloses its consensus schedule in the second message.
#[tokio::test(flavor = "multi_thread")]
async fn the_responder_discloses_its_consensus_schedule() {
    let mut rng = TestRng::default();
    let (accounts, gateways) = new_test_gateways(1, &mut rng).await;
    let peer = &accounts[1];

    let mut stream = TcpStream::connect(dial_addr(&gateways[0])).await.unwrap();
    write_noise_magic(&mut stream).await.unwrap();
    let mut noise = NoiseSession::new(stream, Role::Initiator).unwrap();
    let version = Event::<CurrentNetwork>::VERSION;
    let hint = HandshakeHint { version, listener_port: 4141, address: peer.address() };
    noise.send(&hint.to_bytes_le().unwrap()).await.unwrap();

    let ResponderInfo { trailer, .. } =
        decode_responder_info::<CurrentNetwork>(version, dial_addr(&gateways[0]), &noise.recv().await.unwrap())
            .unwrap();
    assert_eq!(trailer.schedule, Some(ConsensusSchedule::of::<CurrentNetwork>()));
}

/// A peer at the current event version that sends its consensus schedule is accepted.
#[tokio::test(flavor = "multi_thread")]
async fn an_initiator_that_discloses_its_consensus_schedule_is_accepted() {
    let mut rng = TestRng::default();
    let (accounts, gateways) = new_test_gateways(1, &mut rng).await;
    let peer = accounts[1].clone();

    let sign = honest_signer(peer.clone());
    let trailer = trailer_for(&gateways[0]);
    let (verdict, _stream) = handshake_with_gateway_sending(
        dial_addr(&gateways[0]),
        &peer,
        4142,
        Event::<CurrentNetwork>::VERSION,
        trailer,
        sign,
    )
    .await
    .unwrap();
    assert!(matches!(verdict, ResponderProof::Accepted { .. }), "the handshake should have been accepted");

    let (gateway, address) = (gateways[0].clone(), peer.address());
    deadline!(Duration::from_secs(5), move || gateway.connected_addresses().contains(&address));
}

/// The gateway weighs the schedule a peer disclosed in the handshake: a committee member ahead of
/// this build holds back the block at the height it is ahead, while too little stake is connected.
#[tokio::test(flavor = "multi_thread")]
async fn the_gateway_weighs_the_schedule_of_an_initiator() {
    let mut rng = TestRng::default();
    let (accounts, gateways) = new_test_gateways(1, &mut rng).await;
    let (gateway, peer) = (gateways[0].clone(), accounts[1].clone());

    let height = u32::MAX - 1_000;
    let mut heights = ConsensusSchedule::of::<CurrentNetwork>().heights().to_vec();
    heights.push(height);
    let trailer = HandshakeTrailer::new(ConsensusSchedule::new(heights).unwrap(), genesis_hash(&gateway));
    assert!(gateway.ensure_block_may_be_built(height).is_ok());

    let sign = honest_signer(peer.clone());
    let (verdict, _stream) = handshake_with_gateway_sending(
        dial_addr(&gateway),
        &peer,
        4143,
        Event::<CurrentNetwork>::VERSION,
        trailer,
        sign,
    )
    .await
    .unwrap();
    assert!(matches!(verdict, ResponderProof::Accepted { .. }), "the handshake should have been accepted");
    let (gateway_, address) = (gateway.clone(), peer.address());
    deadline!(Duration::from_secs(5), move || gateway_.connected_addresses().contains(&address));

    assert!(gateway.ensure_block_may_be_built(height - 1).is_ok());
    assert!(gateway.ensure_block_may_be_built(height).is_err());
}

/// A peer at an event version that predates the schedule is accepted without one.
#[tokio::test(flavor = "multi_thread")]
async fn an_initiator_that_predates_the_consensus_schedule_is_accepted_without_one() {
    let mut rng = TestRng::default();
    let (accounts, gateways) = new_test_gateways(1, &mut rng).await;
    let peer = accounts[1].clone();

    let sign = honest_signer(peer.clone());
    let version = HandshakeTrailer::FIRST_VERSION - 1;
    let (verdict, _stream) = handshake_with_gateway_sending(
        dial_addr(&gateways[0]),
        &peer,
        4144,
        version,
        HandshakeTrailer::default(),
        sign,
    )
    .await
    .unwrap();
    assert!(matches!(verdict, ResponderProof::Accepted { .. }), "the handshake should have been accepted");

    let (gateway, address) = (gateways[0].clone(), peer.address());
    deadline!(Duration::from_secs(5), move || gateway.connected_addresses().contains(&address));
}

/// A peer at an event version that requires the schedule is rejected without one, rather than read
/// as a peer that predates it.
#[tokio::test(flavor = "multi_thread")]
async fn an_initiator_that_owes_a_consensus_schedule_is_rejected_without_one() {
    let mut rng = TestRng::default();
    let (accounts, gateways) = new_test_gateways(1, &mut rng).await;
    let peer = accounts[1].clone();

    let sign = honest_signer(peer.clone());
    let version = HandshakeTrailer::FIRST_VERSION;
    let (verdict, _stream) = handshake_with_gateway_sending(
        dial_addr(&gateways[0]),
        &peer,
        4145,
        version,
        HandshakeTrailer::default(),
        sign,
    )
    .await
    .unwrap();
    assert_eq!(verdict, ResponderProof::Rejected { reason: DisconnectReason::ProtocolViolation });
    assert!(!gateways[0].connected_addresses().contains(&peer.address()));
}

/// A peer that discloses the gateway's own genesis hash passes the genesis check.
#[tokio::test(flavor = "multi_thread")]
async fn an_initiator_that_shares_the_genesis_is_accepted() {
    let mut rng = TestRng::default();
    let (accounts, gateways) = new_test_gateways(1, &mut rng).await;
    let peer = accounts[1].clone();

    let trailer = trailer_for(&gateways[0]);
    let sign = honest_signer(peer.clone());
    let (verdict, _stream) = handshake_with_gateway_sending(
        dial_addr(&gateways[0]),
        &peer,
        4146,
        Event::<CurrentNetwork>::VERSION,
        trailer,
        sign,
    )
    .await
    .unwrap();
    assert!(matches!(verdict, ResponderProof::Accepted { .. }), "the handshake should have been accepted");

    let (gateway, address) = (gateways[0].clone(), peer.address());
    deadline!(Duration::from_secs(5), move || gateway.connected_addresses().contains(&address));
}

/// A peer that discloses a different genesis hash is on another network, and is rejected.
#[tokio::test(flavor = "multi_thread")]
async fn an_initiator_with_a_different_genesis_is_rejected() {
    let mut rng = TestRng::default();
    let (accounts, gateways) = new_test_gateways(1, &mut rng).await;
    let peer = accounts[1].clone();

    let trailer = HandshakeTrailer::new(ConsensusSchedule::of::<CurrentNetwork>(), [0; 32]);
    let sign = honest_signer(peer.clone());
    let (verdict, _stream) = handshake_with_gateway_sending(
        dial_addr(&gateways[0]),
        &peer,
        4147,
        Event::<CurrentNetwork>::VERSION,
        trailer,
        sign,
    )
    .await
    .unwrap();
    assert_eq!(verdict, ResponderProof::Rejected { reason: DisconnectReason::GenesisMismatch });
    assert!(!gateways[0].connected_addresses().contains(&peer.address()));
}

/// A peer at an event version that requires the genesis hash is rejected without one, rather than
/// read as a peer that predates it.
#[tokio::test(flavor = "multi_thread")]
async fn an_initiator_that_owes_a_genesis_hash_is_rejected_without_one() {
    let mut rng = TestRng::default();
    let (accounts, gateways) = new_test_gateways(1, &mut rng).await;
    let peer = accounts[1].clone();

    let sign = honest_signer(peer.clone());
    let (verdict, _stream) = handshake_with_gateway_sending(
        dial_addr(&gateways[0]),
        &peer,
        4148,
        HandshakeTrailer::GENESIS_VERSION,
        HandshakeTrailer { schedule: Some(ConsensusSchedule::of::<CurrentNetwork>()), ..Default::default() },
        sign,
    )
    .await
    .unwrap();
    assert_eq!(verdict, ResponderProof::Rejected { reason: DisconnectReason::ProtocolViolation });
    assert!(!gateways[0].connected_addresses().contains(&peer.address()));
}

/// A peer at an event version that predates the genesis hash is accepted without one.
#[tokio::test(flavor = "multi_thread")]
async fn an_initiator_that_predates_the_genesis_hash_is_accepted_without_one() {
    let mut rng = TestRng::default();
    let (accounts, gateways) = new_test_gateways(1, &mut rng).await;
    let peer = accounts[1].clone();

    let sign = honest_signer(peer.clone());
    let (verdict, _stream) = handshake_with_gateway_sending(
        dial_addr(&gateways[0]),
        &peer,
        4149,
        HandshakeTrailer::GENESIS_VERSION - 1,
        HandshakeTrailer { schedule: Some(ConsensusSchedule::of::<CurrentNetwork>()), ..Default::default() },
        sign,
    )
    .await
    .unwrap();
    assert!(matches!(verdict, ResponderProof::Accepted { .. }), "the handshake should have been accepted");

    let (gateway, address) = (gateways[0].clone(), peer.address());
    deadline!(Duration::from_secs(5), move || gateway.connected_addresses().contains(&address));
}

/// A genesis hash cut short in the trailer is malformed, not absent, so it is rejected even from a
/// peer at an event version that predates the genesis hash.
#[tokio::test(flavor = "multi_thread")]
async fn an_initiator_with_a_truncated_genesis_hash_is_rejected() {
    let mut rng = TestRng::default();
    let (accounts, gateways) = new_test_gateways(1, &mut rng).await;
    let peer = accounts[1].clone();

    for (version, listener_port) in
        [(HandshakeTrailer::GENESIS_VERSION - 1, 4150), (HandshakeTrailer::GENESIS_VERSION, 4151)]
    {
        let truncated = genesis_hash(&gateways[0])[..31].to_vec();
        let trailer = HandshakeTrailer {
            schedule: Some(ConsensusSchedule::of::<CurrentNetwork>()),
            genesis_hash: Some(truncated),
            accepts_links: false,
        };
        let sign = honest_signer(peer.clone());
        let (verdict, _stream) =
            handshake_with_gateway_sending(dial_addr(&gateways[0]), &peer, listener_port, version, trailer, sign)
                .await
                .unwrap();
        assert_eq!(verdict, ResponderProof::Rejected { reason: DisconnectReason::GenesisMismatch });
        assert!(!gateways[0].connected_addresses().contains(&peer.address()));
    }
}

/// A genesis hash cut short in the CBOR map of a peer at [`HandshakeTrailer::CBOR_VERSION`] makes the
/// whole message malformed, which the gateway rejects as a protocol violation.
#[tokio::test(flavor = "multi_thread")]
async fn an_initiator_with_a_truncated_genesis_hash_in_cbor_is_rejected() {
    let mut rng = TestRng::default();
    let (accounts, gateways) = new_test_gateways(1, &mut rng).await;
    let (gateway, peer) = (gateways[0].clone(), accounts[1].clone());

    let mut stream = TcpStream::connect(dial_addr(&gateway)).await.unwrap();
    write_noise_magic(&mut stream).await.unwrap();
    let mut noise = NoiseSession::new(stream, Role::Initiator).unwrap();

    let version = Event::<CurrentNetwork>::VERSION;
    let hint = HandshakeHint { version, listener_port: 4153, address: peer.address() };
    noise.send(&hint.to_bytes_le().unwrap()).await.unwrap();
    let ResponderInfo { info: peer_info, .. } =
        decode_responder_info(version, dial_addr(&gateway), &noise.recv().await.unwrap()).unwrap();

    let binding = binding_message(HANDSHAKE_DOMAIN, Role::Initiator, &noise.handshake_hash().unwrap());
    let signature = Data::Object(peer.sign_bytes(&binding, &mut rand::rng()).unwrap());
    let our_info = PeerInfo::new(4153, peer.address(), peer_info.restrictions_id, None);
    let schedule = ConsensusSchedule::of::<CurrentNetwork>();
    let genesis_hash = genesis_hash(&gateway);
    let message_3 =
        encode_initiator_info(peer_info.version, our_info, schedule, genesis_hash, false, signature).unwrap();

    // Re-encode the value of "genesis", a 32-byte string, as its first 31 bytes.
    let genesis_entry = [&b"\x67genesis\x58\x20"[..], &genesis_hash].concat();
    let start = message_3.windows(genesis_entry.len()).position(|window| window == genesis_entry).unwrap();
    let truncated_entry = [&b"\x67genesis\x58\x1f"[..], &genesis_hash[..31]].concat();
    let message_3 = [&message_3[..start], &truncated_entry[..], &message_3[start + genesis_entry.len()..]].concat();
    noise.send(&message_3).await.unwrap();

    let mut noise = noise.into_transport_mode().unwrap();
    let verdict = ResponderProof::<CurrentNetwork>::from_bytes_le(&noise.recv().await.unwrap()).unwrap();

    assert_eq!(verdict, ResponderProof::Rejected { reason: DisconnectReason::ProtocolViolation });
    assert!(!gateway.connected_addresses().contains(&peer.address()));
}

/// A gateway that dials a validator on a network with a different genesis block turns it away on its
/// metadata, before signing anything for it.
#[tokio::test(flavor = "multi_thread")]
async fn an_initiator_rejects_a_responder_with_a_different_genesis() {
    let mut rng = TestRng::default();
    let (accounts, committee) = shared_test_committee(COMMITTEE_SIZE, &mut rng);

    // Two chains with the same committee. The test genesis cache is keyed by the generator key, which
    // `sample_ledger` takes from the first account, so the second chain starts from another member.
    let mut other_accounts = accounts.clone();
    other_accounts.rotate_left(1);
    let mut ledgers = Vec::with_capacity(2);
    for chain_accounts in [accounts.clone(), other_accounts] {
        let committee = committee.clone();
        let mut rng_ = TestRng::fixed(rng.random());
        ledgers
            .push(task::spawn_blocking(move || sample_ledger(&chain_accounts, &committee, &mut rng_)).await.unwrap());
    }

    let gateway_a = run_test_gateway(accounts[0].clone(), ledgers[0].clone()).await;
    let gateway_b = run_test_gateway(accounts[1].clone(), ledgers[1].clone()).await;
    assert_ne!(genesis_hash(&gateway_a), genesis_hash(&gateway_b));

    // The reason reaches the caller as text, having passed through an I/O error on the way out of the
    // handshake.
    let error = gateway_a.tcp().connect(dial_addr(&gateway_b)).await.unwrap_err();
    assert_eq!(error.to_string(), DisconnectReason::GenesisMismatch.to_string());

    // Neither side may end up considering the other a peer.
    assert!(!gateway_a.connected_addresses().contains(&accounts[1].address()));
    assert!(!gateway_b.connected_addresses().contains(&accounts[0].address()));
}

/// The receiver of the block requests a gateway reports as unavailable.
type UnavailableReceiver = mpsc::Receiver<(SocketAddr, BlockRequest, BlockResponseStatus)>;

/// Runs a gateway for the first of `accounts` with a sync sender. Returns the gateway, the
/// receiver of the block requests it reports as unavailable, and its primary receiver, which has
/// to stay open. Disconnecting peers are removed from sync at once.
async fn run_sync_gateway(
    accounts: &[Account<CurrentNetwork>],
    ledger: Arc<TranslucentLedgerService<CurrentNetwork, ConsensusMemory<CurrentNetwork>>>,
) -> (Gateway<CurrentNetwork>, UnavailableReceiver, PrimaryReceiver<CurrentNetwork>) {
    let gateway = sample_gateway(accounts[0].clone(), sample_storage(ledger.clone()), ledger);
    let (sync_sender, sync_receiver) = init_sync_channels();
    let (primary_tx, primary_rx) = init_primary_channels();
    gateway.run(primary_tx, [].into(), Some(sync_sender)).await.unwrap();

    let SyncReceiver { rx_block_sync_block_unavailable, mut rx_block_sync_remove_peer, .. } = sync_receiver;
    task::spawn(async move {
        while let Some((_, callback)) = rx_block_sync_remove_peer.recv().await {
            let _ = callback.send(());
        }
    });
    (gateway, rx_block_sync_block_unavailable, primary_rx)
}

/// Returns the first event the stream yields that `select` picks, skipping the others.
async fn next_event<T>(
    framed: &mut Framed<&mut TcpStream, EventCodec<CurrentNetwork>>,
    select: impl Fn(Event<CurrentNetwork>) -> Option<T>,
) -> Option<T> {
    timeout(Duration::from_secs(5), async {
        while let Ok(Some(event)) = framed.try_next().await {
            if let Some(value) = select(event) {
                return Some(value);
            }
        }
        None
    })
    .await
    .expect("the gateway did not send the event in time")
}

/// Tests the status replies a gateway exchanges with a peer at the status version: it answers a
/// request past its tip with `NotYet`, reports a `NotYet` reply to sync, and disconnects a peer
/// whose reply contradicts its request.
#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_exchanges_status_replies_with_a_new_peer() {
    let mut rng = TestRng::default();
    let (accounts, committee) = shared_test_committee(COMMITTEE_SIZE, &mut rng);
    let accounts_ = accounts.clone();
    let mut rng_ = TestRng::fixed(rng.random());
    let ledger = task::spawn_blocking(move || sample_ledger(&accounts_, &committee, &mut rng_)).await.unwrap();
    let (gateway, mut unavailable, _primary_rx) = run_sync_gateway(&accounts, ledger).await;
    let peer = accounts[1].clone();
    const { assert!(Event::<CurrentNetwork>::VERSION >= Event::<CurrentNetwork>::STATUS_EVENT_VERSION) };

    let (verdict, mut stream) =
        handshake_with_gateway(&gateway, &peer, 4140, honest_signer(peer.clone())).await.unwrap();
    assert!(matches!(verdict, ResponderProof::Accepted { .. }));
    let mut framed = Framed::new(&mut stream, EventCodec::<CurrentNetwork>::default());
    let peer_ip = SocketAddr::from(([127, 0, 0, 1], 4140));
    let (gateway_clone, address) = (gateway.clone(), peer.address());
    deadline!(Duration::from_secs(5), move || gateway_clone.connected_addresses().contains(&address));

    // The gateway answers a request past its tip with `NotYet`.
    let request = BlockRequest::new(1, 3).unwrap();
    framed.send(Event::BlockRequest(request)).await.unwrap();
    let response = next_event(&mut framed, |event| match event {
        Event::BlockResponse(response) => Some(response),
        _ => None,
    })
    .await
    .unwrap();
    assert_eq!(response.request, request);
    assert_eq!(response.status, BlockResponseStatus::NotYet { latest_height: gateway.ledger().latest_block_height() });

    // A `NotYet` reply to the gateway's request reaches sync.
    let solicit = |request| {
        let gateway = gateway.clone();
        async move { assert!(gateway.send(peer_ip, Event::BlockRequest(request)).await.is_some()) }
    };
    solicit(request).await;
    next_event(&mut framed, |event| matches!(event, Event::BlockRequest(r) if r == request).then_some(()))
        .await
        .unwrap();
    let status = BlockResponseStatus::NotYet { latest_height: 0 };
    framed.send(Event::BlockResponse(BlockResponse::unavailable(request, status))).await.unwrap();
    let reported = timeout(Duration::from_secs(5), unavailable.recv()).await;
    assert_eq!(reported.unwrap(), Some((peer_ip, request, status)));
    assert!(gateway.connected_addresses().contains(&peer.address()));

    // A reply that contradicts its request disconnects the peer.
    let request = BlockRequest::new(2, 4).unwrap();
    solicit(request).await;
    next_event(&mut framed, |event| matches!(event, Event::BlockRequest(r) if r == request).then_some(()))
        .await
        .unwrap();
    let status = BlockResponseStatus::Pruned { oldest_retained: 2 };
    framed.send(Event::BlockResponse(BlockResponse::unavailable(request, status))).await.unwrap();
    let (gateway_clone, address) = (gateway.clone(), peer.address());
    deadline!(Duration::from_secs(5), move || !gateway_clone.connected_addresses().contains(&address));
}

/// Tests that a gateway sends no status reply to a peer below the status version: a request past
/// its tip disconnects the peer.
#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_disconnects_an_old_peer_that_asks_past_its_tip() {
    let mut rng = TestRng::default();
    let (accounts, committee) = shared_test_committee(COMMITTEE_SIZE, &mut rng);
    let accounts_ = accounts.clone();
    let mut rng_ = TestRng::fixed(rng.random());
    let ledger = task::spawn_blocking(move || sample_ledger(&accounts_, &committee, &mut rng_)).await.unwrap();
    let (gateway, _unavailable, _primary_rx) = run_sync_gateway(&accounts, ledger).await;
    let peer = accounts[1].clone();

    let version = Event::<CurrentNetwork>::STATUS_EVENT_VERSION - 1;
    let (verdict, mut stream) = handshake_with_gateway_sending(
        dial_addr(&gateway),
        &peer,
        4140,
        version,
        trailer_for(&gateway),
        honest_signer(peer.clone()),
    )
    .await
    .unwrap();
    assert!(matches!(verdict, ResponderProof::Accepted { .. }));
    let mut framed = Framed::new(&mut stream, EventCodec::<CurrentNetwork>::default());
    let (gateway_clone, address) = (gateway.clone(), peer.address());
    deadline!(Duration::from_secs(5), move || gateway_clone.connected_addresses().contains(&address));

    framed.send(Event::BlockRequest(BlockRequest::new(1, 3).unwrap())).await.unwrap();
    let response = next_event(&mut framed, |event| match event {
        Event::BlockResponse(response) => Some(response),
        _ => None,
    })
    .await;
    assert!(response.is_none(), "the gateway sent {response:?}");
    let (gateway_clone, address) = (gateway.clone(), peer.address());
    deadline!(Duration::from_secs(5), move || !gateway_clone.connected_addresses().contains(&address));
}

/// How long to wait for a stalled handshake to time out.
fn handshake_timeout_with_margin() -> Duration {
    Duration::from_millis(<Gateway<CurrentNetwork> as Handshake>::TIMEOUT_MS + 3_000)
}

/// A responder that accepts the connection and then never answers holds the dialing gateway's
/// handshake until it times out. Once it has, the peer must be dialable again; a peer stuck as
/// connecting is never dialed by the heartbeat and turns away every inbound handshake.
#[tokio::test(flavor = "multi_thread")]
async fn a_timed_out_outbound_handshake_does_not_leave_the_peer_connecting() {
    let mut rng = TestRng::default();
    let (_accounts, gateways) = new_test_gateways(1, &mut rng).await;
    let gateway = gateways[0].clone();

    // Accept connections and keep them open without ever writing to them.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_addr = listener.local_addr().unwrap();
    let _silent = task::spawn(async move {
        let mut streams = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            streams.push(stream);
        }
    });

    // A validator was seen at this address before.
    let last_known_aleo_addr = Account::<CurrentNetwork>::new(&mut rng).unwrap().address();
    let mut candidate = Peer::new_candidate(silent_addr, false);
    if let Peer::Candidate(peer) = &mut candidate {
        peer.last_known_aleo_addr = Some(last_known_aleo_addr);
    }
    gateway.peer_pool().write().insert(silent_addr, candidate);

    let dial = task::spawn({
        let gateway = gateway.clone();
        async move { gateway.tcp().connect(silent_addr).await }
    });
    let g = gateway.clone();
    deadline!(Duration::from_secs(5), move || g.is_connecting(silent_addr));

    let result = timeout(handshake_timeout_with_margin(), dial).await.expect("the handshake never timed out").unwrap();
    assert!(
        matches!(&result, Err(ConnectError::IoError(e)) if e.kind() == io::ErrorKind::TimedOut),
        "the handshake should have timed out: {result:?}"
    );

    match gateway.peer_pool().read().get(&silent_addr) {
        Some(Peer::Candidate(peer)) => assert_eq!(peer.last_known_aleo_addr, Some(last_known_aleo_addr)),
        peer => panic!("the timed-out peer should be a candidate again, found {peer:?}"),
    }
    match gateway.connect(silent_addr) {
        Err(ConnectError::AlreadyConnecting { .. }) => panic!("a timed-out peer can never be dialed again"),
        Ok(handle) => handle.abort(),
        Err(_) => {}
    }
}

/// An initiator that stalls after its first message holds the responder's handshake until it times
/// out. The validator it claimed to be must still be able to connect afterwards, in both directions.
#[tokio::test(flavor = "multi_thread")]
async fn a_timed_out_inbound_handshake_does_not_block_the_validator() {
    let mut rng = TestRng::default();
    let (accounts, gateways) = new_test_gateways(2, &mut rng).await;
    let (gateway_a, gateway_b) = (gateways[0].clone(), gateways[1].clone());
    let addr_b = dial_addr(&gateway_b);

    // Open a handshake with gateway A as validator B, then stall after the hint, as a peer does
    // whose later messages are lost.
    let mut stream = TcpStream::connect(dial_addr(&gateway_a)).await.unwrap();
    write_noise_magic(&mut stream).await.unwrap();
    let mut noise = NoiseSession::new(stream, Role::Initiator).unwrap();
    let version = Event::<CurrentNetwork>::VERSION;
    let hint = HandshakeHint { version, listener_port: addr_b.port(), address: accounts[1].address() };
    noise.send(&hint.to_bytes_le().unwrap()).await.unwrap();

    let a = gateway_a.clone();
    deadline!(Duration::from_secs(5), move || a.is_connecting(addr_b));
    // Keep the stalled stream open until gateway A gives up on it, so that it is the timeout, and
    // not a closed socket, that ends the handshake.
    let a = gateway_a.clone();
    deadline!(handshake_timeout_with_margin(), move || a.tcp().num_connecting() == 0);
    drop(noise);

    assert!(!gateway_a.is_connecting(addr_b), "validator B is still marked as connecting");

    // The real validator B dials gateway A.
    gateway_b.tcp().connect(dial_addr(&gateway_a)).await.unwrap();
    let (a, b) = (gateway_a.clone(), gateway_b.clone());
    let (address_a, address_b) = (accounts[0].address(), accounts[1].address());
    deadline!(Duration::from_secs(5), move || {
        a.connected_addresses().contains(&address_b) && b.connected_addresses().contains(&address_a)
    });
}

/// A gateway answers an initiator below [`HandshakeTrailer::CBOR_VERSION`] in the original layout,
/// which still states the gateway's own version and meets what that peer requires of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_answers_an_initiator_below_the_cbor_version_in_the_original_layout() {
    let mut rng = TestRng::default();
    let (accounts, gateways) = new_test_gateways(1, &mut rng).await;
    let (gateway, peer) = (gateways[0].clone(), accounts[1].clone());

    let version = HandshakeTrailer::CBOR_VERSION - 1;
    let sign = honest_signer(peer.clone());
    let (verdict, _stream) =
        handshake_with_gateway_sending(dial_addr(&gateway), &peer, 4152, version, trailer_for(&gateway), sign)
            .await
            .unwrap();
    assert!(matches!(verdict, ResponderProof::Accepted { .. }), "the handshake should have been accepted");

    let address = peer.address();
    deadline!(Duration::from_secs(5), move || gateway.connected_addresses().contains(&address));
}

/// Answers a gateway's dial as a responder below [`HandshakeTrailer::CBOR_VERSION`], which speaks the
/// original layout, and returns the gateway's third message as such a peer reads it, along with the
/// binding that message's signature is over.
///
/// The stream is handed back, so that the connection stays open.
async fn respond_in_the_original_layout(
    listener: TcpListener,
    gateway: Gateway<CurrentNetwork>,
    account: Account<CurrentNetwork>,
) -> io::Result<(InitiatorInfo<CurrentNetwork>, Vec<u8>, TcpStream)> {
    let listener_port = listener.local_addr()?.port();
    let (mut stream, _) = listener.accept().await?;
    let (protocol, _) = detect_handshake_protocol(&mut stream).await?;
    assert_eq!(protocol, HandshakeProtocol::Noise);

    let pending = PendingSession::accept(stream).await?;
    let hint = HandshakeHint::<CurrentNetwork>::from_bytes_le(pending.first_payload()?).unwrap();
    assert_eq!(hint.version, Event::<CurrentNetwork>::VERSION);
    let mut noise = pending.into_session()?;

    let restrictions_id = gateway.ledger().latest_restrictions_id();
    let mut our_info = PeerInfo::new(listener_port, account.address(), restrictions_id, None);
    our_info.version = HandshakeTrailer::CBOR_VERSION - 1;
    noise.send(&ResponderInfo { info: our_info, trailer: trailer_for(&gateway) }.to_bytes_le().unwrap()).await?;
    let peer_binding = binding_message(HANDSHAKE_DOMAIN, Role::Initiator, &noise.handshake_hash()?);

    let message_3 = InitiatorInfo::<CurrentNetwork>::from_bytes_le(&noise.recv().await?).unwrap();
    let binding = binding_message(HANDSHAKE_DOMAIN, Role::Responder, &noise.handshake_hash()?);
    let mut noise = noise.into_transport_mode()?;
    let signature = account.sign_bytes(&binding, &mut rand::rng()).unwrap();
    noise.send(&ResponderProof::Accepted { signature: Data::Object(signature) }.to_bytes_le().unwrap()).await?;

    Ok((message_3, peer_binding, noise.into_inner()))
}

/// A gateway that dials a responder below [`HandshakeTrailer::CBOR_VERSION`] sends it the original
/// layout, which still states the gateway's own version and meets what that peer requires of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_initiates_with_a_responder_below_the_cbor_version_in_the_original_layout() {
    let mut rng = TestRng::default();
    let (accounts, gateways) = new_test_gateways(1, &mut rng).await;
    let (gateway, peer) = (gateways[0].clone(), accounts[1].clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let responder = task::spawn(respond_in_the_original_layout(listener, gateway.clone(), peer.clone()));

    gateway.tcp().connect(listener_addr).await.unwrap();
    let (message_3, binding, _stream) = responder.await.unwrap().unwrap();

    assert_eq!(message_3.info.version, Event::<CurrentNetwork>::VERSION);
    assert_eq!(message_3.info.address, accounts[0].address());
    assert_eq!(message_3.trailer, trailer_for(&gateway));
    assert!(message_3.signature.deserialize_blocking().unwrap().verify_bytes(&accounts[0].address(), &binding));

    let address = peer.address();
    deadline!(Duration::from_secs(5), move || gateway.connected_addresses().contains(&address));
}
