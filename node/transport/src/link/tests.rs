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

//! The tests of links.

use super::*;
use crate::{
    Class,
    Frames,
    FramesReceived,
    Place,
    Refusal,
    Refusals,
    Reply,
    Response,
    conn::{CLIENT_PREFACE, MAX_OWN_RESETS, READY_PATH},
    items::BODY_CHUNK_BYTES,
    start_requester,
    start_server,
    test_helpers::{
        ACCEPTOR,
        AdmitOnly,
        BULK_ITEM_BYTES,
        DIALER,
        FakeIdentity,
        HandLink,
        LINK,
        LINK_BULK,
        LINK_BULK_ENDS_LATE,
        LINK_BULK_LATE,
        LINK_BULK_REFUSE,
        LINK_BULK_TWO_CHUNKS,
        LINK_BULK_WORK,
        LINK_ECHO,
        LINK_FLOW,
        LINK_HASTY,
        LINK_HOLD,
        LINK_NEVER,
        LINK_ROUTES,
        LINK_SLOW,
        LinkHandler,
        Node,
        Pipes,
        REFUSALS,
        RawClient,
        RawFrame,
        RawServer,
        Seen,
        TWO_CHUNKS_ITEM_BYTES,
        Target,
        TestLinks,
        WAIT,
        Wire,
        WireState,
        addr_of,
        dial_by_hand,
        fake,
        frame,
        ip_of,
        is_down,
        is_up,
        join,
        link_by_hand,
        link_config,
        link_route,
        linked,
        logged,
        node,
        node_admitting,
        node_of,
        node_with,
        raw,
        raw_client,
        raw_server,
        ready_client,
        resets_spent,
        setup,
        signatures,
        soon,
        source_of,
        start_by_hand,
        try_start_by_hand,
        until,
        until_is,
        wire,
    },
};

use std::{
    cell::RefCell,
    net::{Ipv4Addr, Ipv6Addr},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::RecvTimeoutError,
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::mpsc,
};

type Event = LinkEvent<FakeIdentity>;

const MS: Duration = Duration::from_millis(1);

/// Whether an event is the failed setup of a connection that the node accepted, for `why`.
fn failed_for(why: impl Fn(&SetupFailure) -> bool) -> impl Fn(&Event) -> bool {
    move |event| matches!(event, LinkEvent::SetupFailed { dialed: false, why: failure, .. } if why(failure))
}

fn timed_out(event: &Event) -> bool {
    failed_for(|why| matches!(why, SetupFailure::Timeout))(event)
}

fn closed_in_setup(event: &Event) -> bool {
    matches!(event, LinkEvent::SetupFailed { why: SetupFailure::Closed, .. })
}

fn closed_down(event: &Event) -> bool {
    matches!(event, LinkEvent::Down { why: LinkEnd::Closed, .. })
}

/// Whether an event is the end of a link, dialed or not, at h2's limit of resets on its forward
/// connection.
fn spent(dialed: bool) -> impl Fn(&Event) -> bool {
    move |event| {
        let spent = LinkEnd::Connection { role: Role::Forward, reason: resets_spent() };
        matches!(event, LinkEvent::Down { dialed: by, why, .. } if *by == dialed && *why == spent)
    }
}

fn turned_away_for(why: TurnedAway) -> impl Fn(&Event) -> bool {
    move |event| matches!(event, LinkEvent::TurnedAway { why: away, .. } if *away == why)
}

/// The node `fake(2)` with a setup deadline of 300 ms.
fn hasty() -> Node {
    node_with(2, link_config(2, 300 * MS))
}

/// `192.0.2.7` as an IPv4-mapped address.
fn mapped(port: u16) -> SocketAddr {
    SocketAddr::new(Ipv6Addr::from_bits(0xffff_c000_0207).into(), port)
}

/// A request on the link of `from` to `to`, whose whole reply is read.
async fn ask(
    from: &Node,
    to: SocketAddr,
    route: &'static Route,
    body: &'static [u8],
) -> Result<Vec<Bytes>, RequestError> {
    soon(async { from.links.request(to, route, Bytes::from_static(body)).await?.collect().await }).await
}

/// A request of `from` to `to` that is never answered, in a task of its own.
fn ask_in_vain(from: &Node, to: SocketAddr) -> tokio::task::JoinHandle<Result<(), RequestError>> {
    let links = from.links.clone();
    tokio::spawn(async move { links.request(to, &LINK_NEVER, Bytes::new()).await.map(drop) })
}

/// Checks that a request of `from` to `to` fails with `NoLink` without a wait.
async fn assert_no_link(from: &Node, to: SocketAddr) {
    let started = Instant::now();
    let outcome = soon(from.links.request(to, &LINK_BULK, Bytes::new())).await.map(drop);
    assert!(matches!(outcome, Err(RequestError::NoLink)), "{outcome:?}");
    assert!(started.elapsed() < 100 * MS, "{:?}", started.elapsed());
}

/// A node whose dials to `fake(2)` come to the test.
fn dialer_to_hand() -> (Node, mpsc::UnboundedReceiver<Wire>) {
    dialer_to_hand_with(link_config(1, WAIT))
}

fn dialer_to_hand_with(config: LinkConfig) -> (Node, mpsc::UnboundedReceiver<Wire>) {
    let a = node_with(1, config);
    let (wires, dialed) = mpsc::unbounded_channel();
    a.pipes.route(addr_of(2), Target::Hand(wires));
    (a, dialed)
}

/// `fake(2)` accepts by hand the next connection that `fake(1)` dials.
async fn accept_by_hand(dialed: &mut mpsc::UnboundedReceiver<Wire>) -> Established<Wire, FakeIdentity> {
    let wire = soon(dialed.recv()).await.unwrap();
    soon(accept(&setup(2), wire, ip_of(1), &AdmitOnly(vec![[1; 32]]))).await.unwrap()
}

/// `fake(2)` accepts by hand the two connections of a link that `fake(1)` dials: a raw server on
/// the forward one and a requester on the reverse one.
async fn accept_link_by_hand(dialed: &mut mpsc::UnboundedReceiver<Wire>) -> (RawServer, Requester) {
    let forward = accept_by_hand(dialed).await;
    let reverse = accept_by_hand(dialed).await;
    let server = raw_server(forward.stream);
    (server, soon(start_requester(reverse, &Config::default(), &Budget::default(), Arc::default())).await.unwrap())
}

#[tokio::test]
async fn a_link_comes_up_and_carries_requests_both_ways() {
    let (a, b) = linked().await;
    let expected = |address, listener_addr, dialed| {
        move |event: &Event| {
            matches!(event, LinkEvent::Up { peer, dialed: by_this_node }
                if peer.address == address && peer.listener_addr == listener_addr && *by_this_node == dialed)
        }
    };
    assert_eq!((a.seen.count(expected([2; 32], b.addr, true)), a.seen.len()), (1, 1), "{}", a.seen.text());
    assert_eq!((b.seen.count(expected([1; 32], a.addr, false)), b.seen.len()), (1, 1), "{}", b.seen.text());
    assert!(a.links.is_up(b.addr) && b.links.is_up(a.addr));
    assert_eq!(a.pipes.dials(), 2);

    assert_eq!(ask(&a, b.addr, &LINK_ECHO, b"ping").await.unwrap(), [&b"ping"[..]]);
    assert_eq!(*b.handler.calls.lock(), [(a.addr, [1; 32], "/echo")]);
    assert_eq!(ask(&b, a.addr, &LINK_ECHO, b"pong").await.unwrap(), [&b"pong"[..]]);
    assert_eq!(*a.handler.calls.lock(), [(b.addr, [2; 32], "/echo")]);
}

#[tokio::test]
async fn nothing_is_served_on_an_unpaired_connection() {
    let b = hasty();
    let started = Instant::now();
    let (wire, forward) = dial_by_hand(&b, 1, source_of(1), Role::Forward, LINK).await;
    let config = Config::default();
    let start = tokio::spawn(async move {
        start_requester(forward.unwrap(), &config, &Budget::default(), Arc::default()).await.map(drop)
    });

    tokio::time::sleep(200 * MS).await;
    assert!(!start.is_finished() && !wire.is_dropped(ACCEPTOR));
    let at_deadline = |event: &Event| {
        matches!(event, LinkEvent::SetupFailed { ip, listener_addr, dialed: false, why: SetupFailure::Timeout }
            if *ip == ip_of(1) && *listener_addr == Some(addr_of(1)))
    };
    b.seen.wait(1, at_deadline).await;
    assert!(started.elapsed() >= 240 * MS, "{:?}", started.elapsed());
    until(|| wire.is_dropped(ACCEPTOR)).await;
    assert!(soon(start).await.unwrap().is_err());
    assert_eq!(b.seen.len(), 1, "{}", b.seen.text());
    assert!(b.handler.calls.lock().is_empty());
}

#[tokio::test]
async fn an_attempt_has_one_deadline() {
    // A dialer by hand whose second connection comes 300 ms after the first, and which then
    // starts HTTP/2 on neither. The second time, the start has a limit of its own, which begins
    // with the second connection.
    for start_deadline in [Duration::from_secs(10), 500 * MS] {
        let mut config = link_config(2, 600 * MS);
        config.connection.start_deadline = start_deadline;
        let b = node_with(2, config);
        let started = Instant::now();
        let (forward, _dialed_forward) = dial_by_hand(&b, 1, source_of(1), Role::Forward, LINK).await;
        tokio::time::sleep_until(started + 300 * MS).await;
        let (reverse, _dialed_reverse) = dial_by_hand(&b, 1, source_of(1), Role::Reverse, LINK).await;
        b.seen.wait(1, timed_out).await;
        let elapsed = started.elapsed();
        assert!(elapsed >= 480 * MS && elapsed < 900 * MS, "{elapsed:?}");
        until(|| forward.is_dropped(ACCEPTOR) && reverse.is_dropped(ACCEPTOR)).await;
        assert_eq!(b.seen.len(), 1, "{}", b.seen.text());
    }

    // A dial to an acceptor by hand that answers the first hello and then nothing.
    let (a, mut dialed) = dialer_to_hand_with(link_config(1, 300 * MS));
    let started = Instant::now();
    a.links.open(addr_of(2), [2; 32], None);
    let _forward = accept_by_hand(&mut dialed).await;
    let _reverse = soon(dialed.recv()).await.unwrap();
    a.seen
        .wait(1, |event| matches!(event, LinkEvent::SetupFailed { dialed: true, why: SetupFailure::Timeout, .. }))
        .await;
    let elapsed = started.elapsed();
    assert!(elapsed >= 240 * MS && elapsed < 600 * MS, "{elapsed:?}");
    until(|| a.pipes.wires().iter().all(|wire| wire.is_dropped(DIALER))).await;
    assert_eq!((a.seen.len(), a.pipes.dials()), (1, 2), "{}", a.seen.text());

    // The connection that is handed over first sends its hello last, and so finds its partner
    // waiting: the attempt ends 600 ms after the first hand-over.
    let b = node_with(2, link_config(2, 600 * MS));
    let started = Instant::now();
    let (dialer, acceptor, forward) = wire();
    b.links.hand_over(acceptor, source_of(1));
    tokio::time::sleep_until(started + 300 * MS).await;
    let (reverse, _dialed_reverse) = dial_by_hand(&b, 1, source_of(1), Role::Reverse, LINK).await;
    tokio::time::sleep_until(started + 350 * MS).await;
    let _dialed_forward = dial(&setup(1), dialer, Role::Forward, LINK, &[2; 32]).await.unwrap();
    b.seen.wait(1, timed_out).await;
    let elapsed = started.elapsed();
    assert!(elapsed >= 580 * MS && elapsed < 800 * MS, "{elapsed:?}");
    until(|| forward.is_dropped(ACCEPTOR) && reverse.is_dropped(ACCEPTOR)).await;
    assert_eq!(b.seen.len(), 1, "{}", b.seen.text());
}

#[tokio::test]
async fn connections_pair_only_within_one_peer_and_link_id() {
    // One link id on the forward connection of one peer and the reverse connection of another.
    let b = hasty();
    let (_forward, dialed_forward) = dial_by_hand(&b, 1, source_of(1), Role::Forward, LINK).await;
    let (_reverse, dialed_reverse) = dial_by_hand(&b, 3, source_of(3), Role::Reverse, LINK).await;
    assert!(dialed_forward.is_ok() && dialed_reverse.is_ok());
    b.seen.wait(2, timed_out).await;
    assert_eq!(b.seen.len(), 2, "{}", b.seen.text());

    // One peer, the forward connection of one link id and the reverse connection of another.
    let b = hasty();
    let (_forward, dialed_forward) = dial_by_hand(&b, 1, source_of(1), Role::Forward, [1; 16]).await;
    let (_reverse, dialed_reverse) = dial_by_hand(&b, 1, source_of(1), Role::Reverse, [2; 16]).await;
    assert!(dialed_forward.is_ok() && dialed_reverse.is_ok());
    b.seen.wait(1, failed_for(|why| matches!(why, SetupFailure::Unpaired))).await;
    b.seen.wait(1, timed_out).await;
    assert_eq!(b.seen.len(), 2, "{}", b.seen.text());
    assert!(!b.links.is_up(addr_of(1)));

    // One listener address and one link id, the forward connection of one identity and the
    // reverse connection of another.
    let b = hasty();
    let (_forward, dialed_forward) = dial_by_hand(&b, 1, source_of(1), Role::Forward, LINK).await;
    let (dialer, reverse) = silent(&b, source_of(1));
    let other = Setup { listener_port: 4001, ..setup(3) };
    let dialed_reverse = soon(dial(&other, dialer, Role::Reverse, LINK, &[2; 32])).await;
    assert!(dialed_forward.is_ok() && dialed_reverse.is_ok());
    b.seen.wait(1, failed_for(|why| matches!(why, SetupFailure::Conflict))).await;
    until(|| reverse.is_dropped(ACCEPTOR)).await;
    b.seen.wait(1, timed_out).await;
    assert_eq!(b.seen.len(), 2, "{}", b.seen.text());

    // One peer and one link id, the forward connection twice: the first one still pairs.
    let b = node(2);
    let (first, dialed_first) = dial_by_hand(&b, 1, source_of(1), Role::Forward, LINK).await;
    let (second, dialed_second) = dial_by_hand(&b, 1, source_of(1), Role::Forward, LINK).await;
    assert!(dialed_second.is_ok());
    b.seen.wait(1, failed_for(|why| matches!(why, SetupFailure::Conflict))).await;
    until(|| second.is_dropped(ACCEPTOR)).await;
    assert!(!first.is_dropped(ACCEPTOR));
    let (_reverse, dialed_reverse) = dial_by_hand(&b, 1, source_of(1), Role::Reverse, LINK).await;
    let _started = soon(start_by_hand(&b, dialed_first.unwrap(), dialed_reverse.unwrap())).await;
    b.seen.wait(1, is_up).await;
    assert_eq!(b.seen.len(), 2, "{}", b.seen.text());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_connections_arriving_at_once_pair_once() {
    const ROUNDS: usize = 300;
    let b = Arc::new(node(2));
    let mut wires = Vec::new();
    for round in 0..ROUNDS {
        let link_id = [round as u8; 16];
        let [forward, reverse] = [Role::Forward, Role::Reverse].map(|role| {
            let b = b.clone();
            tokio::spawn(async move { dial_by_hand(&b, 1, source_of(1), role, link_id).await })
        });
        let (forward, dialed_forward) = soon(forward).await.unwrap();
        let (reverse, dialed_reverse) = soon(reverse).await.unwrap();
        let started = soon(start_by_hand(&b, dialed_forward.unwrap(), dialed_reverse.unwrap())).await;
        b.seen.wait(round + 1, is_up).await;
        drop(started);
        b.seen.wait(round + 1, is_down).await;
        // The link is out of the way of the next one.
        nothing_left(&b).await;
        wires.extend([forward, reverse]);
    }
    until(|| wires.iter().all(|wire| wire.is_dropped(ACCEPTOR))).await;
    assert_eq!((b.seen.count(is_up), b.seen.len()), (ROUNDS, 2 * ROUNDS));
}

#[tokio::test]
async fn one_connection_ending_ends_the_link() {
    for cut in [Role::Forward, Role::Reverse] {
        let (a, b) = linked().await;
        // The request in flight is on the connection that is not cut.
        let (asking, asked, served) = match cut {
            Role::Forward => (&b, a.addr, &a),
            Role::Reverse => (&a, b.addr, &b),
        };
        let in_flight = ask_in_vain(asking, asked);
        until(|| !served.handler.calls.lock().is_empty()).await;

        let wires = a.pipes.wires();
        let (cut_wire, other_wire) = if cut == Role::Forward { (&wires[0], &wires[1]) } else { (&wires[1], &wires[0]) };
        cut_wire.cut();
        for (end, peer) in [(&a, b.addr), (&b, a.addr)] {
            end.seen.wait(1, is_down).await;
            let of_the_cut = |event: &Event| {
                matches!(event, LinkEvent::Down { why: LinkEnd::Connection { role, reason }, .. }
                    if *role == cut && *reason != EndReason::Local)
            };
            assert_eq!((end.seen.count(of_the_cut), end.seen.len()), (1, 2), "{}", end.seen.text());
            assert!(!end.links.is_up(peer));
            assert_no_link(end, peer).await;
        }
        until(|| other_wire.is_dropped(DIALER) && other_wire.is_dropped(ACCEPTOR)).await;
        let outcome = soon(in_flight).await.unwrap();
        assert!(matches!(outcome, Err(RequestError::Link(_))), "{outcome:?}");
    }
}

#[tokio::test]
async fn a_spent_reset_count_is_reported_as_such() {
    const REQUESTS: u32 = MAX_OWN_RESETS as u32 + 100;

    let (a, mut dialed) = dialer_to_hand();
    a.links.open(addr_of(2), [2; 32], None);
    let (server, _requester) = accept_link_by_hand(&mut dialed).await;
    a.seen.wait(1, is_up).await;

    for _ in 0..REQUESTS {
        assert!(ask(&a, addr_of(2), &LINK_ECHO, b"").await.unwrap().is_empty());
    }
    // The ready request was on stream 1, and each request on the next odd stream.
    server.send((1..=REQUESTS).flat_map(|request| frame(raw::DATA, 0, 2 * request + 1, &[])).collect());
    a.seen.wait(1, is_down).await;
    assert_eq!((a.seen.count(spent(true)), a.seen.len()), (1, 2), "{}", a.seen.text());
}

#[tokio::test]
async fn a_peer_that_breaks_http2_on_many_streams_ends_the_link_at_a_limit() {
    let b = node(2);
    let (mut client, _server, ..) = raw_link(&b).await;
    // Requests that state a body of no bytes and send one: h2 resets the stream of each.
    let mut breaches = Vec::new();
    for _ in 0..MAX_OWN_RESETS + 100 {
        let (id, _) = client.post_frame("/echo", 0);
        // `content-length: 0`: entry 28 of the HPACK static table, with a literal value.
        let block = [&[0x83, 0x87, 0x04, 5][..], b"/echo", &[0x0f, 0x0d, 1, b'0']].concat();
        breaches.extend(frame(raw::HEADERS, raw::END_HEADERS, id, &block));
        breaches.extend(frame(raw::DATA, raw::END_STREAM, id, &[7]));
    }
    let _ = client.try_send(&breaches).await;
    b.seen.wait(1, is_down).await;
    assert_eq!((b.seen.count(spent(false)), b.seen.len()), (1, 2), "{}", b.seen.text());
}

#[tokio::test]
async fn a_request_without_a_link_fails_at_once() {
    // An unknown peer.
    let a = node(1);
    assert_no_link(&a, addr_of(2)).await;

    // A peer whose link is being set up.
    a.pipes.route(addr_of(2), Target::Pending);
    a.links.open(addr_of(2), [2; 32], None);
    until(|| a.pipes.dials() == 1).await;
    assert_no_link(&a, addr_of(2)).await;

    // After the link went down, and after `close`.
    let (a, b) = linked().await;
    a.pipes.wires()[0].cut();
    b.seen.wait(1, is_down).await;
    assert_no_link(&b, a.addr).await;
    let (a, b) = linked().await;
    a.links.close(b.addr);
    assert_no_link(&a, b.addr).await;
}

#[tokio::test]
async fn close_ends_the_link_on_both_ends() {
    let (a, b) = linked().await;
    a.links.close(addr_of(7));
    a.links.close(b.addr);
    assert!(!a.links.is_up(b.addr));
    a.seen.wait(1, |event| matches!(event, LinkEvent::Down { dialed: true, why: LinkEnd::Closed, .. })).await;
    let by_the_peer = |event: &Event| {
        let reason = EndReason::PeerClosed;
        matches!(event, LinkEvent::Down { dialed: false, why: LinkEnd::Connection { reason: ended, .. }, .. } if *ended == reason)
    };
    b.seen.wait(1, by_the_peer).await;
    until(|| a.pipes.all_dropped()).await;
    assert_eq!((a.seen.len(), b.seen.len()), (2, 2), "{} {}", a.seen.text(), b.seen.text());
}

#[tokio::test]
async fn every_attempt_has_a_new_link_id() {
    let (a, mut dialed) = dialer_to_hand();
    let mut link_ids = Vec::new();
    for attempt in 1..=2 {
        a.links.open(addr_of(2), [2; 32], None);
        link_ids.push(accept_by_hand(&mut dialed).await.link_id);
        // The reverse connection is dropped unanswered, which fails the attempt.
        drop(soon(dialed.recv()).await.unwrap());
        a.seen.wait(attempt, |event| matches!(event, LinkEvent::SetupFailed { dialed: true, .. })).await;
        a.links.close(addr_of(2));
    }
    assert_ne!(link_ids[0], link_ids[1]);
}

#[tokio::test]
async fn the_dialer_refuses_another_address() {
    let (a, b) = (node(1), node(2));
    join(&a, &b);
    a.links.open(b.addr, [9; 32], None);
    let refused = |event: &Event| {
        let why = |why: &SetupFailure| matches!(why, SetupFailure::Setup(SetupError::UnexpectedAddress));
        matches!(event, LinkEvent::SetupFailed { listener_addr, dialed: true, why: failure, .. }
            if *listener_addr == Some(addr_of(2)) && why(failure))
    };
    a.seen.wait(1, refused).await;
    assert_eq!((a.seen.len(), a.pipes.dials()), (1, 1), "{}", a.seen.text());
    assert!(!a.links.is_up(b.addr));
}

/// Admits a peer at a listener address only with the address it is known by there.
struct Bound(Vec<(SocketAddr, [u8; 32])>);

impl Admission<FakeIdentity> for Bound {
    fn admit_ip(&self, _ip: IpAddr) -> bool {
        true
    }

    fn admit_peer(&self, listener_addr: SocketAddr, address: &[u8; 32]) -> bool {
        self.0.contains(&(listener_addr, *address))
    }
}

#[tokio::test]
async fn a_hello_with_another_peers_address_is_refused() {
    let b = node_admitting(2, link_config(2, WAIT), Arc::new(Bound(vec![(addr_of(1), [1; 32])])));

    // `fake(3)` comes from the IP of `fake(1)` and states its listener port.
    let (dialer, wire) = silent(&b, source_of(1));
    let other = Setup { listener_port: 4001, ..setup(3) };
    let dialed = soon(dial(&other, dialer, Role::Forward, LINK, &[2; 32])).await;
    // The acceptor signed no hello.
    assert!(matches!(dialed, Err(SetupError::Io(_))), "{:?}", dialed.err());
    let refused = |event: &Event| {
        let why = |why: &SetupFailure| matches!(why, SetupFailure::Setup(SetupError::NotAdmitted));
        matches!(event, LinkEvent::SetupFailed { listener_addr, why: failure, .. }
            if *listener_addr == Some(addr_of(1)) && why(failure))
    };
    b.seen.wait(1, refused).await;
    until(|| wire.is_dropped(ACCEPTOR)).await;
    assert!(!b.links.is_up(addr_of(1)));
    assert_eq!(b.seen.len(), 1, "{}", b.seen.text());
}

/// As `Bound`, and notes how many peers have a place each time it refuses one.
struct BoundNoting {
    bound: Bound,
    links: OnceLock<std::sync::Weak<Inner<FakeIdentity, Arc<Pipes>>>>,
    placed: Mutex<Vec<usize>>,
}

impl Admission<FakeIdentity> for BoundNoting {
    fn admit_ip(&self, _ip: IpAddr) -> bool {
        true
    }

    fn admit_peer(&self, listener_addr: SocketAddr, address: &[u8; 32]) -> bool {
        let admitted = self.bound.admit_peer(listener_addr, address);
        if !admitted && let Some(inner) = self.links.get().and_then(std::sync::Weak::upgrade) {
            self.placed.lock().push(inner.gauges().peers_in_setup);
        }
        admitted
    }
}

/// The hellos of `fake(1)` from its IP, each stating a listener port of its own: `count` of them,
/// one after the other. What the test keeps of each wire, and the dialing end if the hello was
/// answered.
async fn hellos_with_other_ports(
    b: &Node,
    count: u16,
) -> Vec<(Arc<WireState>, Option<Established<Wire, FakeIdentity>>)> {
    let mut hellos = Vec::new();
    for nth in 1..=count {
        let (dialer, state) = silent(b, source_of(1));
        let stating = Setup { listener_port: 5000 + nth, ..setup(1) };
        let dialed = soon(dial(&stating, dialer, Role::Forward, [nth as u8; 16], &[2; 32])).await;
        hellos.push((state, dialed.ok()));
    }
    hellos
}

#[tokio::test]
async fn an_identity_bound_to_one_listener_holds_one_key() {
    const HELLOS: u16 = 40;
    let bound = Bound(vec![(addr_of(1), [1; 32])]);
    let admission = Arc::new(BoundNoting { bound, links: OnceLock::new(), placed: Mutex::default() });
    let b = node_admitting(2, link_config(2, WAIT), admission.clone());
    let _ = admission.links.set(Arc::downgrade(&b.links.inner));
    let link = soon(link_by_hand(&b, 1, source_of(1), LINK)).await;
    b.seen.wait(1, is_up).await;
    let one_link = with_one_link(b.links.at_rest());
    until(|| b.links.gauges() == one_link).await;

    // Each hello is refused, and nothing is held for it after.
    let hellos = hellos_with_other_ports(&b, HELLOS).await;
    assert!(hellos.iter().all(|(_, answered)| answered.is_none()));
    let refused = failed_for(|why| matches!(why, SetupFailure::Setup(SetupError::NotAdmitted)));
    b.seen.wait(HELLOS as usize, &refused).await;
    until(|| hellos.iter().all(|(wire, _)| wire.is_dropped(ACCEPTOR)) && b.links.gauges() == one_link).await;
    // No peer had a place when the admission refused.
    assert_eq!(*admission.placed.lock(), vec![0; HELLOS as usize]);

    // The link of the identity is as it was.
    assert_eq!(b.seen.len(), 1 + HELLOS as usize, "{}", b.seen.text());
    assert_eq!(ask(&b, addr_of(1), &LINK_ECHO, b"still up").await.unwrap(), [&b"still up"[..]]);
    assert!(!link.requester.is_closed() && !link.server.is_closed());
    soon(b.links.shutdown()).await;
    assert_eq!(b.links.gauges(), b.links.at_rest());
}

/// Admits every IP, and a peer when it is told to: `admit_peer` waits for its answer.
struct Parks {
    asked: AtomicUsize,
    answers: Mutex<std::sync::mpsc::Receiver<bool>>,
}

impl Admission<FakeIdentity> for Parks {
    fn admit_ip(&self, _ip: IpAddr) -> bool {
        true
    }

    fn admit_peer(&self, _listener_addr: SocketAddr, _address: &[u8; 32]) -> bool {
        self.asked.fetch_add(1, Ordering::Relaxed);
        self.answers.lock().recv_timeout(WAIT).unwrap_or(false)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_place_is_the_ips_until_the_admission_says_yes() {
    let (answer, answers) = std::sync::mpsc::channel();
    let admission = Arc::new(Parks { asked: AtomicUsize::new(0), answers: Mutex::new(answers) });
    let b = node_admitting(2, link_config(2, WAIT), admission.clone());
    let (key, from) = (addr_of(1), source_of(1));
    let places = || (b.links.setups(from.ip()), b.links.places(key));
    let mut answered = None;
    for (nth, admitted) in [(1, false), (2, true)] {
        let (dialer, acceptor, _state) = wire();
        b.links.hand_over(acceptor, from);
        let hello = tokio::spawn(async move { dial(&setup(1), dialer, Role::Forward, [nth; 16], &[2; 32]).await });
        // While the admission is asked, the place is among those of the IP.
        until(|| admission.asked.load(Ordering::Relaxed) == usize::from(nth)).await;
        assert_eq!(places(), (1, 0), "the admission is asked, and will say {admitted}");
        answer.send(admitted).unwrap();
        let dialed = soon(hello).await.unwrap();
        assert_eq!(dialed.is_ok(), admitted, "the admission said {admitted}");
        if admitted {
            // It is the peer's when the hello is answered.
            assert_eq!(places(), (0, 1));
            answered = dialed.ok();
        } else {
            until(|| places() == (0, 0)).await;
        }
    }
    drop(answered);
    soon(b.links.shutdown()).await;
    assert_eq!(b.links.gauges(), b.links.at_rest());
}

/// An admission that admits one address at any listener address gives it a place for each port it
/// states: as many as the rate of attempts lets through in a setup deadline.
#[tokio::test]
async fn what_a_non_binding_admission_lets_one_address_hold() {
    const HELLOS: u16 = 40;
    let places = |b: &Node| (1..=HELLOS).map(|nth| b.links.places(SocketAddr::new(ip_of(1), 5000 + nth))).sum::<u32>();
    for (rate, held) in [(u32::MAX, HELLOS as usize), (24, 24)] {
        // The setup deadline and the window of the rate are longer than the test.
        let config = LinkConfig {
            max_attempts_per_ip: rate,
            attempt_window: Duration::from_secs(600),
            ..link_config(2, Duration::from_secs(600))
        };
        let b = node_with(2, config);
        let hellos = hellos_with_other_ports(&b, HELLOS).await;
        // Each answered hello waits for its partner in a place of its own key.
        assert_eq!(hellos.iter().filter(|(_, answered)| answered.is_some()).count(), held, "rate {rate}");
        assert_eq!((places(&b), b.links.connections(), b.links.setups(ip_of(1))), (held as u32, held as u32, 0));
        let turned_away = b.seen.count(turned_away_for(TurnedAway::TooManyAttempts));
        assert_eq!((turned_away, b.seen.len()), (HELLOS as usize - held, HELLOS as usize - held), "{}", b.seen.text());
        soon(b.links.shutdown()).await;
        assert_eq!(b.links.gauges(), b.links.at_rest());
    }

    // With one port the same hellos hold one place: the newer attempt replaces the older.
    let b = node_with(2, link_config(2, Duration::from_secs(600)));
    let mut dialed = Vec::new();
    for nth in 1..=HELLOS {
        dialed.push(soon(dial_by_hand(&b, 1, source_of(1), Role::Forward, [nth as u8; 16])).await.1);
    }
    assert!(dialed.iter().all(Result::is_ok));
    until(|| b.links.connections() == 1).await;
    assert_eq!(b.links.places(addr_of(1)), 1);
    soon(b.links.shutdown()).await;
    assert_eq!(b.links.gauges(), b.links.at_rest());
}

#[tokio::test]
async fn mapped_and_native_ips_are_one_peer() {
    let b = node(2);
    let native = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 7).into(), 4007);
    let hand = link_by_hand(&b, 7, mapped(50_000), LINK).await;
    b.seen.wait(1, |event| matches!(event, LinkEvent::Up { peer, .. } if peer.listener_addr == native)).await;
    assert!(b.links.is_up(native) && b.links.is_up(mapped(4007)));
    assert_eq!(ask(&b, native, &LINK_ECHO, b"native").await.unwrap(), [&b"native"[..]]);
    assert_eq!(ask(&b, mapped(4007), &LINK_ECHO, b"mapped").await.unwrap(), [&b"mapped"[..]]);
    assert_eq!(hand.handler.calls.lock().len(), 2);
    b.links.close(mapped(4007));
    assert!(!b.links.is_up(native));
    assert_eq!(soon(hand.requester.closed()).await, EndReason::PeerClosed);
    assert_eq!(soon(hand.server.closed()).await, EndReason::PeerClosed);
    until(|| hand.forward.is_dropped(ACCEPTOR) && hand.reverse.is_dropped(ACCEPTOR)).await;
}

#[test]
fn the_observer_may_call_back() {
    // In a thread of its own: a lock taken twice blocks the thread for good.
    let (done, is_done) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let (a, b) = (node(1), node(2));
            join(&a, &b);
            // The observer closes the first link from its `Up`, and dials again from its `Down`.
            let (links, ups) = (a.links.clone(), AtomicUsize::new(0));
            let calls_back = move |event: &Event| match event {
                LinkEvent::Up { peer, .. } => {
                    assert!(links.is_up(peer.listener_addr));
                    if ups.fetch_add(1, Ordering::Relaxed) == 0 {
                        links.close(peer.listener_addr);
                        assert!(!links.is_up(peer.listener_addr));
                    }
                }
                LinkEvent::Down { peer, .. } => {
                    assert!(!links.is_up(peer.listener_addr));
                    links.open(peer.listener_addr, peer.address, None);
                }
                _ => {}
            };
            assert!(a.seen.first.set(Box::new(calls_back)).is_ok());
            a.links.open(b.addr, [2; 32], None);
            a.seen.wait(2, is_up).await;
            assert_eq!(a.seen.count(closed_down), 1);
            assert!(a.links.is_up(b.addr));
            b.seen.wait(2, is_up).await;
        });
        let _ = done.send(());
    });
    assert!(is_done.recv_timeout(WAIT).is_ok(), "the links did not come up again");
}

#[tokio::test]
async fn two_sets_of_links_share_the_budget_given() {
    let budget = Budget::new(4 * BULK_ITEM_BYTES as u64);
    let total = budget.total_bytes();
    let b = node(2);
    let dialers = [1, 3].map(|n| {
        let admission = Arc::new(AdmitOnly(vec![[2; 32]]));
        let dialer = node_of(n, link_config(n, WAIT), admission, budget.clone(), LINK_ROUTES).unwrap();
        join(&dialer, &b);
        dialer.links.open(b.addr, [2; 32], None);
        dialer
    });
    for asking in &dialers {
        asking.seen.wait(1, is_up).await;
        let reply = tokio::spawn({
            let links = asking.links.clone();
            async move { links.request(addr_of(2), &LINK_BULK, Bytes::new()).await?.collect().await }
        });
        // An item that is being received is charged, and both sets of links show it.
        let charged = || {
            let available = dialers.each_ref().map(|dialer| dialer.links.budget().available_bytes());
            available[0] == available[1] && available[0] <= total - BULK_ITEM_BYTES as u64
        };
        until(charged).await;
        assert_eq!(soon(reply).await.unwrap().unwrap()[0].len(), BULK_ITEM_BYTES);
        until(|| budget.available_bytes() == total).await;
    }
}

#[test]
fn a_bulk_route_above_the_share_cannot_start() {
    const SHARE: u64 = 256 * 1024;
    static AT_THE_SHARE: Route = Route { max_item_bytes: SHARE, ..link_route("/at", Class::Bulk) };
    static ABOVE_THE_SHARE: Route = Route { max_item_bytes: SHARE + 1, ..link_route("/above", Class::Bulk) };
    /// A reply of 1,000 bytes has room for the length of an item and 992 bytes.
    static ABOVE_ITS_REPLY: Route =
        Route { max_response_bytes: 1000, max_item_bytes: 993, ..link_route("/reply", Class::Bulk) };
    static WITHIN_ITS_REPLY: Route =
        Route { max_response_bytes: 1000, max_item_bytes: 992, ..link_route("/within", Class::Bulk) };
    /// A control route may have what a bulk route may not.
    static CONTROL: Route =
        Route { max_response_bytes: 1000, max_item_bytes: u64::MAX, ..link_route("/control", Class::Control) };
    static USABLE: &[&Route] = &[&AT_THE_SHARE, &WITHIN_ITS_REPLY, &CONTROL];
    static WITH_AN_ITEM_ABOVE_THE_SHARE: &[&Route] = &[&AT_THE_SHARE, &ABOVE_THE_SHARE];
    static WITH_AN_ITEM_ABOVE_ITS_REPLY: &[&Route] = &[&CONTROL, &ABOVE_ITS_REPLY];

    let budget = Budget::new(4 * SHARE);
    assert_eq!(budget.share_bytes(), SHARE);
    let start = |routes| node_of(1, LinkConfig::new(4130, 21), Arc::new(AdmitOnly(vec![])), budget.clone(), routes);
    assert!(start(USABLE).is_ok());
    let invalid = [
        (WITH_AN_ITEM_ABOVE_THE_SHARE, "`max_item_bytes` of `/above`, 262145, is above a connection's share of 262144"),
        (
            WITH_AN_ITEM_ABOVE_ITS_REPLY,
            "`max_item_bytes` of `/reply`, 993, is above its `max_response_bytes` less the 8 bytes of a length",
        ),
    ];
    for (routes, reason) in invalid {
        let started = start(routes).map(drop);
        assert!(matches!(&started, Err(StartError::Invalid(why)) if why.contains(reason)), "{started:?}");
    }
}

#[test]
fn settings_that_cannot_be_used_fail_the_start() {
    static NO_SLASH: Route = link_route("no-slash", Class::Control);
    static UNUSABLE: &[&Route] = &[&NO_SLASH];

    let config = LinkConfig::new(4130, 21);
    assert_eq!(config.listener_port, 4130);
    assert_eq!((config.connect_timeout, config.setup_deadline), (Duration::from_secs(3), Duration::from_secs(10)));
    assert_eq!((config.redial_min, config.redial_max), (Duration::from_secs(2), Duration::from_secs(30)));
    assert_eq!((config.max_setups_per_ip, config.max_setups_per_peer, config.max_connections), (4, 4, 126));
    assert_eq!((config.max_attempts_per_ip, config.attempt_window), (24, Duration::from_secs(10)));
    assert_eq!((config.max_setups_per_loopback_ip, config.max_attempts_per_loopback_ip), (None, None));
    assert_eq!((config.user_timeout, config.notsent_lowat), (Duration::from_secs(20), 128 * 1024));
    assert_eq!((config.max_unread, config.unread_window), (128, Duration::from_secs(60)));
    assert_eq!((config.connection.bulk_in_flight, config.max_bulk_in_service), (4, 8));
    assert_eq!(config.bulk_kept_for_first, 4);

    let start = |config, routes| node_of(1, config, Arc::new(AdmitOnly(vec![])), Budget::default(), routes).map(drop);
    let mut no_streams = config.clone();
    no_streams.connection.max_streams = 0;
    let invalid = [
        (no_streams, "max_streams"),
        (LinkConfig { connect_timeout: Duration::ZERO, ..config.clone() }, "connect_timeout"),
        (LinkConfig { setup_deadline: Duration::ZERO, ..config.clone() }, "setup_deadline"),
        (LinkConfig { redial_min: Duration::ZERO, ..config.clone() }, "redial_min"),
        (LinkConfig { redial_min: Duration::from_secs(31), ..config.clone() }, "redial_min"),
        (LinkConfig { max_setups_per_ip: 0, ..config.clone() }, "max_setups_per_ip"),
        (LinkConfig { max_connections: 0, ..config.clone() }, "max_connections"),
        // A link is two connections.
        (LinkConfig { max_setups_per_ip: 1, ..config.clone() }, "max_setups_per_ip"),
        (LinkConfig { max_setups_per_peer: 0, ..config.clone() }, "max_setups_per_peer"),
        (LinkConfig { max_setups_per_peer: 1, ..config.clone() }, "max_setups_per_peer"),
        (LinkConfig { max_attempts_per_ip: 0, ..config.clone() }, "max_attempts_per_ip"),
        (LinkConfig { max_attempts_per_ip: 1, ..config.clone() }, "max_attempts_per_ip"),
        (LinkConfig { max_setups_per_loopback_ip: Some(1), ..config.clone() }, "max_setups_per_loopback_ip"),
        (LinkConfig { max_attempts_per_loopback_ip: Some(1), ..config.clone() }, "max_attempts_per_loopback_ip"),
        (LinkConfig { attempt_window: Duration::ZERO, ..config.clone() }, "attempt_window"),
        (LinkConfig { attempt_window: Duration::from_secs(3601), ..config.clone() }, "attempt_window"),
        (LinkConfig { max_connections: 1, ..config.clone() }, "max_connections"),
        (LinkConfig { user_timeout: Duration::ZERO, ..config.clone() }, "user_timeout"),
        // The socket takes whole milliseconds.
        (LinkConfig { user_timeout: Duration::from_micros(999), ..config.clone() }, "user_timeout"),
        (LinkConfig { notsent_lowat: 0, ..config.clone() }, "notsent_lowat"),
        // A peer has `bulk_in_flight` places: four.
        (LinkConfig { max_bulk_in_service: 3, ..config.clone() }, "max_bulk_in_service"),
        // No more are kept for first requests than all peers have.
        (LinkConfig { bulk_kept_for_first: 9, ..config.clone() }, "bulk_kept_for_first"),
        (LinkConfig { max_unread: 0, ..config.clone() }, "max_unread"),
        (LinkConfig { unread_window: Duration::ZERO, ..config.clone() }, "unread_window"),
        (LinkConfig { unread_window: Duration::from_secs(3601), ..config.clone() }, "unread_window"),
        // A duration above one hour.
        (LinkConfig { connect_timeout: Duration::from_secs(3601), ..config.clone() }, "connect_timeout"),
        (LinkConfig { setup_deadline: Duration::from_secs(3601), ..config.clone() }, "setup_deadline"),
        (LinkConfig { setup_deadline: Duration::MAX, ..config.clone() }, "setup_deadline"),
        (LinkConfig { redial_max: Duration::MAX, ..config.clone() }, "redial_max"),
        (LinkConfig { redial_min: Duration::MAX, redial_max: Duration::MAX, ..config.clone() }, "redial_min"),
        (LinkConfig { user_timeout: Duration::from_secs(3601), ..config.clone() }, "user_timeout"),
    ];
    let above_an_hour = Duration::from_secs(3601);
    let of_connection = |field, set: fn(&mut Config, Duration)| {
        let mut config = config.clone();
        set(&mut config.connection, above_an_hour);
        (config, field)
    };
    let invalid = invalid.into_iter().chain([
        of_connection("keep_alive_interval", |connection, duration| connection.keep_alive_interval = duration),
        of_connection("keep_alive_timeout", |connection, duration| connection.keep_alive_timeout = duration),
        of_connection("start_deadline", |connection, duration| connection.start_deadline = duration),
    ]);
    for (config, field) in invalid {
        let started = start(config, LINK_ROUTES);
        assert!(matches!(&started, Err(StartError::Invalid(why)) if why.contains(field)), "{field}: {started:?}");
    }
    let started = start(config.clone(), UNUSABLE);
    assert!(matches!(&started, Err(StartError::Invalid(why)) if why.contains("no-slash")), "{started:?}");
    let hour = Duration::from_secs(3600);
    let longest = LinkConfig {
        connect_timeout: hour,
        setup_deadline: hour,
        redial_min: hour,
        redial_max: hour,
        user_timeout: hour,
        ..config.clone()
    };
    assert!(start(longest, LINK_ROUTES).is_ok());
    let least = LinkConfig {
        max_setups_per_ip: 2,
        max_setups_per_peer: 2,
        max_connections: 2,
        user_timeout: MS,
        ..config.clone()
    };
    assert!(start(least, LINK_ROUTES).is_ok());
    assert!(start(config, LINK_ROUTES).is_ok());
}

/// Hands a connection over to `node`, as from `from`: the dialing end, which has sent nothing.
fn silent(node: &Node, from: SocketAddr) -> (Wire, Arc<WireState>) {
    let (dialer, acceptor, state) = wire();
    node.links.hand_over(acceptor, from);
    (dialer, state)
}

/// How many of the connections are still held by the node that accepted them.
fn held(wires: &[(Wire, Arc<WireState>)]) -> usize {
    wires.iter().filter(|(_, wire)| !wire.is_dropped(ACCEPTOR)).count()
}

/// Waits until `node` holds no connection, and no place for one of the IP of `fake(n)`.
async fn emptied(node: &Node, n: u8) {
    until(|| node.links.setups(ip_of(n)) == 0 && node.links.connections() == 0).await;
}

/// `rest` with what one link that is up adds, on the node that did not dial it: its task, its two
/// connections, and the entries of its peer and of the peer's IP among the places.
fn with_one_link(rest: Gauges) -> Gauges {
    let (peers, links_up, peers_with_places, ips_with_places) = (1, 1, 1, 1);
    Gauges { peers, links_up, tasks: 1, connections: 2, live: 3, peers_with_places, ips_with_places, ..rest }
}

/// Waits until the links of `node` hold nothing: no peer, no task, no connection, no place.
async fn nothing_left(node: &Node) {
    let reached = tokio::time::timeout(WAIT, async {
        while node.links.gauges() != node.links.at_rest() {
            tokio::time::sleep(MS).await;
        }
    });
    assert!(reached.await.is_ok(), "{:?} is not at rest, {:?}", node.links.gauges(), node.links.at_rest());
}

/// `a` closes its link to `b`: nothing is left on either.
async fn unlinked(a: &Node, b: &Node) {
    a.links.close(b.addr);
    nothing_left(a).await;
    nothing_left(b).await;
}

/// An admission that a test switches.
struct Switch {
    ips: AtomicBool,
    peers: AtomicBool,
}

impl Admission<FakeIdentity> for Switch {
    fn admit_ip(&self, _ip: IpAddr) -> bool {
        self.ips.load(Ordering::Relaxed)
    }

    fn admit_peer(&self, _listener_addr: SocketAddr, _address: &[u8; 32]) -> bool {
        self.peers.load(Ordering::Relaxed)
    }
}

/// The node `fake(2)` with a setup deadline of 300 ms and an admission that admits `ips` and
/// `peers`.
fn switched(ips: bool, peers: bool) -> (Node, Arc<Switch>) {
    let switch = Arc::new(Switch { ips: ips.into(), peers: peers.into() });
    (node_admitting(2, link_config(2, 300 * MS), switch.clone()), switch)
}

#[tokio::test]
async fn what_one_ip_can_hold() {
    let b = hasty();
    let started = Instant::now();
    let silent_ones: Vec<_> = (0..100).map(|_| silent(&b, source_of(1))).collect();
    // Four are held; the others were dropped before the hand-over returned.
    assert_eq!((held(&silent_ones), b.links.setups(ip_of(1)), b.links.connections()), (4, 4, 4));
    assert_eq!((b.seen.count(turned_away_for(TurnedAway::TooManyFromIp)), b.seen.len()), (96, 96));

    // Meanwhile a link from another IP comes up.
    let link = soon(link_by_hand(&b, 3, source_of(3), LINK)).await;
    b.seen.wait(1, is_up).await;

    // The four are dropped at the deadline, and four more are taken.
    b.seen.wait(4, timed_out).await;
    assert!(started.elapsed() >= 240 * MS, "{:?}", started.elapsed());
    until(|| held(&silent_ones) == 0 && b.links.setups(ip_of(1)) == 0).await;
    assert_eq!(b.seen.len(), 101, "{}", b.seen.text());
    let more: Vec<_> = (0..5).map(|_| silent(&b, source_of(1))).collect();
    assert_eq!((held(&more), b.links.setups(ip_of(1))), (4, 4));
    assert_eq!((b.seen.count(turned_away_for(TurnedAway::TooManyFromIp)), b.seen.len()), (97, 102));
    // Nothing is left once these are dropped too and the link has ended.
    drop(link);
    nothing_left(&b).await;
}

#[tokio::test]
async fn what_several_ips_can_hold() {
    let b = node_with(2, LinkConfig { setup_deadline: WAIT, ..LinkConfig::new(4002, 3) });
    assert_eq!(b.links.inner.config.max_connections, 18);
    let mut holding = Vec::new();
    for n in [1, 3] {
        let link = soon(link_by_hand(&b, n, source_of(n), [n; 16])).await;
        let silent_ones: Vec<_> = (0..5).map(|_| silent(&b, source_of(n))).collect();
        assert_eq!((held(&silent_ones), b.links.setups(ip_of(n))), (4, 4));
        holding.push((link, silent_ones));
    }
    b.seen.wait(2, is_up).await;
    assert_eq!(b.links.connections(), 12);

    let _third = soon(link_by_hand(&b, 4, source_of(4), [4; 16])).await;
    b.seen.wait(3, is_up).await;
    assert_eq!((b.seen.count(turned_away_for(TurnedAway::TooManyFromIp)), b.seen.len()), (2, 5), "{}", b.seen.text());
    assert_eq!(b.links.connections(), 14);
}

#[tokio::test]
async fn what_an_admitted_peer_that_never_pairs_can_hold() {
    const ATTEMPTS: usize = 1000;
    let b = node_with(2, link_config(2, Duration::from_secs(2)));
    let mut attempts: Vec<(Arc<WireState>, _)> = Vec::new();
    for attempt in 1..=ATTEMPTS {
        let dialed = dial_by_hand(&b, 1, source_of(1), Role::Forward, (attempt as u128).to_le_bytes()).await;
        assert!(dialed.1.is_ok(), "attempt {attempt}: {:?}", dialed.1.as_ref().err());
        // Each newcomer drops the one before.
        if let Some((before, _)) = attempts.last() {
            until(|| before.is_dropped(ACCEPTOR)).await;
        }
        assert!(b.links.connections() <= 1 && b.links.setups(ip_of(1)) + b.links.places(addr_of(1)) <= 1);
        attempts.push(dialed);
    }
    // The last one is dropped at the deadline.
    nothing_left(&b).await;
    assert!(attempts.iter().all(|(wire, _)| wire.is_dropped(ACCEPTOR)));
    let unpaired = b.seen.count(failed_for(|why| matches!(why, SetupFailure::Unpaired)));
    assert_eq!((unpaired + b.seen.count(timed_out), b.seen.len()), (ATTEMPTS, ATTEMPTS));
    assert!(b.seen.count(timed_out) >= 1);
}

#[tokio::test]
async fn what_a_peer_whose_links_flap_can_cause() {
    const LINKS: usize = 300;
    let b = node(2);
    for link in 1..=LINKS {
        let hand = soon(link_by_hand(&b, 1, source_of(1), (link as u128).to_le_bytes())).await;
        b.seen.wait(link, is_up).await;
        drop(hand);
        b.seen.wait(link, is_down).await;
        emptied(&b, 1).await;
    }
    nothing_left(&b).await;
    assert_eq!((b.seen.count(is_up), b.seen.count(is_down), b.seen.len()), (LINKS, LINKS, 2 * LINKS));
}

#[tokio::test]
async fn an_ip_that_is_no_longer_admitted_is_turned_away() {
    let (b, switch) = switched(false, false);
    let (mut dialer, wire) = silent(&b, source_of(1));
    assert!(wire.is_dropped(ACCEPTOR));
    // The dialer is sent nothing.
    assert_eq!(soon(dialer.read(&mut [0; 16])).await.unwrap(), 0);
    assert_eq!((b.seen.count(turned_away_for(TurnedAway::NotAdmitted)), b.seen.len()), (1, 1));

    switch.ips.store(true, Ordering::Relaxed);
    let (wire, dialed) = dial_by_hand(&b, 1, source_of(1), Role::Forward, LINK).await;
    assert!(dialed.is_err());
    b.seen.wait(1, failed_for(|why| matches!(why, SetupFailure::Setup(SetupError::NotAdmitted)))).await;
    until(|| wire.is_dropped(ACCEPTOR)).await;
    assert_eq!(b.seen.len(), 2, "{}", b.seen.text());
}

#[tokio::test]
async fn the_total_cap_holds() {
    let b = node_with(2, LinkConfig { max_connections: 4, ..link_config(2, WAIT) });
    let first = soon(link_by_hand(&b, 1, source_of(1), [1; 16])).await;
    let _second = soon(link_by_hand(&b, 3, source_of(3), [3; 16])).await;
    b.seen.wait(2, is_up).await;
    assert_eq!(b.links.connections(), 4);
    let (_dialer, wire) = silent(&b, source_of(4));
    assert!(wire.is_dropped(ACCEPTOR));
    assert_eq!((b.seen.count(turned_away_for(TurnedAway::TooManyConnections)), b.links.setups(ip_of(4))), (1, 0));

    drop(first);
    b.seen.wait(1, is_down).await;
    until(|| b.links.connections() == 2).await;
    let (_dialer, wire) = silent(&b, source_of(4));
    assert!(!wire.is_dropped(ACCEPTOR));
    assert_eq!((b.links.setups(ip_of(4)), b.links.connections(), b.seen.len()), (1, 3, 4), "{}", b.seen.text());
}

#[tokio::test]
async fn caps_count_the_canonical_ip() {
    let b = node(2);
    let from = [mapped(50_000), source_of(7), mapped(50_000), source_of(7), mapped(50_000)];
    let silent_ones: Vec<_> = from.map(|from| silent(&b, from)).into();
    assert_eq!((held(&silent_ones), b.links.setups(ip_of(7))), (4, 4));
    let away = |event: &Event| matches!(event, LinkEvent::TurnedAway { ip, why: TurnedAway::TooManyFromIp } if *ip == ip_of(7));
    assert_eq!((b.seen.count(away), b.seen.len()), (1, 1), "{}", b.seen.text());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hand_overs_at_once_keep_to_the_cap() {
    const HAND_OVERS: usize = 64;
    const ROUNDS: usize = 20;
    // A connection that passes no hello is held for its setup deadline. Here that is an hour, the most that the
    // settings take: the connections of all rounds are counted together.
    let b = Arc::new(node_with(2, link_config(2, Config::MAX_DURATION)));
    let mut taken = Vec::new();
    // Each round is another IP.
    for round in 1..=ROUNDS {
        let from = source_of(round as u8);
        let (ready, go) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(false)));
        // Each hand-over in a thread of its own, which spins until all of them may go.
        let threads: Vec<_> = (0..HAND_OVERS)
            .map(|_| {
                let (b, ready, go) = (b.clone(), ready.clone(), go.clone());
                tokio::task::spawn_blocking(move || {
                    let (dialer, acceptor, wire) = wire();
                    ready.fetch_add(1, Ordering::Relaxed);
                    while !go.load(Ordering::Relaxed) {
                        std::hint::spin_loop();
                    }
                    b.links.hand_over(acceptor, from);
                    (dialer, wire)
                })
            })
            .collect();
        until(|| ready.load(Ordering::Relaxed) == HAND_OVERS).await;
        go.store(true, Ordering::Relaxed);
        let mut silent_ones = Vec::new();
        for thread in threads {
            silent_ones.push(soon(thread).await.unwrap());
        }
        assert_eq!((held(&silent_ones), b.links.setups(from.ip())), (4, 4), "round {round}");
        assert_eq!(b.links.connections() as usize, 4 * round);
        taken.push(silent_ones);
    }
    let turned_away = ROUNDS * (HAND_OVERS - 4);
    assert_eq!((b.seen.count(turned_away_for(TurnedAway::TooManyFromIp)), b.seen.len()), (turned_away, turned_away));
}

/// `fake(1)` sets up a connection to `node` by hand and sends a hello whose signature is wrong.
async fn badly_signed_hello(node: &Node) -> impl Sized {
    let (dialer, _wire) = silent(node, source_of(1));
    let dialing = setup(1);
    let mut stream = crate::tls::connect(&dialing.tls, dialer).await.unwrap();
    let exporter = crate::tls::exporter(stream.get_ref().1).unwrap();
    let mut hello =
        crate::hello::encode(&*dialing.identity, crate::hello::Who::Dialer, &exporter, Role::Forward, LINK, 4001);
    *hello.last_mut().unwrap() ^= 1;
    crate::hello::write_hello(&mut stream, &hello).await.unwrap();
    stream
}

#[tokio::test]
async fn a_place_is_given_back_on_every_exit() {
    let (b, switch) = switched(false, true);
    let from = source_of(1);
    let dial = |role, link_id: u8| dial_by_hand(&b, 1, from, role, [link_id; 16]);

    // Turned away.
    let _away = silent(&b, from);
    assert_eq!(b.seen.count(turned_away_for(TurnedAway::NotAdmitted)), 1);
    nothing_left(&b).await;
    switch.ips.store(true, Ordering::Relaxed);

    // Garbage in place of TLS.
    let (mut garbler, _wire) = silent(&b, from);
    garbler.write_all(&[0; 64]).await.unwrap();
    b.seen.wait(1, failed_for(|why| matches!(why, SetupFailure::Setup(SetupError::Tls(_))))).await;
    nothing_left(&b).await;

    // A bad signature.
    let _unsigned = badly_signed_hello(&b).await;
    b.seen.wait(1, failed_for(|why| matches!(why, SetupFailure::Setup(SetupError::BadSignature)))).await;
    nothing_left(&b).await;

    // A peer that is not admitted.
    switch.peers.store(false, Ordering::Relaxed);
    let _refused = dial(Role::Forward, 1).await;
    b.seen.wait(1, failed_for(|why| matches!(why, SetupFailure::Setup(SetupError::NotAdmitted)))).await;
    nothing_left(&b).await;
    switch.peers.store(true, Ordering::Relaxed);

    // The deadline, for a connection without a partner and for two that are paired.
    let _lone = dial(Role::Forward, 2).await;
    b.seen.wait(1, timed_out).await;
    nothing_left(&b).await;
    let _pair = (dial(Role::Forward, 3).await, dial(Role::Reverse, 3).await);
    b.seen.wait(2, timed_out).await;
    nothing_left(&b).await;

    // A newer attempt, and a connection that cannot pair.
    let _attempts = (dial(Role::Forward, 4).await, dial(Role::Forward, 5).await, dial(Role::Forward, 5).await);
    b.seen.wait(1, failed_for(|why| matches!(why, SetupFailure::Unpaired))).await;
    b.seen.wait(1, failed_for(|why| matches!(why, SetupFailure::Conflict))).await;
    b.seen.wait(3, timed_out).await;
    nothing_left(&b).await;

    // A link that came up and went down.
    let link = soon(link_by_hand(&b, 1, from, [6; 16])).await;
    b.seen.wait(1, is_up).await;
    assert_eq!((b.links.setups(ip_of(1)), b.links.places(addr_of(1)), b.links.connections()), (0, 0, 2));
    drop(link);
    b.seen.wait(1, is_down).await;
    nothing_left(&b).await;

    // `close` during the setup.
    let _closed = dial(Role::Forward, 7).await;
    assert_eq!((b.links.setups(ip_of(1)), b.links.places(addr_of(1)), b.links.connections()), (0, 1, 1));
    b.links.close(addr_of(1));
    b.seen.wait(1, failed_for(|why| matches!(why, SetupFailure::Closed))).await;
    nothing_left(&b).await;
    assert_eq!(b.seen.len(), 12, "{}", b.seen.text());
}

/// An admission that admits every peer, and closes the links to it first while it is armed.
#[derive(Default)]
struct ClosesFirst {
    links: OnceLock<TestLinks>,
    armed: AtomicBool,
}

impl Admission<FakeIdentity> for ClosesFirst {
    fn admit_ip(&self, _ip: IpAddr) -> bool {
        true
    }

    fn admit_peer(&self, listener_addr: SocketAddr, _address: &[u8; 32]) -> bool {
        if self.armed.load(Ordering::Relaxed) {
            self.links.get().unwrap().close(listener_addr);
        }
        true
    }
}

/// The node `fake(n)` with an admission that closes first.
fn closing_first(n: u8) -> (Node, Arc<ClosesFirst>) {
    let admission = Arc::new(ClosesFirst::default());
    let node = node_admitting(n, link_config(n, WAIT), admission.clone());
    let _ = admission.links.set(node.links.clone());
    (node, admission)
}

#[tokio::test]
async fn close_during_admission_leaves_no_link() {
    // The first connection of a link that this node accepts.
    let (b, admission) = closing_first(2);
    admission.armed.store(true, Ordering::Relaxed);
    let (wire, dialed) = dial_by_hand(&b, 1, source_of(1), Role::Forward, LINK).await;
    assert!(dialed.is_err());
    b.seen.wait(1, closed_in_setup).await;
    until(|| wire.is_dropped(ACCEPTOR)).await;
    emptied(&b, 1).await;

    // The second one, while the first waits for it.
    admission.armed.store(false, Ordering::Relaxed);
    let (forward, dialed_forward) = dial_by_hand(&b, 1, source_of(1), Role::Forward, LINK).await;
    assert!(dialed_forward.is_ok());
    admission.armed.store(true, Ordering::Relaxed);
    let (reverse, dialed_reverse) = dial_by_hand(&b, 1, source_of(1), Role::Reverse, LINK).await;
    assert!(dialed_reverse.is_err());
    b.seen.wait(3, closed_in_setup).await;
    until(|| forward.is_dropped(ACCEPTOR) && reverse.is_dropped(ACCEPTOR)).await;
    emptied(&b, 1).await;
    assert_eq!((b.seen.len(), b.links.is_up(addr_of(1))), (3, false), "{}", b.seen.text());

    // A dial: the connector is not called.
    let (a, admission) = closing_first(1);
    admission.armed.store(true, Ordering::Relaxed);
    a.pipes.route(addr_of(2), Target::Pending);
    a.links.open(addr_of(2), [2; 32], None);
    a.seen
        .wait(1, |event| matches!(event, LinkEvent::SetupFailed { dialed: true, why: SetupFailure::Closed, .. }))
        .await;
    assert_eq!((a.seen.len(), a.pipes.dials(), a.links.connections()), (1, 0, 0), "{}", a.seen.text());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn close_wins_over_a_setup_in_progress() {
    const ROUNDS: u32 = 300;
    // The acceptor stops admitting a peer that it closes: a connection whose hello is not verified
    // yet has no peer for `close` to find, and the admission is asked about it afterwards.
    let admission = Arc::new(Switch { ips: true.into(), peers: true.into() });
    let (a, b) = (node(1), node_admitting(2, link_config(2, Duration::from_secs(2)), admission.clone()));
    join(&a, &b);

    let balanced = |node: &Node| node.seen.count(is_up) == node.seen.count(is_down);
    // Each dial has ended, in a failed setup or in a link that went down. The acceptor may still
    // hold a connection whose partner was never dialed.
    let dials = AtomicUsize::new(0);
    let dial = || {
        dials.fetch_add(1, Ordering::Relaxed);
        // The dial of the round before has ended: this ends the wait for its redial.
        a.links.close(b.addr);
        a.links.open(b.addr, [2; 32], None);
    };
    let settled = || {
        let ended = a.seen.count(is_down) + a.seen.count(|event| matches!(event, LinkEvent::SetupFailed { .. }));
        ended == dials.load(Ordering::Relaxed) && a.links.connections() == 0 && !b.links.is_up(a.addr) && balanced(&b)
    };
    // How long a link takes to come up.
    let mut setup_time = WAIT;
    for link in 1..=3 {
        let started = Instant::now();
        dial();
        let up = async {
            while a.seen.count(is_up) < link {
                tokio::task::yield_now().await;
            }
        };
        soon(up).await;
        setup_time = setup_time.min(started.elapsed());
        a.links.close(b.addr);
        until(settled).await;
    }

    let mut closed_in_setup = 0;
    for round in 0..ROUNDS {
        until(settled).await;
        admission.peers.store(true, Ordering::Relaxed);
        let (closing, peer) = if round % 2 == 0 { (&a, b.addr) } else { (&b, a.addr) };
        let ups = closing.seen.count(is_up);

        dial();
        if round % 4 < 2 {
            // A point of the setup, or just after it.
            let closes_at = Instant::now() + setup_time * (round * 7 % 110) / 100;
            while Instant::now() < closes_at {
                tokio::task::yield_now().await;
            }
        } else {
            // Once the link is up.
            let up = async {
                while closing.seen.count(is_up) == ups {
                    tokio::task::yield_now().await;
                }
            };
            soon(up).await;
        }
        if round % 2 == 1 {
            admission.peers.store(false, Ordering::Relaxed);
        }
        closing.links.close(peer);
        assert!(!closing.links.is_up(peer));
        // No link comes up afterwards from what was being set up.
        let ups_at_close = closing.seen.count(is_up);
        closed_in_setup += usize::from(ups_at_close == ups);
        let settles = async {
            while !settled() {
                assert!(!closing.links.is_up(peer));
                tokio::task::yield_now().await;
            }
        };
        soon(settles).await;
        assert_eq!(closing.seen.count(is_up), ups_at_close, "round {round}: {}", closing.seen.text());
    }
    unlinked(&a, &b).await;
    assert!(a.pipes.all_dropped());
    assert!(balanced(&a) && balanced(&b));
    // Two rounds closed at once, and half of them waited for the link.
    assert!((2..=ROUNDS as usize / 2).contains(&closed_in_setup), "{closed_in_setup}");
}

#[tokio::test]
async fn a_held_response_does_not_keep_an_ended_link() {
    let (a, b) = linked().await;
    let mut held_by_a = soon(a.links.request(b.addr, &LINK_HOLD, Bytes::new())).await.unwrap();
    let mut held_by_b = soon(b.links.request(a.addr, &LINK_HOLD, Bytes::new())).await.unwrap();
    assert_eq!(soon(held_by_a.next()).await.unwrap().unwrap().len(), 1000);
    assert_eq!(soon(held_by_b.next()).await.unwrap().unwrap().len(), 1000);

    a.links.close(b.addr);
    until(|| a.pipes.all_dropped()).await;
    assert_eq!((a.links.connections(), b.links.connections()), (0, 0));
    for held in [&mut held_by_a, &mut held_by_b] {
        let next = soon(held.next()).await;
        assert!(matches!(next, Err(RequestError::Link(_))), "{next:?}");
    }
}

/// A node with redial waits of 100 ms to 800 ms.
fn eager(n: u8) -> Node {
    node_with(n, LinkConfig { redial_min: 100 * MS, redial_max: 800 * MS, ..link_config(n, WAIT) })
}

#[tokio::test]
async fn shutdown_ends_links_in_every_state() {
    let (b, c) = (eager(2), node(3));
    // A dial whose connector is pending, and one in TLS.
    b.pipes.route(addr_of(4), Target::Pending);
    b.links.open(addr_of(4), [4; 32], None);
    let (wires, mut dialed) = mpsc::unbounded_channel();
    b.pipes.route(addr_of(5), Target::Hand(wires));
    b.links.open(addr_of(5), [5; 32], None);
    let _in_tls = soon(dialed.recv()).await.unwrap();
    // Inbound: one in TLS, one waiting for a hello, an unpaired one, and a link that is starting.
    let (_in_tls_inbound, in_tls) = silent(&b, source_of(6));
    let mut inbound = vec![in_tls];
    let (dialer, no_hello) = silent(&b, source_of(6));
    let _no_hello = soon(crate::tls::connect(&setup(6).tls, dialer)).await.unwrap();
    let (unpaired, _unpaired) = dial_by_hand(&b, 7, source_of(7), Role::Forward, LINK).await;
    let (forward, _starting_forward) = dial_by_hand(&b, 8, source_of(8), Role::Forward, LINK).await;
    let (reverse, _starting_reverse) = dial_by_hand(&b, 8, source_of(8), Role::Reverse, LINK).await;
    inbound.extend([no_hello, unpaired, forward, reverse]);
    // A link that this node dialed, and one that it accepted: with a request in flight, a
    // `Response` held, and a handler that never returns.
    join(&b, &c);
    b.links.open(c.addr, [3; 32], None);
    let hand = soon(link_by_hand(&b, 1, source_of(1), LINK)).await;
    b.seen.wait(2, is_up).await;
    inbound.extend([hand.forward.clone(), hand.reverse.clone()]);
    let in_flight = ask_in_vain(&b, addr_of(1));
    let mut held = soon(b.links.request(addr_of(1), &LINK_HOLD, Bytes::new())).await.unwrap();
    assert_eq!(soon(held.next()).await.unwrap().unwrap().len(), 1000);
    let never = tokio::spawn({
        let requester = hand.requester.clone();
        async move { requester.request(&LINK_NEVER, Bytes::new()).await.map(drop) }
    });
    until(|| b.handler.calls.lock().len() == 1 && hand.handler.calls.lock().len() == 2).await;
    assert_eq!((b.links.connections(), b.seen.len(), b.pipes.dials()), (11, 2, 4), "{}", b.seen.text());

    soon(b.links.shutdown()).await;
    let shut_down = Instant::now();
    // Every stream is dropped, and each link that was up has its `Down`.
    assert!(inbound.iter().all(|wire| wire.is_dropped(ACCEPTOR)));
    assert!(b.pipes.wires().iter().all(|wire| wire.is_dropped(DIALER)));
    assert_eq!(b.links.connections(), 0);
    assert_eq!((b.seen.count(closed_down), b.seen.count(is_down)), (2, 2), "{}", b.seen.text());
    assert_eq!((b.seen.count(closed_in_setup), b.seen.len()), (6, 10), "{}", b.seen.text());
    assert!(matches!(soon(in_flight).await.unwrap(), Err(RequestError::Link(_))));
    assert!(matches!(soon(held.next()).await, Err(RequestError::Link(_))));
    assert!(soon(never).await.unwrap().is_err());
    assert!(!b.links.is_up(addr_of(1)) && !b.links.is_up(c.addr));
    assert_no_link(&b, addr_of(1)).await;

    // The handler's future is dropped soon.
    while b.handler.dropped.load(Ordering::Relaxed) == 0 {
        assert!(shut_down.elapsed() < Duration::from_secs(1));
        tokio::time::sleep(MS).await;
    }
    // A second call returns at once.
    tokio::time::timeout(50 * MS, b.links.shutdown()).await.unwrap();
    // No event comes afterwards and nothing is dialed, also when the node asks for it.
    b.links.open(addr_of(5), [5; 32], None);
    b.links.open(c.addr, [3; 32], None);
    tokio::time::sleep(300 * MS).await;
    assert_eq!((b.seen.len(), b.pipes.dials(), b.links.connections()), (10, 4, 0), "{}", b.seen.text());
    let (_dialer, wire) = silent(&b, source_of(9));
    assert!(wire.is_dropped(ACCEPTOR));
    assert_eq!((b.seen.count(turned_away_for(TurnedAway::ShutDown)), b.seen.len()), (1, 11), "{}", b.seen.text());
    assert_eq!(b.links.gauges(), b.links.at_rest());
}

#[tokio::test]
async fn dropping_every_handle_ends_every_link() {
    let b = node(2);
    b.pipes.route(addr_of(4), Target::Pending);
    b.links.open(addr_of(4), [4; 32], None);
    let (unpaired, _unpaired) = dial_by_hand(&b, 7, source_of(7), Role::Forward, LINK).await;
    let hand = soon(link_by_hand(&b, 1, source_of(1), LINK)).await;
    b.seen.wait(1, is_up).await;
    let never = tokio::spawn({
        let requester = hand.requester.clone();
        async move { requester.request(&LINK_NEVER, Bytes::new()).await.map(drop) }
    });
    until(|| b.handler.calls.lock().len() == 1).await;

    let Node { links, pipes, seen, handler, .. } = b;
    drop(links);
    assert_eq!(soon(hand.requester.closed()).await, EndReason::PeerClosed);
    assert_eq!(soon(hand.server.closed()).await, EndReason::PeerClosed);
    assert!(soon(never).await.unwrap().is_err());
    until(|| [&unpaired, &hand.forward, &hand.reverse].iter().all(|wire| wire.is_dropped(ACCEPTOR))).await;
    seen.wait(1, closed_down).await;
    seen.wait(2, closed_in_setup).await;
    // No task is left that holds the links: what they were given is dropped.
    until(|| Arc::strong_count(&pipes) == 1 && Arc::strong_count(&handler) == 1 && Arc::strong_count(&seen) == 1).await;
    assert_eq!(seen.len(), 4, "{}", seen.text());
}

#[tokio::test]
async fn nothing_keeps_the_handler_after_shutdown() {
    let (a, b) = linked().await;
    assert_eq!(ask(&a, b.addr, &LINK_ECHO, b"ping").await.unwrap(), [&b"ping"[..]]);
    let never = ask_in_vain(&a, addr_of(2));
    let _unpaired = dial_by_hand(&b, 7, source_of(7), Role::Forward, LINK).await;
    until(|| b.handler.calls.lock().len() == 2).await;
    assert!(Arc::strong_count(&b.handler) > 1);

    soon(b.links.shutdown()).await;
    until(|| Arc::strong_count(&b.handler) == 1).await;
    assert_eq!(b.handler.dropped.load(Ordering::Relaxed), 1);
    assert!(soon(never).await.unwrap().is_err());
    // A peer may dial again, and nothing takes the handler.
    a.seen.wait(1, is_down).await;
    a.links.close(b.addr);
    a.links.open(b.addr, [2; 32], None);
    a.seen.wait(1, |event| matches!(event, LinkEvent::SetupFailed { dialed: true, .. })).await;
    assert_eq!(Arc::strong_count(&b.handler), 1);
}

/// What a request by hand came to.
type Asked = tokio::task::JoinHandle<Result<Vec<Bytes>, RequestError>>;

/// `count` echo requests on `requester` at once, each in a task of its own.
fn echoes(requester: &Requester, count: usize) -> Vec<Asked> {
    let echo = |requester: Requester| async move {
        requester.request(&LINK_ECHO, Bytes::from_static(b"x")).await?.collect().await
    };
    (0..count).map(|_| tokio::spawn(echo(requester.clone()))).collect()
}

/// How many of the requests were answered, once each has ended.
async fn answered(asked: Vec<Asked>) -> usize {
    let mut answered = 0;
    for asked in asked {
        answered += usize::from(soon(asked).await.unwrap().is_ok());
    }
    answered
}

/// Has `node` note how many calls its handler has had when the first event that is `wanted` is
/// told.
fn calls_at(node: &Node, wanted: fn(&Event) -> bool) -> Arc<AtomicUsize> {
    let calls = Arc::new(AtomicUsize::new(usize::MAX));
    let (noted, handler) = (calls.clone(), node.handler.clone());
    let _ = node.seen.first.set(Box::new(move |event| {
        if wanted(event) {
            let _ =
                noted.compare_exchange(usize::MAX, handler.calls.lock().len(), Ordering::Relaxed, Ordering::Relaxed);
        }
    }));
    calls
}

/// Has `node` send an echo request to the peer of each link from a task that it spawns inside its
/// `Up` call. What the requests came to arrives at the receiver.
fn asks_at_up(node: &Node) -> mpsc::UnboundedReceiver<Result<Vec<Bytes>, RequestError>> {
    let (outcomes, asked) = mpsc::unbounded_channel();
    let links = node.links.clone();
    let _ = node.seen.first.set(Box::new(move |event| {
        if let LinkEvent::Up { peer, .. } = event {
            let (links, to, outcomes) = (links.clone(), peer.listener_addr, outcomes.clone());
            tokio::spawn(async move {
                let echo = async { links.request(to, &LINK_ECHO, Bytes::from_static(b"up")).await?.collect().await };
                let _ = outcomes.send(echo.await);
            });
        }
    }));
    asked
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_sent_at_up_is_served() {
    for round in 0..500 {
        let (a, b) = (node(1), node(2));
        join(&a, &b);
        let (mut by_a, mut by_b) = (asks_at_up(&a), asks_at_up(&b));
        a.links.open(b.addr, [2; 32], None);
        for asked in [&mut by_a, &mut by_b] {
            let outcome = soon(asked.recv()).await.unwrap();
            assert!(matches!(&outcome, Ok(items) if items[..] == [&b"up"[..]]), "round {round}: {outcome:?}");
        }
        // The observers hold the links.
        soon(a.links.shutdown()).await;
        soon(b.links.shutdown()).await;
    }
}

#[tokio::test]
async fn nothing_is_served_on_a_link_that_never_comes_up() {
    // A dialer by hand does the ready exchange on the forward connection, never answers the one
    // on the reverse connection, and sends requests.
    let b = hasty();
    let (_forward, forward) = dial_by_hand(&b, 1, source_of(1), Role::Forward, LINK).await;
    let (_reverse, reverse) = dial_by_hand(&b, 1, source_of(1), Role::Reverse, LINK).await;
    let _reverse = reverse.unwrap();
    let requester =
        soon(start_requester(forward.unwrap(), &Config::default(), &Budget::default(), Arc::default())).await.unwrap();
    let asked = echoes(&requester, 8);
    b.seen.wait(1, timed_out).await;
    assert_eq!(answered(asked).await, 0);
    assert!(b.handler.calls.lock().is_empty());
    assert_eq!(b.seen.len(), 1, "{}", b.seen.text());

    // An acceptor by hand does the same to a node that dials: its requests go on the reverse
    // connection.
    let (a, mut dialed) = dialer_to_hand_with(link_config(1, 300 * MS));
    a.links.open(addr_of(2), [2; 32], None);
    let _forward = accept_by_hand(&mut dialed).await;
    let reverse = accept_by_hand(&mut dialed).await;
    let requester =
        soon(start_requester(reverse, &Config::default(), &Budget::default(), Arc::default())).await.unwrap();
    let asked = echoes(&requester, 8);
    let timed_out =
        |event: &Event| matches!(event, LinkEvent::SetupFailed { dialed: true, why: SetupFailure::Timeout, .. });
    a.seen.wait(1, timed_out).await;
    assert_eq!(answered(asked).await, 0);
    assert!(a.handler.calls.lock().is_empty());
    assert_eq!(a.seen.len(), 1, "{}", a.seen.text());
}

#[tokio::test]
async fn a_second_link_that_fails_leaves_the_first() {
    let b = hasty();
    let up = link_by_hand(&b, 1, source_of(1), LINK).await;
    b.seen.wait(1, is_up).await;
    // A second link whose reverse connection is never started.
    let (_forward, forward) = dial_by_hand(&b, 1, source_of(1), Role::Forward, [1; 16]).await;
    let (_reverse, reverse) = dial_by_hand(&b, 1, source_of(1), Role::Reverse, [1; 16]).await;
    let (forward, _reverse) = (forward.unwrap(), reverse.unwrap());
    let requester =
        soon(start_requester(forward, &Config::default(), &Budget::default(), Arc::default())).await.unwrap();
    let asked = echoes(&requester, 8);
    b.seen.wait(1, failed_for(|_| true)).await;
    // Nothing was served on it.
    assert_eq!(answered(asked).await, 0);
    assert!(b.handler.calls.lock().is_empty());
    // The first link is up and serves.
    assert!(b.links.is_up(addr_of(1)));
    assert_eq!(answered(echoes(&up.requester, 1)).await, 1);
    assert_eq!(b.handler.calls.lock().len(), 1);
    assert_eq!((b.seen.count(is_up), b.seen.count(is_down), b.seen.len()), (1, 0, 2), "{}", b.seen.text());
}

#[tokio::test]
async fn early_requests_are_served_once_the_link_is_up_and_only_then() {
    for partner_starts in [true, false] {
        let b = node_with(2, link_config(2, 600 * MS));
        let calls_at_up = calls_at(&b, is_up);
        // The ready request and three requests, sent before the partner exists.
        let (_forward, forward) = dial_by_hand(&b, 1, source_of(1), Role::Forward, LINK).await;
        let mut client = raw_client(forward.unwrap().stream, &[]).await;
        let ready = client.post(READY_PATH, raw::END_STREAM).await;
        for _ in 0..3 {
            client.post_with("/echo", b"x").await;
        }
        tokio::time::sleep(150 * MS).await;
        assert!(b.handler.calls.lock().is_empty());

        let (_reverse, reverse) = dial_by_hand(&b, 1, source_of(1), Role::Reverse, LINK).await;
        let reverse = reverse.unwrap();
        client.settle().await;
        client.answer_ok(ready).await;
        let is_answer = |frame: &RawFrame| frame.kind == raw::HEADERS || frame.kind == raw::RST_STREAM;
        if partner_starts {
            let (handler, config) = (Arc::new(LinkHandler::default()), Config::default());
            let serve = start_server(reverse, b.addr.ip(), handler, LINK_ROUTES, &config);
            let _server = soon(serve).await.unwrap();
            b.seen.wait(1, is_up).await;
            for _ in 0..3 {
                let answer = client.next_frame(is_answer).await;
                assert_eq!((answer.kind, &answer.payload[..1]), (raw::HEADERS, raw::STATUS_200));
            }
            assert_eq!(calls_at_up.load(Ordering::Relaxed), 0);
            assert_eq!(b.handler.calls.lock().len(), 3);
        } else {
            // The partner never becomes ready.
            b.seen.wait(1, timed_out).await;
            assert!(client.frame_within(50 * MS, is_answer).await.is_none());
            assert!(b.handler.calls.lock().is_empty());
            assert_eq!(b.seen.len(), 1, "{}", b.seen.text());
        }
    }
}

#[tokio::test]
async fn a_waiting_request_holds_no_place() {
    let b = node_with(2, link_config(2, 3000 * MS));
    // As many bulk requests as a connection has streams, on an attempt whose reverse connection
    // never starts.
    let (_forward, forward) = dial_by_hand(&b, 1, source_of(1), Role::Forward, LINK).await;
    let (_reverse, reverse) = dial_by_hand(&b, 1, source_of(1), Role::Reverse, LINK).await;
    let _reverse = reverse.unwrap();
    let mut client = soon(ready_client(forward.unwrap().stream, &[])).await;
    for _ in 0..Config::default().max_streams {
        client.post("/bulk", raw::END_STREAM).await;
    }

    // A request that held a place while it waits would have the others refused after a second.
    let is_answer = |frame: &RawFrame| frame.kind == raw::HEADERS || frame.kind == raw::RST_STREAM;
    assert!(client.frame_within(1500 * MS, is_answer).await.is_none());
    assert!(b.handler.calls.lock().is_empty());
    assert_eq!(b.seen.len(), 0, "{}", b.seen.text());
}

/// `fake(1)` brings a link to `node` up by hand and keeps its forward connection as bare frames:
/// that end, the serving end of the reverse connection, and the wires of the two.
async fn raw_link(node: &Node) -> (RawClient<impl AsyncWrite + Unpin + use<>>, Server, Arc<WireState>, Arc<WireState>) {
    let (forward_wire, forward) = dial_by_hand(node, 1, source_of(1), Role::Forward, LINK).await;
    let (reverse_wire, reverse) = dial_by_hand(node, 1, source_of(1), Role::Reverse, LINK).await;
    let (reverse, ip, handler) = (reverse.unwrap(), node.addr.ip(), Arc::new(LinkHandler::default()));
    let serve = async move { start_server(reverse, ip, handler, LINK_ROUTES, &Config::default()).await };
    let serve = tokio::spawn(serve);
    let client = soon(ready_client(forward.unwrap().stream, &[])).await;
    let server = soon(serve).await.unwrap().unwrap();
    node.seen.wait(1, is_up).await;
    (client, server, forward_wire, reverse_wire)
}

#[tokio::test]
async fn a_request_that_arrives_after_the_end_of_its_link_is_not_handed_over() {
    for round in 0..20 {
        let b = node(2);
        let calls_at_down = calls_at(&b, is_down);
        let (mut client, _server, forward_wire, reverse_wire) = raw_link(&b).await;

        // Requests whose bodies are still to come.
        let mut sent = Vec::new();
        for _ in 0..8 {
            let id = client.post("/echo", 0).await;
            sent.extend(frame(raw::DATA, raw::END_STREAM, id, b"x"));
        }
        for _ in 0..round % 5 {
            tokio::task::yield_now().await;
        }
        // Their bodies and eight more requests arrive as the reverse connection is cut, and
        // more requests follow.
        let more = |client: &mut RawClient<_>| {
            (0..8).flat_map(|_| client.post_frame("/echo", raw::END_STREAM).1).collect::<Vec<u8>>()
        };
        sent.extend(more(&mut client));
        if round % 2 == 0 {
            reverse_wire.cut();
            let _ = client.try_send(&sent).await;
        } else {
            let _ = client.try_send(&sent).await;
            reverse_wire.cut();
        }
        b.seen.wait(1, is_down).await;
        let late = more(&mut client);
        let _ = client.try_send(&late).await;
        until(|| forward_wire.is_dropped(ACCEPTOR)).await;
        tokio::time::sleep(20 * MS).await;

        let calls = b.handler.calls.lock().len();
        assert_eq!(calls, calls_at_down.load(Ordering::Relaxed), "round {round}");
    }
}

/// A simple generator, so that a run can be repeated.
struct Lcg(u64);

impl Lcg {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) % n.max(1)
    }
}

/// Polls `future` once and drops it.
fn poll_once<F: Future>(future: F) -> Poll<F::Output> {
    pin!(future).as_mut().poll(&mut Context::from_waker(std::task::Waker::noop()))
}

/// `fake(1)` dials `fake(2)`, and the links of one of the two are ended at a random moment around
/// the time their link comes up: by `shutdown`, or by dropping every handle. This is done from a
/// thread of its own, `rounds` times. Returns how often an `Up` was told, after the links had been
/// ended, for a link that was up. The `Up` of a link that came up just before the end can be told
/// after it: that link has ended by then.
async fn ups_after_the_end(dialer: bool, drops: bool, rounds: usize) -> usize {
    const CALIBRATION: usize = 300;
    let mut random = Lcg(7);
    // How long the link takes to come up on the node, from the rounds in which nothing is ended.
    let mut times: Vec<Duration> = Vec::new();
    let mut ups_after = 0;
    // When the rounds began in which the links are ended, and how long the rounds before took.
    let (mut ending, mut calibration) = (Instant::now(), Duration::ZERO);
    for round in 0..CALIBRATION + rounds {
        if round == CALIBRATION {
            (ending, calibration) = (Instant::now(), ending.elapsed());
        }
        // A round in which the links are ended takes about as long as one in which they are not.
        let (ended_rounds, took) = (round.saturating_sub(CALIBRATION) as u32, ending.elapsed());
        let allowed = WAIT + calibration * 20 * ended_rounds / CALIBRATION as u32;
        assert!(
            round <= CALIBRATION || took <= allowed,
            "{ended_rounds} rounds that ended the links took {took:?}, and {CALIBRATION} that did not {calibration:?}"
        );
        let (a, b) = (node(1), node(2));
        let (wires, mut dialed) = mpsc::unbounded_channel();
        a.pipes.route(b.addr, Target::Hand(wires));
        let (ended, late) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)));
        let (seen, inner) =
            if dialer { (a.seen.clone(), a.links.inner.clone()) } else { (b.seen.clone(), b.links.inner.clone()) };
        let (ended_seen, late_seen, links_seen) = (ended.clone(), late.clone(), Arc::downgrade(&inner));
        let _ = seen.first.set(Box::new(move |event| {
            let LinkEvent::Up { peer, .. } = event else { return };
            let is_up = |inner: Arc<Inner<_, _>>| {
                inner.state().peers.get(&peer.listener_addr).is_some_and(|links| links.up.is_some())
            };
            // The end is looked at first: a link that is up after it came up after it.
            if ended_seen.load(Ordering::SeqCst) && links_seen.upgrade().is_some_and(is_up) {
                late_seen.fetch_add(1, Ordering::SeqCst);
            }
        }));
        // Each of the two has one handle of its links. A connection is handed over under the lock
        // of the acceptor's handle, so that no other handle exists when this one is dropped.
        let (a_links, b_links) = (Arc::new(Mutex::new(Some(a.links))), Arc::new(Mutex::new(Some(b.links))));
        let acceptor = b_links.clone();
        let hand_overs = tokio::spawn(async move {
            while let Some(wire) = dialed.recv().await {
                if let Some(links) = &*acceptor.lock() {
                    links.hand_over(wire, source_of(1));
                }
            }
        });
        let (links, other) = if dialer { (a_links.clone(), b_links) } else { (b_links, a_links.clone()) };

        let started = Arc::new(OnceLock::<Instant>::new());
        let end = (round >= CALIBRATION).then(|| {
            let (low, high) = (times[CALIBRATION / 20], times[CALIBRATION * 9 / 10]);
            let span = (high - low).as_nanos() as u64 + 60_000;
            let delay = low.saturating_sub(Duration::from_micros(40)) + Duration::from_nanos(random.below(span));
            let (links, started) = (links.clone(), started.clone());
            std::thread::spawn(move || {
                let started = loop {
                    match started.get() {
                        Some(started) => break *started,
                        None => std::hint::spin_loop(),
                    }
                };
                while started.elapsed() < delay {
                    std::hint::spin_loop();
                }
                if drops {
                    drop(links.lock().take());
                } else {
                    let links = links.lock().clone();
                    // The first poll of `shutdown` ends everything.
                    let _ = poll_once(links.unwrap().shutdown());
                }
                ended.store(true, Ordering::SeqCst);
            })
        });
        let _ = started.set(Instant::now());
        if let Some(links) = &*a_links.lock() {
            links.open(addr_of(2), [2; 32], None);
        }
        // No sleep in a round: the workers would be parked, and the next link would come up later
        // than the rounds without an end say.
        match end {
            Some(end) => tokio::task::spawn_blocking(move || end.join().unwrap()).await.unwrap(),
            None => {
                seen.wait(1, is_up).await;
                times.push(started.get().unwrap().elapsed());
                times.sort();
                let links = links.lock().take();
                soon(links.unwrap().shutdown()).await;
            }
        }
        let mut live = inner.tally.live.subscribe();
        soon(live.wait_for(|live| *live == 0)).await.unwrap();
        // Nothing is left of a peer at that moment, and what did not come up was closed.
        let Gauges { peers, tasks, .. } = inner.gauges();
        assert_eq!((peers, tasks), (0, 0), "round {round}");
        let otherwise =
            |event: &Event| matches!(event, LinkEvent::SetupFailed { why, .. } if !matches!(why, SetupFailure::Closed));
        assert_eq!(seen.count(otherwise), 0, "round {round}: {}", seen.text());
        let other = other.lock().take();
        if let Some(other) = other {
            soon(other.shutdown()).await;
        }
        hand_overs.abort();
        ups_after += late.load(Ordering::SeqCst);
    }
    ups_after
}

// Two workers, and one test for both ways to end the links: the rounds keep their threads busy,
// and tests that run beside them have deadlines.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_comes_up_once_shutdown_began() {
    assert_eq!(ups_after_the_end(false, false, 6000).await, 0);
    assert_eq!(ups_after_the_end(true, false, 6000).await, 0);
    // The same once every handle is dropped.
    assert_eq!(ups_after_the_end(false, true, 3000).await, 0);
    assert_eq!(ups_after_the_end(true, true, 3000).await, 0);
}

/// A handler that asks its links a question when it is dropped.
struct AsksWhenDropped(OnceLock<TestLinks>);

impl Handler<FakeIdentity> for AsksWhenDropped {
    async fn handle(&self, _peer: &Peer<FakeIdentity>, _route: &'static Route, body: Bytes, _place: Place) -> Reply {
        Reply::items(vec![body])
    }
}

impl Drop for AsksWhenDropped {
    fn drop(&mut self) {
        if let Some(links) = self.0.get() {
            let _ = links.is_up(addr_of(1));
        }
    }
}

#[test]
fn a_handler_whose_drop_calls_back_does_not_hang_shutdown() {
    let (done, waited) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let handler = Arc::new(AsksWhenDropped(OnceLock::new()));
            let (admission, seen) = (Arc::new(AdmitOnly(vec![])), Arc::new(Seen::default()));
            let (budget, config) = (Budget::default(), link_config(2, WAIT));
            let links: TestLinks = Links::with_connector(
                fake(2),
                admission,
                handler.clone(),
                LINK_ROUTES,
                seen,
                budget,
                config,
                Arc::default(),
            )
            .unwrap();
            let _ = handler.0.set(links.clone());
            // The links hold the only handler.
            drop(handler);
            links.shutdown().await;
        });
        let _ = done.send(());
    });
    assert!(waited.recv_timeout(WAIT).is_ok());
}

#[tokio::test]
async fn another_identity_does_not_end_the_attempt_of_a_peer() {
    // The node admits by the address alone. `fake(1)` waits for its partner.
    let b = hasty();
    let (waiting, forward) = dial_by_hand(&b, 1, source_of(1), Role::Forward, LINK).await;
    // `fake(3)` comes from the same IP, states the same listener port and brings a new link id.
    let (intruder, acceptor, _wire) = wire();
    b.links.hand_over(acceptor, source_of(1));
    let as_the_peer = Setup { listener_port: addr_of(1).port(), ..setup(3) };
    let _intruder = dial(&as_the_peer, intruder, Role::Forward, [3; 16], &[2; 32]).await.unwrap();
    b.seen.wait(1, failed_for(|why| matches!(why, SetupFailure::Conflict))).await;
    assert!(!waiting.is_dropped(ACCEPTOR));

    let (_reverse, reverse) = dial_by_hand(&b, 1, source_of(1), Role::Reverse, LINK).await;
    let _link = start_by_hand(&b, forward.unwrap(), reverse.unwrap()).await;
    b.seen.wait(1, is_up).await;
    assert_eq!(b.seen.len(), 2, "{}", b.seen.text());
}

#[tokio::test]
async fn the_cause_is_told_not_its_consequence() {
    let b = node(2);
    let (_forward, forward) = dial_by_hand(&b, 1, source_of(1), Role::Forward, LINK).await;
    let (reverse_wire, reverse) = dial_by_hand(&b, 1, source_of(1), Role::Reverse, LINK).await;
    // The forward connection by hand: the preface, the settings and the ready request.
    let mut forward = forward.unwrap().stream;
    let ready = [&[0x83, 0x87, 0x04, READY_PATH.len() as u8], READY_PATH.as_bytes()].concat();
    let ready = frame(raw::HEADERS, raw::END_HEADERS | raw::END_STREAM, 1, &ready);
    forward.write_all(&[CLIENT_PREFACE, &frame(raw::SETTINGS, 0, 0, &[]), &ready].concat()).await.unwrap();
    forward.flush().await.unwrap();
    let (handler, config) = (Arc::new(LinkHandler::default()), Config::default());
    let _server = soon(start_server(reverse.unwrap(), b.addr.ip(), handler, LINK_ROUTES, &config)).await.unwrap();
    b.seen.wait(1, is_up).await;

    // The reverse connection fails and the peer closes the forward one, before the link looks.
    reverse_wire.cut();
    drop(forward);
    b.seen.wait(1, is_down).await;
    let cause =
        LinkEnd::Connection { role: Role::Reverse, reason: EndReason::Transport(io::ErrorKind::ConnectionReset) };
    let told = |event: &Event| matches!(event, LinkEvent::Down { why, .. } if *why == cause);
    assert_eq!(b.seen.count(told), 1, "{}", b.seen.text());
}

#[tokio::test]
async fn the_connector_is_given_canonical_addresses() {
    let a = node(1);
    a.links.open(mapped(4002), [2; 32], Some(mapped(0).ip()));
    a.seen.wait(1, |event| matches!(event, LinkEvent::SetupFailed { dialed: true, .. })).await;
    let native = Ipv4Addr::new(192, 0, 2, 7);
    assert_eq!(*a.pipes.asked.lock(), [(SocketAddr::new(native.into(), 4002), Some(native.into()))]);
}

#[tokio::test]
async fn a_panic_of_the_observer_leaves_no_link_behind() {
    for panics_in in ["Up", "Down", "SetupFailed"] {
        let (a, b) = (node(1), node(2));
        let panicked = AtomicBool::new(false);
        let _ = a.seen.first.set(Box::new(move |event| {
            let told = match event {
                LinkEvent::Up { .. } => "Up",
                LinkEvent::Down { .. } => "Down",
                _ => "SetupFailed",
            };
            if told == panics_in && !panicked.swap(true, Ordering::Relaxed) {
                panic!("the observer panics in `{told}`");
            }
        }));
        // Without a target the dial is refused.
        if panics_in != "SetupFailed" {
            join(&a, &b);
        }
        a.links.open(b.addr, [2; 32], None);
        if panics_in != "SetupFailed" {
            b.seen.wait(1, is_up).await;
            if panics_in == "Down" {
                a.seen.wait(1, is_up).await;
                b.links.close(a.addr);
            }
            b.seen.wait(1, is_down).await;
        }
        // The attempt has failed: what is left is the wait for the redial.
        let waits = Gauges { peers: 1, dialed: 1, tasks: 1, live: 1, ..a.links.at_rest() };
        until(|| a.links.gauges() == waits).await;
        assert!(!a.links.is_up(b.addr) && a.pipes.all_dropped());
        a.links.close(b.addr);
        for node in [&a, &b] {
            until(|| node.links.gauges() == node.links.at_rest()).await;
        }

        // The peer can be linked again.
        join(&a, &b);
        a.links.open(b.addr, [2; 32], None);
        a.seen.wait(if panics_in == "Down" { 2 } else { 1 }, is_up).await;
        assert_eq!(ask(&a, b.addr, &LINK_ECHO, b"ping").await.unwrap(), [&b"ping"[..]]);
    }
}

/// An admission that admits every peer, and panics in `admit_peer` once when it is armed.
#[derive(Default)]
struct PanicsOnce(AtomicBool);

impl Admission<FakeIdentity> for PanicsOnce {
    fn admit_ip(&self, _ip: IpAddr) -> bool {
        true
    }

    fn admit_peer(&self, _listener_addr: SocketAddr, _address: &[u8; 32]) -> bool {
        if self.0.swap(false, Ordering::Relaxed) {
            std::panic::resume_unwind(Box::new("the admission panics"));
        }
        true
    }
}

/// The events of a node in short, as its observer was called with them.
type Notes = Arc<Mutex<Vec<String>>>;

/// Has the observer of `node` note each event in short, and then panic if `panics` says so.
fn noting(node: &Node, panics: impl Fn(&Event) -> bool + Send + Sync + 'static) -> Notes {
    let notes = Notes::default();
    let noted = notes.clone();
    let _ = node.seen.first.set(Box::new(move |event| {
        let brief = match event {
            LinkEvent::TurnedAway { why, .. } => format!("TurnedAway {why:?}"),
            LinkEvent::SetupFailed { why, .. } => format!("SetupFailed {why:?}"),
            LinkEvent::Up { .. } => "Up".into(),
            LinkEvent::Down { why, .. } => format!("Down {why:?}"),
        };
        noted.lock().push(brief);
        if panics(event) {
            std::panic::resume_unwind(Box::new("the observer panics"));
        }
    }));
    notes
}

/// Runs `wait`, which parks its thread, without stalling the other tasks of the worker: they move
/// to another worker. The runtime of the shuttle build has no workers to stall, and no
/// `block_in_place`.
#[cfg(not(shuttle))]
fn parking<T>(wait: impl FnOnce() -> T) -> T {
    tokio::task::block_in_place(wait)
}

#[cfg(shuttle)]
fn parking<T>(wait: impl FnOnce() -> T) -> T {
    wait()
}

/// What the first attempt of a link panics in.
const PANICS_IN_A_SETUP: [&str; 3] = ["the connector", "the admission before the dial", "the admission at the hello"];

/// Two joined nodes, once `fake(1)` has dialed `fake(2)` twice: its first attempt panicked in
/// `panics`, on the node whose code that is, and the next one came up. With the events of each
/// node in short.
async fn linked_after_a_panic_in(panics: &str) -> (Node, Node, [Notes; 2]) {
    let admission = Arc::new(PanicsOnce::default());
    let admitting = |n| node_admitting(n, redialing(n, 20 * MS, 20 * MS), admission.clone());
    let (a, b) = if panics == "the admission at the hello" {
        (node_with(1, redialing(1, 20 * MS, 20 * MS)), admitting(2))
    } else {
        (admitting(1), node(2))
    };
    join(&a, &b);
    let told = [noting(&a, |_| false), noting(&b, |_| false)];
    let armed = if panics == "the connector" { &a.pipes.panics } else { &admission.0 };
    armed.store(true, Ordering::Relaxed);
    let dials = usize::from(panics != "the admission before the dial");

    // The attempt that panics is a failed one: the link comes up with the next.
    a.links.open(b.addr, [2; 32], None);
    a.seen.wait(1, is_up).await;
    b.seen.wait(1, is_up).await;
    assert!(!armed.load(Ordering::Relaxed), "{panics}");
    assert_eq!(a.pipes.dials(), dials + 2, "{panics}");
    (a, b, told)
}

#[tokio::test]
async fn a_panic_in_a_setup_leaves_no_attempt_behind() {
    for panics in PANICS_IN_A_SETUP {
        let (a, b, _told) = linked_after_a_panic_in(panics).await;
        assert_eq!(ask(&a, b.addr, &LINK_ECHO, b"ping").await.unwrap(), [&b"ping"[..]]);
        // Each node holds its link, and nothing of the attempt before it.
        for (node, dialed) in [(&a, 1), (&b, 0)] {
            let rest = node.links.at_rest();
            let one_link = Gauges { dialed, ..with_one_link(rest) };
            until(|| node.links.gauges() == one_link).await;
        }
        unlinked(&a, &b).await;
    }
}

#[tokio::test]
async fn a_panic_while_a_link_is_up_is_told_as_its_down() {
    for dialed in [true, false] {
        let (a, b) = (node_with(1, redialing(1, 20 * MS, 20 * MS)), node(2));
        join(&a, &b);
        let (node, peer) = if dialed { (&a, &b) } else { (&b, &a) };
        // The observer panics in the first `Up`. In the `Down` that follows it notes whether the
        // link is still among those of its peer, and whether the events of the next link wait.
        let (panicked, inside) = (AtomicBool::new(false), Arc::new(Mutex::new(None)));
        let (noted, inner) = (inside.clone(), Arc::downgrade(&node.links.inner));
        let told = noting(node, move |event| {
            if let LinkEvent::Down { peer, why: LinkEnd::Panicked, .. } = event {
                let inner = inner.upgrade().unwrap();
                let state = inner.state();
                let links = state.peers.get(&peer.listener_addr);
                let is_up = links.is_some_and(|links| links.up.is_some());
                let next_waits = links.and_then(|links| links.told.as_ref()).is_some_and(|told| !*told.borrow());
                *noted.lock() = Some((is_up, next_waits));
            }
            is_up(event) && !panicked.swap(true, Ordering::Relaxed)
        });

        // The dialer dials again, and the next link comes up.
        a.links.open(b.addr, [2; 32], None);
        node.seen.wait(1, is_up).await;
        until(|| a.links.is_up(b.addr) && b.links.is_up(a.addr)).await;
        assert_eq!(a.pipes.dials(), 4, "{dialed}");
        assert_eq!(*told.lock(), ["Up", "Down Panicked", "Up"], "{dialed}");
        assert_eq!(*inside.lock(), Some((false, true)), "{dialed}");
        let down = |event: &Event| {
            let of = match event {
                LinkEvent::Down { peer: of, dialed: by, why: LinkEnd::Panicked, .. } if *by == dialed => Some(of),
                _ => None,
            };
            of.is_some_and(|of| of.listener_addr == peer.addr && of.address == [peer.n; 32])
        };
        assert_eq!(node.seen.count(down), 1, "{}", node.seen.text());
        assert!(peer.seen.alternates(), "{}", peer.seen.text());
        unlinked(&a, &b).await;
    }
}

#[tokio::test]
async fn a_panic_in_an_attempt_is_told_as_a_failed_setup() {
    for panics in PANICS_IN_A_SETUP {
        let (a, b, [told_a, told_b]) = linked_after_a_panic_in(panics).await;
        // The node whose code panicked is told, with what it knows of the attempt.
        let at_the_hello = panics == "the admission at the hello";
        let (node, peer, told, told_peer) =
            if at_the_hello { (&b, &a, told_b, told_a) } else { (&a, &b, told_a, told_b) };
        assert_eq!(*told.lock(), ["SetupFailed Panicked", "Up"], "{panics}");
        let panicked = |event: &Event| {
            let of = match event {
                LinkEvent::SetupFailed { ip, listener_addr, dialed, why: SetupFailure::Panicked } => {
                    Some((*ip, *listener_addr, *dialed))
                }
                _ => None,
            };
            of == Some((peer.addr.ip(), Some(peer.addr), !at_the_hello))
        };
        assert_eq!(node.seen.count(panicked), 1, "{}", node.seen.text());
        assert!(!told_peer.lock().iter().any(|told| told.contains("Panicked")), "{}", peer.seen.text());
        unlinked(&a, &b).await;
    }
}

#[tokio::test]
async fn a_panic_of_the_observer_in_down_is_the_end_of_it() {
    for dialed in [true, false] {
        let (a, b) = (node_with(1, redialing(1, 20 * MS, 20 * MS)), node(2));
        join(&a, &b);
        let panicked = AtomicBool::new(false);
        let told = noting(if dialed { &a } else { &b }, move |event| {
            is_down(event) && !panicked.swap(true, Ordering::Relaxed)
        });
        a.links.open(b.addr, [2; 32], None);
        a.seen.wait(1, is_up).await;
        b.seen.wait(1, is_up).await;

        // A connection of the link fails. The dialer dials again, and the next link comes up.
        a.pipes.wires()[0].cut();
        a.seen.wait(2, is_up).await;
        b.seen.wait(2, is_up).await;
        assert_eq!(a.pipes.dials(), 4, "{dialed}");
        // Nothing but the `Down` that panicked was told of the end of the first link.
        let told = told.lock().clone();
        let [up, down, next] = &told[..] else { panic!("{told:?}") };
        assert!(up == "Up" && down.starts_with("Down Connection") && next == "Up", "{told:?}");
        unlinked(&a, &b).await;
    }
}

#[tokio::test]
async fn an_observer_that_panics_at_every_call_stops_nothing() {
    const REFUSED: &str = "SetupFailed Connect(ConnectionRefused)";
    let (a, b) = (node_with(1, redialing(1, 20 * MS, 80 * MS)), node(2));
    let told = noting(&a, |_| true);
    let count = |wanted: &str| told.lock().iter().filter(|told| *told == wanted).count();

    // Without a target every dial is refused. Then every link ends by the panic in its `Up`, and
    // the `Down` that tells it panics too.
    a.links.open(b.addr, [2; 32], None);
    until(|| count(REFUSED) >= 4).await;
    join(&a, &b);
    until(|| count("Down Panicked") >= 3).await;
    a.links.close(b.addr);
    nothing_left(&a).await;
    soon(a.links.shutdown()).await;
    soon(b.links.shutdown()).await;
    assert_eq!((a.links.gauges(), b.links.gauges()), (a.links.at_rest(), b.links.at_rest()));

    // Every call was made once: nothing is told of a panic in the call for a failed setup, and
    // after the `Up` of each link comes its `Down`.
    let told = told.lock().clone();
    let refused = told.iter().take_while(|told| *told == REFUSED).count();
    let (links, closed) = told[refused..].as_chunks::<2>();
    assert!(refused >= 4 && links.len() >= 3, "{told:?}");
    assert!(links.iter().all(|link| link == &["Up", "Down Panicked"]), "{told:?}");
    assert!(closed.iter().all(|closed| closed == "SetupFailed Closed"), "{told:?}");
    // The dialing kept the pace of the backoff: a refused attempt is one dial, any other two.
    let times = a.pipes.times.lock();
    let starts: Vec<Instant> = times[..refused].iter().chain(times[refused..].iter().step_by(2)).copied().collect();
    let gaps = gaps(&starts);
    assert!(gaps.len() >= 6, "{gaps:?}");
    for (gap, delay) in gaps.iter().zip([20, 40, 80].into_iter().chain(std::iter::repeat(80))) {
        assert!(*gap >= delay * MS, "{gaps:?}");
    }
}

#[tokio::test]
async fn an_attempt_that_is_ready_after_shutdown_is_closed_and_forgotten() {
    let (a, b) = linked().await;
    let hand = soon(link_by_hand(&b, 3, source_of(3), LINK)).await;
    // An attempt of another peer that `a` accepts is ready to come up when the links are shut
    // down.
    let inner = &a.links.inner;
    let (task, _stopped) = inner.enlist().unwrap();
    let joined = inner.join(addr_of(4), task.id, &task.stop, &[4; 32], LINK, Role::Forward);
    assert!(matches!(joined, Joined::Waits(_)));
    assert_eq!(a.links.gauges().peers, 2);
    inner.stop_all();
    let up = Up {
        id: task.id,
        stop: task.stop.clone(),
        address: [4; 32],
        link_id: LINK,
        dialed: false,
        requester: hand.requester.clone(),
        serving: watch::channel(LinkState::Pending).0,
        counts: Arc::default(),
    };
    let committed = inner.commit(addr_of(4), up, watch::channel(false).1).map(drop);
    assert!(matches!(committed, Err(SetupFailure::Closed)), "{committed:?}");
    // The refusal has forgotten the peer.
    assert_eq!(a.links.gauges().peers, 1);
    drop(task);
    soon(a.links.shutdown()).await;
    assert_eq!(a.links.gauges(), a.links.at_rest());
}

#[test]
fn the_connection_that_ended_first_is_named() {
    use Poll::{Pending, Ready};
    let fault = || EndReason::Transport(io::ErrorKind::ConnectionReset);
    let cases = [
        (Pending, Pending, None),
        (Ready(fault()), Pending, Some((Role::Forward, fault()))),
        (Pending, Ready(fault()), Some((Role::Reverse, fault()))),
        (Ready(EndReason::PeerClosed), Pending, Some((Role::Forward, EndReason::PeerClosed))),
        (Pending, Ready(EndReason::PeerClosed), Some((Role::Reverse, EndReason::PeerClosed))),
        // Both have ended: the one that the peer did not close.
        (Ready(EndReason::PeerClosed), Ready(fault()), Some((Role::Reverse, fault()))),
        (Ready(fault()), Ready(EndReason::PeerClosed), Some((Role::Forward, fault()))),
        (Ready(EndReason::PeerClosed), Ready(EndReason::PeerClosed), Some((Role::Forward, EndReason::PeerClosed))),
        (Ready(EndReason::Local), Ready(fault()), Some((Role::Forward, EndReason::Local))),
    ];
    for (forward, reverse, first) in cases {
        assert_eq!(first_ended(forward.clone(), reverse.clone()), first, "{forward:?} {reverse:?}");
    }
}

#[tokio::test]
async fn a_link_that_leaves_by_a_panic_is_marked_as_ended() {
    let (a, b) = (node(1), node(2));
    join(&a, &b);
    // The acceptor's observer notes what the serving connection is told of the link, and panics
    // in `Up`: the link leaves the links of the peer.
    let gate = Arc::new(Mutex::new(None));
    let (noted, inner) = (gate.clone(), Arc::downgrade(&b.links.inner));
    let _ = b.seen.first.set(Box::new(move |event| {
        if let LinkEvent::Up { peer, .. } = event {
            let inner = inner.upgrade().unwrap();
            let serving = inner.state().peers[&peer.listener_addr].up.as_ref().map(|up| up.serving.subscribe());
            *noted.lock() = serving;
            std::panic::resume_unwind(Box::new("the observer panics"));
        }
    }));
    a.links.open(b.addr, [2; 32], None);
    until(|| gate.lock().is_some()).await;
    nothing_left(&b).await;
    let state = gate.lock().as_ref().map(|gate| *gate.borrow());
    assert_eq!(state, Some(LinkState::Ended));
}

#[tokio::test]
async fn a_newer_link_id_ends_the_older_attempt_at_once() {
    let b = node(2);
    // An attempt with both of its connections, which starts HTTP/2 on neither.
    let (forward, _dialed_forward) = dial_by_hand(&b, 1, source_of(1), Role::Forward, [1; 16]).await;
    let (reverse, _dialed_reverse) = dial_by_hand(&b, 1, source_of(1), Role::Reverse, [1; 16]).await;
    let (newer, _dialed_newer) = dial_by_hand(&b, 1, source_of(1), Role::Forward, [2; 16]).await;
    let arrived = Instant::now();
    until(|| forward.is_dropped(ACCEPTOR) && reverse.is_dropped(ACCEPTOR)).await;
    assert!(arrived.elapsed() < 100 * MS, "{:?}", arrived.elapsed());
    b.seen.wait(1, failed_for(|why| matches!(why, SetupFailure::Unpaired))).await;
    assert!(!newer.is_dropped(ACCEPTOR));
    assert_eq!(b.seen.len(), 1, "{}", b.seen.text());
}

#[tokio::test]
async fn a_link_is_not_up_inside_its_down() {
    // The link ends with one of its connections, by `close`, and by `shutdown`.
    for end in ["cut", "close", "shutdown"] {
        let (a, b) = linked().await;
        // Whether the link is up, and whether a request finds no link, inside the `Down` call.
        let inside = Arc::new(Mutex::new(None));
        let (links, noted) = (a.links.clone(), inside.clone());
        let _ = a.seen.first.set(Box::new(move |event| {
            if let LinkEvent::Down { peer, .. } = event {
                let asked = poll_once(links.request(peer.listener_addr, &LINK_ECHO, Bytes::new()));
                let no_link = matches!(asked, Poll::Ready(Err(RequestError::NoLink)));
                *noted.lock() = Some((links.is_up(peer.listener_addr), no_link));
            }
        }));
        match end {
            "cut" => a.pipes.wires()[0].cut(),
            "close" => a.links.close(b.addr),
            _ => {
                // The first poll of `shutdown` ends the links, before any task has run.
                assert!(poll_once(a.links.shutdown()).is_pending());
                let asked = poll_once(a.links.request(b.addr, &LINK_ECHO, Bytes::new()));
                assert!(matches!(asked, Poll::Ready(Err(RequestError::NoLink))));
                assert!(!a.links.is_up(b.addr));
            }
        }
        a.seen.wait(1, is_down).await;
        assert_eq!(*inside.lock(), Some((false, true)), "{end}");
        // The observer holds the links.
        soon(a.links.shutdown()).await;
    }
}

#[tokio::test]
async fn open_dials_once_for_a_peer() {
    let a = node(1);
    let native = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 7).into(), 4002);
    // The connect stays pending: the attempt is in progress.
    a.pipes.route(native, Target::Pending);
    for peer in [mapped(4002), native, mapped(4002), native] {
        a.links.open(peer, [2; 32], None);
    }
    until(|| a.pipes.dials() > 0).await;
    tokio::time::sleep(50 * MS).await;
    assert_eq!((a.pipes.dials(), a.links.gauges().tasks, a.seen.len()), (1, 1, 0), "{}", a.seen.text());
}

#[tokio::test]
async fn the_handler_of_the_dialer_is_given_the_address_dialed() {
    let (a, mut dialed) = dialer_to_hand();
    a.links.open(addr_of(2), [2; 32], None);
    // An acceptor by hand whose hellos state another listener port.
    let stating = Setup { listener_port: 4999, ..setup(2) };
    let mut accepted = Vec::new();
    for _ in 0..2 {
        let wire = soon(dialed.recv()).await.unwrap();
        accepted.push(soon(accept(&stating, wire, ip_of(1), &AdmitOnly(vec![[1; 32]]))).await.unwrap());
    }
    let (reverse, forward) = (accepted.pop().unwrap(), accepted.pop().unwrap());
    let _server = raw_server(forward.stream);
    let requester =
        soon(start_requester(reverse, &Config::default(), &Budget::default(), Arc::default())).await.unwrap();
    a.seen.wait(1, is_up).await;
    assert_eq!(answered(echoes(&requester, 1)).await, 1);
    assert_eq!(*a.handler.calls.lock(), [(addr_of(2), [2; 32], "/echo")]);
}

const REDIAL_MIN: Duration = Duration::from_millis(100);
const REDIAL_MAX: Duration = Duration::from_millis(800);

/// The settings of the test node `n` with these waits before a redial.
fn redialing(n: u8, redial_min: Duration, redial_max: Duration) -> LinkConfig {
    LinkConfig { redial_min, redial_max, ..link_config(n, WAIT) }
}

/// Whether `gap` is a wait before a redial whose delay, without its random part, is `delay`.
fn is_delay(gap: Duration, delay: Duration) -> bool {
    gap >= delay && gap <= delay + delay / 4 + 100 * MS
}

fn gaps(times: &[Instant]) -> Vec<Duration> {
    times.windows(2).map(|pair| pair[1] - pair[0]).collect()
}

/// Notes when `node` is told each of its events.
fn event_times(node: &Node) -> Arc<Mutex<Vec<Instant>>> {
    let times = Arc::new(Mutex::new(Vec::new()));
    let noted = times.clone();
    let _ = node.seen.first.set(Box::new(move |_| noted.lock().push(Instant::now())));
    times
}

#[tokio::test]
async fn what_one_unreachable_peer_costs() {
    const ROUNDS: usize = 200;
    let a = node_with(1, redialing(1, 5 * MS, 5 * MS));
    // What the links hold when an event is told, which ends a round.
    let held = Arc::new(Mutex::new(Vec::new()));
    let (noted, inner) = (held.clone(), Arc::downgrade(&a.links.inner));
    let _ = a.seen.first.set(Box::new(move |_| noted.lock().extend(inner.upgrade().map(|inner| inner.gauges()))));

    a.links.open(addr_of(2), [2; 32], None);
    a.seen.wait(ROUNDS, |_| true).await;
    a.links.close(addr_of(2));
    nothing_left(&a).await;

    // The dialer and its task, and nothing else, after each round: no stream is alive, and none
    // was ever made.
    let waits = Gauges { peers: 1, dialed: 1, tasks: 1, live: 1, ..a.links.at_rest() };
    let held = held.lock();
    assert!(held.iter().all(|gauges| *gauges == waits), "{:?}", *held);
    assert!(a.pipes.wires().is_empty());
    // One call of the connector and one call of the observer a round.
    let refused = |event: &Event| {
        let why = match event {
            LinkEvent::SetupFailed { dialed: true, why, .. } => Some(why),
            _ => None,
        };
        matches!(why, Some(SetupFailure::Connect(io::ErrorKind::ConnectionRefused)))
    };
    let rounds = a.pipes.dials();
    assert!(rounds >= ROUNDS);
    assert_eq!((a.seen.len(), a.seen.count(refused), held.len()), (rounds, rounds, rounds));
}

/// `open` at a moment of an inbound attempt of the peer, of an inbound link that is ending, of a
/// `close`, and before a dial that panics: each time the connector is called for the peer, and
/// the link comes up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_open_dials_or_is_already_dialing() {
    const ROUNDS: u32 = 500;
    let (a, b) = (node_with(1, redialing(1, 10 * MS, 10 * MS)), node(2));
    join(&a, &b);
    for round in 0..ROUNDS {
        let link_id = u128::from(round).to_be_bytes();
        let ups = a.seen.count(is_up);
        let (mut by_hand, mut attempt) = (None, None);
        match round % 4 {
            0 => {
                let dialer = hand_to(&a, source_of(2));
                let dials = async move { dial(&setup(2), dialer, Role::Forward, link_id, &[1; 32]).await };
                attempt = Some(tokio::spawn(dials));
            }
            1 => {
                let link = soon(link_by_hand(&a, 2, source_of(2), link_id)).await;
                a.seen.wait(ups + 1, is_up).await;
                link.forward.cut();
                by_hand = Some(link);
            }
            2 => {
                a.links.open(b.addr, [2; 32], None);
                a.seen.wait(ups + 1, is_up).await;
                a.links.close(b.addr);
            }
            _ => a.pipes.panics.store(true, Ordering::Relaxed),
        }
        for _ in 0..round * 7 % 23 {
            tokio::task::yield_now().await;
        }
        let dials = a.pipes.dials();
        a.links.open(b.addr, [2; 32], None);
        until(|| a.pipes.dials() > dials).await;
        until(|| a.links.is_up(b.addr) && b.links.is_up(a.addr)).await;

        // The attempt of the peer has its answer by now, or none: after the `close` it would be
        // one that waits for its partner.
        if let Some(attempt) = attempt {
            drop(soon(attempt).await.unwrap());
        }
        unlinked(&a, &b).await;
        drop(by_hand);
    }
    assert!(a.seen.alternates(), "{}", a.seen.text());
    assert!(b.seen.alternates(), "{}", b.seen.text());
    assert!(a.pipes.all_dropped());
}

#[tokio::test]
async fn redials_follow_the_backoff() {
    let a = node_with(1, redialing(1, REDIAL_MIN, REDIAL_MAX));
    a.links.open(addr_of(2), [2; 32], None);
    a.seen.wait(6, |_| true).await;
    let gaps = gaps(&a.pipes.times.lock()[..6]);
    for (gap, delay) in gaps.iter().zip([100, 200, 400, 800, 800]) {
        assert!(is_delay(*gap, delay * MS), "{gaps:?}");
    }
    a.links.close(addr_of(2));
    nothing_left(&a).await;
}

#[test]
fn a_redial_waits_its_delay_and_up_to_a_quarter_more() {
    let config = redialing(1, REDIAL_MIN, REDIAL_MAX);
    for (failures, delay) in [(0, 100), (1, 100), (2, 200), (3, 400), (4, 800), (5, 800), (40, 800), (u32::MAX, 800)] {
        let delay = delay * MS;
        assert_eq!(config.redial_delay(failures, 0), delay);
        assert_eq!(config.redial_delay(failures, u8::MAX), delay + delay / 4);
        for random in 0..=u8::MAX {
            let with_random = config.redial_delay(failures, random);
            assert!(with_random >= delay && with_random <= delay + delay / 4, "{failures} {random}");
        }
    }
}

#[test]
fn the_default_schedule_keeps_the_pace() {
    let config = LinkConfig::new(4001, 21);
    // The fastest that attempts follow each other: each fails at once, with no random part in
    // the wait, until one comes up, lasts just long enough not to be a failure, and ends.
    let mut starts = vec![Duration::ZERO];
    for round in 0..2 {
        for failures in 1..=12 {
            starts.push(*starts.last().unwrap() + config.redial_delay(failures, 0));
        }
        if round == 0 {
            starts.push(*starts.last().unwrap() + config.redial_max + config.redial_delay(1, 0));
        }
    }
    for (nth, start) in starts.iter().enumerate() {
        let window = starts[nth..].iter().take_while(|later| **later < *start + config.attempt_window);
        assert!(window.count() <= 3, "{starts:?}");
    }
    // An attempt is two connections: a quarter of what an acceptor takes of one IP in that time.
    assert!(3 * 2 * 4 <= config.max_attempts_per_ip);
}

#[tokio::test]
async fn an_attempt_sends_one_connection_until_a_hello_is_answered() {
    let config = || LinkConfig { setup_deadline: 100 * MS, ..redialing(1, 20 * MS, 20 * MS) };
    let dialed = |event: &Event| matches!(event, LinkEvent::SetupFailed { dialed: true, .. });

    // An acceptor that never answers: one connection an attempt.
    let (a, mut wires) = dialer_to_hand_with(config());
    a.links.open(addr_of(2), [2; 32], None);
    let mut unanswered = Vec::new();
    while a.seen.len() < 3 {
        tokio::select! {
            wire = wires.recv() => unanswered.push(wire.unwrap()),
            () = tokio::time::sleep(MS) => {}
        }
    }
    a.links.close(addr_of(2));
    nothing_left(&a).await;
    let attempts = a.seen.len();
    assert_eq!((a.pipes.dials(), a.seen.count(dialed)), (attempts, attempts), "{}", a.seen.text());

    // An acceptor that answers the hello of the forward connection and drops the reverse one: two
    // connections an attempt, and no hello is answered on one of them.
    let (a, mut wires) = dialer_to_hand_with(config());
    let answered = Arc::new(AtomicUsize::new(0));
    let hellos = answered.clone();
    let acceptor = tokio::spawn(async move {
        while let Some(forward) = wires.recv().await {
            if accept(&setup(2), forward, ip_of(1), &AdmitOnly(vec![[1; 32]])).await.is_ok() {
                hellos.fetch_add(1, Ordering::Relaxed);
            }
            drop(wires.recv().await);
        }
    });
    a.links.open(addr_of(2), [2; 32], None);
    a.seen.wait(3, dialed).await;
    a.links.close(addr_of(2));
    nothing_left(&a).await;
    let (attempts, dials, answered) = (a.seen.len(), a.pipes.dials(), answered.load(Ordering::Relaxed));
    assert!(attempts >= 3 && a.seen.count(dialed) == attempts, "{}", a.seen.text());
    // The last attempt may have been closed before its second connection.
    assert!(dials == 2 * attempts || dials == 2 * attempts - 1, "{dials} {attempts}");
    assert!(answered == attempts || answered == attempts - 1, "{answered} {attempts}");
    acceptor.abort();
}

#[tokio::test]
async fn a_link_that_flaps_does_not_reset_the_backoff() {
    let (a, b) = (node_with(1, redialing(1, REDIAL_MIN, REDIAL_MAX)), node(2));
    join(&a, &b);
    a.links.open(b.addr, [2; 32], None);
    // The acceptor closes each link as soon as it is up.
    for link in 1..=4 {
        b.seen.wait(link, is_up).await;
        b.links.close(a.addr);
    }
    // An attempt is two dials: the waits between the attempts still double.
    let starts: Vec<Instant> = a.pipes.times.lock().iter().step_by(2).copied().collect();
    let gaps = gaps(&starts[..4]);
    for (gap, delay) in gaps.iter().zip([100, 200, 400]) {
        assert!(is_delay(*gap, delay * MS), "{gaps:?}");
    }
    unlinked(&a, &b).await;
}

#[tokio::test]
async fn a_link_that_lasted_is_redialed_after_the_shortest_delay() {
    let (a, b) = (node_with(1, redialing(1, REDIAL_MIN, REDIAL_MAX)), node(2));
    let told = event_times(&a);
    // Two attempts fail before the peer can be reached, and the third comes up.
    a.links.open(b.addr, [2; 32], None);
    a.seen.wait(2, |_| true).await;
    join(&a, &b);
    a.seen.wait(1, is_up).await;
    tokio::time::sleep(2 * REDIAL_MAX).await;
    assert_eq!((a.pipes.dials(), a.seen.len()), (4, 3), "{}", a.seen.text());

    a.pipes.wires()[0].cut();
    a.seen.wait(1, is_down).await;
    until(|| a.pipes.dials() > 4).await;
    let gap = a.pipes.times.lock()[4] - told.lock()[3];
    assert!(is_delay(gap, REDIAL_MIN), "{gap:?}");
    a.seen.wait(2, is_up).await;
    a.links.close(b.addr);
    nothing_left(&a).await;
}

#[tokio::test]
async fn a_link_that_spent_its_resets_is_redialed() {
    const REQUESTS: u32 = MAX_OWN_RESETS as u32 + 100;

    let (a, mut dialed) = dialer_to_hand_with(redialing(1, REDIAL_MIN, REDIAL_MAX));
    let told = event_times(&a);
    a.links.open(addr_of(2), [2; 32], None);
    let (server, requester) = accept_link_by_hand(&mut dialed).await;
    a.seen.wait(1, is_up).await;
    for _ in 0..REQUESTS {
        assert!(ask(&a, addr_of(2), &LINK_ECHO, b"").await.unwrap().is_empty());
    }
    server.send((1..=REQUESTS).flat_map(|request| frame(raw::DATA, 0, 2 * request + 1, &[])).collect());
    a.seen.wait(1, spent(true)).await;
    drop((server, requester));

    // The link is dialed again like any other, and comes up.
    let _link = accept_link_by_hand(&mut dialed).await;
    a.seen.wait(2, is_up).await;
    let gap = a.pipes.times.lock()[2] - told.lock()[1];
    assert!(is_delay(gap, REDIAL_MIN), "{gap:?}");
    assert!(a.seen.len() == 3 && a.seen.alternates(), "{}", a.seen.text());
}

#[tokio::test]
async fn close_stops_the_redial() {
    for shuts_down in [false, true] {
        let case = |during: &'static str| async move {
            let (a, mut dialed) = dialer_to_hand_with(redialing(1, REDIAL_MIN, REDIAL_MAX));
            a.pipes.route(addr_of(4), Target::Pending);
            let peer = match during {
                "the wait" => addr_of(3),
                "the connect" => addr_of(4),
                _ => addr_of(2),
            };
            a.links.open(peer, [2; 32], None);
            let mut unanswered = None;
            match during {
                // The dial was refused.
                "the wait" => a.seen.wait(1, |_| true).await,
                "the connect" => until(|| a.pipes.dials() == 1).await,
                _ => unanswered = soon(dialed.recv()).await,
            }
            if shuts_down {
                soon(a.links.shutdown()).await;
            } else {
                a.links.close(peer);
            }
            tokio::time::sleep(3 * REDIAL_MIN).await;
            assert_eq!(a.pipes.dials(), 1, "{during}");
            nothing_left(&a).await;
            drop(unanswered);
        };
        tokio::join!(case("the wait"), case("the connect"), case("the hello"));
    }
}

#[tokio::test]
async fn a_no_from_admission_stops_the_dialer() {
    const REDIAL_MAX: Duration = Duration::from_millis(100);
    let admission = Arc::new(Switch { ips: true.into(), peers: true.into() });
    let a = node_admitting(1, redialing(1, 50 * MS, REDIAL_MAX), admission.clone());
    a.links.open(addr_of(2), [2; 32], None);
    a.seen.wait(2, |_| true).await;

    admission.peers.store(false, Ordering::Relaxed);
    let refused = |event: &Event| {
        let why = match event {
            LinkEvent::SetupFailed { dialed: true, listener_addr: Some(_), why, .. } => Some(why),
            _ => None,
        };
        matches!(why, Some(SetupFailure::Setup(SetupError::NotAdmitted)))
    };
    a.seen.wait(1, refused).await;
    // The dialing has ended as by `close`, and the no is told once.
    nothing_left(&a).await;
    let (dials, events) = (a.pipes.dials(), a.seen.len());
    tokio::time::sleep(3 * REDIAL_MAX).await;
    assert_eq!((a.pipes.dials(), a.seen.len(), a.seen.count(refused)), (dials, events, 1), "{}", a.seen.text());

    // A later `open` dials again.
    admission.peers.store(true, Ordering::Relaxed);
    a.links.open(addr_of(2), [2; 32], None);
    until(|| a.pipes.dials() > dials).await;
    a.links.close(addr_of(2));
    nothing_left(&a).await;
}

#[tokio::test]
async fn open_twice_is_one_dialer() {
    let a = node(1);
    a.pipes.route(addr_of(2), Target::Pending);
    let local_ip = Ipv4Addr::new(192, 0, 2, 9);
    a.links.open(addr_of(2), [2; 32], Some(local_ip.into()));
    a.links.open(addr_of(2), [2; 32], Some(local_ip.into()));
    a.links.open(addr_of(2), [2; 32], Some(local_ip.to_ipv6_mapped().into()));
    until(|| a.pipes.dials() == 1).await;
    tokio::time::sleep(20 * MS).await;
    assert_eq!((a.pipes.dials(), a.links.gauges().tasks, a.seen.len()), (1, 1, 0));
    // No task was made for the calls that changed nothing.
    assert_eq!(a.links.inner.next_id.load(Ordering::Relaxed), 1);

    // With other arguments it is `close` and then `open`.
    let closed =
        |event: &Event| matches!(event, LinkEvent::SetupFailed { dialed: true, why: SetupFailure::Closed, .. });
    a.links.open(addr_of(2), [2; 32], None);
    a.seen.wait(1, closed).await;
    until(|| a.pipes.dials() == 2 && a.links.gauges().tasks == 1).await;
    assert_eq!(*a.pipes.asked.lock(), [(addr_of(2), Some(local_ip.into())), (addr_of(2), None)]);
    a.links.close(addr_of(2));
    nothing_left(&a).await;
    assert_eq!((a.seen.count(closed), a.seen.len()), (2, 2), "{}", a.seen.text());
}

#[tokio::test]
async fn open_takes_the_key_from_anything_inbound() {
    for inbound in ["an attempt", "a link"] {
        let (a, b) = (node(1), node(2));
        join(&a, &b);
        // The peer has dialed this node, under the key that this node then opens.
        let (mut attempt, mut link) = (None, None);
        if inbound == "an attempt" {
            attempt = Some(dial_by_hand(&a, 2, source_of(2), Role::Forward, LINK).await);
            until(|| a.links.inner.state().peers.get(&b.addr).is_some_and(|links| links.setup.is_some())).await;
        } else {
            link = Some(soon(link_by_hand(&a, 2, source_of(2), LINK)).await);
            a.seen.wait(1, is_up).await;
        }

        let opened = Instant::now();
        a.links.open(b.addr, [2; 32], None);
        let ended = |event: &Event| match inbound {
            "an attempt" => {
                matches!(event, LinkEvent::SetupFailed { dialed: false, why: SetupFailure::PeerIsDialed, .. })
            }
            _ => matches!(event, LinkEvent::Down { dialed: false, why: LinkEnd::Closed, .. }),
        };
        a.seen.wait(1, ended).await;
        a.seen.wait(1, |event| matches!(event, LinkEvent::Up { dialed: true, .. })).await;
        assert!(a.pipes.times.lock()[0] - opened <= 100 * MS, "{inbound}");
        assert!(a.seen.alternates(), "{}", a.seen.text());
        assert_eq!(a.seen.len(), if inbound == "a link" { 3 } else { 2 }, "{}", a.seen.text());
        assert_eq!(ask(&a, b.addr, &LINK_ECHO, b"ping").await.unwrap(), [&b"ping"[..]]);
        drop((attempt, link));
    }
}

/// The settings of the test node `n` that takes `max` connections of an IP in any `window`.
fn rated(n: u8, max: u32, window: Duration) -> LinkConfig {
    LinkConfig { max_attempts_per_ip: max, attempt_window: window, ..link_config(n, WAIT) }
}

/// Hands a connection from `from` to `node`, and returns its other end.
fn hand_to(node: &Node, from: SocketAddr) -> Wire {
    silent(node, from).0
}

#[tokio::test]
async fn what_a_fast_peer_can_cost() {
    const ATTEMPTS: usize = 1000;
    const WINDOW: Duration = Duration::from_millis(500);
    // Identities that no other test has: what they sign and verify is counted.
    let b = node_admitting(102, rated(102, 24, WINDOW), Arc::new(AdmitOnly(vec![[107; 32], [103; 32]])));
    let began = Instant::now();
    let mut taken = Vec::new();
    for attempt in 0..ATTEMPTS {
        let (dialer, acceptor, wire) = wire();
        let (events, tasks, at) = (b.seen.len(), b.links.gauges().tasks, Instant::now());
        b.links.hand_over(acceptor, source_of(107));
        if b.seen.len() > events {
            // Turned away at the hand-over: unread, and without a task.
            assert!(wire.is_dropped(ACCEPTOR) && b.links.gauges().tasks == tasks);
        } else {
            // Every attempt that is taken passes its hello, and brings a new link id.
            let link_id = (attempt as u128).to_be_bytes();
            soon(dial(&setup(107), dialer, Role::Forward, link_id, &[102; 32])).await.unwrap();
            taken.push(at);
        }
        // A link of another IP comes up meanwhile.
        if attempt == ATTEMPTS / 2 {
            let _link = soon(link_by_hand(&b, 103, source_of(103), LINK)).await;
            b.seen.wait(1, is_up).await;
        }
        tokio::time::sleep(MS).await;
    }
    let windows = began.elapsed().as_millis() / WINDOW.as_millis() + 1;

    // No window holds more than 24 of those that were taken. The clock of the test is not that
    // of the node: it tells this of a window of 80%.
    for (nth, first) in taken.iter().enumerate() {
        let window = taken[nth..].iter().take_while(|later| **later - *first < WINDOW * 8 / 10);
        assert!(window.count() <= 24, "{taken:?}");
    }
    assert!(taken.len() >= 48 && taken.len() as u128 <= 24 * windows, "{} in {windows} windows", taken.len());
    // The rest were turned away for the rate.
    let away = b.seen.count(turned_away_for(TurnedAway::TooManyAttempts));
    assert_eq!(away + taken.len(), ATTEMPTS, "{}", b.seen.text());
    // What the node signed and verified: a hello for each connection that it took, and the two
    // of the other link.
    assert_eq!((signatures(102).0, signatures(107).1, signatures(103).1), (taken.len() + 2, taken.len(), 2));
    soon(b.links.shutdown()).await;
    assert_eq!(b.links.gauges(), b.links.at_rest());
}

#[tokio::test]
async fn an_honest_redial_is_never_turned_away_for_its_rate() {
    // The default settings, a hundred times as fast.
    let dialer = LinkConfig { connect_timeout: 30 * MS, ..redialing(1, 20 * MS, 300 * MS) };
    let (a, b) = (node_with(1, dialer), node_with(2, rated(2, 24, 100 * MS)));
    join(&a, &b);
    let began = Instant::now();
    a.links.open(b.addr, [2; 32], None);
    // The fastest that one `open` dials: each link is ended as soon as it is up.
    for link in 1..=7 {
        b.seen.wait(link, is_up).await;
        b.links.close(a.addr);
    }
    assert!(began.elapsed() >= 10 * 80 * MS, "{:?}", began.elapsed());
    assert_eq!(b.seen.count(|event| matches!(event, LinkEvent::TurnedAway { .. })), 0, "{}", b.seen.text());
    assert_eq!(a.pipes.dials(), 14);
    unlinked(&a, &b).await;
}

/// A connection from the loopback IP.
fn loopback(port: u16) -> SocketAddr {
    SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port)
}

/// A connection from the loopback IP in its IPv4-mapped form.
fn mapped_loopback(port: u16) -> SocketAddr {
    SocketAddr::new(Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(), port)
}

/// Tests that a loopback IP holds as many connections in setup as the number of its own, in each
/// of its forms, that another IP keeps the number for an IP, and that loopback is an IP as any
/// other where the number is not set.
#[tokio::test]
async fn loopback_has_the_setups_of_its_own_if_they_are_set() {
    let b = node_with(2, LinkConfig { max_setups_per_loopback_ip: Some(6), ..link_config(2, WAIT) });
    let (v4, v6) = (IpAddr::from(Ipv4Addr::LOCALHOST), IpAddr::from(Ipv6Addr::LOCALHOST));
    let from_v4: Vec<_> = (0..10).map(|port| silent(&b, loopback(5000 + port))).collect();
    assert_eq!((held(&from_v4), b.links.setups(v4)), (6, 6));
    // The IPv4-mapped form is the same IP.
    let from_mapped = [silent(&b, mapped_loopback(5000))];
    assert_eq!((held(&from_mapped), b.links.setups(v4)), (0, 6));
    let from_v6: Vec<_> = (0..10).map(|port| silent(&b, SocketAddr::new(v6, 5000 + port))).collect();
    assert_eq!((held(&from_v6), b.links.setups(v6)), (6, 6));
    let from_another: Vec<_> = (0..10).map(|_| silent(&b, source_of(1))).collect();
    assert_eq!((held(&from_another), b.links.setups(ip_of(1))), (4, 4));
    assert_eq!((b.seen.count(turned_away_for(TurnedAway::TooManyFromIp)), b.seen.len()), (15, 15));

    let c = node_with(3, link_config(3, WAIT));
    let from_v4: Vec<_> = (0..10).map(|port| silent(&c, loopback(5000 + port))).collect();
    assert_eq!((held(&from_v4), c.links.setups(v4)), (4, 4));
    soon(b.links.shutdown()).await;
    soon(c.links.shutdown()).await;
}

/// Tests that a loopback IP has the rate of its own if that is set, and that another IP keeps
/// the rate for an IP.
#[tokio::test]
async fn loopback_has_the_rate_of_its_own_if_it_is_set() {
    let config = LinkConfig {
        max_setups_per_loopback_ip: Some(64),
        max_attempts_per_loopback_ip: Some(5),
        ..rated(2, 2, Duration::from_secs(60))
    };
    let b = node_with(2, config);
    let away_from = |from: IpAddr| move |event: &Event| matches!(event, LinkEvent::TurnedAway { ip, why: TurnedAway::TooManyAttempts } if *ip == from);
    let _from_loopback: Vec<_> = (0..7).map(|port| hand_to(&b, loopback(5000 + port))).collect();
    assert_eq!((b.seen.count(away_from(Ipv4Addr::LOCALHOST.into())), b.seen.len()), (2, 2), "{}", b.seen.text());
    let _from_another: Vec<_> = (0..3).map(|_| hand_to(&b, source_of(7))).collect();
    assert_eq!((b.seen.count(away_from(ip_of(7))), b.seen.len()), (1, 3), "{}", b.seen.text());

    // Without the number, the rate for an IP is that of loopback.
    let c = node_with(3, rated(3, 2, Duration::from_secs(60)));
    let _from_loopback: Vec<_> = (0..3).map(|port| hand_to(&c, loopback(5000 + port))).collect();
    assert_eq!((c.seen.count(away_from(Ipv4Addr::LOCALHOST.into())), c.seen.len()), (1, 1), "{}", c.seen.text());
    soon(b.links.shutdown()).await;
    soon(c.links.shutdown()).await;
}

#[tokio::test]
async fn the_rate_is_per_canonical_ip() {
    let b = node_with(2, rated(2, 2, Duration::from_secs(60)));
    let away = |event: &Event| matches!(event, LinkEvent::TurnedAway { ip, why: TurnedAway::TooManyAttempts } if *ip == ip_of(7));
    // An IPv4 address and its IPv4-mapped form are one IP.
    let _taken = [hand_to(&b, source_of(7)), hand_to(&b, mapped(5000))];
    assert_eq!(b.seen.len(), 0, "{}", b.seen.text());
    let _away = [hand_to(&b, source_of(7)), hand_to(&b, mapped(5001))];
    assert_eq!((b.seen.count(away), b.seen.len()), (2, 2), "{}", b.seen.text());
    // Another IP has a count of its own.
    let _other = [hand_to(&b, source_of(8)), hand_to(&b, source_of(8))];
    assert_eq!((b.seen.len(), b.links.rated_ips()), (2, 2), "{}", b.seen.text());
    soon(b.links.shutdown()).await;
}

#[tokio::test]
async fn the_rate_forgets() {
    const WINDOW: Duration = Duration::from_millis(200);
    let b = node_with(2, rated(2, 2, WINDOW));
    let away = turned_away_for(TurnedAway::TooManyAttempts);
    let first = [hand_to(&b, source_of(7)), hand_to(&b, source_of(7))];
    let taken = Instant::now();
    // One that is turned away does not count: it does not keep the IP out for longer.
    tokio::time::sleep(WINDOW / 2).await;
    for _ in 0..20 {
        drop(hand_to(&b, source_of(7)));
    }
    assert_eq!((b.seen.count(&away), b.seen.len()), (20, 20), "{}", b.seen.text());
    drop(first);

    // The IP may come again a window after its connections were taken.
    tokio::time::sleep_until(taken + WINDOW).await;
    let _second = [hand_to(&b, source_of(7)), hand_to(&b, source_of(7))];
    assert_eq!(b.seen.count(&away), 20, "{}", b.seen.text());
    drop(hand_to(&b, source_of(7)));
    assert_eq!(b.seen.count(&away), 21, "{}", b.seen.text());

    // An IP is forgotten at the first sweep after its window, and a hand-over makes one.
    assert_eq!(b.links.rated_ips(), 1);
    tokio::time::sleep(2 * WINDOW).await;
    let _other = hand_to(&b, source_of(8));
    assert_eq!(b.links.rated_ips(), 1);
    let _again = [hand_to(&b, source_of(7)), hand_to(&b, source_of(7))];
    assert_eq!((b.seen.count(&away), b.links.rated_ips()), (21, 2), "{}", b.seen.text());
    soon(b.links.shutdown()).await;
}

#[tokio::test]
async fn the_gauges_tell_how_many_ips_the_rate_counts() {
    const WINDOW: Duration = Duration::from_millis(200);
    const IPS: u8 = 5;
    let b = node_with(2, rated(2, 2, WINDOW));
    for n in 1..=IPS {
        drop(hand_to(&b, source_of(n)));
    }
    // Their connections are dropped and given back; the IPs are still counted.
    until(|| b.links.gauges().connections == 0).await;
    let counted = b.links.gauges();
    assert_eq!((counted.rated_ips, counted.ips_in_setup, counted.tasks), (usize::from(IPS), 0, 0), "{counted:?}");
    assert_eq!(counted, b.links.at_rest());

    // Every IP is forgotten at the first sweep after their window.
    tokio::time::sleep(2 * WINDOW).await;
    assert_eq!(b.links.gauges().rated_ips, usize::from(IPS));
    let _taken = hand_to(&b, source_of(IPS + 1));
    assert_eq!(b.links.gauges().rated_ips, 1);
    soon(b.links.shutdown()).await;
}

fn is_replaced(event: &Event) -> bool {
    matches!(event, LinkEvent::Down { dialed: false, why: LinkEnd::Replaced, .. })
}

/// The id of the link of `fake(1)` that is up on `node`.
fn link_id_up(node: &Node) -> Option<[u8; 16]> {
    node.links.inner.state().peers.get(&addr_of(1)).and_then(|links| links.up.as_ref()).map(|up| up.link_id)
}

/// The peer `fake(1)` is the only one of its IP. At most it has, at once: a link whose task does
/// not go on, two links that wait for the one before them with their four places, and four
/// connections that have not passed their hello.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_one_admitted_peer_can_hold() {
    const ROUNDS: u128 = 300;
    let b = node(2);
    // The most connections that the links held when an event was told, or after a step of the
    // peer. The observer does not return from its first `Up` call until it is released.
    let most = Arc::new(AtomicUsize::new(0));
    let (release, parked) = std::sync::mpsc::channel::<()>();
    let (parked, parks, is_parked) = (Mutex::new(parked), AtomicBool::new(true), Arc::new(AtomicBool::new(false)));
    let (noted, inner, waits) = (most.clone(), Arc::downgrade(&b.links.inner), is_parked.clone());
    let _ = b.seen.first.set(Box::new(move |event| {
        let connections = inner.upgrade().map_or(0, |inner| inner.gauges().connections);
        noted.fetch_max(connections as usize, Ordering::Relaxed);
        if matches!(event, LinkEvent::Up { .. }) && parks.swap(false, Ordering::Relaxed) {
            waits.store(true, Ordering::Relaxed);
            let _ = parking(|| parked.lock().recv());
        }
    }));
    let note = || most.fetch_max(b.links.connections() as usize, Ordering::Relaxed);
    let (key, from) = (addr_of(1), source_of(1));

    // The peer replaces its link twice and closes nothing. The task of the first link does not
    // go on, so the two after it keep their places.
    let first = soon(link_by_hand(&b, 1, from, [1; 16])).await;
    until(|| is_parked.load(Ordering::Relaxed)).await;
    let second = soon(link_by_hand(&b, 1, from, [2; 16])).await;
    until(|| link_id_up(&b) == Some([2; 16])).await;
    let third = soon(link_by_hand(&b, 1, from, [3; 16])).await;
    until(|| link_id_up(&b) == Some([3; 16])).await;
    assert_eq!((b.links.places(key), b.links.setups(from.ip()), b.links.connections()), (4, 0, 6));

    // Every further connection of the peer is dropped once its hello is verified, unanswered.
    for attempt in 4..=50 {
        let (_, refused) = dial_by_hand(&b, 1, from, Role::Forward, [attempt; 16]).await;
        assert!(refused.is_err());
        note();
    }
    let over = failed_for(|why| matches!(why, SetupFailure::TooManyFromPeer));
    b.seen.wait(47, &over).await;
    assert_eq!((b.seen.count(&over), b.seen.len()), (47, 47), "{}", b.seen.text());
    // And of those that pass no hello the IP has its four.
    let silent_ones: Vec<_> = (0..50).map(|_| silent(&b, from)).collect();
    assert_eq!((held(&silent_ones), b.links.setups(from.ip()), b.links.places(key)), (4, 4, 4));
    assert_eq!(b.seen.count(turned_away_for(TurnedAway::TooManyFromIp)), 46, "{}", b.seen.text());
    assert_eq!(b.links.connections(), 2 + 4 + 4);
    // The link that is up serves meanwhile.
    assert_eq!(answered(echoes(&third.requester, 1)).await, 1);

    // Once the first link goes on, each link gives its places back when the one before it has ended.
    drop(silent_ones);
    release.send(()).unwrap();
    b.seen.wait(3, is_up).await;
    until(|| b.links.connections() == 2).await;
    assert_eq!((b.links.places(key), b.links.setups(from.ip())), (0, 0));
    drop((first, second));

    // The peer sets up links as fast as it can: of three, two whole ones and a half. The links
    // hold at most a link, the one that takes its place, and a connection that waits.
    most.store(0, Ordering::Relaxed);
    let (mut link, mut halves, mut whole) = (Some((third.requester, third.server, third.handler)), Vec::new(), 3);
    let mut ended = 0;
    for round in 1..=ROUNDS {
        let link_id = (1000 + round).to_be_bytes();
        let (forward_wire, forward) = dial_by_hand(&b, 1, from, Role::Forward, link_id).await;
        note();
        if round % 3 == 0 {
            halves.push(forward);
            continue;
        }
        let (reverse_wire, reverse) = dial_by_hand(&b, 1, from, Role::Reverse, link_id).await;
        note();
        // A connection that found no place of its peer free was dropped.
        let (Ok(forward), Ok(reverse)) = (forward, reverse) else { continue };
        // An ended round: the node drops a connection of the attempt before its link is up. The
        // link before stays up, and the round counts for what the links hold like any other.
        let comes_up = async {
            let newer = try_start_by_hand(&b, forward, reverse).await.ok()?;
            while link_id_up(&b) != Some(link_id) {
                if forward_wire.is_dropped(ACCEPTOR) || reverse_wire.is_dropped(ACCEPTOR) {
                    return None;
                }
                tokio::task::yield_now().await;
            }
            Some(newer)
        };
        let newer = soon(comes_up).await;
        note();
        assert!(b.links.is_up(key));
        let Some(newer) = newer else {
            ended += 1;
            continue;
        };
        // The peer lets go of the link before only now: a newer link took its place.
        link = Some(newer);
        whole += 1;
    }
    b.seen.wait(whole, is_up).await;
    assert!(whole >= ROUNDS as usize / 3, "{whole} whole, {ended} ended");
    assert!(most.load(Ordering::Relaxed) <= 6, "{most:?}");
    // A link ended only because a newer one had come up, and the events took turns.
    assert_eq!((b.seen.count(is_replaced), b.seen.count(is_down)), (whole - 1, whole - 1), "{}", b.seen.text());
    assert!(b.seen.alternates(), "{}", b.seen.text());
    drop((link, halves));
    soon(b.links.shutdown()).await;
    assert_eq!((b.links.places(key), b.links.setups(from.ip())), (0, 0));
    assert_eq!(b.links.gauges(), b.links.at_rest());
}

#[tokio::test]
async fn a_peer_over_its_places_is_refused_after_its_hello() {
    let b = node_with(2, LinkConfig { max_setups_per_peer: 2, ..link_config(2, WAIT) });
    let (key, from) = (addr_of(1), source_of(1));
    let first = soon(link_by_hand(&b, 1, from, [1; 16])).await;
    b.seen.wait(1, is_up).await;
    assert_eq!(b.links.places(key), 0);
    // An attempt of the peer whose connections are paired, and on which HTTP/2 has not started.
    let (_, forward) = dial_by_hand(&b, 1, from, Role::Forward, [2; 16]).await;
    let (_, reverse) = dial_by_hand(&b, 1, from, Role::Reverse, [2; 16]).await;
    assert_eq!((b.links.places(key), b.links.setups(from.ip()), b.links.connections()), (2, 0, 4));

    // One more connection of the peer, with a newer link id: it is sent no hello.
    let (wire, refused) = dial_by_hand(&b, 1, from, Role::Forward, [3; 16]).await;
    assert!(refused.is_err());
    let over = |event: &Event| {
        let (from, peer) = (from.ip(), Some(key));
        matches!(event, LinkEvent::SetupFailed { ip, listener_addr, dialed: false, why: SetupFailure::TooManyFromPeer }
            if *ip == from && *listener_addr == peer)
    };
    b.seen.wait(1, over).await;
    // Its place is given back, and it is dropped.
    assert_eq!((b.links.places(key), b.links.setups(from.ip()), b.links.connections()), (2, 0, 4));
    assert!(wire.is_dropped(ACCEPTOR));
    assert_eq!(b.seen.len(), 2, "{}", b.seen.text());

    // The link of the peer serves, and its attempt comes up: neither was disturbed.
    assert_eq!(answered(echoes(&first.requester, 1)).await, 1);
    let second = start_by_hand(&b, forward.unwrap(), reverse.unwrap()).await;
    b.seen.wait(2, is_up).await;
    assert_eq!((b.seen.count(is_replaced), b.seen.len()), (1, 4), "{}", b.seen.text());
    assert_eq!(answered(echoes(&second.0, 1)).await, 1);
    drop((first, second));
    nothing_left(&b).await;
}

#[tokio::test]
async fn verified_halves_leave_their_ips_places() {
    let b = node(2);
    // Four peers behind one IP, each with a listener port of its own.
    let (peers, from) = ([1, 3, 4, 5], source_of(1));
    let key = |n: u8| SocketAddr::new(from.ip(), addr_of(n).port());
    let mut forwards = Vec::new();
    for n in peers {
        let (_, forward) = dial_by_hand(&b, n, from, Role::Forward, [n; 16]).await;
        forwards.push(forward.unwrap());
        // Its hello is answered: its place is the peer's.
        assert_eq!((b.links.setups(from.ip()), b.links.places(key(n))), (0, 1));
    }
    // The four wait for their partners.
    assert_eq!((b.links.connections(), b.links.gauges().peers_in_setup, b.seen.len()), (4, 4, 0));

    // Each partner is taken, and pairs.
    let mut links = Vec::new();
    for (n, forward) in peers.into_iter().zip(forwards) {
        let (_, reverse) = dial_by_hand(&b, n, from, Role::Reverse, [n; 16]).await;
        links.push(start_by_hand(&b, forward, reverse.unwrap()).await);
    }
    b.seen.wait(4, is_up).await;
    assert!(peers.into_iter().all(|n| b.links.is_up(key(n))));
    assert_eq!((b.seen.len(), b.links.connections()), (4, 8), "{}", b.seen.text());
    // A link that is up has given its places back.
    assert_eq!(b.links.gauges().peers_in_setup, 0);
    drop(links);
    nothing_left(&b).await;
}

/// A looker never finds a connection without a place: the move to the peer is one step.
#[test]
fn a_place_moves_in_one_step() {
    const MOVES: usize = 50_000;
    let tally = Arc::<Tally>::default();
    let config = LinkConfig { max_attempts_per_ip: u32::MAX, ..LinkConfig::new(4002, 21) };
    let done = AtomicBool::new(false);
    /// Ends the lookers, also when a move fails.
    struct Done<'a>(&'a AtomicBool);
    impl Drop for Done<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    std::thread::scope(|scope| {
        let lookers: Vec<_> = (0..2)
            .map(|_| {
                scope.spawn(|| {
                    while !done.load(Ordering::Relaxed) {
                        let counts = tally.counts();
                        let places: u32 = counts.setups.values().chain(counts.of_peers.values()).sum();
                        let connections = counts.connections;
                        drop(counts);
                        assert!(places >= connections, "{places} places for {connections} connections");
                    }
                })
            })
            .collect();
        let moves = Done(&done);
        for nth in 0..MOVES {
            let taken = tally.admit(ip_of(1), &config);
            let (place, held) = taken.unwrap_or_else(|why| panic!("move {nth}: the IP has no place free: {why:?}"));
            assert!(place.to_peer(addr_of(1), 4), "move {nth}: the peer has no place free");
            // The connection goes before its place.
            drop(held);
            drop(place);
        }
        drop(moves);
        for looker in lookers {
            looker.join().unwrap();
        }
    });
    let counts = tally.counts();
    assert!(counts.setups.is_empty() && counts.of_peers.is_empty() && counts.connections == 0);
}

#[tokio::test]
async fn a_second_link_replaces_the_first_once_it_is_up() {
    let (a, b) = linked().await;
    // The acceptor notes at each event whether a link to the peer is up.
    let ups = Arc::new(Mutex::new(Vec::new()));
    let (noted, inner) = (ups.clone(), Arc::downgrade(&b.links.inner));
    let _ = b.seen.first.set(Box::new(move |event| {
        let Some(inner) = inner.upgrade() else { return };
        let is_up = inner.state().peers.get(&addr_of(1)).is_some_and(|links| links.up.is_some());
        noted.lock().push((matches!(event, LinkEvent::Up { .. }), is_up));
    }));
    let in_flight = ask_in_vain(&b, a.addr);
    until(|| a.handler.calls.lock().len() == 1).await;

    // The peer dials a second link, by hand.
    let second = soon(link_by_hand(&b, 1, source_of(1), [1; 16])).await;
    b.seen.wait(2, is_up).await;
    // The first link was up until the second took its place, and a link was up throughout.
    assert_eq!(*ups.lock(), [(false, true), (true, true)]);
    assert_eq!((b.seen.count(is_replaced), b.seen.len()), (1, 3), "{}", b.seen.text());
    assert!(b.seen.alternates() && b.links.is_up(a.addr));
    // The request in flight on the first link failed with it.
    let failed = soon(in_flight).await.unwrap();
    assert!(matches!(failed, Err(RequestError::Link(_))), "{failed:?}");
    a.seen.wait(1, is_down).await;
    // The second link carries the requests of both ends.
    assert_eq!(ask(&b, a.addr, &LINK_ECHO, b"ping").await.unwrap(), [&b"ping"[..]]);
    assert_eq!(second.handler.calls.lock().len(), 1);
    assert_eq!(answered(echoes(&second.requester, 1)).await, 1);
}

#[tokio::test]
async fn two_nodes_that_dial_each_other() {
    let config = |n| redialing(n, 50 * MS, 200 * MS);
    let (a, b) = (node_with(1, config(1)), node_with(2, config(2)));
    join(&a, &b);
    join(&b, &a);
    a.links.open(b.addr, [2; 32], None);
    b.links.open(a.addr, [1; 32], None);

    // Neither link comes up: each node refuses the other as a dialer, and says why.
    let refused = failed_for(|why| matches!(why, SetupFailure::PeerIsDialed));
    until(|| a.pipes.dials() >= 5 && b.pipes.dials() >= 5).await;
    for node in [&a, &b] {
        assert!(node.seen.count(&refused) >= 4, "{}", node.seen.text());
        assert_eq!(node.seen.count(is_up), 0, "{}", node.seen.text());
        // An attempt is one dial, and the attempts keep the pace.
        let gaps = gaps(&node.pipes.times.lock()[..5]);
        for (gap, delay) in gaps.iter().zip([50, 100, 200, 200]) {
            assert!(*gap >= delay * MS, "{gaps:?}");
        }
    }

    // Once one of them stops dialing, the next attempt of the other comes up.
    a.links.close(b.addr);
    b.seen.wait(1, is_up).await;
    a.seen.wait(1, is_up).await;
    assert_eq!(ask(&a, b.addr, &LINK_ECHO, b"ping").await.unwrap(), [&b"ping"[..]]);
    // No stream of an earlier attempt is alive.
    assert!(a.pipes.all_dropped());
    until(|| b.pipes.wires().iter().filter(|wire| !wire.is_dropped(DIALER)).count() == 2).await;
    until(|| a.links.connections() == 2 && b.links.connections() == 2).await;
    b.links.close(a.addr);
    nothing_left(&a).await;
    nothing_left(&b).await;
}

#[tokio::test]
async fn a_peer_with_a_dialed_link_is_refused_as_a_dialer() {
    let (a, b) = linked().await;
    // The peer dials, by hand: it is sent no hello.
    let (_wire, dialed) = dial_by_hand(&a, 2, source_of(2), Role::Forward, [1; 16]).await;
    assert!(dialed.is_err());
    a.seen.wait(1, failed_for(|why| matches!(why, SetupFailure::PeerIsDialed))).await;
    assert_eq!(a.seen.len(), 2, "{}", a.seen.text());
    // The link that this node dialed stays up.
    assert!(a.links.is_up(b.addr) && b.links.is_up(a.addr));
    assert_eq!(ask(&a, b.addr, &LINK_ECHO, b"ping").await.unwrap(), [&b"ping"[..]]);
    assert_eq!(a.links.gauges(), Gauges { dialed: 1, ..with_one_link(a.links.at_rest()) });
}

/// The peer cuts its link at a moment around the one at which its next link comes up: that one
/// is up at the end, whether it took the place of the first or came after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_that_races_the_end_of_the_old_link() {
    const ROUNDS: u32 = 300;
    let b = node(2);
    for round in 0..ROUNDS {
        let ups = b.seen.count(is_up);
        let first = soon(link_by_hand(&b, 1, source_of(1), [1; 16])).await;
        b.seen.wait(ups + 1, is_up).await;

        // The cut comes while the second link is set up, or just after its last step.
        let (cut, early) = (first.forward.clone(), round % 2 == 0);
        let cuts = async move {
            for _ in 0..round * 7 % if early { 40 } else { 6 } {
                tokio::task::yield_now().await;
            }
            cut.cut();
        };
        let cuts = if early { Ok(tokio::spawn(cuts)) } else { Err(cuts) };
        let second = soon(link_by_hand(&b, 1, source_of(1), [2; 16])).await;
        match cuts {
            Ok(cuts) => soon(cuts).await.unwrap(),
            Err(cuts) => cuts.await,
        }
        b.seen.wait(ups + 2, is_up).await;
        assert_eq!(link_id_up(&b), Some([2; 16]), "round {round}");
        assert_eq!(answered(echoes(&second.requester, 1)).await, 1, "round {round}");

        drop((first, second));
        b.seen.wait(ups + 2, is_down).await;
        nothing_left(&b).await;
    }
    assert!(b.seen.alternates(), "{}", b.seen.text());
    assert_eq!(b.seen.count(is_up), 2 * ROUNDS as usize);
    // Both orders were met.
    let replaced = b.seen.count(is_replaced);
    assert!(replaced > 0 && replaced < ROUNDS as usize, "{replaced}");
}

#[tokio::test]
async fn close_during_a_replacement_ends_both() {
    let b = node(2);
    let first = soon(link_by_hand(&b, 1, source_of(1), [1; 16])).await;
    b.seen.wait(1, is_up).await;
    // A second link whose connections are paired, and on which HTTP/2 has not started.
    let (_forward, forward) = dial_by_hand(&b, 1, source_of(1), Role::Forward, [2; 16]).await;
    let (_reverse, reverse) = dial_by_hand(&b, 1, source_of(1), Role::Reverse, [2; 16]).await;
    let is_paired = |links: &PeerLinks<_, _>| links.setup.as_ref().is_some_and(|attempt| attempt.waiting.is_none());
    until(|| b.links.inner.state().peers.get(&addr_of(1)).is_some_and(is_paired)).await;

    b.links.close(addr_of(1));
    assert!(!b.links.is_up(addr_of(1)));
    nothing_left(&b).await;
    let attempt_closed = failed_for(|why| matches!(why, SetupFailure::Closed));
    assert_eq!((b.seen.count(closed_down), b.seen.count(attempt_closed), b.seen.len()), (1, 1, 3), "{}", b.seen.text());
    // Neither comes up afterwards.
    let config = Config::default();
    let started = soon(start_requester(forward.unwrap(), &config, &Budget::default(), Arc::default())).await;
    assert!(started.is_err() && !b.links.is_up(addr_of(1)));
    assert_eq!(first.requester.closed().await, EndReason::PeerClosed);
    drop(reverse);
}

/// The observer of the acceptor does not return from a call. The link of the call has ended, or
/// its place is taken: the next link of the peer is up and serves meanwhile, and its events are
/// told once the call returns.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_is_out_of_the_way_whatever_the_observer_does() {
    for parked_in in ["Down", "Up"] {
        let b = node(2);
        let (release, parked) = std::sync::mpsc::channel::<()>();
        let (parked, parks) = (Mutex::new(parked), AtomicBool::new(true));
        let is_parked = Arc::new(AtomicBool::new(false));
        let noted = is_parked.clone();
        let _ = b.seen.first.set(Box::new(move |event| {
            let told = if matches!(event, LinkEvent::Up { .. }) { "Up" } else { "Down" };
            if told == parked_in && parks.swap(false, Ordering::Relaxed) {
                noted.store(true, Ordering::Relaxed);
                let _ = parking(|| parked.lock().recv());
            }
        }));

        let first = soon(link_by_hand(&b, 1, source_of(1), [1; 16])).await;
        if parked_in == "Down" {
            b.seen.wait(1, is_up).await;
            first.forward.cut();
        }
        until(|| is_parked.load(Ordering::Relaxed)).await;

        // The next link is up and serves, in both directions.
        let second = soon(link_by_hand(&b, 1, source_of(1), [2; 16])).await;
        until(|| link_id_up(&b) == Some([2; 16])).await;
        assert_eq!(answered(echoes(&second.requester, 1)).await, 1, "{parked_in}");
        assert_eq!(ask(&b, addr_of(1), &LINK_ECHO, b"ping").await.unwrap(), [&b"ping"[..]]);
        // The call has not returned, and nothing was told after it.
        assert_eq!(b.seen.len(), usize::from(parked_in == "Down"), "{}", b.seen.text());
        // The first link serves nothing more, also while its connections are open.
        assert_eq!(answered(echoes(&first.requester, 1)).await, 0, "{parked_in}");
        assert_eq!(b.handler.calls.lock().len(), 1, "{parked_in}");
        // The second link keeps its two places until the first is done.
        assert_eq!(b.links.places(addr_of(1)), 2, "{parked_in}");
        assert!(b.links.connections() <= 4, "{parked_in}");

        release.send(()).unwrap();
        b.seen.wait(2, is_up).await;
        assert!(b.seen.count(is_down) == 1 && b.seen.alternates(), "{}", b.seen.text());
        assert_eq!(b.links.places(addr_of(1)), 0, "{parked_in}");
        assert_eq!(b.seen.count(is_replaced), usize::from(parked_in == "Up"), "{}", b.seen.text());
        drop((first, second));
        b.seen.wait(2, is_down).await;
        nothing_left(&b).await;
    }
}

/// An address whose `clone`, `==` or drop can be made to panic when a lock of the links is held.
#[derive(Debug)]
struct Touchy([u8; 32]);

/// What is done to an address.
const TOUCHES: [&str; 3] = ["clone", "==", "drop"];

/// What a thread keeps of the touches of the addresses of the node that lives on it.
#[derive(Default)]
struct Touches {
    /// Says whether a touch counts: in `touchy_run`, whether a lock of the links of the node is
    /// held.
    locked: Option<Box<dyn Fn() -> bool>>,
    /// How many touches of each kind were made that count.
    made: [usize; 3],
    /// The touch that panics: its kind, and which of its kind it is.
    panics: Option<(usize, usize)>,
    /// Set when that touch is made.
    panicked: Arc<AtomicBool>,
}

thread_local! {
    static TOUCHES_HERE: RefCell<Touches> = RefCell::default();
}

/// Counts a touch that is made with a lock held, and panics if it is the one that does.
fn touch(kind: usize) {
    let panics = TOUCHES_HERE.try_with(|touches| {
        let mut touches = touches.borrow_mut();
        if !touches.locked.as_ref().is_some_and(|locked| locked()) {
            return false;
        }
        touches.made[kind] += 1;
        let panics = touches.panics == Some((kind, touches.made[kind]));
        if panics {
            touches.panics = None;
            touches.panicked.store(true, Ordering::Relaxed);
        }
        panics
    });
    if panics == Ok(true) {
        std::panic::resume_unwind(Box::new("the address panics"));
    }
}

impl Clone for Touchy {
    fn clone(&self) -> Self {
        touch(0);
        Self(self.0)
    }
}

impl PartialEq for Touchy {
    fn eq(&self, other: &Self) -> bool {
        touch(1);
        self.0 == other.0
    }
}

impl Eq for Touchy {}

impl Drop for Touchy {
    fn drop(&mut self) {
        touch(2);
    }
}

/// An identity as `FakeIdentity`, with a `Touchy` address.
struct TouchyIdentity([u8; 32]);

impl Identity for TouchyIdentity {
    type Address = Touchy;

    const ADDRESS_BYTES: usize = 32;
    const SIGNATURE_BYTES: usize = 16;

    fn address(&self) -> Touchy {
        Touchy(self.0)
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        FakeIdentity(self.0).sign(message)
    }

    fn verify(address: &Touchy, message: &[u8], signature: &[u8]) -> bool {
        FakeIdentity::verify(&address.0, message, signature)
    }

    fn address_bytes(address: &Touchy) -> Vec<u8> {
        address.0.to_vec()
    }

    fn address_from_bytes(bytes: &[u8]) -> Option<Touchy> {
        bytes.try_into().ok().map(Touchy)
    }
}

/// Admits every IP and every peer.
struct Anyone;

impl<I: Identity> Admission<I> for Anyone {
    fn admit_ip(&self, _ip: IpAddr) -> bool {
        true
    }

    fn admit_peer(&self, _listener_addr: SocketAddr, _address: &I::Address) -> bool {
        true
    }
}

/// Answers with the body of the request.
struct Echo;

impl Handler<TouchyIdentity> for Echo {
    async fn handle(&self, _peer: &Peer<TouchyIdentity>, _route: &'static Route, body: Bytes, _place: Place) -> Reply {
        Reply::items(vec![body])
    }
}

/// Records the events of a node as text.
#[derive(Default)]
struct Told(Mutex<Vec<String>>);

impl Observer<TouchyIdentity> for Told {
    fn event(&self, event: LinkEvent<TouchyIdentity>) {
        self.0.lock().push(format!("{event:?}"));
    }
}

type TouchyLinks = Links<TouchyIdentity, Arc<Pipes>>;

/// What the peer `n` of a touchy node sets up connections with.
fn touchy_setup(n: u8) -> Setup<TouchyIdentity> {
    let identity = Arc::new(TouchyIdentity([n; 32]));
    Setup { identity, tls: TlsConfigs::generate().unwrap(), listener_port: addr_of(n).port(), deadline: WAIT }
}

/// The peer `n` accepts by hand the two connections of a link that the node dials.
async fn touchy_accepts(dialed: &mut mpsc::UnboundedReceiver<Wire>, n: u8) -> Option<(Server, Requester)> {
    let (setup, config) = (touchy_setup(n), Config::default());
    let forward = accept(&setup, dialed.recv().await?, ip_of(1), &Anyone).await.ok()?;
    let serve =
        tokio::spawn(
            async move { start_server(forward, ip_of(1), Arc::new(Echo), LINK_ROUTES, &Config::default()).await },
        );
    let reverse = accept(&setup, dialed.recv().await?, ip_of(1), &Anyone).await.ok()?;
    let requester = start_requester(reverse, &config, &Budget::default(), Arc::default()).await.ok()?;
    Some((serve.await.ok()?.ok()?, requester))
}

/// The peer `n` sets up one connection to the node by hand.
async fn touchy_dials(
    links: &TouchyLinks,
    n: u8,
    role: Role,
    link_id: [u8; 16],
) -> Option<Established<Wire, TouchyIdentity>> {
    let (dialer, acceptor, _) = wire();
    links.hand_over(acceptor, source_of(n));
    dial(&touchy_setup(n), dialer, role, link_id, &Touchy([1; 32])).await.ok()
}

/// The peer `n` dials a link to the node by hand.
async fn touchy_links(links: &TouchyLinks, n: u8, link_id: [u8; 16]) -> Option<(Requester, Server)> {
    let config = Config::default();
    let forward = touchy_dials(links, n, Role::Forward, link_id).await?;
    let reverse = touchy_dials(links, n, Role::Reverse, link_id).await?;
    let serve = start_server(reverse, ip_of(1), Arc::new(Echo), LINK_ROUTES, &config);
    try_both(start_requester(forward, &config, &Budget::default(), Arc::default()), serve).await.ok()
}

/// Waits for `step`, unless the touch that panics has been made: nothing is waited for after it.
async fn unless_panicked<T>(panicked: &AtomicBool, step: impl Future<Output = T>) -> Option<T> {
    let mut step = pin!(step);
    let mut gives_up = pin!(until(|| panicked.load(Ordering::Relaxed)));
    let done = poll_fn(|cx| match step.as_mut().poll(cx) {
        Poll::Ready(done) => Poll::Ready(Some(done)),
        Poll::Pending => gives_up.as_mut().poll(cx).map(|()| None),
    });
    soon(done).await
}

/// The life of a touchy node: it dials a peer, and again with other arguments; if `inbound`,
/// another peer dials it, replaces that link, leaves a lone connection and sets up a newer link;
/// the node closes both peers and shuts down. Returns what is left then, and the gauges at rest.
async fn touchy_life(
    links: TouchyLinks,
    pipes: Arc<Pipes>,
    inbound: bool,
    panicked: Arc<AtomicBool>,
    probed: Arc<AtomicBool>,
) -> [Gauges; 2] {
    let (wires, mut dialed) = mpsc::unbounded_channel();
    pipes.route(addr_of(2), Target::Hand(wires));
    let up = |key| links.inner.state().peers.get(&key).and_then(|links| links.up.as_ref()).map(|up| up.link_id);
    // A panic may reach the caller of `open` and of `close`.
    let calls = |call: &dyn Fn()| drop(catch_unwind(AssertUnwindSafe(call)));

    let mut accepted = Vec::new();
    for local_ip in [None, Some(ip_of(1))] {
        calls(&|| links.open(addr_of(2), Touchy([2; 32]), local_ip));
        accepted.push(unless_panicked(&panicked, touchy_accepts(&mut dialed, 2)).await);
        unless_panicked(&panicked, until(|| links.is_up(addr_of(2)))).await;
    }
    let (mut dialed_in, mut lone) = (Vec::new(), None);
    if inbound {
        for link_id in [[1; 16], [2; 16]] {
            dialed_in.push(unless_panicked(&panicked, touchy_links(&links, 3, link_id)).await);
            unless_panicked(&panicked, until(|| up(addr_of(3)) == Some(link_id))).await;
        }
        lone = unless_panicked(&panicked, touchy_dials(&links, 3, Role::Forward, [3; 16])).await;
        dialed_in.push(unless_panicked(&panicked, touchy_links(&links, 3, [4; 16])).await);
        unless_panicked(&panicked, until(|| up(addr_of(3)) == Some([4; 16]))).await;
    }

    // The gauges and the counts of a link are read while the links are up.
    calls(&|| {
        let _ = (links.gauges(), links.link_stats(addr_of(2)));
    });

    // After the panic, the calls of another thread come first.
    if panicked.load(Ordering::Relaxed) {
        until(|| probed.load(Ordering::Relaxed)).await;
    }
    calls(&|| links.close(addr_of(3)));
    calls(&|| links.close(addr_of(2)));
    soon(links.shutdown()).await;
    drop((accepted, dialed_in, lone));
    [links.gauges(), links.at_rest()]
}

/// Runs the life of a touchy node on a thread of its own, with what is `inbound` or without, in
/// which the touch `panics` (its kind, and which of its kind under a lock) panics. After the
/// panic another thread asks `is_up`, calls `close` and hands a connection over. Returns how many
/// touches of each kind were made under a lock, and whether the touch that panics was made.
/// Panics if a call does not return.
fn touchy_run(inbound: bool, panics: Option<(usize, usize)>) -> ([usize; 3], bool) {
    let hangs = |what: &str| -> ! {
        let (kind, nth) = panics.unwrap_or_default();
        panic!("{what}, after {} number {nth} under a lock panicked", TOUCHES[kind])
    };
    let (panicked, probed) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let (started, starts) = std::sync::mpsc::channel();
    let (ended, ends) = std::sync::mpsc::channel();
    let flags = (panicked.clone(), probed.clone());
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let (pipes, told) = (Arc::new(Pipes::default()), Arc::new(Told::default()));
        let links: TouchyLinks = Links::with_connector(
            Arc::new(TouchyIdentity([1; 32])),
            Arc::new(Anyone),
            Arc::new(Echo),
            LINK_ROUTES,
            told.clone(),
            Budget::default(),
            link_config(1, WAIT),
            pipes.clone(),
        )
        .unwrap();
        let inner = links.inner.clone();
        TOUCHES_HERE.with_borrow_mut(|touches| {
            let locked = move || inner.state.try_lock().is_none() || inner.tally.counts.try_lock().is_none();
            *touches =
                Touches { locked: Some(Box::new(locked)), panics, panicked: flags.0.clone(), ..Touches::default() };
        });
        let _ = started.send((links.clone(), runtime.handle().clone()));
        let left = runtime.block_on(touchy_life(links, pipes, inbound, flags.0, flags.1));
        let made = TOUCHES_HERE.with_borrow_mut(|touches| mem::take(touches).made);
        let told = told.0.lock().clone();
        let _ = ended.send((left, made, told));
    });
    let (links, runtime) = starts.recv_timeout(WAIT).unwrap();

    // The life ends, or the touch that panics is made.
    let began = Instant::now();
    let mut end = loop {
        match ends.recv_timeout(MS) {
            Ok(end) => break Some(end),
            Err(RecvTimeoutError::Timeout) if panicked.load(Ordering::Relaxed) => break None,
            Err(RecvTimeoutError::Timeout) if began.elapsed() < 4 * WAIT => {}
            Err(RecvTimeoutError::Timeout) => hangs("the life of the node does not end"),
            Err(RecvTimeoutError::Disconnected) => hangs("the thread of the node died"),
        }
    };
    if end.is_none() {
        let (done, probes) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let is_up = links.is_up(addr_of(9));
            links.close(addr_of(9));
            runtime.block_on(async { links.hand_over(wire().1, source_of(9)) });
            let _ = done.send(is_up);
        });
        match probes.recv_timeout(WAIT) {
            Ok(is_up) => assert!(!is_up),
            Err(RecvTimeoutError::Timeout) => hangs("a call of another thread does not return"),
            Err(RecvTimeoutError::Disconnected) => hangs("a call of another thread panicked"),
        }
        probed.store(true, Ordering::Relaxed);
        end = match ends.recv_timeout(4 * WAIT) {
            Ok(end) => Some(end),
            Err(RecvTimeoutError::Timeout) => hangs("the life of the node does not end"),
            Err(RecvTimeoutError::Disconnected) => hangs("the thread of the node died"),
        };
    }
    let ([left, at_rest], made, told) = end.unwrap();
    assert_eq!(left, at_rest, "{panics:?}: {told:?}");
    // The panic reached a caller, or was told once.
    let told_panics = told.iter().filter(|event| event.contains("Panicked")).count();
    assert!(told_panics <= 1, "{panics:?}: {told:?}");
    (made, panicked.load(Ordering::Relaxed))
}

#[test]
fn a_panic_of_the_address_under_the_lock_hangs_nothing() {
    // The touches that a life makes under a lock, when none panics.
    let (made, _) = touchy_run(true, None);
    assert!(made.iter().all(|made| *made > 0), "{made:?}");
    // Each of them panics in a life of its own.
    let points: Vec<_> = (0..3).flat_map(|kind| (1..=made[kind]).map(move |nth| (kind, nth))).collect();
    let panicked = std::thread::scope(|scope| {
        let runs: Vec<_> = points.iter().map(|point| scope.spawn(|| touchy_run(true, Some(*point)).1)).collect();
        let panicked = runs.into_iter().map(|run| run.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic)));
        panicked.filter(|panicked| *panicked).count()
    });
    assert!(panicked * 2 >= points.len(), "{panicked} of {}: {made:?}", points.len());
}

/// A touchy node that lives on this thread, with its pipes. The first drop of an address on the
/// thread after `armed` is set panics; what is returned last says whether that drop was made.
fn touchy_node(
    observer: Arc<dyn Observer<TouchyIdentity>>,
    armed: &Arc<AtomicBool>,
) -> (TouchyLinks, Arc<Pipes>, Arc<AtomicBool>) {
    let (pipes, panicked) = (Arc::new(Pipes::default()), Arc::new(AtomicBool::new(false)));
    let links = Links::with_connector(
        Arc::new(TouchyIdentity([1; 32])),
        Arc::new(Anyone),
        Arc::new(Echo),
        LINK_ROUTES,
        observer,
        Budget::default(),
        link_config(1, WAIT),
        pipes.clone(),
    )
    .unwrap();
    let is_armed = armed.clone();
    TOUCHES_HERE.with_borrow_mut(|touches| {
        let locked = move || is_armed.load(Ordering::Relaxed);
        let (locked, panics) = (Some(Box::new(locked) as Box<dyn Fn() -> bool>), Some((2, 1)));
        *touches = Touches { locked, panics, panicked: panicked.clone(), ..Touches::default() };
    });
    (links, pipes, panicked)
}

#[tokio::test]
async fn a_drop_that_panics_in_open_leaves_the_peer_dialed() {
    let armed = Arc::new(AtomicBool::new(false));
    let (links, pipes, panicked) = touchy_node(Arc::new(Told::default()), &armed);
    let (wires, mut dialed) = mpsc::unbounded_channel();
    pipes.route(addr_of(2), Target::Hand(wires));
    links.open(addr_of(2), Touchy([2; 32]), None);
    let _first = soon(dialed.recv()).await.unwrap();

    // An `open` with other arguments drops the address that the first one was given.
    armed.store(true, Ordering::Relaxed);
    let opened = catch_unwind(AssertUnwindSafe(|| links.open(addr_of(2), Touchy([2; 32]), Some(ip_of(1)))));
    assert!(opened.is_err() && panicked.load(Ordering::Relaxed));
    let dial = tokio::time::timeout(WAIT, dialed.recv()).await;
    assert!(matches!(dial, Ok(Some(_))), "nobody dials the peer after the `open` that panicked");
    assert_eq!(*pipes.asked.lock(), [(addr_of(2), None), (addr_of(2), Some(ip_of(1)))]);

    links.close(addr_of(2));
    soon(links.shutdown()).await;
    assert_eq!(links.gauges(), links.at_rest());
}

#[tokio::test]
async fn a_drop_that_panics_at_a_replacement_is_told_as_the_down_of_the_link() {
    /// Arms the panic when the second `Up` has been told.
    struct ArmsAtTheSecondUp(Told, Arc<AtomicBool>);

    impl Observer<TouchyIdentity> for ArmsAtTheSecondUp {
        fn event(&self, event: LinkEvent<TouchyIdentity>) {
            // The event is dropped in this call.
            self.0.event(event);
            let ups = self.0.0.lock().iter().filter(|event| event.starts_with("Up")).count();
            self.1.store(ups == 2, Ordering::Relaxed);
        }
    }

    let armed = Arc::new(AtomicBool::new(false));
    let observer = Arc::new(ArmsAtTheSecondUp(Told::default(), armed.clone()));
    let (links, _pipes, panicked) = touchy_node(observer.clone(), &armed);
    let told = || observer.0.0.lock().clone();

    // The peer links, and replaces that link: the next drop of an address in the task of the
    // second link, after its `Up`, is that of the link whose place it took.
    let first = soon(touchy_links(&links, 3, [1; 16])).await;
    until(|| told().len() == 1).await;
    let second = soon(touchy_links(&links, 3, [2; 16])).await;
    let ended = tokio::time::timeout(WAIT, async {
        while told().len() < 4 {
            tokio::time::sleep(MS).await;
        }
    });
    assert!(ended.await.is_ok() && panicked.load(Ordering::Relaxed), "{:?}", told());
    let told = told();
    let kinds: Vec<_> = told.iter().map(|event| event.split_whitespace().next().unwrap_or_default()).collect();
    assert_eq!(kinds, ["Up", "Down", "Up", "Down"], "{told:?}");
    assert!(told[1].contains("Replaced") && told[3].contains("Panicked"), "{told:?}");

    // Nothing of the link is left, before `close` and after it.
    assert!(!links.is_up(addr_of(3)));
    until(|| links.gauges() == links.at_rest()).await;
    links.close(addr_of(3));
    assert_eq!(links.gauges(), links.at_rest());
    soon(links.shutdown()).await;
    assert_eq!(links.gauges(), links.at_rest());
    drop((first, second));
}

#[test]
fn a_hand_over_outside_a_runtime_counts_nothing() {
    // The rate lets fewer connections of an IP through than are handed over here.
    let b = node_with(2, rated(2, 24, Duration::from_secs(600)));
    for _ in 0..30 {
        let (_dialer, acceptor, _state) = wire();
        let handed_over = catch_unwind(AssertUnwindSafe(|| b.links.hand_over(acceptor, source_of(1))));
        assert!(handed_over.is_err());
    }
    assert_eq!((b.links.gauges(), b.links.rated_ips(), b.seen.len()), (b.links.at_rest(), 0, 0));

    // They have counted for nothing: the next one is taken.
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let (_dialer, acceptor, _state) = wire();
        b.links.hand_over(acceptor, source_of(1));
        assert_eq!((b.links.setups(ip_of(1)), b.links.connections(), b.seen.len()), (1, 1, 0));
        soon(b.links.shutdown()).await;
    });
}

#[test]
fn a_dialer_only_compares_addresses_under_the_lock() {
    let (made, _) = touchy_run(false, None);
    assert!(made[0] == 0 && made[1] > 0 && made[2] == 0, "{made:?}");
}

/// Has the observer of `node` wait in its first `Down` call until it is released, and panic in
/// the `Up` call after it if `panics`. Returns whether it waits there, and what releases it when
/// it is dropped.
fn waiting_in_down(node: &Node, panics: bool) -> (Arc<AtomicBool>, std::sync::mpsc::Sender<()>) {
    let (release, released) = std::sync::mpsc::channel::<()>();
    let (released, downs, waits) = (Mutex::new(released), AtomicUsize::new(0), Arc::new(AtomicBool::new(false)));
    let waiting = waits.clone();
    let _ = node.seen.first.set(Box::new(move |event| {
        if is_down(event) && downs.fetch_add(1, Ordering::Relaxed) == 0 {
            waiting.store(true, Ordering::Relaxed);
            let _ = parking(|| released.lock().recv());
        } else if is_up(event) && panics && downs.load(Ordering::Relaxed) == 1 {
            std::panic::resume_unwind(Box::new("the observer panics"));
        }
    }));
    (waits, release)
}

/// `fake(1)` links to `node` by hand and replaces that link, with the observer of `node` as
/// `waiting_in_down` has it: the second link is up, and its task waits for the `Down` of the
/// first to be told. Returns the links, and what releases the observer.
async fn replaced_and_waiting(node: &Node, panics: bool) -> ([HandLink; 2], std::sync::mpsc::Sender<()>) {
    let (waits, release) = waiting_in_down(node, panics);
    let first = soon(link_by_hand(node, 1, source_of(1), [1; 16])).await;
    node.seen.wait(1, is_up).await;
    let second = soon(link_by_hand(node, 1, source_of(1), [2; 16])).await;
    until(|| waits.load(Ordering::Relaxed)).await;
    assert_eq!(link_id_up(node), Some([2; 16]));
    ([first, second], release)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_panic_in_the_task_of_a_link_ends_the_requests_on_it() {
    let b = node(2);
    let ([_first, second], release) = replaced_and_waiting(&b, true).await;
    // A request of the node is with the handler of the peer when the observer panics in `Up`.
    let asked = ask_in_vain(&b, addr_of(1));
    until(|| !second.handler.calls.lock().is_empty()).await;
    drop(release);
    let panicked = |event: &Event| matches!(event, LinkEvent::Down { why: LinkEnd::Panicked, .. });
    b.seen.wait(1, panicked).await;
    let outcome = soon(asked).await.unwrap();
    assert!(matches!(outcome, Err(RequestError::Link(_))), "{outcome:?}");
    // The peer still holds its ends.
    nothing_left(&b).await;
    assert!(second.forward.is_dropped(ACCEPTOR) && second.reverse.is_dropped(ACCEPTOR));
    // The `Up` in which the observer panicked is not among these.
    assert_eq!((b.seen.count(is_up), b.seen.count(is_down)), (1, 2), "{}", b.seen.text());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_is_handed_to_the_handler_once_shutdown_began() {
    let b = node(2);
    // The task of the second link ends nothing while it waits.
    let ([_first, second], release) = replaced_and_waiting(&b, false).await;
    let echo = || {
        let request = second.requester.request(&LINK_ECHO, Bytes::from_static(b"ping"));
        soon(async { request.await?.collect().await })
    };
    assert_eq!(echo().await.unwrap(), [&b"ping"[..]]);

    let links = b.links.clone();
    let shutdown = tokio::spawn(async move { links.shutdown().await });
    until(|| b.links.inner.state().serve.is_none()).await;
    let late = echo().await;
    assert!(late.is_err(), "{late:?}");
    assert!(!shutdown.is_finished() && !second.forward.is_dropped(ACCEPTOR));
    drop(release);
    soon(shutdown).await.unwrap();
    assert_eq!(b.links.gauges(), b.links.at_rest());
    assert_eq!(b.handler.calls.lock().len(), 1);
}

#[tokio::test]
async fn an_open_outside_a_runtime_opens_nothing() {
    let (a, b) = (node(1), node(2));
    join(&a, &b);
    let links = a.links.clone();
    let opened = std::thread::spawn(move || links.open(addr_of(2), [2; 32], None)).join();
    assert!(opened.is_err());
    assert_eq!(a.links.gauges(), a.links.at_rest());
    assert_eq!(a.pipes.dials(), 0);
    // The same `open` dials.
    a.links.open(b.addr, [2; 32], None);
    a.seen.wait(1, is_up).await;
    unlinked(&a, &b).await;
}

/// Admits every peer, and panics in `admit_ip` while it is armed.
#[derive(Default)]
struct PanicsAtTheIp(AtomicBool);

impl Admission<FakeIdentity> for PanicsAtTheIp {
    fn admit_ip(&self, _ip: IpAddr) -> bool {
        if self.0.load(Ordering::Relaxed) {
            std::panic::resume_unwind(Box::new("the admission panics"));
        }
        true
    }

    fn admit_peer(&self, _listener_addr: SocketAddr, _address: &[u8; 32]) -> bool {
        true
    }
}

#[tokio::test]
async fn a_panic_at_the_hand_over_does_not_reach_its_caller() {
    // Of the admission: it is told.
    let admission = Arc::new(PanicsAtTheIp::default());
    let b = node_admitting(2, link_config(2, WAIT), admission.clone());
    let told = noting(&b, |_| false);
    admission.0.store(true, Ordering::Relaxed);
    let (_dialer, wire) = silent(&b, source_of(1));
    assert!(wire.is_dropped(ACCEPTOR));
    assert_eq!(*told.lock(), ["SetupFailed Panicked"]);
    let panicked = |event: &Event| {
        let failed = matches!(event, LinkEvent::SetupFailed { listener_addr: None, dialed: false, .. });
        failed && failed_for(|why| matches!(why, SetupFailure::Panicked))(event)
    };
    assert_eq!(b.seen.count(panicked), 1, "{}", b.seen.text());
    assert_eq!(b.links.gauges(), b.links.at_rest());
    admission.0.store(false, Ordering::Relaxed);
    let hand = soon(link_by_hand(&b, 1, source_of(1), LINK)).await;
    b.seen.wait(1, is_up).await;
    drop(hand);
    nothing_left(&b).await;

    // Of the observer, when it is told of a connection that is turned away, and of one whose
    // socket cannot be prepared.
    let b = node_with(2, LinkConfig { max_setups_per_ip: 2, ..link_config(2, WAIT) });
    let told = noting(&b, |event| !matches!(event, LinkEvent::Up { .. } | LinkEvent::Down { .. }));
    let waiting: Vec<_> = (0..2).map(|_| silent(&b, source_of(1))).collect();
    let (_dialer, wire) = silent(&b, source_of(1));
    assert!(wire.is_dropped(ACCEPTOR));
    let (_dialer, acceptor, wire) = self::wire();
    b.links.take(acceptor, source_of(3), |_| Err(io::ErrorKind::InvalidInput.into()));
    assert!(wire.is_dropped(ACCEPTOR));
    assert_eq!(*told.lock(), ["TurnedAway TooManyFromIp", "SetupFailed Socket(InvalidInput)"]);
    assert_eq!((held(&waiting), b.links.setups(ip_of(1)), b.links.connections()), (2, 2, 2));
    drop(waiting);
    emptied(&b, 1).await;
    let _hand = soon(link_by_hand(&b, 1, source_of(1), LINK)).await;
    until(|| b.links.is_up(addr_of(1))).await;
}

#[tokio::test]
async fn an_accepted_socket_whose_options_cannot_be_set_is_dropped() {
    let b = node(2);
    let (_dialer, acceptor, wire) = wire();
    b.links.take(acceptor, source_of(1), |_| Err(io::ErrorKind::InvalidInput.into()));
    assert!(wire.is_dropped(ACCEPTOR));
    let socket = |event: &Event| {
        let failed =
            matches!(event, LinkEvent::SetupFailed { ip, listener_addr: None, dialed: false, .. } if *ip == ip_of(1));
        failed && failed_for(|why| matches!(why, SetupFailure::Socket(io::ErrorKind::InvalidInput)))(event)
    };
    assert_eq!((b.seen.count(socket), b.seen.len()), (1, 1), "{}", b.seen.text());
    assert_eq!(b.links.gauges(), b.links.at_rest());
}

#[tokio::test]
async fn the_rate_is_looked_at_before_the_caps() {
    // An IP at its rate and at its cap is told of its rate.
    let b = node_with(2, rated(2, 4, Duration::from_secs(600)));
    assert_eq!(b.links.inner.config.max_setups_per_ip, 4);
    let waiting: Vec<_> = (0..4).map(|_| silent(&b, source_of(1))).collect();
    assert_eq!((held(&waiting), b.seen.len()), (4, 0));
    let (_dialer, wire) = silent(&b, source_of(1));
    assert!(wire.is_dropped(ACCEPTOR));
    let told = (b.seen.count(turned_away_for(TurnedAway::TooManyAttempts)), b.seen.len());
    assert_eq!(told, (1, 1), "{}", b.seen.text());
}

/// `stats` without the frames received: what the serving end did with the requests.
fn sans_frames(stats: LinkStats) -> LinkStats {
    LinkStats { frames_received: FramesReceived::default(), ..stats }
}

/// What the serving end of the link of `node` to `peer` did with the requests, if the link is up.
fn requests_of(node: &Node, peer: SocketAddr) -> Option<LinkStats> {
    node.links.link_stats(peer).map(sans_frames)
}

/// The frames that the link of `node` to `peer` has received.
fn frames_of(node: &Node, peer: SocketAddr) -> FramesReceived {
    node.links.link_stats(peer).unwrap().frames_received
}

/// A node, `fake(2)`, with a link from `fake(1)` whose requesting end is bare frames, and a link
/// that `fake(3)` dialed.
struct Counting<W> {
    b: Node,
    c: Node,
    client: RawClient<W>,
    _server: Server,
}

async fn counting() -> Counting<impl AsyncWrite + Unpin> {
    let (b, c) = (node(2), node(3));
    let (client, server, ..) = raw_link(&b).await;
    join(&c, &b);
    c.links.open(b.addr, [2; 32], None);
    b.seen.wait(2, is_up).await;
    c.seen.wait(1, is_up).await;
    Counting { b, c, client, _server: server }
}

impl<W: AsyncWrite + Unpin> Counting<W> {
    /// What the link from `fake(1)` has counted of requests.
    fn stats(&self) -> LinkStats {
        requests_of(&self.b, addr_of(1)).unwrap()
    }

    /// Checks that the link from `fake(1)` comes to count exactly `expected`, that it counts no
    /// more while one more request is served, and that the other link counts nothing.
    async fn counted(&mut self, expected: LinkStats) {
        until_is(|| self.stats(), &expected).await;
        let id = self.client.post_with("/echo", b"x").await;
        self.client.answer_ok(id).await;
        assert_eq!(self.stats(), LinkStats { served: expected.served + 1, ..expected });
        assert_eq!(requests_of(&self.b, self.c.addr), Some(LinkStats::default()));
    }

    /// Checks that a fifth request to a bulk route is refused while the four producers of the
    /// handler work, and that one is served once they have ended. `counted` is what the link has
    /// counted so far.
    async fn a_bulk_request_is_refused_until_the_producers_end(&mut self, counted: LinkStats) {
        let fifth = self.client.post("/bulk", raw::END_STREAM).await;
        assert_eq!(self.client.answer(fifth).await.kind, raw::HEADERS);
        let refused = LinkStats { refused_serving_limit: 1, ..counted };
        self.counted(refused.clone()).await;
        // The listener counts the same, and the four places as in service.
        let of_listener = self.b.links.serving();
        assert_eq!(
            (of_listener.refused_for_place, of_listener.not_read, of_listener.in_service),
            (1, refused.not_read, 4)
        );

        self.b.handler.finish.send_replace(true);
        let sixth = self.client.post("/bulk", raw::END_STREAM).await;
        self.client.answer_ok(sixth).await;
        assert_eq!(self.stats(), LinkStats { served: refused.served + 2, ..refused });
    }
}

#[tokio::test]
async fn a_link_counts_the_requests_that_reach_its_handler() {
    let mut counting = counting().await;
    assert_eq!(counting.stats(), LinkStats::default());
    for _ in 0..3 {
        let id = counting.client.post_with("/echo", b"x").await;
        counting.client.answer_ok(id).await;
    }
    counting.counted(LinkStats { served: 3, ..LinkStats::default() }).await;

    // The other link counts its own.
    let Counting { b, c, .. } = &counting;
    assert_eq!(ask(c, b.addr, &LINK_ECHO, b"ping").await.unwrap(), [&b"ping"[..]]);
    assert_eq!(requests_of(b, c.addr), Some(LinkStats { served: 1, ..LinkStats::default() }));
    assert_eq!(counting.stats().served, 4);
    // The requesting end of a link counts no request.
    assert_eq!(requests_of(c, b.addr), Some(LinkStats::default()));
    assert_eq!(b.links.link_stats(addr_of(4)), None);
}

#[tokio::test]
async fn a_link_counts_the_requests_to_no_route() {
    let mut counting = counting().await;
    // No route has the path; a route has it, and the request is no POST.
    let unrouted = counting.client.post("/nowhere", raw::END_STREAM).await;
    // `:status: 404` is entry 13 of the HPACK static table.
    let answer = counting.client.answer(unrouted).await;
    assert_eq!((answer.kind, answer.payload[0]), (raw::HEADERS, 0x8d));
    // `:method: GET`, `:scheme: https`, and `:path` as a literal.
    let get = [&[0x82, 0x87, 0x04, 5][..], b"/echo"].concat();
    counting.client.skip_to(unrouted + 4);
    counting.client.send(&frame(raw::HEADERS, raw::END_STREAM | raw::END_HEADERS, unrouted + 2, &get)).await;
    let answer = counting.client.answer(unrouted + 2).await;
    assert_eq!((answer.kind, answer.payload[0]), (raw::HEADERS, 0x8d));
    counting.counted(LinkStats { refused_unknown_route: 2, ..LinkStats::default() }).await;
}

#[tokio::test]
async fn a_ready_request_after_the_first_is_refused_as_to_no_route() {
    const READY_AGAIN: u64 = 5;
    let mut counting = counting().await;
    // The ready request of the connection was answered when the link came up.
    for _ in 0..READY_AGAIN {
        let ready = counting.client.post(READY_PATH, raw::END_STREAM).await;
        // `:status: 404` is entry 13 of the HPACK static table.
        let answer = counting.client.answer(ready).await;
        assert_eq!((answer.kind, answer.payload[0]), (raw::HEADERS, 0x8d));
    }
    assert!(counting.b.handler.calls.lock().is_empty());
    counting.counted(LinkStats { refused_unknown_route: READY_AGAIN, ..LinkStats::default() }).await;
    assert_eq!(counting.b.handler.calls.lock().len(), 1);
    assert_eq!(counting.b.seen.count(is_down), 0, "{}", counting.b.seen.text());
}

#[tokio::test]
async fn a_link_counts_the_requests_that_are_too_large() {
    let mut counting = counting().await;
    for _ in 0..2 {
        let id = counting.client.post_with("/echo", &[7; 1001]).await;
        assert_eq!(counting.client.answer(id).await.kind, raw::HEADERS);
    }
    counting.counted(LinkStats { refused_too_large: 2, ..LinkStats::default() }).await;
    // Only the request of `counted` reached the handler.
    assert_eq!(counting.b.handler.calls.lock().len(), 1);
}

#[tokio::test]
async fn a_link_counts_the_requests_beyond_its_serving_limit() {
    let mut counting = counting().await;
    // The replies of four bulk requests stay in service: the peer lets 64 KiB of them through.
    for _ in 0..4 {
        let id = counting.client.post("/bulk", raw::END_STREAM).await;
        counting.client.answer_ok(id).await;
    }
    let fifth = counting.client.post("/bulk", raw::END_STREAM).await;
    let answer = counting.client.answer(fifth).await;
    assert_eq!(answer.kind, raw::HEADERS);
    counting.counted(LinkStats { served: 4, refused_serving_limit: 1, ..LinkStats::default() }).await;
}

/// A streamed reply to a bulk route keeps its place while its producer holds the sender, also
/// when the requester has reset it: a further request is refused until a producer has ended.
#[tokio::test]
async fn a_reply_that_was_reset_keeps_its_place_until_its_producer_ends() {
    let mut counting = counting().await;
    for _ in 0..4 {
        let id = counting.client.post("/bulk-work", raw::END_STREAM).await;
        counting.client.answer_ok(id).await;
        counting.client.send(&frame(raw::RST_STREAM, 0, id, &raw::CANCEL)).await;
    }
    let reset = || LinkStats { served: 4, replies_cut_by_reset: 4, not_read: 4, ..LinkStats::default() };
    until_is(|| counting.stats(), &reset()).await;

    // No reply is left on the connection, and each of the four producers works.
    counting.a_bulk_request_is_refused_until_the_producers_end(reset()).await;
}

/// A producer has the place of its request from `Reply::stream` on: also when the handler is
/// dropped before it has returned the reply.
#[tokio::test]
async fn a_producer_keeps_its_place_when_its_handler_ended_before_the_reply() {
    let mut counting = counting().await;
    let mut late = Vec::new();
    for _ in 0..4 {
        late.push(counting.client.post("/bulk-late", raw::END_STREAM).await);
    }
    let served = LinkStats { served: 4, ..LinkStats::default() };
    until_is(|| counting.stats(), &served).await;
    for id in late {
        counting.client.send(&frame(raw::RST_STREAM, 0, id, &raw::CANCEL)).await;
    }
    until(|| counting.b.handler.dropped.load(Ordering::Relaxed) == 4).await;
    // The four were given up before their replies.
    counting.a_bulk_request_is_refused_until_the_producers_end(LinkStats { not_read: 4, ..served }).await;
}

/// Whether a request to `LINK_BULK_WORK` on `link` reached the handler: `false` if it was refused
/// for want of a place. The reply is not read: its producer keeps the place until the handler of
/// the node is told to finish.
async fn is_in_service(link: &HandLink) -> bool {
    match soon(link.requester.request(&LINK_BULK_WORK, Bytes::new())).await.map(drop) {
        Ok(()) => true,
        Err(RequestError::Refused(Refusal::NoPlace)) => false,
        Err(error) => panic!("{error:?}"),
    }
}

/// How many of four requests at once on `link` reached the handler (see `is_in_service`).
async fn four_in_service(link: &HandLink) -> usize {
    let asked = tokio::join!(is_in_service(link), is_in_service(link), is_in_service(link), is_in_service(link));
    [asked.0, asked.1, asked.2, asked.3].into_iter().filter(|is_in_service| *is_in_service).count()
}

/// Ends the producers of `node` and waits until no request to a bulk route is in service.
async fn producers_end(node: &Node) {
    node.handler.finish.send_replace(true);
    until(|| node.links.serving().in_service == 0).await;
}

/// A peer has four places over all its links: those that the producers of an ended link hold are
/// not given again by its next link, also when its IP has room for them.
#[tokio::test]
async fn the_places_of_a_peer_do_not_grow_with_its_links() {
    let b = node(2);
    // Two peers of one IP, so that the IP may have eight requests in service.
    let from = source_of(1);
    let first = soon(link_by_hand(&b, 1, from, [1; 16])).await;
    let _other = soon(link_by_hand(&b, 3, from, [3; 16])).await;
    b.seen.wait(2, is_up).await;
    assert_eq!(four_in_service(&first).await, 4);

    // The link of the first peer ends with its four producers at work, and the peer links again.
    drop(first);
    b.seen.wait(1, is_down).await;
    until(|| b.links.connections() == 2).await;
    let again = soon(link_by_hand(&b, 1, from, [2; 16])).await;
    b.seen.wait(3, is_up).await;
    assert_eq!(four_in_service(&again).await, 0);
    assert_eq!(b.handler.calls.lock().len(), 4);
    assert_eq!(b.links.serving().in_service, 4);

    producers_end(&b).await;
    drop(again);
    soon(b.links.shutdown()).await;
    assert_eq!(b.links.gauges(), b.links.at_rest());
}

#[tokio::test]
async fn a_peer_gets_its_places_back_when_the_old_producers_end() {
    let b = node(2);
    let first = soon(link_by_hand(&b, 1, source_of(1), [1; 16])).await;
    assert_eq!(four_in_service(&first).await, 4);
    // The peer replaces its link: its four places are still taken.
    let second = soon(link_by_hand(&b, 1, source_of(1), [2; 16])).await;
    until(|| link_id_up(&b) == Some([2; 16])).await;
    assert_eq!(four_in_service(&second).await, 0);

    producers_end(&b).await;
    assert_eq!(four_in_service(&second).await, 4);
    assert_eq!(b.handler.calls.lock().len(), 8);
    // The producers end at once now.
    until(|| b.links.serving().in_service == 0).await;
    drop((first, second));
    soon(b.links.shutdown()).await;
    assert_eq!(b.links.gauges(), b.links.at_rest());
}

/// An IP has in service at most four requests for each of its links that are up: the places that
/// the producers of a peer without a link hold count against the other peers of its IP.
#[tokio::test]
async fn the_places_of_an_ip_do_not_grow_with_the_peers_that_left_it() {
    let b = node(2);
    let from = source_of(1);
    let left = soon(link_by_hand(&b, 1, from, [1; 16])).await;
    assert_eq!(four_in_service(&left).await, 4);
    drop(left);
    b.seen.wait(1, is_down).await;

    let other = soon(link_by_hand(&b, 3, from, [3; 16])).await;
    b.seen.wait(2, is_up).await;
    assert_eq!(four_in_service(&other).await, 0);
    let stats = b.links.link_stats(SocketAddr::new(from.ip(), addr_of(3).port())).unwrap();
    // A request that is refused does not count as not read: only the four of the peer that left.
    assert_eq!((stats.refused_serving_limit, stats.not_read, b.links.serving().not_read), (4, 0, 4));
    assert_eq!(b.handler.calls.lock().len(), 4);

    producers_end(&b).await;
    assert_eq!(four_in_service(&other).await, 4);
    until(|| b.links.serving().in_service == 0).await;
    drop(other);
    soon(b.links.shutdown()).await;
    assert_eq!(b.links.gauges(), b.links.at_rest());
}

#[tokio::test]
async fn two_peers_of_one_ip_have_four_places_each() {
    // No place of the listener is kept for first requests: two peers have all eight.
    let b = node_with(2, LinkConfig { bulk_kept_for_first: 0, ..link_config(2, WAIT) });
    let from = source_of(1);
    let one = soon(link_by_hand(&b, 1, from, [1; 16])).await;
    let other = soon(link_by_hand(&b, 3, from, [3; 16])).await;
    b.seen.wait(2, is_up).await;
    for link in [&one, &other] {
        assert_eq!(four_in_service(link).await, 4);
        assert!(!is_in_service(link).await);
    }
    assert_eq!((b.links.serving().in_service, b.handler.calls.lock().len()), (8, 8));

    producers_end(&b).await;
    drop((one, other));
    soon(b.links.shutdown()).await;
    assert_eq!(b.links.gauges(), b.links.at_rest());
}

/// A request to `LINK_BULK_LATE` on `link` that is given up once the handler of `node` has it.
/// Its producer has its place until the handler is told to finish.
async fn give_up_in_the_handler(node: &Node, link: &HandLink) {
    let calls = || node.handler.calls.lock().len();
    let (called, dropped) = (calls(), node.handler.dropped.load(Ordering::Relaxed));
    {
        let mut request = pin!(link.requester.request(&LINK_BULK_LATE, Bytes::new()));
        tokio::select! {
            biased;
            outcome = &mut request => panic!("{:?}", outcome.map(drop)),
            () = until(|| calls() > called) => {}
        }
    }
    until(|| node.handler.dropped.load(Ordering::Relaxed) > dropped).await;
}

/// A request to `LINK_BULK_WORK` on `link` whose reply has begun: its first item is read.
async fn reply_begun(link: &HandLink) -> Response {
    let mut reply = soon(link.requester.request(&LINK_BULK_WORK, Bytes::new())).await.unwrap();
    assert_eq!(soon(reply.next()).await.unwrap().map(|item| item.len()), Some(1000));
    reply
}

/// A node, `fake(2)`, at whose serving end a peer may have `max_unread` requests not read, and
/// its IP as many for each of its links, with its producers told to finish: the place of a request
/// that is given up in the handler is free at once.
fn counting_to(max_unread: u32) -> Node {
    let b = node_with(2, LinkConfig { max_unread, ..link_config(2, WAIT) });
    b.handler.finish.send_replace(true);
    b
}

/// Whether a request to `LINK_BULK_WORK` on `link` is refused with `RateLimited`: `false` if its
/// whole reply comes.
async fn is_rate_limited(link: &HandLink) -> bool {
    let reply = soon(link.requester.request(&LINK_BULK_WORK, Bytes::new())).await;
    match reply {
        Ok(reply) => soon(reply.collect()).await.map(|_| false).unwrap(),
        Err(RequestError::Refused(Refusal::RateLimited)) => true,
        Err(error) => panic!("{error:?}"),
    }
}

/// A request to a bulk route counts as not read when it is given up in the wait for a place, in
/// the handler, or after the first item of its reply.
#[tokio::test]
async fn a_request_given_up_before_its_reply_is_counted() {
    let b = node(2);
    let link = soon(link_by_hand(&b, 1, source_of(1), LINK)).await;
    let stats = || b.links.link_stats(addr_of(1)).unwrap();
    let counted = || (b.links.serving().not_read, stats().not_read);

    give_up_in_the_handler(&b, &link).await;
    assert_eq!(counted(), (1, 1), "in the handler");

    drop(reply_begun(&link).await);
    until_is(counted, &(2, 2)).await;

    // The four places are taken: a fifth request waits for one, and is given up in that wait.
    let _held = [reply_begun(&link).await, reply_begun(&link).await];
    assert_eq!(b.links.serving().in_service, 4);
    let headers = || stats().frames_received.serving.headers;
    let arrived = headers();
    {
        let mut request = pin!(link.requester.request(&LINK_BULK_WORK, Bytes::new()));
        let waits = async {
            until(|| headers() > arrived).await;
            tokio::time::sleep(50 * MS).await;
        };
        tokio::select! {
            biased;
            outcome = &mut request => panic!("{:?}", outcome.map(drop)),
            () = waits => {}
        }
    }
    until_is(counted, &(3, 3)).await;
    assert_eq!((stats().served, stats().refused_serving_limit), (4, 0));
}

/// At the limit a request is refused before it waits for a place: here no place is free.
#[tokio::test]
async fn a_peer_at_the_count_is_answered_429_and_the_handler_is_not_called() {
    let b = node_with(2, LinkConfig { max_unread: 4, ..link_config(2, WAIT) });
    let link = soon(link_by_hand(&b, 1, source_of(1), LINK)).await;
    for _ in 0..4 {
        drop(reply_begun(&link).await);
    }
    until(|| b.links.serving().not_read == 4).await;
    assert_eq!(b.links.serving().in_service, 4);

    assert!(is_rate_limited(&link).await);
    let stats = b.links.link_stats(addr_of(1)).unwrap();
    assert_eq!((stats.served, stats.refused_rate_limit, stats.refused_serving_limit, stats.not_read), (4, 1, 0, 4));
    let of_listener = b.links.serving();
    assert_eq!((of_listener.rate_limited, of_listener.not_read), (1, 4));
    assert_eq!(b.handler.calls.lock().len(), 4);
    // A request to a control route is served.
    let echo = soon(link.requester.request(&LINK_ECHO, Bytes::from_static(b"ping"))).await.unwrap();
    assert_eq!(soon(echo.collect()).await.unwrap(), [&b"ping"[..]]);
}

#[tokio::test]
async fn the_count_follows_the_peer_across_links() {
    let b = counting_to(4);
    let first = soon(link_by_hand(&b, 1, source_of(1), [1; 16])).await;
    for _ in 0..4 {
        give_up_in_the_handler(&b, &first).await;
    }
    // The peer replaces its link.
    let second = soon(link_by_hand(&b, 1, source_of(1), [2; 16])).await;
    until(|| link_id_up(&b) == Some([2; 16])).await;
    b.seen.wait(1, is_down).await;
    assert!(is_rate_limited(&second).await);
    assert_eq!(b.links.link_stats(addr_of(1)).unwrap().not_read, 0);
}

/// The count is of the IP: a peer that links from it finds the requests that another peer of the
/// IP, which has left, did not read.
#[tokio::test]
async fn a_new_peer_of_the_ip_starts_with_its_count() {
    let b = counting_to(4);
    let from = source_of(1);
    let left = soon(link_by_hand(&b, 1, from, [1; 16])).await;
    for _ in 0..4 {
        give_up_in_the_handler(&b, &left).await;
    }
    drop(left);
    b.seen.wait(1, is_down).await;
    until(|| b.links.connections() == 0).await;
    let gauges = b.links.gauges();
    assert_eq!((gauges.peers_with_places, gauges.unread_peers, gauges.unread_ips), (0, 1, 1));

    let other = soon(link_by_hand(&b, 3, from, [3; 16])).await;
    b.seen.wait(2, is_up).await;
    assert!(is_rate_limited(&other).await);
    // A peer of another IP is served.
    let elsewhere = soon(link_by_hand(&b, 4, source_of(4), [4; 16])).await;
    b.seen.wait(3, is_up).await;
    assert!(!is_rate_limited(&elsewhere).await);
}

/// A line says each request that is counted as not read while its peer has room for it: its peer,
/// what the serving end saw of it, and how many the windows of the peer and of its IP hold of how
/// many at most. A request that the window of the peer takes in place of an older one has no line.
#[tokio::test]
async fn a_line_says_each_request_that_the_window_of_its_peer_has_room_for() {
    // No other test has a link from `fake(6)`.
    let (peer, ip) = (addr_of(6), addr_of(6).ip());
    assert!(logged(peer).is_empty());
    let b = node_with(2, LinkConfig { max_unread: 2, ..link_config(2, WAIT) });
    let link = soon(link_by_hand(&b, 6, source_of(6), LINK)).await;
    // A request is in service before the peer is at its limit.
    let begun = reply_begun(&link).await;
    give_up_in_the_handler(&b, &link).await;
    drop(reply_begun(&link).await);
    until(|| b.links.serving().not_read == 2).await;
    drop(begun);
    until(|| b.links.serving().not_read == 3).await;

    let line = |why: &str, count: u32| {
        format!(
            "Counted a request of '{peer}' as not read ({why}): {count} of at most 2 of the peer, {count} of at most \
             2 of {ip}"
        )
    };
    assert_eq!(logged(peer), [line("dropped before its response", 1), line("its reply was dropped", 2)]);
    producers_end(&b).await;
}

/// The peers of a listener have `max_bulk_in_service` requests to bulk routes in service together.
/// One more is refused with `NoPlace` and counted apart from a request that found no place of its
/// peer, and it is served when a place is free.
#[tokio::test]
async fn the_links_give_the_peers_of_their_listener_its_places() {
    let config = LinkConfig { max_bulk_in_service: 5, bulk_kept_for_first: 0, ..link_config(2, WAIT) };
    let b = node_with(2, config);
    let one = soon(link_by_hand(&b, 1, source_of(1), [1; 16])).await;
    let other = soon(link_by_hand(&b, 3, source_of(3), [3; 16])).await;
    b.seen.wait(2, is_up).await;
    assert_eq!(four_in_service(&one).await, 4);
    assert!(is_in_service(&other).await);
    // The five places are taken: the other peer, which has one of its four, gets no second.
    assert!(!is_in_service(&other).await);
    let (stats, of_listener) = (b.links.link_stats(addr_of(3)).unwrap(), b.links.serving());
    assert_eq!((stats.served, stats.refused_serving_limit), (1, 1));
    assert_eq!((of_listener.refused_for_listener, of_listener.refused_for_place, of_listener.in_service), (1, 0, 5));
    assert_eq!(b.handler.calls.lock().len(), 5);
    assert_eq!(b.links.take_most_in_service(), MostInService { of_all: 5, of_a_peer: 4 });

    producers_end(&b).await;
    assert_eq!(four_in_service(&other).await, 4);
    // The producers end at once now.
    producers_end(&b).await;
    drop((one, other));
    soon(b.links.shutdown()).await;
    assert_eq!(b.links.gauges(), b.links.at_rest());
}

/// Four of the eight places of a listener are kept for first requests. Of two peers that ask for
/// four each, the first has four in service and the second two, and a third peer is served.
#[tokio::test]
async fn the_places_kept_for_first_requests_serve_a_third_peer() {
    let b = node(2);
    let one = soon(link_by_hand(&b, 1, source_of(1), [1; 16])).await;
    let other = soon(link_by_hand(&b, 3, source_of(3), [3; 16])).await;
    let third = soon(link_by_hand(&b, 4, source_of(4), [4; 16])).await;
    b.seen.wait(3, is_up).await;
    assert_eq!(four_in_service(&one).await, 4);
    assert_eq!(four_in_service(&other).await, 2);
    assert!(is_in_service(&third).await);
    let of_listener = b.links.serving();
    assert_eq!((of_listener.in_service, of_listener.refused_for_listener, of_listener.refused_for_place), (7, 2, 0));
    assert_eq!(b.handler.calls.lock().len(), 7);
    assert_eq!(b.links.take_most_in_service(), MostInService { of_all: 7, of_a_peer: 4 });

    producers_end(&b).await;
    drop((one, other, third));
    soon(b.links.shutdown()).await;
    assert_eq!(b.links.gauges(), b.links.at_rest());
}

/// The places of all peers are those of one listener: each of two listeners has its own.
#[tokio::test]
async fn two_listeners_have_their_places_each() {
    let config = |n: u8| LinkConfig { max_bulk_in_service: 4, bulk_kept_for_first: 0, ..link_config(n, WAIT) };
    let (b, c) = (node_with(2, config(2)), node_with(3, config(3)));
    let to_b = soon(link_by_hand(&b, 1, source_of(1), [1; 16])).await;
    let other_to_b = soon(link_by_hand(&b, 4, source_of(4), [2; 16])).await;
    let other_to_c = soon(link_by_hand(&c, 4, source_of(4), [3; 16])).await;
    b.seen.wait(2, is_up).await;
    c.seen.wait(1, is_up).await;
    // One peer has the four places of the first listener: the other peer gets none there, and
    // its four of the second listener.
    assert_eq!(four_in_service(&to_b).await, 4);
    assert!(!is_in_service(&other_to_b).await);
    assert_eq!(four_in_service(&other_to_c).await, 4);
    let (of_b, of_c) = (b.links.serving(), c.links.serving());
    assert_eq!((of_b.in_service, of_b.refused_for_listener), (4, 1));
    assert_eq!((of_c.in_service, of_c.refused_for_listener), (4, 0));

    producers_end(&b).await;
    producers_end(&c).await;
}

/// The most requests to bulk routes in service at once, of all peers and of one peer, since they
/// were last taken. Both start again at what is in service then.
#[tokio::test]
async fn the_most_in_service_starts_again_at_what_is_in_service() {
    let b = node(2);
    let most = |of_all, of_a_peer| MostInService { of_all, of_a_peer };
    assert_eq!(b.links.take_most_in_service(), most(0, 0));
    let one = soon(link_by_hand(&b, 1, source_of(1), [1; 16])).await;
    let other = soon(link_by_hand(&b, 3, source_of(3), [3; 16])).await;
    b.seen.wait(2, is_up).await;
    assert_eq!(four_in_service(&one).await, 4);
    assert!(is_in_service(&other).await);
    assert_eq!(b.links.take_most_in_service(), most(5, 4));
    // The five stay in service.
    assert_eq!(b.links.take_most_in_service(), most(5, 4));

    producers_end(&b).await;
    // Five were in service after the last time.
    assert_eq!(b.links.take_most_in_service(), most(5, 4));
    assert_eq!(b.links.take_most_in_service(), most(0, 0));
}

#[tokio::test]
async fn a_reply_read_to_its_end_is_not_counted() {
    let b = counting_to(64);
    let link = soon(link_by_hand(&b, 1, source_of(1), LINK)).await;
    for _ in 0..1_000 {
        assert!(!is_rate_limited(&link).await);
    }
    let of_listener = b.links.serving();
    assert_eq!((of_listener.served, of_listener.not_read, of_listener.rate_limited), (1_000, 0, 0));
    assert_eq!(b.links.gauges().unread_ips, 0);
}

#[tokio::test]
async fn the_count_frees_after_its_window() {
    let window = Duration::from_secs(1);
    let b = node_with(2, LinkConfig { max_unread: 2, unread_window: window, ..link_config(2, WAIT) });
    b.handler.finish.send_replace(true);
    let link = soon(link_by_hand(&b, 1, source_of(1), LINK)).await;
    for _ in 0..2 {
        give_up_in_the_handler(&b, &link).await;
    }
    assert!(is_rate_limited(&link).await);
    tokio::time::sleep(window).await;
    assert!(!is_rate_limited(&link).await);
    assert_eq!((b.links.serving().not_read, b.links.serving().rate_limited), (2, 1));
}

/// A request that waited for its place while its peer came to the limit of requests not read is
/// refused when the place comes. One less than the limit, and the four that are in service then,
/// are the most requests of a peer that reach the handler and are not read in a window.
#[tokio::test]
async fn a_request_that_waited_for_its_place_is_refused_at_the_limit() {
    let b = counting_to(4);
    let (mut client, _server, ..) = raw_link(&b).await;
    let calls = || b.handler.calls.lock().len();
    let stats = || b.links.link_stats(addr_of(1)).unwrap();
    // Three requests are given up, one after the other.
    for given_up in 0..3 {
        let id = client.post("/bulk-late", raw::END_STREAM).await;
        until(|| calls() > given_up).await;
        client.send(&frame(raw::RST_STREAM, 0, id, &raw::CANCEL)).await;
        until(|| stats().not_read > given_up as u64).await;
    }
    until(|| b.links.serving().in_service == 0).await;

    // Four more have the places of the peer, and five wait for one.
    let mut in_service = Vec::new();
    for _ in 0..4 {
        in_service.push(client.post("/bulk-late", raw::END_STREAM).await);
    }
    until(|| calls() == 7).await;
    let arrived = stats().frames_received.serving.headers;
    for _ in 0..5 {
        client.post("/bulk-late", raw::END_STREAM).await;
    }
    until(|| stats().frames_received.serving.headers == arrived + 5).await;
    tokio::time::sleep(50 * MS).await;
    assert_eq!((calls(), stats().refused_rate_limit), (7, 0));

    // The four are given up: the peer is at its limit when their places come free.
    for id in in_service {
        client.send(&frame(raw::RST_STREAM, 0, id, &raw::CANCEL)).await;
    }
    until_is(|| (stats().refused_rate_limit, stats().not_read, b.links.serving().in_service), &(5, 7, 0)).await;
    let stats = stats();
    assert_eq!((stats.served, stats.refused_serving_limit), (7, 0));
    assert_eq!((calls(), b.links.serving().rate_limited), (7, 5));
}

/// A peer at its limit of requests not read adds none that had no place to what its IP has:
/// another peer of the IP is served while it goes on. The peer itself is served again a window
/// after it has stopped.
#[tokio::test]
async fn a_peer_at_its_limit_leaves_the_other_peers_of_its_ip_served() {
    let window = Duration::from_millis(600);
    let b = node_with(2, LinkConfig { max_unread: 2, unread_window: window, ..link_config(2, WAIT) });
    b.handler.finish.send_replace(true);
    let (mut client, _server, ..) = raw_link(&b).await;
    let other = soon(link_by_hand(&b, 3, source_of(1), [3; 16])).await;
    b.seen.wait(2, is_up).await;
    let stats = || b.links.link_stats(addr_of(1)).unwrap();

    // For two windows and more, the peer gives up two requests whose bodies do not come, eight
    // times a window, and then asks for a reply. Its IP may have four requests not read.
    for round in 0..16 {
        let unread = [client.post("/bulk-work", 0).await, client.post("/bulk-work", 0).await];
        // The request after them has been answered, so the two are being served.
        let id = client.post_with("/echo", b"x").await;
        client.answer_ok(id).await;
        for id in unread {
            client.send(&frame(raw::RST_STREAM, 0, id, &raw::CANCEL)).await;
        }
        until(|| stats().not_read == 2 * (round + 1)).await;
        let id = client.post("/bulk-work", raw::END_STREAM).await;
        assert_eq!(client.answer(id).await.kind, raw::HEADERS);
        assert!(!is_rate_limited(&other).await, "round {round}");
        tokio::time::sleep(window / 8).await;
    }
    // The peer was refused while it went on, but for a request that came as one of its two left
    // the window.
    let asked = stats();
    assert!(asked.refused_rate_limit >= 12, "{asked:?}");
    assert_eq!(asked.served + asked.refused_rate_limit, 16 + 16);

    // A window after its last request that was counted, the peer is served.
    tokio::time::sleep(window).await;
    let id = client.post("/bulk-work", raw::END_STREAM).await;
    client.answer_ok(id).await;
    assert_eq!((stats().served, stats().refused_rate_limit), (asked.served + 1, asked.refused_rate_limit));
}

/// The count of a peer outlives its links: a peer at its limit that leaves and links again is
/// refused, while its IP has room and its other peers, which keep their links, are served.
#[tokio::test]
async fn the_count_of_a_peer_outlives_its_links() {
    let b = counting_to(2);
    let from = source_of(1);
    let left = soon(link_by_hand(&b, 1, from, [1; 16])).await;
    let others = [soon(link_by_hand(&b, 3, from, [3; 16])).await, soon(link_by_hand(&b, 4, from, [4; 16])).await];
    b.seen.wait(3, is_up).await;
    for _ in 0..2 {
        give_up_in_the_handler(&b, &left).await;
    }
    drop(left);
    b.seen.wait(1, is_down).await;
    until(|| b.links.connections() == 4 && b.links.serving().in_service == 0).await;
    let gauges = b.links.gauges();
    assert_eq!((gauges.peers_with_places, gauges.unread_peers, gauges.unread_ips), (2, 1, 1));

    // The IP has two of the six that it may have.
    let again = soon(link_by_hand(&b, 1, from, [2; 16])).await;
    b.seen.wait(4, is_up).await;
    assert!(is_rate_limited(&again).await);
    for other in &others {
        assert!(!is_rate_limited(other).await);
    }
}

/// The requests to bulk routes that are in service when their link ends count as not read, once
/// each, whichever end ended the link.
#[tokio::test]
async fn the_requests_in_flight_at_a_links_end_are_counted_once_each() {
    for end in ["closed by this node", "closed by the peer", "a wire cut"] {
        let b = node(2);
        let link = soon(link_by_hand(&b, 1, source_of(1), LINK)).await;
        // Two requests are with the handler, and the replies of two have begun.
        let in_handler: Vec<_> = (0..2)
            .map(|_| {
                let requester = link.requester.clone();
                tokio::spawn(async move { requester.request(&LINK_BULK_LATE, Bytes::new()).await.map(drop) })
            })
            .collect();
        let begun = [reply_begun(&link).await, reply_begun(&link).await];
        until(|| b.handler.calls.lock().len() == 4).await;
        assert_eq!((b.links.serving().in_service, b.links.serving().not_read), (4, 0), "{end}");

        match end {
            "closed by this node" => b.links.close(addr_of(1)),
            "closed by the peer" => {
                in_handler.iter().for_each(|request| request.abort());
                drop((begun, link));
            }
            _ => {
                link.forward.cut();
                link.reverse.cut();
            }
        }
        b.seen.wait(1, is_down).await;
        until_is(|| b.links.serving().not_read, &4).await;
        // The producers end, and nothing more is counted.
        producers_end(&b).await;
        nothing_left(&b).await;
        assert_eq!(b.links.serving().not_read, 4, "{end}");
    }
}

#[tokio::test]
async fn a_bulk_request_whose_body_does_not_come_is_counted() {
    let mut counting = counting().await;
    // The stream is reset while the body is read. The request after it has been answered, so
    // this one is being served.
    let reset = counting.client.post("/bulk-work", 0).await;
    let id = counting.client.post_with("/echo", b"x").await;
    counting.client.answer_ok(id).await;
    counting.client.send(&frame(raw::RST_STREAM, 0, reset, &raw::CANCEL)).await;
    counting.counted(LinkStats { served: 1, given_up_unread: 1, not_read: 1, ..LinkStats::default() }).await;
    assert_eq!(counting.b.links.serving().not_read, 1);
}

/// A request to a bulk route that is refused for want of a place does not count as not read: a
/// requester that is refused a hundred times is served when a place is free.
#[tokio::test]
async fn the_requests_refused_for_a_place_are_not_counted() {
    let mut counting = counting().await;
    // Four replies are left open: their producers work.
    for _ in 0..4 {
        let id = counting.client.post("/bulk-work", raw::END_STREAM).await;
        counting.client.answer_ok(id).await;
    }
    // The link has streams for 25 more requests at once. Each waits for a place and is refused.
    for _ in 0..4 {
        let mut refused = Vec::new();
        for _ in 0..25 {
            refused.push(counting.client.post("/bulk-work", raw::END_STREAM).await);
        }
        // The answers come in any order.
        for _ in 0..25 {
            let answer = counting.client.next_frame(|frame| refused.contains(&frame.stream_id)).await;
            assert_eq!((answer.kind, answer.flags & raw::END_STREAM), (raw::HEADERS, raw::END_STREAM));
        }
    }
    let refused = LinkStats { served: 4, refused_serving_limit: 100, ..LinkStats::default() };
    counting.counted(refused.clone()).await;
    let (of_listener, gauges) = (counting.b.links.serving(), counting.b.links.gauges());
    assert_eq!((of_listener.refused_for_place, of_listener.not_read, gauges.unread_ips), (100, 0, 0));

    counting.b.handler.finish.send_replace(true);
    until(|| counting.b.links.serving().in_service == 0).await;
    let id = counting.client.post("/bulk", raw::END_STREAM).await;
    counting.client.answer_ok(id).await;
    assert_eq!(counting.stats(), LinkStats { served: refused.served + 2, ..refused });
    assert_eq!(counting.b.links.serving().rate_limited, 0);
}

/// A request to a bulk route that the handler refuses does not count as not read, whatever the
/// refusal.
#[tokio::test]
async fn the_requests_that_the_handler_refuses_are_not_counted() {
    let b = node(2);
    let link = soon(link_by_hand(&b, 1, source_of(1), LINK)).await;
    for (n, refusal) in REFUSALS.iter().enumerate() {
        let refused = soon(link.requester.request(&LINK_BULK_REFUSE, Bytes::from(vec![n as u8]))).await;
        assert!(matches!(refused, Err(RequestError::Refused(_))), "{refusal:?}");
    }
    let stats = b.links.link_stats(addr_of(1)).unwrap();
    let one_of_each = Refusals {
        bad_request: 1,
        unknown_route: 1,
        too_large: 1,
        rate_limited: 1,
        cannot_serve: 1,
        no_place: 1,
        other: 1,
    };
    assert_eq!((stats.served, stats.handler_refused, stats.not_read), (7, one_of_each, 0));
    assert_eq!((b.links.serving().not_read, b.links.gauges().unread_ips), (0, 0));
}

/// A request to a bulk route whose body is above the limit of the route does not count as not
/// read.
#[tokio::test]
async fn a_request_to_a_bulk_route_that_is_too_large_is_not_counted() {
    let mut counting = counting().await;
    let id = counting.client.post_with("/bulk-work", &[7; 1001]).await;
    assert_eq!(counting.client.answer(id).await.kind, raw::HEADERS);
    counting.counted(LinkStats { refused_too_large: 1, ..LinkStats::default() }).await;
    assert_eq!((counting.b.links.serving().not_read, counting.b.links.gauges().unread_ips), (0, 0));
    assert!(counting.b.handler.calls.lock().iter().all(|(.., path)| *path == "/echo"));
}

#[tokio::test]
async fn a_reply_cut_at_an_item_too_large_is_not_counted() {
    let mut counting = counting().await;
    let id = counting.client.post("/bulk-big-item", raw::END_STREAM).await;
    // The reset may come before the answer's headers.
    counting.client.next_frame(|frame| frame.stream_id == id && frame.kind == raw::RST_STREAM).await;
    counting.counted(LinkStats { served: 1, replies_cut_item_too_large: 1, ..LinkStats::default() }).await;
    assert_eq!(counting.b.links.serving().not_read, 0);
}

#[tokio::test]
async fn a_link_counts_the_requests_whose_body_does_not_come() {
    let mut counting = counting().await;
    // Nothing of the body comes for the `progress` of the route.
    let stalled = counting.client.post("/flow", 0).await;
    assert_eq!(counting.client.answer(stalled).await.kind, raw::RST_STREAM);
    counting.counted(LinkStats { given_up_unread: 1, ..LinkStats::default() }).await;

    // The stream is reset while the body is read. The request before it has been answered, so
    // this one is being served.
    let reset = counting.client.post("/echo", 0).await;
    let id = counting.client.post_with("/echo", b"x").await;
    counting.client.answer_ok(id).await;
    counting.client.send(&frame(raw::RST_STREAM, 0, reset, &raw::CANCEL)).await;
    counting.counted(LinkStats { served: 2, given_up_unread: 2, ..LinkStats::default() }).await;
}

#[tokio::test]
async fn a_link_counts_the_replies_cut_for_no_progress() {
    let mut counting = counting().await;
    // The peer lets 64 KiB of the reply through and no more.
    let id = counting.client.post("/flow", raw::END_STREAM).await;
    counting.client.answer_ok(id).await;
    counting.counted(LinkStats { served: 1, replies_cut_no_progress: 1, ..LinkStats::default() }).await;
}

/// A reply to a request to a bulk route that is cut for want of progress counts as not read.
#[tokio::test]
async fn a_bulk_reply_cut_for_no_progress_is_counted() {
    let mut counting = counting().await;
    // The peer lets 64 KiB of the reply through and no more.
    let id = counting.client.post("/bulk-flow", raw::END_STREAM).await;
    counting.client.answer_ok(id).await;
    let cut = LinkStats { served: 1, replies_cut_no_progress: 1, not_read: 1, ..LinkStats::default() };
    counting.counted(cut).await;
    assert_eq!((counting.b.links.serving().not_read, counting.b.links.gauges().unread_peers), (1, 1));
    // The reply gave its place among those of all peers back at the cut: the peer has not reset
    // the stream.
    until(|| counting.b.links.serving().in_service == 0).await;
}

/// The last chunk of a reply is under `progress` as the others. Of a reply of three chunks to a
/// peer that lets 64 KiB through, HTTP/2 holds the second chunk and does not take the third. The
/// reply is cut: it counts as not read, and its place among those of all peers is free.
#[tokio::test]
async fn a_bulk_reply_whose_last_chunk_is_not_taken_is_cut() {
    let mut counting = counting().await;
    let id = counting.client.post("/bulk-tail", raw::END_STREAM).await;
    counting.client.answer_ok(id).await;
    assert_eq!(counting.b.links.serving().in_service, 1);
    let cut = LinkStats { served: 1, replies_cut_no_progress: 1, not_read: 1, ..LinkStats::default() };
    counting.counted(cut).await;
    until(|| counting.b.links.serving().in_service == 0).await;
}

/// The end of a reply is under `progress` as its chunks, also where the last bytes went out before
/// the reply was known to have ended: a reply that fills its last chunk to the byte, and one of a
/// sender that ends later. Of such a reply of two chunks to a peer that lets 64 KiB through,
/// HTTP/2 holds the second chunk and does not take the end. The reply is cut: it counts as not
/// read, and its place among those of all peers is free.
#[tokio::test]
async fn a_bulk_reply_whose_end_is_not_taken_is_cut() {
    for path in ["/bulk-two-chunks", "/bulk-ends-late"] {
        let mut counting = counting().await;
        let id = counting.client.post(path, raw::END_STREAM).await;
        counting.client.answer_ok(id).await;
        assert_eq!(counting.b.links.serving().in_service, 1, "{path}");
        let cut = LinkStats { served: 1, replies_cut_no_progress: 1, not_read: 1, ..LinkStats::default() };
        counting.counted(cut).await;
        until(|| counting.b.links.serving().in_service == 0).await;
    }
}

/// A requester that reads such replies gets each whole: neither is cut, and no place is out.
#[tokio::test]
async fn a_reply_whose_last_bytes_go_out_before_its_end_is_read_whole() {
    let (a, b) = linked().await;
    for (route, bytes) in
        [(&LINK_BULK_TWO_CHUNKS, TWO_CHUNKS_ITEM_BYTES), (&LINK_BULK_ENDS_LATE, BODY_CHUNK_BYTES + 1000)]
    {
        let items = ask(&a, b.addr, route, b"").await.unwrap();
        assert_eq!(items.iter().map(Bytes::len).collect::<Vec<_>>(), [bytes]);
    }
    until(|| b.links.serving().in_service == 0).await;
    // Longer than the `progress` of the routes: no clock of a reply runs on.
    tokio::time::sleep(2 * LINK_BULK_TWO_CHUNKS.progress).await;
    assert_eq!(requests_of(&b, a.addr).unwrap(), LinkStats { served: 2, ..LinkStats::default() });
}

#[tokio::test]
async fn a_link_counts_the_replies_cut_by_a_reset() {
    let mut counting = counting().await;
    for _ in 0..2 {
        let id = counting.client.post("/hold", raw::END_STREAM).await;
        counting.client.answer_ok(id).await;
        counting.client.send(&frame(raw::RST_STREAM, 0, id, &raw::CANCEL)).await;
    }
    counting.counted(LinkStats { served: 2, replies_cut_by_reset: 2, ..LinkStats::default() }).await;
}

#[tokio::test]
async fn a_link_counts_the_replies_cut_at_an_item_too_large() {
    let mut counting = counting().await;
    let id = counting.client.post("/big-item", raw::END_STREAM).await;
    // The reset may come before the answer's headers.
    counting.client.next_frame(|frame| frame.stream_id == id && frame.kind == raw::RST_STREAM).await;
    counting.counted(LinkStats { served: 1, replies_cut_item_too_large: 1, ..LinkStats::default() }).await;
}

#[tokio::test]
async fn a_link_counts_the_refusals_of_its_handler() {
    let mut counting = counting().await;
    // One more of each kind than of the kind before it.
    for (kind, refusal) in REFUSALS.iter().enumerate() {
        for _ in 0..=kind {
            let id = counting.client.post_with("/refuse", &[kind as u8]).await;
            let answer = counting.client.answer(id).await;
            assert_eq!(answer.kind, raw::HEADERS, "{refusal:?}");
        }
    }
    let handler_refused = Refusals {
        bad_request: 1,
        unknown_route: 2,
        too_large: 3,
        rate_limited: 4,
        cannot_serve: 5,
        no_place: 6,
        other: 7,
    };
    counting.counted(LinkStats { served: 28, handler_refused, ..LinkStats::default() }).await;
}

#[tokio::test]
async fn an_honest_requester_moves_no_count_that_names_the_peer() {
    let (a, b) = linked().await;
    let stats = || b.links.link_stats(a.addr).unwrap();

    // A request that its caller cancels, and a reply that its caller gives up.
    let cancelled = ask_in_vain(&a, b.addr);
    until(|| b.handler.calls.lock().len() == 1).await;
    cancelled.abort();
    drop(soon(a.links.request(b.addr, &LINK_HOLD, Bytes::new())).await.unwrap());
    // A request that is cut by its own deadline.
    let hasty = soon(a.links.request(b.addr, &LINK_HASTY, Bytes::new())).await.map(drop);
    assert!(matches!(hasty, Err(RequestError::Deadline)), "{hasty:?}");
    // A request that is served slowly.
    assert_eq!(ask(&a, b.addr, &LINK_SLOW, b"").await.unwrap().len(), 3);
    // A reply that is cut because its reader was too slow for the route.
    let unread = soon(a.links.request(b.addr, &LINK_FLOW, Bytes::new())).await.unwrap();
    until(|| stats().replies_cut_no_progress == 1).await;
    drop(unread);

    // The serving end has seen each of them end.
    until(|| b.handler.dropped.load(Ordering::Relaxed) == 2 && stats().replies_cut_by_reset >= 1).await;
    let stats = stats();
    assert_eq!((stats.served, stats.refused_unknown_route, stats.refused_too_large), (5, 0, 0), "{stats:?}");
    assert_eq!(requests_of(&a, b.addr), Some(LinkStats::default()));
}

/// The counts of requests that the `Down` of a link to `peer` carried, for each such `Down` of
/// `node`.
fn down_stats(node: &Node, peer: SocketAddr) -> Vec<LinkStats> {
    downs(node, peer).into_iter().map(sans_frames).collect()
}

/// The counts that the `Down` of a link to `peer` carried, for each such `Down` of `node`.
fn downs(node: &Node, peer: SocketAddr) -> Vec<LinkStats> {
    node.seen.collect(|event| match event {
        LinkEvent::Down { peer: of, stats, .. } if of.listener_addr == peer => Some(LinkStats::clone(stats)),
        _ => None,
    })
}

#[tokio::test]
async fn the_down_of_a_link_carries_its_counts() {
    let some = |served| LinkStats { served, ..LinkStats::default() };

    // A link that is closed.
    let (a, b) = linked().await;
    for _ in 0..2 {
        ask(&a, b.addr, &LINK_ECHO, b"x").await.unwrap();
    }
    // A reply is in flight when the link is closed: its end is not counted as a cut.
    let in_flight = soon(a.links.request(b.addr, &LINK_HOLD, Bytes::new())).await.unwrap();
    assert_eq!(requests_of(&b, a.addr), Some(some(3)));
    b.links.close(a.addr);
    b.seen.wait(1, is_down).await;
    assert_eq!((down_stats(&b, a.addr), requests_of(&b, a.addr)), (vec![some(3)], None));
    drop(in_flight);
    // Its other end counted no request.
    a.seen.wait(1, is_down).await;
    assert_eq!(down_stats(&a, b.addr), [some(0)]);

    // A link whose connection ends.
    let (a, b) = linked().await;
    ask(&a, b.addr, &LINK_ECHO, b"x").await.unwrap();
    a.pipes.wires()[0].cut();
    b.seen.wait(1, is_down).await;
    assert_eq!(down_stats(&b, a.addr), [some(1)]);

    // A link whose place another link takes: each has its own counts.
    let (a, b) = linked().await;
    for _ in 0..3 {
        ask(&a, b.addr, &LINK_ECHO, b"x").await.unwrap();
    }
    let in_flight = soon(a.links.request(b.addr, &LINK_HOLD, Bytes::new())).await.unwrap();
    let second = soon(link_by_hand(&b, 1, source_of(1), [1; 16])).await;
    b.seen.wait(1, is_replaced).await;
    assert_eq!((down_stats(&b, a.addr), requests_of(&b, a.addr)), (vec![some(4)], Some(some(0))));
    drop(in_flight);
    assert_eq!(answered(echoes(&second.requester, 1)).await, 1);
    assert_eq!(requests_of(&b, a.addr), Some(some(1)));
    soon(b.links.shutdown()).await;
    assert_eq!(down_stats(&b, a.addr), [some(4), some(1)]);
}

#[tokio::test]
async fn the_down_of_a_link_whose_peer_ended_a_connection_carries_its_counts() {
    let closed_by_peer = |role: Option<Role>| {
        move |event: &Event| {
            matches!(event, LinkEvent::Down { why: LinkEnd::Connection { role: ended, reason }, .. }
                if *reason == EndReason::PeerClosed && role.is_none_or(|role| role == *ended))
        }
    };

    // The peer drops the connection that it sends its requests on, or the one that it serves on.
    for dropped in [Role::Forward, Role::Reverse] {
        let b = node(2);
        let (mut client, server, ..) = raw_link(&b).await;
        for _ in 0..3 {
            let id = client.post_with("/echo", b"x").await;
            client.answer_ok(id).await;
        }
        let unrouted = client.post("/nowhere", raw::END_STREAM).await;
        assert_eq!(client.answer(unrouted).await.kind, raw::HEADERS);
        let large = client.post_with("/echo", &[7; 1001]).await;
        assert_eq!(client.answer(large).await.kind, raw::HEADERS);
        let (mut client, mut server) = (Some(client), Some(server));
        match dropped {
            Role::Forward => drop(client.take()),
            Role::Reverse => drop(server.take()),
        }
        b.seen.wait(1, is_down).await;
        assert_eq!(b.seen.count(closed_by_peer(Some(dropped))), 1, "{}", b.seen.text());
        // Every request that was answered before is in the counts, and so is its HEADERS frame,
        // after that of the ready request.
        let finished = LinkStats { served: 3, refused_unknown_route: 1, refused_too_large: 1, ..LinkStats::default() };
        assert_eq!(down_stats(&b, addr_of(1)), [finished]);
        assert_eq!(downs(&b, addr_of(1))[0].frames_received.serving.headers, 6);
    }

    // A peer that closes the link ends both connections.
    let (a, b) = linked().await;
    for _ in 0..3 {
        ask(&a, b.addr, &LINK_ECHO, b"x").await.unwrap();
    }
    a.links.close(b.addr);
    b.seen.wait(1, is_down).await;
    assert_eq!(b.seen.count(closed_by_peer(None)), 1, "{}", b.seen.text());
    assert_eq!(down_stats(&b, a.addr), [LinkStats { served: 3, ..LinkStats::default() }]);
    assert_eq!(downs(&b, a.addr)[0].frames_received.serving.headers, 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_down_of_a_link_whose_task_panicked_carries_its_counts() {
    let (a, b) = (node(1), node(2));
    join(&a, &b);
    // The observer of the acceptor waits in the `Up` of the link until the link has served a
    // request, and then panics.
    let inner = Arc::downgrade(&b.links.inner);
    let _notes = noting(&b, move |event| {
        let LinkEvent::Up { peer, .. } = event else { return false };
        let inner = inner.upgrade().unwrap();
        let served = || {
            let state = inner.state();
            let up = state.peers.get(&peer.listener_addr).and_then(|links| links.up.as_ref());
            up.map_or(0, |up| up.counts.stats().served)
        };
        parking(|| {
            let started = Instant::now();
            while served() == 0 && started.elapsed() < WAIT {
                std::thread::sleep(MS);
            }
        });
        true
    });
    a.links.open(b.addr, [2; 32], None);
    a.seen.wait(1, is_up).await;
    let _ = ask(&a, b.addr, &LINK_ECHO, b"x").await;
    b.seen.wait(1, |event| matches!(event, LinkEvent::Down { why: LinkEnd::Panicked, .. })).await;
    assert_eq!(down_stats(&b, a.addr), [LinkStats { served: 1, ..LinkStats::default() }]);
    // The ready request and the one that was served.
    assert_eq!(downs(&b, a.addr)[0].frames_received.serving.headers, 2);
    unlinked(&a, &b).await;
}

/// The counts of `stats` that move while a link ends beside its callers.
fn moving(stats: &LinkStats) -> [(&'static str, u64); 8] {
    let LinkStats { served, given_up_unread, replies_cut_by_reset, frames_received: frames, .. } = stats;
    [
        ("served", *served),
        ("given_up_unread", *given_up_unread),
        ("replies_cut_by_reset", *replies_cut_by_reset),
        ("serving.headers", frames.serving.headers),
        ("serving.data", frames.serving.data),
        ("serving.rst_stream", frames.serving.rst_stream),
        ("requesting.headers", frames.requesting.headers),
        ("requesting.window_update", frames.requesting.window_update),
    ]
}

/// Stops the thread that reads `link_stats` when it is dropped.
struct Sampler {
    stop: Arc<AtomicBool>,
    /// Set when the thread has read the counts of the link.
    read: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<Option<LinkStats>>>,
}

impl Sampler {
    /// Reads `link_stats` of the link to `peer` flat out.
    fn start(links: &TestLinks, peer: SocketAddr) -> Self {
        let (links, stop, read) = (links.clone(), Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
        let (stopped, has_read) = (stop.clone(), read.clone());
        let thread = std::thread::spawn(move || {
            let mut last = None;
            while !stopped.load(Ordering::Relaxed) {
                last = links.link_stats(peer).or(last);
                has_read.store(last.is_some(), Ordering::Relaxed);
            }
            last
        });
        Self { stop, read, thread: Some(thread) }
    }

    /// Waits until the thread has read the counts of the link.
    async fn first_read(&self, case: &str) {
        let read = tokio::time::timeout(WAIT, async {
            while !self.read.load(Ordering::Relaxed) {
                tokio::time::sleep(MS).await;
            }
        });
        assert!(read.await.is_ok(), "{case}: the sampler has not read the link");
    }

    /// The last counts that it read.
    fn stop(mut self) -> Option<LinkStats> {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.take().unwrap().join().unwrap()
    }
}

impl Drop for Sampler {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_down_of_a_link_that_ends_beside_callers_tells_what_the_handler_did() {
    const ROUNDS: usize = 12;
    type Ending = fn(&Node, &Node);
    let endings: [(&str, Ending); 4] = [
        ("closed by this node", |_, b| b.links.close(addr_of(1))),
        ("closed by the peer", |a, _| a.links.close(addr_of(2))),
        ("a wire cut", |a, _| a.pipes.wires()[0].cut()),
        ("shutdown", |_, b| {
            let links = b.links.clone();
            tokio::spawn(async move { links.shutdown().await });
        }),
    ];
    for (ending, end) in endings {
        for round in 0..ROUNDS {
            let case = format!("{ending}, round {round}");
            let (a, b) = linked().await;
            let sampler = Sampler::start(&b.links, a.addr);
            // Two replies stay in service, and six callers ask for echoes until the link ends.
            let mut held = Vec::new();
            for _ in 0..2 {
                held.push(soon(a.links.request(b.addr, &LINK_HOLD, Bytes::new())).await.expect(&case));
            }
            let callers: Vec<_> = (0..6)
                .map(|_| {
                    let (links, to) = (a.links.clone(), b.addr);
                    tokio::spawn(async move {
                        while let Ok(reply) = links.request(to, &LINK_ECHO, Bytes::from_static(b"x")).await {
                            if reply.collect().await.is_err() {
                                return;
                            }
                        }
                    })
                })
                .collect();
            let calls = || b.handler.calls.lock().len();
            until(|| calls() >= 3 + round % 5).await;
            sampler.first_read(&case).await;

            end(&a, &b);
            soon(b.seen.wait(1, is_down)).await;
            let [down] = downs(&b, a.addr).try_into().expect(&case);
            let sampled = sampler.stop();
            a.links.close(b.addr);
            for caller in callers {
                soon(caller).await.expect(&case);
            }
            drop(held);
            // Every call that the handler got is in `served`, and no more. A call that `served`
            // counted may still be on its way to the handler.
            let reached = tokio::time::timeout(WAIT, async {
                while (calls() as u64) < down.served {
                    tokio::time::sleep(MS).await;
                }
            });
            assert!(reached.await.is_ok(), "{case}: {} calls of the handler for {down:?}", calls());
            assert_eq!(calls() as u64, down.served, "{case}: {down:?}");
            // `link_stats` told no count that the `Down` lacks.
            let sampled = sampled.expect(&case);
            for ((name, told), (_, read)) in moving(&down).into_iter().zip(moving(&sampled)) {
                assert!(read <= told, "{case}: `{name}` was {read} in `link_stats` and {told} in the `Down`");
            }
        }
    }
}

#[tokio::test]
async fn a_link_counts_the_frames_that_each_end_receives() {
    const REQUESTS: u64 = 5;
    let (a, b) = linked().await;
    for _ in 0..REQUESTS {
        assert_eq!(ask(&a, b.addr, &LINK_ECHO, b"ping").await.unwrap(), [&b"ping"[..]]);
    }
    assert_eq!(ask(&a, b.addr, &LINK_BULK, b"").await.unwrap()[0].len(), BULK_ITEM_BYTES);
    let (of_a, of_b) = (frames_of(&a, b.addr), frames_of(&b, a.addr));
    let text = format!("{of_a:?} {of_b:?}");

    // One HEADERS frame for each request and one for each reply: the ready exchange of each
    // connection, the control requests and the bulk request.
    assert_eq!((of_b.serving.headers, of_a.requesting.headers), (REQUESTS + 2, REQUESTS + 2), "{text}");
    assert_eq!((of_a.serving.headers, of_b.requesting.headers), (1, 1), "{text}");
    // The bodies of the requests, and nothing on the connection that carried only the ready
    // exchange.
    assert_eq!(of_b.serving.data_bytes, 4 * REQUESTS, "{text}");
    assert!((REQUESTS..=2 * REQUESTS + 1).contains(&of_b.serving.data), "{text}");
    assert_eq!((of_a.serving.data_bytes, of_b.requesting.data_bytes), (0, 0), "{text}");
    // The replies: their items, with a few bytes more for each, in frames of at most 16 KiB.
    let items = BULK_ITEM_BYTES as u64 + 4 * REQUESTS;
    assert!((items..=items + 64 * (REQUESTS + 1)).contains(&of_a.requesting.data_bytes), "{text}");
    let full_frames = BULK_ITEM_BYTES as u64 / 16_384;
    assert!((full_frames + REQUESTS..=4 * full_frames).contains(&of_a.requesting.data), "{text}");
    // A stream window of 1 MiB lets a reply of 16 MiB through in no fewer than 15 updates.
    assert!((15..=2 * of_a.requesting.data).contains(&of_b.serving.window_update), "{text}");
    let others = [&of_a.serving, &of_a.requesting, &of_b.serving, &of_b.requesting].map(|end| end.other);
    assert_eq!(others, [0; 4], "{text}");
}

/// A link that `Links::close` ends, closed once by each end: the end that did not close has
/// received no frame of another type, so no GOAWAY came with the close. The end that closed is
/// not asked: it takes its counts before it closes its connections, and reads nothing after.
#[tokio::test]
async fn a_link_that_is_closed_has_received_no_frame_of_another_type() {
    for closed_by_the_dialer in [true, false] {
        let (a, b) = linked().await;
        assert_eq!(ask(&a, b.addr, &LINK_ECHO, b"ping").await.unwrap(), [&b"ping"[..]]);
        let (closing, other) = if closed_by_the_dialer { (&a, &b) } else { (&b, &a) };
        closing.links.close(other.addr);
        other.seen.wait(1, is_down).await;
        closing.seen.wait(1, is_down).await;
        // `link_stats` tells nothing of a link that is down: its `Down` carries the counts.
        assert_eq!(other.links.link_stats(closing.addr), None);
        // The counts are taken once one of the two connections has ended, whichever it is.
        let frames = downs(other, closing.addr)[0].frames_received.clone();
        let others = (frames.serving.other, frames.requesting.other);
        assert_eq!(others, (0, 0), "closed by the dialer: {closed_by_the_dialer}, {frames:?}");
    }
}

/// What an end has received that read the two SETTINGS frames of the start, `headers` HEADERS
/// frames, `PINGS` PING frames and nothing else.
fn pinged(headers: u64) -> Frames {
    Frames { settings: 2, headers, ping: PINGS, ..Frames::default() }
}

const PINGS: u64 = 1000;

fn pings() -> Vec<u8> {
    frame(raw::PING, 0, 0, &[7; 8]).repeat(PINGS as usize)
}

#[tokio::test]
async fn the_frames_of_a_peer_are_counted_on_the_end_that_reads_them() {
    // A peer that sends bare frames to the serving end of its link, beside another link.
    let mut counting = counting().await;
    counting.client.send(&pings()).await;
    // The request after the PINGs is answered: the serving end has read them.
    let id = counting.client.post_with("/echo", b"x").await;
    counting.client.answer_ok(id).await;
    let Counting { b, c, .. } = &counting;
    // What the peer sent: the ready request before, and the request with its body after.
    let sent = Frames { data: 1, data_bytes: 1, ..pinged(2) };
    let of_peer = frames_of(b, addr_of(1));
    assert_eq!(of_peer.serving, sent);
    assert!(of_peer.requesting.ping < PINGS, "{of_peer:?}");
    let of_other = frames_of(b, c.addr);
    assert!(of_other.serving.ping < PINGS && of_other.requesting.ping < PINGS, "{of_other:?}");

    // The `Down` of the link carries them.
    b.links.close(addr_of(1));
    b.seen.wait(1, is_down).await;
    assert_eq!(downs(b, addr_of(1)).into_iter().map(|stats| stats.frames_received.serving).collect::<Vec<_>>(), [sent]);

    // A peer that sends bare frames to the requesting end of its link. The node sends no PING
    // that the peer would answer.
    let connection = Config { keep_alive_interval: Config::MAX_DURATION, ..Config::default() };
    let (a, mut dialed) = dialer_to_hand_with(LinkConfig { connection, ..link_config(1, WAIT) });
    a.links.open(addr_of(2), [2; 32], None);
    let (server, _requester) = accept_link_by_hand(&mut dialed).await;
    a.seen.wait(1, is_up).await;
    server.send(pings());
    // The answer to a request comes after the PINGs.
    assert!(ask(&a, addr_of(2), &LINK_ECHO, b"").await.unwrap().is_empty());
    // What the peer sent: the answers to the ready request and to the request.
    let of_peer = frames_of(&a, addr_of(2));
    assert_eq!(of_peer.requesting, pinged(2));
    assert!(of_peer.serving.ping < PINGS, "{of_peer:?}");
    a.links.close(addr_of(2));
    a.seen.wait(1, is_down).await;
    assert_eq!(downs(&a, addr_of(2))[0].frames_received.requesting, pinged(2));
}

#[tokio::test]
async fn the_gauges_tell_what_the_links_hold() {
    let (a, b) = linked().await;
    let (rest_a, rest_b) = (a.links.at_rest(), b.links.at_rest());
    assert_eq!((rest_a.budget_bytes, rest_a.budget_bytes_in_use), (Budget::DEFAULT_BYTES, 0));
    // A link: its peer, its task, and its two connections with their streams.
    let one_link = with_one_link(rest_b.clone());
    let dialing = Gauges { dialed: 1, rated_ips: rest_a.rated_ips, ..one_link.clone() };
    assert_eq!(a.links.gauges(), dialing);
    assert_eq!(b.links.gauges(), one_link);

    // An inbound connection before its hello: its IP, its task and its stream.
    // The rate of attempts counts the IP.
    let (_dialer, wire) = silent(&b, source_of(3));
    let one_link = Gauges { rated_ips: one_link.rated_ips + 1, ..one_link };
    let in_setup = Gauges { ips_in_setup: 1, tasks: 2, connections: 3, live: 5, ..one_link.clone() };
    until(|| b.links.gauges() == in_setup).await;
    wire.cut();
    until(|| b.links.gauges() == one_link).await;

    // What is charged to the budget of a node is in use.
    let charge = soon(a.links.budget().share().charge(64 * 1024)).await;
    assert_eq!(a.links.gauges(), Gauges { budget_bytes_in_use: 64 * 1024, ..dialing.clone() });
    assert_eq!(b.links.gauges(), one_link);
    drop(charge);
    assert_eq!(a.links.gauges(), dialing);
    unlinked(&a, &b).await;
    assert_eq!((a.links.gauges(), b.links.gauges()), (rest_a, Gauges { rated_ips: 2, ..rest_b }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_gauges_are_at_rest_after_each_ending() {
    // A link that is closed.
    let (a, b) = linked().await;
    a.links.close(b.addr);
    b.seen.wait(1, is_down).await;
    nothing_left(&a).await;
    nothing_left(&b).await;

    // Links that are shut down: the other end dials on until it is closed.
    let (a, b) = linked().await;
    soon(b.links.shutdown()).await;
    a.seen.wait(1, is_down).await;
    nothing_left(&b).await;
    assert_eq!(a.links.gauges().dialed, 1);
    a.links.close(b.addr);
    nothing_left(&a).await;

    // A hand-over that is refused.
    let (_dialer, wire) = silent(&b, source_of(1));
    b.seen.wait(1, turned_away_for(TurnedAway::ShutDown)).await;
    assert!(wire.is_dropped(ACCEPTOR));
    nothing_left(&b).await;

    // A setup that fails.
    let b = hasty();
    let (_dialer, _wire) = silent(&b, source_of(1));
    until(|| b.links.gauges().ips_in_setup == 1).await;
    b.seen.wait(1, timed_out).await;
    nothing_left(&b).await;

    // A link whose place another link takes.
    let (a, b) = linked().await;
    let second = soon(link_by_hand(&b, 1, source_of(1), [1; 16])).await;
    b.seen.wait(1, is_replaced).await;
    until(|| b.links.gauges() == with_one_link(b.links.at_rest())).await;
    b.links.close(a.addr);
    b.seen.wait(2, is_down).await;
    drop(second);
    nothing_left(&b).await;
    a.links.close(b.addr);
    nothing_left(&a).await;

    // A request that the end of its link cuts.
    let (a, b) = linked().await;
    let in_flight = ask_in_vain(&a, b.addr);
    until(|| b.handler.calls.lock().len() == 1).await;
    a.links.close(b.addr);
    let cut = soon(in_flight).await.unwrap();
    assert!(matches!(cut, Err(RequestError::Link(_))), "{cut:?}");
    nothing_left(&a).await;
    nothing_left(&b).await;

    // A link whose task panics.
    let (a, b) = (node(1), node(2));
    join(&a, &b);
    let _notes = noting(&b, is_up);
    a.links.open(b.addr, [2; 32], None);
    b.seen.wait(1, |event| matches!(event, LinkEvent::Down { why: LinkEnd::Panicked, .. })).await;
    nothing_left(&b).await;
    a.links.close(b.addr);
    nothing_left(&a).await;
}

#[test]
fn a_setup_failure_has_a_label_of_a_closed_set() {
    let kind = io::ErrorKind::ConnectionRefused;
    let labelled = [
        (SetupFailure::Connect(kind), "connect"),
        (SetupFailure::Socket(kind), "socket"),
        (SetupFailure::Setup(SetupError::Io(kind.into())), "setup_io"),
        (SetupFailure::Setup(SetupError::Tls("anything".into())), "setup_tls"),
        (SetupFailure::Setup(SetupError::Alpn), "setup_alpn"),
        (SetupFailure::Setup(SetupError::HelloTooLarge(usize::MAX)), "setup_hello_too_large"),
        (SetupFailure::Setup(SetupError::HelloMalformed("anything")), "setup_hello_malformed"),
        (SetupFailure::Setup(SetupError::HelloVersion(u16::MAX)), "setup_hello_version"),
        (SetupFailure::Setup(SetupError::BadSignature), "setup_bad_signature"),
        (SetupFailure::Setup(SetupError::RoleMismatch), "setup_role_mismatch"),
        (SetupFailure::Setup(SetupError::LinkIdMismatch), "setup_link_id_mismatch"),
        (SetupFailure::Setup(SetupError::UnexpectedAddress), "setup_unexpected_address"),
        (SetupFailure::Setup(SetupError::NotAdmitted), "setup_not_admitted"),
        (SetupFailure::Start(StartError::WrongRole), "start_wrong_role"),
        (SetupFailure::Start(StartError::Failed("anything".into())), "start_failed"),
        (SetupFailure::Start(StartError::Invalid("anything".into())), "start_invalid"),
        (SetupFailure::Timeout, "timeout"),
        (SetupFailure::Unpaired, "unpaired"),
        (SetupFailure::Conflict, "conflict"),
        (SetupFailure::PeerIsDialed, "peer_is_dialed"),
        (SetupFailure::TooManyFromPeer, "too_many_from_peer"),
        (SetupFailure::Closed, "closed"),
        (SetupFailure::Random, "random"),
        (SetupFailure::Panicked, "panicked"),
    ];
    for (failure, label) in &labelled {
        assert_eq!(failure.label(), *label, "{failure:?}");
    }
    let labels: std::collections::HashSet<_> = labelled.iter().map(|(_, label)| label).collect();
    assert_eq!(labels.len(), labelled.len());
    // A timeout of the setup or of the start of HTTP/2 is the timeout of the link.
    for failure in [SetupFailure::Setup(SetupError::Timeout), SetupFailure::Start(StartError::Timeout)] {
        assert_eq!(failure.label(), "timeout", "{failure:?}");
    }
}

#[test]
fn the_end_of_a_link_has_a_label_of_a_closed_set() {
    let kind = io::ErrorKind::ConnectionReset;
    let connection = |reason| LinkEnd::Connection { role: Role::Forward, reason };
    let labelled = [
        (LinkEnd::Closed, "closed"),
        (LinkEnd::Replaced, "replaced"),
        (LinkEnd::Panicked, "panicked"),
        (connection(EndReason::Local), "local"),
        (connection(EndReason::PeerClosed), "peer_closed"),
        (connection(EndReason::KeepAliveTimeout), "keep_alive_timeout"),
        (connection(EndReason::WriteStall), "write_stall"),
        (connection(EndReason::LimitReached("too_many_resets".into())), "limit_too_many_resets"),
        (connection(EndReason::LimitReached("anything".into())), "limit_other"),
        (connection(EndReason::PeerProtocolError("anything".into())), "peer_protocol_error"),
        (connection(EndReason::Transport(kind)), "transport"),
    ];
    for (end, label) in &labelled {
        assert_eq!(end.label(), *label, "{end:?}");
    }
    // The role does not change the label.
    let reverse = LinkEnd::Connection { role: Role::Reverse, reason: EndReason::Local };
    assert_eq!(reverse.label(), "local");
}

/// Tests the IPv4-mapped form of loopback where it is the first form of the IP to come: it has
/// the numbers of loopback that are set.
#[tokio::test]
async fn the_mapped_form_of_loopback_has_the_numbers_of_loopback_when_it_comes_first() {
    // Six of ten connections are held in setup.
    let b = node_with(2, LinkConfig { max_setups_per_loopback_ip: Some(6), ..link_config(2, WAIT) });
    let from_mapped: Vec<_> = (0..10).map(|port| silent(&b, mapped_loopback(5000 + port))).collect();
    assert_eq!((held(&from_mapped), b.links.setups(Ipv4Addr::LOCALHOST.into())), (6, 6));
    soon(b.links.shutdown()).await;

    // Five of ten attempts are taken in a window.
    let config = LinkConfig {
        max_setups_per_loopback_ip: Some(64),
        max_attempts_per_loopback_ip: Some(5),
        ..rated(3, 2, Duration::from_secs(60))
    };
    let b = node_with(3, config);
    let _from_mapped: Vec<_> = (0..10).map(|port| hand_to(&b, mapped_loopback(5000 + port))).collect();
    assert_eq!(b.seen.count(turned_away_for(TurnedAway::TooManyAttempts)), 5);
    soon(b.links.shutdown()).await;
}
