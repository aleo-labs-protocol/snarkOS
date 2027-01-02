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

//! When bytes of a block last moved over the link of each peer of a listener.

use super::fetch::ITEM_WAIT;

use snarkos_utilities::locks::parking_lot::Mutex;

use std::{
    collections::HashMap,
    net::SocketAddr,
    time::{Duration, Instant},
};

/// For how long after bytes of a block moved over the link of a peer the peer counts as one that
/// this node syncs with (see `ListenerLinks::is_syncing_with`): three of `ITEM_WAIT`. From a
/// peer, bytes are noted when block sync takes a block or a step of one arrives: the longest gap
/// of a fetch that goes on is a reply's headers, two waits (its status, its first block), and a
/// decode and an insert. To a peer, they are noted as HTTP/2 takes them, at most the flow-control
/// window of the stream and one chunk ahead of the peer's read.
pub const SYNCING_WINDOW: Duration = Duration::from_secs(3 * ITEM_WAIT.as_secs());

/// For how long after a peer connected a node with links does not disconnect from it to make room
/// (see [`is_within_new_peer_grace`]): twice `ITEM_WAIT`, from the end of the handshake that
/// connected the peer. In that time the first bytes of a block move over the link of a peer that
/// syncs, by the limit of each step: the link, the headers of the reply, the first read, one wait
/// for a step.
pub const NEW_PEER_GRACE: Duration = Duration::from_secs(2 * ITEM_WAIT.as_secs());

/// Whether a connection that was made at `connected_at` is younger than [`NEW_PEER_GRACE`] at `now`.
pub fn is_within_new_peer_grace(connected_at: Instant, now: Instant) -> bool {
    now.saturating_duration_since(connected_at) < NEW_PEER_GRACE
}

/// When bytes of a block last moved over the link of one peer.
#[derive(Default)]
struct Moved {
    /// From the peer (see `FetchHooks::moved`).
    fetched: Option<Instant>,
    /// To the peer (see `MovedHook`).
    served: Option<Instant>,
}

impl Moved {
    /// See [`BlocksMoved::is_syncing`].
    fn is_syncing(&self, is_block_synced: bool, now: Instant) -> bool {
        let within = |at: Option<Instant>| at.is_some_and(|at| now.saturating_duration_since(at) < SYNCING_WINDOW);
        within(self.served) || (!is_block_synced && within(self.fetched))
    }
}

/// When bytes of a block last moved over the links of a listener, by the listener address of the
/// peer with its IP in canonical form: a pool can hold an IPv4 peer at a mapped address.
///
/// A peer is forgotten when it disconnects, and when a new peer is noted a window after its own
/// last bytes.
#[derive(Default)]
pub(crate) struct BlocksMoved(Mutex<HashMap<SocketAddr, Moved>>);

impl BlocksMoved {
    /// Notes that bytes of a block came over the link of `peer_ip` (see `FetchHooks::moved`).
    pub(crate) fn fetched_from(&self, peer_ip: SocketAddr, now: Instant) {
        self.note(peer_ip, now, |moved| moved.fetched = Some(now));
    }

    /// Notes that bytes of a block went over the link of `peer_ip` (see `MovedHook`).
    pub(crate) fn served_to(&self, peer_ip: SocketAddr, now: Instant) {
        self.note(peer_ip, now, |moved| moved.served = Some(now));
    }

    fn note(&self, peer_ip: SocketAddr, now: Instant, set: impl FnOnce(&mut Moved)) {
        let (key, mut peers) = (canonical(peer_ip), self.0.lock());
        if let Some(moved) = peers.get_mut(&key) {
            return set(moved);
        }
        peers.retain(|_, moved| moved.is_syncing(false, now));
        set(peers.entry(key).or_default());
    }

    /// Forgets `peer_ip`.
    pub(crate) fn forget(&self, peer_ip: SocketAddr) {
        self.0.lock().remove(&canonical(peer_ip));
    }

    /// The answer of `ListenerLinks::is_syncing_with` at `now`.
    pub(crate) fn is_syncing(&self, peer_ip: SocketAddr, is_block_synced: bool, now: Instant) -> bool {
        self.0.lock().get(&canonical(peer_ip)).is_some_and(|moved| moved.is_syncing(is_block_synced, now))
    }
}

/// `addr` with its IP in canonical form.
fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::links::route::BLOCKS;

    use std::net::{Ipv4Addr, Ipv6Addr};

    const NOT_SYNCED: bool = false;
    const SYNCED: bool = true;

    fn peer(port: u16) -> SocketAddr {
        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port)
    }

    /// Just under one window, and one window.
    fn before_and_at_the_window(since: Instant) -> (Instant, Instant) {
        (since + SYNCING_WINDOW - Duration::from_millis(1), since + SYNCING_WINDOW)
    }

    #[test]
    fn a_peer_that_bytes_of_a_block_came_from_is_synced_with_for_one_window() {
        let (moved, start) = (BlocksMoved::default(), Instant::now());
        assert!(!moved.is_syncing(peer(1), NOT_SYNCED, start));

        moved.fetched_from(peer(1), start);
        let (before, at) = before_and_at_the_window(start);
        assert!(moved.is_syncing(peer(1), NOT_SYNCED, start) && moved.is_syncing(peer(1), NOT_SYNCED, before));
        assert!(!moved.is_syncing(peer(1), NOT_SYNCED, at));
        // The block of one peer says nothing of another.
        assert!(!moved.is_syncing(peer(2), NOT_SYNCED, start));

        // The window starts again with each block.
        moved.fetched_from(peer(1), before);
        assert!(moved.is_syncing(peer(1), NOT_SYNCED, at));
        assert!(!moved.is_syncing(peer(1), NOT_SYNCED, before_and_at_the_window(before).1));
    }

    /// A connection is new from the moment it was made until 120 seconds after.
    #[test]
    fn a_connection_is_new_until_the_grace_after_it_was_made() {
        let connected_at = Instant::now();
        let grace = Duration::from_secs(120);
        assert!(is_within_new_peer_grace(connected_at, connected_at));
        assert!(is_within_new_peer_grace(connected_at, connected_at + grace - Duration::from_millis(1)));
        assert!(!is_within_new_peer_grace(connected_at, connected_at + grace));
        assert!(!is_within_new_peer_grace(connected_at, connected_at + 2 * grace));
    }

    #[test]
    fn a_synced_node_syncs_from_no_peer() {
        let (moved, start) = (BlocksMoved::default(), Instant::now());
        moved.fetched_from(peer(1), start);
        assert!(moved.is_syncing(peer(1), NOT_SYNCED, start));
        assert!(!moved.is_syncing(peer(1), SYNCED, start));
    }

    #[test]
    fn a_peer_that_bytes_of_a_block_went_to_is_synced_with_for_one_window() {
        let (moved, start) = (BlocksMoved::default(), Instant::now());
        moved.served_to(peer(1), start);
        let (before, at) = before_and_at_the_window(start);
        // Whether or not this node is synced.
        for is_block_synced in [NOT_SYNCED, SYNCED] {
            assert!(moved.is_syncing(peer(1), is_block_synced, start));
            assert!(moved.is_syncing(peer(1), is_block_synced, before));
            assert!(!moved.is_syncing(peer(1), is_block_synced, at));
            assert!(!moved.is_syncing(peer(2), is_block_synced, start));
        }
    }

    /// A peer whose fetch goes on has bytes of a block noted, from the last block of one reply to
    /// the first of the next, as far apart as the headers of the reply, a wait for its status, a
    /// wait for its first block, and the decode and the insert of that block. It stays synced
    /// with meanwhile, and for one window after the last. The window is the same for bytes that
    /// went to a peer.
    #[test]
    fn a_peer_stays_synced_with_from_the_last_block_of_a_reply_to_the_first_of_the_next() {
        // Half a wait for the decode and the insert.
        let apart = BLOCKS.progress + ITEM_WAIT * 2 + ITEM_WAIT / 2;
        for is_fetching in [true, false] {
            let (moved, start) = (BlocksMoved::default(), Instant::now());
            let note = |at| if is_fetching { moved.fetched_from(peer(1), at) } else { moved.served_to(peer(1), at) };
            let mut last = start;
            for wait in 0..10 {
                last = start + apart * wait;
                // Until the bytes of this time are noted, those before them count.
                assert_eq!(moved.is_syncing(peer(1), NOT_SYNCED, last - Duration::from_millis(1)), wait > 0);
                note(last);
                assert!(moved.is_syncing(peer(1), NOT_SYNCED, last));
            }
            let (before, at) = before_and_at_the_window(last);
            assert!(moved.is_syncing(peer(1), NOT_SYNCED, before) && !moved.is_syncing(peer(1), NOT_SYNCED, at));
        }
    }

    #[test]
    fn a_peer_is_forgotten_at_its_disconnect_and_a_window_after_its_last_block() {
        let (moved, start) = (BlocksMoved::default(), Instant::now());
        moved.fetched_from(peer(1), start);
        moved.served_to(peer(1), start);
        moved.forget(peer(1));
        assert!(!moved.is_syncing(peer(1), NOT_SYNCED, start));
        assert!(moved.0.lock().is_empty());

        // A new peer is noted: one whose last block moved a window ago is forgotten, one whose
        // last block is newer stays.
        moved.served_to(peer(1), start);
        moved.fetched_from(peer(2), start + Duration::from_secs(1));
        moved.fetched_from(peer(3), start + SYNCING_WINDOW);
        let mut peers: Vec<_> = moved.0.lock().keys().copied().collect();
        peers.sort();
        assert_eq!(peers, [peer(2), peer(3)]);
    }

    #[test]
    fn a_peer_goes_by_its_canonical_address() {
        let (moved, start) = (BlocksMoved::default(), Instant::now());
        let mapped = SocketAddr::new(Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(), 1);
        assert_ne!(mapped, peer(1));
        moved.served_to(peer(1), start);
        assert!(moved.is_syncing(mapped, SYNCED, start));
        moved.forget(mapped);
        assert!(!moved.is_syncing(peer(1), SYNCED, start));

        moved.fetched_from(mapped, start);
        assert!(moved.is_syncing(peer(1), NOT_SYNCED, start));
        // An IPv6 peer goes by its own address.
        let v6 = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 1);
        assert!(!moved.is_syncing(v6, NOT_SYNCED, start));
    }
}
