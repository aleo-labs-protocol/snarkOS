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

#![forbid(unsafe_code)]

#[macro_use]
extern crate async_trait;

use std::{
    collections::{HashMap, HashSet},
    io,
    net::SocketAddr,
    time::{Duration, Instant},
};
use tokio::sync::oneshot;

/// Abstract communication service.
///
/// Implemented by `Gateway` and `Client`.
#[async_trait]
pub trait CommunicationService: Send + Sync {
    /// The message type used by this communication service.
    type Message: Clone;

    /// Generates the service-specific message for a block request.
    fn prepare_block_request(start: u32, end: u32) -> Self::Message;

    /// Returns how many block requests a peer accepts from this node within the returned interval,
    /// or `None` if this node does not limit the block requests it sends.
    fn block_request_limit(&self) -> Option<(usize, Duration)>;

    /// Sends the given message to specified peer.
    ///
    /// This function returns as soon as the message is queued to be sent,
    /// without waiting for the actual delivery; instead, the caller is provided with a [`oneshot::Receiver`]
    /// which can be used to determine when and whether the message has been delivered.
    /// If no peer with the given IP exists, this function returns None.
    async fn send(&self, peer_ip: SocketAddr, message: Self::Message) -> Option<oneshot::Receiver<io::Result<()>>>;
}

/// Fetches blocks for block sync by another way than a message of a [`CommunicationService`].
pub trait BlockFetch: Send + Sync {
    /// Starts to fetch the blocks `start..end` (`end` is exclusive) from `peer_ip` and returns `true`:
    /// the fetcher then gives block sync the blocks, or releases the request for what it did not get.
    /// `issue` is the number block sync gave this request; a later request for the same blocks has
    /// another. The fetcher passes it back with all it gives or releases.
    ///
    /// Returns `false` if it does not take the request. The caller then sends it with its
    /// [`CommunicationService`], and counts it against the peer's block request limit: a request
    /// that the fetcher takes is not counted.
    fn fetch(&self, peer_ip: SocketAddr, start: u32, end: u32, issue: u64) -> bool;

    /// The peers that this fetcher does not ask now, each with when to look at it again. Block
    /// sync plans no request for them until then, so they get none as a message either.
    fn not_asked(&self) -> HashMap<SocketAddr, Instant>;

    /// The requests that this fetcher took and still works on, each as its peer and its issue.
    /// Block sync does not time these out: the fetcher gives up a request that makes no progress,
    /// and releases it, or tells block sync that its peer let it run out.
    fn fetching(&self) -> HashSet<(SocketAddr, u64)>;
}
