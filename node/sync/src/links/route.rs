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

//! The blocks route and its encoding.
//!
//! A request is a range of heights. The reply is a status item and then, if the status is
//! `Blocks`, one item per block from the start of the range. It may end before the end of the
//! range: the requester asks again for the rest.
//!
//! A reply ends after the block with which its block items hold [`MAX_REPLY_BLOCK_BYTES`] or
//! more: that block is sent, and none is read after it. The route has the room for the largest
//! such reply (see `max_reply_bytes`).
//!
//! A block whose item would hold more than `MAX_ITEM_BYTES` is read and not sent. The reply ends
//! before it, and the reply to a request that starts at its height is one item that says so (see
//! [`ReplyStart::TooLarge`]) in place of the status.

use super::fetch::{ITEM_STEP_BYTES, ITEM_WAIT};

use snarkos_node_router::messages::{BlockRequest, BlockResponseStatus, DataBlocks};
use snarkos_node_transport::{Class, ITEM_LENGTH_BYTES, Pace, Route};
use snarkvm::{
    console::{
        account::ComputeKeyCache,
        network::{ConsensusVersion, MainnetV0, Network},
    },
    ledger::Block,
    prelude::{FromBytes, ToBytes},
    utilities::io_error,
};

use bytes::Bytes;
use std::{io, time::Duration};

const MIB: u64 = 1024 * 1024;

/// A reply is full when its block items hold this much: the step of bytes of the fetcher's wait
/// for an item. All of a reply comes from one peer, whose link the requester knows only by what
/// has arrived, so little rides behind the block that fills a reply.
pub const MAX_REPLY_BLOCK_BYTES: u64 = 8 * MIB;

/// The largest block item.
pub(crate) const MAX_ITEM_BYTES: u64 = 1024 * MIB;

/// The most blocks of a request, and so of a reply: as many as a block message holds, which is
/// the same number for every network.
pub(crate) const MAX_BLOCKS: u32 = DataBlocks::<MainnetV0>::MAXIMUM_NUMBER_OF_BLOCKS as u32;

/// The budget that a node with this route gives its links: a connection has a quarter of the
/// budget, and that share must hold one item.
pub const BUDGET_BYTES: u64 = 4 * MAX_ITEM_BYTES;

/// The least pace at which a reply of blocks is taken on the serving end: in 180 s of waiting for
/// HTTP/2, the end of an item or another 8 MiB of the reply. The step is the fetcher's
/// (`fetch::ITEM_STEP_BYTES`), and the wait is three of the fetcher's waits for it
/// (`fetch::ITEM_WAIT`): a fetcher gives up a reply that arrives below its own pace before the
/// serving end cuts that reply.
pub const BLOCKS_PACE: Pace = Pace { wait: Duration::from_secs(180), step_bytes: 8 * MIB };

const _: () = assert!(BLOCKS_PACE.wait.as_secs() == 3 * ITEM_WAIT.as_secs());
const _: () = assert!(BLOCKS_PACE.step_bytes == ITEM_STEP_BYTES);

/// Blocks by height.
pub static BLOCKS: Route = Route {
    path: "/v1/blocks",
    class: Class::Bulk,
    max_wait: Duration::from_secs(60),
    deadline: None,
    progress: Duration::from_secs(10),
    pace: Some(BLOCKS_PACE),
    max_request_bytes: 16,
    max_response_bytes: max_reply_bytes(MAX_REPLY_BLOCK_BYTES, MAX_ITEM_BYTES),
    max_item_bytes: MAX_ITEM_BYTES,
};

/// The bytes of the largest reply that is full at `full_at_bytes` and whose items hold at most
/// `max_item_bytes` each: its block items before the last hold less than the first number and
/// the last holds the second, and the status item and the length of each item count as well.
pub(crate) const fn max_reply_bytes(full_at_bytes: u64, max_item_bytes: u64) -> u64 {
    let block_items = full_at_bytes.saturating_sub(1) + max_item_bytes;
    block_items + BLOCKS_STATUS.len() as u64 + (MAX_BLOCKS as u64 + 1) * ITEM_LENGTH_BYTES as u64
}

/// The routes of block retrieval, as `Links::new` takes them.
pub static ROUTES: &[&Route] = &[&BLOCKS];

const REQUEST_BYTES: usize = 8;

const BLOCKS_TAG: u8 = 0;
/// The status item of a reply with blocks.
const BLOCKS_STATUS: &[u8] = &[BLOCKS_TAG];
const PRUNED_TAG: u8 = 1;
const NOT_YET_TAG: u8 = 2;
const TOO_LARGE_TAG: u8 = 3;

/// The first item of a reply.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ReplyStart {
    /// The status of the reply.
    Status(BlockResponseStatus),
    /// The item of the block at `height`, the first of the request, would hold more than an item
    /// of the route may: the serving node has the block and cannot send it over a link. The
    /// reply has no other item.
    TooLarge { height: u32 },
}

/// Encodes a request body: the start height and the end height (exclusive), each a `u32`.
pub fn encode_request(request: BlockRequest) -> Bytes {
    let mut body = Vec::with_capacity(REQUEST_BYTES);
    body.extend_from_slice(&request.start_height.to_le_bytes());
    body.extend_from_slice(&request.end_height.to_le_bytes());
    body.into()
}

/// Decodes a request body. Fails unless it is 8 bytes that hold a range `BlockRequest::new` accepts.
pub fn decode_request(body: &[u8]) -> io::Result<BlockRequest> {
    let (&[start, end], []) = body.as_chunks() else {
        return Err(io_error(format!("A block request body has {REQUEST_BYTES} bytes, not {}", body.len())));
    };
    BlockRequest::new(u32::from_le_bytes(start), u32::from_le_bytes(end))
}

/// Encodes the status item: a tag, followed by a `u32` unless the status is `Blocks`.
pub fn encode_status(status: BlockResponseStatus) -> Bytes {
    let (tag, value) = match status {
        BlockResponseStatus::Blocks => return Bytes::from_static(BLOCKS_STATUS),
        BlockResponseStatus::Pruned { oldest_retained } => (PRUNED_TAG, oldest_retained),
        BlockResponseStatus::NotYet { latest_height } => (NOT_YET_TAG, latest_height),
    };
    encode_tagged(tag, value)
}

/// Encodes the item that takes the place of the status in the reply to a request whose first
/// block, at `height`, is too large for the route: a tag of its own, followed by the height.
pub fn encode_too_large(height: u32) -> Bytes {
    encode_tagged(TOO_LARGE_TAG, height)
}

fn encode_tagged(tag: u8, value: u32) -> Bytes {
    let mut item = Vec::with_capacity(5);
    item.push(tag);
    item.extend_from_slice(&value.to_le_bytes());
    item.into()
}

/// Decodes the first item of a reply: a status (see [`decode_status`]), or the item of a block
/// that is too large. Fails for an unknown tag and for a length that is not the tag's.
pub fn decode_reply_start(item: &[u8]) -> io::Result<ReplyStart> {
    let Some((&TOO_LARGE_TAG, height)) = item.split_first() else {
        return decode_status(item).map(ReplyStart::Status);
    };
    match <[u8; 4]>::try_from(height) {
        Ok(height) => Ok(ReplyStart::TooLarge { height: u32::from_le_bytes(height) }),
        Err(_) => Err(io_error(format!("An item of tag {TOO_LARGE_TAG} cannot have {} bytes", item.len()))),
    }
}

/// Decodes the status item. Fails for an unknown tag, for the tag of a block that is too large
/// (see [`decode_reply_start`]), and for a length that is not the tag's.
pub fn decode_status(item: &[u8]) -> io::Result<BlockResponseStatus> {
    let Some((tag, value)) = item.split_first() else {
        return Err(io_error("The status item is empty"));
    };
    if *tag == BLOCKS_TAG {
        return match value.is_empty() {
            true => Ok(BlockResponseStatus::Blocks),
            false => Err(io_error("The status item has trailing bytes")),
        };
    }
    let Ok(value) = <[u8; 4]>::try_from(value) else {
        return Err(io_error(format!("A status item of tag {tag} cannot have {} bytes", item.len())));
    };
    let value = u32::from_le_bytes(value);
    match *tag {
        PRUNED_TAG => Ok(BlockResponseStatus::Pruned { oldest_retained: value }),
        NOT_YET_TAG => Ok(BlockResponseStatus::NotYet { latest_height: value }),
        _ => Err(io_error(format!("Invalid block status tag {tag}"))),
    }
}

/// Encodes a block item: `version`, the serving node's consensus version at the block's height,
/// followed by the block.
pub fn encode_block_item<N: Network>(version: ConsensusVersion, block: &Block<N>) -> io::Result<Bytes> {
    let mut item = Vec::new();
    version.write_le(&mut item)?;
    block.write_le(&mut item)?;
    Ok(item.into())
}

/// Encodes a block item as [`encode_block_item`] does, if the item holds at most `max_item_bytes`.
/// `Err` otherwise, with the bytes that the item would hold: of such an item at most
/// `max_item_bytes` are held at any time, and none once it is known to hold more.
pub fn encode_block_item_within<N: Network>(
    version: ConsensusVersion,
    block: &Block<N>,
    max_item_bytes: u64,
) -> io::Result<Result<Bytes, u64>> {
    let mut item = Capped { held: Vec::new(), bytes: 0, max_bytes: max_item_bytes };
    version.write_le(&mut item)?;
    block.write_le(&mut item)?;
    Ok(if item.bytes > max_item_bytes { Err(item.bytes) } else { Ok(item.held.into()) })
}

/// A writer that counts the bytes written to it, and holds them while they are at most
/// `max_bytes`: with the first byte above that it frees what it holds, and only counts.
struct Capped {
    held: Vec<u8>,
    bytes: u64,
    max_bytes: u64,
}

impl io::Write for Capped {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let was_within = self.bytes <= self.max_bytes;
        self.bytes = self.bytes.saturating_add(bytes.len() as u64);
        if self.bytes <= self.max_bytes {
            self.held.extend_from_slice(bytes);
        } else if was_within {
            self.held = Vec::new();
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Decodes a block item. Fails for a version this node does not know, and for bytes after the
/// block. `cache` may be the one of the reply's earlier blocks.
pub fn decode_block_item<N: Network>(
    item: &[u8],
    cache: &mut ComputeKeyCache<N>,
) -> io::Result<(ConsensusVersion, Block<N>)> {
    let mut reader = item;
    let version = ConsensusVersion::read_le(&mut reader)?;
    let block = Block::read_le_with_cache(&mut reader, false, cache)?;
    if !reader.is_empty() {
        return Err(io_error(format!("A block item has {} trailing bytes", reader.len())));
    }
    Ok((version, block))
}

/// Nodes linked over loopback sockets, for the tests of this module's siblings.
#[cfg(test)]
pub(crate) mod test_helpers {
    use super::{BUDGET_BYTES, ROUTES};
    use crate::block_sync::tests::sample_block;

    use snarkos_node_transport::{
        Admission,
        Budget,
        Handler,
        Identity,
        LinkConfig,
        LinkEvent,
        Links,
        Observer,
        Peer,
        Place,
        Refusal,
        Reply,
        Route,
    };
    use snarkvm::{
        console::network::{ConsensusVersion, Network},
        ledger::Block,
        prelude::TestRng,
    };

    use bytes::Bytes;
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::Arc,
        time::Duration,
    };
    use tokio::net::TcpListener;

    type CurrentNetwork = snarkvm::prelude::MainnetV0;

    const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    /// A height at which the consensus version changes, as it does at the next one: of mainnet,
    /// or of the heights that a build with snarkVM's `dev-network` has in their place.
    pub fn version_step() -> u32 {
        let heights = CurrentNetwork::CONSENSUS_VERSION_HEIGHTS();
        let step = heights.windows(2).find(|pair| pair[0].1 >= 2 && pair[0].1.checked_add(1) == Some(pair[1].1));
        step.expect("two versions start at heights that follow each other")[0].1
    }

    pub fn version_at(height: u32) -> ConsensusVersion {
        CurrentNetwork::CONSENSUS_VERSION(height).unwrap()
    }

    /// The block at `height` that the tests serve.
    pub fn block_at(height: u32) -> Block<CurrentNetwork> {
        sample_block(height, u64::from(height), None, &mut TestRng::fixed(u64::from(height)))
    }

    /// An identity whose signature is its address.
    pub struct TestIdentity(pub [u8; 32]);

    impl Identity for TestIdentity {
        type Address = [u8; 32];

        const ADDRESS_BYTES: usize = 32;
        const SIGNATURE_BYTES: usize = 32;

        fn address(&self) -> Self::Address {
            self.0
        }

        fn sign(&self, _message: &[u8]) -> Vec<u8> {
            self.0.to_vec()
        }

        fn verify(address: &Self::Address, _message: &[u8], signature: &[u8]) -> bool {
            address == signature
        }

        fn address_bytes(address: &Self::Address) -> Vec<u8> {
            address.to_vec()
        }

        fn address_from_bytes(bytes: &[u8]) -> Option<Self::Address> {
            bytes.try_into().ok()
        }
    }

    struct AdmitAll;

    impl Admission<TestIdentity> for AdmitAll {
        fn admit_ip(&self, _ip: IpAddr) -> bool {
            true
        }

        fn admit_peer(&self, _listener_addr: SocketAddr, _address: &[u8; 32]) -> bool {
            true
        }
    }

    struct Unobserved;

    impl Observer<TestIdentity> for Unobserved {
        fn event(&self, _event: LinkEvent<TestIdentity>) {}
    }

    /// The handler of a node that is not asked: it refuses every request.
    pub struct Refuse;

    impl Handler<TestIdentity> for Refuse {
        async fn handle(
            &self,
            _peer: &Peer<TestIdentity>,
            _route: &'static Route,
            _body: Bytes,
            _place: Place,
        ) -> Reply {
            Reply::refused(Refusal::CannotServe)
        }
    }

    /// A node: its links, and its listener address on a loopback port that the system chose.
    pub struct TestNode {
        pub links: Links<TestIdentity>,
        pub addr: SocketAddr,
    }

    /// The node whose address is `[n; 32]`, with `handler` and the budget of a node. Its connections
    /// carry `bulk_in_flight` bulk requests at once.
    pub async fn node<H: Handler<TestIdentity>>(n: u8, handler: Arc<H>, bulk_in_flight: u32) -> TestNode {
        node_with_routes(n, handler, bulk_in_flight, ROUTES).await
    }

    /// As [`node`], with `routes` in place of the routes of block retrieval.
    pub async fn node_with_routes<H: Handler<TestIdentity>>(
        n: u8,
        handler: Arc<H>,
        bulk_in_flight: u32,
        routes: &'static [&'static Route],
    ) -> TestNode {
        node_with(n, handler, routes, |config| config.connection.bulk_in_flight = bulk_in_flight).await
    }

    /// As [`node_with_routes`], with the settings of a node's links after `change`.
    pub async fn node_with<H: Handler<TestIdentity>>(
        n: u8,
        handler: Arc<H>,
        routes: &'static [&'static Route],
        change: impl FnOnce(&mut LinkConfig),
    ) -> TestNode {
        let listener = TcpListener::bind((LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut config = LinkConfig::new(addr.port(), 21);
        change(&mut config);
        let identity = Arc::new(TestIdentity([n; 32]));
        let budget = Budget::new(BUDGET_BYTES);
        let links =
            Links::new(identity, Arc::new(AdmitAll), handler, routes, Arc::new(Unobserved), budget, config).unwrap();
        let accepting = links.clone();
        tokio::spawn(async move {
            while let Ok((stream, from)) = listener.accept().await {
                accepting.accept(stream, from);
            }
        });
        TestNode { links, addr }
    }

    /// Opens a link from `from` to `to`, the node whose address is `[to_n; 32]`.
    pub fn open(from: &TestNode, to: &TestNode, to_n: u8) {
        from.links.open(to.addr, [to_n; 32], Some(LOCALHOST));
    }

    /// Opens a link from `from` to `to` (see [`open`]) and waits until it is up at both ends.
    pub async fn link(from: &TestNode, to: &TestNode, to_n: u8) {
        open(from, to, to_n);
        eventually(|| from.links.is_up(to.addr) && to.links.is_up(from.addr)).await;
    }

    /// Waits until `condition` holds.
    pub async fn eventually(condition: impl Fn() -> bool) {
        eventually_within(Duration::from_secs(20), "the condition", condition).await
    }

    /// Waits until `condition` holds, for at most `limit`.
    pub async fn eventually_within(limit: Duration, what: &str, condition: impl Fn() -> bool) {
        let wait = async {
            while !condition() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        if tokio::time::timeout(limit, wait).await.is_err() {
            panic!("not within {limit:?}: {what}");
        }
    }

    pub async fn shut_down<const N: usize>(nodes: [&TestNode; N]) {
        for node in nodes {
            node.links.shutdown().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{test_helpers::*, *};

    use snarkos_node_transport::{Budget, Refusal, RequestError};

    use std::sync::Arc;

    type CurrentNetwork = snarkvm::prelude::MainnetV0;

    fn genesis() -> Block<CurrentNetwork> {
        Block::from_bytes_le(CurrentNetwork::genesis_bytes()).unwrap()
    }

    fn decode_block(item: &[u8]) -> io::Result<(ConsensusVersion, Block<CurrentNetwork>)> {
        decode_block_item(item, &mut ComputeKeyCache::default())
    }

    #[test]
    fn the_version_changes_at_the_step_and_at_the_next_height() {
        let step = version_step();
        assert!(version_at(step - 1) < version_at(step) && version_at(step) < version_at(step + 1));
    }

    #[test]
    fn request_round_trip() {
        for (start, end) in [(1, 2), (1, 6), (7, 12), (u32::MAX - 1, u32::MAX)] {
            let request = BlockRequest::new(start, end).unwrap();
            let body = encode_request(request);
            assert_eq!(body.len(), 8);
            assert_eq!(decode_request(&body).unwrap(), request);
        }
        assert_eq!(&encode_request(BlockRequest::new(1, 0x0102_0304).unwrap())[..], [1, 0, 0, 0, 4, 3, 2, 1]);
    }

    #[test]
    fn malformed_requests() {
        let body = encode_request(BlockRequest::new(3, 8).unwrap());
        assert!(decode_request(&[]).is_err());
        assert!(decode_request(&body[..7]).is_err());
        assert!(decode_request(&[&body[..], &[0]].concat()).is_err());
        // The ranges that `BlockRequest::new` refuses: from genesis, empty, and reversed.
        for (start, end) in [(0u32, 5u32), (5, 5), (6, 5)] {
            let body = [start.to_le_bytes(), end.to_le_bytes()].concat();
            assert!(decode_request(&body).is_err(), "{start}..{end}");
        }
    }

    #[test]
    fn status_round_trip() {
        let statuses = [
            (BlockResponseStatus::Blocks, vec![0]),
            (BlockResponseStatus::Pruned { oldest_retained: 0x0102_0304 }, vec![1, 4, 3, 2, 1]),
            (BlockResponseStatus::NotYet { latest_height: 7 }, vec![2, 7, 0, 0, 0]),
        ];
        for (status, bytes) in statuses {
            let item = encode_status(status);
            assert_eq!(&item[..], bytes);
            assert_eq!(decode_status(&item).unwrap(), status);
        }
    }

    #[test]
    fn malformed_statuses() {
        assert!(decode_status(&[]).is_err());
        // The tag of a block that is too large, which is no status, and an unknown tag, with
        // either length.
        for tag in [3, 4] {
            assert!(decode_status(&[tag]).is_err());
            assert!(decode_status(&[tag, 0, 0, 0, 0]).is_err());
        }
        // `Blocks` with trailing bytes.
        assert!(decode_status(&[0, 0]).is_err());
        assert!(decode_status(&[0, 0, 0, 0, 0]).is_err());
        // `Pruned` and `NotYet`: without a value, with a short one, with trailing bytes.
        for tag in [1, 2] {
            assert!(decode_status(&[tag]).is_err());
            assert!(decode_status(&[tag, 0, 0, 0]).is_err());
            assert!(decode_status(&[tag, 0, 0, 0, 0, 0]).is_err());
        }
    }

    #[test]
    fn reply_start_round_trip() {
        let item = encode_too_large(0x0102_0304);
        assert_eq!(&item[..], [3, 4, 3, 2, 1]);
        assert_eq!(decode_reply_start(&item).unwrap(), ReplyStart::TooLarge { height: 0x0102_0304 });
        let statuses = [
            BlockResponseStatus::Blocks,
            BlockResponseStatus::Pruned { oldest_retained: 9 },
            BlockResponseStatus::NotYet { latest_height: 7 },
        ];
        for status in statuses {
            assert_eq!(decode_reply_start(&encode_status(status)).unwrap(), ReplyStart::Status(status));
        }
    }

    #[test]
    fn malformed_reply_starts() {
        assert!(decode_reply_start(&[]).is_err());
        // A block that is too large: without a height, with a short one, with trailing bytes.
        assert!(decode_reply_start(&[3]).is_err());
        assert!(decode_reply_start(&[3, 0, 0, 0]).is_err());
        assert!(decode_reply_start(&[3, 0, 0, 0, 0, 0]).is_err());
        // An unknown tag, with either length.
        assert!(decode_reply_start(&[4]).is_err());
        assert!(decode_reply_start(&[4, 0, 0, 0, 0]).is_err());
        // What no status may be.
        for item in [&[0, 0][..], &[1][..], &[1, 0, 0, 0][..], &[2, 0, 0, 0, 0, 0][..]] {
            assert!(decode_reply_start(item).is_err(), "{item:?}");
        }
    }

    #[test]
    fn block_item_round_trip() {
        let block = genesis();
        for version in [ConsensusVersion::V1, ConsensusVersion::V12, ConsensusVersion::V24] {
            let item = encode_block_item(version, &block).unwrap();
            assert_eq!(item[..2], (version as u16).to_le_bytes());
            assert_eq!(item[2..], block.to_bytes_le().unwrap());
            assert_eq!(decode_block(&item).unwrap(), (version, block.clone()));
        }
    }

    /// Tests that an item above the limit is counted to its end, and that its bytes are not held
    /// from the first byte above the limit.
    #[test]
    fn a_block_item_above_the_limit_is_counted_and_not_held() {
        use std::io::Write;

        let (version, block) = (ConsensusVersion::V12, genesis());
        let item = encode_block_item(version, &block).unwrap();
        let bytes = item.len() as u64;
        assert_eq!(encode_block_item_within(version, &block, bytes).unwrap(), Ok(item.clone()));
        assert_eq!(encode_block_item_within(version, &block, u64::MAX).unwrap(), Ok(item));
        for max_item_bytes in [bytes - 1, 1, 0] {
            assert_eq!(encode_block_item_within(version, &block, max_item_bytes).unwrap(), Err(bytes));
        }

        // What the writer holds, whether it has memory for it, and what it counted.
        let state = |writer: &Capped| (writer.held.len(), writer.held.capacity() > 0, writer.bytes);
        let mut writer = Capped { held: Vec::new(), bytes: 0, max_bytes: 10 };
        writer.write_all(&[1; 6]).unwrap();
        writer.write_all(&[2; 4]).unwrap();
        assert_eq!(state(&writer), (10, true, 10));
        writer.write_all(&[3; 1]).unwrap();
        assert_eq!(state(&writer), (0, false, 11));
        writer.write_all(&[4; 100]).unwrap();
        assert_eq!(state(&writer), (0, false, 111));
    }

    #[test]
    fn malformed_block_items() {
        let item = encode_block_item(ConsensusVersion::V12, &genesis()).unwrap();
        assert!(decode_block(&[]).is_err());
        assert!(decode_block(&item[..1]).is_err());
        // The version alone, and a block cut short.
        assert!(decode_block(&item[..2]).is_err());
        assert!(decode_block(&item[..item.len() - 1]).is_err());
        // Bytes after the block.
        assert!(decode_block(&[&item[..], &[0]].concat()).is_err());
        // Version 0, and a version this node does not know.
        for version in [0u16, u16::MAX] {
            assert!(decode_block(&[&version.to_le_bytes(), &item[2..]].concat()).is_err(), "{version}");
        }
    }

    #[test]
    fn the_item_limit_fits_the_route_and_the_budget_of_a_node() {
        assert!(BLOCKS.max_item_bytes <= BLOCKS.max_response_bytes - 8);
        assert_eq!(BLOCKS.max_response_bytes, max_reply_bytes(MAX_REPLY_BLOCK_BYTES, BLOCKS.max_item_bytes));
        assert!(BLOCKS.max_item_bytes <= Budget::new(BUDGET_BYTES).share_bytes());
        assert!(REQUEST_BYTES as u64 <= BLOCKS.max_request_bytes);
    }

    /// Tests that links start with the route, and send a request to it.
    #[tokio::test]
    async fn links_carry_the_route() {
        let (a, b) = (node(1, Arc::new(Refuse), 4).await, node(2, Arc::new(Refuse), 4).await);
        link(&a, &b, 2).await;
        let body = encode_request(BlockRequest::new(1, 6).unwrap());
        let refused = a.links.request(b.addr, &BLOCKS, body).await;
        assert!(matches!(refused, Err(RequestError::Refused(Refusal::CannotServe))));
        shut_down([&a, &b]).await;
    }
}
