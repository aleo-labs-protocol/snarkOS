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

//! Serves the blocks route.

use crate::{
    helpers::Paced,
    links::{
        fetch::ITEM_STEP_BYTES,
        route::{BLOCKS, MAX_BLOCKS, MAX_REPLY_BLOCK_BYTES, decode_request, encode_status, encode_too_large},
    },
    serving::{BlockItems, BlockRequestStream, ReplyLimits, ReplyWarnings, stream_block_request},
};
use snarkos_node_bft_ledger_service::LedgerService;
use snarkos_node_router::messages::{BlockRequest, BlockResponseStatus};
use snarkos_node_transport::{Handler, ITEM_LENGTH_BYTES, Identity, ItemSender, Peer, Place, Refusal, Reply, Route};
use snarkos_utilities::locks::parking_lot::Mutex;
use snarkvm::{console::network::Network, ledger::Block};

use anyhow::Result;
use bytes::Bytes;
use std::{
    collections::{BTreeMap, VecDeque},
    net::SocketAddr,
    sync::{
        Arc,
        OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::task::spawn_blocking;

/// The most heights that a handler remembers as those of blocks too large for the route.
const MAX_TOO_LARGE_HEIGHTS: usize = 1_024;

/// Called with each read of a block for a reply: whether the block is the first of its reply, and
/// how long the read and the encoding took. Must not block.
pub(crate) type ReadHook = Box<dyn Fn(bool, Duration) + Send + Sync>;

/// Called with the listener address of a peer when bytes of a block moved to it: HTTP/2 took the
/// end of a block of a reply, or [`ITEM_STEP_BYTES`] of the reply since the hook was last called
/// for it (see `Reply::on_taken`). Must not block.
pub(crate) type MovedHook = Box<dyn Fn(SocketAddr) + Send + Sync>;

/// Where the blocks of a reply end that HTTP/2 has not taken whole, in bytes of the reply, in
/// order: the producer adds a block before it sends it.
type BlockEnds = Arc<Mutex<VecDeque<u64>>>;

/// What HTTP/2 has taken of one reply with blocks.
struct Taken {
    block_ends: BlockEnds,
    step_bytes: u64,
    /// The bytes of the reply that were taken.
    bytes: u64,
    /// As many of them as were taken when bytes of a block last moved.
    moved_at: u64,
}

impl Taken {
    /// Notes that `bytes` more of the reply were taken. Returns whether bytes of a block moved
    /// with them: the end of a block was taken, or `step_bytes` since this last returned `true`.
    fn add(&mut self, bytes: usize) -> bool {
        self.bytes += bytes as u64;
        let mut block_ends = self.block_ends.lock();
        let num_ended = block_ends.iter().take_while(|end| **end <= self.bytes).count();
        block_ends.drain(..num_ended);
        let has_moved = num_ended > 0 || self.bytes - self.moved_at >= self.step_bytes;
        if has_moved {
            self.moved_at = self.bytes;
        }
        has_moved
    }
}

/// Where the handler reads the ledger.
struct Source<N: Network> {
    latest_height: Box<dyn Fn() -> u32 + Send + Sync>,
    pruned_below: Box<dyn Fn() -> Result<Option<u32>> + Send + Sync>,
    get_block: Box<dyn Fn(u32) -> Result<Block<N>> + Send + Sync>,
}

/// Serves the blocks route from a ledger: a status item, then one item per block, each read when
/// the transport has taken the one before it. The transport takes an item before the one before
/// it is sent, so a reply that its requester does not read holds the block that is being sent and
/// up to two that were read after it.
///
/// The first block is read before the status is sent. If its item would hold more than an item
/// of the route may, the reply is the one item that says so, in place of a block that the
/// transport would cut the reply at. A reply ends before such a block that is not its first.
pub struct BlocksHandler<N: Network> {
    source: Arc<Source<N>>,
    limits: ReplyLimits,
    too_large: Arc<TooLarge>,
    /// The number of replies that a task is producing.
    producing: Arc<AtomicUsize>,
    /// Called with each read of a block, if it is set.
    on_read: Arc<OnceLock<ReadHook>>,
    /// Called when bytes of a block moved to a peer, if it is set.
    on_moved: Arc<OnceLock<MovedHook>>,
    /// The bytes of a reply that are told as moved (see [`MovedHook`]).
    step_bytes: u64,
    /// The paced lines of the replies.
    warnings: Arc<ReplyWarnings>,
    /// The line of a status check that failed.
    check_failed: Paced,
}

/// The blocks that the handler found too large for the route.
#[derive(Default)]
struct TooLarge {
    /// The heights of those blocks, the lowest forgotten first: a request that starts at one is
    /// answered without a read.
    heights: Mutex<BTreeMap<u32, u64>>,
    /// The number of replies that said a block is too large.
    replies: AtomicU64,
}

impl TooLarge {
    /// Remembers that the item of the block at `height` holds `bytes`, more than the
    /// `max_item_bytes` that one may, and logs it the first time.
    fn found(&self, height: u32, bytes: u64, max_item_bytes: u64) {
        let mut heights = self.heights.lock();
        if heights.insert(height, bytes).is_none() {
            warn!(
                "Block {height} cannot be sent over a link: its item holds {bytes} bytes, and one may hold {max_item_bytes}"
            );
            if heights.len() > MAX_TOO_LARGE_HEIGHTS {
                heights.pop_first();
            }
        }
    }

    /// The reply to a request that starts at `height`.
    fn reply(&self, height: u32) -> Bytes {
        self.replies.fetch_add(1, Ordering::Relaxed);
        encode_too_large(height)
    }
}

impl<N: Network> BlocksHandler<N> {
    /// A handler that serves the blocks of `ledger`.
    pub fn new(ledger: Arc<dyn LedgerService<N>>) -> Self {
        let (tip, watermark) = (ledger.clone(), ledger.clone());
        let source = Source {
            latest_height: Box::new(move || tip.latest_block_height()),
            pruned_below: Box::new(move || watermark.authority_pruned_below()),
            get_block: Box::new(move |height| ledger.get_block(height)),
        };
        let limits = ReplyLimits { full_at_bytes: MAX_REPLY_BLOCK_BYTES, max_item_bytes: BLOCKS.max_item_bytes };
        Self::from_source(source, limits)
    }

    fn from_source(source: Source<N>, limits: ReplyLimits) -> Self {
        Self {
            source: Arc::new(source),
            limits,
            too_large: Default::default(),
            producing: Default::default(),
            on_read: Default::default(),
            on_moved: Default::default(),
            step_bytes: ITEM_STEP_BYTES,
            warnings: Default::default(),
            check_failed: Default::default(),
        }
    }

    /// Has `hook` called with each read of a block for a reply (see [`produce`]). The first hook stays.
    pub(crate) fn on_read(&self, hook: ReadHook) {
        let _ = self.on_read.set(hook);
    }

    /// Has `hook` called when bytes of a block moved to a peer (see [`MovedHook`]). The first
    /// hook stays.
    pub(crate) fn on_moved(&self, hook: MovedHook) {
        let _ = self.on_moved.set(hook);
    }

    /// A handler over a ledger at `latest` whose blocks `get_block` reads, with limits of its own.
    #[cfg(test)]
    pub(crate) fn for_test(
        latest: u32,
        pruned_below: Option<u32>,
        full_at_bytes: u64,
        max_item_bytes: u64,
        get_block: impl Fn(u32) -> Result<Block<N>> + Send + Sync + 'static,
    ) -> Self {
        let source = Source {
            latest_height: Box::new(move || latest),
            pruned_below: Box::new(move || Ok(pruned_below)),
            get_block: Box::new(get_block),
        };
        Self::from_source(source, ReplyLimits { full_at_bytes, max_item_bytes })
    }

    /// The number of replies that said a block is too large for the route, for the links' counts.
    pub fn num_too_large_replies(&self) -> u64 {
        self.too_large.replies.load(Ordering::Relaxed)
    }

    /// The number of replies that are being produced.
    #[cfg(test)]
    pub(crate) fn num_producing(&self) -> usize {
        self.producing.load(Ordering::Relaxed)
    }
}

impl<N: Network, I: Identity> Handler<I> for BlocksHandler<N> {
    async fn handle(&self, peer: &Peer<I>, route: &'static Route, body: Bytes, place: Place) -> Reply {
        if route.path != BLOCKS.path {
            return Reply::refused(Refusal::UnknownRoute);
        }
        let request = match decode_request(&body) {
            Ok(request) if request.end_height - request.start_height <= MAX_BLOCKS => request,
            _ => return Reply::refused(Refusal::BadRequest),
        };

        let (source, limits, warnings) = (self.source.clone(), self.limits, self.warnings.clone());
        // The check may outlive this future: it holds the place until it returns.
        let check_place = place.clone();
        let stream = spawn_blocking(move || {
            let _place = check_place;
            let blocks = source.clone();
            stream_block_request(
                request,
                limits,
                warnings,
                || (source.latest_height)(),
                || (source.pruned_below)(),
                move |height| (blocks.get_block)(height),
            )
        });
        match stream.await {
            Ok(BlockRequestStream::Unavailable(status)) => Reply::items(vec![encode_status(status)]),
            Ok(BlockRequestStream::Blocks(_)) if self.too_large.heights.lock().contains_key(&request.start_height) => {
                Reply::items(vec![self.too_large.reply(request.start_height)])
            }
            Ok(BlockRequestStream::Blocks(items)) => {
                let (sender, reply) = Reply::stream(place);
                let (too_large, on_read) = (self.too_large.clone(), self.on_read.clone());
                let producing = Producing::new(&self.producing);
                let block_ends = BlockEnds::default();
                let ends = block_ends.clone();
                tokio::spawn(produce(sender, items, too_large, limits.max_item_bytes, on_read, producing, ends));
                let (on_moved, peer_addr) = (self.on_moved.clone(), peer.listener_addr);
                let mut taken = Taken { block_ends, step_bytes: self.step_bytes, bytes: 0, moved_at: 0 };
                reply.on_taken(move |bytes| {
                    if taken.add(bytes)
                        && let Some(hook) = on_moved.get()
                    {
                        hook(peer_addr);
                    }
                })
            }
            Err(error) => {
                let BlockRequest { start_height, end_height } = request;
                self.check_failed.warn(|| {
                    format!("Failed to check whether blocks {start_height}..{end_height} can be served: {error}")
                });
                Reply::refused(Refusal::CannotServe)
            }
        }
    }
}

/// Counts a reply as being produced until it is dropped.
struct Producing(Arc<AtomicUsize>);

impl Producing {
    fn new(producing: &Arc<AtomicUsize>) -> Self {
        producing.fetch_add(1, Ordering::Relaxed);
        Self(producing.clone())
    }
}

impl Drop for Producing {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Sends the `Blocks` status and then `items`, each read on a blocking thread: the first before
/// the status, which is the item of a block that is too large if the first block is. Ends when
/// the items do, or at the first `send` after nobody reads the reply: until then it holds the
/// sender, and with it the place of its request among the bulk requests of the peer.
///
/// `on_read` is called with each read before anything is sent after it: a read is reported also
/// when nobody reads the reply any more. Where each block ends in the reply is added to
/// `block_ends` before the block is sent.
async fn produce<N, G>(
    sender: ItemSender,
    mut items: BlockItems<N, G>,
    too_large: Arc<TooLarge>,
    max_item_bytes: u64,
    on_read: Arc<OnceLock<ReadHook>>,
    _producing: Producing,
    block_ends: BlockEnds,
) where
    N: Network,
    G: FnMut(u32) -> Result<Block<N>> + Send + 'static,
{
    let mut is_first = true;
    // The bytes of the reply up to the end of the last item, and those of one item in it.
    let mut reply_bytes = 0;
    let framed_bytes = |item: &Bytes| (ITEM_LENGTH_BYTES + item.len()) as u64;
    loop {
        let read = spawn_blocking(move || {
            let item = items.next_item();
            (items, item)
        });
        // A read that panics ends the reply.
        let read = read.await.ok();
        let took = read.as_ref().and_then(|(items, _)| items.last_read());
        if let (Some(took), Some(on_read)) = (took, on_read.get()) {
            on_read(is_first, took);
        }
        let found = read.as_ref().and_then(|(items, _)| items.too_large());
        if let Some((height, bytes)) = found {
            too_large.found(height, bytes, max_item_bytes);
        }
        if is_first {
            let start = match found {
                Some((height, _)) => too_large.reply(height),
                None => encode_status(BlockResponseStatus::Blocks),
            };
            reply_bytes += framed_bytes(&start);
            if sender.send(start).await.is_err() {
                return;
            }
            is_first = false;
        }
        let Some((read_items, Some(item))) = read else { return };
        reply_bytes += framed_bytes(&item);
        block_ends.lock().push_back(reply_bytes);
        if sender.send(item).await.is_err() {
            return;
        }
        items = read_items;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        block_sync::tests::sample_ledger_service,
        links::route::{
            ReplyStart,
            decode_block_item,
            decode_reply_start,
            decode_status,
            encode_block_item,
            max_reply_bytes,
            test_helpers::*,
        },
    };
    use snarkos_node_transport::{RequestError, Response};
    use snarkvm::{
        console::{account::ComputeKeyCache, network::ConsensusVersion},
        prelude::FromBytes,
    };

    use anyhow::anyhow;
    use std::{
        collections::BTreeSet,
        sync::{Mutex, atomic::AtomicBool, mpsc},
        time::Instant,
    };

    type CurrentNetwork = snarkvm::prelude::MainnetV0;

    /// A ledger at `latest`, pruned below `pruned_below`, whose blocks `get_block` reads.
    fn handler(
        latest: u32,
        pruned_below: Option<u32>,
        full_at_bytes: u64,
        get_block: impl Fn(u32) -> Result<Block<CurrentNetwork>> + Send + Sync + 'static,
    ) -> Arc<BlocksHandler<CurrentNetwork>> {
        Arc::new(BlocksHandler::for_test(latest, pruned_below, full_at_bytes, BLOCKS.max_item_bytes, get_block))
    }

    /// A node that serves with `handler`, and a node linked to it that requests.
    async fn pair(handler: Arc<BlocksHandler<CurrentNetwork>>) -> (TestNode, TestNode) {
        let serving = node(1, handler, 4).await;
        let requesting = node(2, Arc::new(Refuse), 4).await;
        link(&requesting, &serving, 1).await;
        (serving, requesting)
    }

    async fn request(from: &TestNode, to: &TestNode, start: u32, end: u32) -> Result<Response, RequestError> {
        let body = [start.to_le_bytes(), end.to_le_bytes()].concat();
        from.links.request(to.addr, &BLOCKS, body.into()).await
    }

    async fn next_status(response: &mut Response) -> BlockResponseStatus {
        decode_status(&response.next().await.unwrap().unwrap()).unwrap()
    }

    async fn next_block(response: &mut Response) -> Option<(ConsensusVersion, Block<CurrentNetwork>)> {
        let item = response.next().await.unwrap()?;
        Some(decode_block_item(&item, &mut ComputeKeyCache::default()).unwrap())
    }

    /// The status of the reply to a request for `start..end`, and the heights and versions of its blocks.
    async fn fetch(
        from: &TestNode,
        to: &TestNode,
        start: u32,
        end: u32,
    ) -> (BlockResponseStatus, Vec<(u32, ConsensusVersion)>) {
        let mut response = request(from, to, start, end).await.unwrap();
        let status = next_status(&mut response).await;
        let mut blocks = Vec::new();
        while let Some((version, block)) = next_block(&mut response).await {
            assert_eq!(block, block_at(block.height()));
            blocks.push((block.height(), version));
        }
        (status, blocks)
    }

    #[tokio::test]
    async fn blocks_arrive_in_order_with_the_version_of_their_height() {
        let (start, end) = (version_step() - 2, version_step() + 3);
        let handler = handler(end + 10, None, MAX_REPLY_BLOCK_BYTES, |height| Ok(block_at(height)));
        let (serving, requesting) = pair(handler.clone()).await;

        let (status, blocks) = fetch(&requesting, &serving, start, end).await;
        assert_eq!(status, BlockResponseStatus::Blocks);
        let expected: Vec<_> = (start..end).map(|height| (height, version_at(height))).collect();
        assert_eq!(blocks, expected);
        // The range crosses two changes of the version.
        assert_eq!(blocks.iter().map(|(_, version)| *version).collect::<BTreeSet<_>>().len(), 3);

        eventually(|| handler.num_producing() == 0).await;
        shut_down([&serving, &requesting]).await;
    }

    /// The bytes of the item of the block at `height`.
    fn item_bytes(height: u32) -> u64 {
        encode_block_item(version_at(height), &block_at(height)).unwrap().len() as u64
    }

    /// Tests that a reply ends after the block that fills it, and that the block is read once:
    /// the next request starts after it.
    #[tokio::test]
    async fn the_block_that_fills_a_reply_is_sent_and_read_once() {
        // The reply is full within its second block.
        let full_at = item_bytes(1) + item_bytes(2) / 2;
        let read = Arc::new(Mutex::new(Vec::new()));
        let get_block = {
            let read = read.clone();
            move |height| {
                read.lock().unwrap().push(height);
                Ok(block_at(height))
            }
        };
        let (serving, requesting) = pair(handler(100, None, full_at, get_block)).await;
        for start in [1, 3] {
            let (status, blocks) = fetch(&requesting, &serving, start, start + 5).await;
            assert_eq!(status, BlockResponseStatus::Blocks);
            assert_eq!(blocks.iter().map(|(height, _)| *height).collect::<Vec<_>>(), [start, start + 1]);
        }
        assert_eq!(*read.lock().unwrap(), [1, 2, 3, 4]);
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that the route has the room for the largest reply, and no byte more: the reply of
    /// as many blocks as a request may ask for, whose blocks before the last leave it one byte
    /// short of full and whose last block is as large as an item may be. A requester whose route
    /// has one byte less does not get the last block.
    #[tokio::test]
    async fn the_largest_reply_is_within_the_route() {
        let size = item_bytes(1);
        assert!((1..=MAX_BLOCKS).all(|height| item_bytes(height) == size));
        let (full_at, max_item_bytes) = (u64::from(MAX_BLOCKS - 1) * size + 1, size);
        let room = max_reply_bytes(full_at, max_item_bytes);
        for (max_response_bytes, num_blocks) in [(room, MAX_BLOCKS), (room - 1, MAX_BLOCKS - 1)] {
            let route: &'static Route = Box::leak(Box::new(Route { max_response_bytes, max_item_bytes, ..BLOCKS }));
            let handler = BlocksHandler::for_test(100, None, full_at, max_item_bytes, |height| Ok(block_at(height)));
            let (serving, requesting) = pair(Arc::new(handler)).await;

            let body = [1u32.to_le_bytes(), (MAX_BLOCKS + 1).to_le_bytes()].concat();
            let mut response = requesting.links.request(serving.addr, route, body.into()).await.unwrap();
            assert_eq!(next_status(&mut response).await, BlockResponseStatus::Blocks);
            let (mut heights, mut failed) = (Vec::new(), false);
            loop {
                match response.next().await {
                    Ok(Some(item)) => {
                        let (_, block): (_, Block<CurrentNetwork>) =
                            decode_block_item(&item, &mut ComputeKeyCache::default()).unwrap();
                        heights.push(block.height());
                    }
                    Ok(None) => break,
                    Err(_) => {
                        failed = true;
                        break;
                    }
                }
            }
            let expected = ((1..=num_blocks).collect::<Vec<_>>(), num_blocks < MAX_BLOCKS);
            assert_eq!((heights, failed), expected, "a route of {max_response_bytes} bytes");
            shut_down([&serving, &requesting]).await;
        }
    }

    #[tokio::test]
    async fn a_first_block_above_the_byte_limit_is_sent() {
        let (serving, requesting) = pair(handler(100, None, 1, |height| Ok(block_at(height)))).await;
        let (status, blocks) = fetch(&requesting, &serving, 3, 8).await;
        assert_eq!(status, BlockResponseStatus::Blocks);
        assert_eq!(blocks.iter().map(|(height, _)| *height).collect::<Vec<_>>(), [3]);
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a reply ends before a block that cannot be read, although the next can.
    #[tokio::test]
    async fn a_failed_read_ends_the_reply_short() {
        let get_block = |height| if height != 3 { Ok(block_at(height)) } else { Err(anyhow!("no block {height}")) };
        let (serving, requesting) = pair(handler(100, None, MAX_REPLY_BLOCK_BYTES, get_block)).await;
        let (status, blocks) = fetch(&requesting, &serving, 1, 6).await;
        assert_eq!(status, BlockResponseStatus::Blocks);
        assert_eq!(blocks.iter().map(|(height, _)| *height).collect::<Vec<_>>(), [1, 2]);
        shut_down([&serving, &requesting]).await;
    }

    /// The first item of the reply to a request for `start..end`, and the heights of its blocks.
    async fn fetch_start(from: &TestNode, to: &TestNode, start: u32, end: u32) -> (ReplyStart, Vec<u32>) {
        let mut response = request(from, to, start, end).await.unwrap();
        let reply_start = decode_reply_start(&response.next().await.unwrap().unwrap()).unwrap();
        let mut heights = Vec::new();
        while let Some((_, block)) = next_block(&mut response).await {
            heights.push(block.height());
        }
        (reply_start, heights)
    }

    /// Tests the replies of a node whose block 3 is too large for the route. A reply ends before
    /// it. The reply to a request that starts at it is the one item that says so: the block is
    /// read once for that, and not again.
    #[tokio::test]
    async fn a_block_above_the_item_limit_is_not_sent() {
        let genesis = Block::from_bytes_le(CurrentNetwork::genesis_bytes()).unwrap();
        let size =
            |height, block: &Block<CurrentNetwork>| encode_block_item(version_at(height), block).unwrap().len() as u64;
        let large = size(3, &genesis);
        assert!((1..6).all(|height| size(height, &block_at(height)) < large));

        for first_start in [1, 3] {
            let read = Arc::new(Mutex::new(Vec::new()));
            let get_block = {
                let (read, genesis) = (read.clone(), genesis.clone());
                move |height| {
                    read.lock().unwrap().push(height);
                    Ok(if height == 3 { genesis.clone() } else { block_at(height) })
                }
            };
            let handler = Arc::new(BlocksHandler::for_test(100, Some(2), MAX_REPLY_BLOCK_BYTES, large - 1, get_block));
            let (serving, requesting) = pair(handler.clone()).await;
            let blocks = ReplyStart::Status(BlockResponseStatus::Blocks);
            let too_large = ReplyStart::TooLarge { height: 3 };

            if first_start == 1 {
                // The reply to a request that starts below the block ends before it.
                assert_eq!(fetch_start(&requesting, &serving, 2, 7).await, (blocks, vec![2]));
                assert_eq!((handler.num_too_large_replies(), read.lock().unwrap().clone()), (0, vec![2, 3]));
            }
            for replies in 1..=3 {
                assert_eq!(fetch_start(&requesting, &serving, 3, 8).await, (too_large, vec![]));
                assert_eq!(handler.num_too_large_replies(), replies);
            }
            assert_eq!(read.lock().unwrap().iter().filter(|height| **height == 3).count(), 1);
            // The blocks after it are sent.
            assert_eq!(fetch_start(&requesting, &serving, 4, 9).await, (blocks, vec![4, 5, 6, 7, 8]));
            // The range rules come first.
            let pruned = ReplyStart::Status(BlockResponseStatus::Pruned { oldest_retained: 2 });
            assert_eq!(fetch_start(&requesting, &serving, 1, 6).await, (pruned, vec![]));
            let not_yet = ReplyStart::Status(BlockResponseStatus::NotYet { latest_height: 100 });
            assert_eq!(fetch_start(&requesting, &serving, 98, 102).await, (not_yet, vec![]));

            eventually(|| handler.num_producing() == 0).await;
            shut_down([&serving, &requesting]).await;
        }
    }

    /// The lines that are logged on the thread of a test, by the tasks of its runtime as well.
    #[derive(Clone, Default)]
    struct Logged(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Logged {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Tests that the line about a block that is too large is written once for a height, with the
    /// bytes of its item and the most that an item of the handler's replies may hold.
    #[tokio::test]
    async fn the_line_of_a_block_too_large_states_the_limit_of_an_item() {
        let logged = Logged::default();
        let writer = logged.clone();
        let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
        let _logs_here = tracing::subscriber::set_default(subscriber);

        // Block 3 is larger than the others, and one byte too large for an item.
        let genesis = Block::from_bytes_le(CurrentNetwork::genesis_bytes()).unwrap();
        let bytes = encode_block_item(version_at(3), &genesis).unwrap().len() as u64;
        assert!(item_bytes(2) < bytes);
        let get_block = move |height| Ok(if height == 3 { genesis.clone() } else { block_at(height) });
        let handler = Arc::new(BlocksHandler::for_test(100, None, MAX_REPLY_BLOCK_BYTES, bytes - 1, get_block));
        let (serving, requesting) = pair(handler.clone()).await;
        // Each reply ends before the block, which is read for it.
        for _ in 0..2 {
            let blocks = ReplyStart::Status(BlockResponseStatus::Blocks);
            assert_eq!(fetch_start(&requesting, &serving, 2, 7).await, (blocks, vec![2]));
        }
        shut_down([&serving, &requesting]).await;

        let line = format!(
            "Block 3 cannot be sent over a link: its item holds {bytes} bytes, and one may hold {}\n",
            bytes - 1
        );
        let text = String::from_utf8(logged.0.lock().unwrap().clone()).unwrap();
        assert_eq!(text.matches(&line).count(), 1, "{text}");
    }

    /// Tests that a block whose item holds exactly what an item may is sent, and that the limit of
    /// a handler over a ledger is that of the route.
    #[tokio::test]
    async fn a_block_at_the_item_limit_is_sent() {
        let size = encode_block_item(version_at(3), &block_at(3)).unwrap().len() as u64;
        let get_block = |height| Ok(block_at(height));
        let handler = Arc::new(BlocksHandler::for_test(100, None, MAX_REPLY_BLOCK_BYTES, size, get_block));
        let (serving, requesting) = pair(handler.clone()).await;
        let (status, blocks) = fetch(&requesting, &serving, 3, 4).await;
        assert_eq!((status, blocks.len()), (BlockResponseStatus::Blocks, 1));
        assert_eq!(handler.num_too_large_replies(), 0);
        shut_down([&serving, &requesting]).await;

        let handler = BlocksHandler::<CurrentNetwork>::new(Arc::new(sample_ledger_service(100)));
        let ReplyLimits { full_at_bytes, max_item_bytes } = handler.limits;
        assert_eq!((full_at_bytes, max_item_bytes), (MAX_REPLY_BLOCK_BYTES, BLOCKS.max_item_bytes));
    }

    /// Tests that the handler remembers a bounded number of blocks that are too large.
    #[test]
    fn the_heights_of_blocks_too_large_are_bounded() {
        let handler = BlocksHandler::<CurrentNetwork>::for_test(100, None, 0, 0, |height| Ok(block_at(height)));
        for height in 1..=MAX_TOO_LARGE_HEIGHTS as u32 + 5 {
            handler.too_large.found(height, 9, 0);
        }
        let heights = handler.too_large.heights.lock();
        assert_eq!(heights.len(), MAX_TOO_LARGE_HEIGHTS);
        assert_eq!(heights.first_key_value(), Some((&6, &9)));
    }

    #[tokio::test]
    async fn pruned_and_not_yet_are_one_status_item() {
        let get_block = |height| panic!("block {height} is read");
        let (serving, requesting) = pair(handler(100, Some(50), MAX_REPLY_BLOCK_BYTES, get_block)).await;

        let pruned = BlockResponseStatus::Pruned { oldest_retained: 50 };
        assert_eq!(fetch(&requesting, &serving, 48, 53).await, (pruned, vec![]));
        let not_yet = BlockResponseStatus::NotYet { latest_height: 100 };
        assert_eq!(fetch(&requesting, &serving, 98, 102).await, (not_yet, vec![]));
        shut_down([&serving, &requesting]).await;
    }

    /// The serving end counts no request as not read whose answer is one status item, or a
    /// refusal of the handler.
    #[tokio::test]
    async fn an_answer_without_a_block_is_not_counted_as_not_read() {
        let get_block = |height| panic!("block {height} is read");
        let (serving, requesting) = pair(handler(100, Some(50), MAX_REPLY_BLOCK_BYTES, get_block)).await;

        let pruned = BlockResponseStatus::Pruned { oldest_retained: 50 };
        assert_eq!(fetch(&requesting, &serving, 48, 53).await, (pruned, vec![]));
        let not_yet = BlockResponseStatus::NotYet { latest_height: 100 };
        assert_eq!(fetch(&requesting, &serving, 98, 102).await, (not_yet, vec![]));
        let refused = request(&requesting, &serving, 6, 5).await;
        assert!(matches!(refused, Err(RequestError::Refused(Refusal::BadRequest))));

        let stats = serving.links.link_stats(requesting.addr).unwrap();
        assert_eq!((stats.served, stats.handler_refused.bad_request, stats.not_read), (3, 1, 0));
        assert_eq!((serving.links.serving().not_read, serving.links.gauges().unread_ips), (0, 0));
        shut_down([&serving, &requesting]).await;
    }

    /// Tests the handler over a ledger service: its latest height, that it has pruned nothing, and
    /// that its blocks are read, which the mock ledger answers with a panic.
    #[tokio::test]
    async fn a_ledger_service_is_served() {
        let handler = Arc::new(BlocksHandler::<CurrentNetwork>::new(Arc::new(sample_ledger_service(100))));
        let (serving, requesting) = pair(handler.clone()).await;

        let not_yet = BlockResponseStatus::NotYet { latest_height: 100 };
        assert_eq!(fetch(&requesting, &serving, 98, 102).await, (not_yet, vec![]));
        // A read that panics ends the reply.
        assert_eq!(fetch(&requesting, &serving, 1, 6).await, (BlockResponseStatus::Blocks, vec![]));
        eventually(|| handler.num_producing() == 0).await;
        shut_down([&serving, &requesting]).await;
    }

    #[tokio::test]
    async fn a_bad_range_is_refused() {
        let handler = handler(100, None, MAX_REPLY_BLOCK_BYTES, |height| Ok(block_at(height)));
        let (serving, requesting) = pair(handler).await;

        // More heights than a request may have, from genesis, empty, and reversed.
        for (start, end) in [(1, 7), (0, 5), (5, 5), (6, 5)] {
            let refused = request(&requesting, &serving, start, end).await;
            assert!(matches!(refused, Err(RequestError::Refused(Refusal::BadRequest))), "{start}..{end}");
        }
        // A body that is not two heights.
        for body in [&[][..], &[1, 0, 0, 0, 6, 0, 0][..], &[1, 0, 0, 0, 6, 0, 0, 0, 0][..]] {
            let refused = requesting.links.request(serving.addr, &BLOCKS, Bytes::copy_from_slice(body)).await;
            assert!(matches!(refused, Err(RequestError::Refused(Refusal::BadRequest))), "{body:?}");
        }
        // The most heights a request may have.
        let (status, blocks) = fetch(&requesting, &serving, 1, 6).await;
        assert_eq!((status, blocks.len()), (BlockResponseStatus::Blocks, 5));
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that the producer of a reply ends, without reading the rest of the range, when the
    /// requester gives the reply up.
    #[tokio::test]
    async fn a_requester_that_goes_away_stops_the_producer() {
        // The read of block 3 waits until the test lets it go on.
        let (resume, resumed) = mpsc::channel::<()>();
        let (resumed, read) = (Mutex::new(resumed), Arc::new(Mutex::new(Vec::new())));
        let get_block = {
            let read = read.clone();
            move |height| {
                read.lock().unwrap().push(height);
                if height == 3 {
                    resumed.lock().unwrap().recv_timeout(Duration::from_secs(30)).unwrap();
                }
                Ok(block_at(height))
            }
        };
        let handler = handler(100, None, MAX_REPLY_BLOCK_BYTES, get_block);
        let (serving, requesting) = pair(handler.clone()).await;

        let mut response = request(&requesting, &serving, 1, 6).await.unwrap();
        assert_eq!(next_status(&mut response).await, BlockResponseStatus::Blocks);
        for height in [1, 2] {
            assert_eq!(next_block(&mut response).await.unwrap().1.height(), height);
        }
        eventually(|| *read.lock().unwrap() == [1, 2, 3]).await;
        assert_eq!(handler.num_producing(), 1);

        // The requester gives the reply up; the serving end learns it while block 3 is being read.
        drop(response);
        let cut = || serving.links.link_stats(requesting.addr).is_some_and(|stats| stats.replies_cut_by_reset == 1);
        eventually(cut).await;
        resume.send(()).unwrap();

        eventually(|| handler.num_producing() == 0).await;
        // At most one block was read after the one whose `send` failed or was the last to be taken.
        let read = read.lock().unwrap().clone();
        assert!(read == [1, 2, 3] || read == [1, 2, 3, 4], "{read:?}");
        shut_down([&serving, &requesting]).await;
    }

    /// The peers that `handler` tells bytes of a block moved to.
    fn moved_to(handler: &BlocksHandler<CurrentNetwork>) -> Arc<Mutex<Vec<SocketAddr>>> {
        let told = Arc::new(Mutex::new(Vec::new()));
        let tell = told.clone();
        handler.on_moved(Box::new(move |peer_ip| tell.lock().unwrap().push(peer_ip)));
        told
    }

    /// What is taken of a reply moves at the end of each block, once for all the ends that are
    /// taken together, and at each step since: below a step, not with a status alone, nor with
    /// the bytes that follow the last block.
    #[test]
    fn bytes_of_a_block_move_at_its_end_and_at_each_step() {
        let block_ends = BlockEnds::default();
        let mut taken = Taken { block_ends: block_ends.clone(), step_bytes: 100, bytes: 0, moved_at: 0 };
        // A status of 10 bytes, with no block sent.
        assert!(!taken.add(10));
        block_ends.lock().extend([40, 50, 60, 400]);
        assert!(!taken.add(29));
        // The ends of three blocks at once.
        assert!(taken.add(25));
        assert_eq!(*block_ends.lock(), [400]);
        // Inside the fourth block: a step since the ends, and a step since that one.
        assert!(!taken.add(99));
        assert!(taken.add(1));
        assert!(!taken.add(99));
        assert!(taken.add(100));
        // Its end, one byte short and then whole.
        assert!(!taken.add(36));
        assert!(taken.add(1));
        // An item after the last block, and the end of the reply.
        assert!(!taken.add(50) && !taken.add(0));
        // A block that is sent later.
        block_ends.lock().push_back(460);
        assert!(taken.add(10) && block_ends.lock().is_empty());
    }

    /// The end of each block of a reply that is taken is told with the peer of the reply, while
    /// the reply is on its way: the read of each block after the first waits for the test.
    #[tokio::test]
    async fn a_reply_is_told_with_its_peer_at_the_end_of_each_block_that_is_taken() {
        let (resume, resumed) = mpsc::channel::<()>();
        let resumed = Mutex::new(resumed);
        let get_block = move |height| {
            if height > 1 {
                resumed.lock().unwrap().recv_timeout(Duration::from_secs(30)).unwrap();
            }
            Ok(block_at(height))
        };
        let handler = handler(100, None, MAX_REPLY_BLOCK_BYTES, get_block);
        let told = moved_to(&handler);
        let (serving, requesting) = pair(handler).await;

        let mut response = request(&requesting, &serving, 1, 4).await.unwrap();
        assert_eq!(next_status(&mut response).await, BlockResponseStatus::Blocks);
        for height in 1..4 {
            assert_eq!(next_block(&mut response).await.unwrap().1.height(), height);
            assert_eq!(*told.lock().unwrap(), vec![requesting.addr; height as usize]);
            // The read of the next block goes on.
            resume.send(()).unwrap();
        }
        // The end of the reply tells nothing more.
        assert!(response.next().await.unwrap().is_none());
        assert_eq!(told.lock().unwrap().len(), 3);
        shut_down([&serving, &requesting]).await;
    }

    #[tokio::test]
    async fn an_answer_without_a_block_is_not_told_as_a_reply_with_blocks() {
        let get_block = |height| if height == 70 { Err(anyhow!("no block")) } else { Ok(block_at(height)) };
        let handler = handler(100, Some(50), MAX_REPLY_BLOCK_BYTES, get_block);
        let told = moved_to(&handler);
        let (serving, requesting) = pair(handler).await;

        let pruned = BlockResponseStatus::Pruned { oldest_retained: 50 };
        assert_eq!(fetch(&requesting, &serving, 48, 53).await, (pruned, vec![]));
        let not_yet = BlockResponseStatus::NotYet { latest_height: 100 };
        assert_eq!(fetch(&requesting, &serving, 98, 102).await, (not_yet, vec![]));
        assert_eq!(fetch(&requesting, &serving, 70, 72).await, (BlockResponseStatus::Blocks, vec![]));
        let refused = request(&requesting, &serving, 6, 5).await;
        assert!(matches!(refused, Err(RequestError::Refused(Refusal::BadRequest))));
        assert_eq!(serving.links.link_stats(requesting.addr).unwrap().served, 4);

        // A reply with a block, after the four: it is the one that is told.
        assert_eq!(fetch(&requesting, &serving, 60, 61).await.1.len(), 1);
        eventually(|| !told.lock().unwrap().is_empty()).await;
        assert_eq!(*told.lock().unwrap(), [requesting.addr]);
        shut_down([&serving, &requesting]).await;
    }

    /// Each step of a reply that is taken is told while the reply is on its way: its requester
    /// reads the status and nothing more, so less than the first block is taken. Nothing more
    /// is told until the requester reads on.
    #[tokio::test]
    async fn a_reply_is_told_at_each_step_that_is_taken() {
        const STEP_BYTES: u64 = 256 * 1024;
        // A block of several times what a requester that does not read lets through.
        let rng = &mut snarkvm::prelude::TestRng::fixed(1);
        let large = crate::block_sync::tests::sample_block_with_aborted(1, 1, None, 150_000, rng);
        let large_bytes = encode_block_item(version_at(1), &large).unwrap().len() as u64;
        assert!(large_bytes > 4 * 1024 * 1024);
        let mut handler =
            BlocksHandler::for_test(100, None, large_bytes, BLOCKS.max_item_bytes, move |_| Ok(large.clone()));
        handler.step_bytes = STEP_BYTES;
        let handler = Arc::new(handler);
        let told = moved_to(&handler);
        let (serving, requesting) = pair(handler).await;

        let mut response = request(&requesting, &serving, 1, 2).await.unwrap();
        assert_eq!(next_status(&mut response).await, BlockResponseStatus::Blocks);
        eventually(|| told.lock().unwrap().len() >= 2).await;
        // What is taken comes to a stop, short of the block.
        let mut steps = 0;
        while steps != told.lock().unwrap().len() {
            steps = told.lock().unwrap().len();
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        assert!((steps as u64) * STEP_BYTES < large_bytes / 2, "{steps} steps of a block of {large_bytes} bytes");
        assert_eq!(*told.lock().unwrap(), vec![requesting.addr; steps]);
        assert_eq!(serving.links.link_stats(requesting.addr).unwrap().not_read, 0);

        // The requester reads the reply to its end: the other steps are told, and the end of the block.
        assert_eq!(response.next().await.unwrap().unwrap().len() as u64, large_bytes);
        assert!(response.next().await.unwrap().is_none());
        let all = (large_bytes / STEP_BYTES) as usize;
        eventually(|| told.lock().unwrap().len() > all).await;
        assert_eq!(*told.lock().unwrap(), vec![requesting.addr; all + 1]);
        shut_down([&serving, &requesting]).await;
    }

    /// A block is told at its end and not before: with no step in the block, nothing is told while
    /// its requester reads the status and nothing more, and one end once the requester reads on.
    #[tokio::test]
    async fn a_block_is_not_told_before_its_end_is_taken() {
        // A block of several times what a requester that does not read lets through.
        let rng = &mut snarkvm::prelude::TestRng::fixed(1);
        let large = crate::block_sync::tests::sample_block_with_aborted(1, 1, None, 150_000, rng);
        let large_bytes = encode_block_item(version_at(1), &large).unwrap().len() as u64;
        assert!(large_bytes > 4 * 1024 * 1024);
        let mut handler =
            BlocksHandler::for_test(100, None, large_bytes, BLOCKS.max_item_bytes, move |_| Ok(large.clone()));
        handler.step_bytes = u64::MAX;
        let handler = Arc::new(handler);
        let told = moved_to(&handler);
        let (serving, requesting) = pair(handler).await;

        let mut response = request(&requesting, &serving, 1, 2).await.unwrap();
        assert_eq!(next_status(&mut response).await, BlockResponseStatus::Blocks);
        // Time for the start of the block to be taken.
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(told.lock().unwrap().is_empty(), "the start of a block is not its end");

        assert_eq!(response.next().await.unwrap().unwrap().len() as u64, large_bytes);
        assert!(response.next().await.unwrap().is_none());
        eventually(|| !told.lock().unwrap().is_empty()).await;
        assert_eq!(*told.lock().unwrap(), [requesting.addr]);
        shut_down([&serving, &requesting]).await;
    }

    /// The blocks that were taken of a reply that its requester gives up are told, and nothing
    /// after them: not the block that is read after the reply was given up.
    #[tokio::test]
    async fn a_reply_that_is_given_up_is_told_for_the_blocks_that_were_taken() {
        // The read of block 3 waits until the test lets it go on.
        let (resume, resumed) = mpsc::channel::<()>();
        let resumed = Mutex::new(resumed);
        let get_block = move |height| {
            if height == 3 {
                resumed.lock().unwrap().recv_timeout(Duration::from_secs(30)).unwrap();
            }
            Ok(block_at(height))
        };
        let handler = handler(100, None, MAX_REPLY_BLOCK_BYTES, get_block);
        let told = moved_to(&handler);
        let (serving, requesting) = pair(handler.clone()).await;

        let mut response = request(&requesting, &serving, 1, 6).await.unwrap();
        assert_eq!(next_status(&mut response).await, BlockResponseStatus::Blocks);
        for height in [1, 2] {
            assert_eq!(next_block(&mut response).await.unwrap().1.height(), height);
        }
        // Once for each block, or once for both where they were taken together.
        let num_told = told.lock().unwrap().len();
        assert!((1..=2).contains(&num_told), "{num_told}");
        drop(response);
        let cut = || serving.links.link_stats(requesting.addr).is_some_and(|stats| stats.replies_cut_by_reset == 1);
        eventually(cut).await;
        resume.send(()).unwrap();
        eventually(|| handler.num_producing() == 0).await;
        assert_eq!(serving.links.link_stats(requesting.addr).unwrap().not_read, 1);
        assert_eq!(*told.lock().unwrap(), vec![requesting.addr; num_told]);
        shut_down([&serving, &requesting]).await;
    }

    /// The reads of a handler's blocks, which wait while the gate is shut.
    #[derive(Default)]
    struct Reads {
        open: AtomicBool,
        running: AtomicUsize,
        most: AtomicUsize,
        all: AtomicUsize,
    }

    impl Reads {
        /// The read of a handler.
        fn get_block(self: &Arc<Self>) -> impl Fn(u32) -> Result<Block<CurrentNetwork>> + Send + Sync + 'static {
            let reads = self.clone();
            move |height| {
                let running = reads.running.fetch_add(1, Ordering::SeqCst) + 1;
                reads.most.fetch_max(running, Ordering::SeqCst);
                reads.all.fetch_add(1, Ordering::SeqCst);
                while !reads.open.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(1));
                }
                reads.running.fetch_sub(1, Ordering::SeqCst);
                Ok(block_at(height))
            }
        }

        /// The reads that run, the most that ran at once, and all of them.
        fn counts(&self) -> (usize, usize, usize) {
            let count = |count: &AtomicUsize| count.load(Ordering::SeqCst);
            (count(&self.running), count(&self.most), count(&self.all))
        }
    }

    /// Opens the gate when it is dropped, so that no read waits after a test that failed.
    struct OpensAtTheEnd(Arc<Reads>);

    impl Drop for OpensAtTheEnd {
        fn drop(&mut self) {
            self.0.open.store(true, Ordering::SeqCst);
        }
    }

    /// `n` requests for blocks 1 to 5 at once, and what became of each.
    async fn requests(from: &TestNode, to: &TestNode, n: usize) -> Vec<Result<Response, RequestError>> {
        futures::future::join_all((0..n).map(|_| request(from, to, 1, 6))).await
    }

    /// Whether each of four such requests at once is refused for want of a place.
    async fn four_more_are_refused(from: &TestNode, to: &TestNode) -> bool {
        let is_refused = |reply| matches!(reply, Err(RequestError::Refused(Refusal::NoPlace)));
        requests(from, to, 4).await.into_iter().all(is_refused)
    }

    /// Tests that the producers which run for one peer are never more than its places, whether
    /// their replies are given up or kept unread: a producer keeps the place of its request
    /// until it ends, and a request that finds no place is refused.
    #[tokio::test]
    async fn the_producers_of_one_peer_never_exceed_its_places() {
        let reads = Arc::new(Reads::default());
        let _opens = OpensAtTheEnd(reads.clone());
        let handler = handler(100, None, MAX_REPLY_BLOCK_BYTES, reads.get_block());
        let (serving, requesting) = pair(handler.clone()).await;
        let stats = || serving.links.link_stats(requesting.addr).unwrap();

        // Four replies are given up while the first block of each is read.
        let given_up: Vec<_> = requests(&requesting, &serving, 4).await.into_iter().map(Result::unwrap).collect();
        eventually(|| reads.counts() == (4, 4, 4)).await;
        drop(given_up);
        eventually(|| stats().replies_cut_by_reset == 4).await;

        // The four reads go on: four more requests find no place, and nothing is read for them.
        assert!(four_more_are_refused(&requesting, &serving).await);
        assert_eq!((reads.counts(), handler.num_producing()), ((4, 4, 4), 4));
        assert_eq!((stats().served, stats().refused_serving_limit), (4, 4));

        // Each producer ends after the read that it was in.
        reads.open.store(true, Ordering::SeqCst);
        eventually(|| handler.num_producing() == 0).await;
        assert_eq!(reads.counts(), (0, 4, 4));

        // Four replies that are kept have the places: a fifth request waits at the requester,
        // which sends four at a time.
        reads.open.store(false, Ordering::SeqCst);
        let kept: Vec<_> = requests(&requesting, &serving, 4).await.into_iter().map(Result::unwrap).collect();
        assert!(tokio::time::timeout(Duration::from_millis(300), request(&requesting, &serving, 1, 6)).await.is_err());
        assert_eq!((reads.counts(), handler.num_producing(), stats().served), ((4, 4, 8), 4, 8));
        reads.open.store(true, Ordering::SeqCst);
        drop(kept);
        eventually(|| handler.num_producing() == 0).await;
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that the status checks which run for one peer are never more than the places of
    /// its link: a check keeps the place of its request until it ends, whether or not the
    /// request is still awaited.
    #[tokio::test]
    async fn the_status_checks_of_one_peer_never_exceed_its_places() {
        let checks = Arc::new(Reads::default());
        let _opens = OpensAtTheEnd(checks.clone());
        let check = checks.get_block();
        let source = Source {
            latest_height: Box::new(move || check(100).unwrap().height()),
            pruned_below: Box::new(|| Ok(None)),
            get_block: Box::new(|height| Ok(block_at(height))),
        };
        let handler = BlocksHandler::<CurrentNetwork>::from_source(source, ReplyLimits::NONE);
        let (serving, requesting) = pair(Arc::new(handler)).await;
        let stats = || serving.links.link_stats(requesting.addr).unwrap();

        // Four requests are given up while the check of each runs.
        tokio::select! {
            _ = requests(&requesting, &serving, 4) => panic!("a request was answered"),
            _ = eventually(|| checks.counts() == (4, 4, 4)) => {}
        }

        // The four checks go on: four more requests find no place, and nothing is checked for them.
        assert!(four_more_are_refused(&requesting, &serving).await);
        assert_eq!((checks.counts(), stats().served, stats().refused_serving_limit), ((4, 4, 4), 4, 4));

        // A check that has ended leaves its place.
        checks.open.store(true, Ordering::SeqCst);
        let (status, blocks) = fetch(&requesting, &serving, 1, 6).await;
        assert_eq!((status, blocks.len()), (BlockResponseStatus::Blocks, 5));
        assert_eq!(checks.counts().1, 4);
        shut_down([&serving, &requesting]).await;
    }

    /// The reads that `handler` reports from now on: whether each was the first of its reply, and
    /// how long it took.
    fn reported_reads(handler: &BlocksHandler<CurrentNetwork>) -> Arc<Mutex<Vec<(bool, Duration)>>> {
        let reads = Arc::new(Mutex::new(Vec::new()));
        let reported = reads.clone();
        handler.on_read(Box::new(move |is_first, took| reported.lock().unwrap().push((is_first, took))));
        reads
    }

    /// Tests that the read of a first block is reported with its time before anything of the
    /// reply is sent: the requester gave the reply up during the read, so nothing is sent.
    #[tokio::test]
    async fn a_slow_first_read_is_reported_before_anything_is_sent() {
        const SLOW: Duration = Duration::from_millis(100);
        let reads = Arc::new(Reads::default());
        let _opens = OpensAtTheEnd(reads.clone());
        let handler = handler(100, None, MAX_REPLY_BLOCK_BYTES, reads.get_block());
        let reported = reported_reads(&handler);
        let (serving, requesting) = pair(handler.clone()).await;

        let response = request(&requesting, &serving, 1, 6).await.unwrap();
        eventually(|| reads.counts() == (1, 1, 1)).await;
        let read_since = Instant::now();
        drop(response);
        let cut = || serving.links.link_stats(requesting.addr).is_some_and(|stats| stats.replies_cut_by_reset == 1);
        eventually(cut).await;
        tokio::time::sleep(SLOW.saturating_sub(read_since.elapsed())).await;
        reads.open.store(true, Ordering::SeqCst);
        eventually(|| handler.num_producing() == 0).await;

        let reported = reported.lock().unwrap().clone();
        assert!(matches!(reported[..], [(true, took)] if took >= SLOW), "{reported:?}");
        assert_eq!(reads.counts(), (0, 1, 1));
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that each read of a reply is reported once, the first one as the first, a read that
    /// fails too, and that the end of the range is no read.
    #[tokio::test]
    async fn a_read_after_the_first_is_not_the_first() {
        let get_block = |height| if height != 9 { Ok(block_at(height)) } else { Err(anyhow!("no block {height}")) };
        let handler = handler(100, None, MAX_REPLY_BLOCK_BYTES, get_block);
        let reported = reported_reads(&handler);
        let (serving, requesting) = pair(handler.clone()).await;
        let is_first = || reported.lock().unwrap().drain(..).map(|(is_first, _)| is_first).collect::<Vec<_>>();

        assert_eq!(fetch(&requesting, &serving, 1, 4).await.1.len(), 3);
        eventually(|| handler.num_producing() == 0).await;
        assert_eq!(is_first(), [true, false, false]);

        assert_eq!(fetch(&requesting, &serving, 8, 11).await.1.len(), 1);
        eventually(|| handler.num_producing() == 0).await;
        assert_eq!(is_first(), [true, false]);
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that a request whose status check fails is refused, and that three of them write
    /// one line.
    #[tokio::test]
    async fn a_status_check_that_fails_is_logged_once_in_ten_seconds() {
        let source = Source {
            latest_height: Box::new(|| panic!("no height")),
            pruned_below: Box::new(|| Ok(None)),
            get_block: Box::new(|height| Ok(block_at(height))),
        };
        let handler = Arc::new(BlocksHandler::<CurrentNetwork>::from_source(source, ReplyLimits::NONE));
        let (serving, requesting) = pair(handler.clone()).await;

        for _ in 0..3 {
            let refused = request(&requesting, &serving, 1, 6).await;
            assert!(matches!(refused, Err(RequestError::Refused(Refusal::CannotServe))));
        }
        assert_eq!(handler.check_failed.num_held_back(), 2);
        shut_down([&serving, &requesting]).await;
    }

    /// Tests that the producers of a link that ended end after the read that they are in, and
    /// that they keep the places of their peer until then: a new link to the peer has no place
    /// while they read, and four when they have ended.
    #[tokio::test]
    async fn the_producers_of_a_link_that_ended_end_at_their_next_item() {
        let reads = Arc::new(Reads::default());
        let _opens = OpensAtTheEnd(reads.clone());
        let handler = handler(100, None, MAX_REPLY_BLOCK_BYTES, reads.get_block());
        let (serving, requesting) = pair(handler.clone()).await;

        let of_the_first_link = requests(&requesting, &serving, 4).await;
        eventually(|| reads.counts() == (4, 4, 4)).await;
        requesting.links.close(serving.addr);
        eventually(|| !serving.links.is_up(requesting.addr)).await;
        link(&requesting, &serving, 1).await;
        assert_eq!((reads.counts(), handler.num_producing()), ((4, 4, 4), 4));

        // The producers have the four places of the peer, and nothing is read for the new link.
        assert!(four_more_are_refused(&requesting, &serving).await);
        assert_eq!((reads.counts(), handler.num_producing()), ((4, 4, 4), 4));
        drop(of_the_first_link);

        // Every producer ends after its one read, and the peer has its four places again.
        reads.open.store(true, Ordering::SeqCst);
        eventually(|| handler.num_producing() == 0).await;
        assert_eq!(reads.counts(), (0, 4, 4));
        let of_the_second_link = requests(&requesting, &serving, 4).await;
        assert!(of_the_second_link.iter().all(Result::is_ok));
        drop(of_the_second_link);
        eventually(|| handler.num_producing() == 0).await;
        let (status, blocks) = fetch(&requesting, &serving, 1, 6).await;
        assert_eq!((status, blocks.len()), (BlockResponseStatus::Blocks, 5));
        shut_down([&serving, &requesting]).await;
    }
}
