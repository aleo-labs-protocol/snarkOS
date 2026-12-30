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

use crate::{helpers::Paced, links::route::encode_block_item_within};
use snarkos_node_router::messages::{BlockRequest, BlockResponse, BlockResponseStatus, DataBlocks};

use snarkvm::{console::network::Network, ledger::Block, utilities::flatten_error};

use anyhow::Result;
use bytes::Bytes;
use std::{
    marker::PhantomData,
    ops::Range,
    sync::Arc,
    time::{Duration, Instant},
};

/// What to do with a block request (see [`serve_block_request`]).
#[derive(Debug)]
pub enum BlockRequestOutcome<N: Network> {
    /// Send this response.
    Reply(BlockResponse<N>),
    /// Send nothing, so that the request times out at the peer.
    Drop,
    /// Disconnect the peer: it predates status replies and asked for blocks this node does not serve.
    OutdatedPeer(BlockResponseStatus),
}

/// The range, pruning and tip rules for one block request.
struct StatusRules<L, P> {
    request: BlockRequest,
    latest_height: L,
    pruned_below: P,
    /// The first error of reading the watermark, until it is logged.
    watermark_error: Option<anyhow::Error>,
}

impl<L: Fn() -> u32, P: Fn() -> Result<Option<u32>>> StatusRules<L, P> {
    fn new(request: BlockRequest, latest_height: L, pruned_below: P) -> Self {
        Self { request, latest_height, pruned_below, watermark_error: None }
    }

    /// Returns why the node does not serve the range now: `Pruned` if it starts below the
    /// watermark, or `NotYet` if it reaches past the latest height. A watermark that cannot be
    /// read counts as none.
    fn unavailable(&mut self) -> Option<BlockResponseStatus> {
        let BlockRequest { start_height, end_height } = self.request;
        let pruned_below = (self.pruned_below)().unwrap_or_else(|error| {
            self.watermark_error.get_or_insert(error);
            None
        });
        if let Some(oldest_retained) = pruned_below.filter(|pruned_below| start_height < *pruned_below) {
            return Some(BlockResponseStatus::Pruned { oldest_retained });
        }
        let latest_height = (self.latest_height)();
        (end_height - 1 > latest_height).then_some(BlockResponseStatus::NotYet { latest_height })
    }

    /// Logs the error of reading the watermark, if there was one: as `paced` lets it, if that is
    /// given.
    fn warn_of_watermark_error(&mut self, paced: Option<&Paced>) {
        if let Some(error) = self.watermark_error.take() {
            let line = || flatten_error(error.context("Failed to read the authority-pruning watermark"));
            match paced {
                Some(paced) => paced.warn(line),
                None => warn!("{}", line()),
            }
        }
    }
}

/// The lines at WARN of the streamed replies of one handler, each paced (see `Paced`).
#[derive(Default)]
pub struct ReplyWarnings {
    /// The authority-pruning watermark cannot be read.
    watermark: Paced,
    /// A reply ends at a block that cannot be read.
    read: Paced,
}

/// Returns what to do with `request`: reply with the blocks, `Pruned` if the range starts below the
/// store's authority-pruning watermark (`pruned_below`), or `NotYet` if it reaches past
/// `latest_height`.
///
/// A peer that does not support status replies (`supports_status`) gets `OutdatedPeer` instead of
/// a status reply. A failed read is an error, unless the range is then pruned or past the tip. A
/// watermark that cannot be read counts as none, and is logged once; if the blocks cannot be read
/// either, the request is dropped.
pub fn serve_block_request<N: Network>(
    request: BlockRequest,
    supports_status: bool,
    latest_height: impl Fn() -> u32,
    pruned_below: impl Fn() -> Result<Option<u32>>,
    get_blocks: impl FnOnce(Range<u32>) -> Result<Vec<Block<N>>>,
) -> Result<BlockRequestOutcome<N>> {
    let BlockRequest { start_height, end_height } = request;
    let mut rules = StatusRules::new(request, latest_height, pruned_below);

    let status = match rules.unavailable() {
        Some(status) => status,
        None => match get_blocks(start_height..end_height) {
            Ok(blocks) => {
                rules.warn_of_watermark_error(None);
                let latest_consensus_version = N::CONSENSUS_VERSION(end_height - 1)?;
                let response = BlockResponse::new(request, DataBlocks(blocks), latest_consensus_version);
                return Ok(BlockRequestOutcome::Reply(response));
            }
            Err(error) => match rules.unavailable() {
                Some(status) => status,
                None => match rules.watermark_error.take() {
                    Some(watermark_error) => {
                        warn!(
                            "Dropping the request for blocks {start_height} to {end_height}: reading them failed ({error:#}), \
                            and so did reading the authority-pruning watermark ({watermark_error:#})"
                        );
                        return Ok(BlockRequestOutcome::Drop);
                    }
                    None => {
                        return Err(error.context(format!("Failed to retrieve blocks {start_height} to {end_height}")));
                    }
                },
            },
        },
    };

    rules.warn_of_watermark_error(None);
    match supports_status {
        true => Ok(BlockRequestOutcome::Reply(BlockResponse::unavailable(request, status))),
        false => Ok(BlockRequestOutcome::OutdatedPeer(status)),
    }
}

/// A block request that is answered one block at a time (see [`stream_block_request`]).
pub enum BlockRequestStream<N: Network, G> {
    /// The node does not serve the range: the reply is this status alone.
    Unavailable(BlockResponseStatus),
    /// The reply is the `Blocks` status and then these items.
    Blocks(BlockItems<N, G>),
}

/// The limits of a streamed reply, in bytes of its block items.
#[derive(Copy, Clone, Debug)]
pub struct ReplyLimits {
    /// The reply is full when its items hold this much: it ends after the block that fills it.
    pub full_at_bytes: u64,
    /// The most that an item holds: the reply ends before a block whose item would hold more (see
    /// [`BlockItems::too_large`]).
    pub max_item_bytes: u64,
}

#[cfg(test)]
impl ReplyLimits {
    /// Limits that end no reply.
    pub(crate) const NONE: Self = Self { full_at_bytes: u64::MAX, max_item_bytes: u64::MAX };
}

/// Starts to answer `request` one block at a time, within `limits`. The status is decided as in
/// [`serve_block_request`]; no block is read here. A watermark or a block that cannot be read is
/// logged as `warnings` lets it.
pub fn stream_block_request<N: Network, G: FnMut(u32) -> Result<Block<N>>>(
    request: BlockRequest,
    limits: ReplyLimits,
    warnings: Arc<ReplyWarnings>,
    latest_height: impl Fn() -> u32,
    pruned_below: impl Fn() -> Result<Option<u32>>,
    get_block: G,
) -> BlockRequestStream<N, G> {
    let mut rules = StatusRules::new(request, latest_height, pruned_below);
    let unavailable = rules.unavailable();
    rules.warn_of_watermark_error(Some(&warnings.watermark));
    match unavailable {
        Some(status) => BlockRequestStream::Unavailable(status),
        None => BlockRequestStream::Blocks(BlockItems {
            heights: request.start_height..request.end_height,
            bytes: 0,
            limits,
            too_large: None,
            last_read: None,
            warnings,
            get_block,
            _network: PhantomData,
        }),
    }
}

/// The read and encoding of a block for a streamed reply is logged at DEBUG when it takes longer.
const SLOW_READ: Duration = Duration::from_secs(1);

/// The block items of a streamed reply, lowest height first: each is read when it is asked for.
pub struct BlockItems<N: Network, G> {
    /// The heights that are not read yet. Empty once the reply has ended.
    heights: Range<u32>,
    /// The bytes of the items so far.
    bytes: u64,
    limits: ReplyLimits,
    /// The height of the block that ended the reply because its item is too large, and the
    /// bytes of that item.
    too_large: Option<(u32, u64)>,
    /// See [`Self::last_read`].
    last_read: Option<Duration>,
    warnings: Arc<ReplyWarnings>,
    get_block: G,
    _network: PhantomData<N>,
}

impl<N: Network, G: FnMut(u32) -> Result<Block<N>>> BlockItems<N, G> {
    /// Reads the next block and returns its item (see `links::route::encode_block_item`), with the
    /// consensus version of this node at the block's height.
    ///
    /// Returns `None` once the reply has ended: after the last height, after the block that fills
    /// the reply, before a block whose item is too large wherever it is, and at a block that
    /// cannot be read.
    pub fn next_item(&mut self) -> Option<Bytes> {
        self.last_read = None;
        let (height, started) = (self.heights.next()?, Instant::now());
        let max_item_bytes = self.limits.max_item_bytes;
        // An item above the limit is counted while it is encoded, and its bytes are not kept.
        let item = (self.get_block)(height)
            .and_then(|block| Ok(encode_block_item_within(N::CONSENSUS_VERSION(height)?, &block, max_item_bytes)?))
            .inspect_err(|error| {
                let line = || format!("Ending a reply before block {height}: {}", flatten_error(error));
                self.warnings.read.warn(line)
            })
            .ok()
            .and_then(|item| item.map_err(|bytes| self.too_large = Some((height, bytes))).ok());
        let took = started.elapsed();
        self.last_read = Some(took);
        if took > SLOW_READ {
            let bytes = item.as_ref().map(|item| item.len() as u64).or(self.too_large.map(|(_, bytes)| bytes));
            let bytes = bytes.map_or("not sent".to_string(), |bytes| format!("{bytes} bytes"));
            debug!("A block read took {:.1} s: block {height}, {bytes}", took.as_secs_f64());
        }
        if let Some(item) = &item {
            self.bytes += item.len() as u64;
        }
        if item.is_none() || self.bytes >= self.limits.full_at_bytes {
            self.heights = height..height;
        }
        item
    }

    /// The height of the block that ended the reply because its item holds more than an item
    /// may, and the bytes of that item. The block is the first of the reply if no item was
    /// returned before.
    pub fn too_large(&self) -> Option<(u32, u64)> {
        self.too_large
    }

    /// How long the last call of [`Self::next_item`] took to read and encode a block: the time
    /// of its DEBUG line. `None` if the call read no block.
    pub fn last_read(&self) -> Option<Duration> {
        self.last_read
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{helpers::paced::tests::lines_with, links::route::encode_block_item};

    use anyhow::anyhow;
    use snarkvm::prelude::FromBytes;
    use std::{
        cell::{Cell, RefCell},
        sync::OnceLock,
    };

    type CurrentNetwork = snarkvm::prelude::MainnetV0;
    type Outcome = BlockRequestOutcome<CurrentNetwork>;

    /// Returns `heights.len()` copies of the genesis block, in place of the blocks of `heights`.
    fn sample_blocks(heights: Range<u32>) -> Vec<Block<CurrentNetwork>> {
        static GENESIS: OnceLock<Block<CurrentNetwork>> = OnceLock::new();
        let genesis = GENESIS.get_or_init(|| Block::from_bytes_le(CurrentNetwork::genesis_bytes()).unwrap());
        vec![genesis.clone(); heights.len()]
    }

    /// Serves `start..end` for a peer that supports status replies if `supports_status`.
    fn serve(
        start: u32,
        end: u32,
        supports_status: bool,
        latest: impl Fn() -> u32,
        pruned_below: impl Fn() -> Result<Option<u32>>,
        get_blocks: impl FnOnce(Range<u32>) -> Result<Vec<Block<CurrentNetwork>>>,
    ) -> Result<Outcome> {
        serve_block_request(BlockRequest::new(start, end).unwrap(), supports_status, latest, pruned_below, get_blocks)
    }

    /// Returns the status of a reply, or `None` for any other outcome.
    fn status(outcome: Outcome) -> Option<BlockResponseStatus> {
        match outcome {
            Outcome::Reply(response) => Some(response.status),
            _ => None,
        }
    }

    #[test]
    fn test_serve_block_request() {
        const LATEST: u32 = 100;
        let read = Cell::new(false);
        let get_blocks = |heights| {
            read.set(true);
            Ok(sample_blocks(heights))
        };
        let none = || Ok(None);

        // Up to the tip, the blocks are read.
        let Outcome::Reply(response) = serve(96, 101, true, || LATEST, none, get_blocks).unwrap() else { panic!() };
        assert_eq!(response.status, BlockResponseStatus::Blocks);
        assert_eq!(response.blocks.deserialize_blocking().unwrap().len(), 5);
        assert!(read.replace(false));

        // Past the tip, the reply is `NotYet` without a read; an older peer is disconnected instead.
        let not_yet = BlockResponseStatus::NotYet { latest_height: LATEST };
        assert_eq!(status(serve(96, 102, true, || LATEST, none, get_blocks).unwrap()), Some(not_yet));
        assert!(!read.get());
        assert!(
            matches!(serve(96, 102, false, || LATEST, none, get_blocks).unwrap(), Outcome::OutdatedPeer(s) if s == not_yet)
        );

        // A read error below the tip is returned.
        assert!(serve(96, 101, true, || LATEST, none, |_| Err(anyhow!("storage error"))).is_err());

        // A read error after the tip moved below the range is `NotYet`.
        let latest = Cell::new(LATEST);
        let get_blocks = |_| {
            latest.set(98);
            Err(anyhow!("missing block"))
        };
        let outcome = serve(96, 101, true, || latest.get(), none, get_blocks).unwrap();
        assert_eq!(status(outcome), Some(BlockResponseStatus::NotYet { latest_height: 98 }));
    }

    /// Tests the serving table with a watermark `W`: a range that starts below `W`, also one that
    /// crosses it or reaches past the tip, is `Pruned { W }` without a read.
    #[test]
    fn test_serve_pruned_block_request() {
        const LATEST: u32 = 1_000;
        const W: u32 = 500;
        let read = Cell::new(false);
        let get_blocks = |heights| {
            read.set(true);
            Ok(sample_blocks(heights))
        };
        let serve_at =
            |start, end, w: u32| status(serve(start, end, true, || LATEST, || Ok(Some(w)), get_blocks).unwrap());
        let pruned = |w| Some(BlockResponseStatus::Pruned { oldest_retained: w });

        assert_eq!(serve_at(1, 6, W), pruned(W));
        assert_eq!(serve_at(W - 2, W + 3, W), pruned(W));
        assert_eq!(serve_at(LATEST - 1, LATEST + 3, LATEST), pruned(LATEST));
        assert!(!read.get());
        assert_eq!(serve_at(W, W + 5, W), Some(BlockResponseStatus::Blocks));
        assert!(read.replace(false));
        assert_eq!(serve_at(LATEST, LATEST + 2, W), Some(BlockResponseStatus::NotYet { latest_height: LATEST }));

        // An older peer is disconnected instead.
        let outcome = serve(1, 6, false, || LATEST, || Ok(Some(W)), get_blocks).unwrap();
        assert!(matches!(outcome, Outcome::OutdatedPeer(BlockResponseStatus::Pruned { oldest_retained: W })));

        // A range pruned between the check and the read is `Pruned`.
        let watermark = Cell::new(None);
        let get_blocks = |_| {
            watermark.set(Some(W + 10));
            Err(anyhow!("pruned"))
        };
        let outcome = serve(W, W + 5, true, || LATEST, || Ok(watermark.get()), get_blocks).unwrap();
        assert_eq!(status(outcome), pruned(W + 10));
    }

    /// Tests that a watermark that cannot be read counts as none: the blocks are served if they can
    /// be read, and otherwise the request is dropped rather than failed.
    #[test]
    fn test_serve_with_unreadable_watermark() {
        const LATEST: u32 = 1_000;
        let unreadable = || Err(anyhow!("watermark error"));

        let outcome = serve(1, 6, true, || LATEST, unreadable, |heights| Ok(sample_blocks(heights))).unwrap();
        assert_eq!(status(outcome), Some(BlockResponseStatus::Blocks));

        let outcome = serve(1, 6, true, || LATEST, unreadable, |_| Err(anyhow!("pruned"))).unwrap();
        assert!(matches!(outcome, Outcome::Drop));
        let outcome = serve(1, 6, false, || LATEST, unreadable, |_| Err(anyhow!("pruned"))).unwrap();
        assert!(matches!(outcome, Outcome::Drop));

        let outcome = serve(LATEST, LATEST + 2, true, || LATEST, unreadable, |_| Err(anyhow!("missing"))).unwrap();
        assert_eq!(status(outcome), Some(BlockResponseStatus::NotYet { latest_height: LATEST }));
    }

    type Stream<G> = BlockRequestStream<CurrentNetwork, G>;

    /// Tests that the replies of one handler write the line of a block that cannot be read once
    /// in ten seconds, and those of another handler their own.
    #[test]
    #[tracing_test::traced_test]
    fn a_block_that_cannot_be_read_is_logged_once_in_ten_seconds() {
        let warnings = Arc::default();
        for _ in 0..3 {
            end_at_the_first_read(&warnings, || Ok(None));
        }
        logs_assert(lines_with("Ending a reply before block 1: storage error", 1));
        end_at_the_first_read(&Arc::default(), || Ok(None));
        logs_assert(lines_with("Ending a reply before block 1: storage error", 2));
    }

    /// Streams the reply to a request for blocks 1 to 5 with `warnings`: the first read fails,
    /// and the reply ends there.
    fn end_at_the_first_read(warnings: &Arc<ReplyWarnings>, pruned_below: impl Fn() -> Result<Option<u32>>) {
        let request = BlockRequest::new(1, 6).unwrap();
        let get_block = |_| -> Result<Block<CurrentNetwork>> { Err(anyhow!("storage error")) };
        let Stream::Blocks(mut items) =
            stream_block_request(request, ReplyLimits::NONE, warnings.clone(), || 100, pruned_below, get_block)
        else {
            panic!()
        };
        assert!(items.next_item().is_none());
    }

    /// Tests that the streamed replies of one handler write the line of a watermark that cannot
    /// be read once in ten seconds, and that a whole reply writes it each time.
    #[test]
    #[tracing_test::traced_test]
    fn a_watermark_that_cannot_be_read_is_logged_once_in_ten_seconds_for_streamed_replies() {
        let unreadable = || Err(anyhow!("watermark error"));
        let warnings = Arc::<ReplyWarnings>::default();
        for _ in 0..3 {
            let request = BlockRequest::new(1, 6).unwrap();
            let stream =
                stream_block_request(request, ReplyLimits::NONE, warnings.clone(), || 100, unreadable, sample_block);
            assert!(matches!(stream, Stream::Blocks(_)));
        }
        logs_assert(lines_with("Failed to read the authority-pruning watermark", 1));
        for _ in 0..2 {
            serve(1, 6, true, || 100, unreadable, |heights| Ok(sample_blocks(heights))).unwrap();
        }
        logs_assert(lines_with("Failed to read the authority-pruning watermark", 3));
    }

    /// Tests that the two kinds of line of a handler are paced each by itself: the first line of
    /// a kind is written although one of the other kind was written just before, and a line
    /// that is held back counts for its kind only.
    #[test]
    #[tracing_test::traced_test]
    fn one_kind_of_line_does_not_hold_back_the_other() {
        let warnings = Arc::<ReplyWarnings>::default();
        for _ in 0..3 {
            end_at_the_first_read(&warnings, || Err(anyhow!("watermark error")));
        }
        logs_assert(lines_with("Failed to read the authority-pruning watermark", 1));
        logs_assert(lines_with("Ending a reply before block 1: storage error", 1));
        assert_eq!((warnings.watermark.num_held_back(), warnings.read.num_held_back()), (2, 2));
    }

    /// Returns a copy of the genesis block, in place of the block at any height.
    fn sample_block(_height: u32) -> Result<Block<CurrentNetwork>> {
        Ok(sample_blocks(0..1).pop().unwrap())
    }

    /// Returns the size of the item of a sample block.
    fn item_bytes() -> u64 {
        let version = CurrentNetwork::CONSENSUS_VERSION(1).unwrap();
        encode_block_item(version, &sample_block(1).unwrap()).unwrap().len() as u64
    }

    /// Returns the number of items of a streamed reply to `1..6` that is full at `full_at_bytes`,
    /// and the heights that were read for it.
    fn num_items(full_at_bytes: u64) -> (usize, Vec<u32>) {
        let read = RefCell::new(Vec::new());
        let get_block = |height| {
            read.borrow_mut().push(height);
            sample_block(height)
        };
        let (request, limits) = (BlockRequest::new(1, 6).unwrap(), ReplyLimits { full_at_bytes, ..ReplyLimits::NONE });
        let Stream::Blocks(mut items) =
            stream_block_request(request, limits, Arc::default(), || 100, || Ok(None), get_block)
        else {
            panic!()
        };
        let num_items = std::iter::from_fn(|| items.next_item()).count();
        assert!(items.next_item().is_none());
        (num_items, read.into_inner())
    }

    /// Tests that a streamed reply follows the status rules of a whole one, without a read.
    #[test]
    fn test_stream_status() {
        const LATEST: u32 = 1_000;
        const W: u32 = 500;
        let unread = |height| -> Result<Block<CurrentNetwork>> { panic!("block {height} is read") };
        let stream = |start, end, pruned_below: fn() -> Result<Option<u32>>| match stream_block_request(
            BlockRequest::new(start, end).unwrap(),
            ReplyLimits::NONE,
            Arc::default(),
            || LATEST,
            pruned_below,
            unread,
        ) {
            Stream::Unavailable(status) => Some(status),
            Stream::Blocks(_) => None,
        };
        let pruned = Some(BlockResponseStatus::Pruned { oldest_retained: W });
        let not_yet = Some(BlockResponseStatus::NotYet { latest_height: LATEST });

        assert_eq!(stream(W - 2, W + 3, || Ok(Some(W))), pruned);
        assert_eq!(stream(W - 1, LATEST + 2, || Ok(Some(W))), pruned);
        assert_eq!(stream(LATEST, LATEST + 2, || Ok(Some(W))), not_yet);
        assert_eq!(stream(W, W + 5, || Ok(Some(W))), None);
        assert_eq!(stream(LATEST - 4, LATEST + 1, || Ok(None)), None);
        // A watermark that cannot be read counts as none.
        assert_eq!(stream(1, 6, || Err(anyhow!("watermark error"))), None);
        assert_eq!(stream(LATEST, LATEST + 2, || Err(anyhow!("watermark error"))), not_yet);
    }

    /// Tests that the items of a streamed reply carry the consensus version of their height.
    #[test]
    fn test_stream_items() {
        // The consensus version changes at this height and at the next one.
        let step = crate::links::route::test_helpers::version_step();
        let request = BlockRequest::new(step - 1, step + 2).unwrap();
        let Stream::Blocks(mut items) =
            stream_block_request(request, ReplyLimits::NONE, Arc::default(), || step + 10, || Ok(None), sample_block)
        else {
            panic!()
        };
        let mut versions = Vec::new();
        for height in step - 1..step + 2 {
            let version = CurrentNetwork::CONSENSUS_VERSION(height).unwrap();
            assert_eq!(items.next_item().unwrap(), encode_block_item(version, &sample_block(height).unwrap()).unwrap());
            versions.push(version);
        }
        assert!(items.next_item().is_none());
        assert!(versions[0] < versions[1] && versions[1] < versions[2]);
    }

    /// Tests that a streamed reply ends after the block that fills it, and that nothing is read
    /// after that block.
    #[test]
    fn test_stream_ends_after_the_block_that_fills_the_reply() {
        let size = item_bytes();
        assert_eq!(num_items(u64::MAX), (5, vec![1, 2, 3, 4, 5]));
        assert_eq!(num_items(4 * size + 1), (5, vec![1, 2, 3, 4, 5]));
        assert_eq!(num_items(4 * size), (4, vec![1, 2, 3, 4]));
        assert_eq!(num_items(size + 1), (2, vec![1, 2]));
        assert_eq!(num_items(size), (1, vec![1]));
        // The first block is sent whatever its size.
        assert_eq!(num_items(0), (1, vec![1]));
    }

    /// Tests that a streamed reply ends at a block that cannot be read, and reads nothing after it.
    #[test]
    fn test_stream_ends_at_failed_read() {
        let read = RefCell::new(Vec::new());
        let get_block = |height| {
            read.borrow_mut().push(height);
            if height < 3 { sample_block(height) } else { Err(anyhow!("storage error")) }
        };
        let request = BlockRequest::new(1, 6).unwrap();
        let Stream::Blocks(mut items) =
            stream_block_request(request, ReplyLimits::NONE, Arc::default(), || 100, || Ok(None), get_block)
        else {
            panic!()
        };
        assert!(items.next_item().is_some());
        assert!(items.next_item().is_some());
        assert!(items.next_item().is_none());
        assert!(items.next_item().is_none());
        assert_eq!(*read.borrow(), [1, 2, 3]);
        assert_eq!(items.too_large(), None);
    }

    /// Tests that a streamed reply ends before a block whose item holds more than an item may,
    /// the first block too, and reads nothing after it. An item of exactly that size is sent.
    #[test]
    fn test_stream_ends_before_an_item_above_the_item_limit() {
        use crate::links::route::test_helpers::{block_at, version_at};

        // The blocks at `first_large` and above it are the genesis block, whose item is larger.
        let item_bytes =
            |height, block: &Block<CurrentNetwork>| encode_block_item(version_at(height), block).unwrap().len() as u64;
        let small = item_bytes(1, &block_at(1));
        let large = item_bytes(1, &sample_blocks(0..1)[0]);
        assert!(small < large && (1..6).all(|height| item_bytes(height, &block_at(height)) == small));

        // The number of items of the reply to 1..6, what it says is too large, and what was read.
        let stream = |first_large: u32, max_item_bytes| {
            let read = RefCell::new(Vec::new());
            let get_block = |height| {
                read.borrow_mut().push(height);
                if height < first_large { Ok(block_at(height)) } else { sample_block(height) }
            };
            let request = BlockRequest::new(1, 6).unwrap();
            let limits = ReplyLimits { max_item_bytes, ..ReplyLimits::NONE };
            let Stream::Blocks(mut items) =
                stream_block_request(request, limits, Arc::default(), || 100, || Ok(None), get_block)
            else {
                panic!()
            };
            let num_items = std::iter::from_fn(|| items.next_item()).count();
            assert!(items.next_item().is_none());
            (num_items, items.too_large(), read.into_inner())
        };

        assert_eq!(stream(3, large), (5, None, vec![1, 2, 3, 4, 5]));
        assert_eq!(stream(3, large - 1), (2, Some((3, large)), vec![1, 2, 3]));
        assert_eq!(stream(3, small), (2, Some((3, large)), vec![1, 2, 3]));
        // The first block of a reply is sent whatever the reply may hold, but not whatever an
        // item may.
        assert_eq!(stream(1, large - 1), (0, Some((1, large)), vec![1]));
        assert_eq!(stream(6, small - 1), (0, Some((1, small)), vec![1]));
    }
}
