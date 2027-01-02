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

use crate::{
    helpers::{PeerPair, PrepareSyncRequest, SyncRequest},
    locators::BlockLocators,
};
use snarkos_node_bft_ledger_service::{BeginLedgerUpdateError, LedgerService};
use snarkos_node_network::ConnectionMode;
use snarkos_node_router::{
    MINIMUM_NUMBER_OF_PEERS,
    messages::{BlockRequest, BlockResponseStatus, DataBlocks},
};
use snarkos_node_sync_communication_service::{BlockFetch, CommunicationService};
use snarkos_node_sync_locators::{CHECKPOINT_INTERVAL, NUM_RECENT_BLOCKS};
use snarkos_utilities::locks::{
    parking_lot::{Mutex, RwLock},
    tokio::Mutex as TMutex,
};

use snarkvm::{
    console::network::{ConsensusVersion, Network},
    ledger::{Block, CheckBlockError, CommitmentsBuildError},
    utilities::flatten_error,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use indexmap::{IndexMap, IndexSet};
use itertools::Itertools;
use rand::seq::{IteratorRandom, SliceRandom};
use std::{
    cmp,
    collections::{BTreeMap, HashMap, HashSet, VecDeque, hash_map},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    ops::Range,
    sync::{
        Arc,
        OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Notify;
use tracing::info;

mod helpers;
use helpers::rangify_heights;

mod sync_state;
pub use sync_state::BftSyncMode;
use sync_state::SyncState;

mod metrics;
use metrics::BlockSyncMetrics;

// The redundancy factor decreases the possibility of a malicious peers sending us an invalid block locator
// by requiring multiple peers to advertise the same (prefix of) block locators.
// However, we do not use this in production yet.
#[cfg(not(test))]
pub const REDUNDANCY_FACTOR: usize = 1;
#[cfg(test)]
pub const REDUNDANCY_FACTOR: usize = 3;

/// The time nodes wait between issuing batches of block requests to avoid triggering spam detection.
///
/// The current rate limit for all messages is around 160k  per second (see [`Gateway::max_cache_events`]).
/// This constant limits number of block requests to a much lower 100 per second.
///
// TODO(kaimast): base rate limits on how many requests were sent to each peer instead.
pub const BLOCK_REQUEST_BATCH_DELAY: Duration = Duration::from_millis(10);

/// The shortest wait for peers that get no block request now that block sync logs at DEBUG.
const MIN_LOGGED_REQUEST_WAIT: Duration = Duration::from_secs(1);

const EXTRA_REDUNDANCY_FACTOR: usize = REDUNDANCY_FACTOR * 3;
const NUM_SYNC_CANDIDATE_PEERS: usize = REDUNDANCY_FACTOR * 5;

const BLOCK_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// The maximum number of outstanding block requests.
/// Once a node hits this limit, it will not issue any new requests until existing requests time out or receive responses.
const MAX_BLOCK_REQUESTS: usize = 50; // 50 requests

/// The maximum number of blocks tolerated before the primary is considered behind its peers.
pub const MAX_BLOCKS_BEHIND: u32 = 1; // blocks

/// How long the whole stuck predicate must have held, in total, before block sync counts as stuck
/// (see [`BlockSync::stuck_for`]).
const STUCK_SYNC_GRACE: Duration = Duration::from_secs(60);

/// How often to warn while block sync stays stuck.
const STUCK_SYNC_WARNING_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// How long block sync may be stuck (see [`BlockSync::stuck_for`]) before a node that can recover
/// from the CDN shuts down.
pub const STUCK_SYNC_SHUTDOWN_THRESHOLD: Duration = Duration::from_secs(5 * 60);

/// How often to warn while block sync keeps the block at the next height buffered without a
/// verdict (see [`KeptBlock`]).
const KEPT_BLOCK_WARNING_INTERVAL: Duration = Duration::from_secs(60);

// These numbers are starting points: expect them to change with measurements on real networks.

/// The most bytes of fetched blocks that block sync holds before it requests only the block it
/// needs next: twice the most that an item of the blocks route may have. The bytes of a block are
/// those of the item that brought it over a link; a block from a message counts none.
///
/// From then on block sync is at its fill, until it holds [`HELD_BLOCK_BYTES_LOW`] or less. At its
/// fill, a fetched block above the height it needs next is dropped as it arrives. So it holds at
/// most this and one item above that height, whatever it holds at and below it. Nothing that it
/// holds is removed to make room.
const MAX_HELD_BLOCK_BYTES: u64 = 2 * crate::links::route::MAX_ITEM_BYTES;

/// The bytes of fetched blocks at which a stay of block sync at its fill ends: half of
/// [`MAX_HELD_BLOCK_BYTES`]. Were it that number, block sync would request every chunk that
/// waits each time one block leaves, and drop all but the first block that comes.
const HELD_BLOCK_BYTES_LOW: u64 = MAX_HELD_BLOCK_BYTES / 2;

/// How long the height that block sync needs next may have no block before a second peer is asked
/// for that block (see [`BlockSync::ask_another_peer_for_the_next_height`]).
const SECOND_ASK_AFTER: Duration = Duration::from_secs(120);

/// This is a dummy IP address that is used to represent the local node.
/// Note: This here does not need to be a real IP address, but it must be unique/distinct from all other connections.
pub const DUMMY_SELF_IP: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 0);

/// The map of failed block requests.
type FailedRequests<H> = BTreeMap<u32, (Option<H>, Option<H>)>;

/// Handle to an outstanding requested, containing the request itself and its timestamp.
/// This does not contain the response so that checking for responses does not require iterating over all requests.
#[derive(Clone)]
struct OutstandingRequest<N: Network> {
    request: SyncRequest<N>,
    timestamp: Instant,
    /// The number of the chunk that the request was issued in. A later request for the height
    /// has another.
    issue: u64,
    /// The corresponding response (if any), and the peer that sent it.
    /// This is guaranteed to be Some if sync_ips for the given request are empty.
    response: Option<(Block<N>, SocketAddr)>,
    /// The bytes of the item that brought the response over a link, if one did (see
    /// [`MAX_HELD_BLOCK_BYTES`]).
    wire_bytes: u64,
    /// When a second peer was last put on this request, if one was: it may be off it again. The
    /// first block that a fetcher brings then completes the request, and the sweep counts its
    /// age from here.
    asked_again_at: Option<Instant>,
}

/// What the second ask keeps for the height that block sync needs next (see
/// `BlockSync::next_height_since`).
#[derive(Copy, Clone)]
struct NextHeight {
    height: u32,
    /// When the time of the height began.
    since: Instant,
    /// When a second peer was last put on a request of the height, if one was.
    asked_again_at: Option<Instant>,
}

/// What block sync did with a fetched block (see [`BlockSync::insert_fetched_block`]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum FetchedBlock {
    /// It holds the block.
    Taken,
    /// The request for the block is not the one that the block was fetched for, or no longer
    /// awaits the peer.
    NotAwaited,
    /// It has no room for the block (see [`BlockSync::has_room_for_fetched_block`]).
    NoRoom,
}

/// What block sync remembers of the fetched blocks that it holds (see [`MAX_HELD_BLOCK_BYTES`]).
#[derive(Default)]
struct HeldBlocks {
    /// Whether block sync was at its fill when last asked (see [`Self::is_at_fill`]).
    was_at_fill: AtomicBool,
    /// Whether the stay at the fill that is under way has been logged.
    fill_logged: AtomicBool,
    /// The most bytes that block sync has held, and how many MiB of them the log has said.
    most_bytes: AtomicU64,
    most_logged_mib: AtomicU64,
}

impl HeldBlocks {
    /// Whether block sync, whose requests hold `held_bytes` of fetched blocks, is at its fill
    /// (see [`MAX_HELD_BLOCK_BYTES`]). To be asked with the requests locked. The bytes rise only
    /// as a fetched block is inserted, and the insert asks before and after it under one lock.
    /// They fall unseen: between the two marks the answer is the last one, and at the low mark
    /// or below it is no, whatever was answered before.
    fn is_at_fill(&self, held_bytes: u64) -> bool {
        if held_bytes >= MAX_HELD_BLOCK_BYTES {
            self.was_at_fill.store(true, Ordering::Relaxed);
        } else if held_bytes <= HELD_BLOCK_BYTES_LOW {
            self.was_at_fill.store(false, Ordering::Relaxed);
        }
        self.was_at_fill.load(Ordering::Relaxed)
    }
}

/// A peer's block locators, and which of the blocks they advertise it serves.
#[derive(Clone)]
struct PeerLocators<N: Network> {
    locators: BlockLocators<N>,
    /// When `locators` last changed.
    locators_at: Instant,
    /// The oldest block the peer serves, as it reported in a `Ping` or a `Pruned` reply.
    floor: u32,
    /// The lowest latest height the peer reported in a `NotYet` reply to a request sent since its
    /// locators last changed.
    tip_cap: Option<u32>,
}

impl<N: Network> PeerLocators<N> {
    /// Returns the latest height the peer serves.
    fn serving_tip(&self) -> u32 {
        self.locators.latest_locator_height().min(self.tip_cap.unwrap_or(u32::MAX))
    }

    /// Returns `true` if the peer serves every block in `heights`.
    fn can_serve(&self, heights: Range<u32>) -> bool {
        self.floor <= heights.start && heights.end.saturating_sub(1) <= self.serving_tip()
    }
}

/// Information about a block request (used for the REST API).
#[derive(Clone, serde::Serialize)]
pub struct BlockRequestInfo {
    /// Seconds since the request was created
    elapsed: u64,
    /// Has the request been responded to?
    done: bool,
}

/// Summary of completed all in-flight requests.
#[derive(Clone, serde::Serialize)]
pub struct BlockRequestsSummary {
    outstanding: String,
    completed: String,
}

/// Why [`BlockSync::try_advancing_block_synchronization`] stopped at a block.
#[derive(thiserror::Error, Debug)]
pub enum AdvanceBlockSyncError {
    /// The block that `peer_ip` sent is invalid on the chain of this node: the ledger check failed
    /// with an error for which `CheckBlockError::is_block_fault` is `true`, e.g. the block is a
    /// Beacon block after genesis, or a certificate of its subdag does not meet quorum. The ledger
    /// read its state without error, and the verdict does not depend on the clock of this node.
    ///
    /// The verdict is relative to the chain of this node. An honest peer on another fork, or with
    /// another `dev-committee-override`, can send such a block.
    #[error("Peer '{peer_ip}' sent an invalid block at height {height} - {error}")]
    InvalidBlock { height: u32, peer_ip: SocketAddr, error: anyhow::Error },
    /// The check of the block that `peer_ip` sent failed or stopped, and the failure does not show
    /// that the block is invalid. The cause can be the block or this node, e.g. a failed ledger
    /// read.
    #[error("The block at height {height} from peer '{peer_ip}' failed the ledger check - {error}")]
    FailedCheck { height: u32, peer_ip: SocketAddr, error: anyhow::Error },
    /// The ledger update did not start, or the ledger did not store a block that passed the check.
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

/// What the blocking task of [`BlockSync::try_advancing_block_synchronization`] did with the block
/// at the next height.
enum AdvanceStep {
    /// It added the block to the ledger.
    Advanced,
    /// The ledger was already at the height of the block.
    AlreadyAdvanced,
    /// The node is shutting down, and its ledger takes no update.
    ShuttingDown,
    /// The check found `timestamp`, the timestamp of the block, after `current_timestamp`, the
    /// clock of this node. It gave no verdict on the block, and it can pass once the clock reaches
    /// the timestamp.
    FromFuture { timestamp: i64, current_timestamp: i64 },
    /// The check needs the record commitments tree, which is not ready, and no build of it runs
    /// for this cause. It gave no verdict on the block, and the ledger starts no build before the
    /// node starts again.
    BuildEnded(CommitmentsBuildError),
}

/// A block at the next height that a pass of [`BlockSync::try_advancing_block_synchronization`]
/// kept buffered, because its check gave no verdict on it for a reason of this node (see
/// [`AdvanceStep::FromFuture`] and [`AdvanceStep::BuildEnded`]).
struct KeptBlock<N: Network> {
    hash: N::BlockHash,
    /// The timestamp of the block if the pass holds the block for it, and `None` if the block
    /// needs the record commitments tree. The hash of the block covers the timestamp.
    timestamp: Option<i64>,
}

#[derive(thiserror::Error, Debug)]
pub enum InsertBlockResponseError<N: Network> {
    #[error("Empty block response")]
    EmptyBlockResponse,
    #[error("The peer did not send a consensus version")]
    NoConsensusVersion,
    #[error(
        "The peer's consensus version for height {last_height} is ahead of ours: expected {expected_version}, got {peer_version}"
    )]
    ConsensusVersionAhead { peer_version: ConsensusVersion, expected_version: ConsensusVersion, last_height: u32 },
    #[error(
        "The peer's consensus version for height {last_height} is behind ours: expected {expected_version}, got {peer_version}"
    )]
    ConsensusVersionBehind { peer_version: ConsensusVersion, expected_version: ConsensusVersion, last_height: u32 },
    #[error("Block Sync already advanced to block {height}")]
    BlockSyncAlreadyAdvanced { height: u32 },
    #[error("No such request for height {height}")]
    NoSuchRequest { height: u32 },
    #[error("Invalid block hash for height {height} from '{peer_ip}': expected {expected_hash}, got {actual_hash}")]
    InvalidBlockHash { height: u32, peer_ip: SocketAddr, expected_hash: N::BlockHash, actual_hash: N::BlockHash },
    #[error(
        "The previous block hash in candidate block {height} from '{peer_ip}' is incorrect: expected {expected}, but got {actual}"
    )]
    InvalidPreviousBlockHash { height: u32, peer_ip: SocketAddr, expected: N::BlockHash, actual: N::BlockHash },
    #[error("Candidate block {height} from '{peer_ip}' is malformed")]
    MalformedBlock { height: u32, peer_ip: SocketAddr },
    #[error("The sync pool did not request block {height} from '{peer_ip}'")]
    WrongSyncPeer { height: u32, peer_ip: SocketAddr },
    #[error("{}", flatten_error(.0))]
    Other(#[from] anyhow::Error),
}

impl<N: Network> InsertBlockResponseError<N> {
    /// Returns `true` if the error does not indicate malicious or faulty behavior.
    pub fn is_benign(&self) -> bool {
        matches!(self, Self::NoSuchRequest { .. } | Self::BlockSyncAlreadyAdvanced { .. })
    }

    // Returns true if the peer's consensus version is ahead of ours.
    pub fn is_consensus_version_ahead(&self) -> bool {
        matches!(self, Self::ConsensusVersionAhead { .. })
    }

    // Returns true if the peer's consensus version is behind ours or missing.
    pub fn is_consensus_version_behind(&self) -> bool {
        matches!(self, Self::ConsensusVersionBehind { .. } | Self::NoConsensusVersion)
    }
}

/// When block sync got stuck and at which height, how long the whole stuck predicate has held since,
/// the last sample and whether the predicate held at it, and when the node last warned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StuckSince {
    at: Instant,
    height: u32,
    held: Duration,
    last_sample: (Instant, bool),
    warned_at: Option<Instant>,
}

/// What became of a chunk of block requests (see [`BlockSync::send_block_requests`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChunkOutcome {
    Sent,
    /// Its peers get no block request until the given time: they are at their block request limit,
    /// or the fetcher does not ask them.
    Deferred(Instant),
    NotSent,
}

impl<N: Network> OutstandingRequest<N> {
    /// Get a reference to the IPs of peers that have not responded to the request (yet).
    fn sync_ips(&self) -> &IndexSet<SocketAddr> {
        let (_, _, sync_ips) = &self.request;
        sync_ips
    }

    /// Whether this is the request of `issue`, and still awaits the block from `peer_ip`.
    fn awaits(&self, peer_ip: &SocketAddr, issue: u64) -> bool {
        self.issue == issue && self.sync_ips().contains(peer_ip)
    }

    /// Get a mutable reference to the IPs of peers that have not responded to the request (yet).
    fn sync_ips_mut(&mut self) -> &mut IndexSet<SocketAddr> {
        let (_, _, sync_ips) = &mut self.request;
        sync_ips
    }

    /// When a peer was last put on this request: when it was made, or at its last second ask.
    fn last_asked_at(&self) -> Instant {
        self.asked_again_at.unwrap_or(self.timestamp)
    }

    /// The peer of this request, if it has exactly one and no block has come for it.
    fn sole_peer_without_block(&self) -> Option<SocketAddr> {
        (self.sync_ips().len() == 1 && self.response.is_none()).then(|| self.sync_ips()[0])
    }
}

/// A struct that keeps track of synchronizing blocks with other nodes.
///
/// It generates requests to send to other peers and processes responses to those requests.
/// The struct also keeps track of block locators, which indicate which peers it can fetch blocks from.
///
/// # Notes
/// - The actual network communication happens in `snarkos_node::Client` (for clients and provers) and in `snarkos_node_bft::Sync` (for validators).
///
/// - Validators only sync from other nodes using this struct if they fall behind, e.g.,
///   because they experience a network partition.
///   In the common case, validators will generate blocks from the DAG after an anchor certificate has been approved
///   by a supermajority of the committee.
pub struct BlockSync<N: Network> {
    /// The ledger.
    ledger: Arc<dyn LedgerService<N>>,

    /// The connection mode of this node (Gateway for validators, Router for clients/provers).
    connection_mode: ConnectionMode,

    /// The map of peer IP to their block locators.
    /// The block locators are consistent with the ledger and every other peer's block locators.
    locators: RwLock<HashMap<SocketAddr, PeerLocators<N>>>,

    /// The map of peer-to-peer to their common ancestor.
    /// This map is used to determine which peers to request blocks from.
    ///
    /// Lock ordering: when locking both, `common_ancestors` and `locators`, `common_ancestors` must be locked first.
    common_ancestors: RwLock<IndexMap<PeerPair, u32>>,

    /// The block requests in progress and their responses.
    requests: RwLock<BTreeMap<u32, OutstandingRequest<N>>>,

    /// The boolean indicator of whether the node is synced up to the latest block (within the given tolerance).
    ///
    /// Lock ordering: if you lock `sync_state` and `requests`, you must lock `sync_state` first.
    sync_state: RwLock<SyncState>,

    /// The lock used to ensure that [`Self::advance_with_sync_blocks()`] is called by one task at a time.
    advance_with_sync_blocks_lock: TMutex<()>,

    /// Gets notified when there was an update to the locators or a peer disconnected.
    peer_notify: Notify,

    /// Gets notified when we received a new block response.
    response_notify: Notify,

    /// Tracks sync speed
    metrics: BlockSyncMetrics,

    /// Meta lock that ensures no new block requests are created while a peer is removed.
    prepare_requests_lock: Mutex<()>,

    /// Tracks failed requests that need to be re-issued.
    failed_requests: Mutex<FailedRequests<N::BlockHash>>,

    /// Tracks, for each peer, the last time it delivered a successful block response,
    /// and the latest timestamp of any request it answered.
    ///
    /// Used in `handle_block_request_timeouts` to avoid banning peers that are actively
    /// responding but cannot keep up with the request rate.
    last_response_at: Mutex<HashMap<SocketAddr, (Instant, Instant)>>,

    /// Whether the node only connects to trusted peers (see [`Self::stuck_for`]).
    trusted_peers_only: bool,

    /// Since when block sync has been stuck (see [`Self::stuck_for`]).
    stuck_since: Mutex<Option<StuckSince>>,

    /// When this node sent each peer its recent block requests as messages, within the interval
    /// of the peers' block request limit. A request that the fetcher took is not among them.
    sent_block_requests: Mutex<HashMap<SocketAddr, VecDeque<Instant>>>,

    /// The fetcher that is offered each block request before it is sent, if one is set.
    block_fetch: OnceLock<Arc<dyn BlockFetch>>,

    /// The number of the next chunk of block requests (see `OutstandingRequest::issue`).
    next_issue: AtomicU64,

    /// Whether the wait that is under way, for peers that get no block request now, has been logged.
    /// The wait is over when a chunk is sent. With a fetcher, whose peers may take one request at
    /// a time, it is over only after a pass that defers no chunk (see [`Self::no_chunk_waited`]).
    wait_logged: AtomicBool,

    /// What block sync remembers of the fetched blocks that it holds.
    held: HeldBlocks,

    /// The times of the second ask, kept with the height that block sync needs next. The time
    /// of a height begins when a fetcher is first seen at work on a request of it with one
    /// peer, and ends when block sync needs another height. The first second ask is due
    /// `second_ask_after` after it began, whatever tasks came and went, also for a request made
    /// long after it began (the seconds of the log line are the height's). A later one is due
    /// `second_ask_after` after the last second ask of the height.
    next_height_since: Mutex<Option<NextHeight>>,

    /// [`SECOND_ASK_AFTER`], or what a test sets.
    second_ask_after: Duration,

    /// The block that the last check in [`Self::try_advancing_block_synchronization`] kept
    /// buffered, if it kept one.
    ///
    /// Lock ordering: no code takes another lock while it holds this one.
    kept_block: Mutex<Option<KeptBlock<N>>>,

    /// When this node last warned that it keeps a block buffered (see
    /// [`Self::is_kept_block_warning_due`]).
    kept_block_warned_at: Mutex<Option<Instant>>,
}

impl<N: Network> BlockSync<N> {
    /// The maximum number of block requests that await a response.
    const MAX_OUTSTANDING_BLOCK_REQUESTS: u32 =
        (MAX_BLOCK_REQUESTS as u32) * (DataBlocks::<N>::MAXIMUM_NUMBER_OF_BLOCKS as u32);
    /// The maximum number of block requests, including the answered ones that are not processed yet.
    const MAX_TOTAL_BLOCK_REQUESTS: u32 = 4 * Self::MAX_OUTSTANDING_BLOCK_REQUESTS;

    /// Initializes a new block sync module.
    pub fn new(ledger: Arc<dyn LedgerService<N>>, connection_mode: ConnectionMode) -> Self {
        // Make sync state aware of the blocks that already exist on disk at startup.
        let sync_state = SyncState::new_with_height(ledger.latest_block_height());

        Self {
            ledger,
            connection_mode,
            sync_state: RwLock::new(sync_state),
            peer_notify: Default::default(),
            response_notify: Default::default(),
            locators: Default::default(),
            requests: Default::default(),
            common_ancestors: Default::default(),
            advance_with_sync_blocks_lock: Default::default(),
            metrics: Default::default(),
            prepare_requests_lock: Default::default(),
            failed_requests: Default::default(),
            last_response_at: Default::default(),
            trusted_peers_only: false,
            stuck_since: Default::default(),
            sent_block_requests: Default::default(),
            block_fetch: OnceLock::new(),
            next_issue: AtomicU64::new(0),
            wait_logged: AtomicBool::new(false),
            held: Default::default(),
            next_height_since: Default::default(),
            second_ask_after: SECOND_ASK_AFTER,
            kept_block: Default::default(),
            kept_block_warned_at: Default::default(),
        }
    }

    /// Sets whether the node only connects to trusted peers.
    pub fn with_trusted_peers_only(self, trusted_peers_only: bool) -> Self {
        Self { trusted_peers_only, ..self }
    }

    /// Sets the fetcher that is offered each block request before it is sent: a request that it
    /// takes is not sent with the [`CommunicationService`], and a peer that it does not ask (see
    /// [`BlockFetch::not_asked`]) gets no block request. Returns `false`, and changes nothing, if
    /// a fetcher is already set.
    pub(crate) fn set_block_fetch(&self, block_fetch: Arc<dyn BlockFetch>) -> bool {
        self.block_fetch.set(block_fetch).is_ok()
    }

    /// Blocks until something about a peer changes,
    /// or block request has been fully processed (either successfully or unsuccessfully).
    ///
    /// Used by the outgoing task.
    ///
    /// # Concurrency
    /// Only one task can wait on this at a time.
    pub async fn wait_for_peer_update(&self) {
        self.peer_notify.notified().await
    }

    /// Blocks until there is a new response to a block request.
    ///
    /// Used by the incoming task.
    ///
    /// # Concurrency
    /// Only one task can wait on this at a time.
    pub async fn wait_for_block_responses(&self) {
        self.response_notify.notified().await
    }

    /// Returns `true` if the node is synced up to the latest block (within the given tolerance).
    #[inline]
    pub fn is_block_synced(&self) -> bool {
        self.sync_state.read().is_block_synced()
    }

    /// Returns the number of blocks the node is behind the greatest peer height,
    /// or `None` if no peers are connected yet.
    #[inline]
    pub fn num_blocks_behind(&self) -> Option<u32> {
        self.sync_state.read().num_blocks_behind()
    }

    /// Returns the greatest block height of any connected peer.
    #[inline]
    pub fn greatest_peer_block_height(&self) -> Option<u32> {
        self.sync_state.read().get_greatest_peer_height()
    }

    /// Returns the current sync height of this node.
    /// The sync height is always greater or equal to the ledger height.
    #[inline]
    pub fn get_sync_height(&self) -> u32 {
        self.sync_state.read().get_sync_height()
    }

    /// Returns the BFT sync mode (fast or DAG), or `None` if no BFT layer is attached.
    #[inline]
    pub fn get_bft_sync_mode(&self) -> Option<BftSyncMode> {
        self.sync_state.read().get_bft_sync_mode()
    }

    /// Sets the BFT sync mode. Should only be called by the BFT layer.
    ///
    /// # Returns
    /// The previous BFT sync mode (if any).
    #[inline]
    pub fn set_bft_sync_mode(&self, mode: BftSyncMode) -> Option<BftSyncMode> {
        self.sync_state.write().set_bft_sync_mode(mode)
    }

    /// Returns the number of blocks we requested from peers, but have not received yet.
    #[inline]
    pub fn num_outstanding_block_requests(&self) -> usize {
        self.requests.read().iter().filter(|(_, e)| !e.sync_ips().is_empty()).count()
    }

    /// The total number of block request, including the ones that have been answered already but not processed yet.
    #[inline]
    pub fn num_total_block_requests(&self) -> usize {
        self.requests.read().len()
    }

    //// Returns the latest locator height for all known peers.
    pub fn get_peer_heights(&self) -> HashMap<SocketAddr, u32> {
        self.locators.read().iter().map(|(addr, peer)| (*addr, peer.locators.latest_locator_height())).collect()
    }

    //// Returns information about all in-flight block requests.
    pub fn get_block_requests_info(&self) -> BTreeMap<u32, BlockRequestInfo> {
        self.requests
            .read()
            .iter()
            .map(|(height, request)| {
                (*height, BlockRequestInfo {
                    done: request.sync_ips().is_empty(),
                    elapsed: request.timestamp.elapsed().as_secs(),
                })
            })
            .collect()
    }

    /// Returns a summary of all in-flight requests.
    pub fn get_block_requests_summary(&self) -> BlockRequestsSummary {
        let requests = self.requests.read();
        let completed = requests.iter().filter_map(|(h, e)| if e.sync_ips().is_empty() { Some(*h) } else { None });
        let outstanding = requests.iter().filter_map(|(h, e)| if !e.sync_ips().is_empty() { Some(*h) } else { None });

        BlockRequestsSummary { completed: rangify_heights(completed), outstanding: rangify_heights(outstanding) }
    }

    pub fn get_sync_speed(&self) -> f64 {
        self.metrics.get_sync_speed()
    }
}

// Helper functions needed for testing
#[cfg(test)]
impl<N: Network> BlockSync<N> {
    /// Returns the latest block height of the given peer IP.
    fn get_peer_height(&self, peer_ip: &SocketAddr) -> Option<u32> {
        self.locators.read().get(peer_ip).map(|peer| peer.locators.latest_locator_height())
    }

    /// Returns the common ancestor for the given peer pair, if it exists.
    fn get_common_ancestor(&self, peer_a: SocketAddr, peer_b: SocketAddr) -> Option<u32> {
        self.common_ancestors.read().get(&PeerPair(peer_a, peer_b)).copied()
    }

    /// Returns the block request for the given height, if it exists.
    fn get_block_request(&self, height: u32) -> Option<SyncRequest<N>> {
        self.requests.read().get(&height).map(|e| e.request.clone())
    }

    /// Returns the timestamp of the last time the block was requested, if it exists.
    fn get_block_request_timestamp(&self, height: u32) -> Option<Instant> {
        self.requests.read().get(&height).map(|e| e.timestamp)
    }
}

impl<N: Network> BlockSync<N> {
    /// Returns the block locators.
    #[inline]
    pub fn get_block_locators(&self) -> Result<BlockLocators<N>> {
        // Retrieve the latest block height.
        let latest_height = self.ledger.latest_block_height();

        // Initialize the recents map.
        // TODO: generalize this for RECENT_INTERVAL > 1, or remove this comment if we hardwire that to 1
        let mut recents = IndexMap::with_capacity(NUM_RECENT_BLOCKS);
        // Retrieve the recent block hashes.
        for height in latest_height.saturating_sub((NUM_RECENT_BLOCKS - 1) as u32)..=latest_height {
            recents.insert(height, self.ledger.get_block_hash(height)?);
        }

        // Initialize the checkpoints map.
        let mut checkpoints = IndexMap::with_capacity((latest_height / CHECKPOINT_INTERVAL + 1).try_into()?);
        // Retrieve the checkpoint block hashes.
        for height in (0..=latest_height).step_by(CHECKPOINT_INTERVAL as usize) {
            checkpoints.insert(height, self.ledger.get_block_hash(height)?);
        }

        // Construct the block locators.
        BlockLocators::new(recents, checkpoints)
    }

    /// Returns up to `max_num_sync_ips` of `sync_peers`, randomly sampled, that are still connected,
    /// are not `at_limit`, and serve `heights`, or `None` if fewer than
    /// min(`max_num_sync_ips`, `sync_peers.len()`) do, so that a chunk that needs cross-checking
    /// waits rather than going to fewer peers. Call it while holding `prepare_requests_lock`.
    fn select_sync_ips(
        &self,
        sync_peers: &IndexMap<SocketAddr, BlockLocators<N>>,
        heights: Range<u32>,
        max_num_sync_ips: usize,
        at_limit: impl Fn(&SocketAddr) -> bool,
    ) -> Option<IndexSet<SocketAddr>> {
        let locators = self.locators.read();
        let sync_ips: IndexSet<_> = sync_peers
            .keys()
            .filter(|ip| !at_limit(ip) && locators.get(*ip).is_some_and(|peer| peer.can_serve(heights.clone())))
            .copied()
            .sample(&mut rand::rng(), max_num_sync_ips)
            .into_iter()
            .collect();
        (sync_ips.len() >= max_num_sync_ips.min(sync_peers.len()).max(1)).then_some(sync_ips)
    }

    /// Removes the `inserted` requests of a chunk that will not be sent, and queues the chunk's
    /// `requests` for re-issue.
    fn abandon_chunk(&self, inserted: &[(u32, PrepareSyncRequest<N>)], requests: &[(u32, PrepareSyncRequest<N>)]) {
        {
            let mut outstanding = self.requests.write();
            for (height, _) in inserted {
                outstanding.remove(height);
            }
        }
        self.requeue_requests(requests);
    }

    /// Queues prepared block requests that were not sent for re-issue, except heights that are
    /// already requested.
    fn requeue_requests(&self, requests: &[(u32, PrepareSyncRequest<N>)]) {
        let outstanding: Vec<u32> = {
            let outstanding = self.requests.read();
            requests.iter().map(|(height, _)| *height).filter(|height| outstanding.contains_key(height)).collect()
        };
        let mut failed_requests = self.failed_requests.lock();
        for (height, (hash, previous_hash, _)) in requests {
            if !outstanding.contains(height) {
                failed_requests.insert(*height, (*hash, *previous_hash));
            }
        }
    }

    /// Returns the peers that have reached this node's share of their block request `limit` at
    /// `now`, each with when its oldest request within the interval leaves it.
    fn capped_peers(&self, limit: Option<(usize, Duration)>, now: Instant) -> HashMap<SocketAddr, Instant> {
        let Some((limit, interval)) = limit else {
            return HashMap::new();
        };
        let max_requests = max_block_requests_per_peer(limit);
        self.sent_block_requests
            .lock()
            .iter()
            .filter_map(|(peer_ip, sent)| {
                let expired = sent.partition_point(|at| now.duration_since(*at) >= interval);
                (sent.len() - expired >= max_requests).then(|| (*peer_ip, sent[expired] + interval))
            })
            .collect()
    }

    /// Forgets the block requests sent before the interval of the peers' block request `limit`
    /// that ends at `now`.
    fn forget_expired_block_requests(&self, limit: Option<(usize, Duration)>, now: Instant) {
        let Some((_, interval)) = limit else {
            return;
        };
        self.sent_block_requests.lock().retain(|_, sent| {
            while sent.front().is_some_and(|at| now.duration_since(*at) >= interval) {
                sent.pop_front();
            }
            !sent.is_empty()
        });
    }

    /// Returns when a chunk for `heights` that no `sync_peers` took can be sent, if it waits only for
    /// `capped` peers: all of the sync peers are still connected and serve `heights`. `capped` holds
    /// the peers at the block request limit (see [`Self::capped_peers`]) and those that the fetcher
    /// does not ask (see [`BlockFetch::not_asked`]), each with when it frees up. The chunk can be
    /// sent when enough of them have, to make up the min(`max_num_sync_ips`, `sync_peers.len()`)
    /// peers [`Self::select_sync_ips`] needs.
    fn deferred_request_slot(
        &self,
        sync_peers: &IndexMap<SocketAddr, BlockLocators<N>>,
        heights: Range<u32>,
        max_num_sync_ips: usize,
        capped: &HashMap<SocketAddr, Instant>,
    ) -> Option<Instant> {
        let locators = self.locators.read();
        if !sync_peers.keys().all(|ip| locators.get(ip).is_some_and(|peer| peer.can_serve(heights.clone()))) {
            return None;
        }
        let mut slots: Vec<_> = sync_peers.keys().filter_map(|ip| capped.get(ip)).copied().collect();
        slots.sort_unstable();
        let num_free = sync_peers.len() - slots.len();
        let num_to_free = max_num_sync_ips.min(sync_peers.len()).max(1).checked_sub(num_free)?;
        slots.get(num_to_free.checked_sub(1)?).copied()
    }

    /// Sends a chunk of block requests, staying below the peers' block request `limit` (see
    /// [`CommunicationService::block_request_limit`]) and leaving out the peers that the fetcher does
    /// not ask (see [`BlockFetch::not_asked`]). A chunk that is not sent is queued for re-issue.
    async fn send_block_requests<C: CommunicationService>(
        &self,
        communication: &C,
        sync_peers: &IndexMap<SocketAddr, BlockLocators<N>>,
        requests: &[(u32, PrepareSyncRequest<N>)],
        limit: Option<(usize, Duration)>,
    ) -> ChunkOutcome {
        let (start_height, max_num_sync_ips) = match requests.first() {
            Some((height, (_, _, max_num_sync_ips))) => (*height, *max_num_sync_ips),
            None => {
                warn!("Block sync failed - no block requests");
                return ChunkOutcome::NotSent;
            }
        };

        // Calculate the end height.
        let end_height = start_height.saturating_add(requests.len() as u32);

        let heights = start_height..end_height;
        let now = Instant::now();
        // The fetcher is asked before `prepare_requests_lock` is taken: it has a lock of its own.
        let not_asked = self.block_fetch.get().map(|block_fetch| block_fetch.not_asked()).unwrap_or_default();

        // Hold `prepare_requests_lock` (shared with remove_peer), so that selecting peers that are
        // still connected and inserting the requests are atomic.
        let (sync_ips, issue) = {
            let _prepare_requests_lock = self.prepare_requests_lock.lock();
            // The peers that get no block request now, each with the later of its two times.
            let mut capped = self.capped_peers(limit, now);
            for (peer_ip, until) in &not_asked {
                capped.entry(*peer_ip).and_modify(|slot| *slot = (*slot).max(*until)).or_insert(*until);
            }
            let at_limit = |ip: &SocketAddr| capped.contains_key(ip);
            let Some(sync_ips) = self.select_sync_ips(sync_peers, heights.clone(), max_num_sync_ips, at_limit) else {
                let inclusive_end = end_height.saturating_sub(1);
                self.requeue_requests(requests);
                if let Some(slot) = self.deferred_request_slot(sync_peers, heights, max_num_sync_ips, &capped) {
                    let num_not_asked = sync_peers.keys().filter(|ip| not_asked.contains_key(*ip)).count();
                    let or_not_asked =
                        if num_not_asked > 0 { ", or the block fetcher does not ask them now" } else { "" };
                    trace!(
                        "Deferring block requests for heights {start_height}-{inclusive_end}: peers reached their block request limit{or_not_asked}"
                    );
                    // Say once that block sync pauses, unless the wait is short.
                    let wait = slot.saturating_duration_since(now);
                    if wait >= MIN_LOGGED_REQUEST_WAIT && !self.wait_logged.swap(true, Ordering::Relaxed) {
                        let limited = self.capped_peers(limit, now);
                        let num_at_limit = sync_peers.keys().filter(|ip| limited.contains_key(*ip)).count();
                        debug!(
                            "Block sync waits {wait:.1?} before it requests block {start_height}: of its {} sync peer(s), {num_at_limit} reached their block request limit and the block fetcher does not ask {num_not_asked} now",
                            sync_peers.len()
                        );
                    }
                    return ChunkOutcome::Deferred(slot);
                }
                trace!(
                    "Skipping block request batch for heights {start_height}-{inclusive_end}: too few prepared peers can still serve it"
                );
                // Prepare the batch again from the peers connected now.
                self.peer_notify.notify_one();
                return ChunkOutcome::NotSent;
            };

            // With a fetcher the wait goes on (see `wait_logged`).
            if self.block_fetch.get().is_none() {
                self.wait_logged.store(false, Ordering::Relaxed);
            }

            // Insert the chunk of block requests (still holding lock so remove_peer cannot run).
            let issue = self.next_issue.fetch_add(1, Ordering::Relaxed);
            for (i, (height, (hash, previous_hash, _))) in requests.iter().enumerate() {
                // Insert the block request into the sync pool using the sync IPs from the last block request in the chunk.
                if let Err(err) = self.insert_block_request(*height, (*hash, *previous_hash, sync_ips.clone()), issue) {
                    let err = err.context(format!("Failed to insert block request for height {height}"));
                    warn!("{}", flatten_error(&err));
                    self.abandon_chunk(&requests[..i], requests);
                    return ChunkOutcome::NotSent;
                }
            }
            (sync_ips, issue)
        };

        debug!("Sending {len} block requests to peer(s) at {peers:?}", len = requests.len(), peers = sync_ips);

        /* Send the block request to the peers */

        // Construct the message.
        let message = C::prepare_block_request(start_height, end_height);

        // Send the message to the peers.
        let mut tasks = Vec::with_capacity(sync_ips.len());
        for sync_ip in sync_ips {
            // A fetcher that takes the request answers for it from here on.
            let block_fetch = self.block_fetch.get();
            if block_fetch.is_some_and(|block_fetch| block_fetch.fetch(sync_ip, start_height, end_height, issue)) {
                continue;
            }
            // The peers' block request limit counts messages: a request the fetcher took is not one.
            if limit.is_some() {
                self.sent_block_requests.lock().entry(sync_ip).or_default().push_back(now);
            }
            let sender = communication.send(sync_ip, message.clone()).await;
            let task = tokio::spawn(async move {
                // Ensure the request is sent successfully.
                match sender {
                    Some(sender) => {
                        if let Err(err) = sender.await {
                            warn!("Failed to send block request to peer '{sync_ip}': {err}");
                            false
                        } else {
                            true
                        }
                    }
                    None => {
                        warn!("Failed to send block request to peer '{sync_ip}': no such peer");
                        false
                    }
                }
            });

            tasks.push(task);
        }

        // Wait for all sends to finish at the same time.
        for result in futures::future::join_all(tasks).await {
            let success = match result {
                Ok(success) => success,
                Err(err) => {
                    error!("tokio join error: {err}");
                    false
                }
            };

            // If sending fails for any peer, remove the block request from the sync pool.
            if !success {
                self.abandon_chunk(requests, requests);
                return ChunkOutcome::NotSent;
            }
        }
        ChunkOutcome::Sent
    }

    /// Handles timeouts, checks if block sync is possible, prepares block requests,
    /// and sends them via the given [`CommunicationService`]. Returns the earlier of two times,
    /// if there is one: when a peer's block request limit, or the fetcher, next allows a request
    /// that had to wait, and when a second peer is next due for the block that block sync needs
    /// next (see `Self::ask_another_peer_for_the_next_height`).
    ///
    /// Callers typically call this in a loop after waiting for peer updates until that time, or
    /// at most `MAX_SYNC_INTERVAL`.
    pub async fn try_issuing_block_requests<C: CommunicationService>(&self, communication: &C) -> Option<Instant> {
        let next_request_slot = self.issue_block_requests(communication).await;
        self.warn_if_stuck(Instant::now());
        next_request_slot
    }

    /// Issues block requests (see [`Self::try_issuing_block_requests`]).
    async fn issue_block_requests<C: CommunicationService>(&self, communication: &C) -> Option<Instant> {
        self.handle_block_request_timeouts();

        // Clients fetch the tip even while within the validator sync tolerance.
        if self.connection_mode == ConnectionMode::Gateway && self.is_block_synced() {
            trace!("Node is already synced. Will not issue new block requests");
            self.no_chunk_waited();
            return None;
        }

        if !self.sync_state.read().can_issue_new_block_requests() && self.failed_requests.lock().is_empty() {
            trace!("Nothing to sync. Will not issue new block requests");
            return None;
        }

        let limit = communication.block_request_limit();
        let now = Instant::now();
        self.forget_expired_block_requests(limit, now);
        let batches = self.prepare_block_requests();
        let mut next_request_slot = None;

        if batches.is_empty() {
            // Failed requests that wait for a peer are reported by `prepare_block_requests`.
            if self.num_total_block_requests() == 0 && self.failed_requests.lock().is_empty() {
                debug!(
                    "Not block synced yet, and there are no outstanding block requests or \
                 new block requests to send"
                );
            }
        } else {
            let chunk_size = DataBlocks::<N>::MAXIMUM_NUMBER_OF_BLOCKS as usize;
            for (block_requests, sync_peers) in batches {
                for (i, requests) in block_requests.chunks(chunk_size).enumerate() {
                    let outcome = self.send_block_requests(communication, &sync_peers, requests, limit).await;
                    if outcome != ChunkOutcome::Sent {
                        if let ChunkOutcome::Deferred(slot) = outcome {
                            next_request_slot = [next_request_slot, Some(slot)].into_iter().flatten().min();
                        }
                        // Queue the rest of the batch for re-issue.
                        let rest = ((i + 1) * chunk_size).min(block_requests.len());
                        self.requeue_requests(&block_requests[rest..]);
                        break;
                    }
                    tokio::time::sleep(BLOCK_REQUEST_BATCH_DELAY).await;
                }
            }
        }
        // A peer that takes one request at a time has every pass send a chunk and defer the next:
        // that is one wait.
        if next_request_slot.is_none() {
            self.no_chunk_waited();
        }
        // After the chunks: a peer that is free gets a chunk that waited for it first.
        let second_ask_slot = self.ask_another_peer_for_the_next_height();
        [next_request_slot, second_ask_slot].into_iter().flatten().min()
    }

    /// Notes, on a node with a fetcher, that a pass deferred no chunk: the wait that was logged
    /// is over (see `wait_logged`).
    fn no_chunk_waited(&self) {
        if self.block_fetch.get().is_some() {
            self.wait_logged.store(false, Ordering::Relaxed);
        }
    }

    /// Asks one more peer for the block at the height that block sync needs next, if a fetcher
    /// works on its request and the height has had no block for [`SECOND_ASK_AFTER`]: that long
    /// since its time began and since its last second ask (see `next_height_since`). Every block
    /// above waits for that one, and a peer may send it as slowly as the fetcher lets it. Returns
    /// when the request is next due, if it is one that can be asked again.
    ///
    /// Only a request with one peer, on which the fetcher works, is asked again: not one that
    /// was sent as a message, and not one that goes to several peers for a cross-check. The
    /// second peer is one that serves the height, that the fetcher asks now, and that has no
    /// task of the request: of those the one with the fewest tasks that the fetcher takes. Each
    /// is offered to the fetcher only, for that one height, and taken out of the request again
    /// if the fetcher does not take it, as it does not take a peer without a link.
    pub(crate) fn ask_another_peer_for_the_next_height(&self) -> Option<Instant> {
        let block_fetch = self.block_fetch.get()?;
        // Read with nothing locked: the sync state and the ledger, then the fetcher's own lock.
        let current_height = self.retention_height();
        let next_height = current_height.saturating_add(1);
        let heights = next_height..next_height.saturating_add(1);
        let fetching = block_fetch.fetching();

        let now = Instant::now();
        let (first_peer, issue) = {
            let requests = self.requests.read();
            let request = requests.get(&next_height)?;
            let first_peer = request.sole_peer_without_block().filter(|ip| fetching.contains(&(*ip, request.issue)))?;
            (first_peer, request.issue)
        };
        let next = self.note_next_height(next_height, now);
        let due = next.asked_again_at.unwrap_or(next.since) + self.second_ask_after;
        if now < due {
            return Some(due);
        }

        // The peers that can be the second, those with the fewest tasks first. The first peer
        // is not among them: it has a task of the request.
        let (sync_peers, _) = self.find_sync_peers_inner(current_height, Some(next_height))?;
        let not_asked = block_fetch.not_asked();
        let num_tasks = |peer_ip: &SocketAddr| fetching.iter().filter(|(ip, _)| ip == peer_ip).count();
        let mut candidates: Vec<SocketAddr> = sync_peers
            .into_keys()
            .filter(|ip| !not_asked.contains_key(ip) && !fetching.contains(&(*ip, issue)))
            .collect();
        candidates.shuffle(&mut rand::rng());
        candidates.sort_by_cached_key(num_tasks);

        let mut asked_again_at = None;
        for second_peer in candidates {
            {
                // Hold `prepare_requests_lock` (shared with remove_peer), so that a peer that
                // is removed is not put on the request after its requests were released.
                let _prepare_requests_lock = self.prepare_requests_lock.lock();
                let is_served =
                    self.locators.read().get(&second_peer).is_some_and(|peer| peer.can_serve(heights.clone()));
                if !is_served {
                    continue;
                }
                // The request may have changed since it was judged.
                let mut requests = self.requests.write();
                let request = requests.get_mut(&next_height).filter(|request| request.issue == issue);
                let Some(request) = request.filter(|request| request.sole_peer_without_block() == Some(first_peer))
                else {
                    break;
                };
                request.sync_ips_mut().insert(second_peer);
                request.asked_again_at = Some(Instant::now());
                asked_again_at = request.asked_again_at;
            }
            // The fetcher is offered the peer with nothing locked.
            if block_fetch.fetch(second_peer, heights.start, heights.end, issue) {
                debug!(
                    "Asking '{second_peer}' too for block {next_height}: none in {}s ('{first_peer}' is asked)",
                    next.since.elapsed().as_secs()
                );
                break;
            }
            // Not taken: off the request again, with no message and no DEBUG line of a removal.
            self.take_peer_off_block_requests(&second_peer, heights.clone(), Some(issue));
        }
        let asked_again_at = asked_again_at?;
        if let Some(next) = self.next_height_since.lock().as_mut().filter(|next| next.height == next_height) {
            next.asked_again_at = Some(asked_again_at);
        }
        Some(asked_again_at + self.second_ask_after)
    }

    /// Returns what is kept in `next_height_since` for `next_height`, and starts its time at
    /// `now` if another height or none was kept.
    fn note_next_height(&self, next_height: u32, now: Instant) -> NextHeight {
        let mut kept = self.next_height_since.lock();
        match *kept {
            Some(next) if next.height == next_height => next,
            _ => {
                let next = NextHeight { height: next_height, since: now, asked_again_at: None };
                *kept = Some(next);
                next
            }
        }
    }

    /// Inserts a new block response from the given peer IP.
    ///
    /// Returns an error if the block was malformed, or we already received a different block for this height.
    /// This function also removes all block requests from the given peer IP on failure.
    ///
    /// Note, that this only queues the response. After this, you most likely want to call `Self::try_advancing_block_synchronization`.
    ///
    #[inline]
    pub fn insert_block_responses(
        &self,
        peer_ip: SocketAddr,
        blocks: Vec<Block<N>>,
        latest_consensus_version: Option<ConsensusVersion>,
    ) -> Result<(), InsertBlockResponseError<N>> {
        // Attempt to insert the block responses, and break if we encounter an error.
        let result = 'outer: {
            let Some(last_height) = blocks.as_slice().last().map(|b| b.height()) else {
                break 'outer Err(InsertBlockResponseError::EmptyBlockResponse);
            };

            let expected_consensus_version =
                N::CONSENSUS_VERSION(last_height).map_err(InsertBlockResponseError::Other)?;

            if let Err(error) =
                Self::check_consensus_version(expected_consensus_version, latest_consensus_version, last_height)
            {
                break 'outer Err(error);
            }

            // Insert the candidate blocks into the sync pool.
            for block in blocks {
                if let Err(error) = self.insert_block_response(&mut self.requests.write(), peer_ip, block) {
                    break 'outer Err(error);
                }
            }

            Ok(())
        };

        // On failure, remove all block requests to the peer.
        if result.is_err() {
            self.remove_block_requests_to_peer(&peer_ip);
        }

        // Return the result.
        result
    }

    /// Checks the consensus version a peer has at `last_height` against the `expected` one, if
    /// possible. This check is only enabled after nodes have reached V12.
    fn check_consensus_version(
        expected: ConsensusVersion,
        peer_version: Option<ConsensusVersion>,
        last_height: u32,
    ) -> Result<(), InsertBlockResponseError<N>> {
        if expected < ConsensusVersion::V12 {
            return Ok(());
        }
        let Some(peer_version) = peer_version else {
            return Err(InsertBlockResponseError::NoConsensusVersion);
        };
        match peer_version.cmp(&expected) {
            cmp::Ordering::Equal => Ok(()),
            cmp::Ordering::Greater => Err(InsertBlockResponseError::ConsensusVersionAhead {
                peer_version,
                expected_version: expected,
                last_height,
            }),
            cmp::Ordering::Less => Err(InsertBlockResponseError::ConsensusVersionBehind {
                peer_version,
                expected_version: expected,
                last_height,
            }),
        }
    }

    /// Inserts a block that `peer_ip` served for its block request of `issue` (see
    /// [`BlockFetch::fetch`]), with the peer's consensus `version` at the height of the block.
    ///
    /// `wire_bytes` is the length of the item that brought the block.
    ///
    /// Changes nothing if the request for the block is not the one of `issue` or no longer awaits
    /// `peer_ip` (it was removed, or issued again), or if block sync has no room for the block
    /// (see [`Self::has_room_for_fetched_block`]): the block is then dropped unchecked, which
    /// says nothing against the peer. Otherwise this is [`Self::insert_block_responses`] for one
    /// block, which removes all block requests to the peer on failure.
    pub(crate) fn insert_fetched_block(
        &self,
        peer_ip: SocketAddr,
        issue: u64,
        block: Block<N>,
        version: ConsensusVersion,
        wire_bytes: u64,
    ) -> Result<FetchedBlock, InsertBlockResponseError<N>> {
        let height = block.height();
        // Read before the requests are locked: the sync state is locked first.
        let next_height = self.retention_height().saturating_add(1);
        let result = {
            // Whether the request is still that of `issue`, and whether there is room for the
            // block, is decided under the lock that the block is inserted under.
            let mut requests = self.requests.write();
            if !requests.get(&height).is_some_and(|request| request.awaits(&peer_ip, issue)) {
                return Ok(FetchedBlock::NotAwaited);
            }
            let (held_bytes, is_at_fill) = self.held_blocks(&requests);
            if !Self::has_room(is_at_fill, height, || next_height) {
                trace!(
                    "Block {height} from '{peer_ip}' is dropped for want of room: block sync holds {} MiB of fetched blocks",
                    held_bytes >> 20
                );
                return Ok(FetchedBlock::NoRoom);
            }
            let inserted = N::CONSENSUS_VERSION(height)
                .map_err(InsertBlockResponseError::Other)
                .and_then(|expected| Self::check_consensus_version(expected, Some(version), height))
                .and_then(|()| self.insert_block_response(&mut requests, peer_ip, block));
            if inserted.is_ok()
                && let Some(request) = requests.get_mut(&height)
            {
                // The first block completes a request that was asked again: the block of the
                // other peer is no longer awaited.
                if request.asked_again_at.is_some() && !request.sync_ips().is_empty() {
                    request.sync_ips_mut().clear();
                    debug!("Block {height} came from '{peer_ip}' after a second ask");
                }
                // The bytes of a block that another peer brought before stay as they are.
                if request.wire_bytes == 0 {
                    request.wire_bytes = wire_bytes;
                    // With this block, block sync may be at its fill. Nothing else notes that.
                    let held_bytes = held_bytes.saturating_add(wire_bytes);
                    self.held.is_at_fill(held_bytes);
                    self.held.most_bytes.fetch_max(held_bytes, Ordering::Relaxed);
                }
            }
            inserted
        };
        if result.is_err() {
            self.remove_block_requests_to_peer(&peer_ip);
        }
        result.map(|()| FetchedBlock::Taken)
    }

    /// The bytes of the fetched blocks that `requests` hold (see [`MAX_HELD_BLOCK_BYTES`]).
    fn held_block_bytes(requests: &BTreeMap<u32, OutstandingRequest<N>>) -> u64 {
        requests.values().map(|request| request.wire_bytes).sum()
    }

    /// The bytes of the fetched blocks that `requests`, which the caller has locked, hold, and
    /// whether block sync is at its fill of them (see [`HeldBlocks::is_at_fill`]). The planner,
    /// the room rule of the fetch tasks and the insert all ask here.
    fn held_blocks(&self, requests: &BTreeMap<u32, OutstandingRequest<N>>) -> (u64, bool) {
        let held_bytes = Self::held_block_bytes(requests);
        (held_bytes, self.held.is_at_fill(held_bytes))
    }

    /// Whether block sync, which needs `next_height()` next, has room for a fetched block at
    /// `height`: it is not at its fill (see [`Self::held_blocks`]), or the block is the one it
    /// needs next, or below that. Block sync advances only by the block it needs next, so there
    /// is always room for that one. A validator reads blocks below it again when it has cleared
    /// its pending blocks.
    fn has_room(is_at_fill: bool, height: u32, next_height: impl FnOnce() -> u32) -> bool {
        !is_at_fill || height <= next_height()
    }

    /// The bytes of the fetched blocks that block sync holds, if it is at its fill of them (see
    /// [`Self::held_blocks`]). It never is without a fetcher.
    fn fill_of_fetched_blocks(&self) -> Option<u64> {
        self.block_fetch.get()?;
        let (held_bytes, is_at_fill) = self.held_blocks(&self.requests.read());
        is_at_fill.then_some(held_bytes)
    }

    /// Whether block sync has room for a fetched block at `height` now (see [`Self::has_room`]).
    /// A fetch task asks this for each block: the height of the ledger is read only at the fill.
    /// That height lags while a block is added: until the add is over, the block after that one
    /// has no room at the fill.
    pub(crate) fn has_room_for_fetched_block(&self, height: u32) -> bool {
        // The requests are unlocked again before the sync state is locked.
        let (_, is_at_fill) = self.held_blocks(&self.requests.read());
        Self::has_room(is_at_fill, height, || self.retention_height().saturating_add(1))
    }

    /// Handles the peer's reply that it cannot serve `request`, and releases the peer's requests
    /// in the range for re-issue.
    ///
    /// A `Pruned` reply raises the peer's floor. A `NotYet` reply lowers the peer's tip cap, if the
    /// request was sent after the peer's locators last changed; otherwise the reply may predate
    /// them. Replies carry no request ID, so a late reply to a request that was issued again is
    /// judged by when the new request was sent.
    pub fn insert_block_unavailable(&self, peer_ip: SocketAddr, request: BlockRequest, status: BlockResponseStatus) {
        self.block_unavailable(peer_ip, None, request, status)
    }

    /// As [`Self::insert_block_unavailable`], for the block request of `issue` (see
    /// [`BlockFetch::fetch`]): this releases only the heights that are still requested for `issue`,
    /// and learns nothing of the peer if the first height of `request` is not one of them.
    pub(crate) fn insert_fetched_block_unavailable(
        &self,
        peer_ip: SocketAddr,
        issue: u64,
        request: BlockRequest,
        status: BlockResponseStatus,
    ) {
        self.block_unavailable(peer_ip, Some(issue), request, status)
    }

    /// Handles the peer's reply that it cannot serve `request`: of `issue`, if one is given.
    fn block_unavailable(
        &self,
        peer_ip: SocketAddr,
        issue: Option<u64>,
        request: BlockRequest,
        status: BlockResponseStatus,
    ) {
        let BlockRequest { start_height, end_height } = request;
        debug!("Peer '{peer_ip}' cannot serve blocks {start_height}..{end_height} ({status:?})");

        let sent_at = self
            .requests
            .read()
            .get(&start_height)
            .filter(|request| request.sync_ips().contains(&peer_ip))
            .filter(|request| issue.is_none_or(|issue| request.issue == issue))
            .map(|request| request.timestamp);
        // The reply to a request that is no longer that of `issue` says nothing of the peer now.
        // This is read before the lock under which the release is decided: if the request is
        // issued again in between, what is learnt is still a floor or a tip that the peer reported.
        let says_of_peer = issue.is_none() || sent_at.is_some();
        if says_of_peer && let Some(peer) = self.locators.write().get_mut(&peer_ip) {
            match status {
                BlockResponseStatus::Blocks => {}
                BlockResponseStatus::Pruned { oldest_retained } => peer.floor = peer.floor.max(oldest_retained),
                BlockResponseStatus::NotYet { latest_height } => {
                    if sent_at.is_some_and(|sent_at| peer.locators_at <= sent_at) {
                        peer.tip_cap = Some(peer.tip_cap.map_or(latest_height, |cap| cap.min(latest_height)));
                    }
                }
            }
        }
        self.remove_block_requests_to_peer_in(&peer_ip, start_height..end_height, issue);
    }

    /// Releases the block requests of `issue` (see [`BlockFetch::fetch`]) to `peer_ip` in `heights`
    /// that have no response from it. The next pass of the request loop requests a height again if
    /// no other peer was asked for it. A request that was issued again since is not released.
    pub(crate) fn release_block_requests(&self, peer_ip: SocketAddr, issue: u64, heights: Range<u32>) {
        self.remove_block_requests_to_peer_in(&peer_ip, heights, Some(issue));
    }

    /// Removes `peer_ip` as [`Self::handle_block_request_timeouts`] removes a peer whose block
    /// request timed out, if a block in `heights` is still awaited from it for the block request
    /// of `issue` (see [`BlockFetch::fetch`]): the fetcher of that request gave it up, because
    /// the peer let it run out. Every block request to the peer is released, and it gets no
    /// other until its next block locators.
    ///
    /// The peer is removed whatever else it answered in the last `BLOCK_REQUEST_TIMEOUT`.
    pub(crate) fn fetch_ran_out(&self, peer_ip: SocketAddr, issue: u64, heights: Range<u32>) {
        // The lock on the requests is not held into `remove_peer`. A request that is issued in
        // between is released with the others of the peer.
        if self.awaits_fetched_blocks(peer_ip, issue, heights.clone()) {
            debug!("Peer '{peer_ip}' let the fetch of blocks {}..{} run out", heights.start, heights.end);
            self.remove_peer(&peer_ip);
        }
    }

    /// Returns whether a block in `heights` is still awaited from `peer_ip` for the block request
    /// of `issue` (see [`BlockFetch::fetch`]).
    pub(crate) fn awaits_fetched_blocks(&self, peer_ip: SocketAddr, issue: u64, heights: Range<u32>) -> bool {
        self.requests.read().range(heights).any(|(_, request)| request.awaits(&peer_ip, issue))
    }

    /// Returns the next block for the given `next_height` if the request is complete,
    /// or `None` otherwise. This does not remove the block from the `responses` map.
    #[inline]
    pub fn peek_next_block(&self, next_height: u32) -> Option<Block<N>> {
        self.peek_next_response(next_height).map(|(block, _)| block)
    }

    /// Returns the next block (see [`Self::peek_next_block`]) and the peer that sent it.
    fn peek_next_response(&self, next_height: u32) -> Option<(Block<N>, SocketAddr)> {
        // Determine if the request is complete:
        // either there is no request for `next_height`, or the request has no peer socket addresses left.
        if let Some(entry) = self.requests.read().get(&next_height) {
            let is_complete = entry.sync_ips().is_empty();
            if !is_complete {
                return None;
            }

            // If the request is complete, return the block from the responses, if there is one.
            if entry.response.is_none() {
                warn!("Request for height {next_height} is complete but no response exists");
            }
            entry.response.clone()
        } else {
            None
        }
    }

    /// Attempts to advance synchronization by processing completed block responses.
    ///
    /// Returns true, if new blocks were added to the ledger.
    ///
    /// A block that fails is removed, so that its height is requested again. If the block is invalid
    /// or fails the ledger check, the peer that sent it is removed with its other blocks, and the
    /// error names it.
    ///
    /// Two check errors give no verdict on the block, for a reason of this node. The pass ends at
    /// such a block and returns no error, and the block stays buffered with its sender and the
    /// blocks after it:
    /// - `TimestampInFuture`: the timestamp of the block is after the clock of this node. The pass
    ///   holds the block. No pass checks it while the clock is before that timestamp, and the
    ///   first pass after that checks it again. No timer starts that pass: the caller runs one at
    ///   the next block response, or after its own timeout.
    /// - `CommitmentsTreeUnavailable`: the record commitments tree is not ready, and no build of it
    ///   runs. The ledger builds it only when the node starts again. Each pass checks the block
    ///   again, and logs an error that says to restart the node.
    ///
    /// Such a block is no progress for [`Self::stuck_for`].
    ///
    /// # Usage
    /// This is only called in [`Client::try_block_sync`] and should not be called concurrently by multiple tasks.
    /// Validators do not call this function, and instead invoke
    /// [`snarkos_node_bft::Sync::try_advancing_block_synchronization`] which also updates the BFT state.
    #[inline]
    pub async fn try_advancing_block_synchronization(&self) -> Result<bool, AdvanceBlockSyncError> {
        self.try_advancing_block_synchronization_at(unix_timestamp_now).await
    }

    /// Attempts to advance synchronization (see [`Self::try_advancing_block_synchronization`]).
    /// `clock` returns the Unix timestamp of the clock of this node.
    async fn try_advancing_block_synchronization_at(
        &self,
        clock: impl Fn() -> i64,
    ) -> Result<bool, AdvanceBlockSyncError> {
        // Acquire the lock to ensure this function is called only once at a time.
        // If the lock is already acquired, return early.
        //
        // Note: This lock should not be needed anymore as there is only one place we call it from,
        // but we keep it for now out of caution.
        // TODO(kaimast): remove this eventually.
        let Ok(_lock) = self.advance_with_sync_blocks_lock.try_lock() else {
            trace!("Skipping attempt to advance block synchronziation as it is already in progress");
            return Ok(false);
        };

        // Start with the current height.
        let mut current_height = self.ledger.latest_block_height();
        let start_height = current_height;
        trace!(
            "Try advancing with block responses (at block {current_height}, current sync speed is {})",
            self.get_sync_speed()
        );

        loop {
            let next_height = current_height + 1;

            let Some((block, peer_ip)) = self.peek_next_response(next_height) else {
                break;
            };

            // Ensure the block height matches.
            if block.height() != next_height {
                warn!("Block height mismatch: expected {}, found {}", current_height + 1, block.height());
                break;
            }

            // The check of a block from the future cannot pass before the clock reaches its
            // timestamp. The ledger makes the same comparison, after the costly part of the check.
            // Hazard: with another comparison than the one of the ledger, a block can stay held
            // after the ledger accepts it.
            let hash = block.hash();
            let current_timestamp = clock();
            let held_timestamp =
                self.kept_block.lock().as_ref().filter(|kept| kept.hash == hash).and_then(|kept| kept.timestamp);
            if let Some(timestamp) = held_timestamp.filter(|timestamp| *timestamp > current_timestamp) {
                self.log_held_block(Instant::now(), next_height, timestamp, current_timestamp);
                break;
            }

            let ledger = self.ledger.clone();

            let result = tokio::task::spawn_blocking(move || {
                let ledger_update = match ledger.begin_ledger_update() {
                    Ok(update) => update,
                    Err(BeginLedgerUpdateError::ShuttingDown) => {
                        info!("BlockSync cannot advance the ledger any more. The node is shutting down.");
                        return Ok(AdvanceStep::ShuttingDown);
                    }
                };

                if ledger.latest_block_height() >= next_height {
                    debug!("Skipping a block at height {next_height}. The ledger already advanced",);
                    return Ok(AdvanceStep::AlreadyAdvanced);
                }

                // Try to check the next block and advance to it.
                let block = match ledger_update.check_next_block(block) {
                    Ok(block) => block,
                    Err(CheckBlockError::TimestampInFuture { timestamp, current_timestamp }) => {
                        return Ok(AdvanceStep::FromFuture { timestamp, current_timestamp });
                    }
                    // The ledger waits in the check while a build runs, so no build runs for each
                    // cause. Hazard: a new cause of a build that can still finish must not give
                    // `BuildEnded`.
                    Err(CheckBlockError::CommitmentsTreeUnavailable { cause, .. }) => match cause {
                        CommitmentsBuildError::Failed { .. }
                        | CommitmentsBuildError::Stopped
                        | CommitmentsBuildError::NotRunning { .. } => return Ok(AdvanceStep::BuildEnded(cause)),
                    },
                    Err(err) => {
                        let is_block_fault = err.is_block_fault();
                        let error = err.into_anyhow();
                        return Err(match is_block_fault {
                            true => AdvanceBlockSyncError::InvalidBlock { height: next_height, peer_ip, error },
                            false => AdvanceBlockSyncError::FailedCheck { height: next_height, peer_ip, error },
                        });
                    }
                };

                ledger_update.advance_to_next_block(&block).with_context(|| {
                    format!(
                        "Failed to advance to next block (height: {height}, hash: {hash})",
                        height = block.height(),
                        hash = block.hash(),
                    )
                })?;

                Ok(AdvanceStep::Advanced)
            })
            .await
            .unwrap_or_else(|err| {
                let error = anyhow!("The check of the block stopped: {err}");
                Err(AdvanceBlockSyncError::FailedCheck { height: next_height, peer_ip, error })
            });

            // Remember the block if the pass keeps it, and forget the block of the last check.
            *self.kept_block.lock() = match &result {
                Ok(AdvanceStep::FromFuture { timestamp, .. }) => Some(KeptBlock { hash, timestamp: Some(*timestamp) }),
                Ok(AdvanceStep::BuildEnded(_)) => Some(KeptBlock { hash, timestamp: None }),
                _ => None,
            };

            let step = match result {
                Ok(step) => step,
                Err(error) => {
                    warn!("{error}");
                    self.remove_block_response(next_height);
                    if let AdvanceBlockSyncError::InvalidBlock { peer_ip, .. }
                    | AdvanceBlockSyncError::FailedCheck { peer_ip, .. } = &error
                    {
                        self.remove_peer(peer_ip);
                        self.remove_block_responses_from(*peer_ip);
                    }
                    self.set_sync_height(current_height);
                    return Err(error);
                }
            };

            match step {
                // Only count successful advances.
                AdvanceStep::Advanced => self.count_request_completed(),
                AdvanceStep::AlreadyAdvanced => {}
                AdvanceStep::ShuttingDown => {
                    self.remove_block_response(next_height);
                    break;
                }
                // The pass ends, and the block stays buffered.
                AdvanceStep::FromFuture { timestamp, current_timestamp } => {
                    self.log_held_block(Instant::now(), next_height, timestamp, current_timestamp);
                    break;
                }
                AdvanceStep::BuildEnded(cause) => {
                    self.log_ended_build(Instant::now(), next_height, cause);
                    break;
                }
            }

            // Remove the block response.
            self.remove_block_response(next_height);

            // Update the latest height.
            current_height = next_height;
        }

        if current_height > start_height {
            self.set_sync_height(current_height);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Returns `true`, and records `now`, if the last warning of a block that block sync keeps
    /// buffered is at least `KEPT_BLOCK_WARNING_INTERVAL` old at `now`.
    fn is_kept_block_warning_due(&self, now: Instant) -> bool {
        let mut warned_at = self.kept_block_warned_at.lock();
        let is_due = warned_at.is_none_or(|at| now.saturating_duration_since(at) >= KEPT_BLOCK_WARNING_INTERVAL);
        if is_due {
            *warned_at = Some(now);
        }
        is_due
    }

    /// Logs at `now` that block sync holds the block at `height`, whose `timestamp` is after
    /// `current_timestamp`, the clock of this node: a warning if one is due (see
    /// [`Self::is_kept_block_warning_due`]), and a debug line otherwise.
    fn log_held_block(&self, now: Instant, height: u32, timestamp: i64, current_timestamp: i64) {
        let line = format!(
            "Block sync holds block {height} and checks it again later - The timestamp of the block is {} s after \
             the clock of this node. Check that the clock of this node is synchronized",
            timestamp.saturating_sub(current_timestamp)
        );
        match self.is_kept_block_warning_due(now) {
            true => warn!("{line}"),
            false => debug!("{line}"),
        }
    }

    /// Logs at `now` that block sync cannot add the block at `height`, because the record
    /// commitments tree is not ready and no build of it runs, for `cause`: an error if a warning is
    /// due (see [`Self::is_kept_block_warning_due`]), and a debug line otherwise.
    fn log_ended_build(&self, now: Instant, height: u32, cause: CommitmentsBuildError) {
        let line = format!(
            "Block sync cannot add block {height}: the record commitments tree is not ready, and no build of it runs. \
             Restart the node to build it - {}",
            flatten_error(anyhow::Error::new(cause))
        );
        match self.is_kept_block_warning_due(now) {
            true => error!("{line}"),
            false => debug!("{line}"),
        }
    }
}

impl<N: Network> BlockSync<N> {
    /// Returns the sync peers with their latest heights, and their minimum common ancestor, if the node can sync.
    /// This function returns peers that are consistent with each other, and have a block height
    /// that is greater than the ledger height of this node.
    ///
    /// # Locking
    /// This will read-lock `common_ancestors` and `sync_state`, but not at the same time.
    pub fn find_sync_peers(&self) -> Option<(IndexMap<SocketAddr, u32>, u32)> {
        // Retrieve the current sync height.
        let current_height = self.get_sync_height();

        if let Some((sync_peers, min_common_ancestor)) = self.find_sync_peers_inner(current_height, None) {
            // Map the locators into the latest height.
            let sync_peers =
                sync_peers.into_iter().map(|(ip, locators)| (ip, locators.latest_locator_height())).collect();
            // Return the sync peers and their minimum common ancestor.
            Some((sync_peers, min_common_ancestor))
        } else {
            None
        }
    }

    /// Updates the block locators and common ancestors for the given peer IP.
    ///
    /// This function does not need to check that the block locators are well-formed,
    /// because that is already done in [`BlockLocators::new()`], as noted in [`BlockLocators`].
    ///
    /// This function does **not** check
    /// that the block locators are consistent with the peer's previous block locators or other peers' block locators.
    ///
    /// `oldest_retained` is the oldest block the peer reported it serves, if it did. The recorded
    /// floor only rises while the peer is connected.
    pub fn update_peer_locators(
        &self,
        peer_ip: SocketAddr,
        locators: &BlockLocators<N>,
        oldest_retained: Option<u32>,
    ) -> Result<()> {
        let connection_mode = self.connection_mode;
        // -- First, update the locators entry for the given peer IP. --
        // We perform this update atomically, and drop the lock as soon as we are done with the update.
        match self.locators.write().entry(peer_ip) {
            hash_map::Entry::Occupied(mut e) => {
                let peer = e.get_mut();
                peer.floor = peer.floor.max(oldest_retained.unwrap_or(0));

                // Return early if the block locators did not change.
                if peer.locators == *locators {
                    return Ok(());
                }

                let old_height = peer.locators.latest_locator_height();
                let new_height = locators.latest_locator_height();

                if old_height > new_height {
                    debug!("Block height for peer {peer_ip} decreased from {old_height} to {new_height}",);
                }
                peer.locators = locators.clone();
                peer.locators_at = Instant::now();
                peer.tip_cap = None;
            }
            hash_map::Entry::Vacant(e) => {
                e.insert(PeerLocators {
                    locators: locators.clone(),
                    locators_at: Instant::now(),
                    floor: oldest_retained.unwrap_or(0),
                    tip_cap: None,
                });
            }
        }

        // -- Second, compute the common ancestor with this node. --
        let new_local_ancestor = {
            let mut ancestor = 0;
            // Attention: Please do not optimize this loop, as it performs fork-detection. In addition,
            // by iterating upwards, it also early-terminates malicious block locators at the *first* point
            // of bifurcation in their ledger history, which is a critical safety guarantee provided here.
            for (height, hash) in locators.clone().into_iter() {
                if let Ok(ledger_hash) = self.ledger.get_block_hash(height) {
                    match ledger_hash == hash {
                        true => ancestor = height,
                        false => {
                            warn!(
                                "[{connection_mode}] Detected fork between this node and peer \"{peer_ip}\" at height {height}"
                            );
                            break;
                        }
                    }
                }
            }
            ancestor
        };

        // -- Third, compute the common ancestor with every other peer, and determine if this peer is forked from others. --
        // Do not hold write lock to `common_ancestors` here, because this can take a while with many peers.
        let ancestor_updates: Vec<_> = self
            .locators
            .read()
            .iter()
            .filter_map(|(other_ip, other)| {
                // Skip if the other peer is the given peer.
                if other_ip == &peer_ip {
                    return None;
                }
                // Compute the common ancestor with the other peer.
                let mut ancestor = 0;
                for (height, hash) in other.locators.clone().into_iter() {
                    if let Some(expected_hash) = locators.get_hash(height) {
                        match expected_hash == hash {
                            true => ancestor = height,
                            false => {
                                debug!(
                                    "[{connection_mode}] Detected fork between peers \"{other_ip}\" and \"{peer_ip}\" at height {height}"
                                );
                                break;
                            }
                        }
                    }
                }

                Some((PeerPair(peer_ip, *other_ip), ancestor))
            })
            .collect();

        // -- Forth, update the map of common ancestors. --
        // Scope the lock, so it is dropped before locking `sync_state`.
        {
            let mut common_ancestors = self.common_ancestors.write();
            common_ancestors.insert(PeerPair(DUMMY_SELF_IP, peer_ip), new_local_ancestor);

            for (peer_pair, new_ancestor) in ancestor_updates.into_iter() {
                common_ancestors.insert(peer_pair, new_ancestor);
            }
        }

        // -- Finally, update sync state. --
        if let Some(greatest_peer_height) =
            self.locators.read().values().map(|peer| peer.locators.latest_locator_height()).max()
        {
            let mut sync_state = self.sync_state.write();
            sync_state.set_greatest_peer_height(greatest_peer_height);
        } else {
            error!("Got new block locators but greatest peer height is zero.");
        }

        // Even if the greatest peer height did not change, we still received new block locators
        // that the sync loop might need to proceed.
        self.peer_notify.notify_one();

        Ok(())
    }

    /// TODO (howardwu): Remove the `common_ancestor` entry. But check that this is safe
    ///  (that we don't rely upon it for safety when we re-connect with the same peer).
    /// Removes the peer from the sync pool, if they exist.
    pub fn remove_peer(&self, peer_ip: &SocketAddr) {
        trace!("Removing peer {peer_ip} from block sync");

        // Ensure no new block requests are issued to this peer, while it is disconnecting.
        let _prepare_requests_lock = self.prepare_requests_lock.lock();

        // Remove the locators entry for the given peer IP.
        self.locators.write().remove(peer_ip);
        // Remove all common ancestor entries for this peers.
        self.common_ancestors.write().retain(|pair, _| !pair.contains(peer_ip));
        // Drop the last-response timestamp so a reconnecting peer starts fresh.
        self.last_response_at.lock().remove(peer_ip);
        // Remove all block requests to the peer.
        self.remove_block_requests_to_peer(peer_ip);

        {
            // Do not lock sync state and locators at the same time.
            let max_height = self.locators.read().values().map(|peer| peer.locators.latest_locator_height()).max();
            let mut sync_state = self.sync_state.write();

            // Update sync state, because the greatest peer height may have decreased.
            if let Some(greatest_peer_height) = max_height {
                sync_state.set_greatest_peer_height(greatest_peer_height);
            } else {
                // There are no more peers left.
                sync_state.clear_greatest_peer_height();
            }
        }

        // Notify the sync loop that something changed.
        self.peer_notify.notify_one();
    }
}

// Helper type for prepare_block_requests
pub type BlockRequestBatch<N> = (Vec<(u32, PrepareSyncRequest<N>)>, IndexMap<SocketAddr, BlockLocators<N>>);

impl<N: Network> BlockSync<N> {
    /// Returns a list of block requests and the sync peers, if the node needs to sync.
    ///
    /// You usually want to call `remove_timed_out_block_requests` before invoking this function.
    ///
    /// # Returns
    /// * An empty vector, if there is no work to be done.
    /// * Otherwise, a vector of block request batches, each with a contiguous range of heights.
    ///
    /// # Concurrency
    /// This should be called by at most one task at a time.
    ///
    /// # Usage
    ///  - For validators, the primary spawns exactly one task that periodically calls
    ///    `bft::Sync::try_issuing_block_requests`. There is no possibility of concurrent calls to it.
    ///  - For clients, `Client::initialize_sync` spawn exactly one task that periodically calls
    ///    `Client::try_issuing_block_requests` which calls this function.
    ///  - Provers do not call this function.
    ///
    /// Block request limits do not change the sync peers; they only decide which of them get each
    /// chunk, and when (see [`Self::send_block_requests`]).
    fn prepare_block_requests(&self) -> Vec<BlockRequestBatch<N>> {
        let _block_requests_lock = self.prepare_requests_lock.lock();

        // Used to print more information when we max out on requests.
        let print_requests = || {
            if tracing::enabled!(tracing::Level::TRACE) {
                let summary = self.get_block_requests_summary();

                if summary.completed.is_empty() {
                    trace!("There are no completed requests that have not been processed yet.");
                } else {
                    trace!("The following requests are complete but not processed yet: {:?}", summary.completed);
                }

                if summary.outstanding.is_empty() {
                    trace!("There are no outstanding requests.");
                } else {
                    trace!("The following requests are still outstanding: {:?}", summary.outstanding);
                }
            }
        };

        // Do not hold lock here as, currently, `find_sync_peers_inner` can take a while.
        let current_height = self.retention_height();
        let tips = self.peer_tips();

        // While block sync is at its fill of fetched blocks, a pass requests one chunk at most,
        // and only from the height it needs next (see `MAX_HELD_BLOCK_BYTES`).
        let next_height = current_height.saturating_add(1);
        let only_next_height = self.requests_only(next_height);
        let most_new_blocks =
            if only_next_height { DataBlocks::<N>::MAXIMUM_NUMBER_OF_BLOCKS as u32 } else { u32::MAX };

        // Determine if there are any failed requests that need to be re-issued.
        //
        // The entries are only removed once the requests are successfully re-issued.
        let mut failed_requests = self.failed_requests.lock();

        // Ensure none of the failed requests are obsolete.
        while let Some(height) = failed_requests.keys().next()
            && *height <= current_height
        {
            failed_requests.pop_first();
        }
        // Drop the failed requests above every height a peer advertises. A peer that advertises
        // those heights brings them back as new requests.
        let advertised_tip = tips.map_or(0, |(_, advertised_tip)| advertised_tip);
        failed_requests.split_off(&advertised_tip.saturating_add(1));

        // Re-issue the remaining failed requests.
        if !failed_requests.is_empty() {
            // Convert the set of failed requests into one or multiple continuous ranges.
            let iter = failed_requests.iter();
            let mut batches: VecDeque<Vec<(u32, _, _)>> = VecDeque::new();

            for (height, (hash, previous_hash)) in iter {
                if let Some(prev_batch) = batches.back_mut() {
                    if let Some((last_height, _, _)) = prev_batch.last()
                        && *last_height + 1 != *height
                    {
                        // We need to start a new batch.
                        batches.push_back(vec![(*height, *hash, *previous_hash)]);
                    } else {
                        // We can add the request to the current batch.
                        prev_batch.push((*height, *hash, *previous_hash));
                    }
                } else {
                    // First batch.
                    batches.push_back(vec![(*height, *hash, *previous_hash)]);
                }
            }

            let mut result = vec![];
            while let Some(batch) = batches.pop_front() {
                // SAFETY: Batches are guaranteed to be non-empty.
                let start_height = batch.first().unwrap().0;
                let end_height = batch.last().unwrap().0 + 1;

                // Re-issue from the first height not already requested, up to the end of the batch.
                // The heights before it are outstanding, so they leave the failed requests.
                let start = self.first_unrequested_height(start_height);
                for height in start_height..start.min(end_height) {
                    failed_requests.remove(&height);
                }
                let max_new_blocks_to_request = end_height.saturating_sub(start);
                if max_new_blocks_to_request == 0 {
                    continue;
                }
                // The requests above the next height stay queued while block sync holds its fill.
                if only_next_height && start != next_height {
                    continue;
                }
                let max_new_blocks_to_request = max_new_blocks_to_request.min(most_new_blocks);
                // No peer serves `start`, so `find_sync_peers_inner` would find no sync peers.
                if tips.is_some_and(|(served_tip, _)| served_tip < start) {
                    continue;
                }
                trace!("Trying to re-issue failed block requests {start}..{end_height}");

                let Some((sync_peers, min_common_ancestor)) = self.find_sync_peers_inner(current_height, Some(start))
                else {
                    // The requests stay queued until a peer that serves `start` connects.
                    debug!("Cannot re-request blocks {start}..{end_height}: no connected peer serves them");
                    continue;
                };

                // Retrieve the greatest block height of any connected peer.
                let Some(greatest_peer_height) = sync_peers.values().map(|l| l.latest_locator_height()).max() else {
                    // This should never happen because `sync_peers` is guaranteed to be non-empty.
                    error!(
                        "Cannot re-request blocks because no or not enough peers with sufficient height are connected"
                    );
                    return result;
                };

                // (Try to) construct the requests.
                let requests = self.construct_requests(
                    &sync_peers,
                    start,
                    min_common_ancestor,
                    max_new_blocks_to_request,
                    greatest_peer_height,
                );

                // Only remove from failed_requests the heights we actually re-issued.
                // (If construct_requests returned empty we must not drop these failed requests.)
                for (height, _) in &requests {
                    failed_requests.remove(height);
                }

                if !requests.is_empty() {
                    result.push((requests, sync_peers));
                }
            }

            // If no batch was re-issued, fall through to new requests.
            if !result.is_empty() {
                return result;
            }
        }

        // Ensure to not exceed the maximum number of outstanding block requests.
        let max_outstanding_block_requests = Self::MAX_OUTSTANDING_BLOCK_REQUESTS;

        // Ensure there is a finite bound on the number of block respnoses we receive, that have not been processed yet.
        let max_total_requests = Self::MAX_TOTAL_BLOCK_REQUESTS;

        let max_new_blocks_to_request = max_outstanding_block_requests
            .saturating_sub(self.num_outstanding_block_requests() as u32)
            .min(most_new_blocks);

        // The first height to request: the next one this node needs, or the first above it not
        // already requested.
        let start_height = self.first_unrequested_height(next_height);
        // The total request cap does not apply to a gap below a requested height: the answered
        // requests above the gap leave the map only once the gap is filled.
        let fills_gap = self.requests.read().last_key_value().is_some_and(|(height, _)| start_height < *height);

        // Prepare the block requests and sync peers, or returns an empty result if there is nothing to request.
        if only_next_height && start_height != next_height {
            // The next height is requested, and block sync holds its fill of fetched blocks.
            vec![]
        } else if !fills_gap && self.num_total_block_requests() >= max_total_requests as usize {
            trace!(
                "We are already requested at least {max_total_requests} blocks that have not been fully processed yet. Will not issue more."
            );

            print_requests();
            vec![]
        } else if max_new_blocks_to_request == 0 {
            trace!(
                "Already reached the maximum number of outstanding blocks ({max_outstanding_block_requests}). Will not issue more."
            );

            print_requests();
            vec![]
        } else if let Some((served_tip, advertised_tip)) = tips.filter(|&(served_tip, advertised_tip)| {
            served_tip < start_height && (current_height < served_tip || served_tip < advertised_tip)
        }) {
            // Every block a peer serves is in the ledger or requested, and a peer is ahead of this
            // node, e.g. at the tip while the tip block is in flight. This check must precede
            // `find_sync_peers_inner`: no peer serves `start_height`, so it finds no sync peers, and
            // the final branch logs on every call.
            if served_tip < advertised_tip {
                trace!(
                    "Every block up to {served_tip}, the latest any peer serves, is in the ledger or requested, but peers advertise blocks up to {advertised_tip}"
                );
            }
            vec![]
        } else if let Some((sync_peers, min_common_ancestor)) =
            self.find_sync_peers_inner(current_height, Some(start_height))
        {
            // Retrieve the greatest block height of any connected peer.
            // We do not need to update the sync state here, as that already happens when the block locators are received.
            let greatest_peer_height = sync_peers.values().map(|l| l.latest_locator_height()).max().unwrap_or(0);

            // Construct the list of block requests.
            let requests = self.construct_requests(
                &sync_peers,
                start_height,
                min_common_ancestor,
                max_new_blocks_to_request,
                greatest_peer_height,
            );

            if !requests.is_empty() {
                trace!(
                    "Generated new block requests for the following heights: {}",
                    rangify_heights(requests.iter().map(|(h, _)| *h))
                );
            }

            vec![(requests, sync_peers)]
        } else if self.requests.read().is_empty() {
            // This can happen during a race condition where the node just finished syncing.
            // It does not make sense to log or change the sync status here.
            // Checking the sync status here also does not make sense, as the node might as well have switched back
            //  from `synced` to `syncing` between calling `find_sync_peers_inner` and this line.

            vec![]
        } else {
            // No sync peers were found for the next height to request: no peer ahead serves it, or
            // too few of them share a common ancestor above the ledger height.
            trace!("No new blocks can be requested, but there are still outstanding requests.");

            print_requests();
            vec![]
        }
    }

    /// Should only be called by validators when they successfully process a block request.
    /// (for other nodes this will be automatically called internally)
    ///
    /// TODO(kaimast): remove this public function once the sync logic is fully unified `BlockSync`.
    pub fn count_request_completed(&self) {
        self.metrics.count_request_completed();
    }

    /// Returns `true` if a request can still progress from `height`: one for the next block, or
    /// one still awaiting a response. Answered requests above a gap do not count. Nor does the
    /// request for the next block while block sync keeps its block buffered without a verdict
    /// (see [`KeptBlock`]): the ledger does not add that block yet.
    fn can_progress(&self, height: u32) -> bool {
        let requests = self.requests.read();
        let is_kept = |block: &Block<N>| self.kept_block.lock().as_ref().is_some_and(|kept| kept.hash == block.hash());
        requests
            .get(&height.saturating_add(1))
            .is_some_and(|request| !request.response.as_ref().is_some_and(|(block, _)| is_kept(block)))
            || requests.values().any(|r| r.response.is_none() && !r.sync_ips().is_empty())
    }

    /// Returns how long block sync has been stuck because the peers ahead of this node no longer
    /// serve the next block it needs, or `None` if it is not stuck now.
    ///
    /// The stuck predicate holds when no request can still progress, every peer ahead of this node
    /// reports a floor above that block, and these peers are a strict majority of the peers that
    /// sent locators. Unless the node only connects to trusted peers, at least
    /// `MINIMUM_NUMBER_OF_PEERS` peers must have sent locators, so that a lone peer cannot claim a
    /// far-ahead tip.
    ///
    /// The clock starts at a sample where the predicate holds. It restarts when the node's height
    /// changes, a request can progress, a peer ahead serves the next block, or no peer is ahead. It
    /// keeps running while the peers ahead fail only the majority or minimum-peer rule. Block sync
    /// counts as stuck at a sample where the predicate holds, once it has held for
    /// `STUCK_SYNC_GRACE` in total since the clock started.
    pub fn stuck_for(&self) -> Option<Duration> {
        self.stuck_for_at(Instant::now())
    }

    /// Returns how long block sync has been stuck at `now` (see [`Self::stuck_for`]).
    fn stuck_for_at(&self, now: Instant) -> Option<Duration> {
        self.update_stuck_clock(&mut self.stuck_since.lock(), now)
    }

    /// Updates the clock in `stuck_since` with a sample at `now`, and returns how long block sync
    /// has been stuck (see [`Self::stuck_for`]).
    fn update_stuck_clock(&self, stuck_since: &mut Option<StuckSince>, now: Instant) -> Option<Duration> {
        let height = self.retention_height();
        let (num_peers, num_ahead, ahead_serves_next) = {
            let locators = self.locators.read();
            let ahead = || locators.values().filter(|peer| peer.locators.latest_locator_height() > height);
            (locators.len(), ahead().count(), ahead().any(|peer| peer.floor <= height.saturating_add(1)))
        };
        let not_stuck = num_ahead == 0 || ahead_serves_next || self.can_progress(height);
        if not_stuck || stuck_since.is_some_and(|since| since.height != height) {
            *stuck_since = None;
        }
        let holds = !not_stuck
            && num_ahead * 2 > num_peers
            && (self.trusted_peers_only || num_peers >= MINIMUM_NUMBER_OF_PEERS);
        if stuck_since.is_none() {
            if !holds {
                return None;
            }
            *stuck_since =
                Some(StuckSince { at: now, height, held: Duration::ZERO, last_sample: (now, true), warned_at: None });
        }
        let since = stuck_since.as_mut()?;
        let (last_at, last_held) = since.last_sample;
        if last_held {
            since.held += now.saturating_duration_since(last_at);
        }
        since.last_sample = (now, holds);
        (holds && since.held >= STUCK_SYNC_GRACE).then(|| now.saturating_duration_since(since.at))
    }

    /// Warns that block sync cannot progress once it is stuck (see [`Self::stuck_for`]), then at
    /// most every `STUCK_SYNC_WARNING_INTERVAL` while the node's height does not advance.
    fn warn_if_stuck(&self, now: Instant) {
        let mut stuck_since = self.stuck_since.lock();
        if self.update_stuck_clock(&mut stuck_since, now).is_none() {
            return;
        }
        let Some(since) = stuck_since.as_mut() else {
            return;
        };
        if since.warned_at.is_some_and(|at| now.saturating_duration_since(at) < STUCK_SYNC_WARNING_INTERVAL) {
            return;
        }
        since.warned_at = Some(now);
        let hint = match self.connection_mode {
            ConnectionMode::Router => {
                "Connect to a peer that serves it with `--peers`, or restart the node to sync from the CDN."
            }
            ConnectionMode::Gateway => "Restart the node to sync from the CDN, or restore a ledger snapshot.",
        };
        warn!(
            "Block sync cannot progress: the peers ahead of this node no longer serve block {}. {hint}",
            since.height.saturating_add(1)
        );
    }

    /// Returns the higher of the ledger and sync heights. The sync height can lag the ledger, e.g.
    /// after CDN sync.
    fn retention_height(&self) -> u32 {
        self.ledger.latest_block_height().max(self.get_sync_height())
    }

    /// Whether a pass of the request loop requests only the chunk from `next_height`, the height
    /// that block sync needs next: it is at its fill of fetched blocks (see
    /// [`Self::fill_of_fetched_blocks`]). Logs once for each stay at the fill.
    fn requests_only(&self, next_height: u32) -> bool {
        let Some(held_bytes) = self.fill_of_fetched_blocks() else {
            self.held.fill_logged.store(false, Ordering::Relaxed);
            return false;
        };
        if !self.held.fill_logged.swap(true, Ordering::Relaxed) {
            debug!(
                "Block sync holds {} MiB of fetched blocks: it requests only block {next_height} ({} MiB at most so far)",
                held_bytes >> 20,
                self.held.most_bytes.load(Ordering::Relaxed) >> 20
            );
        }
        true
    }

    /// Set the sync height to a the given value.
    /// This is a no-op if `new_height` is equal or less to the current sync height.
    pub fn set_sync_height(&self, new_height: u32) {
        // Scope state lock to avoid locking state and metrics at the same time.
        let fully_synced = {
            let mut state = self.sync_state.write();
            state.set_sync_height(new_height);
            !state.can_issue_new_block_requests()
        };

        if fully_synced {
            self.metrics.mark_fully_synced();
        }

        // While block sync is at its fill of fetched blocks, only the request loop makes room:
        // its pass drops the blocks that the ledger has, and requests the height needed next. A
        // validator calls this as it takes blocks, also when the height does not rise, and
        // nothing else wakes its request loop then.
        if self.fill_of_fetched_blocks().is_some() {
            self.peer_notify.notify_one();
        }
    }

    /// Inserts a block request for the given height.
    ///
    /// With a single task issuing block requests, a height should not already be in the requests
    /// map: heights in `failed_requests` were removed from `requests` when added there, and
    /// `construct_requests` skips heights already in `requests`. If this returns "already in
    /// requests map", logging the existing entry (e.g. has response? peers still in locators?)
    /// may help diagnose why the height was included in the batch.
    fn insert_block_request(
        &self,
        height: u32,
        (hash, previous_hash, sync_ips): SyncRequest<N>,
        issue: u64,
    ) -> Result<()> {
        // Ensure the block request does not already exist.
        self.check_block_request(height)?;
        // Ensure the sync IPs are not empty.
        ensure!(!sync_ips.is_empty(), "Cannot insert a block request with no sync IPs");
        // Insert the block request.
        self.requests.write().insert(height, OutstandingRequest {
            request: (hash, previous_hash, sync_ips),
            timestamp: Instant::now(),
            issue,
            response: None,
            wire_bytes: 0,
            asked_again_at: None,
        });
        Ok(())
    }

    /// Inserts the given block response, after checking that the request exists and the response is well-formed.
    /// On success, this function removes the peer IP from the request sync peers and inserts the response.
    /// `requests` is the map of `self.requests`, which the caller has locked.
    fn insert_block_response(
        &self,
        requests: &mut BTreeMap<u32, OutstandingRequest<N>>,
        peer_ip: SocketAddr,
        block: Block<N>,
    ) -> Result<(), InsertBlockResponseError<N>> {
        // Retrieve the block height.
        let height = block.height();

        if self.ledger.contains_block_height(height) {
            return Err(InsertBlockResponseError::BlockSyncAlreadyAdvanced { height });
        }

        let Some(entry) = requests.get_mut(&height) else {
            return Err(InsertBlockResponseError::NoSuchRequest { height });
        };

        // Retrieve the request entry for the candidate block.
        let (expected_hash, expected_previous_hash, sync_ips) = &entry.request;
        let request_timestamp = entry.timestamp;

        // Ensure the candidate block hash matches the expected hash.
        if let Some(expected_hash) = expected_hash
            && block.hash() != *expected_hash
        {
            return Err(InsertBlockResponseError::InvalidBlockHash {
                height,
                peer_ip,
                expected_hash: *expected_hash,
                actual_hash: block.hash(),
            });
        }
        // Ensure the previous block hash matches if it exists.
        if let Some(expected_previous_hash) = expected_previous_hash
            && block.previous_hash() != *expected_previous_hash
        {
            return Err(InsertBlockResponseError::InvalidPreviousBlockHash {
                height,
                peer_ip,
                expected: *expected_previous_hash,
                actual: block.previous_hash(),
            });
        }
        // Ensure the sync pool requested this block from the given peer.
        if !sync_ips.contains(&peer_ip) {
            return Err(InsertBlockResponseError::WrongSyncPeer { height, peer_ip });
        }

        // Remove the peer IP from the request entry.
        entry.sync_ips_mut().swap_remove(&peer_ip);

        if let Some((existing_block, _)) = &entry.response {
            // If the candidate block was already present, ensure it is the same block.
            if block != *existing_block {
                return Err(InsertBlockResponseError::MalformedBlock { height, peer_ip });
            }
        } else {
            entry.response = Some((block.clone(), peer_ip));
        }

        trace!("Received a new and valid block response for height {height}");

        // Record that this peer is actively responding, and the latest request it answered.
        // Used by `handle_block_request_timeouts` to avoid banning peers that are slow but making progress.
        let now = Instant::now();
        self.last_response_at
            .lock()
            .entry(peer_ip)
            .and_modify(|(received_at, answered_at)| {
                *received_at = now;
                *answered_at = (*answered_at).max(request_timestamp);
            })
            .or_insert((now, request_timestamp));

        // Notify the sync loop that something changed.
        self.response_notify.notify_one();

        Ok(())
    }

    /// Checks that a block request for the given height does not already exist.
    fn check_block_request(&self, height: u32) -> Result<()> {
        // Ensure the block height is not already in the ledger.
        if self.ledger.contains_block_height(height) {
            bail!("Failed to add block request, as block {height} exists in the ledger");
        }
        // Ensure the block height is not already requested.
        if self.requests.read().contains_key(&height) {
            bail!("Failed to add block request, as block {height} exists in the requests map");
        }

        Ok(())
    }

    /// Removes the block responses that `peer_ip` sent and that are not processed yet, with their
    /// requests. The request loop then requests those heights as new requests.
    fn remove_block_responses_from(&self, peer_ip: SocketAddr) {
        self.requests.write().retain(|_, request| !matches!(request.response, Some((_, sender)) if sender == peer_ip));
        self.peer_notify.notify_one();
    }

    /// Removes the block request and response for the given height
    /// This may only be called after `peek_next_block`, which checked if the request for the given height was complete.
    ///
    /// Precondition: This may only be called after `peek_next_block` has returned `Some`,
    /// which has checked if the request for the given height is complete
    /// and there is a block with the given `height` in the `responses` map.
    pub fn remove_block_response(&self, height: u32) {
        // Remove the request entry for the given height.
        if let Some(e) = self.requests.write().remove(&height) {
            trace!(
                "Block request for height {height} was completed in {}ms (sync speed is {})",
                e.timestamp.elapsed().as_millis(),
                self.get_sync_speed()
            );

            // Notify the sending task that less requests are in-flight.
            self.peer_notify.notify_one();
        }
    }

    /// Removes all block requests for the given peer IP.
    ///
    /// This is used when disconnecting from a peer or when a peer sends invalid block responses.
    fn remove_block_requests_to_peer(&self, peer_ip: &SocketAddr) {
        trace!("Block sync is removing all block requests to peer {peer_ip}...");
        self.remove_block_requests_to_peer_in(peer_ip, 0..u32::MAX, None);
    }

    /// As [`Self::take_peer_off_block_requests`], with a DEBUG line of the heights.
    fn remove_block_requests_to_peer_in(&self, peer_ip: &SocketAddr, range: Range<u32>, issue: Option<u64>) {
        let (heights, num_removed) = self.take_peer_off_block_requests(peer_ip, range, issue);
        if !heights.is_empty() {
            debug!(
                "Removed outstanding block requests to peer '{peer_ip}' at heights: {}. {num_removed} were fully removed.",
                rangify_heights(heights),
            );
        }
    }

    /// Takes the peer off the block requests in `range`: only those of `issue`, if one is given.
    /// A request that is left with no peer and no block is removed and marked as failed, to be
    /// requested again. Returns the heights of the requests that awaited a block from the peer,
    /// and how many of those were removed.
    fn take_peer_off_block_requests(
        &self,
        peer_ip: &SocketAddr,
        range: Range<u32>,
        issue: Option<u64>,
    ) -> (Vec<u32>, usize) {
        let mut heights = vec![];
        let mut removed_requests = vec![];

        // Remove the peer IP from the requests map. If any request entry is now empty,
        // and its corresponding response entry is also empty, then remove that request entry altogether.
        self.requests.write().retain(|height, e| {
            if !range.contains(height) || issue.is_some_and(|issue| e.issue != issue) {
                return true;
            }
            let had_peer = e.sync_ips_mut().swap_remove(peer_ip);

            if had_peer && e.response.is_none() {
                trace!("Removed outstanding block request to peer {peer_ip} at height {height}");
                heights.push(*height);
            }

            // Only remove requests that were sent to this peer, that have no other peer that can respond instead,
            // and that were not completed yet.
            let retain = !had_peer || !e.sync_ips().is_empty() || e.response.is_some();
            if !retain {
                // Record the request to be re-issued.
                let (hash, previous_hash, _) = &e.request;
                removed_requests.push((*height, (*hash, *previous_hash)));
            }
            retain
        });

        let num_removed = removed_requests.len();
        // Mark all requests that were removed as failed.
        if !removed_requests.is_empty() {
            let mut failed_requests = self.failed_requests.lock();
            for (height, e) in removed_requests.into_iter() {
                let prev = failed_requests.insert(height, e);
                if prev.is_some() {
                    warn!(
                        "Failed to mark block request at height {height} as failed, as it already exists in the failed requests map"
                    );
                }
            }
            drop(failed_requests);
            // Wake the request loop to re-issue them.
            self.peer_notify.notify_one();
        }

        // No need to remove responses here, because requests with responses will be retained.
        (heights, num_removed)
    }

    /// Removes block requests that have timed out, i.e, requests we sent that did not receive a response in time.
    ///
    /// Timed-out requests will be marked as "failed" and re-issued on the next call to `prepare_block_requests`.
    pub fn handle_block_request_timeouts(&self) {
        // Retrieve the current block height, before anything else: the read can wait while the
        // ledger swaps in its latest block. `requests` must not be locked meanwhile, nor the
        // snapshots below taken long before the time that the requests are judged by.
        let current_height = self.ledger.latest_block_height();

        // Snapshot, before locking `requests`, the peers that responded within `BLOCK_REQUEST_TIMEOUT`
        // and the latest timestamp of any request each one answered. A request is not timed out, even
        // if its own timer has elapsed, while an assigned peer is responsive and has not answered a
        // request sent after it — the peer is keeping up with a backlog and timing this request out
        // would just churn it through `failed_requests` and lose its place in the queue. A peer that
        // answered a later request has skipped this one.
        let responsive_peers: HashMap<SocketAddr, Instant> = {
            let last_response_at = self.last_response_at.lock();
            let now = Instant::now();
            last_response_at
                .iter()
                .filter_map(|(peer, (received_at, answered_at))| {
                    (now.duration_since(*received_at) <= BLOCK_REQUEST_TIMEOUT).then_some((*peer, *answered_at))
                })
                .collect()
        };

        // The requests that a fetcher still works on. Its task is the clock of each: it gives up a
        // request that makes no progress, and releases it or says that the peer let it run out
        // (see `Self::fetch_ran_out`). The rule above does not fit them: a
        // link carries several replies at once and gives their blocks one at a time, so a block of
        // a later request arrives while an earlier one is still read.
        let fetching = self.block_fetch.get().map(|block_fetch| block_fetch.fetching()).unwrap_or_default();

        // Avoid locking `locators` and `requests` at the same time.
        let (timed_out_requests, peers_to_ban) = {
            // Acquire the write lock on the requests map.
            let mut requests = self.requests.write();

            // Retrieve the current time.
            let now = Instant::now();

            // Track the number of timed out block requests (only used to print a log message).
            let mut timed_out_requests = vec![];

            // Track which peers should be banned due to unresponsiveness.
            let mut peers_to_ban: HashSet<SocketAddr> = HashSet::new();

            // Remove timed out block requests.
            requests.retain(|height, e| {
                let is_obsolete = *height <= current_height;
                // Determine if the duration since the request timestamp has exceeded the request timeout.
                // A request that was asked again counts from then: its second peer may have no task yet.
                let timer_elapsed = now.duration_since(e.last_asked_at()) > BLOCK_REQUEST_TIMEOUT;
                // Determine if the request is complete.
                let is_complete = e.sync_ips().is_empty() && e.response.is_some();
                // If any assigned peer is still actively responding and has not skipped this request, it is not stuck.
                let has_responsive_peer = e.sync_ips().iter().any(|ip| {
                    responsive_peers.get(ip).is_some_and(|answered_at| *answered_at <= e.timestamp)
                });

                // Determine if a fetcher still works on the request to one of its peers.
                let is_fetched = e.sync_ips().iter().any(|ip| fetching.contains(&(*ip, e.issue)));

                // Determine if the request has timed out.
                let is_timeout = timer_elapsed && !is_complete && !has_responsive_peer && !is_fetched;

                // Retain if this is not a timeout and is not obsolete.
                let retain = !is_timeout && !is_obsolete;

                if is_timeout {
                    trace!("Block request at height {height} has timed out: timer_elapsed={timer_elapsed}, is_complete={is_complete}, is_obsolete={is_obsolete}");

                    // Increment the number of timed out block requests.
                    let (hash, previous_hash, _) = &e.request;
                    timed_out_requests.push((*height, (*hash, *previous_hash)));
                } else if is_obsolete {
                    trace!("Block request at height {height} became obsolete (current_height={current_height})");
                }

                // If the request timed out, also remove and ban the unresponsive peers.
                if is_timeout {
                    for peer_ip in e.sync_ips().iter().filter(|ip| !responsive_peers.contains_key(*ip)) {
                        peers_to_ban.insert(*peer_ip);
                    }
                }

                retain
            });

            if !timed_out_requests.is_empty() {
                debug!(
                    "{num} block requests timed out: {list}",
                    num = timed_out_requests.len(),
                    list = rangify_heights(timed_out_requests.iter().map(|(height, _)| *height))
                );
            }

            // Say the most bytes of fetched blocks that block sync has held, once none is left.
            let most_mib = self.held.most_bytes.load(Ordering::Relaxed) >> 20;
            if most_mib > self.held.most_logged_mib.load(Ordering::Relaxed) && Self::held_block_bytes(&requests) == 0 {
                self.held.most_logged_mib.store(most_mib, Ordering::Relaxed);
                debug!("Block sync held up to {most_mib} MiB of fetched blocks");
            }

            (timed_out_requests, peers_to_ban)
        };

        // Mark the non-obsolete requests that timed out as failed.
        if !timed_out_requests.is_empty() {
            let mut failed_requests = self.failed_requests.lock();
            for (height, e) in timed_out_requests.into_iter() {
                let prev = failed_requests.insert(height, e);
                if prev.is_some() {
                    warn!(
                        "Failed to mark block request at height {height} as failed, as it already exists in the failed requests map"
                    );
                }
            }
        }

        // Remove and ban the unresponsive peers. Peers that responded recently, but skipped a request,
        // are not in this set.
        for peer_ip in peers_to_ban {
            self.remove_peer(&peer_ip);
            // TODO: Uncomment this when we have a more rigorous analysis and testing of peer banning.
            // peer_pool_handler.ip_ban_peer(peer_ip, Some("timed out on block requests"));
        }
    }

    /// Finds the peers to sync from and the shared common ancestor, starting at the give height.
    ///
    /// Unlike [`Self::find_sync_peers`] this does not only return the latest locators height, but the full BlockLocators for each peer.
    /// Returns `None` if there are no peers to sync from.
    ///
    /// With `first_needed`, the first block to request, only peers that serve it are candidates,
    /// and a peer's height is the latest height it serves (see [`PeerLocators::serving_tip`]).
    ///
    /// # Locking
    /// This function will read-lock `common_ancestors`.
    fn find_sync_peers_inner(
        &self,
        current_height: u32,
        first_needed: Option<u32>,
    ) -> Option<(IndexMap<SocketAddr, BlockLocators<N>>, u32)> {
        // Retrieve the latest ledger height.
        let latest_ledger_height = self.ledger.latest_block_height();

        // Pick a set of peers above the latest ledger height, and include their locators and heights.
        // This will sort the peers by height in descending order.
        let locators = self.locators.read();
        let candidates: Vec<_> = locators
            .iter()
            .filter_map(|(peer_ip, peer)| match first_needed {
                None => Some((peer_ip, peer, peer.locators.latest_locator_height())),
                Some(height) if peer.can_serve(height..height + 1) => Some((peer_ip, peer, peer.serving_tip())),
                Some(_) => None,
            })
            .filter(|(_, _, peer_height)| *peer_height > current_height)
            .collect();
        let candidate_locators: IndexMap<_, _> = candidates
            .into_iter()
            .sorted_by(|(_, _, a), (_, _, b)| b.cmp(a))
            .take(NUM_SYNC_CANDIDATE_PEERS)
            .map(|(peer_ip, peer, peer_height)| (*peer_ip, (peer.locators.clone(), peer_height)))
            .collect();
        drop(locators);

        // Case 0: If there are no candidate peers, return `None`.
        if candidate_locators.is_empty() {
            trace!("Found no sync peers with height greater {current_height}");
            return None;
        }

        // TODO (howardwu): Change this to the highest cumulative weight for Phase 3.
        // Case 1: If all of the candidate peers share a common ancestor below the latest ledger height,
        // then pick the peer with the highest height, and find peers (up to extra redundancy) with
        // a common ancestor above the block request range. Set the end height to their common ancestor.

        // Determine the threshold number of peers to sync from.
        let threshold_to_request = candidate_locators.len().min(REDUNDANCY_FACTOR);

        // Breaks the loop when the first threshold number of peers are found, biasing for the peer with the highest height
        // and a cohort of peers who share a common ancestor above this node's latest ledger height.
        for (idx, (peer_ip, (peer_locators, peer_height))) in candidate_locators.iter().enumerate() {
            // The other peers consistent with this one, with their heights and common ancestors.
            let mut others = vec![];
            for (other_ip, (other_locators, other_height)) in candidate_locators.iter().skip(idx + 1) {
                // Check if these two peers have a common ancestor above the latest ledger height.
                if let Some(common_ancestor) = self.common_ancestors.read().get(&PeerPair(*peer_ip, *other_ip)) {
                    // If so, then check that their block locators are consistent.
                    if *common_ancestor > latest_ledger_height && peer_locators.is_consistent_with(other_locators) {
                        others.push((*other_ip, other_locators, *other_height, *common_ancestor));
                    }
                }
            }

            let heights: Vec<_> = others.iter().map(|(_, _, height, ancestor)| (*height, *ancestor)).collect();
            let (min_common_ancestor, kept) = sync_range(*peer_height, &heights, threshold_to_request);

            // The peers we will synchronize from: this one, and the others that serve the whole range.
            let mut sync_peers = vec![(*peer_ip, peer_locators.clone())];
            sync_peers.extend(kept.into_iter().map(|i| (others[i].0, others[i].1.clone())));

            // If we have enough sync peers above the latest ledger height, finish and return them.
            if min_common_ancestor > latest_ledger_height && sync_peers.len() >= threshold_to_request {
                // Shuffle the sync peers prior to returning. This ensures the rest of the stack
                // does not rely on the order of the sync peers, and that the sync peers are not biased.
                sync_peers.shuffle(&mut rand::rng());

                // Collect into an IndexMap and return.
                return Some((sync_peers.into_iter().collect(), min_common_ancestor));
            }
        }

        // If there is not enough peers with a minimum common ancestor above the latest ledger height, return None.
        None
    }

    /// Returns the first height at or above `height` that is not already requested.
    fn first_unrequested_height(&self, height: u32) -> u32 {
        let requests = self.requests.read();
        let mut height = height;
        while requests.contains_key(&height) {
            height += 1;
        }
        height
    }

    /// Returns the greatest height any peer serves and the greatest height any peer advertises, or
    /// `None` without peers. A `NotYet` reply caps the height a peer serves below the one it
    /// advertises (see [`PeerLocators::tip_cap`]).
    fn peer_tips(&self) -> Option<(u32, u32)> {
        self.locators
            .read()
            .values()
            .map(|peer| (peer.serving_tip(), peer.locators.latest_locator_height()))
            .reduce(|(served, advertised), (s, a)| (served.max(s), advertised.max(a)))
    }

    /// Given the sync peers and their minimum common ancestor, return a list of block requests
    /// starting at `start_height` (see `first_unrequested_height`).
    ///
    /// # Returns
    /// The list of block requests, ordered by height.
    fn construct_requests(
        &self,
        sync_peers: &IndexMap<SocketAddr, BlockLocators<N>>,
        start_height: u32,
        min_common_ancestor: u32,
        max_blocks_to_request: u32,
        greatest_peer_height: u32,
    ) -> Vec<(u32, PrepareSyncRequest<N>)> {
        // If the minimum common ancestor is below the start height, then return early.
        if min_common_ancestor < start_height {
            if start_height < greatest_peer_height {
                trace!(
                    "No request to construct. Height for the next block request is {start_height}, but minimum common block locator ancestor is only {min_common_ancestor} (greatest_peer_height={greatest_peer_height})"
                );
            }
            return Default::default();
        }

        // Compute the end height for the block request.
        let end_height = (min_common_ancestor + 1).min(start_height + max_blocks_to_request);

        // Construct the block hashes to request.
        let mut request_hashes = IndexMap::with_capacity((start_height..end_height).len());
        // Track the largest number of sync IPs required for any block request in the sequence of requests.
        let mut max_num_sync_ips = 1;

        for height in start_height..end_height {
            // Ensure the current height is not in the ledger or already requested.
            if self.check_block_request(height).is_err() {
                // If the sequence of block requests is interrupted, then return early.
                // Otherwise, continue until the first start height that is new.
                match request_hashes.is_empty() {
                    true => continue,
                    false => break,
                }
            }

            // Construct the block request.
            let (hash, previous_hash, num_sync_ips, is_honest) = construct_request(height, sync_peers);

            // Handle the dishonest case.
            if !is_honest {
                // TODO (howardwu): Consider performing an integrity check on peers (to disconnect).
                warn!("Detected dishonest peer(s) when preparing block request");
                // If there are not enough peers in the dishonest case, then return early.
                if sync_peers.len() < num_sync_ips {
                    break;
                }
            }

            // Update the maximum number of sync IPs.
            max_num_sync_ips = max_num_sync_ips.max(num_sync_ips);

            // Append the request.
            request_hashes.insert(height, (hash, previous_hash));
        }

        // Construct the requests with the same sync ips.
        request_hashes
            .into_iter()
            .map(|(height, (hash, previous_hash))| (height, (hash, previous_hash, max_num_sync_ips)))
            .collect()
    }
}

/// Returns how many block requests to send a peer within the interval of its block request
/// `limit`, leaving a margin for requests that arrive closer together than they were sent.
fn max_block_requests_per_peer(limit: usize) -> usize {
    (limit.saturating_mul(3) / 4).max(1)
}

/// Returns the end of the range to request from a peer at `height`, and which of the `others` serve
/// all of it. Each of the others is given as its height and its common ancestor with the peer.
///
/// The end is the lowest common ancestor among the peers kept, and every peer kept has reached it.
/// If that leaves fewer than `threshold` peers, counting the first, the end is lowered to the
/// highest one that enough peers serve.
fn sync_range(height: u32, others: &[(u32, u32)], threshold: usize) -> (u32, Vec<usize>) {
    // Drop the peers below the end, which raises the end, until every peer kept has reached it.
    let mut kept: Vec<usize> = (0..others.len()).collect();
    let mut end = loop {
        let end = kept.iter().map(|&i| others[i].1).fold(height, u32::min);
        let num_kept = kept.len();
        kept.retain(|&i| others[i].0 >= end);
        if kept.len() == num_kept {
            break end;
        }
    };

    if kept.len() + 1 < threshold {
        // A peer serves up to the lower of its height and its common ancestor with the first.
        let mut reach: Vec<u32> = others.iter().map(|(height, ancestor)| (*height).min(*ancestor)).collect();
        reach.sort_unstable_by(|a, b| b.cmp(a));
        if let Some(&lowered) = reach.get(threshold - 2) {
            end = height.min(lowered);
            kept = (0..others.len()).filter(|&i| others[i].0.min(others[i].1) >= end).collect();
        }
    }
    (end, kept)
}

/// If any peer is detected to be dishonest in this function, it will not set the hash or previous hash,
/// in order to allow the caller to determine what to do.
fn construct_request<N: Network>(
    height: u32,
    sync_peers: &IndexMap<SocketAddr, BlockLocators<N>>,
) -> (Option<N::BlockHash>, Option<N::BlockHash>, usize, bool) {
    let mut hash = None;
    let mut hash_redundancy: usize = 0;
    let mut previous_hash = None;
    let mut is_honest = true;

    for peer_locators in sync_peers.values() {
        if let Some(candidate_hash) = peer_locators.get_hash(height) {
            match hash {
                // Increment the redundancy count if the hash matches.
                Some(hash) if hash == candidate_hash => hash_redundancy += 1,
                // Some peer is dishonest.
                Some(_) => {
                    hash = None;
                    hash_redundancy = 0;
                    previous_hash = None;
                    is_honest = false;
                    break;
                }
                // Set the hash if it is not set.
                None => {
                    hash = Some(candidate_hash);
                    hash_redundancy = 1;
                }
            }
        }
        if let Some(candidate_previous_hash) = peer_locators.get_hash(height.saturating_sub(1)) {
            match previous_hash {
                // Increment the redundancy count if the previous hash matches.
                Some(previous_hash) if previous_hash == candidate_previous_hash => (),
                // Some peer is dishonest.
                Some(_) => {
                    hash = None;
                    hash_redundancy = 0;
                    previous_hash = None;
                    is_honest = false;
                    break;
                }
                // Set the previous hash if it is not set.
                None => previous_hash = Some(candidate_previous_hash),
            }
        }
    }

    // Note that we intentionally do not just pick the peers that have the hash we have chosen,
    // to give stronger confidence that we are syncing during times when the network is consistent/stable.
    let num_sync_ips = {
        // Extra redundant peers - as the block hash was dishonest.
        if !is_honest {
            // Choose up to the extra redundancy factor in sync peers.
            EXTRA_REDUNDANCY_FACTOR
        }
        // No redundant peers - as we have redundancy on the block hash.
        else if hash.is_some() && hash_redundancy >= REDUNDANCY_FACTOR {
            // Choose one sync peer.
            1
        }
        // Redundant peers - as we do not have redundancy on the block hash.
        else {
            // Choose up to the redundancy factor in sync peers.
            REDUNDANCY_FACTOR
        }
    };

    (hash, previous_hash, num_sync_ips, is_honest)
}

/// Returns the Unix timestamp of the clock of this node. The ledger compares the timestamp of a
/// block with the same clock, `time::OffsetDateTime::now_utc`, which reads `SystemTime::now`.
fn unix_timestamp_now() -> i64 {
    // A clock before the Unix epoch, or too far after it, gives `i64::MAX`: no block is from the
    // future of that timestamp.
    let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH).ok();
    since_epoch.and_then(|duration| i64::try_from(duration.as_secs()).ok()).unwrap_or(i64::MAX)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::locators::{
        CHECKPOINT_INTERVAL,
        NUM_RECENT_BLOCKS,
        test_helpers::{sample_block_locators, sample_block_locators_with_fork},
    };

    use snarkos_node_bft_ledger_service::MockLedgerService;
    use snarkvm::{
        ledger::committee::Committee,
        prelude::{Field, TestRng},
    };

    use indexmap::{IndexSet, indexset};
    use rand::RngExt;
    use snarkos_utilities::locks::parking_lot::RwLock;
    use std::{
        collections::BTreeSet,
        net::{IpAddr, Ipv4Addr},
    };

    type CurrentNetwork = snarkvm::prelude::MainnetV0;

    /// Returns the peer IP for the sync pool.
    fn sample_peer_ip(id: u16) -> SocketAddr {
        assert_ne!(id, 0, "The peer ID must not be 0 (reserved for local IP in testing)");
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), id)
    }

    /// Returns a sample committee.
    fn sample_committee() -> Committee<CurrentNetwork> {
        let rng = &mut TestRng::default();
        snarkvm::ledger::committee::test_helpers::sample_committee(rng)
    }

    /// Returns the ledger service, initialized to the given height.
    pub(crate) fn sample_ledger_service(height: u32) -> MockLedgerService<CurrentNetwork> {
        MockLedgerService::new_at_height(sample_committee(), height)
    }

    /// Returns the sync pool, with the ledger initialized to the given height.
    pub(crate) fn sample_sync_at_height(height: u32) -> BlockSync<CurrentNetwork> {
        sample_sync_with_ledger(height).0
    }

    /// Returns the sync pool and its ledger, initialized to the given height.
    pub(crate) fn sample_sync_with_ledger(
        height: u32,
    ) -> (BlockSync<CurrentNetwork>, Arc<MockLedgerService<CurrentNetwork>>) {
        let ledger = Arc::new(sample_ledger_service(height));
        (BlockSync::<CurrentNetwork>::new(ledger.clone(), ConnectionMode::Router), ledger)
    }

    /// Returns a vector of randomly sampled block heights in [0, max_height].
    ///
    /// The maximum value will always be included in the result.
    fn generate_block_heights(max_height: u32, num_values: usize) -> Vec<u32> {
        assert!(num_values > 0, "Cannot generate an empty vector");
        assert!((max_height as usize) >= num_values);

        let mut rng = TestRng::default();

        let mut heights: Vec<u32> = (0..(max_height - 1)).sample(&mut rng, num_values);

        heights.push(max_height);

        heights
    }

    /// Returns a duplicate (deep copy) of the sync pool with a different ledger height.
    fn duplicate_sync_at_new_height(sync: &BlockSync<CurrentNetwork>, height: u32) -> BlockSync<CurrentNetwork> {
        BlockSync::<CurrentNetwork> {
            failed_requests: Default::default(),
            peer_notify: Notify::new(),
            response_notify: Default::default(),
            ledger: Arc::new(sample_ledger_service(height)),
            connection_mode: sync.connection_mode,
            locators: RwLock::new(sync.locators.read().clone()),
            common_ancestors: RwLock::new(sync.common_ancestors.read().clone()),
            requests: RwLock::new(sync.requests.read().clone()),
            sync_state: RwLock::new(sync.sync_state.read().clone()),
            advance_with_sync_blocks_lock: Default::default(),
            metrics: Default::default(),
            prepare_requests_lock: Default::default(),
            last_response_at: Default::default(),
            trusted_peers_only: sync.trusted_peers_only,
            stuck_since: Default::default(),
            sent_block_requests: Default::default(),
            block_fetch: OnceLock::new(),
            next_issue: AtomicU64::new(0),
            wait_logged: AtomicBool::new(false),
            held: Default::default(),
            next_height_since: Default::default(),
            second_ask_after: sync.second_ask_after,
            kept_block: Default::default(),
            kept_block_warned_at: Default::default(),
        }
    }

    /// Checks that the sync pool (starting at genesis) returns the correct requests.
    fn check_prepare_block_requests(
        sync: BlockSync<CurrentNetwork>,
        min_common_ancestor: u32,
        peers: IndexSet<SocketAddr>,
    ) {
        let rng = &mut TestRng::default();

        // Check test assumptions are met.
        assert_eq!(sync.ledger.latest_block_height(), 0, "This test assumes the sync pool is at genesis");

        // Determine the number of peers within range of this sync pool.
        let num_peers_within_recent_range_of_ledger = {
            // If no peers are within range, then set to 0.
            if min_common_ancestor >= NUM_RECENT_BLOCKS as u32 {
                0
            }
            // Otherwise, manually check the number of peers within range.
            else {
                peers.iter().filter(|peer_ip| sync.get_peer_height(peer_ip).unwrap() < NUM_RECENT_BLOCKS as u32).count()
            }
        };

        // Prepare the block requests.
        let mut batches = sync.prepare_block_requests();

        // If there are no peers, then there should be no requests.
        if peers.is_empty() {
            assert!(batches.is_empty());
            return;
        }

        let (requests, sync_peers) = batches.pop().unwrap();

        // Otherwise, there should be requests.
        let expected_num_requests = core::cmp::min(min_common_ancestor as usize, MAX_BLOCK_REQUESTS);
        assert_eq!(requests.len(), expected_num_requests);

        for (idx, (height, (hash, previous_hash, num_sync_ips))) in requests.into_iter().enumerate() {
            // Construct the sync IPs.
            let sync_ips: IndexSet<_> = sync_peers.keys().sample(rng, num_sync_ips).into_iter().copied().collect();
            assert_eq!(height, 1 + idx as u32);
            assert_eq!(hash, Some((Field::<CurrentNetwork>::from_u32(height)).into()));
            assert_eq!(previous_hash, Some((Field::<CurrentNetwork>::from_u32(height - 1)).into()));

            if num_peers_within_recent_range_of_ledger >= REDUNDANCY_FACTOR {
                assert_eq!(sync_ips.len(), 1);
            } else {
                assert_eq!(sync_ips.len(), num_peers_within_recent_range_of_ledger);
                assert_eq!(sync_ips, peers);
            }
        }
    }

    /// Tests that height and hash values are set correctly using many different maximum block heights.
    #[test]
    fn test_latest_block_height() {
        for height in generate_block_heights(100_001, 5000) {
            let sync = sample_sync_at_height(height);
            // Check that the latest block height is the maximum height.
            assert_eq!(sync.ledger.latest_block_height(), height);

            // Check the hash to height mapping
            assert_eq!(sync.ledger.get_block_height(&(Field::<CurrentNetwork>::from_u32(0)).into()).unwrap(), 0);
            assert_eq!(
                sync.ledger.get_block_height(&(Field::<CurrentNetwork>::from_u32(height)).into()).unwrap(),
                height
            );
        }
    }

    #[test]
    fn test_get_block_hash() {
        for height in generate_block_heights(100_001, 5000) {
            let sync = sample_sync_at_height(height);

            // Check the height to hash mapping
            assert_eq!(sync.ledger.get_block_hash(0).unwrap(), (Field::<CurrentNetwork>::from_u32(0)).into());
            assert_eq!(sync.ledger.get_block_hash(height).unwrap(), (Field::<CurrentNetwork>::from_u32(height)).into());
        }
    }

    #[test]
    fn test_prepare_block_requests() {
        for num_peers in 0..111 {
            println!("Testing with {num_peers} peers");

            let sync = sample_sync_at_height(0);

            let mut peers = indexset![];

            for peer_id in 1..=num_peers {
                // Add a peer.
                sync.update_peer_locators(sample_peer_ip(peer_id), &sample_block_locators(10), None).unwrap();
                // Add the peer to the set of peers.
                peers.insert(sample_peer_ip(peer_id));
            }

            // If all peers are ahead, then requests should be prepared.
            check_prepare_block_requests(sync, 10, peers);
        }
    }

    #[test]
    fn test_prepare_block_requests_with_leading_fork_at_11() {
        let sync = sample_sync_at_height(0);

        // Intuitively, peer 1's fork is above peer 2 and peer 3's height.
        // So from peer 2 and peer 3's perspective, they don't even realize that peer 1 is on a fork.
        // Thus, you can sync up to block 10 from any of the 3 peers.

        // When there are NUM_REDUNDANCY peers ahead, and 1 peer is on a leading fork at 11,
        // then the sync pool should request blocks 1..=10 from the NUM_REDUNDANCY peers.
        // This is safe because the leading fork is at 11, and the sync pool is at 0,
        // so all candidate peers are at least 10 blocks ahead of the sync pool.

        // Add a peer (fork).
        let peer_1 = sample_peer_ip(1);
        sync.update_peer_locators(peer_1, &sample_block_locators_with_fork(20, 11), None).unwrap();

        // Add a peer.
        let peer_2 = sample_peer_ip(2);
        sync.update_peer_locators(peer_2, &sample_block_locators(10), None).unwrap();

        // Add a peer.
        let peer_3 = sample_peer_ip(3);
        sync.update_peer_locators(peer_3, &sample_block_locators(10), None).unwrap();

        // Prepare the block requests.
        let (requests, _) = sync.prepare_block_requests().pop().unwrap();
        assert_eq!(requests.len(), 10);

        // Check the requests.
        for (idx, (height, (hash, previous_hash, num_sync_ips))) in requests.into_iter().enumerate() {
            assert_eq!(height, 1 + idx as u32);
            assert_eq!(hash, Some((Field::<CurrentNetwork>::from_u32(height)).into()));
            assert_eq!(previous_hash, Some((Field::<CurrentNetwork>::from_u32(height - 1)).into()));
            assert_eq!(num_sync_ips, 1); // Only 1 needed since we have redundancy factor on this (recent locator) hash.
        }
    }

    #[test]
    fn test_prepare_block_requests_with_leading_fork_at_10() {
        let rng = &mut TestRng::default();
        let sync = sample_sync_at_height(0);

        // Intuitively, peer 1's fork is at peer 2 and peer 3's height.
        // So from peer 2 and peer 3's perspective, they recognize that peer 1 has forked.
        // Thus, you don't have NUM_REDUNDANCY peers to sync to block 10.
        //
        // Now, while you could in theory sync up to block 9 from any of the 3 peers,
        // we choose not to do this as either side is likely to disconnect from us,
        // and we would rather wait for enough redundant peers before syncing.

        // When there are NUM_REDUNDANCY peers ahead, and 1 peer is on a leading fork at 10,
        // then the sync pool should not request blocks as 1 peer conflicts with the other NUM_REDUNDANCY-1 peers.
        // We choose to sync with a cohort of peers that are *consistent* with each other,
        // and prioritize from descending heights (so the highest peer gets priority).

        // Add a peer (fork).
        let peer_1 = sample_peer_ip(1);
        sync.update_peer_locators(peer_1, &sample_block_locators_with_fork(20, 10), None).unwrap();

        // Add a peer.
        let peer_2 = sample_peer_ip(2);
        sync.update_peer_locators(peer_2, &sample_block_locators(10), None).unwrap();

        // Add a peer.
        let peer_3 = sample_peer_ip(3);
        sync.update_peer_locators(peer_3, &sample_block_locators(10), None).unwrap();

        // Prepare the block requests.
        let batches = sync.prepare_block_requests();
        assert!(batches.is_empty());

        // When there are NUM_REDUNDANCY+1 peers ahead, and 1 is on a fork, then there should be block requests.

        // Add a peer.
        let peer_4 = sample_peer_ip(4);
        sync.update_peer_locators(peer_4, &sample_block_locators(10), None).unwrap();

        // Prepare the block requests.
        let (requests, sync_peers) = sync.prepare_block_requests().pop().unwrap();
        assert_eq!(requests.len(), 10);

        // Check the requests.
        for (idx, (height, (hash, previous_hash, num_sync_ips))) in requests.into_iter().enumerate() {
            // Construct the sync IPs.
            let sync_ips: IndexSet<_> = sync_peers.keys().sample(rng, num_sync_ips).into_iter().copied().collect();
            assert_eq!(height, 1 + idx as u32);
            assert_eq!(hash, Some((Field::<CurrentNetwork>::from_u32(height)).into()));
            assert_eq!(previous_hash, Some((Field::<CurrentNetwork>::from_u32(height - 1)).into()));
            assert_eq!(sync_ips.len(), 1); // Only 1 needed since we have redundancy factor on this (recent locator) hash.
            assert_ne!(sync_ips[0], peer_1); // It should never be the forked peer.
        }
    }

    #[test]
    fn test_prepare_block_requests_with_trailing_fork_at_9() {
        let rng = &mut TestRng::default();
        let sync = sample_sync_at_height(0);

        // Peer 1 and 2 diverge from peer 3 at block 10. We only sync when there are NUM_REDUNDANCY peers
        // who are *consistent* with each other. So if you add a 4th peer that is consistent with peer 1 and 2,
        // then you should be able to sync up to block 10, thereby biasing away from peer 3.

        // Add a peer (fork).
        let peer_1 = sample_peer_ip(1);
        sync.update_peer_locators(peer_1, &sample_block_locators(10), None).unwrap();

        // Add a peer.
        let peer_2 = sample_peer_ip(2);
        sync.update_peer_locators(peer_2, &sample_block_locators(10), None).unwrap();

        // Add a peer.
        let peer_3 = sample_peer_ip(3);
        sync.update_peer_locators(peer_3, &sample_block_locators_with_fork(20, 10), None).unwrap();

        // Prepare the block requests.
        let batches = sync.prepare_block_requests();
        assert!(batches.is_empty());

        // When there are NUM_REDUNDANCY+1 peers ahead, and peer 3 is on a fork, then there should be block requests.

        // Add a peer.
        let peer_4 = sample_peer_ip(4);
        sync.update_peer_locators(peer_4, &sample_block_locators(10), None).unwrap();

        // Prepare the block requests.
        let (requests, sync_peers) = sync.prepare_block_requests().pop().unwrap();
        assert_eq!(requests.len(), 10);

        // Check the requests.
        for (idx, (height, (hash, previous_hash, num_sync_ips))) in requests.into_iter().enumerate() {
            // Construct the sync IPs.
            let sync_ips: IndexSet<_> = sync_peers.keys().sample(rng, num_sync_ips).into_iter().copied().collect();
            assert_eq!(height, 1 + idx as u32);
            assert_eq!(hash, Some((Field::<CurrentNetwork>::from_u32(height)).into()));
            assert_eq!(previous_hash, Some((Field::<CurrentNetwork>::from_u32(height - 1)).into()));
            assert_eq!(sync_ips.len(), 1); // Only 1 needed since we have redundancy factor on this (recent locator) hash.
            assert_ne!(sync_ips[0], peer_3); // It should never be the forked peer.
        }
    }

    #[test]
    fn test_insert_block_requests() {
        let rng = &mut TestRng::default();
        let sync = sample_sync_at_height(0);

        // Add a peer.
        sync.update_peer_locators(sample_peer_ip(1), &sample_block_locators(10), None).unwrap();

        // Prepare the block requests.
        let (requests, sync_peers) = sync.prepare_block_requests().pop().unwrap();
        assert_eq!(requests.len(), 10);

        for (height, (hash, previous_hash, num_sync_ips)) in requests.clone() {
            // Construct the sync IPs.
            let sync_ips: IndexSet<_> = sync_peers.keys().sample(rng, num_sync_ips).into_iter().copied().collect();
            // Insert the block request.
            sync.insert_block_request(height, (hash, previous_hash, sync_ips.clone()), 0).unwrap();
            // Check that the block requests were inserted.
            assert_eq!(sync.get_block_request(height), Some((hash, previous_hash, sync_ips)));
            assert!(sync.get_block_request_timestamp(height).is_some());
        }

        for (height, (hash, previous_hash, num_sync_ips)) in requests.clone() {
            // Construct the sync IPs.
            let sync_ips: IndexSet<_> = sync_peers.keys().sample(rng, num_sync_ips).into_iter().copied().collect();
            // Check that the block requests are still inserted.
            assert_eq!(sync.get_block_request(height), Some((hash, previous_hash, sync_ips)));
            assert!(sync.get_block_request_timestamp(height).is_some());
        }

        for (height, (hash, previous_hash, num_sync_ips)) in requests {
            // Construct the sync IPs.
            let sync_ips: IndexSet<_> = sync_peers.keys().sample(rng, num_sync_ips).into_iter().copied().collect();
            // Ensure that the block requests cannot be inserted twice.
            sync.insert_block_request(height, (hash, previous_hash, sync_ips.clone()), 0).unwrap_err();
            // Check that the block requests are still inserted.
            assert_eq!(sync.get_block_request(height), Some((hash, previous_hash, sync_ips)));
            assert!(sync.get_block_request_timestamp(height).is_some());
        }
    }

    #[test]
    fn test_insert_block_requests_fails() {
        let sync = sample_sync_at_height(9);

        // Add a peer.
        sync.update_peer_locators(sample_peer_ip(1), &sample_block_locators(10), None).unwrap();

        // Inserting a block height that is already in the ledger should fail.
        sync.insert_block_request(9, (None, None, indexset![sample_peer_ip(1)]), 0).unwrap_err();
        // Inserting a block height that is not in the ledger should succeed.
        sync.insert_block_request(10, (None, None, indexset![sample_peer_ip(1)]), 0).unwrap();
    }

    /// Returns the peer heights for `test_update_peer_locators`, in ascending order.
    ///
    /// These are every 17th height below `5 * NUM_RECENT_BLOCKS`, plus the heights next to each of `boundaries`.
    /// Some pairs of them are `NUM_RECENT_BLOCKS - 1`, `NUM_RECENT_BLOCKS` and `NUM_RECENT_BLOCKS + 1` apart,
    /// both near genesis and across a checkpoint.
    fn sample_peer_locator_heights() -> Vec<u32> {
        let recent = NUM_RECENT_BLOCKS as u32;
        let mut heights: BTreeSet<u32> = (0..5 * recent).step_by(17).collect();
        let boundaries =
            [recent, 2 * recent, CHECKPOINT_INTERVAL, CHECKPOINT_INTERVAL + recent, 2 * CHECKPOINT_INTERVAL];
        for boundary in boundaries {
            heights.extend(boundary - 2..=boundary + 1);
        }
        heights.into_iter().collect()
    }

    #[test]
    fn test_update_peer_locators() {
        let sync = sample_sync_at_height(0);
        let heights = sample_peer_locator_heights();

        // Test 2 peers.
        let peer1_ip = sample_peer_ip(1);
        for &peer1_height in &heights {
            sync.update_peer_locators(peer1_ip, &sample_block_locators(peer1_height), None).unwrap();
            assert_eq!(sync.get_peer_height(&peer1_ip), Some(peer1_height));

            let peer2_ip = sample_peer_ip(2);
            for &peer2_height in &heights {
                sync.update_peer_locators(peer2_ip, &sample_block_locators(peer2_height), None).unwrap();
                assert_eq!(sync.get_peer_height(&peer2_ip), Some(peer2_height));

                // Compute the distance between the peers.
                let distance = peer1_height.abs_diff(peer2_height);

                // Check the common ancestor.
                if distance < NUM_RECENT_BLOCKS as u32 {
                    let expected_ancestor = core::cmp::min(peer1_height, peer2_height);
                    assert_eq!(sync.get_common_ancestor(peer1_ip, peer2_ip), Some(expected_ancestor));
                    assert_eq!(sync.get_common_ancestor(peer2_ip, peer1_ip), Some(expected_ancestor));
                } else {
                    let min_checkpoints =
                        core::cmp::min(peer1_height / CHECKPOINT_INTERVAL, peer2_height / CHECKPOINT_INTERVAL);
                    let expected_ancestor = min_checkpoints * CHECKPOINT_INTERVAL;
                    assert_eq!(sync.get_common_ancestor(peer1_ip, peer2_ip), Some(expected_ancestor));
                    assert_eq!(sync.get_common_ancestor(peer2_ip, peer1_ip), Some(expected_ancestor));
                }
            }
        }
    }

    #[test]
    fn test_remove_peer() {
        let sync = sample_sync_at_height(0);

        let peer_ip = sample_peer_ip(1);
        sync.update_peer_locators(peer_ip, &sample_block_locators(100), None).unwrap();
        assert_eq!(sync.get_peer_height(&peer_ip), Some(100));

        sync.remove_peer(&peer_ip);
        assert_eq!(sync.get_peer_height(&peer_ip), None);

        sync.update_peer_locators(peer_ip, &sample_block_locators(200), None).unwrap();
        assert_eq!(sync.get_peer_height(&peer_ip), Some(200));

        sync.remove_peer(&peer_ip);
        assert_eq!(sync.get_peer_height(&peer_ip), None);
    }

    #[test]
    fn test_locators_insert_remove_insert() {
        let sync = sample_sync_at_height(0);

        let peer_ip = sample_peer_ip(1);
        sync.update_peer_locators(peer_ip, &sample_block_locators(100), None).unwrap();
        assert_eq!(sync.get_peer_height(&peer_ip), Some(100));

        sync.remove_peer(&peer_ip);
        assert_eq!(sync.get_peer_height(&peer_ip), None);

        sync.update_peer_locators(peer_ip, &sample_block_locators(200), None).unwrap();
        assert_eq!(sync.get_peer_height(&peer_ip), Some(200));
    }

    #[test]
    fn test_requests_insert_remove_insert() {
        let rng = &mut TestRng::default();
        let sync = sample_sync_at_height(0);

        // Add a peer.
        let peer_ip = sample_peer_ip(1);
        sync.update_peer_locators(peer_ip, &sample_block_locators(10), None).unwrap();

        // Prepare the block requests.
        let (requests, sync_peers) = sync.prepare_block_requests().pop().unwrap();
        assert_eq!(requests.len(), 10);

        for (height, (hash, previous_hash, num_sync_ips)) in requests.clone() {
            // Construct the sync IPs.
            let sync_ips: IndexSet<_> = sync_peers.keys().sample(rng, num_sync_ips).into_iter().copied().collect();
            // Insert the block request.
            sync.insert_block_request(height, (hash, previous_hash, sync_ips.clone()), 0).unwrap();
            // Check that the block requests were inserted.
            assert_eq!(sync.get_block_request(height), Some((hash, previous_hash, sync_ips)));
            assert!(sync.get_block_request_timestamp(height).is_some());
        }

        // Remove the peer.
        sync.remove_peer(&peer_ip);

        for (height, _) in requests {
            // Check that the block requests were removed.
            assert_eq!(sync.get_block_request(height), None);
            assert!(sync.get_block_request_timestamp(height).is_none());
        }

        // As there is no peer, it should not be possible to prepare block requests.
        let batches = sync.prepare_block_requests();
        assert!(batches.is_empty());

        // Add the peer again.
        sync.update_peer_locators(peer_ip, &sample_block_locators(10), None).unwrap();

        // Prepare the block requests.
        let (requests, _) = sync.prepare_block_requests().pop().unwrap();
        assert_eq!(requests.len(), 10);

        for (height, (hash, previous_hash, num_sync_ips)) in requests {
            // Construct the sync IPs.
            let sync_ips: IndexSet<_> = sync_peers.keys().sample(rng, num_sync_ips).into_iter().copied().collect();
            // Insert the block request.
            sync.insert_block_request(height, (hash, previous_hash, sync_ips.clone()), 0).unwrap();
            // Check that the block requests were inserted.
            assert_eq!(sync.get_block_request(height), Some((hash, previous_hash, sync_ips)));
            assert!(sync.get_block_request_timestamp(height).is_some());
        }
    }

    #[test]
    fn test_obsolete_block_requests() {
        let rng = &mut TestRng::default();
        let sync = sample_sync_at_height(0);

        // Ensure the locator always includes at least one block,
        // that is not the genesis block.
        // Otherwise there are no block requests to construct.
        let locator_height = rng.random_range(1..50);

        // Add a peer.
        let locators = sample_block_locators(locator_height);
        sync.update_peer_locators(sample_peer_ip(1), &locators, None).unwrap();

        // Construct block requests
        let (requests, sync_peers) = sync.prepare_block_requests().pop().unwrap();
        assert_eq!(requests.len(), locator_height as usize);

        // Add the block requests to the sync module.
        for (height, (hash, previous_hash, num_sync_ips)) in requests.clone() {
            // Construct the sync IPs.
            let sync_ips: IndexSet<_> = sync_peers.keys().sample(rng, num_sync_ips).into_iter().copied().collect();
            // Insert the block request.
            sync.insert_block_request(height, (hash, previous_hash, sync_ips.clone()), 0).unwrap();
            // Check that the block requests were inserted.
            assert_eq!(sync.get_block_request(height), Some((hash, previous_hash, sync_ips)));
            assert!(sync.get_block_request_timestamp(height).is_some());
        }

        // Duplicate a new sync module with a different height to simulate block advancement.
        // This range needs to be inclusive, so that the range is never empty,
        // even with a locator height of 0.
        let ledger_height = rng.random_range(0..=locator_height);
        let new_sync = duplicate_sync_at_new_height(&sync, ledger_height);

        // Check that the number of requests is the same.
        assert_eq!(new_sync.requests.read().len(), requests.len());

        // Remove timed out block requests.
        new_sync.handle_block_request_timeouts();

        // Check that the number of requests is reduced based on the ledger height.
        assert_eq!(new_sync.requests.read().len(), (locator_height - ledger_height) as usize);
    }

    #[test]
    fn test_timed_out_block_request() {
        let sync = sample_sync_at_height(0);
        let peer_ip = sample_peer_ip(1);
        let locators = sample_block_locators(10);
        let block_hash = locators.get_hash(1);

        sync.update_peer_locators(peer_ip, &locators, None).unwrap();

        let timestamp = Instant::now() - BLOCK_REQUEST_TIMEOUT - Duration::from_secs(1);

        // Add a timed-out request
        sync.requests.write().insert(1, OutstandingRequest {
            request: (block_hash, None, [peer_ip].into()),
            timestamp,
            issue: 0,
            response: None,
            wire_bytes: 0,
            asked_again_at: None,
        });

        assert_eq!(sync.requests.read().len(), 1);
        assert_eq!(sync.locators.read().len(), 1);

        // Remove timed out block requests.
        sync.handle_block_request_timeouts();

        // let ban_list = c.peers_to_ban.write();
        // assert_eq!(ban_list.len(), 1);
        // assert_eq!(ban_list.iter().next(), Some(&peer_ip));

        assert!(sync.requests.read().is_empty());
        assert!(sync.locators.read().is_empty());
    }

    #[test]
    fn test_reissue_skipped_block_request() {
        let sync = sample_sync_at_height(0);
        let peer_ip = sample_peer_ip(1);
        let locators = sample_block_locators(10);
        let block_hash = locators.get_hash(1);

        sync.update_peer_locators(peer_ip, &locators, None).unwrap();

        let timestamp = Instant::now() - BLOCK_REQUEST_TIMEOUT - Duration::from_secs(1);

        // Add a timed-out request that the peer never answers.
        sync.requests.write().insert(1, OutstandingRequest {
            request: (block_hash, None, [peer_ip].into()),
            timestamp,
            issue: 0,
            response: None,
            wire_bytes: 0,
            asked_again_at: None,
        });

        // The peer recently answered a request that was sent after the one above.
        sync.last_response_at.lock().insert(peer_ip, (Instant::now(), timestamp + Duration::from_millis(1)));

        sync.handle_block_request_timeouts();

        // The skipped request is marked as failed, but the responsive peer is kept.
        assert!(sync.requests.read().is_empty());
        assert_eq!(sync.locators.read().len(), 1);
        assert_eq!(sync.failed_requests.lock().keys().copied().collect::<Vec<_>>(), vec![1]);

        // The skipped request is re-issued.
        let (requests, _) = sync.prepare_block_requests().pop().unwrap();
        assert_eq!(requests.iter().map(|(height, _)| *height).collect::<Vec<_>>(), vec![1]);
        assert!(sync.failed_requests.lock().is_empty());
    }

    #[test]
    fn test_retain_block_request_to_backlogged_peer() {
        let sync = sample_sync_at_height(0);
        let peer_ip = sample_peer_ip(1);
        let locators = sample_block_locators(10);
        let block_hash = locators.get_hash(1);

        sync.update_peer_locators(peer_ip, &locators, None).unwrap();

        let timestamp = Instant::now() - BLOCK_REQUEST_TIMEOUT - Duration::from_secs(1);

        // Add a timed-out request.
        sync.requests.write().insert(1, OutstandingRequest {
            request: (block_hash, None, [peer_ip].into()),
            timestamp,
            issue: 0,
            response: None,
            wire_bytes: 0,
            asked_again_at: None,
        });

        // The peer recently answered a request that was sent before the one above.
        sync.last_response_at.lock().insert(peer_ip, (Instant::now(), timestamp - Duration::from_millis(1)));

        sync.handle_block_request_timeouts();

        // The request and the peer are kept.
        assert_eq!(sync.requests.read().len(), 1);
        assert_eq!(sync.locators.read().len(), 1);
        assert!(sync.failed_requests.lock().is_empty());
    }

    /// Tests that a request is not timed out while a fetcher works on it, for the peer and the
    /// issue that the fetcher names, and that it is timed out as any other once the fetcher is done.
    #[test]
    fn test_retain_block_request_that_a_fetcher_works_on() {
        let (sync, fetch) = sample_sync_with_fetch(true);
        let peer_ip = sample_peer_ip(1);
        let timestamp = Instant::now() - BLOCK_REQUEST_TIMEOUT - Duration::from_secs(1);

        // Two timed-out requests of two issues.
        for (height, issue) in [(1_001, 7), (1_002, 8)] {
            let request = (None, None, [peer_ip].into());
            sync.requests.write().insert(height, OutstandingRequest {
                request,
                timestamp,
                issue,
                response: None,
                wire_bytes: 0,
                asked_again_at: None,
            });
        }
        // The peer recently answered a request that was sent after them.
        sync.last_response_at.lock().insert(peer_ip, (Instant::now(), timestamp + Duration::from_millis(1)));

        // The fetcher works on the request of the first issue, and on one of another peer.
        *fetch.fetching.lock().unwrap() = [(peer_ip, 7), (sample_peer_ip(2), 8)].into();
        assert!(sync.awaits_fetched_blocks(peer_ip, 7, 1_001..1_003));
        assert!(!sync.awaits_fetched_blocks(peer_ip, 7, 1_002..1_003));
        assert!(!sync.awaits_fetched_blocks(sample_peer_ip(2), 7, 1_001..1_003));
        sync.handle_block_request_timeouts();
        assert_eq!(sync.requests.read().keys().copied().collect::<Vec<_>>(), [1_001]);
        assert_eq!(failed_heights(&sync), [1_002]);

        // The fetcher is done.
        fetch.fetching.lock().unwrap().clear();
        sync.handle_block_request_timeouts();
        assert!(sync.requests.read().is_empty());
        assert_eq!(failed_heights(&sync), [1_001, 1_002]);
        assert_eq!(sync.locators.read().len(), 1);
    }

    /// Tests that a request for a block that the ledger has is removed although a fetcher still
    /// works on it, and that it is not planned again.
    #[test]
    fn test_obsolete_block_request_that_a_fetcher_works_on_is_removed() {
        let (sync, ledger) = sample_sync_with_ledger(1_000);
        add_peers(&sync, 1, 1, 1_020, 0);
        let fetch = Arc::new(RecordingFetch { takes: true, ..Default::default() });
        assert!(sync.set_block_fetch(fetch.clone()));
        let peer_ip = sample_peer_ip(1);
        let issue = insert_requests_to(&sync, peer_ip, 1_001..1_003);
        *fetch.fetching.lock().unwrap() = [(peer_ip, issue)].into();

        sync.handle_block_request_timeouts();
        assert_eq!(outstanding_heights(&sync), [1_001, 1_002]);
        // The ledger takes block 1,001 another way.
        ledger.advance_height();
        sync.handle_block_request_timeouts();
        assert_eq!(outstanding_heights(&sync), [1_002]);
        assert!(failed_heights(&sync).is_empty());
        assert!(sync.awaits_fetched_blocks(peer_ip, issue, 1_002..1_003));
        assert!(!sync.awaits_fetched_blocks(peer_ip, issue, 1_001..1_002));
    }

    /// Tests the insert of a fetched block against the release and the new issue of its request,
    /// on two threads. Either the block is taken for the issue it was fetched for, and the request
    /// is not issued again; or it is not taken, and the request of the new issue has no block.
    #[test]
    fn test_insert_of_a_fetched_block_races_the_new_issue_of_its_request() {
        use crate::links::route::test_helpers::{block_at, version_at};

        const ROUNDS: u32 = 40;
        let sync = Arc::new(sample_sync_at_height(1_000));
        let peer_ip = sample_peer_ip(1);
        let locators = sample_block_locators(1_200);
        sync.update_peer_locators(peer_ip, &locators, Some(0)).unwrap();

        let (mut taken_first, mut failures) = (0, Vec::new());
        for round in 0..ROUNDS {
            let height = 1_001 + round;
            let (block, version) = (block_at(height), version_at(height));
            let old = insert_requests_to(&sync, peer_ip, height..height + 1);
            // Each thread spins for a time of its own after the barrier, which differs by round.
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let start = |spins: u32| {
                barrier.wait();
                (0..spins % 4_000).for_each(|_| std::hint::spin_loop());
            };
            let (taken, new) = std::thread::scope(|scope| {
                let inserting = scope.spawn(|| {
                    start(round.wrapping_mul(7_919));
                    sync.insert_fetched_block(peer_ip, old, block, version, 0).map_err(|error| error.to_string())
                });
                let issuing = scope.spawn(|| {
                    start(round.wrapping_mul(104_729));
                    // The request is released by its fetcher, or with its peer.
                    if round % 2 == 0 {
                        sync.release_block_requests(peer_ip, old, height..height + 1);
                    } else {
                        sync.remove_peer(&peer_ip);
                        sync.update_peer_locators(peer_ip, &locators, Some(0)).unwrap();
                    }
                    // It is issued again if it is gone, as the request loop does.
                    sync.failed_requests.lock().remove(&height);
                    let is_gone = !sync.requests.read().contains_key(&height);
                    is_gone.then(|| insert_requests_to(&sync, peer_ip, height..height + 1))
                });
                (inserting.join().unwrap(), issuing.join().unwrap())
            });
            let (issue, has_block) = (issue_at(&sync, height), response_heights(&sync).contains(&height));
            match (&taken, new) {
                (Ok(FetchedBlock::Taken), None) if issue == Some(old) && has_block => taken_first += 1,
                (Ok(FetchedBlock::NotAwaited), Some(new)) if issue == Some(new) && !has_block => {}
                _ => failures.push(format!("round {round}: {taken:?}, {new:?}, {issue:?} (was {old}), {has_block}")),
            }
        }
        assert!(failures.is_empty(), "{} of {ROUNDS} rounds, {taken_first} taken first: {failures:?}", failures.len());
    }

    #[test]
    fn test_retain_recent_block_request_to_skipping_peer() {
        let sync = sample_sync_at_height(0);
        let peer_ip = sample_peer_ip(1);
        let locators = sample_block_locators(10);
        let block_hash = locators.get_hash(1);

        sync.update_peer_locators(peer_ip, &locators, None).unwrap();

        let timestamp = Instant::now() - Duration::from_secs(1);

        // Add a request that has not timed out yet.
        sync.requests.write().insert(1, OutstandingRequest {
            request: (block_hash, None, [peer_ip].into()),
            timestamp,
            issue: 0,
            response: None,
            wire_bytes: 0,
            asked_again_at: None,
        });

        // The peer recently answered a request that was sent after the one above.
        sync.last_response_at.lock().insert(peer_ip, (Instant::now(), Instant::now()));

        sync.handle_block_request_timeouts();

        // The request and the peer are kept.
        assert_eq!(sync.requests.read().len(), 1);
        assert_eq!(sync.locators.read().len(), 1);
        assert!(sync.failed_requests.lock().is_empty());
    }

    #[test]
    fn test_reissue_timed_out_block_request() {
        let sync = sample_sync_at_height(0);
        let peer_ip1 = sample_peer_ip(1);
        let peer_ip2 = sample_peer_ip(2);
        let peer_ip3 = sample_peer_ip(3);

        let locators = sample_block_locators(10);
        let block_hash1 = locators.get_hash(1);
        let block_hash2 = locators.get_hash(2);

        sync.update_peer_locators(peer_ip1, &locators, None).unwrap();
        sync.update_peer_locators(peer_ip2, &locators, None).unwrap();
        sync.update_peer_locators(peer_ip3, &locators, None).unwrap();

        assert_eq!(sync.locators.read().len(), 3);

        let timestamp = Instant::now() - BLOCK_REQUEST_TIMEOUT - Duration::from_secs(1);

        // Add a timed-out request
        sync.requests.write().insert(1, OutstandingRequest {
            request: (block_hash1, None, [peer_ip1].into()),
            timestamp,
            issue: 0,
            response: None,
            wire_bytes: 0,
            asked_again_at: None,
        });

        // Add a timed-out request
        sync.requests.write().insert(2, OutstandingRequest {
            request: (block_hash2, None, [peer_ip2].into()),
            timestamp: Instant::now(),
            issue: 0,
            response: None,
            wire_bytes: 0,
            asked_again_at: None,
        });

        assert_eq!(sync.requests.read().len(), 2);

        // Remove timed out block requests.
        sync.handle_block_request_timeouts();

        // let ban_list = c.peers_to_ban.write();
        // assert_eq!(ban_list.len(), 1);
        // assert_eq!(ban_list.iter().next(), Some(&peer_ip1));

        assert_eq!(sync.requests.read().len(), 1);
        assert_eq!(sync.locators.read().len(), 2);

        let failed_requests = sync.failed_requests.lock();
        assert_eq!(failed_requests.len(), 1);

        let (height, (hash, _)) = failed_requests.iter().next().unwrap();
        assert_eq!(*height, 1);
        assert_eq!(*hash, block_hash1);
        /*
        assert_eq!(new_sync_ips.len(), 2);

        // Make sure the removed peer is not in the sync_peer set.
        let mut iter = new_sync_ips.iter();
        assert_ne!(iter.next().unwrap().0, &peer_ip1);
        assert_ne!(iter.next().unwrap().0, &peer_ip1);*/
    }

    /// Adds `num_peers` peers with IDs from `first_id` on, all at tip `tip` with floor `floor`.
    fn add_peers(sync: &BlockSync<CurrentNetwork>, first_id: u16, num_peers: usize, tip: u32, floor: u32) {
        for id in first_id..first_id + num_peers as u16 {
            sync.update_peer_locators(sample_peer_ip(id), &sample_block_locators(tip), Some(floor)).unwrap();
        }
    }

    /// Inserts outstanding requests for `heights`, all assigned to `peer_ip`, as one chunk. Returns
    /// its issue.
    pub(crate) fn insert_requests_to(
        sync: &BlockSync<CurrentNetwork>,
        peer_ip: SocketAddr,
        heights: Range<u32>,
    ) -> u64 {
        let issue = sync.next_issue.fetch_add(1, Ordering::Relaxed);
        for height in heights {
            sync.insert_block_request(height, (None, None, indexset![peer_ip]), issue).unwrap();
        }
        issue
    }

    /// Makes the request for `height` expect a block with `hash`.
    pub(crate) fn expect_hash(
        sync: &BlockSync<CurrentNetwork>,
        height: u32,
        hash: <CurrentNetwork as Network>::BlockHash,
    ) {
        sync.requests.write().get_mut(&height).unwrap().request.0 = Some(hash);
    }

    /// Returns the issue of the request at `height`, if there is one.
    pub(crate) fn issue_at(sync: &BlockSync<CurrentNetwork>, height: u32) -> Option<u64> {
        sync.requests.read().get(&height).map(|request| request.issue)
    }

    /// Tests that the sweep of the request loop does not hold the requests locked while it waits
    /// for the height of the ledger.
    #[test]
    fn test_the_sweep_reads_the_ledger_height_before_it_locks_the_requests() {
        let (sync, ledger) = sample_sync_with_ledger(1_000);
        let sync = Arc::new(sync);
        add_peers(&sync, 1, 1, 1_200, 0);
        insert_requests_to(&sync, sample_peer_ip(1), 1_001..1_006);

        let barrier = Arc::new(std::sync::Barrier::new(2));
        ledger.pause_next_read_of_height(barrier.clone());
        let sweep = {
            let sync = sync.clone();
            std::thread::spawn(move || sync.handle_block_request_timeouts())
        };
        // The sweep waits for the height.
        barrier.wait();
        let is_unlocked = sync.requests.try_read().is_some();
        barrier.wait();
        sweep.join().unwrap();
        assert!(is_unlocked);
        assert_eq!(outstanding_heights(&sync), [1_001, 1_002, 1_003, 1_004, 1_005]);
    }

    /// Tests a request that turns older than the timeout while the sweep waits for the height of
    /// the ledger, to a peer that answers an earlier request during that wait: the sweep keeps
    /// the request and the peer, as it keeps those of any peer that works through a backlog.
    #[test]
    fn test_a_peer_that_answers_while_the_sweep_waits_for_the_ledger_is_kept() {
        let (sync, ledger) = sample_sync_with_ledger(1_000);
        let sync = Arc::new(sync);
        let peer_ip = sample_peer_ip(1);
        add_peers(&sync, 1, 1, 1_200, 0);
        // A request that times out in 300 ms.
        let timestamp = Instant::now() - BLOCK_REQUEST_TIMEOUT + Duration::from_millis(300);
        let request = (None, None, [peer_ip].into());
        let request =
            OutstandingRequest { request, timestamp, issue: 0, response: None, wire_bytes: 0, asked_again_at: None };
        sync.requests.write().insert(1_001, request);

        let barrier = Arc::new(std::sync::Barrier::new(2));
        ledger.pause_next_read_of_height(barrier.clone());
        let sweep = {
            let sync = sync.clone();
            std::thread::spawn(move || sync.handle_block_request_timeouts())
        };
        // The sweep waits for the height, for longer than the request has left.
        barrier.wait();
        std::thread::sleep(Duration::from_millis(400));
        // The peer answers a request that was sent before that one.
        sync.last_response_at.lock().insert(peer_ip, (Instant::now(), timestamp - Duration::from_millis(1)));
        barrier.wait();
        sweep.join().unwrap();

        assert_eq!(outstanding_heights(&sync), [1_001]);
        assert!(sync.locators.read().contains_key(&peer_ip) && failed_heights(&sync).is_empty());
    }

    /// Locks the requests of `sync` for writing from a thread. Returns once they are locked.
    /// The thread asks `is_done` every millisecond and unlocks when it says so, or
    /// after ten seconds, and then sends whether it said so: `is_done` is asked under the lock.
    pub(crate) fn lock_requests_until(
        sync: &Arc<BlockSync<CurrentNetwork>>,
        is_done: impl Fn() -> bool + Send + 'static,
    ) -> tokio::sync::oneshot::Receiver<bool> {
        let (sync, (locked, is_locked)) = (sync.clone(), std::sync::mpsc::channel());
        let (unlocked, is_unlocked) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            let requests = sync.requests.write();
            locked.send(()).unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            while !is_done() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
            let was_done = is_done();
            drop(requests);
            let _ = unlocked.send(was_done);
        });
        is_locked.recv().unwrap();
        is_unlocked
    }

    /// Returns the most block requests that block sync has at a time.
    pub(crate) fn max_total_block_requests() -> u32 {
        BlockSync::<CurrentNetwork>::MAX_TOTAL_BLOCK_REQUESTS
    }

    /// Returns the number of chunks of block requests that were issued.
    pub(crate) fn num_issues(sync: &BlockSync<CurrentNetwork>) -> u64 {
        sync.next_issue.load(Ordering::Relaxed)
    }

    /// Returns the heights that hold a request without a block.
    pub(crate) fn outstanding_heights(sync: &BlockSync<CurrentNetwork>) -> Vec<u32> {
        let requests = sync.requests.read();
        requests.iter().filter(|(_, request)| request.response.is_none()).map(|(height, _)| *height).collect()
    }

    /// Makes every request, and the stamp of the latest request that `peer_ip` answered, `by` older:
    /// as if `by` had passed and nothing else had happened. The peer's last response stays as
    /// recent as it is.
    pub(crate) fn age_requests(sync: &BlockSync<CurrentNetwork>, peer_ip: SocketAddr, by: Duration) {
        for request in sync.requests.write().values_mut() {
            request.timestamp -= by;
        }
        if let Some((_, answered_at)) = sync.last_response_at.lock().get_mut(&peer_ip) {
            *answered_at -= by;
        }
    }

    /// Returns the heights whose requests are to be issued again.
    pub(crate) fn failed_heights(sync: &BlockSync<CurrentNetwork>) -> Vec<u32> {
        sync.failed_requests.lock().keys().copied().collect()
    }

    /// Returns the heights whose requests hold a block.
    pub(crate) fn response_heights(sync: &BlockSync<CurrentNetwork>) -> Vec<u32> {
        let requests = sync.requests.read();
        requests.iter().filter(|(_, request)| request.response.is_some()).map(|(height, _)| *height).collect()
    }

    fn heights_of(requests: &[(u32, PrepareSyncRequest<CurrentNetwork>)]) -> Vec<u32> {
        requests.iter().map(|(height, _)| *height).collect()
    }

    pub(crate) fn floor_of(sync: &BlockSync<CurrentNetwork>, peer_ip: SocketAddr) -> Option<u32> {
        sync.locators.read().get(&peer_ip).map(|peer| peer.floor)
    }

    pub(crate) fn tip_cap_of(sync: &BlockSync<CurrentNetwork>, peer_ip: SocketAddr) -> Option<u32> {
        sync.locators.read().get(&peer_ip).and_then(|peer| peer.tip_cap)
    }

    fn pruned(oldest_retained: u32) -> BlockResponseStatus {
        BlockResponseStatus::Pruned { oldest_retained }
    }

    fn not_yet(latest_height: u32) -> BlockResponseStatus {
        BlockResponseStatus::NotYet { latest_height }
    }

    /// Tests that floors exclude peers from request building, but not from `find_sync_peers`.
    #[test]
    fn test_floors_filter_requests_not_sync_peers() {
        let sync = sample_sync_at_height(1_000);
        add_peers(&sync, 1, 3, 1_100, 1_002);
        assert_eq!(sync.find_sync_peers().unwrap().0.len(), 3);
        assert!(sync.prepare_block_requests().is_empty());

        // A peer whose floor is the next needed block is a sync peer for requests.
        add_peers(&sync, 4, 1, 1_100, 1_001);
        let (requests, sync_peers) = sync.prepare_block_requests().pop().unwrap();
        assert_eq!(requests.first().unwrap().0, 1_001);
        assert_eq!(sync_peers.keys().copied().collect::<Vec<_>>(), vec![sample_peer_ip(4)]);
        assert_eq!(sync.find_sync_peers().unwrap().0.len(), 4);
    }

    /// Tests that peers are filtered by the first height to request, not the next height this
    /// node needs: the two differ once lower heights are requested.
    #[test]
    fn test_floors_filter_by_first_unrequested_height() {
        let sync = sample_sync_at_height(1_000);
        add_peers(&sync, 1, 1, 1_100, 0);
        insert_requests_to(&sync, sample_peer_ip(1), 1_001..1_051);
        add_peers(&sync, 2, 1, 1_100, 1_030);

        let (requests, sync_peers) = sync.prepare_block_requests().pop().unwrap();
        assert_eq!(requests.first().unwrap().0, 1_051);
        assert!(sync_peers.contains_key(&sample_peer_ip(2)));
    }

    /// Returns the number of log lines the enclosing `traced_test` has captured, or of those
    /// with the given text.
    macro_rules! num_log_lines {
        () => {
            num_log_lines!("")
        };
        ($text:expr) => {{
            let count = std::cell::Cell::new(0);
            logs_assert(|lines| {
                count.set(lines.iter().filter(|line| line.contains($text)).count());
                Ok(())
            });
            count.get()
        }};
    }

    /// Tests that block sync prepares no requests and logs nothing once it has requested every
    /// block its peers serve.
    #[test]
    #[tracing_test::traced_test]
    fn test_quiet_while_tip_block_in_flight() {
        let sync = sample_sync_at_height(1_000);
        add_peers(&sync, 1, 1, 1_001, 0);
        insert_requests_to(&sync, sample_peer_ip(1), 1_001..1_002);
        let before = num_log_lines!();
        assert!(sync.prepare_block_requests().is_empty());
        assert_eq!(num_log_lines!(), before);

        // A peer ahead whose floor is above the next height to request.
        add_peers(&sync, 2, 1, 1_100, 1_050);
        assert!(sync.prepare_block_requests().is_empty());
        assert!(logs_contain("No new blocks can be requested"));
    }

    /// Tests that block sync logs when requests are outstanding, but no peer is ahead.
    #[test]
    #[tracing_test::traced_test]
    fn test_not_quiet_without_peer_ahead() {
        let sync = sample_sync_at_height(1_000);
        add_peers(&sync, 1, 1, 1_000, 0);
        insert_requests_to(&sync, sample_peer_ip(1), 1_001..1_002);
        assert!(sync.prepare_block_requests().is_empty());
        assert!(logs_contain("No new blocks can be requested"));
    }

    /// Tests that the request pass sends and logs nothing once block sync has requested every
    /// block its peers serve.
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_request_pass_quiet_while_tip_block_in_flight() {
        let sync = sample_sync_at_height(1_000);
        add_peers(&sync, 1, 1, 1_001, 0);
        insert_requests_to(&sync, sample_peer_ip(1), 1_001..1_002);
        let service = RecordingService::default();
        let before = num_log_lines!();
        assert!(sync.try_issuing_block_requests(&service).await.is_none());
        assert_eq!(num_log_lines!(), before);
        assert!(service.sent.lock().unwrap().is_empty());
    }

    /// Tests that block sync prepares no requests once it has requested every block its peers
    /// serve, and logs only the higher height a peer advertises after a `NotYet` reply caps it.
    #[test]
    #[tracing_test::traced_test]
    fn test_requested_all_served_below_advertised_tip() {
        let sync = sample_sync_at_height(1_000);
        let peer_ip = sample_peer_ip(1);
        add_peers(&sync, 1, 1, 1_010, 0);
        insert_requests_to(&sync, peer_ip, 1_001..1_006);
        sync.insert_block_unavailable(peer_ip, BlockRequest::new(1_002, 1_006).unwrap(), not_yet(1_001));
        assert_eq!(tip_cap_of(&sync, peer_ip), Some(1_001));
        let before = num_log_lines!();
        assert!(sync.prepare_block_requests().is_empty());
        assert_eq!(num_log_lines!(), before + 1);
        assert!(logs_contain("Every block up to 1001, the latest any peer serves, is in the ledger or requested"));
        assert!(logs_contain("advertise blocks up to 1010"));

        // New locators clear the cap, and the released requests are issued again.
        add_peers(&sync, 1, 1, 1_011, 0);
        let (requests, _) = sync.prepare_block_requests().pop().unwrap();
        assert_eq!(requests.first().unwrap().0, 1_002);
    }

    /// Tests that the request pass logs only the higher height a peer advertises when a `NotYet`
    /// reply caps the peer at this node's height.
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_request_pass_explains_cap_at_node_height() {
        let sync = sample_sync_at_height(1_000);
        let peer_ip = sample_peer_ip(1);
        add_peers(&sync, 1, 1, 1_010, 0);
        insert_requests_to(&sync, peer_ip, 1_001..1_006);
        sync.insert_block_unavailable(peer_ip, BlockRequest::new(1_001, 1_006).unwrap(), not_yet(1_000));
        assert_eq!(tip_cap_of(&sync, peer_ip), Some(1_000));
        let service = RecordingService::default();
        let before = num_log_lines!();
        assert!(sync.try_issuing_block_requests(&service).await.is_none());
        assert_eq!(num_log_lines!(), before + 1);
        assert!(logs_contain("Every block up to 1000, the latest any peer serves, is in the ledger or requested"));
        assert!(service.sent.lock().unwrap().is_empty());
    }

    /// Tests that failed requests above every height a peer advertises are dropped, and that the
    /// request pass then finds nothing to sync.
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_failed_requests_above_advertised_tip_are_dropped() {
        let sync = sample_sync_at_height(1_000);
        let peer_ahead = sample_peer_ip(1);
        add_peers(&sync, 1, 1, 1_100, 0);
        add_peers(&sync, 2, 1, 1_020, 0);
        insert_requests_to(&sync, peer_ahead, 1_001..1_051);
        sync.remove_peer(&peer_ahead);
        assert_eq!(sync.failed_requests.lock().len(), 50);

        // The remaining peer serves the failed requests up to its tip.
        let (requests, _) = sync.prepare_block_requests().pop().unwrap();
        assert_eq!(heights_of(&requests), (1_001..=1_020).collect::<Vec<_>>());
        assert!(sync.failed_requests.lock().is_empty());

        // Without a peer ahead, none of the failed requests remain.
        let sync = sample_sync_at_height(1_000);
        add_peers(&sync, 1, 1, 1_100, 0);
        add_peers(&sync, 2, 1, 1_000, 0);
        insert_requests_to(&sync, peer_ahead, 1_001..1_051);
        sync.remove_peer(&peer_ahead);
        assert_eq!(sync.failed_requests.lock().len(), 50);
        let service = RecordingService::default();
        assert!(sync.try_issuing_block_requests(&service).await.is_none());
        assert!(sync.failed_requests.lock().is_empty());
        assert!(!logs_contain("Nothing to sync"));
        assert!(sync.try_issuing_block_requests(&service).await.is_none());
        assert!(logs_contain("Nothing to sync"));
        assert!(service.sent.lock().unwrap().is_empty());
    }

    /// Fills the response buffer to the total request cap with answered requests from `start`.
    fn fill_response_buffer(sync: &BlockSync<CurrentNetwork>, start: u32) {
        let genesis = {
            use snarkvm::prelude::FromBytes;
            Block::<CurrentNetwork>::from_bytes_le(CurrentNetwork::genesis_bytes()).unwrap()
        };
        let mut requests = sync.requests.write();
        for height in start..start + BlockSync::<CurrentNetwork>::MAX_TOTAL_BLOCK_REQUESTS {
            requests.insert(height, OutstandingRequest {
                request: (None, None, IndexSet::new()),
                timestamp: Instant::now(),
                issue: 0,
                response: Some((genesis.clone(), sample_peer_ip(1))),
                wire_bytes: 0,
                asked_again_at: None,
            });
        }
    }

    /// Runs the request pass a few times, and returns the block requests it sent.
    async fn sent_by_request_passes(sync: &BlockSync<CurrentNetwork>) -> Vec<(SocketAddr, u32, u32)> {
        let service = RecordingService::default();
        for _ in 0..3 {
            sync.try_issuing_block_requests(&service).await;
        }
        service.sent.into_inner().unwrap()
    }

    /// Tests that a gap below a full response buffer is requested from a peer that connects after
    /// the only peer ahead disconnected.
    #[tokio::test]
    async fn test_gap_below_full_buffer_is_requested_after_disconnect() {
        let sync = sample_sync_at_height(1_000);
        let (peer_ahead, new_peer) = (sample_peer_ip(1), sample_peer_ip(2));
        add_peers(&sync, 1, 1, 3_000, 0);
        insert_requests_to(&sync, peer_ahead, 1_001..1_006);
        fill_response_buffer(&sync, 1_006);
        sync.remove_peer(&peer_ahead);
        assert_eq!(sync.failed_requests.lock().len(), 5);

        // Without a peer, nothing is sent.
        assert!(sent_by_request_passes(&sync).await.is_empty());

        add_peers(&sync, 2, 1, 3_000, 0);
        assert_eq!(sent_by_request_passes(&sync).await, vec![(new_peer, 1_001, 1_006)]);
    }

    /// Tests that a gap below a full response buffer is requested again after the node removes the
    /// only peer ahead for not answering it, and the peer's locators arrive again.
    #[tokio::test]
    async fn test_gap_below_full_buffer_is_requested_after_timeout() {
        let sync = sample_sync_at_height(1_000);
        let peer_ip = sample_peer_ip(1);
        add_peers(&sync, 1, 1, 3_000, 0);
        let timestamp = Instant::now() - BLOCK_REQUEST_TIMEOUT - Duration::from_secs(1);
        for height in 1_001..1_006 {
            sync.requests.write().insert(height, OutstandingRequest {
                request: (None, None, indexset![peer_ip]),
                timestamp,
                issue: 0,
                response: None,
                wire_bytes: 0,
                asked_again_at: None,
            });
        }
        fill_response_buffer(&sync, 1_006);

        assert!(sent_by_request_passes(&sync).await.is_empty());
        assert!(!sync.locators.read().contains_key(&peer_ip));

        add_peers(&sync, 1, 1, 3_000, 0);
        assert_eq!(sent_by_request_passes(&sync).await, vec![(peer_ip, 1_001, 1_006)]);
    }

    /// Tests that a gap below a full response buffer is requested again after the only peer ahead
    /// advertises a lower height for a while.
    #[tokio::test]
    async fn test_gap_below_full_buffer_is_requested_after_lower_locators() {
        let sync = sample_sync_at_height(1_000);
        let peer_ip = sample_peer_ip(1);
        add_peers(&sync, 1, 1, 3_000, 0);
        insert_requests_to(&sync, peer_ip, 1_001..1_006);
        fill_response_buffer(&sync, 1_006);
        sync.insert_block_unavailable(peer_ip, BlockRequest::new(1_001, 1_006).unwrap(), not_yet(1_000));
        assert_eq!(sync.failed_requests.lock().len(), 5);

        add_peers(&sync, 1, 1, 1_000, 0);
        assert!(sent_by_request_passes(&sync).await.is_empty());

        add_peers(&sync, 1, 1, 3_000, 0);
        assert_eq!(sent_by_request_passes(&sync).await, vec![(peer_ip, 1_001, 1_006)]);
    }

    /// Tests that a gap below a full response buffer is requested when it is in neither the
    /// requests nor the failed requests, e.g. after [`BlockSync::remove_block_response`].
    #[tokio::test]
    async fn test_untracked_gap_below_full_buffer_is_requested() {
        let sync = sample_sync_at_height(1_000);
        add_peers(&sync, 1, 1, 3_000, 0);
        fill_response_buffer(&sync, 1_002);
        assert_eq!(sent_by_request_passes(&sync).await, vec![(sample_peer_ip(1), 1_001, 1_002)]);
    }

    /// Tests that a gap below a full response buffer is requested when answered requests remain
    /// below it, between the ledger height and the sync height.
    #[tokio::test]
    async fn test_untracked_gap_above_sync_height_is_requested() {
        let sync = sample_sync_at_height(1_000);
        add_peers(&sync, 1, 1, 3_000, 0);
        fill_response_buffer(&sync, 1_001);
        sync.requests.write().retain(|height, _| *height <= 1_010);
        sync.set_sync_height(1_010);
        fill_response_buffer(&sync, 1_012);
        assert_eq!(sent_by_request_passes(&sync).await, vec![(sample_peer_ip(1), 1_011, 1_012)]);
    }

    /// Tests that a `Pruned` reply raises the floor, releases the whole chunk at once, and that the
    /// chunk is re-issued at once to a peer that serves it.
    #[test]
    fn test_pruned_releases_and_reissues_chunk() {
        let sync = sample_sync_at_height(0);
        let (peer_a, peer_b) = (sample_peer_ip(1), sample_peer_ip(2));
        add_peers(&sync, 1, 1, 20, 0);
        insert_requests_to(&sync, peer_a, 1..11);
        add_peers(&sync, 2, 1, 20, 0);

        // The reply releases the chunk only.
        let request = BlockRequest::new(1, 6).unwrap();
        sync.insert_block_unavailable(peer_a, request, pruned(8));
        assert_eq!(floor_of(&sync, peer_a), Some(8));
        assert_eq!(sync.failed_requests.lock().keys().copied().collect::<Vec<_>>(), (1..6).collect::<Vec<_>>());
        assert_eq!(sync.requests.read().keys().copied().collect::<Vec<_>>(), (6..11).collect::<Vec<_>>());

        let (requests, sync_peers) = sync.prepare_block_requests().pop().unwrap();
        assert_eq!(heights_of(&requests), (1..6).collect::<Vec<_>>());
        assert_eq!(sync_peers.keys().copied().collect::<Vec<_>>(), vec![peer_b]);
        assert!(sync.failed_requests.lock().is_empty());
    }

    /// Tests that a `NotYet` reply caps the peer's tip: the chunk is re-issued to the peer only up
    /// to the height it reported, and the rest waits for another peer or new locators.
    #[test]
    fn test_not_yet_caps_peer_tip() {
        let sync = sample_sync_at_height(0);
        let peer_ip = sample_peer_ip(1);
        add_peers(&sync, 1, 1, 10, 0);
        insert_requests_to(&sync, peer_ip, 1..11);

        // The reply releases the chunk only.
        sync.insert_block_unavailable(peer_ip, BlockRequest::new(6, 11).unwrap(), not_yet(7));
        assert_eq!(sync.requests.read().keys().copied().collect::<Vec<_>>(), (1..6).collect::<Vec<_>>());
        assert_eq!(tip_cap_of(&sync, peer_ip), Some(7));
        assert_eq!(sync.failed_requests.lock().len(), 5);

        let (requests, sync_peers) = sync.prepare_block_requests().pop().unwrap();
        assert_eq!(heights_of(&requests), vec![6, 7]);
        assert!(sync_peers.contains_key(&peer_ip));
        // Once those are outstanding, no peer serves the rest.
        insert_requests_to(&sync, peer_ip, 6..8);
        assert!(sync.prepare_block_requests().is_empty());
        assert_eq!(sync.failed_requests.lock().keys().copied().collect::<Vec<_>>(), vec![8, 9, 10]);
    }

    /// Tests that a prepared chunk is sent only to peers that serve all of it.
    #[test]
    fn test_select_sync_ips_checks_whole_chunk() {
        let sync = sample_sync_at_height(0);
        let peer_ip = sample_peer_ip(1);
        add_peers(&sync, 1, 1, 10, 0);
        let sync_peers: IndexMap<_, _> = [(peer_ip, sample_block_locators(10))].into_iter().collect();
        assert!(sync.select_sync_ips(&sync_peers, 6..11, 1, |_| false).is_some());

        insert_requests_to(&sync, peer_ip, 6..11);
        sync.insert_block_unavailable(peer_ip, BlockRequest::new(6, 11).unwrap(), not_yet(8));
        assert!(sync.select_sync_ips(&sync_peers, 6..9, 1, |_| false).is_some());
        assert!(sync.select_sync_ips(&sync_peers, 6..10, 1, |_| false).is_none());

        sync.insert_block_unavailable(peer_ip, BlockRequest::new(1, 6).unwrap(), pruned(4));
        assert!(sync.select_sync_ips(&sync_peers, 3..8, 1, |_| false).is_none());
        assert!(sync.select_sync_ips(&sync_peers, 4..8, 1, |_| false).is_some());
    }

    /// Tests that floors never decrease while the peer is connected, and that `remove_peer` clears
    /// them.
    #[test]
    fn test_floor_never_decreases_until_removed() {
        let sync = sample_sync_at_height(0);
        let peer_ip = sample_peer_ip(1);
        add_peers(&sync, 1, 1, 100, 10);
        assert_eq!(floor_of(&sync, peer_ip), Some(10));

        // A lower floor, from a `Ping` with the same or new locators or from a reply, is ignored.
        add_peers(&sync, 1, 1, 100, 5);
        add_peers(&sync, 1, 1, 101, 5);
        sync.insert_block_unavailable(peer_ip, BlockRequest::new(1, 6).unwrap(), pruned(7));
        assert_eq!(floor_of(&sync, peer_ip), Some(10));
        // No floor at all keeps it too.
        sync.update_peer_locators(peer_ip, &sample_block_locators(102), None).unwrap();
        assert_eq!(floor_of(&sync, peer_ip), Some(10));

        // A higher one raises it, even with unchanged locators.
        add_peers(&sync, 1, 1, 102, 20);
        sync.insert_block_unavailable(peer_ip, BlockRequest::new(20, 25).unwrap(), pruned(30));
        assert_eq!(floor_of(&sync, peer_ip), Some(30));

        sync.remove_peer(&peer_ip);
        assert_eq!(floor_of(&sync, peer_ip), None);
        sync.update_peer_locators(peer_ip, &sample_block_locators(102), None).unwrap();
        assert_eq!(floor_of(&sync, peer_ip), Some(0));
    }

    /// Tests that new locators clear the tip cap, and unchanged ones do not.
    #[test]
    fn test_new_locators_clear_tip_cap() {
        let sync = sample_sync_at_height(0);
        let peer_ip = sample_peer_ip(1);
        add_peers(&sync, 1, 1, 10, 0);
        insert_requests_to(&sync, peer_ip, 6..11);
        sync.insert_block_unavailable(peer_ip, BlockRequest::new(6, 11).unwrap(), not_yet(7));

        add_peers(&sync, 1, 1, 10, 0);
        assert_eq!(tip_cap_of(&sync, peer_ip), Some(7));
        add_peers(&sync, 1, 1, 11, 0);
        assert_eq!(tip_cap_of(&sync, peer_ip), None);
    }

    /// Tests that a reply that arrives after its requests were reassigned or completed still
    /// records the floor, and releases nothing; and that one from a removed peer records nothing.
    #[test]
    fn test_late_reply() {
        let sync = sample_sync_at_height(0);
        let (peer_a, peer_b) = (sample_peer_ip(1), sample_peer_ip(2));
        add_peers(&sync, 1, 2, 20, 0);
        // The chunk was reassigned to peer B.
        insert_requests_to(&sync, peer_b, 1..6);

        sync.insert_block_unavailable(peer_a, BlockRequest::new(1, 6).unwrap(), pruned(6));
        assert_eq!(floor_of(&sync, peer_a), Some(6));
        assert!(sync.failed_requests.lock().is_empty());
        assert_eq!(sync.requests.read().len(), 5);
        assert!(sync.requests.read().values().all(|request| request.sync_ips() == &indexset![peer_b]));

        sync.remove_peer(&peer_a);
        sync.insert_block_unavailable(peer_a, BlockRequest::new(1, 6).unwrap(), pruned(9));
        assert_eq!(floor_of(&sync, peer_a), None);
        assert_eq!(sync.requests.read().len(), 5);
    }

    /// Tests that a failed batch no peer serves stays queued and does not block new requests below
    /// it.
    #[test]
    fn test_failed_batch_without_serving_peer_falls_through() {
        let sync = sample_sync_at_height(1_000);
        let peer_ip = sample_peer_ip(1);
        add_peers(&sync, 1, 1, 1_100, 0);
        insert_requests_to(&sync, peer_ip, 1_050..1_055);
        sync.insert_block_unavailable(peer_ip, BlockRequest::new(1_050, 1_055).unwrap(), not_yet(1_040));

        let (requests, _) = sync.prepare_block_requests().pop().unwrap();
        assert_eq!(heights_of(&requests), (1_001..=1_040).collect::<Vec<_>>());
        assert_eq!(sync.failed_requests.lock().len(), 5);
    }

    /// Returns whether block sync is stuck after the stuck predicate has held for the grace period
    /// (see [`BlockSync::stuck_for`]).
    fn is_stuck(sync: &BlockSync<CurrentNetwork>) -> bool {
        let now = Instant::now();
        sync.stuck_for_at(now);
        sync.stuck_for_at(now + STUCK_SYNC_GRACE).is_some()
    }

    /// Tests the stuck predicate: the peers ahead must all have floors above the next needed block,
    /// be a strict majority of the peers with locators, and number at least
    /// `MINIMUM_NUMBER_OF_PEERS` peers with locators unless the node only connects to trusted peers.
    #[test]
    fn test_stuck_predicate() {
        const HEIGHT: u32 = 1_000;
        // (peers above with a floor above the next block, peers at this node's height, stuck)
        let cases = [
            (1, 2, false), // A lone peer among honest peers.
            (2, 2, false), // Half is not a strict majority.
            (2, 0, false), // Too few peers.
            (2, 1, true),
            (3, 0, true),
        ];
        for (num_pruned, num_level, stuck) in cases {
            let sync = sample_sync_at_height(HEIGHT);
            add_peers(&sync, 1, num_pruned, HEIGHT + 100, HEIGHT + 2);
            add_peers(&sync, 1 + num_pruned as u16, num_level, HEIGHT, 0);
            assert!(sync.prepare_block_requests().is_empty());
            assert_eq!(is_stuck(&sync), stuck, "{num_pruned} pruned, {num_level} level");
        }

        // One peer ahead that serves the next block clears it.
        let sync = sample_sync_at_height(HEIGHT);
        add_peers(&sync, 1, 3, HEIGHT + 100, HEIGHT + 2);
        assert!(is_stuck(&sync));
        add_peers(&sync, 4, 1, HEIGHT + 100, HEIGHT + 1);
        assert!(!is_stuck(&sync));

        // Without a floor report, the floor is 0.
        let sync = sample_sync_at_height(HEIGHT);
        for id in 1..=3 {
            sync.update_peer_locators(sample_peer_ip(id), &sample_block_locators(HEIGHT + 100), None).unwrap();
        }
        assert!(!is_stuck(&sync));
    }

    /// Tests that a node that only connects to trusted peers needs no minimum number of peers.
    #[test]
    fn test_stuck_predicate_trusted_peers_only() {
        for trusted_peers_only in [true, false] {
            let sync = sample_sync_at_height(1_000).with_trusted_peers_only(trusted_peers_only);
            add_peers(&sync, 1, 1, 1_100, 1_002);
            assert_eq!(is_stuck(&sync), trusted_peers_only);
        }
    }

    /// Tests that a request for the next block, or one awaiting a response, means sync can still
    /// progress, while an answered request above a gap does not.
    #[test]
    fn test_stuck_predicate_outstanding_requests() {
        let sync = sample_sync_at_height(0);
        add_peers(&sync, 1, 3, 100, 2);
        let genesis = {
            use snarkvm::prelude::FromBytes;
            Block::<CurrentNetwork>::from_bytes_le(CurrentNetwork::genesis_bytes()).unwrap()
        };
        let request = |sync_ips: IndexSet<SocketAddr>, response| OutstandingRequest {
            request: (None, None, sync_ips),
            timestamp: Instant::now(),
            issue: 0,
            response,
            wire_bytes: 0,
            asked_again_at: None,
        };

        sync.requests
            .write()
            .insert(6, request(indexset![sample_peer_ip(1)], Some((genesis.clone(), sample_peer_ip(2)))));
        assert!(is_stuck(&sync));

        sync.requests.write().insert(1, request(IndexSet::new(), Some((genesis, sample_peer_ip(2)))));
        assert!(!is_stuck(&sync));
        sync.requests.write().remove(&1);

        sync.requests.write().insert(7, request(indexset![sample_peer_ip(1)], None));
        assert!(!is_stuck(&sync));
    }

    /// Tests that the stuck predicate and request building use the ledger height when the sync
    /// height lags it.
    #[test]
    fn test_stale_sync_height_uses_ledger_height() {
        let sync = BlockSync::<CurrentNetwork>::new(Arc::new(sample_ledger_service(0)), ConnectionMode::Router);
        let sync = BlockSync { ledger: Arc::new(sample_ledger_service(1_000)), ..sync };
        assert_eq!(sync.get_sync_height(), 0);
        add_peers(&sync, 1, 3, 1_100, 1_001);

        assert_eq!(sync.prepare_block_requests().pop().unwrap().0.first().unwrap().0, 1_001);
        assert!(!is_stuck(&sync));
    }

    /// Tests that a `NotYet` reply to a request sent before the peer's locators changed does not
    /// cap the peer's tip, but still releases the chunk.
    #[test]
    fn test_not_yet_older_than_locators_is_ignored() {
        let sync = sample_sync_at_height(1_000);
        let peer_ip = sample_peer_ip(1);
        add_peers(&sync, 1, 1, 1_100, 0);
        insert_requests_to(&sync, peer_ip, 1_001..1_011);
        std::thread::sleep(Duration::from_millis(1));
        add_peers(&sync, 1, 1, 1_200, 0);

        sync.insert_block_unavailable(peer_ip, BlockRequest::new(1_001, 1_006).unwrap(), not_yet(1_000));
        assert_eq!(tip_cap_of(&sync, peer_ip), None);
        assert_eq!(sync.failed_requests.lock().len(), 5);
        assert_eq!(sync.requests.read().len(), 5);
    }

    /// Tests that the range requested from several peers is bounded by the latest height every
    /// one of them serves, so that each chunk can go to all of them.
    #[test]
    fn test_sync_peers_serve_the_whole_range() {
        let sync = sample_sync_at_height(1_000);
        let (peer_a, peer_b) = (sample_peer_ip(1), sample_peer_ip(2));
        add_peers(&sync, 1, 2, 1_100, 0);
        insert_requests_to(&sync, peer_a, 1_001..1_006);
        sync.insert_block_unavailable(peer_a, BlockRequest::new(1_001, 1_006).unwrap(), not_yet(1_003));

        // Peer B has no hash redundancy, so each chunk goes to both peers.
        let (requests, sync_peers) = sync.prepare_block_requests().pop().unwrap();
        assert_eq!(heights_of(&requests), vec![1_001, 1_002, 1_003]);
        let (_, (_, _, max_num_sync_ips)) = requests[0];
        assert!(max_num_sync_ips > 1);
        let sync_ips = sync.select_sync_ips(&sync_peers, 1_001..1_004, max_num_sync_ips, |_| false).unwrap();
        assert_eq!(sync_ips.len(), 2);

        // Above peer A's cap, peer B alone serves the chunk.
        insert_requests_to(&sync, peer_b, 1_001..1_004);
        let (requests, sync_peers) = sync.prepare_block_requests().pop().unwrap();
        assert_eq!(requests.first().unwrap().0, 1_004);
        assert_eq!(sync_peers.keys().copied().collect::<Vec<_>>(), vec![peer_b]);
        let end = requests.first().unwrap().0 + DataBlocks::<CurrentNetwork>::MAXIMUM_NUMBER_OF_BLOCKS as u32;
        assert_eq!(sync.select_sync_ips(&sync_peers, 1_004..end, max_num_sync_ips, |_| false).unwrap().len(), 1);
    }

    /// A communication service that records the block requests it sends.
    pub(crate) struct RecordingService {
        pub(crate) sent: std::sync::Mutex<Vec<(SocketAddr, u32, u32)>>,
        block_request_limit: Option<(usize, Duration)>,
    }

    impl Default for RecordingService {
        /// Returns a service with the router's block request limit.
        fn default() -> Self {
            let limit = (
                snarkos_node_router::MAXIMUM_BLOCK_REQUESTS_PER_INTERVAL,
                Duration::from_secs(snarkos_node_router::BLOCK_REQUEST_INTERVAL_IN_SECS as u64),
            );
            Self { sent: Default::default(), block_request_limit: Some(limit) }
        }
    }

    impl RecordingService {
        /// Returns a service without a block request limit, as the gateway is.
        pub(crate) fn unlimited() -> Self {
            Self { sent: Default::default(), block_request_limit: None }
        }

        /// Returns the number of block requests sent to `peer_ip`.
        fn num_sent_to(&self, peer_ip: SocketAddr) -> usize {
            self.sent.lock().unwrap().iter().filter(|(ip, _, _)| *ip == peer_ip).count()
        }
    }

    #[async_trait::async_trait]
    impl CommunicationService for RecordingService {
        type Message = (u32, u32);

        fn prepare_block_request(start: u32, end: u32) -> Self::Message {
            (start, end)
        }

        fn block_request_limit(&self) -> Option<(usize, Duration)> {
            self.block_request_limit
        }

        async fn send(
            &self,
            peer_ip: SocketAddr,
            (start, end): Self::Message,
        ) -> Option<tokio::sync::oneshot::Receiver<std::io::Result<()>>> {
            self.sent.lock().unwrap().push((peer_ip, start, end));
            let (sender, receiver) = tokio::sync::oneshot::channel();
            sender.send(Ok(())).unwrap();
            Some(receiver)
        }
    }

    /// A fetcher that records the block requests it is offered, and takes them if `takes`,
    /// but for those to a peer in `refuses`.
    #[derive(Default)]
    struct RecordingFetch {
        takes: bool,
        refuses: std::sync::Mutex<HashSet<SocketAddr>>,
        offered: std::sync::Mutex<Vec<(SocketAddr, u32, u32)>>,
        /// The issue of each request in `offered`.
        issues: std::sync::Mutex<Vec<u64>>,
        /// The requests that it says it still works on.
        fetching: std::sync::Mutex<HashSet<(SocketAddr, u64)>>,
        /// The peers that it says get no block request now.
        not_asked: std::sync::Mutex<HashMap<SocketAddr, Instant>>,
        /// Runs once, in the next call of `not_asked`. The second ask calls that between its two
        /// looks at the request; a pass of the request loop calls it before that, as it plans.
        in_not_asked: Hook,
        /// Runs once, in the next call of `fetch`, after the request is recorded.
        in_fetch: Hook,
    }

    /// What a test has a [`RecordingFetch`] do once inside a call.
    type Hook = std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>;

    /// Sets `hook` to do `what` to `sync` when it runs.
    fn set_hook(
        hook: &Hook,
        sync: &Arc<BlockSync<CurrentNetwork>>,
        what: impl FnOnce(&BlockSync<CurrentNetwork>) + Send + 'static,
    ) {
        let sync = sync.clone();
        *hook.lock().unwrap() = Some(Box::new(move || what(&sync)));
    }

    /// Runs `hook`, if a test has set it and it has not run.
    fn run_once(hook: &Hook) {
        let hook = hook.lock().unwrap().take();
        if let Some(hook) = hook {
            hook()
        }
    }

    impl BlockFetch for RecordingFetch {
        fn fetch(&self, peer_ip: SocketAddr, start: u32, end: u32, issue: u64) -> bool {
            self.offered.lock().unwrap().push((peer_ip, start, end));
            self.issues.lock().unwrap().push(issue);
            run_once(&self.in_fetch);
            self.takes && !self.refuses.lock().unwrap().contains(&peer_ip)
        }

        fn fetching(&self) -> HashSet<(SocketAddr, u64)> {
            self.fetching.lock().unwrap().clone()
        }

        fn not_asked(&self) -> HashMap<SocketAddr, Instant> {
            run_once(&self.in_not_asked);
            self.not_asked.lock().unwrap().clone()
        }
    }

    /// Returns block sync at height 1_000 with one peer at 1_020 and a fetcher, which takes the
    /// requests it is offered if `takes`.
    fn sample_sync_with_fetch(takes: bool) -> (BlockSync<CurrentNetwork>, Arc<RecordingFetch>) {
        let sync = sample_sync_at_height(1_000);
        add_peers(&sync, 1, 1, 1_020, 0);
        let fetch = Arc::new(RecordingFetch { takes, ..Default::default() });
        assert!(sync.set_block_fetch(fetch.clone()));
        assert!(!sync.set_block_fetch(fetch.clone()));
        (sync, fetch)
    }

    /// Returns the chunks of `start..end` as requests to the first sample peer.
    fn chunks_to_peer(start: u32, end: u32) -> Vec<(SocketAddr, u32, u32)> {
        (start..end).step_by(5).map(|start| (sample_peer_ip(1), start, (start + 5).min(end))).collect()
    }

    /// Tests that a block request the fetcher takes is not sent or counted, and stays outstanding.
    #[tokio::test]
    async fn test_fetcher_takes_block_requests() {
        let (sync, fetch) = sample_sync_with_fetch(true);
        let service = RecordingService::default();
        sync.try_issuing_block_requests(&service).await;
        assert_eq!(*fetch.offered.lock().unwrap(), chunks_to_peer(1_001, 1_021));
        assert!(service.sent.lock().unwrap().is_empty());
        // They do not count against the peer's block request limit.
        assert!(sync.sent_block_requests.lock().is_empty());
        let requests = sync.requests.read();
        assert_eq!(requests.keys().copied().collect::<Vec<_>>(), (1_001..1_021).collect::<Vec<_>>());
        assert!(requests.values().all(|request| request.sync_ips() == &indexset![sample_peer_ip(1)]));

        // Each chunk has an issue of its own, which its requests hold.
        let issues = fetch.issues.lock().unwrap().clone();
        assert_eq!(issues.iter().collect::<HashSet<_>>().len(), 4);
        for ((_, start, end), issue) in fetch.offered.lock().unwrap().iter().zip(issues) {
            assert!(requests.range(start..end).all(|(_, request)| request.issue == issue));
        }
    }

    /// Tests that a block request the fetcher does not take is sent and counted.
    #[tokio::test]
    async fn test_block_request_not_taken_is_sent() {
        let (sync, fetch) = sample_sync_with_fetch(false);
        let service = RecordingService::default();
        sync.try_issuing_block_requests(&service).await;
        assert_eq!(*fetch.offered.lock().unwrap(), chunks_to_peer(1_001, 1_021));
        assert_eq!(*service.sent.lock().unwrap(), chunks_to_peer(1_001, 1_021));
        assert_eq!(sync.sent_block_requests.lock()[&sample_peer_ip(1)].len(), 4);
    }

    /// Tests that a peer the fetcher does not ask gets no block request: nothing is offered or sent
    /// for it, with or without a block request limit, and the request loop is told when to look
    /// again. For a peer that is also at its block request limit, that is the later of the two
    /// times.
    #[tokio::test]
    async fn test_peer_the_fetcher_does_not_ask_gets_no_block_request() {
        let (sync, fetch) = sample_sync_with_fetch(false);
        let peer_ip = sample_peer_ip(1);
        let not_asked_until = |until| *fetch.not_asked.lock().unwrap() = HashMap::from([(peer_ip, until)]);
        let now = Instant::now();
        let until = now + Duration::from_secs(5);
        not_asked_until(until);

        let (limited, unlimited) = (RecordingService::default(), RecordingService::unlimited());
        assert_eq!(sync.try_issuing_block_requests(&unlimited).await, Some(until));
        assert_eq!(sync.try_issuing_block_requests(&limited).await, Some(until));

        let interval = limited.block_request_limit.unwrap().1;
        cap_peer(&sync, &limited, peer_ip, now);
        assert_eq!(sync.try_issuing_block_requests(&limited).await, Some(now + interval));
        not_asked_until(now + 2 * interval);
        assert_eq!(sync.try_issuing_block_requests(&limited).await, Some(now + 2 * interval));

        assert!(fetch.offered.lock().unwrap().is_empty() && sync.requests.read().is_empty());
        assert!(limited.sent.lock().unwrap().is_empty() && unlimited.sent.lock().unwrap().is_empty());
        assert_eq!(failed_heights(&sync), (1_001..1_021).collect::<Vec<_>>());

        // The peer is asked again.
        fetch.not_asked.lock().unwrap().clear();
        assert_eq!(sync.try_issuing_block_requests(&unlimited).await, None);
        assert_eq!(*unlimited.sent.lock().unwrap(), chunks_to_peer(1_001, 1_021));
    }

    /// Has the fetcher not ask the first sample peer, for a time that block sync logs as a wait.
    fn not_asked_for_a_logged_wait(fetch: &RecordingFetch) {
        let until = Instant::now() + 2 * MIN_LOGGED_REQUEST_WAIT;
        fetch.not_asked.lock().unwrap().insert(sample_peer_ip(1), until);
    }

    /// A pass in which the first sample peer takes one chunk, and is then not asked: the pass
    /// defers the next chunk.
    async fn pass_with_one_chunk_at_a_time(sync: &BlockSync<CurrentNetwork>, fetch: &Arc<RecordingFetch>) {
        fetch.not_asked.lock().unwrap().clear();
        let taking = fetch.clone();
        *fetch.in_fetch.lock().unwrap() = Some(Box::new(move || not_asked_for_a_logged_wait(&taking)));
        assert!(sync.try_issuing_block_requests(&RecordingService::unlimited()).await.is_some());
    }

    /// Tests that block sync with a fetcher says once that it waits while its peer takes one
    /// request at a time: each pass sends a chunk and defers the next. The wait is over after a
    /// pass that defers no chunk, and the next one is said again.
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_block_sync_says_once_that_it_waits_while_chunks_go_out_one_at_a_time() {
        let (sync, fetch) = sample_sync_with_fetch(true);
        let (peer_ip, service) = (sample_peer_ip(1), RecordingService::unlimited());
        for chunk in 1..4 {
            pass_with_one_chunk_at_a_time(&sync, &fetch).await;
            assert_eq!(*fetch.offered.lock().unwrap(), chunks_to_peer(1_001, 1_001 + 5 * chunk));
            assert_eq!(num_log_lines!("Block sync waits"), 1);
        }

        // The peer takes the last chunk and is asked on.
        fetch.not_asked.lock().unwrap().clear();
        assert_eq!(sync.try_issuing_block_requests(&service).await, None);
        assert_eq!(*fetch.offered.lock().unwrap(), chunks_to_peer(1_001, 1_021));

        // A chunk that is released waits for the peer: block sync says so again.
        not_asked_for_a_logged_wait(&fetch);
        sync.release_block_requests(peer_ip, fetch.issues.lock().unwrap()[0], 1_001..1_006);
        assert!(sync.try_issuing_block_requests(&service).await.is_some());
        assert_eq!(num_log_lines!("Block sync waits"), 2);
    }

    /// Tests that a pass which defers no chunk ends the wait also when it returns a time: the
    /// fetcher works on the request of the next height, so the pass returns the time of the
    /// second ask.
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_a_pass_that_defers_no_chunk_ends_the_wait_whatever_the_second_ask_returns() {
        let (sync, fetch) = sample_sync_with_fetch(true);
        let (peer_ip, service) = (sample_peer_ip(1), RecordingService::unlimited());
        for _ in 1..4 {
            pass_with_one_chunk_at_a_time(&sync, &fetch).await;
        }
        assert_eq!(num_log_lines!("Block sync waits"), 1);

        // The peer takes the last chunk while a task fetches the first.
        let issues = fetch.issues.lock().unwrap().clone();
        fetch.fetching.lock().unwrap().insert((peer_ip, issues[0]));
        fetch.not_asked.lock().unwrap().clear();
        let slot = sync.try_issuing_block_requests(&service).await;
        assert!(slot.is_some_and(|slot| slot > Instant::now() + SECOND_ASK_AFTER / 2), "{slot:?}");
        assert_eq!(*fetch.offered.lock().unwrap(), chunks_to_peer(1_001, 1_021));

        // A chunk that is released waits for the peer: block sync says so again.
        not_asked_for_a_logged_wait(&fetch);
        sync.release_block_requests(peer_ip, issues[1], 1_006..1_011);
        assert!(sync.try_issuing_block_requests(&service).await.is_some());
        assert_eq!(num_log_lines!("Block sync waits"), 2);
    }

    /// Tests that the wait of a validator is over once it is synced, although its last pass
    /// deferred a chunk: when it has fallen behind and a chunk waits, block sync says so again.
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_a_validator_that_was_synced_says_again_that_it_waits() {
        let sync = BlockSync::<CurrentNetwork>::new(Arc::new(sample_ledger_service(1_000)), ConnectionMode::Gateway);
        add_peers(&sync, 1, 1, 1_020, 0);
        let fetch = Arc::new(RecordingFetch { takes: true, ..Default::default() });
        assert!(sync.set_block_fetch(fetch.clone()));
        pass_with_one_chunk_at_a_time(&sync, &fetch).await;
        assert_eq!(num_log_lines!("Block sync waits"), 1);

        // The validator has the blocks up to the tip of its peer: the pass issues nothing.
        sync.set_sync_height(1_020);
        assert!(sync.is_block_synced());
        assert_eq!(sync.try_issuing_block_requests(&RecordingService::unlimited()).await, None);
        assert_eq!(fetch.offered.lock().unwrap().len(), 1);

        // The peer has moved on.
        add_peers(&sync, 1, 1, 1_200, 0);
        assert!(!sync.is_block_synced());
        pass_with_one_chunk_at_a_time(&sync, &fetch).await;
        assert_eq!((fetch.offered.lock().unwrap().len(), num_log_lines!("Block sync waits")), (2, 2));
    }

    /// Tests that block sync without a fetcher says again that it waits after each chunk that it
    /// sent: here in every pass.
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_the_wait_line_without_a_fetcher_is_as_before() {
        let sync = sample_sync_at_height(1_000);
        let peer_ip = sample_peer_ip(1);
        add_peers(&sync, 1, 1, 100_000, 0);
        let service = RecordingService { block_request_limit: Some((4, Duration::from_secs(5))), ..Default::default() };

        // The peer gets the three requests of its limit, and the next chunk waits.
        assert!(sync.try_issuing_block_requests(&service).await.is_some());
        assert_eq!((service.num_sent_to(peer_ip), num_log_lines!("Block sync waits")), (3, 1));

        // One request has left the interval: a chunk is sent, and the next waits.
        sync.sent_block_requests.lock().get_mut(&peer_ip).unwrap().pop_front();
        assert!(sync.try_issuing_block_requests(&service).await.is_some());
        assert_eq!((service.num_sent_to(peer_ip), num_log_lines!("Block sync waits")), (4, 2));
    }

    /// Tests that a validator without a fetcher that is synced while a chunk waits, and falls
    /// behind while its peer is still at its limit, does not say again that it waits: only a
    /// chunk that is sent ends its wait.
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_the_wait_of_a_validator_without_a_fetcher_ends_only_at_a_chunk_sent() {
        let sync = BlockSync::<CurrentNetwork>::new(Arc::new(sample_ledger_service(1_000)), ConnectionMode::Gateway);
        add_peers(&sync, 1, 1, 1_020, 0);
        let service = RecordingService { block_request_limit: Some((4, Duration::from_secs(5))), ..Default::default() };
        assert!(sync.try_issuing_block_requests(&service).await.is_some());
        assert_eq!((service.sent.lock().unwrap().len(), num_log_lines!("Block sync waits")), (3, 1));

        sync.set_sync_height(1_020);
        assert_eq!((sync.is_block_synced(), sync.try_issuing_block_requests(&service).await), (true, None));

        // The peer has moved on, and is still at its limit.
        add_peers(&sync, 1, 1, 1_200, 0);
        assert!(sync.try_issuing_block_requests(&service).await.is_some());
        assert_eq!((service.sent.lock().unwrap().len(), num_log_lines!("Block sync waits")), (3, 1));
    }

    /// A fetcher that does not ask `marked` until `until`. The first time block sync asks it which
    /// peers get no request, between the pass's choice of sync peers and its choice of the peers
    /// of a chunk, the tip of `lowered` drops to 1,000, as a `NotYet` reply of that peer does.
    struct LoweringFetch {
        sync: std::sync::Weak<BlockSync<CurrentNetwork>>,
        marked: SocketAddr,
        until: Instant,
        lowered: SocketAddr,
        calls: AtomicU64,
    }

    impl BlockFetch for LoweringFetch {
        fn fetch(&self, peer_ip: SocketAddr, start: u32, end: u32, _issue: u64) -> bool {
            panic!("{start}..{end} was offered for '{peer_ip}'");
        }

        fn fetching(&self) -> HashSet<(SocketAddr, u64)> {
            HashSet::new()
        }

        fn not_asked(&self) -> HashMap<SocketAddr, Instant> {
            if self.calls.fetch_add(1, Ordering::Relaxed) == 0 {
                let sync = self.sync.upgrade().unwrap();
                insert_requests_to(&sync, self.lowered, 1_001..1_002);
                let not_yet = BlockResponseStatus::NotYet { latest_height: 1_000 };
                sync.insert_block_unavailable(self.lowered, BlockRequest::new(1_001, 1_006).unwrap(), not_yet);
                assert_eq!(tip_cap_of(&sync, self.lowered), Some(1_000));
            }
            HashMap::from([(self.marked, self.until)])
        }
    }

    /// Tests the request loop with a chunk whose sync peers are one that the fetcher does not ask
    /// and one that stopped serving the chunk after the pass chose it. That pass wakes the loop
    /// itself. The next pass waits for the peer that is not asked: the loop does not spin.
    #[tokio::test]
    async fn test_peer_not_asked_beside_one_that_stops_serving_does_not_spin_the_loop() {
        let sync = Arc::new(sample_sync_at_height(1_000));
        add_peers(&sync, 1, 2, 1_020, 0);
        let (marked, lowered) = (sample_peer_ip(1), sample_peer_ip(2));
        let until = Instant::now() + Duration::from_secs(5);
        let fetch =
            Arc::new(LoweringFetch { sync: Arc::downgrade(&sync), marked, until, lowered, calls: AtomicU64::new(0) });
        assert!(sync.set_block_fetch(fetch.clone()));
        let service = RecordingService::unlimited();

        // The request loop as a node runs it, for two seconds, and what each pass returned.
        let (end, mut next_request_slot, mut slots) = (Instant::now() + Duration::from_secs(2), None, vec![]);
        while Instant::now() < end {
            let deadline = next_request_slot.map_or(end, |slot: Instant| slot.min(end));
            let _ = tokio::time::timeout_at(deadline.into(), sync.wait_for_peer_update()).await;
            next_request_slot = sync.try_issuing_block_requests(&service).await;
            slots.push(next_request_slot);
        }
        // The first pass woke the loop; each pass after it returned when the peer is asked again.
        assert!(slots.len() <= 4, "{} passes", slots.len());
        assert_eq!((slots[0], slots[1..].iter().all(|slot| *slot == Some(until))), (None, true), "{slots:?}");
        assert!(slots.len() > 1 && service.sent.lock().unwrap().is_empty() && sync.requests.read().is_empty());
    }

    /// Tests that released block requests wake the request loop, whose next pass issues them again.
    #[tokio::test]
    async fn test_released_block_requests_are_issued_again() {
        let (sync, fetch) = sample_sync_with_fetch(true);
        let service = RecordingService::default();
        sync.try_issuing_block_requests(&service).await;
        let _ = tokio::time::timeout(Duration::ZERO, sync.wait_for_peer_update()).await;
        fetch.offered.lock().unwrap().clear();

        // Without a release, a pass issues nothing.
        sync.try_issuing_block_requests(&service).await;
        assert!(fetch.offered.lock().unwrap().is_empty());

        // The issue of the chunk 1,001..1,006.
        let issue = fetch.issues.lock().unwrap()[0];
        sync.release_block_requests(sample_peer_ip(1), issue, 1_003..1_006);
        assert_eq!(failed_heights(&sync), [1_003, 1_004, 1_005]);
        assert_eq!(sync.requests.read().len(), 17);
        tokio::time::timeout(Duration::from_secs(1), sync.wait_for_peer_update()).await.unwrap();

        sync.try_issuing_block_requests(&service).await;
        assert_eq!(*fetch.offered.lock().unwrap(), [(sample_peer_ip(1), 1_003, 1_006)]);
        assert_eq!(sync.requests.read().len(), 20);
        assert!(service.sent.lock().unwrap().is_empty());

        // A release of heights that hold no request of the issue to the peer changes nothing: of
        // another peer, of other heights, and of the heights that were issued again.
        sync.release_block_requests(sample_peer_ip(2), issue, 1_001..1_021);
        sync.release_block_requests(sample_peer_ip(1), issue, 1_021..1_100);
        sync.release_block_requests(sample_peer_ip(1), issue, 1_003..1_006);
        assert_eq!(sync.requests.read().len(), 20);
        assert!(sync.failed_requests.lock().is_empty());
    }

    /// Tests that what a fetcher gives for a request that is not of its issue, or not to its peer,
    /// changes nothing, and that a block for the request of its issue is taken once.
    #[test]
    fn test_fetched_blocks_are_taken_for_their_issue_only() {
        let sync = sample_sync_at_height(1_000);
        let (peer, other_peer) = (sample_peer_ip(1), sample_peer_ip(2));
        add_peers(&sync, 1, 2, 1_200, 0);
        let rng = &mut TestRng::default();
        let mut block = |height: u32| sample_block(height, 2 * u64::from(height), None, rng);
        let version = |height: u32| CurrentNetwork::CONSENSUS_VERSION(height).unwrap();
        let request = BlockRequest::new(1_001, 1_006).unwrap();
        let floor = |sync: &BlockSync<CurrentNetwork>| sync.locators.read()[&peer].floor;
        let mut is_taken = |peer, issue, height| {
            sync.insert_fetched_block(peer, issue, block(height), version(height), 0).unwrap() == FetchedBlock::Taken
        };

        let old = insert_requests_to(&sync, peer, 1_001..1_006);
        let others = insert_requests_to(&sync, peer, 1_006..1_011);
        assert!(is_taken(peer, old, 1_001));
        // The same block again, a block of another issue, one for another peer, and one with no request.
        assert!(!is_taken(peer, old, 1_001));
        assert!(!is_taken(peer, others, 1_002));
        assert!(!is_taken(other_peer, old, 1_002));
        assert!(!is_taken(peer, old, 1_050));
        assert_eq!(response_heights(&sync), [1_001]);
        assert_eq!(outstanding_heights(&sync), (1_002..1_011).collect::<Vec<_>>());

        // The heights 1,002 to 1,005 are issued again, to the same peer.
        sync.release_block_requests(peer, old, 1_002..1_006);
        assert_eq!(failed_heights(&sync), [1_002, 1_003, 1_004, 1_005]);
        sync.failed_requests.lock().clear();
        let new = insert_requests_to(&sync, peer, 1_002..1_006);

        // Nothing of the old issue changes the new requests, or the peer's floor.
        assert!(!is_taken(peer, old, 1_002));
        sync.release_block_requests(peer, old, 1_001..1_011);
        sync.insert_fetched_block_unavailable(peer, old, request, BlockResponseStatus::Pruned {
            oldest_retained: 1_100,
        });
        assert_eq!(response_heights(&sync), [1_001]);
        assert_eq!(outstanding_heights(&sync), (1_002..1_011).collect::<Vec<_>>());
        assert!(failed_heights(&sync).is_empty());
        assert_eq!(floor(&sync), 0);

        // The new issue is served, and its reply that the peer has pruned the blocks is heard.
        assert!(is_taken(peer, new, 1_002));
        let request = BlockRequest::new(1_003, 1_006).unwrap();
        sync.insert_fetched_block_unavailable(peer, new, request, BlockResponseStatus::Pruned {
            oldest_retained: 1_100,
        });
        assert_eq!(response_heights(&sync), [1_001, 1_002]);
        assert_eq!(failed_heights(&sync), [1_003, 1_004, 1_005]);
        assert_eq!(outstanding_heights(&sync), (1_006..1_011).collect::<Vec<_>>());
        assert_eq!(floor(&sync), 1_100);
    }

    /// Tests that a fetcher's `Pruned` for a request whose first height is no longer requested
    /// releases the heights that still are, and leaves the floor of the peer.
    #[test]
    fn test_fetched_block_unavailable_releases_what_is_left_of_its_request() {
        let sync = sample_sync_at_height(1_000);
        let peer = sample_peer_ip(1);
        add_peers(&sync, 1, 2, 1_200, 0);
        let issue = insert_requests_to(&sync, peer, 1_001..1_006);
        sync.requests.write().remove(&1_001);

        let request = BlockRequest::new(1_001, 1_006).unwrap();
        let pruned = BlockResponseStatus::Pruned { oldest_retained: 1_100 };
        sync.insert_fetched_block_unavailable(peer, issue, request, pruned);
        assert!(outstanding_heights(&sync).is_empty());
        assert_eq!(failed_heights(&sync), [1_002, 1_003, 1_004, 1_005]);
        assert_eq!(sync.locators.read()[&peer].floor, 0);
    }

    /// Tests that a fetch that ran out removes its peer, with every request to it, and that one
    /// whose request is gone, was issued again or awaits another peer removes nobody.
    #[test]
    fn test_fetch_that_ran_out_removes_the_peer() {
        let sync = sample_sync_at_height(1_000);
        let (peer, other) = (sample_peer_ip(1), sample_peer_ip(2));
        add_peers(&sync, 1, 2, 1_200, 0);
        let old = insert_requests_to(&sync, peer, 1_001..1_006);
        sync.remove_block_requests_to_peer(&peer);
        sync.failed_requests.lock().clear();
        let issue = insert_requests_to(&sync, peer, 1_001..1_006);
        let later = insert_requests_to(&sync, peer, 1_006..1_011);
        insert_requests_to(&sync, other, 1_011..1_016);
        // The peer answered a request a moment ago.
        sync.last_response_at.lock().insert(peer, (Instant::now(), Instant::now()));

        sync.fetch_ran_out(peer, old, 1_001..1_006);
        sync.fetch_ran_out(other, issue, 1_001..1_006);
        sync.fetch_ran_out(peer, issue, 1_006..1_011);
        sync.fetch_ran_out(peer, later, 1_001..1_006);
        assert_eq!(sync.locators.read().len(), 2);
        assert_eq!(outstanding_heights(&sync), (1_001..1_016).collect::<Vec<_>>());
        assert!(failed_heights(&sync).is_empty());

        // The last block of the request is still awaited.
        sync.fetch_ran_out(peer, issue, 1_005..1_006);
        assert_eq!(sync.locators.read().keys().copied().collect::<Vec<_>>(), [other]);
        assert_eq!(failed_heights(&sync), (1_001..1_011).collect::<Vec<_>>());
        assert_eq!(outstanding_heights(&sync), (1_011..1_016).collect::<Vec<_>>());
    }

    /// Tests that a fetched block that block sync refuses releases every request to the peer, as a
    /// block response does.
    #[test]
    fn test_fetched_block_that_is_refused_releases_the_requests_to_the_peer() {
        let sync = sample_sync_at_height(1_000);
        let peer = sample_peer_ip(1);
        add_peers(&sync, 1, 1, 1_200, 0);
        let rng = &mut TestRng::default();
        let block = sample_block(1_001, 2_002, None, rng);
        let version = CurrentNetwork::CONSENSUS_VERSION(1_001).unwrap();

        // The request expects another block at height 1,001.
        let issue = sync.next_issue.fetch_add(1, Ordering::Relaxed);
        let expected_hash = sample_block(1_001, 2_004, None, rng).hash();
        sync.insert_block_request(1_001, (Some(expected_hash), None, indexset![peer]), issue).unwrap();
        insert_requests_to(&sync, peer, 1_002..1_011);

        let refused = sync.insert_fetched_block(peer, issue, block, version, 0);
        assert!(matches!(refused, Err(InsertBlockResponseError::InvalidBlockHash { height: 1_001, .. })));
        assert!(sync.requests.read().is_empty());
        assert_eq!(failed_heights(&sync), (1_001..1_011).collect::<Vec<_>>());
    }

    /// Tests the consensus version check of a block that came over a link, at the first height of
    /// V12: with a version below the one of this node at that height, and with one above it, the
    /// block is refused with the error of that side, and the requests to the peer are released.
    /// With the version of this node the block is taken.
    #[test]
    fn test_fetched_block_with_another_consensus_version_is_refused() {
        let height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V12).unwrap();
        assert_eq!(CurrentNetwork::CONSENSUS_VERSION(height).unwrap(), ConsensusVersion::V12);
        let (peer, heights) = (sample_peer_ip(1), height..height + 5);
        let block = sample_block(height, 2 * u64::from(height), None, &mut TestRng::default());
        // What block sync says of the block with `version`, and the heights that it still awaits
        // of the peer after it.
        let fetched = |version| {
            let sync = sample_sync_at_height(10);
            let issue = insert_requests_to(&sync, peer, heights.clone());
            (sync.insert_fetched_block(peer, issue, block.clone(), version, 0), outstanding_heights(&sync))
        };

        let (behind, awaited) = fetched(ConsensusVersion::V11);
        let Err(InsertBlockResponseError::ConsensusVersionBehind { peer_version, expected_version, last_height }) =
            &behind
        else {
            panic!("{behind:?}")
        };
        assert_eq!(
            (*peer_version, *expected_version, *last_height),
            (ConsensusVersion::V11, ConsensusVersion::V12, height)
        );
        let behind = behind.unwrap_err();
        assert!(behind.is_consensus_version_behind() && !behind.is_consensus_version_ahead() && !behind.is_benign());
        assert!(awaited.is_empty());

        let (ahead, awaited) = fetched(ConsensusVersion::V13);
        let Err(InsertBlockResponseError::ConsensusVersionAhead { peer_version, expected_version, last_height }) =
            &ahead
        else {
            panic!("{ahead:?}")
        };
        assert_eq!(
            (*peer_version, *expected_version, *last_height),
            (ConsensusVersion::V13, ConsensusVersion::V12, height)
        );
        let ahead = ahead.unwrap_err();
        assert!(ahead.is_consensus_version_ahead() && !ahead.is_consensus_version_behind() && !ahead.is_benign());
        assert!(awaited.is_empty());

        let (taken, awaited) = fetched(ConsensusVersion::V12);
        // The block is no longer awaited, and the other blocks of the peer still are.
        assert_eq!((taken.unwrap(), awaited), (FetchedBlock::Taken, (height + 1..height + 5).collect::<Vec<_>>()));
    }

    /// The bytes of each fetched block in the tests of the bound on them: block sync holds its
    /// fill with five such blocks, and not with four.
    const FETCHED: u64 = 500 << 20;

    /// Returns block sync at height 1,000 with its ledger, a peer at 1,200 and a fetcher.
    fn sample_sync_that_fetches() -> (Arc<BlockSync<CurrentNetwork>>, Arc<MockLedgerService<CurrentNetwork>>) {
        let (sync, ledger) = sample_sync_with_ledger(1_000);
        add_peers(&sync, 1, 1, 1_200, 0);
        assert!(sync.set_block_fetch(Arc::new(RecordingFetch { takes: true, ..Default::default() })));
        (Arc::new(sync), ledger)
    }

    /// Gives `sync` the block at `height` as the first sample peer fetched it for `issue`, with
    /// [`FETCHED`] bytes. Returns what block sync did with it.
    fn insert_fetched(sync: &BlockSync<CurrentNetwork>, issue: u64, height: u32) -> FetchedBlock {
        insert_fetched_of(sync, issue, height, FETCHED)
    }

    /// As [`insert_fetched`], with `bytes` bytes.
    fn insert_fetched_of(sync: &BlockSync<CurrentNetwork>, issue: u64, height: u32, bytes: u64) -> FetchedBlock {
        insert_fetched_from(sync, sample_peer_ip(1), issue, height, bytes)
    }

    /// As [`insert_fetched_of`], as fetched from `peer_ip`.
    fn insert_fetched_from(
        sync: &BlockSync<CurrentNetwork>,
        peer_ip: SocketAddr,
        issue: u64,
        height: u32,
        bytes: u64,
    ) -> FetchedBlock {
        use crate::links::route::test_helpers::{block_at, version_at};
        sync.insert_fetched_block(peer_ip, issue, block_at(height), version_at(height), bytes).unwrap()
    }

    /// Requests `heights` from the first sample peer as one chunk, and gives `sync` each block as
    /// fetched (see [`insert_fetched`]). Returns what block sync did with each.
    fn fetch_blocks(sync: &BlockSync<CurrentNetwork>, heights: Range<u32>) -> Vec<FetchedBlock> {
        let issue = insert_requests_to(sync, sample_peer_ip(1), heights.clone());
        heights.map(|height| insert_fetched(sync, issue, height)).collect()
    }

    /// Returns the bytes of the fetched blocks that `sync` holds.
    fn held_bytes(sync: &BlockSync<CurrentNetwork>) -> u64 {
        BlockSync::held_block_bytes(&sync.requests.read())
    }

    /// Queues requests for `heights` as failed ones.
    fn fail_requests(sync: &BlockSync<CurrentNetwork>, heights: Range<u32>) {
        sync.failed_requests.lock().extend(heights.map(|height| (height, (None, None))));
    }

    /// Returns the heights of each batch that a pass of the request loop plans.
    fn planned(sync: &BlockSync<CurrentNetwork>) -> Vec<Vec<u32>> {
        let batches = sync.prepare_block_requests();
        batches.iter().map(|(requests, _)| heights_of(requests)).filter(|heights| !heights.is_empty()).collect()
    }

    fn heights(heights: Range<u32>) -> Vec<u32> {
        heights.collect()
    }

    /// A consumer shaped as a validator's pass over its blocks. It sets the sync height to the
    /// ledger's, takes the blocks after `from` by a peek and removes none, and sets the sync
    /// height to the last block it took. Returns that height.
    fn validator_pass(sync: &BlockSync<CurrentNetwork>, from: u32) -> u32 {
        sync.set_sync_height(sync.ledger.latest_block_height());
        let mut current = from;
        while sync.peek_next_block(current + 1).is_some() {
            current += 1;
        }
        if current > from {
            sync.set_sync_height(current);
        }
        current
    }

    /// Tests the passes of the request loop while block sync holds its fill of fetched blocks:
    /// a pass plans one chunk, from the height it needs next, and nothing once that is in flight.
    #[test]
    fn test_over_its_held_bytes_block_sync_plans_only_the_next_height() {
        let (sync, _) = sample_sync_that_fetches();
        fail_requests(&sync, 1_001..1_009);
        assert_eq!(fetch_blocks(&sync, 1_009..1_014), [FetchedBlock::Taken; 5]);
        fail_requests(&sync, 1_020..1_025);
        assert!(held_bytes(&sync) >= MAX_HELD_BLOCK_BYTES);

        // One chunk of the failed requests from the next height, and none of those above it.
        assert_eq!(planned(&sync), [heights(1_001..1_006)]);
        let still_failed = [heights(1_006..1_009), heights(1_020..1_025)].concat();
        assert_eq!(failed_heights(&sync), still_failed);

        // With the next height in flight a pass plans nothing: no failed request, no new height.
        insert_requests_to(&sync, sample_peer_ip(1), 1_001..1_006);
        assert!(planned(&sync).is_empty());
        assert_eq!(failed_heights(&sync), still_failed);

        // Below the low mark, block sync plans the failed requests as before, and then new heights.
        (1_011..1_014).for_each(|height| sync.remove_block_response(height));
        assert!(held_bytes(&sync) <= HELD_BLOCK_BYTES_LOW);
        assert_eq!(planned(&sync), [heights(1_006..1_009), heights(1_020..1_025)]);
        insert_requests_to(&sync, sample_peer_ip(1), 1_006..1_009);
        insert_requests_to(&sync, sample_peer_ip(1), 1_020..1_025);
        assert_eq!(planned(&sync)[0][..3], [1_011, 1_012, 1_013]);
    }

    /// Whether a call of `set_sync_height` wakes the request loop of `sync`.
    async fn setter_wakes(sync: &BlockSync<CurrentNetwork>) -> bool {
        let _ = tokio::time::timeout(Duration::ZERO, sync.wait_for_peer_update()).await;
        sync.set_sync_height(sync.get_sync_height());
        tokio::time::timeout(Duration::ZERO, sync.wait_for_peer_update()).await.is_ok()
    }

    /// Tests block sync one block under its fill: it is still at its fill. A pass plans none of
    /// the chunks that wait, none of them has room, a block of one is dropped, and the setter
    /// still wakes the request loop. So one block that leaves does not have every chunk
    /// requested for the one block there is room for.
    #[tokio::test]
    async fn test_one_block_under_its_fill_block_sync_plans_only_the_next_height() {
        let (sync, _) = sample_sync_that_fetches();
        assert_eq!(fetch_blocks(&sync, 1_001..1_006), [FetchedBlock::Taken; 5]);
        fail_requests(&sync, 1_006..1_046);

        // The consumer takes the block at 1,001, before anything asks block sync for its fill.
        sync.remove_block_response(1_001);
        sync.set_sync_height(1_001);
        assert_eq!(held_bytes(&sync), 4 * FETCHED);
        assert!((HELD_BLOCK_BYTES_LOW + 1..MAX_HELD_BLOCK_BYTES).contains(&held_bytes(&sync)));

        assert!(planned(&sync).is_empty());
        assert_eq!(failed_heights(&sync), heights(1_006..1_046));
        assert!((1_006..1_046).all(|height| !sync.has_room_for_fetched_block(height)));
        assert!(sync.has_room_for_fetched_block(1_002));
        let issue = insert_requests_to(&sync, sample_peer_ip(1), 1_046..1_051);
        assert_eq!(insert_fetched(&sync, issue, 1_046), FetchedBlock::NoRoom);
        assert!(setter_wakes(&sync).await);
    }

    /// Tests that block sync leaves its fill at the low mark: it then plans the chunks that wait,
    /// has room for their blocks and takes them, and the setter does not wake the request loop.
    /// Exactly the low mark is below the fill, and one byte more is not.
    #[tokio::test]
    async fn test_below_the_low_mark_block_sync_plans_as_before() {
        let (sync, _) = sample_sync_that_fetches();
        assert_eq!(fetch_blocks(&sync, 1_001..1_006), [FetchedBlock::Taken; 5]);
        fail_requests(&sync, 1_006..1_046);
        // The consumer takes three blocks.
        for height in 1_001..1_004 {
            sync.remove_block_response(height);
            sync.set_sync_height(height);
        }
        assert_eq!(held_bytes(&sync), 2 * FETCHED);
        assert!(held_bytes(&sync) <= HELD_BLOCK_BYTES_LOW);

        assert!(!setter_wakes(&sync).await);
        assert!(sync.has_room_for_fetched_block(1_006));
        assert_eq!(planned(&sync), [heights(1_006..1_046)]);
        let issue = insert_requests_to(&sync, sample_peer_ip(1), 1_046..1_051);
        assert_eq!(insert_fetched(&sync, issue, 1_046), FetchedBlock::Taken);

        // Three blocks that are the fill to the byte, and of which the first is the low mark.
        let (sync, _) = sample_sync_that_fetches();
        let issue = insert_requests_to(&sync, sample_peer_ip(1), 1_002..1_005);
        let rest = MAX_HELD_BLOCK_BYTES - HELD_BLOCK_BYTES_LOW - 1;
        for (height, bytes) in [(1_002, HELD_BLOCK_BYTES_LOW), (1_003, 1), (1_004, rest)] {
            assert_eq!(insert_fetched_of(&sync, issue, height, bytes), FetchedBlock::Taken);
        }
        fail_requests(&sync, 1_010..1_015);
        assert_eq!(planned(&sync), [vec![1_001]]);
        sync.remove_block_response(1_004);
        assert_eq!(held_bytes(&sync), HELD_BLOCK_BYTES_LOW + 1);
        assert!(!sync.has_room_for_fetched_block(1_010));
        assert_eq!(planned(&sync), [vec![1_001]]);
        sync.remove_block_response(1_003);
        assert_eq!(held_bytes(&sync), HELD_BLOCK_BYTES_LOW);
        assert!(sync.has_room_for_fetched_block(1_010));
        assert_eq!(planned(&sync), [heights(1_010..1_015)]);
    }

    /// Tests the fill to the byte: with exactly the most bytes that block sync holds it is at
    /// its fill, for the room rule, the planner and the setter alike, and with one byte less it
    /// is not.
    #[tokio::test]
    async fn test_exactly_the_cap_is_the_fill() {
        let (sync, _) = sample_sync_that_fetches();
        let issue = insert_requests_to(&sync, sample_peer_ip(1), 1_002..1_004);
        assert_eq!(insert_fetched_of(&sync, issue, 1_002, MAX_HELD_BLOCK_BYTES - 1), FetchedBlock::Taken);
        assert_eq!(insert_fetched_of(&sync, issue, 1_003, 1), FetchedBlock::Taken);
        assert_eq!(held_bytes(&sync), MAX_HELD_BLOCK_BYTES);
        fail_requests(&sync, 1_010..1_015);
        assert!(sync.has_room_for_fetched_block(1_001) && !sync.has_room_for_fetched_block(1_004));
        assert_eq!(planned(&sync), [vec![1_001]]);
        assert!(setter_wakes(&sync).await);

        let (sync, _) = sample_sync_that_fetches();
        let issue = insert_requests_to(&sync, sample_peer_ip(1), 1_002..1_003);
        assert_eq!(insert_fetched_of(&sync, issue, 1_002, MAX_HELD_BLOCK_BYTES - 1), FetchedBlock::Taken);
        fail_requests(&sync, 1_010..1_015);
        assert!(sync.has_room_for_fetched_block(1_004));
        assert_eq!(planned(&sync), [heights(1_010..1_015)]);
        assert!(!setter_wakes(&sync).await);
    }

    /// Tests what the log says of the fetched blocks that block sync holds: each stay at the fill
    /// once, with the bytes held and the most held so far, and the most held once nothing is.
    #[test]
    #[tracing_test::traced_test]
    fn test_the_log_says_each_stay_at_the_fill_and_the_most_held() {
        let (sync, _) = sample_sync_that_fetches();

        // The first stay, of two passes.
        assert_eq!(fetch_blocks(&sync, 1_002..1_007), [FetchedBlock::Taken; 5]);
        (0..2).for_each(|_| drop(planned(&sync)));
        assert_eq!(num_log_lines!("Block sync holds"), 1);
        assert!(logs_contain(
            "Block sync holds 2500 MiB of fetched blocks: it requests only block 1001 (2500 MiB at most so far)"
        ));

        // The blocks leave. The sweep says the most that was held, once.
        (1_002..1_007).for_each(|height| sync.remove_block_response(height));
        assert_eq!(num_log_lines!("Block sync held up to"), 0);
        (0..2).for_each(|_| sync.handle_block_request_timeouts());
        assert_eq!(num_log_lines!("Block sync held up to"), 1);
        assert!(logs_contain("Block sync held up to 2500 MiB of fetched blocks"));
        drop(planned(&sync));

        // The second stay, with one block more: the one at the height needed next.
        assert_eq!(fetch_blocks(&sync, 1_002..1_007), [FetchedBlock::Taken; 5]);
        assert_eq!(fetch_blocks(&sync, 1_001..1_002), [FetchedBlock::Taken]);
        drop(planned(&sync));
        assert_eq!(num_log_lines!("Block sync holds"), 2);
        assert!(logs_contain(
            "Block sync holds 3000 MiB of fetched blocks: it requests only block 1001 (3000 MiB at most so far)"
        ));
    }

    /// Tests the insert as the first to ask after a stay at the fill: the blocks have left, and a
    /// block above the next height comes. The insert asks with what block sync holds now, so the
    /// block is taken.
    #[test]
    fn test_after_a_stay_at_the_fill_the_insert_asks_with_what_is_held_now() {
        let (sync, _) = sample_sync_that_fetches();
        assert_eq!(fetch_blocks(&sync, 1_001..1_006), [FetchedBlock::Taken; 5]);
        let issue = insert_requests_to(&sync, sample_peer_ip(1), 1_010..1_011);
        // Four blocks leave, and nothing asks block sync meanwhile.
        (1_002..1_006).for_each(|height| sync.remove_block_response(height));
        assert!(held_bytes(&sync) <= HELD_BLOCK_BYTES_LOW);
        assert_eq!(insert_fetched(&sync, issue, 1_010), FetchedBlock::Taken);
    }

    /// Tests that block sync is not at its fill once it holds nothing, whichever of the room
    /// rule, the setter and the planner is asked first, and that it is again at the next fill.
    #[tokio::test]
    async fn test_the_fill_ends_when_nothing_is_held() {
        for first_asked in 0..3 {
            let (sync, _) = sample_sync_that_fetches();
            assert_eq!(fetch_blocks(&sync, 1_002..1_007), [FetchedBlock::Taken; 5]);
            fail_requests(&sync, 1_010..1_015);
            assert_eq!(planned(&sync), [vec![1_001]]);

            // The blocks leave, and nothing asks block sync meanwhile.
            (1_002..1_007).for_each(|height| sync.remove_block_response(height));
            assert_eq!(held_bytes(&sync), 0);
            for asked in (0..3).map(|n| (first_asked + n) % 3) {
                match asked {
                    0 => assert!(sync.has_room_for_fetched_block(1_010), "{first_asked}"),
                    1 => assert!(!setter_wakes(&sync).await, "{first_asked}"),
                    _ => assert_eq!(planned(&sync), [heights(1_010..1_015)], "{first_asked}"),
                }
            }

            assert_eq!(fetch_blocks(&sync, 1_002..1_007), [FetchedBlock::Taken; 5]);
            assert_eq!(planned(&sync), [vec![1_001]]);
        }
    }

    /// Tests that the height block sync needs next is fetched whatever it holds: its request is
    /// planned if it failed or was never made, and left alone if it is in flight; there is room
    /// for its block, and for no block above it. Once the ledger has the blocks, there is room.
    #[test]
    fn test_the_next_height_is_fetched_whatever_block_sync_holds() {
        for case in ["failed", "never requested", "in flight"] {
            let (sync, ledger) = sample_sync_that_fetches();
            let peer_ip = sample_peer_ip(1);
            assert_eq!(fetch_blocks(&sync, 1_002..1_007), [FetchedBlock::Taken; 5], "{case}");
            fail_requests(&sync, 1_010..1_015);
            let in_flight = match case {
                "failed" => {
                    fail_requests(&sync, 1_001..1_002);
                    None
                }
                "never requested" => None,
                _ => Some(insert_requests_to(&sync, peer_ip, 1_001..1_002)),
            };

            let planned_heights = planned(&sync);
            let issue = match in_flight {
                Some(issue) => {
                    assert!(planned_heights.is_empty(), "{case}");
                    issue
                }
                None => {
                    assert_eq!(planned_heights, [[1_001]], "{case}");
                    insert_requests_to(&sync, peer_ip, 1_001..1_002)
                }
            };
            assert_eq!(failed_heights(&sync), heights(1_010..1_015), "{case}");

            assert!(sync.has_room_for_fetched_block(1_001), "{case}");
            assert!((1_002..1_020).all(|height| !sync.has_room_for_fetched_block(height)), "{case}");
            assert_eq!(insert_fetched(&sync, issue, 1_001), FetchedBlock::Taken, "{case}");
            assert_eq!(held_bytes(&sync), 6 * FETCHED, "{case}");

            // The ledger takes the six blocks, as a client applies them.
            for height in 1_001..1_007 {
                assert!(sync.peek_next_block(height).is_some(), "{case}");
                ledger.advance_height();
                sync.remove_block_response(height);
            }
            assert_eq!(held_bytes(&sync), 0, "{case}");
            assert!((1_007..1_020).all(|height| sync.has_room_for_fetched_block(height)), "{case}");
            assert_eq!(planned(&sync), [heights(1_010..1_015)], "{case}");
        }
    }

    /// Tests the height a validator needs next: the one after its sync height, which is above the
    /// ledger's while blocks are pending. While block sync holds its fill there is room up to that
    /// height and for none above. A block that arrives above it in the middle of the validator's
    /// pass is dropped, and fetched again when the pass has ended.
    #[test]
    fn test_a_validators_next_height_is_above_its_pending_blocks() {
        let (sync, ledger) = sample_sync_that_fetches();
        let peer_ip = sample_peer_ip(1);
        assert_eq!(fetch_blocks(&sync, 1_001..1_006), [FetchedBlock::Taken; 5]);
        // The pass takes the five blocks. None is in the ledger yet.
        assert_eq!(validator_pass(&sync, 1_000), 1_005);
        assert_eq!((ledger.latest_block_height(), sync.get_sync_height()), (1_000, 1_005));
        assert_eq!(held_bytes(&sync), 5 * FETCHED);

        assert!((1_001..=1_006).all(|height| sync.has_room_for_fetched_block(height)));
        assert!((1_007..1_020).all(|height| !sync.has_room_for_fetched_block(height)));
        assert_eq!(planned(&sync), [heights(1_006..1_011)]);
        let issue = insert_requests_to(&sync, peer_ip, 1_006..1_011);
        assert_eq!(insert_fetched(&sync, issue, 1_006), FetchedBlock::Taken);

        // The pass has not ended: block 1,007 is dropped, and its task releases the rest.
        assert_eq!(insert_fetched(&sync, issue, 1_007), FetchedBlock::NoRoom);
        assert_eq!(response_heights(&sync), heights(1_001..1_007));
        sync.release_block_requests(peer_ip, issue, 1_007..1_011);
        assert!(planned(&sync).is_empty());

        // The pass ends at 1,006: the request loop plans 1,007 again, and its block is held.
        assert_eq!(validator_pass(&sync, 1_005), 1_006);
        assert_eq!(planned(&sync), [heights(1_007..1_011)]);
        let issue = insert_requests_to(&sync, peer_ip, 1_007..1_011);
        assert_eq!(insert_fetched(&sync, issue, 1_007), FetchedBlock::Taken);
        assert_eq!(insert_fetched(&sync, issue, 1_008), FetchedBlock::NoRoom);
        assert_eq!(held_bytes(&sync), 7 * FETCHED);
    }

    /// Tests a validator that reads its blocks again from the ledger's height, as it does when it
    /// has cleared its pending blocks, while block sync holds its fill: every block up to the sync
    /// height is still there. A call that sets the sync height to what it is wakes the request
    /// loop, whose pass drops the blocks that the ledger has by then.
    #[tokio::test]
    async fn test_a_replay_from_the_ledger_height_finds_every_block_under_the_cap() {
        let (sync, ledger) = sample_sync_that_fetches();
        assert_eq!(fetch_blocks(&sync, 1_001..1_006), [FetchedBlock::Taken; 5]);
        assert_eq!(validator_pass(&sync, 1_000), 1_005);
        // A pass of the request loop requests the next height. Its block is held, the block after
        // it is dropped for want of room, and the validator takes the one that is held.
        let service = RecordingService::unlimited();
        sync.try_issuing_block_requests(&service).await;
        let issue = issue_at(&sync, 1_006).unwrap();
        assert_eq!(insert_fetched(&sync, issue, 1_006), FetchedBlock::Taken);
        assert_eq!(insert_fetched(&sync, issue, 1_007), FetchedBlock::NoRoom);
        assert_eq!(validator_pass(&sync, 1_005), 1_006);
        sync.try_issuing_block_requests(&service).await;

        // The validator reads from the ledger's height again.
        assert_eq!(validator_pass(&sync, ledger.latest_block_height()), 1_006);
        assert_eq!(held_bytes(&sync), 6 * FETCHED);

        // The sync height does not rise in such a pass. The call wakes the request loop all the same.
        let _ = tokio::time::timeout(Duration::ZERO, sync.wait_for_peer_update()).await;
        sync.set_sync_height(sync.get_sync_height());
        tokio::time::timeout(Duration::from_secs(1), sync.wait_for_peer_update()).await.unwrap();

        // The ledger has passed two heights: the next pass of the request loop drops their blocks.
        ledger.advance_height();
        ledger.advance_height();
        sync.try_issuing_block_requests(&service).await;
        assert_eq!(response_heights(&sync), heights(1_003..1_007));
        assert_eq!(held_bytes(&sync), 4 * FETCHED);
    }

    /// A fetcher that takes every request, and releases at once those that block sync has no room
    /// for, as a fetch task does.
    struct ReleasingFetch(std::sync::Weak<BlockSync<CurrentNetwork>>);

    impl BlockFetch for ReleasingFetch {
        fn fetch(&self, peer_ip: SocketAddr, start: u32, end: u32, issue: u64) -> bool {
            let sync = self.0.upgrade().unwrap();
            if !sync.has_room_for_fetched_block(start) {
                sync.release_block_requests(peer_ip, issue, start..end);
            }
            true
        }

        /// It works on every request.
        fn fetching(&self) -> HashSet<(SocketAddr, u64)> {
            let sync = self.0.upgrade().unwrap();
            let requests = sync.requests.read();
            requests.values().flat_map(|request| request.sync_ips().iter().map(|ip| (*ip, request.issue))).collect()
        }

        fn not_asked(&self) -> HashMap<SocketAddr, Instant> {
            HashMap::new()
        }
    }

    /// Tests the request loop while block sync holds its fill and the height it needs next is in
    /// flight: the failed requests above that height stay queued, so the loop does not issue
    /// them to a fetcher that releases them at once, again and again.
    #[tokio::test]
    async fn test_no_room_does_not_spin_the_request_loop() {
        let (sync, _) = sample_sync_with_ledger(1_000);
        let sync = Arc::new(sync);
        add_peers(&sync, 1, 1, 1_200, 0);
        assert!(sync.set_block_fetch(Arc::new(ReleasingFetch(Arc::downgrade(&sync)))));
        insert_requests_to(&sync, sample_peer_ip(1), 1_001..1_002);
        assert_eq!(fetch_blocks(&sync, 1_002..1_007), [FetchedBlock::Taken; 5]);
        fail_requests(&sync, 1_010..1_020);
        let (service, issues) = (RecordingService::unlimited(), num_issues(&sync));

        // The request loop as a client runs it, for one second.
        let (end, mut next_request_slot, mut passes) = (Instant::now() + Duration::from_secs(1), None, 0);
        while Instant::now() < end {
            let deadline = next_request_slot.map_or(end, |slot: Instant| slot.min(end));
            let _ = tokio::time::timeout_at(deadline.into(), sync.wait_for_peer_update()).await;
            next_request_slot = sync.try_issuing_block_requests(&service).await;
            passes += 1;
        }
        assert_eq!(num_issues(&sync), issues, "{passes} passes");
        assert_eq!(failed_heights(&sync), heights(1_010..1_020));
        assert!(service.sent.lock().unwrap().is_empty());

        // Below the low mark, the loop issues them, and the fetcher keeps them.
        (1_004..1_007).for_each(|height| sync.remove_block_response(height));
        sync.try_issuing_block_requests(&service).await;
        assert_eq!(num_issues(&sync), issues + 2);
        assert!(failed_heights(&sync).is_empty());
    }

    /// Tests two blocks whose tasks both had room when they asked: the first takes block sync to
    /// its fill, and the second is dropped. Its request stays until its task releases it, the
    /// other requests to the peer stay, and the height is planned again once there is room.
    #[test]
    fn test_a_block_that_arrives_over_the_cap_is_dropped_and_its_height_released() {
        let (sync, _) = sample_sync_that_fetches();
        let peer_ip = sample_peer_ip(1);
        insert_requests_to(&sync, peer_ip, 1_001..1_002);
        assert_eq!(fetch_blocks(&sync, 1_002..1_006), [FetchedBlock::Taken; 4]);
        let (first, second) =
            (insert_requests_to(&sync, peer_ip, 1_006..1_011), insert_requests_to(&sync, peer_ip, 1_011..1_016));
        assert!(sync.has_room_for_fetched_block(1_006) && sync.has_room_for_fetched_block(1_011));

        assert_eq!(insert_fetched(&sync, first, 1_006), FetchedBlock::Taken);
        assert_eq!(insert_fetched(&sync, second, 1_011), FetchedBlock::NoRoom);
        assert_eq!(response_heights(&sync), heights(1_002..1_007));
        assert_eq!(held_bytes(&sync), 5 * FETCHED);
        // Nothing is released, and the peer stays.
        assert_eq!(outstanding_heights(&sync), [heights(1_001..1_002), heights(1_007..1_016)].concat());
        assert!(failed_heights(&sync).is_empty() && sync.locators.read().contains_key(&peer_ip));

        // The task of the block releases its height with the rest of its request.
        sync.release_block_requests(peer_ip, second, 1_011..1_016);
        assert_eq!(outstanding_heights(&sync), [heights(1_001..1_002), heights(1_007..1_011)].concat());
        assert_eq!(failed_heights(&sync), heights(1_011..1_016));
        assert!(planned(&sync).is_empty());

        // Below the low mark, the height is planned again.
        (1_003..1_006).for_each(|height| sync.remove_block_response(height));
        assert_eq!(planned(&sync), [heights(1_011..1_016)]);
    }

    /// Tests that the bytes of a fetched block are no longer held when the block leaves block
    /// sync: a client applies it, the request loop finds it in the ledger, the consumer removes
    /// it after a failure, or its sender is removed with its blocks.
    #[tokio::test]
    async fn test_held_bytes_fall_when_a_block_leaves() {
        use crate::links::route::test_helpers::version_at;
        let peer_ip = sample_peer_ip(1);

        // A client applies the blocks.
        let rng = &mut TestRng::default();
        let blocks = [sample_quorum_block(1_001, 2_002, rng), sample_quorum_block(1_002, 2_004, rng)];
        let ledger = sample_ledger_service(1_000).with_valid_block_hashes(blocks.iter().map(|block| block.hash()));
        let sync = BlockSync::<CurrentNetwork>::new(Arc::new(ledger), ConnectionMode::Router);
        add_peers(&sync, 1, 1, 1_200, 0);
        let issue = insert_requests_to(&sync, peer_ip, 1_001..1_003);
        for (block, wire_bytes) in blocks.into_iter().zip([7, 11]) {
            let height = block.height();
            let fetched = sync.insert_fetched_block(peer_ip, issue, block, version_at(height), wire_bytes).unwrap();
            assert_eq!(fetched, FetchedBlock::Taken);
        }
        assert_eq!(held_bytes(&sync), 18);
        assert!(sync.try_advancing_block_synchronization().await.unwrap());
        assert_eq!((sync.ledger.latest_block_height(), held_bytes(&sync)), (1_002, 0));

        // The ledger gets a block another way, and the request loop finds it there.
        let (sync, ledger) = sample_sync_that_fetches();
        assert_eq!(fetch_blocks(&sync, 1_001..1_005), [FetchedBlock::Taken; 4]);
        assert_eq!(held_bytes(&sync), 4 * FETCHED);
        ledger.advance_height();
        sync.handle_block_request_timeouts();
        assert_eq!((response_heights(&sync), held_bytes(&sync)), (heights(1_002..1_005), 3 * FETCHED));

        // The consumer removes a block that failed.
        sync.remove_block_response(1_003);
        assert_eq!((response_heights(&sync), held_bytes(&sync)), (vec![1_002, 1_004], 2 * FETCHED));

        // The sender of the blocks is removed with them.
        sync.remove_block_responses_from(peer_ip);
        assert_eq!((response_heights(&sync), held_bytes(&sync)), (vec![], 0));
    }

    /// Tests that block sync without a fetcher decides as if it held no bytes: its passes plan
    /// every failed request, and a call that sets the sync height wakes nobody.
    #[tokio::test]
    async fn test_block_sync_without_a_fetcher_never_counts_bytes() {
        for has_fetcher in [false, true] {
            let (sync, _) = sample_sync_with_ledger(1_000);
            add_peers(&sync, 1, 1, 1_200, 0);
            if has_fetcher {
                assert!(sync.set_block_fetch(Arc::new(RecordingFetch { takes: true, ..Default::default() })));
            }
            assert_eq!(fetch_blocks(&sync, 1_002..1_007), [FetchedBlock::Taken; 5]);
            fail_requests(&sync, 1_001..1_002);
            fail_requests(&sync, 1_010..1_015);
            assert!(held_bytes(&sync) >= MAX_HELD_BLOCK_BYTES);

            let _ = tokio::time::timeout(Duration::ZERO, sync.wait_for_peer_update()).await;
            sync.set_sync_height(1_000);
            let woke = tokio::time::timeout(Duration::ZERO, sync.wait_for_peer_update()).await.is_ok();
            assert_eq!(woke, has_fetcher);

            let all = vec![heights(1_001..1_002), heights(1_010..1_015)];
            assert_eq!(planned(&sync), if has_fetcher { all[..1].to_vec() } else { all });
        }
    }

    /// Marks the request at `height` as asked again at `asked_again_at`, with `peers`.
    fn mark_asked_again(sync: &BlockSync<CurrentNetwork>, height: u32, peers: &[SocketAddr], asked_again_at: Instant) {
        let mut requests = sync.requests.write();
        let request = requests.get_mut(&height).unwrap();
        *request.sync_ips_mut() = peers.iter().copied().collect();
        request.asked_again_at = Some(asked_again_at);
    }

    /// Returns the peers that the request at `height` still awaits.
    fn peers_at(sync: &BlockSync<CurrentNetwork>, height: u32) -> Vec<SocketAddr> {
        sync.requests.read()[&height].sync_ips().iter().copied().collect()
    }

    /// Returns block sync and its ledger at `height` (see [`sample_sync_with_ledger`]). Block
    /// sync asks another peer for the block it needs next after `second_ask_after`.
    pub(crate) fn sample_sync_that_asks_after(
        height: u32,
        second_ask_after: Duration,
    ) -> (BlockSync<CurrentNetwork>, Arc<MockLedgerService<CurrentNetwork>>) {
        let (mut sync, ledger) = sample_sync_with_ledger(height);
        sync.second_ask_after = second_ask_after;
        (sync, ledger)
    }

    /// Returns the peer that sent the block which block sync holds for `height`, if it holds one.
    pub(crate) fn sender_at(sync: &BlockSync<CurrentNetwork>, height: u32) -> Option<SocketAddr> {
        sync.requests.read().get(&height)?.response.as_ref().map(|(_, sender)| *sender)
    }

    /// Returns block sync at height 1,000 with a fetcher that takes what it is offered and
    /// `num_peers` peers at 1,005, and requests for the five blocks up to there from the first
    /// of them, on which the fetcher works. Block sync asks another peer after `second_ask_after`.
    /// A pass of its request loop has nothing to plan.
    fn sample_sync_that_asks_again(
        num_peers: usize,
        second_ask_after: Duration,
    ) -> (Arc<BlockSync<CurrentNetwork>>, Arc<RecordingFetch>, u64) {
        let (sync, _) = sample_sync_that_asks_after(1_000, second_ask_after);
        add_peers(&sync, 1, num_peers, 1_005, 0);
        let fetch = Arc::new(RecordingFetch { takes: true, ..Default::default() });
        assert!(sync.set_block_fetch(fetch.clone()));
        let issue = insert_requests_to(&sync, sample_peer_ip(1), 1_001..1_006);
        fetch.fetching.lock().unwrap().insert((sample_peer_ip(1), issue));
        (Arc::new(sync), fetch, issue)
    }

    /// Returns since when `height` has been the next height for the second ask, if it is the one
    /// whose time is kept, and when the request at `height` was last asked again.
    fn second_ask_times(sync: &BlockSync<CurrentNetwork>, height: u32) -> (Option<Instant>, Option<Instant>) {
        let next_since = sync.next_height_since.lock().filter(|next| next.height == height).map(|next| next.since);
        (next_since, sync.requests.read()[&height].asked_again_at)
    }

    /// Tests the order within a pass of the request loop: the chunks that the pass plans are
    /// offered to the fetcher first, and then the second peer for the block that block sync needs
    /// next. So a peer that is free gets a chunk that waited for it before it can be the second.
    #[tokio::test]
    async fn test_the_second_ask_comes_after_the_chunks_of_its_pass() {
        let (sync, fetch, _) = sample_sync_that_asks_again(2, Duration::ZERO);
        // The peers have five more blocks now: the pass plans a chunk.
        add_peers(&sync, 1, 2, 1_010, 0);
        assert!(sync.try_issuing_block_requests(&RecordingService::unlimited()).await.is_some());

        let offered = fetch.offered.lock().unwrap().clone();
        let (second_ask, chunks) = offered.split_last().unwrap();
        assert_eq!(*second_ask, (sample_peer_ip(2), 1_001, 1_002));
        assert!(!chunks.is_empty() && chunks.iter().all(|(_, start, end)| (*start, *end) == (1_006, 1_011)));
    }

    /// Has `what` done to `sync` between the two looks of its next second ask at the request of
    /// height 1,001: a direct call of the ask, not a pass.
    fn between_the_looks(
        fetch: &RecordingFetch,
        sync: &Arc<BlockSync<CurrentNetwork>>,
        what: impl FnOnce(&BlockSync<CurrentNetwork>) + Send + 'static,
    ) {
        set_hook(&fetch.in_not_asked, sync, move |sync| {
            // The first look has seen the request.
            assert!(second_ask_times(sync, 1_001).0.is_some());
            what(sync)
        });
    }

    /// Tests the second look of the ask at the request: the block of the first peer comes
    /// between the two looks. No peer is put on the request, which is complete, or offered.
    #[test]
    fn test_a_block_that_comes_between_the_two_looks_ends_the_second_ask() {
        let (sync, fetch, issue) = sample_sync_that_asks_again(3, Duration::ZERO);
        between_the_looks(&fetch, &sync, move |sync| {
            assert_eq!(insert_fetched(sync, issue, 1_001), FetchedBlock::Taken);
        });
        assert_eq!(sync.ask_another_peer_for_the_next_height(), None);
        assert!(fetch.offered.lock().unwrap().is_empty());
        assert!(peers_at(&sync, 1_001).is_empty() && sync.peek_next_block(1_001).is_some());
        assert_eq!(second_ask_times(&sync, 1_001).1, None);
    }

    /// Tests the second look between two candidates: the fetcher does not take the first of
    /// them, and the block of the first peer comes while it is offered. No other is offered.
    #[test]
    fn test_a_block_that_comes_while_a_candidate_is_offered_ends_the_second_ask() {
        let (sync, fetch, issue) = sample_sync_that_asks_again(3, Duration::ZERO);
        *fetch.refuses.lock().unwrap() = [2, 3].map(sample_peer_ip).into();
        set_hook(&fetch.in_fetch, &sync, move |sync| {
            assert_eq!(insert_fetched(sync, issue, 1_001), FetchedBlock::Taken);
        });
        assert!(sync.ask_another_peer_for_the_next_height().is_some());
        assert_eq!(fetch.offered.lock().unwrap().len(), 1);
        assert!(peers_at(&sync, 1_001).is_empty() && sync.peek_next_block(1_001).is_some());
        assert_eq!(sender_at(&sync, 1_001), Some(sample_peer_ip(1)));
    }

    /// Tests the second look for a request that was released and issued again, to the same peer,
    /// between the two looks: it is not the request that was judged, and gets no second peer and
    /// no mark.
    #[test]
    fn test_a_request_issued_again_between_the_two_looks_is_not_asked_again() {
        let (sync, fetch, issue) = sample_sync_that_asks_again(3, Duration::ZERO);
        let first = sample_peer_ip(1);
        between_the_looks(&fetch, &sync, move |sync| {
            sync.release_block_requests(first, issue, 1_001..1_002);
            sync.failed_requests.lock().clear();
            insert_requests_to(sync, first, 1_001..1_002);
        });
        assert_eq!(sync.ask_another_peer_for_the_next_height(), None);
        assert!(fetch.offered.lock().unwrap().is_empty());
        assert_eq!(peers_at(&sync, 1_001), [first]);
        assert_ne!(issue_at(&sync, 1_001), Some(issue));
        assert_eq!(second_ask_times(&sync, 1_001).1, None);
    }

    /// Tests the look at the locators: the one peer that can be the second is removed between
    /// the list of candidates and its turn. It is not put on the request after its requests
    /// were released.
    #[test]
    fn test_a_peer_removed_before_its_turn_is_not_put_on_the_request() {
        let (sync, fetch, _) = sample_sync_that_asks_again(2, Duration::ZERO);
        let (first, second) = (sample_peer_ip(1), sample_peer_ip(2));
        between_the_looks(&fetch, &sync, move |sync| sync.remove_peer(&second));
        assert_eq!(sync.ask_another_peer_for_the_next_height(), None);
        assert!(fetch.offered.lock().unwrap().is_empty());
        assert_eq!(peers_at(&sync, 1_001), [first]);
        assert_eq!(second_ask_times(&sync, 1_001).1, None);
    }

    /// Tests the second ask while block sync holds its fill of fetched blocks: the next height
    /// has room for the block of either peer. The second peer's is taken, the first peer's is
    /// then not awaited, and the bytes are counted once.
    #[test]
    fn test_at_the_fill_the_block_of_the_second_peer_is_taken_and_counted_once() {
        let (sync, _, issue) = sample_sync_that_asks_again(2, Duration::ZERO);
        let (first, second) = (sample_peer_ip(1), sample_peer_ip(2));
        for height in 1_002..1_006 {
            assert_eq!(insert_fetched_of(&sync, issue, height, 600 << 20), FetchedBlock::Taken);
        }
        assert!(held_bytes(&sync) >= MAX_HELD_BLOCK_BYTES && !sync.has_room_for_fetched_block(1_006));
        assert!(sync.has_room_for_fetched_block(1_001));
        assert!(sync.ask_another_peer_for_the_next_height().is_some());
        assert_eq!(peers_at(&sync, 1_001), [first, second]);
        assert_eq!(insert_fetched_from(&sync, second, issue, 1_001, 7), FetchedBlock::Taken);
        assert_eq!(insert_fetched_from(&sync, first, issue, 1_001, 9), FetchedBlock::NotAwaited);
        assert_eq!(held_bytes(&sync), (4 * (600 << 20)) + 7);
        assert_eq!(sync.requests.read()[&1_001].wire_bytes, 7);
    }

    /// Tests the height of the second ask on a validator: the one after its sync height, which is
    /// above the ledger's while blocks wait to be committed.
    #[test]
    fn test_a_validators_second_ask_is_for_the_height_after_its_sync_height() {
        let (sync, fetch, issue) = sample_sync_that_asks_again(2, Duration::ZERO);
        let second = sample_peer_ip(2);
        for height in 1_001..1_003 {
            assert_eq!(insert_fetched_of(&sync, issue, height, 7), FetchedBlock::Taken);
        }
        assert_eq!(validator_pass(&sync, 1_000), 1_002);
        assert_eq!((sync.ledger.latest_block_height(), sync.get_sync_height()), (1_000, 1_002));
        assert!(sync.ask_another_peer_for_the_next_height().is_some());
        assert_eq!(*fetch.offered.lock().unwrap(), [(second, 1_003, 1_004)]);
        assert_eq!(peers_at(&sync, 1_003), [sample_peer_ip(1), second]);
    }

    /// Tests that a request which was sent as a message is not asked again, and the time of its
    /// height does not start, although the fetcher works on another request to its peer.
    #[test]
    fn test_a_message_request_to_a_peer_with_another_task_is_not_asked_again() {
        let (sync, fetch, issue) = sample_sync_that_asks_again(3, Duration::ZERO);
        let first = sample_peer_ip(1);
        *fetch.fetching.lock().unwrap() = HashSet::from([(first, issue + 77)]);
        assert_eq!(sync.ask_another_peer_for_the_next_height(), None);
        assert_eq!(second_ask_times(&sync, 1_001), (None, None));
        assert!(fetch.offered.lock().unwrap().is_empty());
        assert_eq!(peers_at(&sync, 1_001), [first]);
    }

    /// Tests that a second peer which the fetcher does not take leaves the one request only: its
    /// other requests, here two that were sent to it as a message, stay as they are.
    #[test]
    fn test_a_second_peer_the_fetcher_does_not_take_keeps_its_other_requests() {
        let (sync, fetch, _) = sample_sync_that_asks_again(2, Duration::ZERO);
        let second = sample_peer_ip(2);
        *fetch.refuses.lock().unwrap() = HashSet::from([second]);
        insert_requests_to(&sync, second, 1_010..1_012);
        assert!(sync.ask_another_peer_for_the_next_height().is_some());
        assert_eq!(fetch.offered.lock().unwrap().len(), 1);
        assert_eq!((peers_at(&sync, 1_001), peers_at(&sync, 1_010)), (vec![sample_peer_ip(1)], vec![second]));
        assert!(failed_heights(&sync).is_empty());
    }

    /// Tests the seconds in the log line of a second ask: how long the height has had no block,
    /// by the time that is kept with it. That is not how long the request has been out, or how
    /// long the peer that the line names has been asked.
    #[test]
    #[tracing_test::traced_test]
    fn test_the_line_of_a_second_ask_says_how_long_its_height_has_had_no_block() {
        let (sync, fetch, issue) = sample_sync_that_asks_again(3, SECOND_ASK_AFTER);
        let [first, second, third] = [1, 2, 3].map(sample_peer_ip);
        let just_over = SECOND_ASK_AFTER + Duration::from_secs(1);
        fetch.not_asked.lock().unwrap().insert(third, Instant::now() + Duration::from_secs(10));
        // The request was made five minutes ago, and its height became the next two minutes ago.
        sync.requests.write().get_mut(&1_001).unwrap().timestamp = Instant::now() - Duration::from_secs(300);
        set_next_since(&sync, 1_001, just_over);
        assert!(sync.ask_another_peer_for_the_next_height().is_some());
        assert!(logs_contain(&format!("Asking '{second}' too for block 1001: none in 121s ('{first}' is asked)")));

        // The task of the first peer ends and releases its heights: the second has the request.
        *fetch.fetching.lock().unwrap() = HashSet::from([(second, issue)]);
        sync.release_block_requests(first, issue, 1_001..1_006);
        assert_eq!(peers_at(&sync, 1_001), [second]);
        // Two minutes on, the third peer is asked.
        *fetch.not_asked.lock().unwrap() = HashMap::from([(first, Instant::now() + Duration::from_secs(10))]);
        age_next_height(&sync, just_over);
        assert!(sync.ask_another_peer_for_the_next_height().is_some());
        assert_eq!(peers_at(&sync, 1_001), [second, third]);
        assert!(logs_contain(&format!("Asking '{third}' too for block 1001: none in 242s ('{second}' is asked)")));
    }

    /// Makes `height` one that has been the next height for the second ask for `age`, with no
    /// second ask yet.
    fn set_next_since(sync: &BlockSync<CurrentNetwork>, height: u32, age: Duration) {
        *sync.next_height_since.lock() = Some(NextHeight { height, since: Instant::now() - age, asked_again_at: None });
    }

    /// Makes the times that the second ask keeps for the next height older by `age`.
    fn age_next_height(sync: &BlockSync<CurrentNetwork>, age: Duration) {
        let mut kept = sync.next_height_since.lock();
        let next = kept.as_mut().unwrap();
        next.since -= age;
        next.asked_again_at = next.asked_again_at.map(|at| at - age);
    }

    /// Returns how many second asks for height 1,001 `fetch` was offered.
    fn num_second_asks(fetch: &RecordingFetch) -> usize {
        let offered = fetch.offered.lock().unwrap();
        offered.iter().filter(|(_, start, end)| (*start, *end) == (1_001, 1_002)).count()
    }

    /// Tests the time of the second ask over tasks that end with no block: the request of the
    /// next height is released and planned again four times, and the fetcher takes it each time.
    /// The ask stays due at the one time, that of the height. Once that has passed a second peer
    /// is asked, although the request was made a moment ago.
    #[tokio::test]
    async fn test_a_request_made_anew_does_not_start_the_time_of_the_second_ask_again() {
        let (sync, fetch, mut issue) = sample_sync_that_asks_again(3, SECOND_ASK_AFTER);
        let mut peer = sample_peer_ip(1);
        let due = sync.ask_another_peer_for_the_next_height().unwrap();
        for _ in 0..4 {
            // The task ends: its heights are released, a pass plans them again, and the fetcher
            // takes them.
            sync.release_block_requests(peer, issue, 1_001..1_006);
            fetch.fetching.lock().unwrap().clear();
            sync.try_issuing_block_requests(&RecordingService::unlimited()).await;
            let (planned, _, _) = *fetch.offered.lock().unwrap().last().unwrap();
            assert_ne!(issue_at(&sync, 1_001), Some(issue));
            (peer, issue) = (planned, issue_at(&sync, 1_001).unwrap());
            assert_eq!(peers_at(&sync, 1_001), [peer]);
            fetch.fetching.lock().unwrap().insert((peer, issue));
            assert_eq!(sync.ask_another_peer_for_the_next_height(), Some(due));
        }
        assert_eq!(num_second_asks(&fetch), 0);

        set_next_since(&sync, 1_001, SECOND_ASK_AFTER + Duration::from_secs(1));
        assert!(sync.ask_another_peer_for_the_next_height().is_some_and(|due| due > Instant::now()));
        assert_eq!((num_second_asks(&fetch), peers_at(&sync, 1_001).len()), (1, 2));
    }

    /// Tests the time between two second asks of one height over requests made anew: after a
    /// second ask every task of the height ends with no block and its request is made anew,
    /// three times. Each is due when the one that was asked again was, and no sooner. When that
    /// time has passed another peer is asked, once.
    #[test]
    fn test_second_asks_of_a_height_are_the_time_apart_over_requests_made_anew() {
        let (sync, fetch, _) = sample_sync_that_asks_again(4, SECOND_ASK_AFTER);
        set_next_since(&sync, 1_001, 10 * SECOND_ASK_AFTER);
        let due = sync.ask_another_peer_for_the_next_height().unwrap();
        assert_eq!((num_second_asks(&fetch), peers_at(&sync, 1_001).len()), (1, 2));

        for n in 1..4 {
            // Every task of the height ends with no block: its chunk is released.
            let issue = issue_at(&sync, 1_001).unwrap();
            for peer_ip in peers_at(&sync, 1_001) {
                sync.release_block_requests(peer_ip, issue, 1_001..1_006);
            }
            sync.failed_requests.lock().clear();
            // It is requested anew, and a fetcher works on it.
            let peer_ip = sample_peer_ip(n);
            let issue = insert_requests_to(&sync, peer_ip, 1_001..1_006);
            *fetch.fetching.lock().unwrap() = HashSet::from([(peer_ip, issue)]);
            assert_eq!(sync.ask_another_peer_for_the_next_height(), Some(due));
            assert_eq!((num_second_asks(&fetch), peers_at(&sync, 1_001)), (1, vec![peer_ip]));
        }

        // At half the time it is not due, and after the time another peer is asked.
        let half = SECOND_ASK_AFTER / 2;
        age_next_height(&sync, half);
        assert_eq!(sync.ask_another_peer_for_the_next_height(), Some(due - half));
        assert_eq!(num_second_asks(&fetch), 1);
        age_next_height(&sync, half);
        assert!(sync.ask_another_peer_for_the_next_height().is_some_and(|due| due > Instant::now()));
        assert_eq!((num_second_asks(&fetch), peers_at(&sync, 1_001).len()), (2, 2));
    }

    /// Tests that the times of the second ask are those of one height: when block sync moves on,
    /// the next height starts its own, however long the height before it had no block and
    /// however long ago that was asked again. Its first second ask is due after its own time.
    #[test]
    fn test_the_time_of_the_second_ask_starts_again_when_the_height_moves() {
        let (sync, fetch, issue) = sample_sync_that_asks_again(2, SECOND_ASK_AFTER);
        let old = SECOND_ASK_AFTER + Duration::from_secs(1);
        // The height was asked again, and that is long ago too.
        set_next_since(&sync, 1_001, old);
        assert!(sync.ask_another_peer_for_the_next_height().is_some());
        age_next_height(&sync, old);
        assert_eq!(insert_fetched_of(&sync, issue, 1_001, 7), FetchedBlock::Taken);
        assert_eq!(validator_pass(&sync, 1_000), 1_001);

        let asked_at = Instant::now();
        let due = sync.ask_another_peer_for_the_next_height().unwrap();
        assert!(due >= asked_at + SECOND_ASK_AFTER);
        assert_eq!(second_ask_times(&sync, 1_002), (Some(due - SECOND_ASK_AFTER), None));
        assert_eq!(*fetch.offered.lock().unwrap(), [(sample_peer_ip(2), 1_001, 1_002)]);
    }

    /// Tests the second ask where most peers have no link: the fetcher takes none of the three
    /// that have no task, and they are offered first. The peer with a link and a task is offered
    /// in the same pass, after them. A peer that the fetcher does not take leaves the request
    /// without the log line of a peer's removal.
    #[test]
    #[tracing_test::traced_test]
    fn test_peers_that_the_fetcher_does_not_take_do_not_use_up_the_second_ask() {
        let (sync, fetch, _) = sample_sync_that_asks_again(5, SECOND_ASK_AFTER);
        let (first, linked) = (sample_peer_ip(1), sample_peer_ip(5));
        *fetch.refuses.lock().unwrap() = [2, 3, 4].map(sample_peer_ip).into();
        fetch.fetching.lock().unwrap().insert((linked, 90));
        set_next_since(&sync, 1_001, SECOND_ASK_AFTER + Duration::from_secs(1));

        let asked_at = Instant::now();
        let due = sync.ask_another_peer_for_the_next_height().unwrap();
        assert!(due >= asked_at + SECOND_ASK_AFTER);
        assert_eq!(peers_at(&sync, 1_001), [first, linked]);
        let offered = fetch.offered.lock().unwrap().clone();
        assert_eq!(offered.len(), 4);
        assert_eq!(offered[3], (linked, 1_001, 1_002));
        assert!(failed_heights(&sync).is_empty());
        let line = format!("Asking '{linked}' too for block 1001: none in 121s ('{first}' is asked)");
        assert_eq!(num_log_lines!(line.as_str()), 1);
        assert_eq!(num_log_lines!("Removed outstanding block requests to peer"), 0);
    }

    /// Tests the second ask and the block that follows it: the second peer is put on the request
    /// of the next height only and offered to the fetcher for that height with the request's
    /// issue. Its block completes the request, and the block of the first peer is then not
    /// awaited: one block is held, and its bytes are counted once.
    #[test]
    fn test_the_first_block_completes_a_request_that_was_asked_again() {
        let (sync, fetch, issue) = sample_sync_that_asks_again(2, Duration::ZERO);
        let (first, second) = (sample_peer_ip(1), sample_peer_ip(2));

        let asked_at = Instant::now();
        let due = sync.ask_another_peer_for_the_next_height().unwrap();
        assert!(due >= asked_at && due <= Instant::now());
        assert_eq!((peers_at(&sync, 1_001), peers_at(&sync, 1_002)), (vec![first, second], vec![first]));
        assert_eq!(*fetch.offered.lock().unwrap(), [(second, 1_001, 1_002)]);
        assert_eq!(*fetch.issues.lock().unwrap(), [issue]);
        assert_eq!(second_ask_times(&sync, 1_002).1, None);

        assert_eq!(insert_fetched_from(&sync, second, issue, 1_001, 7), FetchedBlock::Taken);
        assert!(peers_at(&sync, 1_001).is_empty());
        assert!(sync.peek_next_block(1_001).is_some());
        assert_eq!(sender_at(&sync, 1_001), Some(second));
        assert_eq!(insert_fetched(&sync, issue, 1_001), FetchedBlock::NotAwaited);
        assert_eq!((response_heights(&sync), held_bytes(&sync)), (vec![1_001], 7));
        // The request is complete: it is not asked again.
        assert_eq!(sync.ask_another_peer_for_the_next_height(), None);
        assert_eq!(fetch.offered.lock().unwrap().len(), 1);
    }

    /// Tests when a second peer is asked: for the request of the next height only, once the
    /// height has been that for the time, and not when a block has come for it. Before that the
    /// ask says when it is due.
    #[test]
    fn test_no_second_ask_above_the_next_height_or_before_the_time() {
        let after = Duration::from_secs(120);
        let old = after + Duration::from_secs(1);
        let offered = |fetch: &RecordingFetch| fetch.offered.lock().unwrap().clone();

        // The next height is not requested, and the time that is kept is of the height above.
        let (sync, fetch, issue) = sample_sync_that_asks_again(3, after);
        sync.requests.write().remove(&1_001);
        set_next_since(&sync, 1_002, old);
        assert_eq!(sync.ask_another_peer_for_the_next_height(), None);
        assert!(offered(&fetch).is_empty());
        assert_eq!(peers_at(&sync, 1_002), [sample_peer_ip(1)]);

        // The next height is requested: the first call notes the time, and says when it is due.
        sync.insert_block_request(1_001, (None, None, indexset![sample_peer_ip(1)]), issue).unwrap();
        let due = sync.ask_another_peer_for_the_next_height().unwrap();
        let (next_since, asked_again_at) = second_ask_times(&sync, 1_001);
        assert_eq!((due, asked_again_at), (next_since.unwrap() + after, None));
        assert_eq!(sync.ask_another_peer_for_the_next_height(), Some(due));
        set_next_since(&sync, 1_001, after - Duration::from_secs(1));
        assert!(sync.ask_another_peer_for_the_next_height().is_some_and(|due| due > Instant::now()));
        assert!(offered(&fetch).is_empty());
        assert_eq!(peers_at(&sync, 1_001), [sample_peer_ip(1)]);

        // A block has come for it from one of two peers, and the other is still awaited.
        set_next_since(&sync, 1_001, old);
        sync.requests.write().get_mut(&1_001).unwrap().sync_ips_mut().insert(sample_peer_ip(3));
        fetch.fetching.lock().unwrap().insert((sample_peer_ip(3), issue));
        assert_eq!(insert_fetched(&sync, issue, 1_001), FetchedBlock::Taken);
        assert_eq!(peers_at(&sync, 1_001), [sample_peer_ip(3)]);
        assert_eq!(sync.ask_another_peer_for_the_next_height(), None);
        assert!(offered(&fetch).is_empty());

        // The time has passed, and no block has come: the second peer is asked.
        let (sync, fetch, _) = sample_sync_that_asks_again(3, after);
        set_next_since(&sync, 1_001, old);
        let asked_at = Instant::now();
        let due = sync.ask_another_peer_for_the_next_height().unwrap();
        assert!(due >= asked_at + after && second_ask_times(&sync, 1_001).1 == Some(due - after));
        assert_eq!(offered(&fetch).len(), 1);
        assert_eq!(peers_at(&sync, 1_001).len(), 2);
        // With two peers on the request no third is asked, however long ago the second was.
        mark_asked_again(&sync, 1_001, &peers_at(&sync, 1_001), Instant::now() - old);
        assert_eq!(sync.ask_another_peer_for_the_next_height(), None);
        assert_eq!(offered(&fetch).len(), 1);

        // The fetcher takes none of the two that can be the second: the time counts from that ask.
        let (sync, fetch, _) = sample_sync_that_asks_again(3, after);
        *fetch.refuses.lock().unwrap() = [2, 3].map(sample_peer_ip).into();
        set_next_since(&sync, 1_001, old);
        let due = sync.ask_another_peer_for_the_next_height().unwrap();
        assert_eq!((offered(&fetch).len(), peers_at(&sync, 1_001)), (2, vec![sample_peer_ip(1)]));
        assert_eq!(sync.ask_another_peer_for_the_next_height(), Some(due));
        assert_eq!(offered(&fetch).len(), 2);
    }

    /// Tests the requests that are never asked again, and for which the time of their height
    /// does not start: one with more than one peer, as a cross-check has, and one that no
    /// fetcher works on, as one sent by message.
    #[test]
    fn test_no_second_ask_for_a_request_with_two_peers_or_none_in_fetching() {
        for by_message in [false, true] {
            let (sync, fetch, issue) = sample_sync_that_asks_again(4, Duration::ZERO);
            if by_message {
                fetch.fetching.lock().unwrap().clear();
            } else {
                sync.requests.write().get_mut(&1_001).unwrap().sync_ips_mut().insert(sample_peer_ip(2));
                fetch.fetching.lock().unwrap().insert((sample_peer_ip(2), issue));
            }
            let peers = peers_at(&sync, 1_001);

            assert_eq!(sync.ask_another_peer_for_the_next_height(), None, "{by_message}");
            assert_eq!(second_ask_times(&sync, 1_001), (None, None), "{by_message}");
            assert_eq!(peers_at(&sync, 1_001), peers, "{by_message}");
            assert!(fetch.offered.lock().unwrap().is_empty(), "{by_message}");
        }
    }

    /// Tests a pass of the request loop with a second ask whose peer the fetcher does not take:
    /// the peer is taken out of the request again and the next one is offered, in the same pass.
    /// No peer gets a message, nothing is failed, and no block that block sync holds is removed.
    /// With every peer refused the request is as it was, and is next due after the time.
    #[tokio::test]
    async fn test_a_second_peer_the_fetcher_does_not_take_is_dropped_again() {
        let after = Duration::from_millis(1);
        for num_taken in [1, 0] {
            let (sync, fetch, issue) = sample_sync_that_asks_again(4, after);
            let (first, last) = (sample_peer_ip(1), sample_peer_ip(4));
            *fetch.refuses.lock().unwrap() = (2..5 - num_taken).map(sample_peer_ip).collect();
            assert_eq!(insert_fetched(&sync, issue, 1_003), FetchedBlock::Taken);
            let service = RecordingService::unlimited();

            // The first pass sees the request as the one of the next height.
            let due = sync.try_issuing_block_requests(&service).await.unwrap();
            assert!(fetch.offered.lock().unwrap().is_empty());
            tokio::time::sleep_until(due.into()).await;
            let asked_at = Instant::now();
            let due = sync.try_issuing_block_requests(&service).await.unwrap();

            let offered = fetch.offered.lock().unwrap().clone();
            assert!(offered.iter().all(|(peer_ip, start, end)| *peer_ip != first && (*start, *end) == (1_001, 1_002)));
            assert!(fetch.issues.lock().unwrap().iter().all(|offered| *offered == issue));
            if num_taken == 1 {
                assert_eq!(offered.last().unwrap().0, last);
                assert_eq!(peers_at(&sync, 1_001), [first, last]);
            } else {
                assert_eq!(offered.len(), 3);
                assert_eq!(peers_at(&sync, 1_001), [first]);
            }
            assert_eq!(offered.iter().map(|(peer_ip, ..)| *peer_ip).collect::<HashSet<_>>().len(), offered.len());
            assert!(due >= asked_at + after && second_ask_times(&sync, 1_001).1 == Some(due - after));
            assert!(service.sent.lock().unwrap().is_empty() && sync.sent_block_requests.lock().is_empty());
            assert!(failed_heights(&sync).is_empty());
            assert_eq!(outstanding_heights(&sync), [1_001, 1_002, 1_004, 1_005]);
            assert_eq!(response_heights(&sync), [1_003]);
            assert_eq!(sync.locators.read().len(), 4);
        }
    }

    /// Tests which peer is the second: not the first, not one that the fetcher does not ask now,
    /// not one with a task of the request, not one that does not serve the height; of the rest
    /// the one with the fewest tasks. With none, nothing is written and nothing is due, and the
    /// next call asks at once.
    #[test]
    fn test_the_second_peer_is_one_that_is_asked_now_with_the_fewest_tasks() {
        // The order of peers with as many tasks is random: often enough for a wrong order to show.
        for _ in 0..20 {
            let (sync, fetch, issue) = sample_sync_that_asks_again(3, Duration::ZERO);
            let [not_asked, with_task] = [2, 3].map(sample_peer_ip);
            let [two_tasks, one_task, no_task] = [5, 6, 7].map(sample_peer_ip);
            // A fourth peer, which does not serve the height.
            add_peers(&sync, 4, 1, 1_005, 1_002);
            fetch.not_asked.lock().unwrap().insert(not_asked, Instant::now() + Duration::from_secs(10));
            fetch.fetching.lock().unwrap().insert((with_task, issue));

            assert_eq!(sync.ask_another_peer_for_the_next_height(), None);
            assert_eq!(second_ask_times(&sync, 1_001).1, None);
            assert_eq!(peers_at(&sync, 1_001), [sample_peer_ip(1)]);
            assert!(fetch.offered.lock().unwrap().is_empty());

            add_peers(&sync, 5, 3, 1_005, 0);
            fetch.fetching.lock().unwrap().extend([(two_tasks, 90), (two_tasks, 91), (one_task, 92)]);
            *fetch.refuses.lock().unwrap() = HashSet::from([no_task]);
            assert!(sync.ask_another_peer_for_the_next_height().is_some());
            assert_eq!(*fetch.offered.lock().unwrap(), [(no_task, 1_001, 1_002), (one_task, 1_001, 1_002)]);
            assert_eq!(peers_at(&sync, 1_001), [sample_peer_ip(1), one_task]);
        }
    }

    /// Tests a block from the second peer that is not the one the request expects: it is an
    /// error, as from any peer. It completes nothing: the first peer stays on the request, and
    /// its block completes it. The other requests to the second peer are released.
    #[test]
    fn test_a_wrong_block_from_the_second_peer_completes_nothing() {
        use crate::links::route::test_helpers::{block_at, version_at};
        let (sync, _, issue) = sample_sync_that_asks_again(2, Duration::ZERO);
        let (first, second) = (sample_peer_ip(1), sample_peer_ip(2));
        expect_hash(&sync, 1_001, block_at(1_001).hash());
        let other_issue = insert_requests_to(&sync, second, 1_010..1_012);
        assert!(sync.ask_another_peer_for_the_next_height().is_some());
        assert_eq!(peers_at(&sync, 1_001), [first, second]);

        let wrong = sample_block(1_001, 2_004, None, &mut TestRng::default());
        let refused = sync.insert_fetched_block(second, issue, wrong, version_at(1_001), FETCHED);
        assert!(matches!(refused, Err(InsertBlockResponseError::InvalidBlockHash { height: 1_001, .. })));
        assert_eq!(peers_at(&sync, 1_001), [first]);
        assert!(response_heights(&sync).is_empty() && sync.peek_next_block(1_001).is_none());
        assert_eq!((failed_heights(&sync), issue_at(&sync, 1_010)), (vec![1_010, 1_011], None));
        assert_ne!(issue, other_issue);

        assert_eq!(insert_fetched(&sync, issue, 1_001), FetchedBlock::Taken);
        assert!(peers_at(&sync, 1_001).is_empty() && sync.peek_next_block(1_001).is_some());
    }

    /// Tests that a node without a fetcher asks no second peer: its passes start no time for the
    /// next height, whose request is old, and are due for nothing.
    #[tokio::test]
    async fn test_nothing_of_the_second_ask_without_a_fetcher() {
        let (sync, _) = sample_sync_that_asks_after(1_000, Duration::ZERO);
        add_peers(&sync, 1, 3, 1_005, 0);
        insert_requests_to(&sync, sample_peer_ip(1), 1_001..1_006);
        let service = RecordingService::unlimited();
        for _ in 0..2 {
            assert_eq!(sync.try_issuing_block_requests(&service).await, None);
            assert_eq!(sync.ask_another_peer_for_the_next_height(), None);
            assert_eq!(second_ask_times(&sync, 1_001), (None, None));
            assert_eq!(peers_at(&sync, 1_001), [sample_peer_ip(1)]);
        }
        assert!(service.sent.lock().unwrap().is_empty() && failed_heights(&sync).is_empty());
        assert_eq!(outstanding_heights(&sync), [1_001, 1_002, 1_003, 1_004, 1_005]);
    }

    /// Tests the first block that a fetcher brings for a request with two peers: it completes
    /// the request if that was asked again, and leaves the other peer on it if not, as the
    /// cross-check of a request to several peers needs.
    #[test]
    fn test_a_fetched_block_completes_only_a_request_that_was_asked_again() {
        let (sync, _) = sample_sync_that_fetches();
        let (first, second) = (sample_peer_ip(1), sample_peer_ip(2));
        let issue = insert_requests_to(&sync, first, 1_001..1_003);
        mark_asked_again(&sync, 1_001, &[first, second], Instant::now());
        sync.requests.write().get_mut(&1_002).unwrap().sync_ips_mut().insert(second);

        for height in [1_001, 1_002] {
            assert_eq!(insert_fetched_from(&sync, second, issue, height, FETCHED), FetchedBlock::Taken);
        }
        assert!(peers_at(&sync, 1_001).is_empty() && sync.peek_next_block(1_001).is_some());
        assert_eq!(peers_at(&sync, 1_002), [first]);
        assert!(sync.peek_next_block(1_002).is_none());
        // The block of the other peer is no longer awaited for the first, and completes the second.
        assert_eq!(insert_fetched(&sync, issue, 1_001), FetchedBlock::NotAwaited);
        assert_eq!(insert_fetched(&sync, issue, 1_002), FetchedBlock::Taken);
        assert!(sync.peek_next_block(1_002).is_some());
        assert_eq!(held_bytes(&sync), 2 * FETCHED);
    }

    /// Tests the sweep on a request that was asked again and whose second peer has no task yet,
    /// with the first peer gone: it is kept, and the peer with it, for the timeout from the
    /// second ask on. After that it times out as any other.
    #[test]
    fn test_a_request_asked_again_is_not_timed_out_before_its_second_peer_has_a_task() {
        let (sync, _) = sample_sync_that_fetches();
        add_peers(&sync, 2, 1, 1_200, 0);
        let second = sample_peer_ip(2);
        insert_requests_to(&sync, sample_peer_ip(1), 1_001..1_002);
        let old = Instant::now() - BLOCK_REQUEST_TIMEOUT - Duration::from_secs(1);
        sync.requests.write().get_mut(&1_001).unwrap().timestamp = old;

        mark_asked_again(&sync, 1_001, &[second], Instant::now());
        sync.handle_block_request_timeouts();
        assert_eq!((outstanding_heights(&sync), peers_at(&sync, 1_001)), (vec![1_001], vec![second]));
        assert!(sync.locators.read().contains_key(&second) && failed_heights(&sync).is_empty());

        mark_asked_again(&sync, 1_001, &[second], old);
        sync.handle_block_request_timeouts();
        assert!(outstanding_heights(&sync).is_empty() && !sync.locators.read().contains_key(&second));
        assert_eq!(failed_heights(&sync), [1_001]);
    }

    /// Tests that a chunk is not sent when a peer it was prepared for no longer serves it, and that
    /// it is queued and prepared again at once without that peer.
    #[tokio::test]
    async fn test_floor_raised_between_prepare_and_send() {
        let sync = sample_sync_at_height(1_000);
        let (peer_a, peer_b) = (sample_peer_ip(1), sample_peer_ip(2));
        add_peers(&sync, 1, 2, 1_100, 0);
        let (requests, sync_peers) = sync.prepare_block_requests().pop().unwrap();
        let chunk = &requests[..DataBlocks::<CurrentNetwork>::MAXIMUM_NUMBER_OF_BLOCKS as usize];
        assert_eq!(heights_of(chunk), (1_001..1_006).collect::<Vec<_>>());

        // Peer A reports a floor above the chunk before it is sent.
        insert_requests_to(&sync, peer_a, 1_090..1_091);
        sync.insert_block_unavailable(peer_a, BlockRequest::new(1_090, 1_091).unwrap(), pruned(1_095));
        let _ = tokio::time::timeout(Duration::ZERO, sync.wait_for_peer_update()).await;

        let service = RecordingService::default();
        let outcome = sync.send_block_requests(&service, &sync_peers, chunk, service.block_request_limit).await;
        assert_eq!(outcome, ChunkOutcome::NotSent);
        assert!(service.sent.lock().unwrap().is_empty());
        assert!((1_001..1_006).all(|height| sync.failed_requests.lock().contains_key(&height)));
        tokio::time::timeout(Duration::from_secs(1), sync.wait_for_peer_update()).await.unwrap();

        let (requests, sync_peers) = sync.prepare_block_requests().into_iter().next().unwrap();
        assert_eq!(heights_of(&requests), (1_001..1_006).collect::<Vec<_>>());
        assert_eq!(sync_peers.keys().copied().collect::<Vec<_>>(), vec![peer_b]);
        let outcome = sync.send_block_requests(&service, &sync_peers, &requests, service.block_request_limit).await;
        assert_eq!(outcome, ChunkOutcome::Sent);
        assert_eq!(*service.sent.lock().unwrap(), vec![(peer_b, 1_001, 1_006)]);
    }

    /// Tests that a capped candidate does not shorten the range when enough other peers serve all
    /// of it.
    #[test]
    fn test_capped_candidate_does_not_shrink_range() {
        let sync = sample_sync_at_height(1_000);
        let peer_a = sample_peer_ip(1);
        add_peers(&sync, 1, 4, 1_100, 0);
        insert_requests_to(&sync, peer_a, 1_001..1_006);
        sync.insert_block_unavailable(peer_a, BlockRequest::new(1_001, 1_006).unwrap(), not_yet(1_003));

        let (requests, sync_peers) = sync.prepare_block_requests().pop().unwrap();
        assert_eq!(heights_of(&requests), (1_001..1_006).collect::<Vec<_>>());
        assert_eq!(sync_peers.len(), REDUNDANCY_FACTOR);
        assert!(!sync_peers.contains_key(&peer_a));

        // Requests that are not re-issued run past peer A's cap.
        insert_requests_to(&sync, sample_peer_ip(2), 1_001..1_006);
        let (requests, _) = sync.prepare_block_requests().pop().unwrap();
        assert!(requests.last().unwrap().0 > 1_050);
    }

    /// Tests that a lower `NotYet` since the same locators lowers the cap, so that the released
    /// chunk does not go back to the peer.
    #[test]
    fn test_lower_not_yet_lowers_cap() {
        let sync = sample_sync_at_height(1_000);
        let peer_ip = sample_peer_ip(1);
        add_peers(&sync, 1, 1, 1_100, 0);
        insert_requests_to(&sync, peer_ip, 1_096..1_101);
        sync.insert_block_unavailable(peer_ip, BlockRequest::new(1_096, 1_101).unwrap(), not_yet(1_099));
        insert_requests_to(&sync, peer_ip, 1_001..1_006);
        sync.insert_block_unavailable(peer_ip, BlockRequest::new(1_001, 1_006).unwrap(), not_yet(1_000));
        assert_eq!(tip_cap_of(&sync, peer_ip), Some(1_000));

        let batches = sync.prepare_block_requests();
        assert!(batches.iter().all(|(_, sync_peers)| !sync_peers.contains_key(&peer_ip)));
    }

    /// Tests the range end and the peers kept, for the threshold used outside tests and for one
    /// above it. Each other peer is given as its height and its common ancestor with the first.
    #[test]
    fn test_sync_range() {
        const H: u32 = 1_100;
        // A capped peer is dropped, and its common ancestor does not lower the end.
        assert_eq!(sync_range(H, &[(1_003, 1_050)], 1), (H, vec![]));
        // A peer below the first peer's height lowers the end to their common ancestor.
        assert_eq!(sync_range(H, &[(1_050, 1_050), (H, H)], 1), (1_050, vec![0, 1]));
        // Enough peers serve the whole range, so the capped one is dropped.
        assert_eq!(sync_range(H, &[(H, H), (H, H), (1_003, H)], 3), (H, vec![0, 1]));
        // Too few do, so the end is lowered to the capped peer's height.
        assert_eq!(sync_range(H, &[(1_003, H)], 2), (1_003, vec![0]));
        // Too few peers at all: the end is not lowered.
        assert_eq!(sync_range(H, &[(1_003, H)], 3), (H, vec![]));
    }

    /// Tests that the stall warning waits for the grace period, repeats at most every interval
    /// while the height stays, and waits for the grace period again after the height advances.
    #[test]
    fn test_stall_warning_interval() {
        let sync = sample_sync_at_height(1_000);
        add_peers(&sync, 1, 3, 1_100, 1_050);
        let warned_at = |sync: &BlockSync<CurrentNetwork>| sync.stuck_since.lock().and_then(|since| since.warned_at);
        let start = Instant::now();
        sync.warn_if_stuck(start);
        sync.warn_if_stuck(start + STUCK_SYNC_GRACE - Duration::from_secs(1));
        assert_eq!(warned_at(&sync), None);

        let first = start + STUCK_SYNC_GRACE;
        sync.warn_if_stuck(first);
        assert_eq!(warned_at(&sync), Some(first));
        sync.warn_if_stuck(first + STUCK_SYNC_WARNING_INTERVAL - Duration::from_secs(1));
        assert_eq!(warned_at(&sync), Some(first));

        sync.set_sync_height(1_001);
        let advanced_at = first + Duration::from_secs(1);
        sync.warn_if_stuck(advanced_at);
        assert_eq!(warned_at(&sync), None);
        sync.warn_if_stuck(advanced_at + STUCK_SYNC_GRACE);
        assert_eq!(warned_at(&sync), Some(advanced_at + STUCK_SYNC_GRACE));
    }

    /// Returns when the stuck clock started.
    fn clock_start(sync: &BlockSync<CurrentNetwork>) -> Option<Instant> {
        sync.stuck_since.lock().map(|since| since.at)
    }

    /// Tests that block sync reaches the shutdown threshold while a peer leaves and returns every
    /// half grace period, so that the stuck predicate holds half of the time, and counts as stuck
    /// once the predicate has held for the grace period in total. Tests that the clock restarts when
    /// a peer ahead serves the next block, when a request can progress, or when the height changes.
    #[test]
    fn test_stuck_clock_survives_peer_churn() {
        let sync = sample_sync_at_height(1_000);
        add_peers(&sync, 1, 3, 1_100, 1_050);
        let start = Instant::now();
        let step = STUCK_SYNC_GRACE / 2;
        let mut now = start;
        assert_eq!(sync.stuck_for_at(now), None);
        let mut round = 0;
        while now < start + STUCK_SYNC_SHUTDOWN_THRESHOLD {
            round += 1;
            now += step;
            sync.remove_peer(&sample_peer_ip(3));
            assert_eq!(sync.stuck_for_at(now), None);
            now += step;
            add_peers(&sync, 3, 1, 1_100, 1_050);
            assert_eq!(sync.stuck_for_at(now), (round * step >= STUCK_SYNC_GRACE).then(|| now - start));
        }
        assert!(sync.stuck_for_at(now).unwrap() >= STUCK_SYNC_SHUTDOWN_THRESHOLD);
        sync.warn_if_stuck(now);
        assert_eq!(sync.stuck_since.lock().unwrap().warned_at, Some(now));

        // A peer ahead serves the next block.
        add_peers(&sync, 4, 1, 1_100, 1_001);
        assert_eq!(sync.stuck_for_at(now), None);
        assert_eq!(clock_start(&sync), None);
        sync.remove_peer(&sample_peer_ip(4));
        now += Duration::from_secs(1);
        sync.stuck_for_at(now);
        assert_eq!(clock_start(&sync), Some(now));

        // A request for the next block is outstanding.
        insert_requests_to(&sync, sample_peer_ip(1), 1_001..1_002);
        assert_eq!(sync.stuck_for_at(now + Duration::from_secs(1)), None);
        assert_eq!(clock_start(&sync), None);
        sync.remove_peer(&sample_peer_ip(1));
        add_peers(&sync, 1, 1, 1_100, 1_050);

        // The height advances.
        sync.stuck_for_at(now + Duration::from_secs(2));
        sync.set_sync_height(1_001);
        now += Duration::from_secs(3);
        sync.stuck_for_at(now);
        assert_eq!(sync.stuck_since.lock().map(|since| (since.at, since.height)), Some((now, 1_001)));
    }

    /// Tests that block sync counts as stuck only once the stuck predicate has held for the grace
    /// period in total: for a node that never had enough peers before a third one connects, and for
    /// one whose clock ran for a long time while the predicate failed.
    #[test]
    fn test_stuck_needs_the_predicate_for_the_grace_period() {
        let start = Instant::now();
        let sync = sample_sync_at_height(1_000);
        add_peers(&sync, 1, 2, 1_100, 1_050);
        assert_eq!(sync.stuck_for_at(start), None);
        assert_eq!(clock_start(&sync), None);
        let third = start + Duration::from_secs(600);
        add_peers(&sync, 3, 1, 1_100, 1_050);
        assert_eq!(sync.stuck_for_at(third), None);
        assert_eq!(sync.stuck_for_at(third + STUCK_SYNC_GRACE - Duration::from_secs(1)), None);
        assert_eq!(sync.stuck_for_at(third + STUCK_SYNC_GRACE), Some(STUCK_SYNC_GRACE));

        // The predicate holds at one sample, then fails at samples every 5 s for 10 minutes.
        let sync = sample_sync_at_height(1_000);
        add_peers(&sync, 1, 3, 1_100, 1_050);
        let sample = Duration::from_secs(5);
        assert_eq!(sync.stuck_for_at(start), None);
        sync.remove_peer(&sample_peer_ip(3));
        let mut now = start;
        while now < third {
            now += sample;
            assert_eq!(sync.stuck_for_at(now), None);
        }
        add_peers(&sync, 3, 1, 1_100, 1_050);
        assert_eq!(sync.stuck_for_at(now), None);
        let rest = STUCK_SYNC_GRACE - sample;
        assert_eq!(sync.stuck_for_at(now + rest - Duration::from_secs(1)), None);
        assert_eq!(sync.stuck_for_at(now + rest), Some(now + rest - start));
    }

    /// Tests that the stuck clock restarts when no peer is ahead, whether the peers left or are at
    /// this node's height.
    #[test]
    fn test_stuck_clock_restarts_without_peers_ahead() {
        let sync = sample_sync_at_height(1_000);
        add_peers(&sync, 1, 3, 1_100, 1_050);
        let start = Instant::now();
        sync.stuck_for_at(start);
        assert_eq!(clock_start(&sync), Some(start));
        for id in 1..=3 {
            sync.remove_peer(&sample_peer_ip(id));
        }
        assert_eq!(sync.stuck_for_at(start + Duration::from_secs(60)), None);
        assert_eq!(clock_start(&sync), None);

        let later = start + Duration::from_secs(2 * 60 * 60);
        add_peers(&sync, 1, 3, 1_100, 1_050);
        sync.stuck_for_at(later);
        assert_eq!(clock_start(&sync), Some(later));
        add_peers(&sync, 1, 3, 1_000, 1_050);
        assert_eq!(sync.stuck_for_at(later + Duration::from_secs(60)), None);
        assert_eq!(clock_start(&sync), None);
    }

    /// Tests that a request loop pass restarts the stuck clock when no peer is ahead, although it
    /// has nothing to request.
    #[tokio::test]
    async fn test_request_loop_restarts_stuck_clock() {
        let sync = sample_sync_at_height(1_000);
        add_peers(&sync, 1, 3, 1_100, 1_050);
        let service = RecordingService::default();
        sync.try_issuing_block_requests(&service).await;
        assert!(clock_start(&sync).is_some());
        add_peers(&sync, 1, 3, 1_000, 1_050);
        assert!(!sync.sync_state.read().can_issue_new_block_requests());
        assert_eq!(sync.try_issuing_block_requests(&service).await, None);
        assert_eq!(clock_start(&sync), None);
    }

    /// Runs `num_passes` passes of the request loop, as if all responses arrived after each, and
    /// returns what the last pass returned.
    async fn issue_passes(
        sync: &BlockSync<CurrentNetwork>,
        service: &RecordingService,
        num_passes: usize,
    ) -> Option<Instant> {
        let mut next_request_slot = None;
        for _ in 0..num_passes {
            next_request_slot = sync.try_issuing_block_requests(service).await;
            sync.requests.write().clear();
        }
        next_request_slot
    }

    /// Returns the number of block requests a peer gets from `service` within its interval.
    fn max_requests_of(service: &RecordingService) -> usize {
        max_block_requests_per_peer(service.block_request_limit.unwrap().0)
    }

    /// Fills `peer_ip`'s block request limit with requests sent at `at`.
    fn cap_peer(sync: &BlockSync<CurrentNetwork>, service: &RecordingService, peer_ip: SocketAddr, at: Instant) {
        sync.sent_block_requests.lock().insert(peer_ip, vec![at; max_requests_of(service)].into());
    }

    /// Tests that a single serving peer gets no more block requests within the interval than this
    /// node's share of the peer's limit, that the request loop is told when the oldest request leaves
    /// the interval, and that the peer gets requests again once they all have.
    #[tokio::test]
    async fn test_block_request_limit_one_peer() {
        let sync = sample_sync_at_height(1_000);
        let peer_ip = sample_peer_ip(1);
        add_peers(&sync, 1, 1, 100_000, 0);
        let service = RecordingService::default();
        let max_requests = max_requests_of(&service);
        assert!(max_requests < snarkos_node_router::MAXIMUM_BLOCK_REQUESTS_PER_INTERVAL);
        let sent = |sync: &BlockSync<CurrentNetwork>| sync.sent_block_requests.lock()[&peer_ip].clone();

        let next_request_slot = issue_passes(&sync, &service, 5).await;
        assert_eq!(service.num_sent_to(peer_ip), max_requests);
        let interval = service.block_request_limit.unwrap().1;
        assert_eq!(next_request_slot, Some(*sent(&sync).front().unwrap() + interval));

        let interval = Duration::from_millis(300);
        let service = RecordingService { block_request_limit: Some((4, interval)), ..Default::default() };
        sync.sent_block_requests.lock().clear();
        let next_request_slot = issue_passes(&sync, &service, 1).await;
        assert_eq!(service.num_sent_to(peer_ip), 3);
        assert_eq!(next_request_slot, Some(*sent(&sync).front().unwrap() + interval));
        tokio::time::sleep_until((*sent(&sync).back().unwrap() + interval).into()).await;
        issue_passes(&sync, &service, 1).await;
        assert_eq!(service.num_sent_to(peer_ip), 6);
    }

    /// Tests that once a peer reaches its block request limit, the requests go to other peers.
    #[tokio::test]
    async fn test_block_request_limit_spreads_load() {
        let sync = sample_sync_at_height(1_000);
        add_peers(&sync, 1, 3, 100_000, 0);
        let service =
            RecordingService { block_request_limit: Some((8, Duration::from_secs(60))), ..Default::default() };
        assert!(issue_passes(&sync, &service, 1).await.is_some());
        for id in 1..=3 {
            assert_eq!(service.num_sent_to(sample_peer_ip(id)), max_requests_of(&service));
        }
    }

    /// Tests that block request limits do not change the sync peers, and that a chunk for one peer
    /// skips a capped one.
    #[tokio::test]
    async fn test_capped_peer_is_skipped_at_send() {
        let sync = sample_sync_at_height(1_000);
        let num_peers = REDUNDANCY_FACTOR + 1;
        add_peers(&sync, 1, num_peers, 1_100, 0);
        let service = RecordingService::default();
        cap_peer(&sync, &service, sample_peer_ip(1), Instant::now());
        let (requests, sync_peers) = sync.prepare_block_requests().pop().unwrap();
        let (_, (_, _, max_num_sync_ips)) = requests[0];
        assert_eq!((sync_peers.len(), max_num_sync_ips), (num_peers, 1));

        sync.try_issuing_block_requests(&service).await;
        assert!(!service.sent.lock().unwrap().is_empty());
        assert_eq!(service.num_sent_to(sample_peer_ip(1)), 0);
    }

    /// Tests that capped peers still lead the sync peers when the uncapped ones are on a fork, and
    /// that a chunk for all of them waits until the last one it needs frees up.
    #[tokio::test]
    async fn test_capped_peers_still_lead_over_a_fork() {
        let sync = sample_sync_at_height(1_000);
        add_peers(&sync, 1, 3, 1_200, 0);
        for id in 4..=6 {
            let locators = sample_block_locators_with_fork(1_150, 1_120);
            sync.update_peer_locators(sample_peer_ip(id), &locators, Some(0)).unwrap();
        }
        let service = RecordingService::default();
        let at = Instant::now();
        for id in 1..=3 {
            cap_peer(&sync, &service, sample_peer_ip(id), at - Duration::from_secs(id.into()));
        }

        let (requests, sync_peers) = sync.prepare_block_requests().pop().unwrap();
        let (_, (_, _, max_num_sync_ips)) = requests[0];
        assert_eq!(max_num_sync_ips, 3);
        assert_eq!(
            sync_peers.keys().copied().collect::<IndexSet<_>>(),
            (1..=3).map(sample_peer_ip).collect::<IndexSet<_>>()
        );
        let next_request_slot = sync.try_issuing_block_requests(&service).await;
        assert!(service.sent.lock().unwrap().is_empty());
        let interval = service.block_request_limit.unwrap().1;
        assert_eq!(next_request_slot, Some(at - Duration::from_secs(1) + interval));
    }

    /// Tests that a service without a block request limit sends a peer every request.
    #[tokio::test]
    async fn test_no_block_request_limit() {
        let sync = sample_sync_at_height(1_000);
        add_peers(&sync, 1, 1, 100_000, 0);
        let service = RecordingService { block_request_limit: None, ..Default::default() };
        assert_eq!(issue_passes(&sync, &service, 2).await, None);
        assert_eq!(service.num_sent_to(sample_peer_ip(1)), 2 * MAX_BLOCK_REQUESTS);
        assert!(sync.sent_block_requests.lock().is_empty());
    }

    /// Tests that a chunk is prepared again instead of waiting for the limit when a peer it was
    /// prepared for no longer serves it: peer A is capped, B serves the chunk, and C no longer does.
    /// The chunk prepared again waits for A rather than going to B alone. A capped peer that has
    /// disconnected does not defer a chunk.
    #[tokio::test]
    async fn test_block_request_limit_defers_only_for_capped_servers() {
        let sync = sample_sync_at_height(1_000);
        let (peer_a, peer_b, peer_c) = (sample_peer_ip(1), sample_peer_ip(2), sample_peer_ip(3));
        add_peers(&sync, 1, 3, 100_000, 0);
        let service = RecordingService::default();
        let limit = service.block_request_limit;
        let (requests, sync_peers) = sync.prepare_block_requests().pop().unwrap();
        let chunk: Vec<_> = requests[..DataBlocks::<CurrentNetwork>::MAXIMUM_NUMBER_OF_BLOCKS as usize]
            .iter()
            .map(|(height, (hash, previous_hash, _))| (*height, (*hash, *previous_hash, 3)))
            .collect();
        cap_peer(&sync, &service, peer_a, Instant::now());
        insert_requests_to(&sync, peer_c, 1_090..1_091);
        sync.insert_block_unavailable(peer_c, BlockRequest::new(1_090, 1_091).unwrap(), pruned(1_095));
        let _ = tokio::time::timeout(Duration::ZERO, sync.wait_for_peer_update()).await;

        assert_eq!(sync.send_block_requests(&service, &sync_peers, &chunk, limit).await, ChunkOutcome::NotSent);
        tokio::time::timeout(Duration::from_secs(1), sync.wait_for_peer_update()).await.unwrap();
        let (reissued, reissue_peers) = sync.prepare_block_requests().into_iter().next().unwrap();
        assert_eq!(reissue_peers.keys().copied().collect::<IndexSet<_>>(), indexset![peer_a, peer_b]);
        let slot = *sync.sent_block_requests.lock()[&peer_a].front().unwrap() + limit.unwrap().1;
        let outcome = sync.send_block_requests(&service, &reissue_peers, &reissued, limit).await;
        assert_eq!(outcome, ChunkOutcome::Deferred(slot));

        // Peer A alone serves the next chunk, is capped, and disconnects.
        let only_a: IndexMap<_, _> = [(peer_a, sync_peers[&peer_a].clone())].into_iter().collect();
        sync.remove_peer(&peer_a);
        let _ = tokio::time::timeout(Duration::ZERO, sync.wait_for_peer_update()).await;
        let outcome = sync.send_block_requests(&service, &only_a, &requests[5..10], limit).await;
        assert_eq!(outcome, ChunkOutcome::NotSent);
        tokio::time::timeout(Duration::from_secs(1), sync.wait_for_peer_update()).await.unwrap();
    }

    /// Tests that a chunk that needs cross-checking waits for the peers at their block request
    /// limit instead of going to fewer peers, that the request loop is told when the first of them
    /// frees up, and that the chunk then goes to all of them.
    #[tokio::test]
    async fn test_cross_checked_chunk_waits_for_capped_peers() {
        let sync = sample_sync_at_height(1_000);
        add_peers(&sync, 1, 3, 100_000, 0);
        // No peer has a hash for these heights, so each chunk goes to all three.
        let (requests, sync_peers) = sync.prepare_block_requests().pop().unwrap();
        let (_, (_, _, max_num_sync_ips)) = requests[0];
        assert_eq!((sync_peers.len(), max_num_sync_ips), (3, 3));

        let service = RecordingService::default();
        let at = Instant::now();
        for id in 1..=2 {
            cap_peer(&sync, &service, sample_peer_ip(id), at);
        }
        let next_request_slot = sync.try_issuing_block_requests(&service).await;
        assert_eq!(next_request_slot, Some(at + service.block_request_limit.unwrap().1));
        assert!(service.sent.lock().unwrap().is_empty());
        assert!((1_001..1_006).all(|height| sync.failed_requests.lock().contains_key(&height)));

        sync.sent_block_requests.lock().clear();
        sync.try_issuing_block_requests(&service).await;
        let sent = service.sent.lock().unwrap().clone();
        assert!((1..=3).all(|id| sent.contains(&(sample_peer_ip(id), 1_001, 1_006))));
    }

    /// Tests that a chunk for one peer goes to any free one, and that a chunk for several does not
    /// go to fewer while some are at their block request limit or have disconnected.
    #[test]
    fn test_select_sync_ips_keeps_redundancy() {
        let sync = sample_sync_at_height(1_000);
        add_peers(&sync, 1, 3, 100_000, 0);
        let sync_peers: IndexMap<_, _> =
            (1..=3).map(|id| (sample_peer_ip(id), sample_block_locators(100_000))).collect();
        let heights = 1_001..1_006;
        let capped = |ip: &SocketAddr| *ip != sample_peer_ip(3);
        assert_eq!(sync.select_sync_ips(&sync_peers, heights.clone(), 1, capped), Some(indexset![sample_peer_ip(3)]));
        assert!(sync.select_sync_ips(&sync_peers, heights.clone(), 3, capped).is_none());
        assert_eq!(sync.select_sync_ips(&sync_peers, heights.clone(), 3, |_| false).unwrap().len(), 3);

        sync.remove_peer(&sample_peer_ip(1));
        assert!(sync.select_sync_ips(&sync_peers, heights.clone(), 3, |_| false).is_none());
        assert!(sync.select_sync_ips(&sync_peers, heights, 1, |_| false).is_some());
    }

    /// Tests that peers whose floors are above a chunk do not hold it back: it goes to the one peer
    /// that serves it.
    #[tokio::test]
    async fn test_floors_do_not_hold_back_a_chunk() {
        let sync = sample_sync_at_height(1_000);
        add_peers(&sync, 1, 2, 100_000, 1_050);
        add_peers(&sync, 3, 1, 100_000, 0);
        let service = RecordingService::default();
        sync.try_issuing_block_requests(&service).await;
        assert!(service.sent.lock().unwrap().contains(&(sample_peer_ip(3), 1_001, 1_006)));
        assert_eq!(service.num_sent_to(sample_peer_ip(1)) + service.num_sent_to(sample_peer_ip(2)), 0);
    }

    /// Returns a block at `height` with `round` that links to the mock ledger's block at
    /// `height - 1`: a Beacon block signed by a fresh key, or a Quorum block on `subdag`. The block
    /// goes through the block response encoding, so it passes the checks a peer's block passes on
    /// arrival.
    pub(crate) fn sample_block(
        height: u32,
        round: u64,
        subdag: Option<snarkvm::ledger::narwhal::Subdag<CurrentNetwork>>,
        rng: &mut TestRng,
    ) -> Block<CurrentNetwork> {
        sample_block_with_aborted(height, round, subdag, 0, rng)
    }

    /// As [`sample_block`], with `num_aborted` aborted transaction IDs, of 32 bytes each: a
    /// larger block.
    pub(crate) fn sample_block_with_aborted(
        height: u32,
        round: u64,
        subdag: Option<snarkvm::ledger::narwhal::Subdag<CurrentNetwork>>,
        num_aborted: u32,
        rng: &mut TestRng,
    ) -> Block<CurrentNetwork> {
        use snarkvm::{
            ledger::block::{Header, Metadata, Ratifications, Transactions},
            prelude::{FromBytes, PrivateKey, ToBytes, Zero},
        };
        let genesis = Block::<CurrentNetwork>::from_bytes_le(CurrentNetwork::genesis_bytes()).unwrap();
        let g = genesis.header();
        let metadata = Metadata::new(
            CurrentNetwork::ID,
            round,
            height,
            g.cumulative_weight(),
            g.cumulative_proof_target(),
            g.coinbase_target(),
            g.proof_target(),
            g.last_coinbase_target(),
            g.last_coinbase_timestamp(),
            g.timestamp() + height as i64,
        )
        .unwrap();
        let one = Field::<CurrentNetwork>::from_u32(1);
        let subdag_root = subdag.as_ref().map_or(Field::zero(), |subdag| subdag.to_subdag_root().unwrap());
        let header = Header::from(one.into(), one, one, one, g.solutions_root(), subdag_root, None, metadata).unwrap();
        let previous_hash = Field::<CurrentNetwork>::from_u32(height - 1).into();
        let (ratifications, solutions) = (Ratifications::try_from(vec![]).unwrap(), genesis.solutions().clone());
        let transactions = Transactions::from(&[]);
        let aborted_transactions: Vec<_> =
            (0..num_aborted).map(|n| Field::<CurrentNetwork>::from_u32(n).into()).collect();
        let block = match subdag {
            Some(subdag) => Block::new_quorum(
                previous_hash,
                header,
                subdag,
                ratifications,
                solutions,
                vec![],
                transactions,
                aborted_transactions,
            ),
            None => {
                let private_key = PrivateKey::new(rng).unwrap();
                let aborted_solutions = vec![];
                Block::new_beacon(
                    &private_key,
                    previous_hash,
                    header,
                    ratifications,
                    solutions,
                    aborted_solutions,
                    transactions,
                    aborted_transactions,
                    rng,
                )
            }
        }
        .unwrap();
        let bytes = DataBlocks(vec![block]).to_bytes_le().unwrap();
        DataBlocks::<CurrentNetwork>::read_le(&bytes[..]).unwrap().0.pop().unwrap()
    }

    /// Returns a Quorum block at `height` with `round` (see [`sample_block`]). Its subdag is one
    /// certificate without transmissions, from fresh keys.
    fn sample_quorum_block(height: u32, round: u64, rng: &mut TestRng) -> Block<CurrentNetwork> {
        use snarkvm::{
            ledger::narwhal::{BatchCertificate, BatchHeader, Subdag},
            prelude::PrivateKey,
        };
        let private_key = PrivateKey::new(rng).unwrap();
        let previous_certificate_ids = indexset![Field::<CurrentNetwork>::from_u32(1)];
        let batch_header =
            BatchHeader::new(&private_key, 2, 0, Field::from_u32(1), IndexSet::new(), previous_certificate_ids, rng)
                .unwrap();
        let signature = PrivateKey::new(rng).unwrap().sign(&[batch_header.batch_id()], rng).unwrap();
        let certificate = BatchCertificate::from(batch_header, indexset![signature]).unwrap();
        let subdag = Subdag::from([(2, indexset![certificate])].into()).unwrap();
        sample_block(height, round, Some(subdag), rng)
    }

    /// Returns block sync on `ledger`, with two peers ahead and block responses from the first
    /// peer for `blocks`, from height 1_001.
    fn sample_sync_with_responses(
        ledger: MockLedgerService<CurrentNetwork>,
        blocks: Vec<Block<CurrentNetwork>>,
    ) -> BlockSync<CurrentNetwork> {
        let sync = BlockSync::<CurrentNetwork>::new(Arc::new(ledger), ConnectionMode::Router);
        add_peers(&sync, 1, 2, 1_200, 0);
        insert_requests_to(&sync, sample_peer_ip(1), 1_001..1_001 + blocks.len() as u32);
        sync.insert_block_responses(sample_peer_ip(1), blocks, None).unwrap();
        sync
    }

    /// Tests that a block that fails the ledger check is removed with the sender and its other
    /// blocks, and that the height is requested again from another peer.
    #[tokio::test]
    async fn test_failed_check_removes_block_and_sender() {
        let rng = &mut TestRng::default();
        let (sender, other) = (sample_peer_ip(1), sample_peer_ip(2));
        // The round of the mock ledger's latest block is 2_000.
        let blocks = vec![sample_quorum_block(1_001, 3_000, rng), sample_quorum_block(1_002, 3_002, rng)];
        let good = sample_quorum_block(1_001, 2_002, rng);
        let ledger = sample_ledger_service(1_000).with_valid_block_hashes([good.hash()]);
        let sync = sample_sync_with_responses(ledger, blocks);

        let error = sync.try_advancing_block_synchronization().await.unwrap_err();
        assert!(
            matches!(error, AdvanceBlockSyncError::FailedCheck { height: 1_001, peer_ip, .. } if peer_ip == sender),
            "{error}"
        );
        assert_eq!(sync.ledger.latest_block_height(), 1_000);
        assert!(sync.requests.read().is_empty());
        assert!(!sync.locators.read().contains_key(&sender));

        assert_eq!(sent_by_request_passes(&sync).await.first(), Some(&(other, 1_001, 1_006)));
        sync.insert_block_responses(other, vec![good], None).unwrap();
        assert!(sync.try_advancing_block_synchronization().await.unwrap());
        assert_eq!(sync.ledger.latest_block_height(), 1_001);
    }

    /// Tests that a block with a round at or below the latest round fails the check, and that
    /// block sync does not move past its height.
    #[tokio::test]
    async fn test_invalid_round_block_is_not_skipped() {
        let rng = &mut TestRng::default();
        let sender = sample_peer_ip(1);
        let mut blocks = vec![sample_quorum_block(1_001, 1_500, rng)];
        blocks.extend((1_002..1_004).map(|height| sample_quorum_block(height, 2 * height as u64, rng)));
        let ledger = sample_ledger_service(1_000).with_valid_block_hashes(blocks[1..].iter().map(|block| block.hash()));
        let sync = sample_sync_with_responses(ledger, blocks);
        let sync_height = sync.get_sync_height();

        let error = sync.try_advancing_block_synchronization().await.unwrap_err();
        assert!(
            matches!(error, AdvanceBlockSyncError::FailedCheck { height: 1_001, peer_ip, .. } if peer_ip == sender),
            "{error}"
        );
        assert_eq!(sync.ledger.latest_block_height(), 1_000);
        assert_eq!(sync.get_sync_height(), sync_height);
        assert!(!sync.locators.read().contains_key(&sender));
        assert_eq!(sent_by_request_passes(&sync).await.first(), Some(&(sample_peer_ip(2), 1_001, 1_006)));
    }

    /// Tests that a Beacon block, which the ledger rejects as not a Quorum block, is invalid, and
    /// that it is removed with the sender.
    #[tokio::test]
    async fn test_beacon_block_is_invalid() {
        let rng = &mut TestRng::default();
        let block = sample_block(1_001, 2_002, None, rng);
        let sync = sample_sync_with_responses(sample_ledger_service(1_000), vec![block]);

        let error = sync.try_advancing_block_synchronization().await.unwrap_err();
        assert!(matches!(error, AdvanceBlockSyncError::InvalidBlock { height: 1_001, .. }), "{error}");
        assert_eq!(sync.ledger.latest_block_height(), 1_000);
        assert!(sync.requests.read().is_empty());
        assert!(!sync.locators.read().contains_key(&sample_peer_ip(1)));
    }

    /// Returns the error of a Quorum block with a certificate that does not meet quorum.
    fn quorum_not_met() -> CheckBlockError<CurrentNetwork> {
        CheckBlockError::SubdagQuorumNotMet { certificate_id: Field::from_u32(1), round: 2 }
    }

    /// Tests that an invalid block stops a pass after the blocks before it advanced: the ledger
    /// and the sync height keep those blocks, and the sender is removed with its other blocks.
    #[tokio::test]
    async fn test_invalid_block_after_advance() {
        let rng = &mut TestRng::default();
        let (sender, other) = (sample_peer_ip(1), sample_peer_ip(2));
        let blocks: Vec<_> = (1_001..1_004).map(|height| sample_quorum_block(height, 2 * height as u64, rng)).collect();
        let ledger = sample_ledger_service(1_000)
            .with_valid_block_hashes(blocks.iter().map(|block| block.hash()))
            .with_check_errors(blocks[1].hash(), [quorum_not_met()]);
        let sync = sample_sync_with_responses(ledger, blocks);

        let error = sync.try_advancing_block_synchronization().await.unwrap_err();
        assert!(
            matches!(error, AdvanceBlockSyncError::InvalidBlock { height: 1_002, peer_ip, .. } if peer_ip == sender),
            "{error}"
        );
        assert_eq!(sync.ledger.latest_block_height(), 1_001);
        assert_eq!(sync.get_sync_height(), 1_001);
        assert!(sync.requests.read().is_empty());
        assert!(!sync.locators.read().contains_key(&sender));
        assert!(sent_by_request_passes(&sync).await.iter().any(|(peer, start, _)| (*peer, *start) == (other, 1_002)));
    }

    /// What a block sync pass does with a block that fails the ledger check.
    #[derive(Debug, PartialEq, Eq)]
    enum CheckOutcome {
        /// The pass fails with `InvalidBlock`.
        Invalid,
        /// The pass fails with `FailedCheck`.
        Failed,
        /// The pass ends without an error, and keeps the block buffered.
        Kept,
    }

    /// Returns what a pass does with a block that fails the ledger check with `error`.
    ///
    /// Hazard: the match names every variant, so that a new variant of snarkVM does not compile
    /// until it has an outcome here. Add a sample of it to [`sample_check_errors`] as well.
    fn expected_check_outcome(error: &CheckBlockError<CurrentNetwork>) -> CheckOutcome {
        match error {
            CheckBlockError::SubdagQuorumNotMet { .. } | CheckBlockError::NotQuorumBlock => CheckOutcome::Invalid,
            CheckBlockError::BlockAlreadyExists { .. }
            | CheckBlockError::InvalidHeight { .. }
            | CheckBlockError::InvalidRound { .. }
            | CheckBlockError::InvalidHash
            | CheckBlockError::InvalidPrefix { .. }
            | CheckBlockError::SolutionAlreadyExists { .. }
            | CheckBlockError::SolutionsAfterPuzzleRetirement { .. }
            | CheckBlockError::SpeculationFailed { .. }
            | CheckBlockError::VerificationFailed { .. }
            | CheckBlockError::SolutionLimitReached { .. }
            | CheckBlockError::PreviousSolutionNotFound { .. }
            | CheckBlockError::PreviousTransactionNotFound { .. }
            | CheckBlockError::Other(_) => CheckOutcome::Failed,
            CheckBlockError::TimestampInFuture { .. } => CheckOutcome::Kept,
            CheckBlockError::CommitmentsTreeUnavailable { cause, .. } => match cause {
                CommitmentsBuildError::Failed { .. }
                | CommitmentsBuildError::Stopped
                | CommitmentsBuildError::NotRunning { .. } => CheckOutcome::Kept,
            },
        }
    }

    /// Returns the error of a block that needs the record commitments tree, whose build ended
    /// with `cause` before the tree was ready.
    fn build_ended(cause: CommitmentsBuildError) -> CheckBlockError<CurrentNetwork> {
        CheckBlockError::CommitmentsTreeUnavailable { height: 1_001, cause }
    }

    /// Returns one error for each variant of `CheckBlockError`: for `InvalidPrefix` one with an
    /// inner error that is not a fault of the block and one with an inner error that is, and for
    /// `CommitmentsTreeUnavailable` one for each cause.
    fn sample_check_errors(rng: &mut TestRng) -> Vec<CheckBlockError<CurrentNetwork>> {
        use snarkvm::prelude::{Address, PrivateKey};
        let hash = Field::<CurrentNetwork>::from_u32(7).into();
        let transaction_id = Field::<CurrentNetwork>::from_u32(8).into();
        let prover_address = Address::try_from(PrivateKey::<CurrentNetwork>::new(rng).unwrap()).unwrap();
        let invalid_prefix = |error| CheckBlockError::InvalidPrefix { index: 0, error: Box::new(error) };
        vec![
            CheckBlockError::BlockAlreadyExists { hash },
            CheckBlockError::InvalidHeight { expected: 1_001, actual: 1_002 },
            CheckBlockError::InvalidRound { new: 2_000, previous: 2_000 },
            CheckBlockError::InvalidHash,
            invalid_prefix(CheckBlockError::BlockAlreadyExists { hash }),
            invalid_prefix(CheckBlockError::NotQuorumBlock),
            CheckBlockError::SolutionAlreadyExists { solution_id: 1.into() },
            CheckBlockError::SolutionsAfterPuzzleRetirement { height: 1_001 },
            CheckBlockError::SpeculationFailed { inner: anyhow!("failed storage read") },
            CheckBlockError::VerificationFailed { inner: anyhow!("invalid header") },
            CheckBlockError::SolutionLimitReached { prover_address },
            CheckBlockError::PreviousSolutionNotFound { solution_id: 1.into() },
            CheckBlockError::PreviousTransactionNotFound { transaction_id },
            quorum_not_met(),
            CheckBlockError::NotQuorumBlock,
            CheckBlockError::TimestampInFuture { timestamp: 120, current_timestamp: 100 },
            build_ended(CommitmentsBuildError::Failed { error: "failed store write".into() }),
            build_ended(CommitmentsBuildError::Stopped),
            build_ended(CommitmentsBuildError::NotRunning { error: anyhow!("failed store read") }),
            CheckBlockError::Other(anyhow!("failed ledger read")),
        ]
    }

    /// Tests, for each variant of `CheckBlockError`, what a pass does with a block that fails the
    /// ledger check with it. A block that the pass keeps stays buffered with its sender, and the
    /// next pass adds it. The pass removes any other block with its sender. The ledger does not
    /// advance.
    #[tokio::test]
    async fn test_check_error_outcomes() {
        let rng = &mut TestRng::default();
        for check_error in sample_check_errors(rng) {
            let expected = expected_check_outcome(&check_error);
            let name = format!("{check_error:?}");
            // The mock ledger accepts the block after the error, so only the error stops the pass.
            let block = sample_quorum_block(1_001, 2_002, rng);
            let ledger = sample_ledger_service(1_000)
                .with_valid_block_hashes([block.hash()])
                .with_check_errors(block.hash(), [check_error]);
            let sync = sample_sync_with_responses(ledger, vec![block]);

            let outcome = match sync.try_advancing_block_synchronization().await {
                Err(AdvanceBlockSyncError::InvalidBlock { height: 1_001, .. }) => CheckOutcome::Invalid,
                Err(AdvanceBlockSyncError::FailedCheck { height: 1_001, .. }) => CheckOutcome::Failed,
                Ok(false) => CheckOutcome::Kept,
                result => panic!("{name}: {result:?}"),
            };
            assert_eq!(outcome, expected, "{name}");
            assert_eq!(sync.ledger.latest_block_height(), 1_000, "{name}");
            let is_kept = expected == CheckOutcome::Kept;
            assert_eq!(sync.requests.read().contains_key(&1_001), is_kept, "{name}");
            assert_eq!(sync.locators.read().contains_key(&sample_peer_ip(1)), is_kept, "{name}");
            if is_kept {
                assert!(sync.try_advancing_block_synchronization().await.unwrap(), "{name}");
                assert_eq!(sync.ledger.latest_block_height(), 1_001, "{name}");
            }
        }
    }

    /// Returns the heights of the buffered block responses.
    fn buffered_heights(sync: &BlockSync<CurrentNetwork>) -> Vec<u32> {
        let requests = sync.requests.read();
        requests.iter().filter(|(_, request)| request.response.is_some()).map(|(height, _)| *height).collect()
    }

    /// Tests that a block that fails the check for a reason of this node stays buffered: the pass
    /// adds the blocks before it and ends without an error, the sender and the blocks after it
    /// stay, no height is requested again, and one line of two passes tells the operator the
    /// reason. Tests that a later pass adds the block once the ledger accepts it.
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_kept_block_stays_buffered() {
        let rng = &mut TestRng::default();
        let from_future = || CheckBlockError::TimestampInFuture { timestamp: 120, current_timestamp: 100 };
        let ended = || build_ended(CommitmentsBuildError::Failed { error: "failed store write".into() });
        let cases = [
            ([from_future(), from_future()], ["WARN", "holds block 1002", "20 s after the clock of this node"]),
            ([ended(), ended()], ["ERROR", "cannot add block 1002: ", "Restart the node"]),
        ];
        for (errors, parts) in cases {
            let blocks: Vec<_> =
                (1_001..1_004).map(|height| sample_quorum_block(height, 2 * height as u64, rng)).collect();
            let ledger = sample_ledger_service(1_000)
                .with_valid_block_hashes(blocks.iter().map(|block| block.hash()))
                .with_check_errors(blocks[1].hash(), errors);
            let sync = sample_sync_with_responses(ledger, blocks);

            // The first pass adds block 1_001, and the second pass adds no block.
            for has_advanced in [true, false] {
                assert_eq!(sync.try_advancing_block_synchronization().await.unwrap(), has_advanced, "{parts:?}");
                assert_eq!(sync.ledger.latest_block_height(), 1_001, "{parts:?}");
                assert_eq!(sync.get_sync_height(), 1_001, "{parts:?}");
                assert_eq!(buffered_heights(&sync), [1_002, 1_003], "{parts:?}");
            }
            assert!(sync.locators.read().contains_key(&sample_peer_ip(1)), "{parts:?}");
            let sent = sent_by_request_passes(&sync).await;
            assert_eq!(sent.iter().map(|(_, start, _)| *start).min(), Some(1_004), "{parts:?}");
            logs_assert(|lines| {
                let num_lines = lines.iter().filter(|line| parts.iter().all(|part| line.contains(part))).count();
                (num_lines == 1).then_some(()).ok_or(format!("{num_lines} lines with {parts:?}"))
            });

            // The ledger accepts the block on the third pass.
            assert!(sync.try_advancing_block_synchronization().await.unwrap(), "{parts:?}");
            assert_eq!(sync.ledger.latest_block_height(), 1_003, "{parts:?}");
            assert!(buffered_heights(&sync).is_empty(), "{parts:?}");
        }
        assert!(logs_contain("The build of the record commitments tree failed: failed store write"));
    }

    /// Returns block sync that holds `block` at height 1_001 after a pass at the time 400: the
    /// ledger found its timestamp, 500, after the clock. The ledger accepts `block`, and each of
    /// `others`, at its next check.
    async fn sample_sync_with_held_block(
        block: &Block<CurrentNetwork>,
        others: &[&Block<CurrentNetwork>],
    ) -> BlockSync<CurrentNetwork> {
        let from_future = CheckBlockError::TimestampInFuture { timestamp: 500, current_timestamp: 400 };
        let ledger = sample_ledger_service(1_000)
            .with_valid_block_hashes(others.iter().map(|other| other.hash()).chain([block.hash()]))
            .with_check_errors(block.hash(), [from_future]);
        let sync = sample_sync_with_responses(ledger, vec![block.clone()]);
        assert!(!sync.try_advancing_block_synchronization_at(|| 400).await.unwrap());
        assert_eq!(buffered_heights(&sync), [1_001]);
        sync
    }

    /// Tests that a pass does not check a held block again while the clock of this node is before
    /// the timestamp of the block, that it logs how far the clock is behind, and that the pass at
    /// that timestamp checks the block.
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_held_block_is_not_checked_before_its_timestamp() {
        let rng = &mut TestRng::default();
        let block = sample_quorum_block(1_001, 2_002, rng);
        let sync = sample_sync_with_held_block(&block, &[]).await;

        // A check would add the block.
        for now in [400, 499] {
            assert!(!sync.try_advancing_block_synchronization_at(|| now).await.unwrap(), "{now}");
            assert_eq!(sync.ledger.latest_block_height(), 1_000, "{now}");
            assert_eq!(buffered_heights(&sync), [1_001], "{now}");
            assert!(sync.locators.read().contains_key(&sample_peer_ip(1)), "{now}");
        }
        assert!(logs_contain("holds block 1001"));
        assert!(logs_contain("The timestamp of the block is 1 s after the clock of this node"));

        assert!(sync.try_advancing_block_synchronization_at(|| 500).await.unwrap());
        assert_eq!(sync.ledger.latest_block_height(), 1_001);
        assert!(sync.kept_block.lock().is_none());
    }

    /// Tests that a pass compares the timestamp of a held block with the clock of this node: it
    /// does not check a block again whose timestamp is an hour after that clock.
    #[tokio::test]
    async fn test_pass_reads_clock_of_this_node() {
        let rng = &mut TestRng::default();
        let now = unix_timestamp_now();
        // The time is after 2023-11-14 and before 2096-10-02.
        assert!((1_700_000_000..4_000_000_000).contains(&now), "{now}");
        let block = sample_quorum_block(1_001, 2_002, rng);
        let from_future = CheckBlockError::TimestampInFuture { timestamp: now + 3_600, current_timestamp: now };
        let ledger = sample_ledger_service(1_000)
            .with_valid_block_hashes([block.hash()])
            .with_check_errors(block.hash(), [from_future]);
        let sync = sample_sync_with_responses(ledger, vec![block]);

        // A check on the second pass would add the block.
        for _ in 0..2 {
            assert!(!sync.try_advancing_block_synchronization().await.unwrap());
            assert_eq!(sync.ledger.latest_block_height(), 1_000);
            assert_eq!(buffered_heights(&sync), [1_001]);
        }
    }

    /// Tests that a pass checks at once a block that replaces a held block at its height, and that
    /// it does not check the held block again when another peer sends it.
    #[tokio::test]
    async fn test_replaced_held_block_is_checked_at_once() {
        let rng = &mut TestRng::default();
        let other = sample_peer_ip(2);
        let (block, replacement) = (sample_quorum_block(1_001, 2_002, rng), sample_quorum_block(1_001, 2_004, rng));
        assert_ne!(block.hash(), replacement.hash());

        // The other peer sends the held block.
        let sync = sample_sync_with_held_block(&block, &[]).await;
        sync.remove_block_response(1_001);
        insert_requests_to(&sync, other, 1_001..1_002);
        sync.insert_block_responses(other, vec![block.clone()], None).unwrap();
        assert!(!sync.try_advancing_block_synchronization_at(|| 499).await.unwrap());
        assert_eq!(sync.ledger.latest_block_height(), 1_000);

        // The other peer sends another block for the height.
        let sync = sample_sync_with_held_block(&block, &[&replacement]).await;
        sync.remove_block_response(1_001);
        insert_requests_to(&sync, other, 1_001..1_002);
        sync.insert_block_responses(other, vec![replacement.clone()], None).unwrap();
        assert!(sync.try_advancing_block_synchronization_at(|| 400).await.unwrap());
        assert_eq!(sync.ledger.latest_block_height(), 1_001);
        assert_eq!(sync.ledger.get_block_hash(1_001).unwrap(), replacement.hash());
        assert!(sync.kept_block.lock().is_none());
    }

    /// Tests that a warning of a block that block sync keeps buffered is due at most every
    /// `KEPT_BLOCK_WARNING_INTERVAL`.
    #[test]
    fn test_kept_block_warning_interval() {
        let sync = sample_sync_at_height(1_000);
        let start = Instant::now();
        let next = start + KEPT_BLOCK_WARNING_INTERVAL;
        for (now, is_due) in [(start, true), (next - Duration::from_secs(1), false), (next, true), (next, false)] {
            assert_eq!(sync.is_kept_block_warning_due(now), is_due, "{:?}", now - start);
        }
    }

    /// Tests that a block that a pass keeps buffered without a verdict, for its timestamp or as
    /// the build of the record commitments tree ended, is no progress for the stuck clock: block
    /// sync is stuck if no peer ahead serves the block, up to the shutdown threshold, and it is
    /// not stuck if a peer ahead serves the block.
    #[tokio::test]
    async fn test_kept_block_is_no_progress() {
        let rng = &mut TestRng::default();
        let errors = [
            CheckBlockError::TimestampInFuture { timestamp: 500, current_timestamp: 400 },
            build_ended(CommitmentsBuildError::Failed { error: "failed store write".into() }),
        ];
        for check_error in errors {
            let name = format!("{check_error:?}");
            let block = sample_quorum_block(1_001, 2_002, rng);
            let ledger = sample_ledger_service(1_000)
                .with_valid_block_hashes([block.hash()])
                .with_check_errors(block.hash(), [check_error]);
            let sync = BlockSync::<CurrentNetwork>::new(Arc::new(ledger), ConnectionMode::Router);
            // The peers ahead no longer serve block 1_001.
            add_peers(&sync, 1, 3, 1_100, 1_050);
            insert_requests_to(&sync, sample_peer_ip(1), 1_001..1_002);
            sync.insert_block_responses(sample_peer_ip(1), vec![block], None).unwrap();

            // A block that waits for its check is progress.
            assert!(!is_stuck(&sync), "{name}");

            assert!(!sync.try_advancing_block_synchronization_at(|| 400).await.unwrap(), "{name}");
            assert_eq!(buffered_heights(&sync), [1_001], "{name}");
            assert!(is_stuck(&sync), "{name}");
            let later = Instant::now() + STUCK_SYNC_GRACE + STUCK_SYNC_SHUTDOWN_THRESHOLD;
            assert!(sync.stuck_for_at(later).unwrap() >= STUCK_SYNC_SHUTDOWN_THRESHOLD, "{name}");

            // A peer ahead serves block 1_001.
            add_peers(&sync, 4, 1, 1_100, 1_001);
            assert_eq!(sync.stuck_for_at(later), None, "{name}");
            sync.remove_peer(&sample_peer_ip(4));

            // The ledger accepts the block at its next check.
            assert!(sync.try_advancing_block_synchronization_at(|| 500).await.unwrap(), "{name}");
            assert_eq!(sync.ledger.latest_block_height(), 1_001, "{name}");
        }
    }

    /// Tests that a pass on a node that is shutting down ends without an error at the next block:
    /// it removes the block response, and keeps the sender, the blocks after it and the sync height.
    #[tokio::test]
    async fn test_shutdown_ends_pass() {
        let rng = &mut TestRng::default();
        let sender = sample_peer_ip(1);
        let blocks: Vec<_> = (1_001..1_003).map(|height| sample_quorum_block(height, 2 * height as u64, rng)).collect();
        let ledger =
            Arc::new(sample_ledger_service(1_000).with_valid_block_hashes(blocks.iter().map(|block| block.hash())));
        let sync = BlockSync::<CurrentNetwork>::new(ledger.clone(), ConnectionMode::Router);
        add_peers(&sync, 1, 2, 1_200, 0);
        insert_requests_to(&sync, sender, 1_001..1_003);
        sync.insert_block_responses(sender, blocks, None).unwrap();
        let sync_height = sync.get_sync_height();

        ledger.shut_down();
        assert!(!sync.try_advancing_block_synchronization().await.unwrap());
        assert_eq!(sync.ledger.latest_block_height(), 1_000);
        assert_eq!(sync.get_sync_height(), sync_height);
        assert_eq!(buffered_heights(&sync), [1_002]);
        assert!(sync.locators.read().contains_key(&sender));
    }

    /// Tests that a block the ledger fails to write is removed and requested again, that its
    /// sender stays a sync peer, and that the sync height covers the blocks before it.
    #[tokio::test]
    async fn test_failed_advance_removes_block_only() {
        let rng = &mut TestRng::default();
        let sender = sample_peer_ip(1);
        let blocks = vec![sample_quorum_block(1_001, 2_002, rng), sample_quorum_block(1_002, 2_004, rng)];
        let ledger = sample_ledger_service(1_000)
            .with_valid_block_hashes(blocks.iter().map(|block| block.hash()))
            .with_unwritable_block_hashes([blocks[1].hash()]);
        let sync = sample_sync_with_responses(ledger, blocks);

        let error = sync.try_advancing_block_synchronization().await.unwrap_err();
        assert!(matches!(error, AdvanceBlockSyncError::Other(_)), "{error}");
        assert_eq!(sync.ledger.latest_block_height(), 1_001);
        assert_eq!(sync.get_sync_height(), 1_001);
        assert!(sync.requests.read().is_empty());
        assert!(sync.locators.read().contains_key(&sender));
        assert!(sent_by_request_passes(&sync).await.iter().any(|(_, start, _)| *start == 1_002));
    }
}
