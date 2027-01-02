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

//! Gives block sync the blocks that were fetched over a link.

use super::fetch::{BlockSink, Inserted};
use crate::{BlockSync, InsertBlockResponseError, block_sync::FetchedBlock};

use snarkos_node_router::messages::{BlockRequest, BlockResponseStatus};
use snarkvm::{
    console::network::{ConsensusVersion, Network},
    ledger::Block,
};

use std::{
    net::SocketAddr,
    ops::Range,
    sync::{Arc, Weak},
};
use tokio::task::spawn_blocking;

/// The sink of a node's fetch tasks: block sync, and what the node does when block sync refuses a
/// block.
///
/// It holds block sync weakly, as block sync holds the fetcher. Once block sync is gone, a task
/// stops at its next block.
pub struct SyncSink<N: Network, F> {
    sync: Weak<BlockSync<N>>,
    refused: Arc<F>,
}

impl<N: Network, F: Fn(SocketAddr, InsertBlockResponseError<N>) + Send + Sync + 'static> SyncSink<N, F> {
    /// A sink that gives `sync` the blocks, and calls `refused` with the peer and the error when
    /// block sync refuses a block: the node there does what it does about a block response that
    /// block sync refuses. `refused` is called on a blocking thread.
    pub fn new(sync: &Arc<BlockSync<N>>, refused: F) -> Self {
        Self { sync: Arc::downgrade(sync), refused: Arc::new(refused) }
    }
}

impl<N: Network, F: Fn(SocketAddr, InsertBlockResponseError<N>) + Send + Sync + 'static> BlockSink<N>
    for SyncSink<N, F>
{
    /// Inserts the block on a blocking thread: the insert takes the locks of block sync.
    async fn insert_block(
        &self,
        peer_ip: SocketAddr,
        issue: u64,
        block: Block<N>,
        version: ConsensusVersion,
        wire_bytes: u64,
    ) -> Inserted {
        let Some(sync) = self.sync.upgrade() else { return Inserted::Stop };
        let refused = self.refused.clone();
        let insert = move || match sync.insert_fetched_block(peer_ip, issue, block, version, wire_bytes) {
            Ok(FetchedBlock::Taken) => Inserted::Continue,
            Ok(FetchedBlock::NotAwaited) => {
                trace!("Block sync no longer awaits the blocks of request {issue} from '{peer_ip}'");
                Inserted::Stop
            }
            Ok(FetchedBlock::NoRoom) => Inserted::NoRoom,
            Err(error) => {
                // A benign error says nothing against the peer: the ledger got the block another way.
                let inserted = if error.is_benign() { Inserted::Stop } else { Inserted::Refused };
                refused(peer_ip, error);
                inserted
            }
        };
        on_blocking_thread(insert).await.unwrap_or(Inserted::Stop)
    }

    /// Tells block sync on a blocking thread: what it does there waits for the locks of its
    /// requests and of its peers' locators.
    async fn block_unavailable(
        &self,
        peer_ip: SocketAddr,
        issue: u64,
        request: BlockRequest,
        status: BlockResponseStatus,
    ) {
        let Some(sync) = self.sync.upgrade() else { return };
        on_blocking_thread(move || sync.insert_fetched_block_unavailable(peer_ip, issue, request, status)).await;
    }

    /// Releases the requests on a blocking thread: the release waits for the lock of the requests
    /// of block sync.
    async fn release(&self, peer_ip: SocketAddr, issue: u64, heights: Range<u32>) {
        let Some(sync) = self.sync.upgrade() else { return };
        on_blocking_thread(move || sync.release_block_requests(peer_ip, issue, heights)).await;
    }

    /// Tells block sync on a blocking thread: removing a peer waits for the lock under which the
    /// request loop prepares its requests.
    async fn ran_out(&self, peer_ip: SocketAddr, issue: u64, heights: Range<u32>) {
        let Some(sync) = self.sync.upgrade() else { return };
        on_blocking_thread(move || sync.fetch_ran_out(peer_ip, issue, heights)).await;
    }

    /// Asks block sync on a blocking thread: the answer waits for the lock of its requests.
    async fn awaited(&self, peer_ip: SocketAddr, issue: u64, heights: Range<u32>) -> bool {
        let Some(sync) = self.sync.upgrade() else { return false };
        on_blocking_thread(move || sync.awaits_fetched_blocks(peer_ip, issue, heights)).await.unwrap_or(false)
    }

    /// Asks block sync on a blocking thread: the answer waits for the lock of its requests, and
    /// at the fill it reads the height of the ledger, which lags while a block is added.
    /// Once block sync is gone there is nothing to make room in: the task stops at its insert.
    async fn has_room(&self, height: u32) -> bool {
        let Some(sync) = self.sync.upgrade() else { return true };
        on_blocking_thread(move || sync.has_room_for_fetched_block(height)).await.unwrap_or(true)
    }
}

/// Runs `call` on a blocking thread, so that a fetch task does not wait for a lock of block sync
/// on a worker of the runtime. Returns `None` if the runtime shuts down. A panic of `call` is one
/// of the task: it releases what it has not given.
async fn on_blocking_thread<T: Send + 'static>(call: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    match spawn_blocking(call).await {
        Ok(answer) => Some(answer),
        Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
        Err(_) => None,
    }
}
