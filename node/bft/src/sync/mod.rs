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
    Gateway,
    MAX_FETCH_TIMEOUT,
    Transport,
    events::{CertificateRequest, CertificateResponse, Event},
    helpers::{Pending, Storage, SyncReceiver, fmt_id, max_redundant_requests, request_stake_redundancy_reached},
    ledger_service::{BeginLedgerUpdateError, LedgerService},
    spawn_blocking,
};

use snarkos_node_sync::{BftSyncMode, BlockSync, InsertBlockResponseError, Ping, locators::BlockLocators};
use snarkos_utilities::{
    CallbackHandle,
    cfg_into_iter,
    cfg_iter,
    locks::{parking_lot::Mutex, tokio::Mutex as TMutex},
};

use snarkvm::{
    console::{
        network::{ConsensusVersion, Network},
        types::Field,
    },
    ledger::{
        CheckBlockError,
        PendingBlock,
        authority::Authority,
        block::Block,
        narwhal::{BatchCertificate, Subdag},
    },
    utilities::{ensure_equals, flatten_error},
};

use anyhow::{Context, Result, anyhow, bail};
use rayon::prelude::*;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    future::Future,
    net::SocketAddr,
    ops::Deref,
    sync::{Arc, Weak},
    time::{Duration, Instant},
};
use tokio::{sync::oneshot, task::JoinHandle};

/// This callback trait allows listening to synchronization updates, such as discorvering new `BatchCertificate`s.
/// This is currently used by BFT.
#[async_trait::async_trait]
pub trait SyncCallback<N: Network>: Send + std::marker::Sync {
    // Adds a new certificate to the DAG.
    fn add_certificate_from_sync(&self, certificate: BatchCertificate<N>);

    // Commits a certificate into the DAG.
    fn commit_certificate_from_sync(&self, certificate: &BatchCertificate<N>);
}

/// Block synchronization logic for validators.
///
/// Synchronization works differently for nodes that act as validators in AleoBFT;
/// In the common case, validators generate blocks after receiving an anchor block that has been accepted
/// by a supermajority of the committee instead of fetching entire blocks from other nodes.
/// However, if a validator does not have an up-to-date DAG, it might still fetch entire blocks from other nodes.
///
/// This struct also manages fetching certificates from other validators during normal operation,
/// and blocks when falling behind.
///
/// Finally, `Sync` handles synchronization of blocks with the validator's local storage:
/// it loads blocks from the storage on startup and writes new blocks to the storage after discovering them.
#[derive(Clone)]
pub struct Sync<N: Network> {
    /// The gateway enables communication with other validators.
    gateway: Gateway<N>,
    /// The storage.
    storage: Storage<N>,
    /// The ledger service.
    ledger: Arc<dyn LedgerService<N>>,
    /// The block synchronization logic.
    block_sync: Arc<BlockSync<N>>,
    /// The pending certificates queue.
    pending: Arc<Pending<Field<N>, BatchCertificate<N>>>,
    /// The sync callback (used by [`BFT`]).
    /// Held weakly, as the callback owns a clone of this sync module.
    sync_callback: Arc<CallbackHandle<Weak<dyn SyncCallback<N>>>>,
    /// Handles to the spawned background tasks.
    handles: Arc<Mutex<Vec<JoinHandle<()>>>>,
    /// The blocks whose addition to the ledger waits for a later block to confirm them, in order
    /// of height.
    ///
    /// [`Sync::sync_storage_with_block()`] adds blocks here.
    /// Whenever a new block is added, BlockSync::set_sync_height needs to be called.
    ///
    /// The holder of this lock is the only code that processes block responses, and it passes the
    /// pending blocks down as `&mut`. It holds the lock across `rayon` work and across `.await`.
    /// Hazard: code that runs on `rayon` must not wait for this lock with `blocking_lock`.
    pending_blocks: Arc<TMutex<VecDeque<PendingBlock<N>>>>,
}

impl<N: Network> Sync<N> {
    /// The maximum time to wait for peer updates before timing out and attempting to issue new requests.
    /// This only exists as a fallback for the (unlikely) case a task does not get notified about updates.
    const MAX_SYNC_INTERVAL: Duration = Duration::from_secs(30);

    /// Initializes a new sync instance.
    pub fn new(
        gateway: Gateway<N>,
        storage: Storage<N>,
        ledger: Arc<dyn LedgerService<N>>,
        block_sync: Arc<BlockSync<N>>,
    ) -> Self {
        // Validators start in fast-sync mode until they confirm they are within the GC range.
        block_sync.set_bft_sync_mode(BftSyncMode::Fast);

        // Return the sync instance.
        Self {
            gateway,
            storage,
            ledger,
            block_sync,
            pending: Default::default(),
            sync_callback: Default::default(),
            handles: Default::default(),
            pending_blocks: Default::default(),
        }
    }

    /// Returns `true` if the sync callback is set and its target is alive (only used in unit tests).
    #[cfg(test)]
    pub(crate) fn has_live_callback(&self) -> bool {
        self.sync_callback.upgrade().is_some()
    }

    /// Initializes the sync module and sync the storage with the ledger at bootup.
    pub fn initialize(&self, sync_callback: Option<Weak<dyn SyncCallback<N>>>) -> Result<()> {
        // If a callback was provided, set it.
        if let Some(callback) = sync_callback {
            self.sync_callback.set(callback).with_context(|| "Failed to set sync callback")?;
        }

        info!("Syncing storage with the ledger...");

        // Sync the storage with the ledger.
        let mut pending_blocks =
            self.pending_blocks.try_lock().map_err(|_| anyhow!("The sync module is already processing blocks"))?;
        self.sync_storage_with_ledger_at_bootup(&mut pending_blocks)
            .with_context(|| "Syncing storage with the ledger at bootup failed")?;

        debug!("Finished initial block synchronization at startup");
        Ok(())
    }

    /// Starts the sync module.
    ///
    /// When this function returns successfully, the sync module will have spawned background tasks
    /// that fetch blocks from other validators.
    pub async fn run(&self, ping: Option<Arc<Ping<N>>>, sync_receiver: SyncReceiver<N>) -> Result<()> {
        info!("Starting the sync module...");

        // Start the block request generation loop (outgoing).
        let self_ = self.clone();
        self.spawn(async move {
            let mut next_request_slot = None;
            loop {
                // Wait for peer updates, a peer's block request limit to allow a request, or timeout.
                let deadline = Instant::now() + Self::MAX_SYNC_INTERVAL;
                let deadline = next_request_slot.map_or(deadline, |slot: Instant| slot.min(deadline));
                let _ = tokio::time::timeout_at(deadline.into(), self_.block_sync.wait_for_peer_update()).await;

                // Issue block requests to peers.
                next_request_slot = self_.try_issuing_block_requests().await;

                // Rate limiting happens in [`BlockSync::try_issuing_block_requests`] and no additional sleeps are needed here.
            }
        });

        // Start the block response processing loop (incoming).
        let self_ = self.clone();
        let ping = ping.clone();
        self.spawn(async move {
            loop {
                // Wait until there is something to do or until the timeout.
                let _ = snarkos_utilities::time::timeout(
                    Self::MAX_SYNC_INTERVAL,
                    self_.block_sync.wait_for_block_responses(),
                )
                .await;

                let ping = ping.clone();
                let self_ = self_.clone();
                let hdl = tokio::spawn(async move {
                    self_.try_advancing_block_synchronization(&ping).await;
                });

                if let Err(err) = hdl.await
                    && let Ok(panic) = err.try_into_panic()
                {
                    error!("Sync block advancement panicked: {panic:?}");
                }

                // We perform no additional rate limiting here as
                // requests are already rate-limited.
            }
        });

        // Start the pending queue expiration loop.
        let self_ = self.clone();
        self.spawn(async move {
            loop {
                // Sleep briefly.
                snarkos_utilities::time::sleep(MAX_FETCH_TIMEOUT).await;

                // Remove the expired pending transmission requests.
                let self__ = self_.clone();
                let _ = spawn_blocking!({
                    self__.pending.clear_expired_callbacks();
                    Ok(())
                });
            }
        });

        /* Set up callbacks for events from the Gateway */

        // Retrieve the sync receiver.
        let SyncReceiver {
            mut rx_block_sync_insert_block_response,
            mut rx_block_sync_block_unavailable,
            mut rx_block_sync_remove_peer,
            mut rx_block_sync_update_peer_locators,
            mut rx_certificate_request,
            mut rx_certificate_response,
        } = sync_receiver;

        // Process the block sync request to advance with sync blocks.
        // Each iteration of this loop is triggered by an incoming [`BlockResponse`],
        // which is initially handled by [`Gateway::inbound()`],
        // which calls [`SyncSender::advance_with_sync_blocks()`],
        // which calls [`tx_block_sync_advance_with_sync_blocks.send()`],
        // which causes the `rx_block_sync_advance_with_sync_blocks.recv()` call below to return.
        let self_ = self.clone();
        self.spawn(async move {
            while let Some((peer_ip, blocks, latest_consensus_version, callback)) =
                rx_block_sync_insert_block_response.recv().await
            {
                let result = self_.insert_block_response(peer_ip, blocks, latest_consensus_version).await;

                //TODO remove this once channels are gone
                if let Err(err) = &result {
                    if err.is_benign() {
                        trace!("Failed to insert block response from '{peer_ip}' - {err}");
                    } else {
                        warn!("Failed to insert block response from '{peer_ip}' - {err}");
                    }
                }

                callback.send(result).ok();
            }
        });

        // Process each block response that says the peer cannot serve the request.
        let self_ = self.clone();
        self.spawn(async move {
            while let Some((peer_ip, request, status)) = rx_block_sync_block_unavailable.recv().await {
                self_.block_sync.insert_block_unavailable(peer_ip, request, status);
            }
        });

        // Process the block sync request to remove the peer.
        let self_ = self.clone();
        self.spawn(async move {
            while let Some((peer_ip, tx)) = rx_block_sync_remove_peer.recv().await {
                self_.remove_peer(peer_ip);
                tx.send(()).ok();
            }
        });

        // Process each block sync request to update peer locators.
        // Each iteration of this loop is triggered by an incoming [`PrimaryPing`],
        // which is initially handled by [`Gateway::inbound()`],
        // which calls [`SyncSender::update_peer_locators()`],
        // which calls [`tx_block_sync_update_peer_locators.send()`],
        // which causes the `rx_block_sync_update_peer_locators.recv()` call below to return.
        let self_ = self.clone();
        self.spawn(async move {
            while let Some((peer_ip, locators, callback)) = rx_block_sync_update_peer_locators.recv().await {
                let self_clone = self_.clone();
                tokio::spawn(async move {
                    callback.send(self_clone.update_peer_locators(peer_ip, locators)).ok();
                });
            }
        });

        // Process each certificate request.
        // Each iteration of this loop is triggered by an incoming [`CertificateRequest`],
        // which is initially handled by [`Gateway::inbound()`],
        // which calls [`tx_certificate_request.send()`],
        // which causes the `rx_certificate_request.recv()` call below to return.
        let self_ = self.clone();
        self.spawn(async move {
            while let Some((peer_ip, certificate_request)) = rx_certificate_request.recv().await {
                self_.send_certificate_response(peer_ip, certificate_request);
            }
        });

        // Process each certificate response.
        // Each iteration of this loop is triggered by an incoming [`CertificateResponse`],
        // which is initially handled by [`Gateway::inbound()`],
        // which calls [`tx_certificate_response.send()`],
        // which causes the `rx_certificate_response.recv()` call below to return.
        let self_ = self.clone();
        self.spawn(async move {
            while let Some((peer_ip, certificate_response)) = rx_certificate_response.recv().await {
                self_.finish_certificate_request(peer_ip, certificate_response);
            }
        });

        Ok(())
    }

    /// BFT-specific version of `Client::try_issuing_block_requests()`.
    ///
    /// This method handles timeout removal, checks if block sync is possible,
    /// and issues block requests to peers.
    async fn try_issuing_block_requests(&self) -> Option<Instant> {
        self.block_sync.try_issuing_block_requests(&self.gateway).await
    }
}

// Callbacks used when receiving messages from the Gateway
impl<N: Network> Sync<N> {
    /// We received a block response and can (possibly) advance synchronization.
    async fn insert_block_response(
        &self,
        peer_ip: SocketAddr,
        blocks: Vec<Block<N>>,
        latest_consensus_version: Option<ConsensusVersion>,
    ) -> Result<(), InsertBlockResponseError<N>> {
        self.block_sync.insert_block_responses(peer_ip, blocks, latest_consensus_version)

        // No need to advance block sync here, as the new response will
        // notify the incoming task.
    }

    /// We received new peer locators during a Ping.
    fn update_peer_locators(&self, peer_ip: SocketAddr, locators: BlockLocators<N>) -> Result<()> {
        self.block_sync.update_peer_locators(peer_ip, &locators, None)
    }

    /// A peer disconnected.
    fn remove_peer(&self, peer_ip: SocketAddr) {
        self.block_sync.remove_peer(&peer_ip)
    }
}

// Methods to manage storage.
impl<N: Network> Sync<N> {
    /// Syncs the storage with the ledger at bootup.
    ///
    /// This is called when starting the validator and after finishing a sync without BFT.
    fn sync_storage_with_ledger_at_bootup(&self, pending_blocks: &mut VecDeque<PendingBlock<N>>) -> Result<()> {
        let latest_ledger_block = self.ledger.latest_block();

        // Remove any obsolete pending blocks.
        while let Some(block) = pending_blocks.front()
            && block.height() <= latest_ledger_block.height()
        {
            pending_blocks.pop_front();
        }

        let latest_block: &Block<N> = pending_blocks.back().map(|block| block.deref()).unwrap_or(&latest_ledger_block);
        let max_height = latest_block.height();

        // Determine the maximum number of blocks corresponding to rounds
        // that would not have been garbage collected, i.e. that would be kept in storage.
        // Since at most one block is created every two rounds,
        // this is half of the maximum number of rounds kept in storage.
        let max_gc_blocks = u32::try_from(self.storage.max_gc_rounds())?.saturating_div(2);

        // Determine the earliest height of blocks corresponding to rounds kept in storage,
        // conservatively set to the block height minus the maximum number of blocks calculated above.
        // By virtue of the BFT protocol, we can guarantee that all GC range blocks will be loaded.
        let gc_height = max_height.saturating_sub(max_gc_blocks);

        // Retrieve the DAGs of all recent blocks..
        let ledger_blocks = self.ledger.get_blocks(gc_height..(latest_ledger_block.height() + 1))?;

        let blocks = ledger_blocks.iter().chain(pending_blocks.iter().map(|block| block.deref()));
        debug!("Syncing storage with ledger and pending blocks from height {gc_height} to {max_height}...");

        /* Sync storage */

        // Sync the height with the block.
        self.storage.sync_height_with_block(latest_block.height());
        // Sync the round with the block.
        self.storage.sync_round_with_block(latest_block.round());
        // Perform GC on the latest block round.
        self.storage
            .garbage_collect_certificates(latest_block.round())
            .with_context(|| "Failed to garbage collect certificates")?;

        // Add the blocks to the BFT storage.
        for block in blocks {
            if let Authority::Quorum(subdag) = block.authority() {
                // If the block authority is a sub-DAG, then sync the batch certificates with the block.
                // Note that the block authority is always a sub-DAG in production;
                // beacon signatures are only used for testing,
                // and as placeholder (irrelevant) block authority in the genesis block.
                // Reconstruct the unconfirmed transactions.
                let unconfirmed_transactions = cfg_iter!(block.transactions())
                    .filter_map(|tx| {
                        tx.to_unconfirmed_transaction().map(|unconfirmed| (unconfirmed.id(), unconfirmed)).ok()
                    })
                    .collect::<HashMap<_, _>>();

                // Iterate over the certificates.
                for certificates in subdag.values().cloned() {
                    cfg_into_iter!(certificates).try_for_each(|certificate| {
                        // The block was already verified when it was added to the
                        // ledger, so we do not have to re-check its certificates here.
                        let trusted_ledger_certificate = true;
                        self.storage
                            .sync_certificate_with_block(
                                block,
                                certificate,
                                &unconfirmed_transactions,
                                trusted_ledger_certificate,
                            )
                            .with_context(|| format!("Failed to sync certificate with block {}", block.height()))
                    })?;
                }

                // Update the validator telemetry.
                #[cfg(feature = "metrics")]
                self.gateway.validator_telemetry().insert_subdag(subdag);
            }
        }

        // Add all certificates to the BFT DAG, and update the committed round.
        if let Some(cb) = self.sync_callback.upgrade() {
            for block in ledger_blocks.into_iter() {
                if let Authority::Quorum(subdag) = block.authority() {
                    for round in subdag.values() {
                        for cert in round {
                            cb.add_certificate_from_sync(cert.clone());
                            cb.commit_certificate_from_sync(cert);
                        }
                    }
                }
            }

            // Pending blocks have not been committed yet.
            for block in pending_blocks.iter() {
                if let Authority::Quorum(subdag) = block.authority() {
                    for round in subdag.values() {
                        for cert in round {
                            cb.add_certificate_from_sync(cert.clone());
                        }
                    }
                }
            }
        }

        self.block_sync.set_sync_height(max_height);

        Ok(())
    }

    /// Returns which height we are synchronized to.
    /// If there are queued block responses, this might be higher than the latest block in the ledger.
    fn compute_sync_height(&self, pending_blocks: &mut VecDeque<PendingBlock<N>>) -> u32 {
        let ledger_height = self.ledger.latest_block_height();

        // Remove any old responses.
        while let Some(b) = pending_blocks.front()
            && b.height() <= ledger_height
        {
            pending_blocks.pop_front();
        }

        // Ensure the returned value is always greater or equal than ledger height.
        pending_blocks.back().map(|b| b.height()).unwrap_or(0).max(ledger_height)
    }

    /// BFT-version of [`snarkos_node_client::Client::try_advancing_block_synchronization`].
    async fn try_advancing_block_synchronization(&self, ping: &Option<Arc<Ping<N>>>) {
        // Process block responses and advance the ledger.
        let new_blocks = match self
            .try_advancing_block_synchronization_inner()
            .await
            .with_context(|| "Block synchronization failed")
        {
            Ok(new_blocks) => new_blocks,
            Err(err) => {
                error!("{}", &flatten_error(err));
                false
            }
        };

        if let Some(ping) = &ping
            && new_blocks
        {
            match self.get_block_locators() {
                Ok(locators) => ping.update_block_locators(locators),
                Err(err) => error!("Failed to update block locators: {err}"),
            }
        }
    }

    /// Aims to advance synchronization using any recent block responses received from peers.
    ///
    /// This is the validator's version of `BlockSync::try_advancing_block_synchronization`
    /// and is called periodically at runtime.
    ///
    /// This returns Ok(true) if we successfully advanced the ledger by at least one new block.
    ///
    /// A key difference to `BlockSync`'s versions is that it will only add blocks to the ledger once they have been confirmed by the network.
    /// If blocks are not confirmed yet, they will be kept in [`Self::pending_blocks`].
    /// It will also pass certificates from synced blocks to the BFT module so that consensus can progress as expected
    /// (see [`Self::sync_storage_with_block`] for more details).
    async fn try_advancing_block_synchronization_inner(&self) -> Result<bool> {
        let mut pending_blocks = self.pending_blocks.lock().await;

        // For sanity, set the sync height again.
        // (if the sync height is already larger or equal, this is a noop)
        let ledger_height = self.ledger.latest_block_height();
        self.block_sync.set_sync_height(ledger_height);

        // Retrieve the maximum block height of the peers.
        let tip = self
            .block_sync
            .find_sync_peers()
            .map(|(sync_peers, _)| *sync_peers.values().max().unwrap_or(&0))
            .unwrap_or(0);

        // Determine the maximum number of blocks corresponding to rounds
        // that would not have been garbage collected, i.e. that would be kept in storage.
        // Since at most one block is created every two rounds,
        // this is half of the maximum number of rounds kept in storage.
        let max_gc_blocks = u32::try_from(self.storage.max_gc_rounds())?.saturating_div(2);

        // Updates sync state and returns the error (if any).
        let cleanup = |start_height, current_height, error| {
            let new_blocks = current_height > start_height;

            // Make the underlying `BlockSync` instance aware of the new sync height.
            if new_blocks {
                self.block_sync.set_sync_height(current_height);
            }

            if let Some(err) = error { Err(err) } else { Ok(new_blocks) }
        };

        // Determine the earliest height of blocks corresponding to rounds kept in storage,
        // conservatively set to the block height minus the maximum number of blocks calculated above.
        // By virtue of the BFT protocol, we can guarantee that all GC range blocks will be loaded.
        let max_gc_height = tip.saturating_sub(max_gc_blocks);

        // Retrieve the current height, based on the ledger height and the
        // (unconfirmed) blocks that are already queued up.
        let start_height = self.compute_sync_height(&mut pending_blocks);

        // A node that has entered fast-sync must complete the transition via
        // `sync_storage_with_ledger_at_bootup` before it is allowed to use the BFT/DAG path.
        // Without this guard a drop in the reported peer tip could shrink `max_gc_height` and
        // make the outer `within_gc` check flip to `true` prematurely, bypassing the bootup routine.
        let within_gc = start_height >= max_gc_height;

        if within_gc {
            // For the (unlikely) case that network tip decreased, check here as well if sync mode has switched.
            let previous = self.block_sync.set_bft_sync_mode(BftSyncMode::Dag);
            let was_in_fast_sync = previous == Some(BftSyncMode::Fast);

            if was_in_fast_sync {
                debug!("Finished catching up with the network. Switching to DAG sync.");
                self.sync_storage_with_ledger_at_bootup(&mut pending_blocks)?;
            }

            // The height is incremented as blocks are added.
            let mut current_height = start_height;
            trace!(
                "Try advancing blocks responses with DAG updates (starting at block {next_height}, current sync speed is {speed})",
                next_height = current_height + 1,
                speed = self.block_sync.get_sync_speed(),
            );

            // If we already were within GC or successfully caught up with GC, try to advance BFT normally again.
            loop {
                let next_height = current_height + 1;
                let Some(block) = self.block_sync.peek_next_block(next_height) else {
                    break;
                };
                info!("Trying to sync next block at height {} with the BFT...", block.height());
                let timer = Instant::now();
                // Sync the storage with the block.
                match self.sync_storage_with_block(&mut pending_blocks, block, true).await {
                    Ok(_) => {
                        // Update the current height if sync succeeds.
                        current_height = next_height;
                        self.log_block_sync_step(next_height, timer);
                    }
                    Err(err) => {
                        // Mark the current height as processed in block_sync.
                        self.block_sync.remove_block_response(next_height);
                        return cleanup(start_height, current_height, Some(err));
                    }
                }
            }

            cleanup(start_height, current_height, None)
        } else {
            let previous = self.block_sync.set_bft_sync_mode(BftSyncMode::Fast);
            let was_in_dag_sync = previous == Some(BftSyncMode::Dag);
            if was_in_dag_sync {
                // Peers may have advanced faster than this node is syncing, so it is reverting back to fast sync.
                warn!(
                    "Node is switching from DAG sync back to fast sync. The network tip may have advanced faster than this node is syncing."
                );
            }

            // For fast sync, blocks still go through `pending_blocks` and the availability threshold check,
            // but certificates are *not* inserted into the BFT DAG (see `sync_storage_with_block` with `within_gc_range = false`).
            let mut current_height = start_height;

            trace!(
                "Try advancing block responses without updating the DAG (starting at block {next_height})",
                next_height = current_height + 1
            );

            // Try to advance the ledger *to tip* without updating the BFT,
            // The BFT will only be updated if we reached the GC range after adding the new blocks.
            loop {
                let next_height = current_height + 1;

                let Some(block) = self.block_sync.peek_next_block(next_height) else {
                    break;
                };
                info!("Syncing the ledger to block {}...", block.height());
                let timer = Instant::now();

                // Sync the ledger with the block without BFT.
                match self.sync_storage_with_block(&mut pending_blocks, block, false).await {
                    Ok(_) => {
                        // Update the current height if sync succeeds.
                        current_height = next_height;
                        self.block_sync.count_request_completed();
                        self.log_block_sync_step(next_height, timer);
                    }
                    Err(err) => {
                        // Mark the current height as processed in block_sync.
                        self.block_sync.remove_block_response(next_height);
                        return cleanup(start_height, current_height, Some(err));
                    }
                }
            }

            // Sync the storage with the ledger if we should transition to the BFT sync.
            let within_gc = current_height >= max_gc_height;
            if within_gc {
                info!("Finished catching up with the network. Switching back to DAG sync.");
                self.block_sync.set_bft_sync_mode(BftSyncMode::Dag);
                self.sync_storage_with_ledger_at_bootup(&mut pending_blocks)
                    .with_context(|| "BFT sync (with bootup routine) failed")?;
            }

            cleanup(start_height, current_height, None)
        }
    }

    /// Logs how long syncing the storage with the block at `height` took, measured from `timer`.
    ///
    /// The ledger height is part of the line because the ledger advances by a block only once a
    /// later block confirms it, so the time covers the blocks the ledger advanced by in this step,
    /// which is not necessarily the block at `height`.
    fn log_block_sync_step(&self, height: u32, timer: Instant) {
        debug!(
            "Synced block {height} in {}ms (ledger height {})",
            timer.elapsed().as_millis(),
            self.ledger.latest_block_height(),
        );
    }

    /// Verifies the certificates of a subdag whose signatures deserialization leaves unchecked.
    ///
    /// Hazard: a version-2 certificate that is read as part of a block has no verified batch ID and no
    /// verified signature. `Ledger::check_block_subdag` verifies both, but it runs after the certificates
    /// of the block are in the storage and the DAG.
    fn verify_deferred_certificates(&self, subdag: &Subdag<N>) -> Result<()> {
        if !subdag.has_typed_certificate() {
            return Ok(());
        }
        let genesis = self.ledger.get_block_hash(0)?;
        cfg_iter!(subdag).try_for_each(|(_, certificates)| {
            certificates.iter().filter(|certificate| certificate.genesis_hash().is_some()).try_for_each(|certificate| {
                // Check the members and the stake first, as this verifies no signature.
                self.storage.check_incoming_certificate(certificate)?;
                certificate.verify_signatures(genesis).with_context(|| {
                    format!("Invalid certificate '{}' for round {}", fmt_id(certificate.id()), certificate.round())
                })
            })
        })
    }

    /// Helper function for [`Self::sync_storage_with_block`].
    /// It syncs the batch certificates with the BFT, if the block's authority is a sub-DAG.
    ///
    /// Note that the block authority is always a sub-DAG in production; beacon signatures are only used for testing,
    /// and as placeholder (irrelevant) block authority in the genesis block.
    fn add_block_subdag_to_bft(&self, block: &Block<N>) -> Result<()> {
        // Nothing to do if this is a beacon block
        let Authority::Quorum(subdag) = block.authority() else {
            return Ok(());
        };

        // This runs before any certificate of the block reaches the storage or the DAG.
        self.verify_deferred_certificates(subdag)?;

        // Reconstruct the unconfirmed transactions.
        let unconfirmed_transactions = cfg_iter!(block.transactions())
            .filter_map(|tx| tx.to_unconfirmed_transaction().map(|unconfirmed| (unconfirmed.id(), unconfirmed)).ok())
            .collect::<HashMap<_, _>>();

        // Iterate over the certificates.
        for certificates in subdag.values() {
            cfg_into_iter!(certificates.clone()).try_for_each(|certificate| -> Result<()> {
                // Sync the batch certificate with the block.
                // Make sure to perform full verification of the certificate here.
                let trusted_ledger_certificate = false;
                self.storage
                    .sync_certificate_with_block(
                        block,
                        certificate.clone(),
                        &unconfirmed_transactions,
                        trusted_ledger_certificate,
                    )
                    .with_context(|| format!("Failed to sync certificate with block {}", block.height()))
            })?;
        }

        // Sync the BFT DAG with the block's certificates.
        if let Some(cb) = self.sync_callback.upgrade() {
            for round in subdag.values() {
                for certificate in round {
                    cb.add_certificate_from_sync(certificate.clone());
                }
            }
        }

        Ok(())
    }

    /// Helper function for [`Self::sync_storage_with_block`].
    ///
    /// It checks that successor of a given block contains enough votes to commit it.
    /// This can only return `Ok(true)` if the certificates of the block's successor were added to the storage.
    fn is_block_availability_threshold_reached(
        &self,
        block: &PendingBlock<N>,
        successors: &[PendingBlock<N>],
    ) -> Result<bool> {
        // Fetch the leader certificate and the relevant rounds.
        let leader_certificate = match block.authority() {
            Authority::Quorum(subdag) => subdag.leader_certificate().clone(),
            _ => bail!("Received a block with an unexpected authority type."),
        };
        let commit_round = leader_certificate.round();
        let certificate_round =
            commit_round.checked_add(1).ok_or_else(|| anyhow!("Integer overflow on round number"))?;

        // Get the committee lookback for the round just after the leader.
        let certificate_committee_lookback = self.ledger.get_committee_lookback_for_round(certificate_round)?;

        // Construct a set over the authors, at the round just after the leader,
        // who included the leader's certificate in their previous certificate IDs.
        let authors = successors
            .iter()
            .filter_map(|successor| {
                let Authority::Quorum(subdag) = successor.authority() else {
                    return None;
                };

                subdag.get(&certificate_round)
            })
            .flatten()
            .filter_map(|certificate| {
                if certificate.previous_certificate_ids().contains(&leader_certificate.id()) {
                    Some(certificate.author())
                } else {
                    None
                }
            })
            .collect::<HashSet<_>>();

        // Check if the leader is ready to be committed.
        if certificate_committee_lookback.is_availability_threshold_reached(&authors) {
            trace!(
                "Block {hash} at height {height} has reached availability threshold",
                hash = block.hash(),
                height = block.height()
            );
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Advances the ledger by the given block and updates the storage accordingly.
    ///
    /// This also updates the DAG, and uses the DAG to ensure that the block's leader certificate
    /// meets the voter availability threshold (i.e. > f voting stake)
    /// or is reachable via a DAG path from a later leader certificate that does.
    /// Since performing this check requires DAG certificates from later blocks,
    /// the block is stored in `Sync::pending_blocks`,
    /// and its addition to the ledger is deferred until the check passes.
    /// Several blocks may be stored in `Sync::pending_blocks`
    /// before they can be all checked and added to the ledger.
    ///
    /// # Usage
    /// This function assumes that blocks are passed in order, i.e.,
    /// that the given block is a direct successor of the block that was last passed to this function.
    async fn sync_storage_with_block(
        &self,
        pending_blocks: &mut VecDeque<PendingBlock<N>>,
        new_block: Block<N>,
        within_gc_range: bool,
    ) -> Result<()> {
        let new_block_height = new_block.height();

        // If this block has already been processed, return early.
        // TODO(kaimast): Should we remove the response here?
        if self.ledger.contains_block_height(new_block.height()) {
            debug!("Ledger is already synced with block at height {new_block_height}. Will not sync.",);
            return Ok(());
        }

        // Append the certificates to the storage, if the block is within the GC range.
        if within_gc_range {
            self.add_block_subdag_to_bft(&new_block)?;
        }

        // The blocking task owns the pending blocks until it returns them.
        // Hazard: if the task panics, or this future is dropped before the task returns, the
        // pending blocks are lost and the sync starts again from the ledger height.
        let mut blocks = std::mem::take(pending_blocks);

        // This optimistically performs updates to the pending block set.
        let _self = self.clone();
        let (blocks, result) = spawn_blocking!({
            let mut sync_with_block = || {
                while !_self.try_sync_storage_with_block(&mut blocks, &new_block, within_gc_range)? {
                    trace!("Retrying to sync storage with block at height {new_block_height}");
                }
                Ok(())
            };
            let result = sync_with_block();
            Ok((blocks, result))
        })?;

        *pending_blocks = blocks;
        result
    }

    /// Tries to sync the storage with the given block.
    ///
    /// # Arguments
    /// - `new_block`: The new block to sync the storage with.
    /// - `within_gc_range`: Whether the block is within the GC range.
    ///
    ///  # Returns
    /// - Ok(true) if the storage was synced with the block, or a pending block already exists for the given height.
    /// - Ok(false) if the block, or one of the pending blocks, is out of order.
    /// - Err(anyhow::Error) if any other error occured.
    fn try_sync_storage_with_block(
        &self,
        pending_blocks: &mut VecDeque<PendingBlock<N>>,
        new_block: &Block<N>,
        within_gc_range: bool,
    ) -> Result<bool> {
        if let Some(tail) = pending_blocks.back() {
            if tail.height() >= new_block.height() {
                debug!(
                    "A unconfirmed block is queued already for height {height}. \
                    Will not sync.",
                    height = new_block.height()
                );
                return Ok(true);
            }

            ensure_equals!(tail.height() + 1, new_block.height(), "Got an out-of-order block");
        }

        // Fetch the latest block height.
        let ledger_block_height = self.ledger.latest_block_height();
        let new_block_height = new_block.height();

        // Clear any older pending blocks.
        // TODO(kaimast): ensure there are no dangling block requests
        while let Some(pending_block) = pending_blocks.front() {
            if pending_block.height() > ledger_block_height {
                break;
            }

            trace!(
                "Pending block {hash} at height {height} became obsolete",
                hash = pending_block.hash(),
                height = pending_block.height()
            );
            pending_blocks.pop_front();
        }

        // Check the block against the chain of pending blocks and append it on success.
        let new_block = match self.ledger.check_block_subdag(new_block.clone(), pending_blocks.make_contiguous()) {
            Ok(new_block) => new_block,
            // Retry if one of the pending blocks became obsolete.
            Err(CheckBlockError::InvalidPrefix { index, .. }) => {
                let height = pending_blocks.get(index).with_context(|| "Invalid prefix index")?.height();
                debug!("Pending block at height {height} became obsolete. Will retry with updated prefix.",);

                while let Some(pending_block) = pending_blocks.front()
                    && pending_block.height() <= height
                {
                    trace!("Removing obsolete pending block at height {}.", pending_block.height());
                    pending_blocks.pop_front();
                }

                return Ok(false);
            }
            // If the ledger already advanced, consider it a success.
            Err(CheckBlockError::BlockAlreadyExists { .. })
            | Err(CheckBlockError::InvalidHeight { .. })
            | Err(CheckBlockError::InvalidRound { .. }) => {
                debug!(
                    "Tried to sync storage with block at height {new_block_height}, but it was already in the ledger."
                );
                return Ok(true);
            }
            // Any other error should be returned to the caller.
            Err(err) => return Err(err.into_anyhow()),
        };

        trace!(
            "Adding new pending block {hash} at height {height}",
            hash = new_block.hash(),
            height = new_block.height()
        );
        pending_blocks.push_back(new_block);

        // We can only commit a pending block when there are at least two, as a successor with sufficient votes is required.
        let Some(penultimate_index) = pending_blocks.len().checked_sub(1) else {
            return Ok(true);
        };

        // Now, figure out if and which pending block we can commit.
        // To do this effectively and because commits are transitive,
        // we iterate in reverse so that we can stop at the first successful check.
        //
        // Note, that if the storage already contains certificates for the round after new block,
        // the availability threshold for the new block could also be reached.
        let commit_height = 'outer: {
            let pending_blocks = pending_blocks.make_contiguous();
            for index in (0..penultimate_index).rev() {
                let block = &pending_blocks[index];
                let successors = &pending_blocks[index + 1..];

                // This check assumes that the pending blocks are properly linked together, based on the fact that,
                // to generate the sequence of `PendingBlocks`, each block needs to successfully be processed by `Ledger::check_block_subdag`.
                // As a result, the safety of this piece of code relies on the correctness `Ledger::check_block_subdag`,
                // which is tested in `snarkvm/ledger/tests/pending_block.rs`.
                if self
                    .is_block_availability_threshold_reached(block, successors)
                    .with_context(|| "Availability threshold check failed")?
                {
                    break 'outer block.height();
                }
            }

            trace!("No pending block are ready to be committed ({} block(s) are pending)", pending_blocks.len());
            return Ok(true);
        };

        let ledger_update = match self.ledger.begin_ledger_update() {
            Ok(update) => update,
            Err(BeginLedgerUpdateError::ShuttingDown) => {
                info!("BlockSync cannot advance the ledger any more. The node is shutting down.");
                return Ok(true);
            }
        };

        // Hazard: another update can advance the ledger before this one begins. The height stays
        // current while this update is held, against each writer that takes the update lock. CDN
        // sync advances the ledger without it, and runs before this sync starts.
        let ledger_block_height = self.ledger.latest_block_height();
        while let Some(pending_block) = pending_blocks.front()
            && pending_block.height() <= ledger_block_height
        {
            let height = pending_block.height();
            if self.ledger.get_block_hash(height).ok() != Some(pending_block.hash()) {
                // The pending blocks build on a block that the ledger does not have.
                warn!("The ledger has another block at height {height}. Removing all pending blocks.");
                pending_blocks.clear();
                return Ok(false);
            }
            trace!("Removing pending block at height {height} that the ledger has.");
            pending_blocks.pop_front();
        }
        let start_height = ledger_block_height + 1;
        if commit_height < start_height {
            return Ok(true);
        }
        let num_blocks = (commit_height - start_height + 1) as usize;

        // Create a more detailed log message if we are committing more than one block at a time.
        if num_blocks > 1 {
            trace!("Attempting to commit {num_blocks} pending block(s) starting at height {start_height}.",);
        }

        // The pending blocks after a failed one build on it, so a failed check removes them all.
        for _ in 0..num_blocks {
            let Some(pending_block) = pending_blocks.pop_front() else {
                bail!("The pending blocks end before the commit height {commit_height}");
            };
            let hash = pending_block.hash();
            let height = pending_block.height();
            let storage = self.storage.clone();

            let block = match ledger_update.check_block_content(pending_block) {
                Ok(block) => block,
                Err(
                    err @ (CheckBlockError::InvalidHeight { .. }
                    | CheckBlockError::BlockAlreadyExists { .. }
                    | CheckBlockError::InvalidRound { .. }),
                ) => {
                    // Under the update lock, only `InvalidRound` reaches this arm.
                    debug!(
                        "Pending block at height {height} does not follow the ledger: {err}. Removing all pending blocks."
                    );
                    pending_blocks.clear();
                    return Ok(false);
                }
                Err(err) => {
                    pending_blocks.clear();
                    return Err(err
                        .into_anyhow()
                        .context(format!("Failed to check contents of pending block {hash} at height {height}")));
                }
            };

            trace!("Adding pending block {hash} at height {height} to the ledger");
            ledger_update.advance_to_next_block(&block)?;
            // Sync the height with the block.
            storage.sync_height_with_block(block.height());
            // Sync the round with the block.
            storage.sync_round_with_block(block.round());

            if within_gc_range
                && let Some(cb) = self.sync_callback.upgrade()
                && let Authority::Quorum(subdag) = block.authority()
            {
                for round in subdag.values() {
                    for certificate in round {
                        cb.commit_certificate_from_sync(certificate);
                    }
                }
            }
        }

        Ok(true)
    }
}

// Methods to assist with the block sync module.
impl<N: Network> Sync<N> {
    /// Returns `true` if the node is synced and has connected peers.
    pub fn is_synced(&self) -> bool {
        self.block_sync.is_block_synced()
    }

    /// Returns the number of blocks the node is behind the greatest peer height.
    pub fn num_blocks_behind(&self) -> Option<u32> {
        self.block_sync.num_blocks_behind()
    }

    /// Returns the current block locators of the node.
    pub fn get_block_locators(&self) -> Result<BlockLocators<N>> {
        self.block_sync.get_block_locators()
    }
}

// Methods to assist with fetching batch certificates from peers.
impl<N: Network> Sync<N> {
    /// Sends a certificate request to the specified peer.
    pub async fn send_certificate_request(
        &self,
        peer_ip: SocketAddr,
        certificate_id: Field<N>,
    ) -> Result<BatchCertificate<N>> {
        // Initialize a oneshot channel.
        let (callback_sender, callback_receiver) = oneshot::channel();
        // Determine the maximum number of redundant requests.
        let num_redundant_requests = max_redundant_requests(self.ledger.clone(), self.storage.current_round())?;
        // Insert the certificate ID into the pending queue, and determine if we should send a
        // certificate request to the peer.
        let mut num_sent_requests = 0;
        let should_send_request =
            self.pending.insert_request(certificate_id, peer_ip, callback_sender, |num_sent, sent_peers| {
                num_sent_requests = num_sent;
                // Each peer can only receive one request at a time.
                // We send at most `num_redundant_requests` requests, unless the stake redundancy factor hasn't been reached.
                Ok(!sent_peers.contains(&peer_ip)
                    && (num_sent < num_redundant_requests
                        || !request_stake_redundancy_reached(&self.gateway, sent_peers)?))
            })?;

        if should_send_request {
            // Send the certificate request to the peer.
            if self.gateway.send(peer_ip, Event::CertificateRequest(certificate_id.into())).await.is_none() {
                bail!("Unable to fetch batch certificate {certificate_id} (failed to send request)")
            }
        } else {
            debug!(
                "Skipped sending request for certificate {} to '{peer_ip}' ({num_sent_requests} redundant requests)",
                fmt_id(certificate_id)
            );
        }
        // Wait for the certificate to be fetched.
        // TODO (raychu86): Consider making the timeout dynamic based on network traffic and/or the number of validators.
        snarkos_utilities::time::timeout(MAX_FETCH_TIMEOUT, callback_receiver)
            .await
            .with_context(|| format!("Unable to fetch batch certificate {} (timeout)", fmt_id(certificate_id)))?
            .with_context(|| format!("Unable to fetch batch certificate {}", fmt_id(certificate_id)))
    }

    /// Handles the incoming certificate request.
    fn send_certificate_response(&self, peer_ip: SocketAddr, request: CertificateRequest<N>) {
        // Attempt to retrieve the certificate.
        if let Some(certificate) = self.storage.get_certificate(request.certificate_id) {
            // Send the certificate response to the peer.
            let self_ = self.clone();
            tokio::spawn(async move {
                let _ = self_.gateway.send(peer_ip, Event::CertificateResponse(certificate.into())).await;
            });
        }
    }

    /// Handles the incoming certificate response.
    /// This method ensures the certificate response is well-formed and matches the certificate ID.
    fn finish_certificate_request(&self, peer_ip: SocketAddr, response: CertificateResponse<N>) {
        let certificate = response.certificate;
        // Check if the peer IP exists in the pending queue for the given certificate ID.
        let exists = self.pending.get_peers(certificate.id()).unwrap_or_default().contains(&peer_ip);
        // If the peer IP exists, finish the pending request.
        if exists {
            // Ensure the certificate is valid before notifying any of the callbacks.
            // This protects against a malicious invalid certificate response.
            if let Err(error) = self.storage.check_incoming_certificate(&certificate) {
                warn!("Skipping invalid certificate {} from '{peer_ip}' - {error}", fmt_id(certificate.id()));
                return;
            }
            // Remove the certificate ID from the pending queue.
            self.pending.remove(certificate.id(), Some(certificate));
        }
    }
}

impl<N: Network> Sync<N> {
    /// Spawns a task with the given future; it should only be used for long-running tasks.
    fn spawn<T: Future<Output = ()> + Send + 'static>(&self, future: T) {
        self.handles.lock().push(tokio::spawn(future));
    }

    /// Shuts down the primary.
    pub async fn shut_down(&self) {
        info!("Shutting down the sync module...");
        // Remove the callback.
        self.sync_callback.clear();
        // Wait for the processing of block responses to stop.
        let _lock = self.pending_blocks.lock().await;
        // Abort the tasks.
        self.handles.lock().iter().for_each(|handle| handle.abort());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::{
        BFT,
        PrimaryCallback,
        helpers::{ConsensusReceiver, PrimarySender, init_consensus_channels, init_primary_channels, now},
        ledger_service::{CoreLedgerService, MockLedgerService},
        storage_service::BFTMemoryService,
    };

    use snarkos_account::Account;
    use snarkos_node_network::ConnectionMode;
    use snarkos_node_sync::BlockSync;
    use snarkos_utilities::{NodeDataDir, SimpleStoppable, test_fixture::Fixture};

    use snarkvm::{
        console::{
            account::{Address, PrivateKey},
            network::MainnetV0,
        },
        ledger::{
            narwhal::{BatchCertificate, BatchHeader, Data, Subdag, Transmission, TransmissionID},
            store::{ConsensusStore, StorageMode, helpers::memory::ConsensusMemory},
        },
        prelude::{FromBytes, Ledger, ToBytes, VM, Value},
        utilities::TestRng,
    };

    use indexmap::{IndexMap, IndexSet};
    use rand::RngExt;
    use std::{collections::BTreeMap, net::Ipv4Addr, str::FromStr, sync::OnceLock};

    type CurrentNetwork = MainnetV0;
    type CurrentLedger = Ledger<CurrentNetwork, ConsensusMemory<CurrentNetwork>>;
    type CurrentConsensusStore = ConsensusStore<CurrentNetwork, ConsensusMemory<CurrentNetwork>>;

    impl<N: Network> Sync<N> {
        /// Takes the lock of the pending blocks, and syncs the storage with `new_block`.
        async fn sync_block(&self, new_block: Block<N>, within_gc_range: bool) -> Result<()> {
            let mut pending_blocks = self.pending_blocks.lock().await;
            self.sync_storage_with_block(&mut pending_blocks, new_block, within_gc_range).await
        }
    }

    /// Returns the genesis block of a ledger with four validators, and their private keys.
    ///
    /// Every call returns the same block and keys, whatever `rng` is, and so does every test process
    /// of this binary.
    async fn sample_genesis(rng: &mut TestRng) -> (Block<CurrentNetwork>, [PrivateKey<CurrentNetwork>; 4]) {
        static GENESIS_CACHE: OnceLock<(Block<CurrentNetwork>, [PrivateKey<CurrentNetwork>; 4])> = OnceLock::new();

        if let Some(genesis) = GENESIS_CACHE.get() {
            return genesis.clone();
        }

        let fixture = Fixture::open("sync-genesis", &[]);
        let stored = fixture.load(|mut bytes| {
            let mut private_keys = Vec::with_capacity(4);
            for _ in 0..4 {
                private_keys.push(PrivateKey::read_le(&mut bytes).ok()?);
            }
            Some((Block::read_le(&mut bytes).ok()?, private_keys.try_into().ok()?))
        });
        if let Some(genesis) = stored {
            return GENESIS_CACHE.get_or_init(|| genesis).clone();
        }

        // Initialize the store.
        let store = CurrentConsensusStore::open(StorageMode::new_test(None)).unwrap();
        let account: Account<CurrentNetwork> = Account::new(rng).unwrap();

        // Create a genesis block with a seeded RNG to reproduce the same genesis private keys.
        let seed: u64 = rng.random();
        let vm = VM::from(store).unwrap();
        let genesis_pk = *account.private_key();
        let genesis = spawn_blocking!(vm.genesis_beacon(&genesis_pk, &mut TestRng::from_seed(seed))).unwrap();

        // Extract the private keys from the genesis committee by using the same RNG to sample private keys.
        let genesis_rng = &mut TestRng::from_seed(seed);
        let private_keys = [
            *account.private_key(),
            PrivateKey::new(genesis_rng).unwrap(),
            PrivateKey::new(genesis_rng).unwrap(),
            PrivateKey::new(genesis_rng).unwrap(),
        ];

        let mut bytes = Vec::new();
        private_keys.as_slice().write_le(&mut bytes).unwrap();
        genesis.write_le(&mut bytes).unwrap();
        fixture.store(&bytes);

        GENESIS_CACHE.get_or_init(|| (genesis, private_keys)).clone()
    }

    /// Create four blocks, where only the last one contains enough certificates to advance the ledger.
    ///
    /// Every call returns the same blocks, whatever `rng` is, and so does every test process of this
    /// binary.
    async fn setup_commit_chain(rng: &mut TestRng) -> (Block<CurrentNetwork>, Vec<Block<CurrentNetwork>>) {
        static CHAIN_CACHE: OnceLock<(Block<CurrentNetwork>, Vec<Block<CurrentNetwork>>)> = OnceLock::new();

        // Use cached version if it exists.
        if let Some((genesis, blocks)) = CHAIN_CACHE.get() {
            return (genesis.clone(), blocks.clone());
        }

        let fixture = Fixture::open("sync-commit-chain", &[]);
        let stored = fixture.load(|mut bytes| {
            let genesis = Block::read_le(&mut bytes).ok()?;
            let num_blocks = u32::read_le(&mut bytes).ok()?;
            let blocks = (0..num_blocks).map(|_| Block::read_le(&mut bytes).ok()).collect::<Option<Vec<_>>>()?;
            Some((genesis, blocks))
        });
        if let Some(chain) = stored {
            return CHAIN_CACHE.get_or_init(|| chain).clone();
        }

        // Initialize the round parameters.
        let max_gc_rounds = BatchHeader::<CurrentNetwork>::MAX_GC_ROUNDS as u64;

        // The first round of the first block.
        let first_round: u64 = 1;
        // The total number of blocks we test
        let num_blocks = 3;
        // The last round of the last block.
        let last_round = first_round + num_blocks * 2;
        // The first round that has at least N-f certificates referencing the anchor from the previous round.
        // This is also the last round we use in the test.
        let first_threshold_round = 5;

        let (genesis, private_keys) = sample_genesis(rng).await;

        // Initialize the ledger with the genesis block.
        let genesis_clone = genesis.clone();
        let ledger = spawn_blocking!(CurrentLedger::load(genesis_clone, StorageMode::new_test(None))).unwrap();
        // Initialize the ledger.
        let core_ledger = Arc::new(CoreLedgerService::new(ledger.clone(), SimpleStoppable::new()));

        // Sample 5 rounds of batch certificates starting at the genesis round from a static set of 4 authors.
        let (round_to_certificates_map, committee) = {
            let addresses = [
                Address::try_from(private_keys[0]).unwrap(),
                Address::try_from(private_keys[1]).unwrap(),
                Address::try_from(private_keys[2]).unwrap(),
                Address::try_from(private_keys[3]).unwrap(),
            ];

            let committee = ledger.latest_committee().unwrap();

            // Initialize a mapping from the round number to the set of batch certificates in the round.
            let mut round_to_certificates_map: HashMap<u64, IndexSet<BatchCertificate<CurrentNetwork>>> =
                HashMap::new();
            let mut previous_certificates: IndexSet<BatchCertificate<CurrentNetwork>> = IndexSet::with_capacity(4);

            for round in first_round..=last_round {
                let mut current_certificates = IndexSet::new();
                let previous_certificate_ids: IndexSet<_> = if round == 0 || round == 1 {
                    IndexSet::new()
                } else {
                    previous_certificates.iter().map(|c| c.id()).collect()
                };

                let committee_id = committee.id();

                // Determine if there was a leader in the previous round.
                let is_certificate_round = !round.is_multiple_of(2);
                let prev_leader = if is_certificate_round && let Some(prev_round) = round.checked_sub(1) {
                    Some(committee.get_leader(prev_round).unwrap())
                } else {
                    None
                };

                // Generate all certificates for the round.
                for (i, private_key) in private_keys.iter().enumerate() {
                    let previous_leader_index = addresses
                        .iter()
                        .position(|&addr| prev_leader.is_some_and(|prev_leader| prev_leader == addr.into()));

                    // For the first two blocks non-leaders will not reference the leader certificate.
                    // This means, while there was an anchor in the previous round, it is not committed until later.
                    let previous_certs = if let Some(previous_leader_index) = previous_leader_index
                        && round < first_threshold_round
                        && i != previous_leader_index
                    {
                        // Remove the reference to the previous leader certificate.
                        previous_certificate_ids
                            .iter()
                            .cloned()
                            .enumerate()
                            .filter(|(idx, _)| *idx != previous_leader_index)
                            .map(|(_, id)| id)
                            .collect()
                    } else {
                        previous_certificate_ids.clone()
                    };

                    let batch_header = BatchHeader::new(
                        private_key,
                        round,
                        now(),
                        committee_id,
                        Default::default(),
                        previous_certs,
                        rng,
                    )
                    .unwrap();

                    // Sign the batch header.
                    let mut signatures = IndexSet::with_capacity(4);
                    for (j, private_key_2) in private_keys.iter().enumerate() {
                        if i != j {
                            signatures.insert(private_key_2.sign(&[batch_header.batch_id()], rng).unwrap());
                        }
                    }
                    current_certificates.insert(BatchCertificate::from(batch_header, signatures).unwrap());
                }

                // Update the map of certificates.
                round_to_certificates_map.insert(round, current_certificates.clone());
                previous_certificates = current_certificates;
            }
            (round_to_certificates_map, committee)
        };

        // Initialize the storage.
        let storage = Storage::new(core_ledger.clone(), Arc::new(BFTMemoryService::new()), max_gc_rounds).unwrap();

        // Create a list of all certificates.
        let certificates: Vec<_> =
            round_to_certificates_map.into_values().flat_map(|certificates| certificates.into_iter()).collect();

        // insert all certificates into storage.
        for certificate in certificates.iter() {
            storage.testing_only_insert_certificate_testing_only(certificate.clone());
        }

        // Create the blocks
        let mut previous_leader_cert = None;
        let mut blocks = vec![];

        for block_height in 1..=num_blocks {
            let leader_round = block_height * 2;

            let leader = committee.get_leader(leader_round).unwrap();
            let leader_certificate = storage.get_certificate_for_round_with_author(leader_round, leader).unwrap();

            let mut subdag_map: BTreeMap<u64, IndexSet<BatchCertificate<CurrentNetwork>>> = BTreeMap::new();
            let mut leader_cert_map = IndexSet::new();
            leader_cert_map.insert(leader_certificate.clone());

            let previous_cert_map = storage.get_certificates_for_round(leader_round - 1);

            subdag_map.insert(leader_round, leader_cert_map.clone());
            subdag_map.insert(leader_round - 1, previous_cert_map.clone());

            if leader_round > 2 {
                let previous_commit_cert_map: IndexSet<_> = storage
                    .get_certificates_for_round(leader_round - 2)
                    .into_iter()
                    .filter(|cert| {
                        if let Some(previous_leader_cert) = &previous_leader_cert {
                            cert != previous_leader_cert
                        } else {
                            true
                        }
                    })
                    .collect();
                subdag_map.insert(leader_round - 2, previous_commit_cert_map);
            }

            let subdag = Subdag::from(subdag_map.clone()).unwrap();
            previous_leader_cert = Some(leader_certificate);

            let core_ledger = core_ledger.clone();
            let block = spawn_blocking!({
                let ledger_update = core_ledger.begin_ledger_update()?;
                let block = ledger_update.prepare_advance_to_next_quorum_block(subdag, Default::default())?;
                ledger_update.advance_to_next_block(&block)?;
                Ok(block)
            })
            .unwrap();

            blocks.push(block);
        }

        let mut bytes = Vec::new();
        genesis.write_le(&mut bytes).unwrap();
        (blocks.len() as u32).write_le(&mut bytes).unwrap();
        blocks.write_le(&mut bytes).unwrap();
        fixture.store(&bytes);

        CHAIN_CACHE.get_or_init(|| (genesis, blocks)).clone()
    }

    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_commit_chain_with_bft() {
        let rng = &mut TestRng::default();

        let (genesis, mut blocks) = setup_commit_chain(rng).await;
        let max_gc_rounds = BatchHeader::<CurrentNetwork>::MAX_GC_ROUNDS as u64;

        // ### Test that sync works as expected ###
        let storage_mode = StorageMode::new_test(None);

        // Create a new ledger to test with, but use the existing storage
        // so that the certificates exist.
        let syncing_ledger = {
            let storage_mode = storage_mode.clone();
            Arc::new(CoreLedgerService::new(
                spawn_blocking!(CurrentLedger::load(genesis, storage_mode)).unwrap(),
                SimpleStoppable::new(),
            ))
        };

        let account = Account::new(rng).unwrap();
        let syncing_storage =
            Storage::new(syncing_ledger.clone(), Arc::new(BFTMemoryService::new()), max_gc_rounds).unwrap();
        let gateway = Gateway::new(
            account.clone(),
            syncing_storage.clone(),
            syncing_ledger.clone(),
            None,
            &[],
            false,
            NodeDataDir::new_test(None),
            None,
        )
        .unwrap();

        let block_sync = Arc::new(BlockSync::new(syncing_ledger.clone(), ConnectionMode::Gateway));
        let sync = Sync::new(gateway.clone(), syncing_storage.clone(), syncing_ledger.clone(), block_sync.clone());

        let syncing_bft = BFT::new(
            account.clone(),
            syncing_storage.clone(),
            syncing_ledger.clone(),
            block_sync,
            None,
            &[],
            false,
            NodeDataDir::new_test(None),
            None,
            1,
        )
        .unwrap();

        // The sync module holds its callback weakly, so keep it alive for the test.
        let callback = Arc::new(syncing_bft.clone());
        sync.initialize(Some(Arc::downgrade(&callback) as _)).unwrap();

        // -- Run test -- //

        let last_block = blocks.pop().unwrap();

        // Insert the blocks into the new sync module
        for block in blocks {
            sync.sync_block(block, true).await.unwrap();
            // Availability threshold is not met, so we should not advance yet.
            assert_eq!(syncing_bft.testing_only_latest_committed_round(), 0);
        }

        // Only for the final block, the availability threshold is met,
        // because certificates for the subsequent round are already in storage.
        sync.sync_block(last_block, true).await.unwrap();

        // Ensure the leaders are committed.
        // (blocks are not created as there is no active consensus instance)
        assert_eq!(syncing_bft.testing_only_latest_committed_round(), 4);
    }

    /// Verifies that after syncing blocks, the Sync module updates storage (BFT ledger) accordingly:
    /// every certificate from each block's subDAG is present in storage, and height/round are updated.
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_sync_updates_storage_with_block_certificates() {
        let rng = &mut TestRng::default();

        let (genesis, blocks) = setup_commit_chain(rng).await;
        let max_gc_rounds = BatchHeader::<CurrentNetwork>::MAX_GC_ROUNDS as u64;
        let storage_mode = StorageMode::new_test(None);

        let syncing_ledger = Arc::new(CoreLedgerService::new(
            spawn_blocking!(CurrentLedger::load(genesis, storage_mode)).unwrap(),
            SimpleStoppable::new(),
        ));

        let account = Account::new(rng).unwrap();
        let syncing_storage =
            Storage::new(syncing_ledger.clone(), Arc::new(BFTMemoryService::new()), max_gc_rounds).unwrap();
        let gateway = Gateway::new(
            account.clone(),
            syncing_storage.clone(),
            syncing_ledger.clone(),
            None,
            &[],
            false,
            NodeDataDir::new_test(None),
            None,
        )
        .unwrap();

        let block_sync = Arc::new(BlockSync::new(syncing_ledger.clone(), ConnectionMode::Gateway));
        let sync = Sync::new(gateway.clone(), syncing_storage.clone(), syncing_ledger.clone(), block_sync.clone());

        let syncing_bft = BFT::new(
            account.clone(),
            syncing_storage.clone(),
            syncing_ledger.clone(),
            block_sync,
            None,
            &[],
            false,
            NodeDataDir::new_test(None),
            None,
            1,
        )
        .unwrap();

        let callback = Arc::new(syncing_bft.clone());
        sync.initialize(Some(Arc::downgrade(&callback) as _)).unwrap();

        // Sync all blocks in order.
        for block in &blocks {
            sync.sync_block(block.clone(), true).await.unwrap();
        }

        // The last block stays pending (no successor to satisfy availability threshold).
        // Only committed blocks have their certificates in the ledger.
        let committed_blocks = &blocks[..blocks.len().saturating_sub(1)];

        // Assert Sync updated the underlying ledger accordingly: every certificate from each
        // committed block's subDAG is present in the ledger, and ledger height/round are updated.
        for block in committed_blocks {
            let Authority::Quorum(subdag) = block.authority() else {
                continue;
            };
            for certificates in subdag.values() {
                for cert in certificates {
                    assert!(
                        syncing_ledger.contains_certificate(&cert.id()).unwrap_or(false),
                        "Sync should have committed block {} so certificate is in the ledger",
                        block.height()
                    );
                }
            }
        }

        // Ledger height and round should match the latest committed block (not the tip).
        let last_committed_block = committed_blocks.last().unwrap();
        assert_eq!(
            syncing_ledger.latest_block_height(),
            last_committed_block.height(),
            "Ledger height should match last committed block"
        );
        assert_eq!(
            syncing_ledger.latest_block().round(),
            last_committed_block.round(),
            "Ledger round should match last committed block"
        );
    }

    /// A block carries the signatures of its version-2 certificates unverified. None of its certificates
    /// may reach the storage or the DAG if one of these signatures is invalid.
    #[tokio::test]
    async fn test_sync_rejects_block_with_forged_typed_certificate() {
        use snarkvm::{
            console::account::{MlDsa65SigningKey, ReceiveHash, ValidatorSigningKey},
            ledger::committee::{Committee, MIN_VALIDATOR_STAKE},
        };

        /// Records the certificates that the DAG receives.
        #[derive(Default)]
        struct RecordingCallback(Mutex<Vec<Field<CurrentNetwork>>>);

        #[async_trait::async_trait]
        impl SyncCallback<CurrentNetwork> for RecordingCallback {
            fn add_certificate_from_sync(&self, certificate: BatchCertificate<CurrentNetwork>) {
                self.0.lock().push(certificate.id());
            }

            fn commit_certificate_from_sync(&self, _: &BatchCertificate<CurrentNetwork>) {}
        }

        let rng = &mut TestRng::default();
        let mut keys = vec![ValidatorSigningKey::MlDsa65(
            Box::new(MlDsa65SigningKey::from_seed(&[7; 32])),
            ReceiveHash::from_digest([53; 64]),
        )];
        keys.extend((0..3).map(|_| ValidatorSigningKey::Legacy(PrivateKey::new(rng).unwrap())));
        let members = keys.iter().map(|key| (key.identity().unwrap(), (MIN_VALIDATOR_STAKE, true, 0))).collect();
        let committee = Committee::<CurrentNetwork>::new_typed(1, members).unwrap();

        let ledger = Arc::new(MockLedgerService::new_at_height(committee.clone(), 1));
        let genesis = ledger.get_block_hash(0).unwrap();
        let storage = Storage::new(ledger.clone(), Arc::new(BFTMemoryService::new()), 10).unwrap();
        let account = Account::new(rng).unwrap();
        let data_dir = NodeDataDir::new_test(None);
        let gateway = Gateway::new(account, storage.clone(), ledger.clone(), None, &[], false, data_dir, None).unwrap();
        let block_sync = Arc::new(BlockSync::new(ledger.clone(), ConnectionMode::Gateway));
        let sync = Sync::new(gateway, storage.clone(), ledger, block_sync);
        let callback = Arc::new(RecordingCallback::default());
        sync.sync_callback.set(Arc::downgrade(&callback) as _).unwrap();

        // The author with the short identity, and a legacy author that it endorses.
        let mut certify = |author: usize| {
            let header = BatchHeader::new_with_signer(
                &keys[author],
                genesis,
                1,
                now(),
                committee.id(),
                Default::default(),
                Default::default(),
                rng,
            )
            .unwrap();
            let endorsements: Vec<_> = (0..keys.len())
                .filter(|signer| *signer != author)
                .map(|signer| header.sign_endorsement(&keys[signer], genesis, rng).unwrap())
                .collect();
            BatchCertificate::from_with_signatures(header, genesis, endorsements).unwrap()
        };
        let certificates = [certify(0), certify(1)];
        assert!(certificates.iter().all(|certificate| certificate.genesis_hash().is_some()));

        // This read leaves the signatures unverified, as the read of a block does.
        let read_certificate = |bytes: &[u8]| BatchCertificate::<CurrentNetwork>::read_le_unchecked(bytes);
        let (template, _) = sample_genesis(rng).await;
        let block_with = |certificates: Vec<BatchCertificate<CurrentNetwork>>| {
            Block::from_unchecked(
                template.hash(),
                template.previous_hash(),
                *template.header(),
                Authority::Quorum(Subdag::from_unchecked(BTreeMap::from([(1, certificates.into_iter().collect())]))),
                template.ratifications().clone(),
                template.solutions().clone(),
                vec![],
                template.transactions().clone(),
                vec![],
            )
            .unwrap()
        };

        // Corrupt the ML-DSA-65 signature of each certificate in turn: the author's, then an endorser's.
        for (index, certificate) in certificates.iter().enumerate() {
            let mut bytes = certificate.to_bytes_le().unwrap();
            let signature = match index {
                0 => certificate.batch_header().validator_signature().to_bytes_le().unwrap(),
                _ => {
                    let mut signatures = certificate.validator_signatures();
                    signatures.find(|signature| signature.as_legacy().is_none()).unwrap().to_bytes_le().unwrap()
                }
            };
            let start = bytes.windows(signature.len()).position(|window| window == signature).unwrap();
            // The middle of the encoding is inside the lattice response of the signature.
            bytes[start + signature.len() / 2] ^= 1;
            let forged = read_certificate(&bytes).expect("this read does not verify the signatures");
            assert_eq!(forged.id(), certificate.id());

            // The other certificate of the block is genuine.
            let block = block_with(vec![certificates[1 - index].clone(), forged]);
            let error = sync.add_block_subdag_to_bft(&block).unwrap_err();
            assert!(format!("{error:#}").contains("Invalid certificate"), "{error:#}");
            assert!(certificates.iter().all(|certificate| !storage.contains_certificate(certificate.id())));
            assert!(callback.0.lock().is_empty());
        }

        // The genuine certificates pass after the same round trip.
        let read =
            certificates.iter().map(|certificate| read_certificate(&certificate.to_bytes_le().unwrap()).unwrap());
        sync.add_block_subdag_to_bft(&block_with(read.collect())).unwrap();
        assert!(certificates.iter().all(|certificate| storage.contains_certificate(certificate.id())));
        assert_eq!(callback.0.lock().len(), certificates.len());
    }

    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_commit_chain_with_swich_to_bft() {
        let rng = &mut TestRng::default();
        let (genesis, mut blocks) = setup_commit_chain(rng).await;
        let max_gc_rounds = BatchHeader::<CurrentNetwork>::MAX_GC_ROUNDS as u64;
        let storage_mode = StorageMode::new_test(None);

        // Create a new ledger to test with, but use the existing storage
        // so that the certificates exist.
        let syncing_ledger = {
            let storage_mode = storage_mode.clone();
            Arc::new(CoreLedgerService::new(
                spawn_blocking!(CurrentLedger::load(genesis, storage_mode)).unwrap(),
                SimpleStoppable::new(),
            ))
        };

        let account = Account::new(rng).unwrap();
        let syncing_storage =
            Storage::new(syncing_ledger.clone(), Arc::new(BFTMemoryService::new()), max_gc_rounds).unwrap();
        let gateway = Gateway::new(
            account.clone(),
            syncing_storage.clone(),
            syncing_ledger.clone(),
            None,
            &[],
            false,
            NodeDataDir::new_test(None),
            None,
        )
        .unwrap();

        let block_sync = Arc::new(BlockSync::new(syncing_ledger.clone(), ConnectionMode::Gateway));
        let sync = Sync::new(gateway.clone(), syncing_storage.clone(), syncing_ledger.clone(), block_sync.clone());

        let syncing_bft = BFT::new(
            account.clone(),
            syncing_storage.clone(),
            syncing_ledger.clone(),
            block_sync,
            None,
            &[],
            false,
            NodeDataDir::new_test(None),
            None,
            1,
        )
        .unwrap();

        let callback = Arc::new(syncing_bft.clone());
        sync.initialize(Some(Arc::downgrade(&callback) as _)).unwrap();

        // -- Run test -- //
        let last_block = blocks.pop().unwrap();

        // Insert all but the last block into the sync module
        // These are added without BFT.
        for block in blocks {
            sync.sync_block(block, false).await.unwrap();

            // Availability threshold is not met, so we should not advance yet.
            assert_eq!(syncing_ledger.latest_block_height(), 0);
        }

        // -- Switch to BFT --
        sync.sync_storage_with_ledger_at_bootup(&mut *sync.pending_blocks.try_lock().unwrap()).unwrap();

        // Ensure blocks did not commit yet.
        assert_eq!(syncing_ledger.latest_block_height(), 0);
        assert_eq!(syncing_bft.testing_only_latest_committed_round(), 0);

        // Only for the final block, the availability threshold is met,
        // because certificates for the subsequent round are already in storage.
        sync.sync_block(last_block, true).await.unwrap();

        // Ensure blocks 1 and 2 were added to the ledger.
        // Unlike with normal sync, the ledger is advanced by Sync when pending blocks are committed.
        assert_eq!(syncing_bft.testing_only_latest_committed_round(), 4);
    }

    /// Tests that a node can correctly revert from DAG sync back to fast sync.
    ///
    /// This mirrors `test_commit_chain_with_swich_to_bft` in the opposite direction:
    /// the first blocks are processed in DAG-sync mode (within GC range), then the
    /// final block is processed in fast-sync mode (outside GC range, no DAG updates).
    ///
    /// The ledger should still advance correctly because `pending_blocks` and the
    /// availability-threshold check are shared between both modes.
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_commit_chain_with_switch_to_fast_sync() {
        let rng = &mut TestRng::default();
        let (genesis, mut blocks) = setup_commit_chain(rng).await;
        let max_gc_rounds = BatchHeader::<CurrentNetwork>::MAX_GC_ROUNDS as u64;
        let storage_mode = StorageMode::new_test(None);

        let syncing_ledger = {
            let storage_mode = storage_mode.clone();
            Arc::new(CoreLedgerService::new(
                spawn_blocking!(CurrentLedger::load(genesis, storage_mode)).unwrap(),
                SimpleStoppable::new(),
            ))
        };

        let account = Account::new(rng).unwrap();
        let syncing_storage =
            Storage::new(syncing_ledger.clone(), Arc::new(BFTMemoryService::new()), max_gc_rounds).unwrap();
        let gateway = Gateway::new(
            account.clone(),
            syncing_storage.clone(),
            syncing_ledger.clone(),
            None,
            &[],
            false,
            NodeDataDir::new_test(None),
            None,
        )
        .unwrap();

        let block_sync = Arc::new(BlockSync::new(syncing_ledger.clone(), ConnectionMode::Gateway));
        let sync = Sync::new(gateway.clone(), syncing_storage.clone(), syncing_ledger.clone(), block_sync.clone());

        let syncing_bft = BFT::new(
            account.clone(),
            syncing_storage.clone(),
            syncing_ledger.clone(),
            block_sync,
            None,
            &[],
            false,
            NodeDataDir::new_test(None),
            None,
            1,
        )
        .unwrap();

        let callback = Arc::new(syncing_bft.clone());
        sync.initialize(Some(Arc::downgrade(&callback) as _)).unwrap();

        // -- Run test -- //
        let last_block = blocks.pop().unwrap();

        // Insert all but the last block in DAG-sync mode (within GC range).
        // Certificates are inserted into the BFT DAG but the availability threshold
        // is not yet met, so the ledger should not advance.
        for block in blocks {
            sync.sync_block(block, true).await.unwrap();
            assert_eq!(syncing_ledger.latest_block_height(), 0);
        }

        // -- Switch back to fast sync (simulate the network tip dropping below the GC boundary) --

        // The final block is processed in fast-sync mode: no DAG updates.
        // The pending_blocks chain now has enough successors to confirm the availability
        // threshold for block 2, so the ledger advances to height 2.
        // Block 3 (the fast-sync one) remains pending — it needs a further successor
        // with enough votes to be confirmed.
        sync.sync_block(last_block, false).await.unwrap();

        // Blocks 1 and 2 should have been committed to the ledger.
        assert_eq!(syncing_ledger.latest_block_height(), 2);
        assert!(syncing_ledger.contains_block_height(1));
        assert!(syncing_ledger.contains_block_height(2));

        // The BFT committed round is 0: the last block was processed in fast-sync mode so
        // its certificates were never passed to the BFT DAG, meaning the BFT itself did not
        // advance its committed round beyond the initial state.
        assert_eq!(syncing_bft.testing_only_latest_committed_round(), 0);
    }

    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_commit_chain_without_bft() {
        let rng = &mut TestRng::default();
        let (genesis, mut blocks) = setup_commit_chain(rng).await;
        let max_gc_rounds = BatchHeader::<CurrentNetwork>::MAX_GC_ROUNDS as u64;
        let storage_mode = StorageMode::new_test(None);

        // Create a new ledger to test with, but use the existing storage
        // so that the certificates exist.
        let syncing_ledger = {
            let storage_mode = storage_mode.clone();
            Arc::new(CoreLedgerService::new(
                spawn_blocking!(CurrentLedger::load(genesis, storage_mode)).unwrap(),
                SimpleStoppable::new(),
            ))
        };

        let account = Account::new(rng).unwrap();
        let syncing_storage =
            Storage::new(syncing_ledger.clone(), Arc::new(BFTMemoryService::new()), max_gc_rounds).unwrap();
        let gateway = Gateway::new(
            account.clone(),
            syncing_storage.clone(),
            syncing_ledger.clone(),
            None,
            &[],
            false,
            NodeDataDir::new_test(None),
            None,
        )
        .unwrap();

        let block_sync = Arc::new(BlockSync::new(syncing_ledger.clone(), ConnectionMode::Gateway));
        let sync = Sync::new(gateway.clone(), syncing_storage.clone(), syncing_ledger.clone(), block_sync.clone());

        let syncing_bft = BFT::new(
            account.clone(),
            syncing_storage.clone(),
            syncing_ledger.clone(),
            block_sync,
            None,
            &[],
            false,
            NodeDataDir::new_test(None),
            None,
            1,
        )
        .unwrap();

        let callback = Arc::new(syncing_bft.clone());
        sync.initialize(Some(Arc::downgrade(&callback) as _)).unwrap();

        // -- Run test -- //
        let last_block = blocks.pop().unwrap();

        // Insert all but the last block into the sync module
        for block in blocks {
            sync.sync_block(block, false).await.unwrap();

            // Availability threshold is not met, so we should not advance yet.
            assert_eq!(syncing_ledger.latest_block_height(), 0);
        }

        // Only for the final block, the availability threshold is met,
        // because certificates for the subsequent round are already in storage.
        sync.sync_block(last_block, false).await.unwrap();
        assert_eq!(syncing_ledger.latest_block_height(), 2);

        // Ensure blocks 1 and 2 were added to the ledger.
        assert!(syncing_ledger.contains_block_height(1));
        assert!(syncing_ledger.contains_block_height(2));
    }

    /// Another update advances the ledger by the first pending block while the sync waits to begin
    /// its own update. The sync must still commit the pending blocks after that one.
    ///
    /// The order of the two updates comes from a sleep after the sync takes the lock of the pending
    /// blocks. If the sync does not reach the wait for the update in time, the test passes without
    /// the race.
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_commit_chain_after_another_update_advances_the_ledger() {
        let rng = &mut TestRng::default();
        let (genesis, mut blocks) = setup_commit_chain(rng).await;
        let max_gc_rounds = BatchHeader::<CurrentNetwork>::MAX_GC_ROUNDS as u64;

        let syncing_ledger = Arc::new(CoreLedgerService::new(
            spawn_blocking!(CurrentLedger::load(genesis, StorageMode::new_test(None))).unwrap(),
            SimpleStoppable::new(),
        ));
        let account = Account::new(rng).unwrap();
        let syncing_storage =
            Storage::new(syncing_ledger.clone(), Arc::new(BFTMemoryService::new()), max_gc_rounds).unwrap();
        let gateway = Gateway::new(
            account.clone(),
            syncing_storage.clone(),
            syncing_ledger.clone(),
            None,
            &[],
            false,
            NodeDataDir::new_test(None),
            None,
        )
        .unwrap();
        let block_sync = Arc::new(BlockSync::new(syncing_ledger.clone(), ConnectionMode::Gateway));
        let sync = Sync::new(gateway, syncing_storage.clone(), syncing_ledger.clone(), block_sync.clone());
        let syncing_bft = BFT::new(
            account,
            syncing_storage,
            syncing_ledger.clone(),
            block_sync,
            None,
            &[],
            false,
            NodeDataDir::new_test(None),
            None,
            1,
        )
        .unwrap();
        let callback = Arc::new(syncing_bft);
        sync.initialize(Some(Arc::downgrade(&callback) as _)).unwrap();

        // Blocks 1 and 2 are pending. Block 3 lets the sync commit both.
        let last_block = blocks.pop().unwrap();
        let first_block = blocks[0].clone();
        for block in blocks {
            sync.sync_block(block, false).await.unwrap();
        }
        assert_eq!(syncing_ledger.latest_block_height(), 0);

        // Another update holds the update lock, and adds block 1 once the sync waits for it.
        let (held_sender, held_receiver) = std::sync::mpsc::channel();
        let (advance_sender, advance_receiver) = std::sync::mpsc::channel::<()>();
        let ledger = syncing_ledger.clone();
        let other_update = std::thread::spawn(move || {
            let update = ledger.begin_ledger_update().expect("no other update runs");
            held_sender.send(()).expect("the test waits for this");
            advance_receiver.recv().expect("the test sends this");
            update.advance_to_next_block(&first_block).expect("block 1 is the next block");
        });
        held_receiver.recv().unwrap();

        let sync_ = sync.clone();
        let syncing = tokio::spawn(async move { sync_.sync_block(last_block, false).await });
        while sync.pending_blocks.try_lock().is_ok() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        advance_sender.send(()).unwrap();
        other_update.join().unwrap();
        syncing.await.unwrap().unwrap();

        assert_eq!(syncing_ledger.latest_block_height(), 2);
    }

    /// Tests that the ledger builds no block from a subdag that also holds the certificates of the latest block.
    ///
    /// The BFT orders such a subdag when sync adds a block between the ordering and the ledger update.
    #[tokio::test]
    async fn test_prepare_block_rejects_committed_certificates() {
        let rng = &mut TestRng::default();
        let (genesis, blocks) = setup_commit_chain(rng).await;
        let ledger = Arc::new(CoreLedgerService::new(
            spawn_blocking!(CurrentLedger::load(genesis, StorageMode::new_test(None))).unwrap(),
            SimpleStoppable::new(),
        ));

        let Authority::Quorum(committed_subdag) = blocks[1].authority().clone() else {
            panic!("Expected a quorum block")
        };
        let Authority::Quorum(next_subdag) = blocks[2].authority().clone() else { panic!("Expected a quorum block") };

        // Order the subdag of the third block as if the second block were not in the ledger.
        let mut stale_subdag_map: BTreeMap<u64, IndexSet<BatchCertificate<CurrentNetwork>>> = BTreeMap::new();
        for (round, certificates) in committed_subdag.iter().chain(next_subdag.iter()) {
            stale_subdag_map.entry(*round).or_default().extend(certificates.iter().cloned());
        }
        let stale_subdag = Subdag::from(stale_subdag_map).unwrap();
        assert_eq!(stale_subdag.anchor_round(), next_subdag.anchor_round());

        let (committed_result, stale_result, block) = spawn_blocking!({
            let ledger_update = ledger.begin_ledger_update()?;
            // Advance the ledger to the second block.
            for block in &blocks[..2] {
                ledger_update.advance_to_next_block(block)?;
            }
            let committed_result =
                ledger_update.prepare_advance_to_next_quorum_block(committed_subdag, Default::default());
            let stale_result = ledger_update
                .prepare_advance_to_next_quorum_block(stale_subdag, Default::default())
                .map(|block| block.hash());
            // The subdag without the committed certificates becomes the third block.
            let block = ledger_update.prepare_advance_to_next_quorum_block(next_subdag, Default::default())?;
            Ok((committed_result, stale_result, block))
        })
        .unwrap();

        // The subdag of the latest block keeps its own error, which tells the BFT that the ledger already advanced.
        assert!(matches!(committed_result, Err(CheckBlockError::InvalidRound { .. })));
        let error = stale_result.expect_err("A subdag with committed certificates must not become a block").to_string();
        assert!(error.contains("is already in the ledger"), "Unexpected error: {error}");
        assert_eq!(block.height(), 3);
    }

    /// A subdag and its transmissions, as the BFT sends them to consensus, with the callback for the answer.
    type ConsensusSubdag = (
        Subdag<CurrentNetwork>,
        IndexMap<TransmissionID<CurrentNetwork>, Transmission<CurrentNetwork>>,
        oneshot::Sender<Result<bool>>,
    );

    /// A validator that runs a BFT without peers, and without the consensus that processes its subdags.
    struct TestValidator {
        /// The ledger that `ledger_service` wraps.
        ledger: CurrentLedger,
        ledger_service: Arc<dyn LedgerService<CurrentNetwork>>,
        storage: Storage<CurrentNetwork>,
        sync: Sync<CurrentNetwork>,
        bft: BFT<CurrentNetwork>,
        /// The sender that consensus uses to return transmissions to the workers of `bft`.
        primary_sender: PrimarySender<CurrentNetwork>,
        /// The receiver of the subdags that `bft` sends to consensus.
        consensus_receiver: ConsensusReceiver<CurrentNetwork>,
        /// The callback of `sync`, which `sync` holds weakly.
        _sync_callback: Arc<BFT<CurrentNetwork>>,
        /// The directory of the proposal cache of `bft`.
        _node_data_dir: tempfile::TempDir,
    }

    impl TestValidator {
        /// Returns a validator whose ledger holds only the genesis block.
        async fn new(genesis: Block<CurrentNetwork>, rng: &mut TestRng) -> Self {
            let max_gc_rounds = BatchHeader::<CurrentNetwork>::MAX_GC_ROUNDS as u64;
            let ledger = spawn_blocking!(CurrentLedger::load(genesis, StorageMode::new_test(None))).unwrap();
            let ledger_service: Arc<dyn LedgerService<CurrentNetwork>> =
                Arc::new(CoreLedgerService::new(ledger.clone(), SimpleStoppable::new()));

            let account = Account::new(rng).unwrap();
            let storage =
                Storage::new(ledger_service.clone(), Arc::new(BFTMemoryService::new()), max_gc_rounds).unwrap();
            let gateway = Gateway::new(
                account.clone(),
                storage.clone(),
                ledger_service.clone(),
                None,
                &[],
                false,
                NodeDataDir::new_test(None),
                None,
            )
            .unwrap();

            let block_sync = Arc::new(BlockSync::new(ledger_service.clone(), ConnectionMode::Gateway));
            let sync = Sync::new(gateway.clone(), storage.clone(), ledger_service.clone(), block_sync.clone());

            // The gateway of the BFT listens on a port that the system assigns.
            let node_data_dir = tempfile::tempdir().unwrap();
            let mut bft = BFT::new(
                account,
                storage.clone(),
                ledger_service.clone(),
                block_sync,
                Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
                &[],
                false,
                NodeDataDir::new(node_data_dir.path().to_path_buf()),
                None,
                1,
            )
            .unwrap();
            let (primary_sender, primary_receiver) = init_primary_channels();
            let (consensus_sender, consensus_receiver) = init_consensus_channels();
            bft.run(None, Some(consensus_sender), primary_sender.clone(), primary_receiver).await.unwrap();

            let sync_callback = Arc::new(bft.clone());
            sync.initialize(Some(Arc::downgrade(&sync_callback) as _)).unwrap();

            Self {
                ledger,
                ledger_service,
                storage,
                sync,
                bft,
                primary_sender,
                consensus_receiver,
                _sync_callback: sync_callback,
                _node_data_dir: node_data_dir,
            }
        }

        /// Inserts the certificates into the storage, round by round.
        fn insert_certificates(
            &self,
            rounds: &[Vec<BatchCertificate<CurrentNetwork>>],
            transmissions: &HashMap<TransmissionID<CurrentNetwork>, Transmission<CurrentNetwork>>,
        ) {
            for certificate in rounds.iter().flatten() {
                let transmissions =
                    certificate.transmission_ids().iter().map(|id| (*id, transmissions[id].clone())).collect();
                self.storage.insert_certificate(certificate.clone(), transmissions, Default::default()).unwrap();
            }
        }

        /// Waits for the subdag that the BFT sends to consensus while it processes `add_certificate`.
        ///
        /// The BFT orders the subdag before it sends it. `add_certificate` does not complete before
        /// [`Self::process_bft_subdag`] gets the subdag.
        async fn next_consensus_subdag(
            &mut self,
            add_certificate: &mut (impl Future<Output = Result<()>> + Unpin),
        ) -> ConsensusSubdag {
            tokio::select! {
                result = add_certificate => panic!("The BFT sent no subdag to consensus: {result:?}"),
                message = self.consensus_receiver.rx_consensus_subdag.recv() => message.unwrap(),
            }
        }

        /// Adds the certificate to the BFT, and panics if the BFT sends a subdag to consensus meanwhile.
        ///
        /// A BFT that sends a subdag waits for the answer, so `add_new_certificate` alone does not return then.
        async fn add_certificate_without_commit(&mut self, certificate: BatchCertificate<CurrentNetwork>) {
            let round = certificate.round();
            tokio::select! {
                result = self.bft.add_new_certificate(certificate) => result.unwrap(),
                message = self.consensus_receiver.rx_consensus_subdag.recv() => {
                    let (subdag, ..) = message.unwrap();
                    panic!("A certificate of round {round} made the BFT commit round {}", subdag.anchor_round());
                }
            }
        }

        /// Adds the certificate to the BFT, and passes every subdag that the BFT sends to consensus meanwhile to
        /// [`Self::process_bft_subdag`].
        async fn add_certificate_with_consensus(&mut self, certificate: BatchCertificate<CurrentNetwork>) {
            let bft = self.bft.clone();
            let add_certificate = bft.add_new_certificate(certificate);
            tokio::pin!(add_certificate);
            loop {
                tokio::select! {
                    result = &mut add_certificate => break result.unwrap(),
                    message = self.consensus_receiver.rx_consensus_subdag.recv() => {
                        assert_eq!(self.process_bft_subdag(message.unwrap()).await.0, Ok(true));
                    }
                }
            }
        }

        /// Tries to advance the ledger with a subdag from the BFT, and answers the BFT, as
        /// `Consensus::process_bft_subdag` does.
        ///
        /// Returns the answer, and the answer of the workers for each transmission that they get back. The
        /// message of an error is in place of the error.
        async fn process_bft_subdag(
            &self,
            (subdag, transmissions, callback): ConsensusSubdag,
        ) -> (Result<bool, String>, Vec<Result<bool, String>>) {
            let ledger_service = self.ledger_service.clone();
            let transmissions_ = transmissions.clone();
            let result: Result<bool> = spawn_blocking!({
                let ledger_update = ledger_service.begin_ledger_update()?;
                let mut block = ledger_update.prepare_advance_to_next_quorum_block(subdag, transmissions_);
                if let Ok(prepared_block) = block {
                    block = ledger_update.check_next_block(prepared_block);
                }
                let block = match block {
                    Ok(block) => block,
                    Err(
                        CheckBlockError::BlockAlreadyExists { .. }
                        | CheckBlockError::InvalidHeight { .. }
                        | CheckBlockError::InvalidRound { .. },
                    ) => return Ok(false),
                    Err(error) => return Err(error.into_anyhow()),
                };
                ledger_update.advance_to_next_block(&block)?;
                Ok(true)
            });

            // Consensus returns the transmissions of a subdag that did not become a block to the workers. It logs
            // the outcome and does not act on it.
            let mut worker_answers = Vec::new();
            if !matches!(result, Ok(true)) {
                worker_answers.reserve(transmissions.len());
                for (transmission_id, transmission) in transmissions {
                    let (TransmissionID::Transaction(transaction_id, _), Transmission::Transaction(transaction)) =
                        (transmission_id, transmission)
                    else {
                        panic!("Expected a transaction")
                    };
                    let worker_answer =
                        self.primary_sender.send_unconfirmed_transaction(transaction_id, transaction).await;
                    worker_answers.push(worker_answer.map_err(|error| format!("{error:#}")));
                }
            }

            let answer = result.as_ref().map(|is_advanced| *is_advanced).map_err(|error| format!("{error:#}"));
            callback.send(result).unwrap();
            (answer, worker_answers)
        }
    }

    /// Returns a transfer of public credits from the given account, with its ID and as a transmission.
    async fn sample_transfer(
        ledger: &CurrentLedger,
        private_key: PrivateKey<CurrentNetwork>,
        rng: &mut TestRng,
    ) -> (<CurrentNetwork as Network>::TransactionID, TransmissionID<CurrentNetwork>, Transmission<CurrentNetwork>)
    {
        let ledger = ledger.clone();
        let mut rng = TestRng::from_seed(rng.random());
        let transaction = spawn_blocking!({
            let recipient = Address::try_from(private_key)?;
            let inputs = [Value::from_str(&recipient.to_string())?, Value::from_str("1u64")?];
            let transaction = ledger.vm().execute(
                &private_key,
                ("credits.aleo", "transfer_public"),
                inputs.into_iter(),
                None,
                0,
                None,
                &mut rng,
            )?;
            Ok(transaction)
        })
        .unwrap();

        let transaction_id = transaction.id();
        let transaction = Data::Object(transaction);
        let checksum = transaction.to_checksum::<CurrentNetwork>().unwrap();
        (transaction_id, TransmissionID::Transaction(transaction_id, checksum), Transmission::Transaction(transaction))
    }

    /// Samples the certificates of rounds 1 to `num_rounds`, one of each validator in each round. A certificate
    /// references every certificate of the previous round.
    ///
    /// `transmission_ids` gives the transmissions of a certificate, by its round and the index of its author.
    fn sample_connected_certificates(
        private_keys: &[PrivateKey<CurrentNetwork>],
        committee_id: Field<CurrentNetwork>,
        num_rounds: u64,
        transmission_ids: &HashMap<(u64, usize), TransmissionID<CurrentNetwork>>,
        rng: &mut TestRng,
    ) -> Vec<Vec<BatchCertificate<CurrentNetwork>>> {
        let mut rounds: Vec<Vec<BatchCertificate<CurrentNetwork>>> = Vec::with_capacity(num_rounds as usize);
        for round in 1..=num_rounds {
            let previous_certificate_ids: IndexSet<_> =
                rounds.last().into_iter().flatten().map(|certificate| certificate.id()).collect();

            let mut certificates = Vec::with_capacity(private_keys.len());
            for (i, private_key) in private_keys.iter().enumerate() {
                let batch_header = BatchHeader::new(
                    private_key,
                    round,
                    now(),
                    committee_id,
                    transmission_ids.get(&(round, i)).into_iter().copied().collect(),
                    previous_certificate_ids.clone(),
                    rng,
                )
                .unwrap();

                let mut signatures = IndexSet::with_capacity(private_keys.len() - 1);
                for (j, signer) in private_keys.iter().enumerate() {
                    if i != j {
                        signatures.insert(signer.sign(&[batch_header.batch_id()], rng).unwrap());
                    }
                }
                certificates.push(BatchCertificate::from(batch_header, signatures).unwrap());
            }
            rounds.push(certificates);
        }
        rounds
    }

    /// Returns the subdag of a quorum block.
    fn block_subdag(block: &Block<CurrentNetwork>) -> &Subdag<CurrentNetwork> {
        let Authority::Quorum(subdag) = block.authority() else { panic!("Expected a quorum block") };
        subdag
    }

    /// Tests that the BFT builds the expected block after the ledger rejects a subdag that block sync made stale.
    ///
    /// The BFT orders the subdag of the round 4 leader while the ledger lacks the block of the round 2 leader.
    /// Block sync adds that block before the subdag reaches the ledger update. The BFT orders the subdag again
    /// when the next certificate of round 5 arrives.
    #[tokio::test]
    async fn test_bft_builds_block_after_sync_makes_subdag_stale() {
        let rng = &mut TestRng::default();
        let (genesis, private_keys) = sample_genesis(rng).await;

        let mut reference = TestValidator::new(genesis.clone(), rng).await;
        let mut validator = TestValidator::new(genesis, rng).await;

        // Sample one transaction for the block of each leader.
        let (first_transaction_id, first_id, first_transmission) =
            sample_transfer(&reference.ledger, private_keys[0], rng).await;
        let (second_transaction_id, second_id, second_transmission) =
            sample_transfer(&reference.ledger, private_keys[1], rng).await;
        let transmissions = HashMap::from([(first_id, first_transmission), (second_id, second_transmission)]);

        let committee = reference.ledger.latest_committee().unwrap();
        let rounds = sample_connected_certificates(
            &private_keys,
            committee.id(),
            5,
            &HashMap::from([((1, 0), first_id), ((3, 0), second_id)]),
            rng,
        );
        let [round_5_first, round_5_second, round_5_third, round_5_fourth] = rounds[4].clone().try_into().unwrap();

        // Build the reference blocks with a BFT that commits each leader in turn.
        reference.insert_certificates(&rounds, &transmissions);
        for certificate in rounds.iter().flatten() {
            reference.add_certificate_with_consensus(certificate.clone()).await;
        }
        assert_eq!(reference.ledger_service.latest_block_height(), 2);
        let first_block = reference.ledger_service.get_block(1).unwrap();
        let second_block = reference.ledger_service.get_block(2).unwrap();
        let first_subdag = block_subdag(&first_block);
        let second_subdag = block_subdag(&second_block);
        assert_eq!(first_subdag.anchor_round(), 2);
        assert_eq!(second_subdag.anchor_round(), 4);
        assert_eq!(first_block.transaction_ids().copied().collect::<Vec<_>>(), [first_transaction_id]);
        assert_eq!(second_block.transaction_ids().copied().collect::<Vec<_>>(), [second_transaction_id]);

        // Keep the round 2 leader certificate out of the DAG, so that the BFT does not commit round 2.
        let round_2_leader = committee.get_leader(2).unwrap();
        validator.insert_certificates(&rounds, &transmissions);
        for certificate in rounds[..4].iter().flatten().chain([&round_5_first]) {
            if certificate.round() != 2 || certificate.author() != round_2_leader {
                validator.add_certificate_without_commit(certificate.clone()).await;
            }
        }

        // The second certificate of round 5 makes the BFT commit round 4. Hold the subdag that the BFT ordered.
        let bft = validator.bft.clone();
        let stale_commit = bft.add_new_certificate(round_5_second);
        tokio::pin!(stale_commit);
        let (stale_subdag, stale_transmissions, stale_callback) =
            validator.next_consensus_subdag(&mut stale_commit).await;
        assert_eq!(validator.ledger_service.latest_block_height(), 0);
        assert_eq!(stale_subdag.anchor_round(), 4);
        // The subdag holds the certificates and the transmissions of both reference blocks.
        let stale_certificate_ids: HashSet<_> = stale_subdag.certificate_ids().collect();
        let reference_certificate_ids: HashSet<_> =
            first_subdag.certificate_ids().chain(second_subdag.certificate_ids()).collect();
        assert_eq!(stale_certificate_ids, reference_certificate_ids);
        assert_eq!(stale_transmissions.keys().copied().collect::<HashSet<_>>(), HashSet::from([first_id, second_id]));

        // Block sync adds the first reference block. The second one is the successor that it needs to do so.
        validator.sync.sync_block(first_block.clone(), true).await.unwrap();
        validator.sync.sync_block(second_block.clone(), true).await.unwrap();
        assert_eq!(validator.ledger_service.latest_block_height(), 1);
        assert_eq!(validator.bft.testing_only_latest_committed_round(), 2);

        // snarkVM alone accepts a block that commits the certificates of the first block again.
        let ledger = validator.ledger.clone();
        let (subdag, transmissions_) = (stale_subdag.clone(), stale_transmissions.clone());
        let duplicate_block = spawn_blocking!({
            let rng = &mut TestRng::default();
            let block = ledger.prepare_advance_to_next_quorum_block(subdag, transmissions_, rng)?;
            ledger.check_next_block(&block, rng)?;
            Ok(block)
        })
        .unwrap();
        assert_eq!(duplicate_block.height(), 2);
        let duplicate_certificate_ids: HashSet<_> = block_subdag(&duplicate_block).certificate_ids().collect();
        assert!(first_subdag.certificate_ids().all(|id| duplicate_certificate_ids.contains(&id)));

        // The ledger update rejects the stale subdag, and the BFT commits none of its certificates.
        let (answer, worker_answers) =
            validator.process_bft_subdag((stale_subdag, stale_transmissions, stale_callback)).await;
        stale_commit.await.unwrap();
        let error = answer.expect_err("A subdag with committed certificates must not become a block");
        assert!(error.contains("is already in the ledger"), "Unexpected error: {error}");
        assert_eq!(validator.ledger_service.latest_block_height(), 1);
        assert_eq!(validator.bft.testing_only_latest_committed_round(), 2);
        // The workers queue neither transaction: the ledger holds the first one, and the storage holds the second
        // one for a certificate that is not committed.
        assert_eq!(worker_answers, [Ok(false), Ok(false)]);
        assert_eq!(validator.bft.num_unconfirmed_transmissions(), 0);
        assert!(validator.ledger_service.contains_transmission(&first_id).unwrap());
        assert!(!validator.ledger_service.contains_transmission(&second_id).unwrap());
        assert!(validator.storage.get_transmission(second_id).is_some());

        // The third certificate of round 5 makes the BFT commit round 4 again.
        let retried_commit = bft.add_new_certificate(round_5_third);
        tokio::pin!(retried_commit);
        let (retried_subdag, retried_transmissions, retried_callback) =
            validator.next_consensus_subdag(&mut retried_commit).await;
        assert_eq!(&retried_subdag, second_subdag);
        assert_eq!(retried_transmissions.keys().copied().collect::<Vec<_>>(), [second_id]);

        let (answer, _) = validator.process_bft_subdag((retried_subdag, retried_transmissions, retried_callback)).await;
        retried_commit.await.unwrap();
        assert_eq!(answer, Ok(true));
        assert_eq!(validator.ledger_service.latest_block_height(), 2);
        assert_eq!(validator.bft.testing_only_latest_committed_round(), 4);

        // The last certificate of round 5 starts no further commit.
        validator.add_certificate_without_commit(round_5_fourth).await;

        // Each transaction is in exactly one block, and the workers hold none.
        for (height, reference_block) in [(1, &first_block), (2, &second_block)] {
            let block = validator.ledger_service.get_block(height).unwrap();
            assert_eq!(block.hash(), reference_block.hash());
            assert_eq!(
                block.transaction_ids().collect::<Vec<_>>(),
                reference_block.transaction_ids().collect::<Vec<_>>()
            );
            assert!(block.aborted_transaction_ids().is_empty());
        }
        assert_eq!(validator.bft.num_unconfirmed_transmissions(), 0);
    }

    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_pending_certificates() -> anyhow::Result<()> {
        let rng = &mut TestRng::default();
        // Initialize the round parameters.
        let max_gc_rounds = BatchHeader::<CurrentNetwork>::MAX_GC_ROUNDS as u64;
        let commit_round = 2;

        let (genesis, private_keys) = sample_genesis(rng).await;

        // Initialize the ledger with the genesis block.
        let core_ledger = {
            let ledger = spawn_blocking!(CurrentLedger::load(genesis, StorageMode::new_test(None))).unwrap();
            Arc::new(CoreLedgerService::new(ledger.clone(), SimpleStoppable::new()))
        };

        // Sample rounds of batch certificates starting at the genesis round from a static set of 4 authors.
        let (round_to_certificates_map, committee) = {
            // Initialize the committee.
            let committee = core_ledger.current_committee().unwrap();
            // Initialize a mapping from the round number to the set of batch certificates in the round.
            let mut round_to_certificates_map: HashMap<u64, IndexSet<BatchCertificate<CurrentNetwork>>> =
                HashMap::new();
            let mut previous_certificates: IndexSet<BatchCertificate<CurrentNetwork>> = IndexSet::with_capacity(4);

            for round in 0..=commit_round + 8 {
                let mut current_certificates = IndexSet::new();
                let previous_certificate_ids: IndexSet<_> = if round == 0 || round == 1 {
                    IndexSet::new()
                } else {
                    previous_certificates.iter().map(|c| c.id()).collect()
                };
                let committee_id = committee.id();
                // Create a certificate for each validator.
                for (i, private_key_1) in private_keys.iter().enumerate() {
                    let batch_header = BatchHeader::new(
                        private_key_1,
                        round,
                        now(),
                        committee_id,
                        Default::default(),
                        previous_certificate_ids.clone(),
                        rng,
                    )
                    .unwrap();
                    // Sign the batch header.
                    let mut signatures = IndexSet::with_capacity(4);
                    for (j, private_key_2) in private_keys.iter().enumerate() {
                        if i != j {
                            signatures.insert(private_key_2.sign(&[batch_header.batch_id()], rng).unwrap());
                        }
                    }
                    current_certificates.insert(BatchCertificate::from(batch_header, signatures).unwrap());
                }

                // Update the map of certificates.
                round_to_certificates_map.insert(round, current_certificates.clone());
                previous_certificates = current_certificates.clone();
            }
            (round_to_certificates_map, committee)
        };

        // Initialize the storage.
        let storage = Storage::new(core_ledger.clone(), Arc::new(BFTMemoryService::new()), max_gc_rounds).unwrap();
        // Insert certificates into storage.
        let mut certificates: Vec<BatchCertificate<CurrentNetwork>> = Vec::new();
        for i in 1..=commit_round + 8 {
            let c = (*round_to_certificates_map.get(&i).unwrap()).clone();
            certificates.extend(c);
        }
        for certificate in certificates.clone().iter() {
            storage.testing_only_insert_certificate_testing_only(certificate.clone());
        }

        let leader_round_1 = commit_round;
        let leader_1 = committee.get_leader(leader_round_1).unwrap();
        let leader_certificate = storage.get_certificate_for_round_with_author(commit_round, leader_1).unwrap();
        let mut subdag_map: BTreeMap<u64, IndexSet<BatchCertificate<CurrentNetwork>>> = BTreeMap::new();

        // Create subdag for block 1.
        let subdag_1 = {
            let mut leader_cert_map = IndexSet::new();
            leader_cert_map.insert(leader_certificate.clone());
            let mut previous_cert_map = IndexSet::new();
            for cert in storage.get_certificates_for_round(commit_round - 1) {
                previous_cert_map.insert(cert);
            }
            subdag_map.insert(commit_round, leader_cert_map.clone());
            subdag_map.insert(commit_round - 1, previous_cert_map.clone());
            Subdag::from(subdag_map.clone())?
        };

        let core_ledger_cpy = core_ledger.clone();
        spawn_blocking!({
            // Create block 1.
            let update1 = core_ledger_cpy.begin_ledger_update()?;
            let block_1 = update1.prepare_advance_to_next_quorum_block(subdag_1, Default::default())?;

            // Insert block 1.
            update1.advance_to_next_block(&block_1)?;

            Ok(())
        })?;

        // Prepare DAG for block 2.
        let mut subdag_map_2: BTreeMap<u64, IndexSet<BatchCertificate<CurrentNetwork>>> = BTreeMap::new();
        let subdag_2 = {
            let leader_round_2 = commit_round + 2;
            let leader_2 = committee.get_leader(leader_round_2).unwrap();
            let leader_certificate_2 = storage.get_certificate_for_round_with_author(leader_round_2, leader_2).unwrap();
            let mut leader_cert_map_2 = IndexSet::new();
            leader_cert_map_2.insert(leader_certificate_2.clone());
            let mut previous_cert_map_2 = IndexSet::new();
            for cert in storage.get_certificates_for_round(leader_round_2 - 1) {
                previous_cert_map_2.insert(cert);
            }
            subdag_map_2.insert(leader_round_2, leader_cert_map_2.clone());
            subdag_map_2.insert(leader_round_2 - 1, previous_cert_map_2.clone());
            Subdag::from(subdag_map_2.clone())?
        };

        let core_ledger_cpy = core_ledger.clone();
        spawn_blocking!({
            let update2 = core_ledger_cpy.begin_ledger_update()?;

            // Create block 2.
            let block_2 = update2.prepare_advance_to_next_quorum_block(subdag_2, Default::default())?;

            // Insert block 2.
            update2.advance_to_next_block(&block_2)?;

            Ok(())
        })?;

        // Prepare DAG for block 3.
        let leader_round_3 = commit_round + 4;
        let leader_3 = committee.get_leader(leader_round_3).unwrap();
        let leader_certificate_3 = storage.get_certificate_for_round_with_author(leader_round_3, leader_3).unwrap();

        // Prepare DAG for block 3.
        let mut subdag_map_3: BTreeMap<u64, IndexSet<BatchCertificate<CurrentNetwork>>> = BTreeMap::new();
        let subdag_3 = {
            let mut leader_cert_map_3 = IndexSet::new();
            leader_cert_map_3.insert(leader_certificate_3.clone());
            let mut previous_cert_map_3 = IndexSet::new();
            for cert in storage.get_certificates_for_round(leader_round_3 - 1) {
                previous_cert_map_3.insert(cert);
            }
            subdag_map_3.insert(leader_round_3, leader_cert_map_3.clone());
            subdag_map_3.insert(leader_round_3 - 1, previous_cert_map_3.clone());
            Subdag::from(subdag_map_3.clone())?
        };

        let core_ledger_cpy = core_ledger.clone();
        spawn_blocking!({
            let update3 = core_ledger_cpy.begin_ledger_update()?;

            // Create block 3
            let block_3 = update3.prepare_advance_to_next_quorum_block(subdag_3, Default::default())?;

            // Insert block 3.
            update3.advance_to_next_block(&block_3)?;

            Ok(())
        })?;

        /*
            Check that the pending certificates are computed correctly.
        */

        // Retrieve the pending certificates.
        let pending_certificates = storage.get_pending_certificates();
        // Check that all of the pending certificates are not contained in the ledger.
        for certificate in pending_certificates.clone() {
            assert!(!core_ledger.contains_certificate(&certificate.id()).unwrap_or(false));
        }
        // Initialize an empty set to be populated with the committed certificates in the block subdags.
        let mut committed_certificates: IndexSet<BatchCertificate<CurrentNetwork>> = IndexSet::new();
        {
            let subdag_maps = [&subdag_map, &subdag_map_2, &subdag_map_3];
            for subdag in subdag_maps.iter() {
                for subdag_certificates in subdag.values() {
                    committed_certificates.extend(subdag_certificates.iter().cloned());
                }
            }
        };
        // Create the set of candidate pending certificates as the set of all certificates minus the set of the committed certificates.
        let mut candidate_pending_certificates: IndexSet<BatchCertificate<CurrentNetwork>> = IndexSet::new();
        for certificate in certificates.clone() {
            if !committed_certificates.contains(&certificate) {
                candidate_pending_certificates.insert(certificate);
            }
        }
        // Check that the set of pending certificates is equal to the set of candidate pending certificates.
        assert_eq!(pending_certificates, candidate_pending_certificates);

        Ok(())
    }

    /// A certificate ID commits to the batch header only, so a malicious peer can answer a
    /// certificate request with the genuine header paired with signatures that are cryptographically
    /// valid but do not come from the committee. Such a response still matches the requested ID and
    /// therefore reaches `finish_certificate_request`.
    ///
    /// Ensure it neither clears the pending entry nor fires the callbacks, since `Pending::remove`
    /// notifies *every* waiting peer; otherwise a single malicious validator could fail the fetch
    /// for all of them, and the later response from an honest peer would find no pending entry.
    #[tokio::test]
    async fn test_finish_certificate_request_rejects_invalid_certificate() -> anyhow::Result<()> {
        let rng = &mut TestRng::default();
        let max_gc_rounds = BatchHeader::<CurrentNetwork>::MAX_GC_ROUNDS as u64;

        // Sample a committee of 5 validators, and keep their private keys.
        let (committee, private_keys) =
            snarkvm::ledger::committee::test_helpers::sample_committee_and_keys_for_round(0, 5, rng);
        let committee_id = committee.id();

        // Initialize the ledger, storage, gateway, and sync.
        let ledger = Arc::new(MockLedgerService::new(committee));
        let storage = Storage::new(ledger.clone(), Arc::new(BFTMemoryService::new()), max_gc_rounds)?;
        let account = Account::new(rng)?;
        let gateway = Gateway::new(
            account,
            storage.clone(),
            ledger.clone(),
            None,
            &[],
            false,
            NodeDataDir::new_test(None),
            None,
        )?;
        let block_sync = Arc::new(BlockSync::new(ledger.clone(), ConnectionMode::Gateway));
        let sync = Sync::new(gateway, storage, ledger.clone(), block_sync);

        // Construct a batch header at round 1, authored by a committee member.
        let batch_header =
            BatchHeader::new(&private_keys[0], 1, now(), committee_id, Default::default(), IndexSet::new(), rng)?;
        let certificate_id = batch_header.batch_id();

        // The genuine certificate, endorsed by the rest of the committee.
        let mut valid_signatures = IndexSet::new();
        for private_key in private_keys.iter().skip(1) {
            valid_signatures.insert(private_key.sign(&[certificate_id], rng)?);
        }
        let valid_certificate = BatchCertificate::from(batch_header.clone(), valid_signatures)?;

        // The forged certificate: the same header, so the same ID, but endorsed by keys outside the
        // committee. The signatures are cryptographically valid, so this survives deserialization.
        let mut invalid_signatures = IndexSet::new();
        for _ in 0..4 {
            invalid_signatures.insert(PrivateKey::<CurrentNetwork>::new(rng)?.sign(&[certificate_id], rng)?);
        }
        let invalid_certificate = BatchCertificate::from(batch_header, invalid_signatures)?;
        assert_eq!(invalid_certificate.id(), valid_certificate.id(), "the attack requires a matching ID");

        // Register a pending request for the certificate from a malicious and an honest peer.
        let malicious_peer: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        let honest_peer: SocketAddr = "127.0.0.1:5678".parse().unwrap();
        let (malicious_sender, _malicious_receiver) = oneshot::channel();
        let (honest_sender, honest_receiver) = oneshot::channel();
        sync.pending.insert(certificate_id, malicious_peer, Some((malicious_sender, true)));
        sync.pending.insert(certificate_id, honest_peer, Some((honest_sender, true)));
        assert_eq!(sync.pending.num_callbacks(certificate_id), 2);

        // The forged response must leave the pending entry, and both callbacks, untouched.
        sync.finish_certificate_request(malicious_peer, invalid_certificate.into());
        assert!(sync.pending.contains(certificate_id), "the forged response cleared the pending entry");
        assert_eq!(sync.pending.num_callbacks(certificate_id), 2, "the forged response consumed a callback");

        // The honest response is still able to complete the fetch.
        sync.finish_certificate_request(honest_peer, valid_certificate.clone().into());
        assert!(!sync.pending.contains(certificate_id));
        assert_eq!(honest_receiver.await?, valid_certificate);

        Ok(())
    }

    /// Tests of the certificate requests under the `shuttle` scheduler; see `snarkos_utilities::locks`.
    /// Run them with `cargo shuttle-test -p snarkos-node-bft --lib shuttle_tests`.
    ///
    /// The clock is the one of `snarkos_utilities::time`: it moves only when no task can run, so
    /// tasks that wait for the same instant run in many orders.
    ///
    /// Hazard: the gateway of these tests has no connection, so a request that it must send fails
    /// with "failed to send request". A test that needs a request to wait puts earlier requests
    /// into the pending queue first: one to the same peer, or one to each of enough validators.
    /// An earlier request expires after `CALLBACK_EXPIRATION_IN_SECS`, and the later one is then
    /// sent.
    #[cfg(shuttle)]
    mod shuttle_tests {
        use super::*;
        use snarkos_utilities::{
            shuttle_test::{assert_occurred, check_async},
            time::sleep,
        };
        use snarkvm::ledger::committee::Committee;
        use std::sync::atomic::{AtomicUsize, Ordering};

        /// The number of task orders that each test runs with each scheduler.
        const ITERATIONS: usize = 1000;

        /// The peer that the tests request the certificate from.
        const PEER_IP: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 1234);

        /// Returns a committee, and a certificate of round 1 that its members signed.
        fn sample_committee_and_certificate() -> (Committee<CurrentNetwork>, BatchCertificate<CurrentNetwork>) {
            let rng = &mut TestRng::default();
            let (committee, private_keys) =
                snarkvm::ledger::committee::test_helpers::sample_committee_and_keys_for_round(0, 5, rng);
            let batch_header =
                BatchHeader::new(&private_keys[0], 1, now(), committee.id(), Default::default(), IndexSet::new(), rng)
                    .unwrap();
            let signatures =
                private_keys.iter().skip(1).map(|key| key.sign(&[batch_header.batch_id()], rng).unwrap()).collect();
            (committee, BatchCertificate::from(batch_header, signatures).unwrap())
        }

        /// Returns a sync module that has no peers and no certificates.
        fn new_sync(committee: Committee<CurrentNetwork>) -> Sync<CurrentNetwork> {
            let ledger = Arc::new(MockLedgerService::new(committee));
            let max_gc_rounds = BatchHeader::<CurrentNetwork>::MAX_GC_ROUNDS as u64;
            let storage = Storage::new(ledger.clone(), Arc::new(BFTMemoryService::new()), max_gc_rounds).unwrap();
            let account = Account::new(&mut TestRng::default()).unwrap();
            let node_data_dir = NodeDataDir::new_test(None);
            let gateway =
                Gateway::new(account, storage.clone(), ledger.clone(), None, &[], false, node_data_dir, None).unwrap();
            let block_sync = Arc::new(BlockSync::new(ledger.clone(), ConnectionMode::Gateway));
            Sync::new(gateway, storage, ledger, block_sync)
        }

        /// Puts a request for `certificate_id` that was sent to `peer_ip` into the pending queue,
        /// and returns the receiver of its callback.
        fn insert_sent_request(
            sync: &Sync<CurrentNetwork>,
            certificate_id: Field<CurrentNetwork>,
            peer_ip: SocketAddr,
        ) -> oneshot::Receiver<BatchCertificate<CurrentNetwork>> {
            let (sender, receiver) = oneshot::channel();
            sync.pending.insert(certificate_id, peer_ip, Some((sender, true)));
            receiver
        }

        /// The response to a certificate request arrives at the instant at which the request times
        /// out. The request fails or succeeds, depending on which of the two tasks runs first. The
        /// response clears the pending request in both cases, and it reaches the earlier request.
        #[test]
        fn response_arrives_at_the_fetch_timeout() {
            static NUM_FETCHED: AtomicUsize = AtomicUsize::new(0);
            static NUM_TIMED_OUT: AtomicUsize = AtomicUsize::new(0);

            let (committee, certificate) = sample_committee_and_certificate();
            check_async(ITERATIONS, move || {
                let (sync, certificate) = (new_sync(committee.clone()), certificate.clone());
                async move {
                    let earlier_request = insert_sent_request(&sync, certificate.id(), PEER_IP);

                    let request = {
                        let (sync, certificate_id) = (sync.clone(), certificate.id());
                        tokio::spawn(async move { sync.send_certificate_request(PEER_IP, certificate_id).await })
                    };
                    let response = {
                        let (sync, certificate) = (sync.clone(), certificate.clone());
                        tokio::spawn(async move {
                            sleep(MAX_FETCH_TIMEOUT).await;
                            sync.finish_certificate_request(PEER_IP, certificate.into());
                        })
                    };

                    let fetched = request.await.unwrap();
                    response.await.unwrap();
                    match fetched {
                        Ok(fetched) => {
                            assert_eq!(fetched, certificate);
                            NUM_FETCHED.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(error) => {
                            assert!(format!("{error:#}").contains("(timeout)"), "{error:#}");
                            NUM_TIMED_OUT.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    assert_eq!(earlier_request.await.unwrap(), certificate);
                    assert!(!sync.pending.contains(certificate.id()));
                }
            });

            // Both orders must occur, or the test does not cover the race.
            assert_occurred(NUM_FETCHED.load(Ordering::Relaxed), "the response never came first");
            assert_occurred(NUM_TIMED_OUT.load(Ordering::Relaxed), "the timeout never came first");
        }

        /// A second request for a certificate starts at the instant at which the response to the
        /// first one arrives. The second request must not wait for a response that no peer will
        /// send: it gets the response of the first request, or it sends a request of its own.
        #[test]
        fn request_starts_as_the_response_arrives() {
            static NUM_FETCHED: AtomicUsize = AtomicUsize::new(0);
            static NUM_SENT: AtomicUsize = AtomicUsize::new(0);

            let (committee, certificate) = sample_committee_and_certificate();
            check_async(ITERATIONS, move || {
                let (sync, certificate) = (new_sync(committee.clone()), certificate.clone());
                async move {
                    let first_request = insert_sent_request(&sync, certificate.id(), PEER_IP);

                    let second_request = {
                        let (sync, certificate_id) = (sync.clone(), certificate.id());
                        tokio::spawn(async move {
                            sleep(Duration::from_secs(1)).await;
                            sync.send_certificate_request(PEER_IP, certificate_id).await
                        })
                    };
                    let response = {
                        let (sync, certificate) = (sync.clone(), certificate.clone());
                        tokio::spawn(async move {
                            sleep(Duration::from_secs(1)).await;
                            sync.finish_certificate_request(PEER_IP, certificate.into());
                        })
                    };

                    let fetched = second_request.await.unwrap();
                    response.await.unwrap();
                    assert_eq!(first_request.await.unwrap(), certificate);
                    match fetched {
                        Ok(fetched) => {
                            assert_eq!(fetched, certificate);
                            NUM_FETCHED.fetch_add(1, Ordering::Relaxed);
                        }
                        // The request came after the response, and the gateway has no connection.
                        Err(error) if format!("{error:#}").contains("failed to send request") => {
                            NUM_SENT.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(error) => panic!("the second request sent nothing and got no response: {error:#}"),
                    }
                }
            });

            // Both orders must occur, or the test does not cover the race.
            assert_occurred(NUM_FETCHED.load(Ordering::Relaxed), "the second request never came first");
            assert_occurred(NUM_SENT.load(Ordering::Relaxed), "the response never came first");
        }

        /// Requests to enough peers are pending, so a request to one more peer checks the stake
        /// of those peers, while the pending queue is locked. The response to one of the pending
        /// requests arrives at the same instant. The request finds enough stake, sends nothing and
        /// gets that response, or it comes after the response and sends a request of its own.
        #[test]
        fn request_checks_the_stake_of_the_sent_peers() {
            static NUM_FETCHED: AtomicUsize = AtomicUsize::new(0);
            static NUM_SENT: AtomicUsize = AtomicUsize::new(0);

            let (committee, certificate) = sample_committee_and_certificate();
            check_async(ITERATIONS, move || {
                let (sync, certificate) = (new_sync(committee.clone()), certificate.clone());
                let validators: Vec<_> = committee.members().keys().copied().take(2).collect();
                async move {
                    // Two connected validators have the request, which is the number of redundant requests.
                    let sent_peers =
                        [SocketAddr::from(([127, 0, 0, 1], 5001)), SocketAddr::from(([127, 0, 0, 1], 5002))];
                    let mut sent_requests = Vec::new();
                    for (peer_ip, address) in sent_peers.into_iter().zip(validators) {
                        sync.gateway.insert_connected_peer(peer_ip, peer_ip, address.legacy().unwrap());
                        sent_requests.push(insert_sent_request(&sync, certificate.id(), peer_ip));
                    }

                    let request = {
                        let (sync, certificate_id) = (sync.clone(), certificate.id());
                        tokio::spawn(async move { sync.send_certificate_request(PEER_IP, certificate_id).await })
                    };
                    let response = {
                        let (sync, certificate) = (sync.clone(), certificate.clone());
                        tokio::spawn(async move {
                            sync.finish_certificate_request(sent_peers[0], certificate.into());
                        })
                    };

                    let fetched = request.await.unwrap();
                    response.await.unwrap();
                    for sent_request in sent_requests {
                        assert_eq!(sent_request.await.unwrap(), certificate);
                    }
                    match fetched {
                        Ok(fetched) => {
                            assert_eq!(fetched, certificate);
                            assert!(!sync.pending.contains(certificate.id()));
                            NUM_FETCHED.fetch_add(1, Ordering::Relaxed);
                        }
                        // The request came after the response, and the gateway cannot reach its peer.
                        Err(error) if format!("{error:#}").contains("failed to send request") => {
                            NUM_SENT.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(error) => panic!("the request sent nothing and got no response: {error:#}"),
                    }
                }
            });

            // Both orders must occur, or the test does not cover the race.
            assert_occurred(NUM_FETCHED.load(Ordering::Relaxed), "the request never came first");
            assert_occurred(NUM_SENT.load(Ordering::Relaxed), "the response never came first");
        }
    }
}
