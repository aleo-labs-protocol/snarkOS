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

#![forbid(unsafe_code)]
#![allow(clippy::too_many_arguments)]
#![recursion_limit = "256"]

#[macro_use]
extern crate async_trait;
#[macro_use]
extern crate tracing;

pub use snarkos_node_bft as bft;
pub use snarkos_node_cdn as cdn;
pub use snarkos_node_consensus as consensus;
pub use snarkos_node_network as network;
pub use snarkos_node_rest as rest;
pub use snarkos_node_router as router;
pub use snarkos_node_sync as sync;
pub use snarkos_node_tcp as tcp;
pub use snarkvm;

mod checkpoints;

mod bootstrap_client;
pub use bootstrap_client::*;

mod client;
pub use client::*;

mod validator;
pub use validator::*;

mod node;
pub use node::*;

mod traits;
pub use traits::*;

use snarkos_node_cdn::CdnBlockSync;
use snarkos_node_network::PeerPoolHandling;
use snarkos_node_router::{
    Router,
    messages::{BlockRequest, DisconnectReason, Message},
};
use snarkos_node_sync::{BlockRequestOutcome, BlockSync, Ping, STUCK_SYNC_SHUTDOWN_THRESHOLD, serve_block_request};
use snarkos_utilities::{SignalHandler, Stoppable};
use snarkvm::{
    ledger::{
        Ledger,
        LoadOptions,
        store::{ConsensusStorage, StorageMode, check_authority_retention_blocks},
    },
    prelude::Network,
    utilities::flatten_error,
};

use anyhow::{Context, Result};
use std::{net::SocketAddr, sync::Arc, time::Duration};

/// How often [`wait_for_advances`] checks whether the node is stopped.
const STOP_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// How many recent blocks' authority data this node keeps (see `--prune-authority-data`). The
/// default keeps all of it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuthorityRetention(Option<u32>);

impl AuthorityRetention {
    /// Keeps the authority data of the last `blocks` blocks, which must be at least snarkVM's
    /// `min_authority_retention_blocks`.
    pub fn prune<N: Network>(blocks: u32) -> Result<Self> {
        check_authority_retention_blocks::<N>(blocks)?;
        Ok(Self(Some(blocks)))
    }

    /// Returns the options to load the ledger with.
    fn load_options(self) -> LoadOptions {
        LoadOptions::default().with_authority_retention(self.0)
    }
}

/// Whether a node whose peers no longer serve the blocks it needs can recover by restarting into
/// the startup CDN sync.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CdnFallback {
    /// The startup CDN sync completed, so a restart repeats it.
    Available,
    /// CDN sync is disabled (`--nocdn`, or `--dev` without `--cdn`).
    Disabled,
    /// The startup CDN sync failed, so a restart retries it.
    Failed,
}

/// Stops the thread that builds the record commitments tree of `ledger`, and waits until it has ended.
///
/// This also ends every wait for the tree, with an error unless the last step makes the tree ready. The step
/// in progress finishes first, which can take minutes on a large ledger. The next start of the node resumes
/// a build that is not complete.
async fn stop_commitments_build<N: Network, C: ConsensusStorage<N>>(ledger: &Ledger<N, C>) {
    let ledger = ledger.clone();
    if let Err(error) = tokio::task::spawn_blocking(move || ledger.stop_commitments_build()).await {
        error!("Failed to stop the build of the record commitments tree - {error}");
    }
}

/// Runs `shut_down`, which shuts down the parts of a node that add blocks to `ledger`, and meanwhile stops
/// the build of the record commitments tree. Returns once both have ended.
///
/// Hazard: `shut_down` can wait for a block, and a block can wait until the build has ended. So the stop must
/// not come after `shut_down`.
async fn stop_commitments_build_during<N: Network, C: ConsensusStorage<N>>(
    ledger: &Ledger<N, C>,
    shut_down: impl Future<Output = ()>,
) {
    tokio::join!(stop_commitments_build(ledger), shut_down);
}

/// Waits for `advances`, which adds blocks to `ledger` before the node can be shut down.
///
/// A block from `ConsensusVersion::V25` on waits for the build of the record commitments tree, and does
/// not see that the node is stopped meanwhile. So this stops the build once `stoppable` is stopped.
async fn wait_for_advances<N: Network, C: ConsensusStorage<N>, T>(
    advances: impl Future<Output = T>,
    ledger: &Ledger<N, C>,
    stoppable: &impl Stoppable,
) -> T {
    let stop_build = async {
        while !stoppable.is_stopped() {
            tokio::time::sleep(STOP_POLL_INTERVAL).await;
        }
        stop_commitments_build(ledger).await;
        // Only `advances` ends the wait.
        std::future::pending().await
    };
    tokio::select! {
        output = advances => output,
        output = stop_build => output,
    }
}

/// Waits for the startup CDN sync, if any, then records the ledger height in `sync` and advertises
/// it through `ping`. Returns whether a restart could repeat the CDN sync.
async fn finish_cdn_sync<N: Network, C: ConsensusStorage<N>>(
    cdn_sync: Option<Arc<CdnBlockSync>>,
    ledger: &Ledger<N, C>,
    sync: &BlockSync<N>,
    ping: &Ping<N>,
    signal_handler: &SignalHandler,
) -> Result<CdnFallback> {
    let cdn_fallback = match cdn_sync {
        None => CdnFallback::Disabled,
        // A failed sync was logged by the CDN sync task.
        Some(cdn_sync) => {
            match wait_for_advances(cdn_sync.wait(), ledger, signal_handler)
                .await
                .with_context(|| "Failed to synchronize from the CDN")?
            {
                Ok(_) => CdnFallback::Available,
                Err(_) => CdnFallback::Failed,
            }
        }
    };
    // Blocks added by CDN sync do not pass through block sync.
    sync.set_sync_height(ledger.latest_height());
    match sync.get_block_locators() {
        Ok(locators) => ping.update_block_locators(locators),
        Err(error) => warn!("{}", flatten_error(error.context("Failed to advertise the blocks added by CDN sync"))),
    }
    Ok(cdn_fallback)
}

/// Feeds the metrics of the links from a report of a listener's links.
#[cfg(feature = "metrics")]
fn record_link_serving(report: &snarkos_node_sync::links::ServingReport) {
    snarkos_node_metrics::record_link_serving(snarkos_node_metrics::LinkServing {
        listener: report.owner,
        served: report.served,
        refused_for_place: report.refused_for_place,
        refused_for_listener: report.refused_for_listener,
        rate_limited: report.rate_limited,
        not_read: report.not_read,
        in_service: report.in_service,
        most_in_service: report.most_in_service,
    });
}

/// Feeds the histogram of the block reads from a read for a reply over a listener's links.
#[cfg(feature = "metrics")]
fn record_link_block_read(read: &snarkos_node_sync::links::BlockRead) {
    snarkos_node_metrics::record_link_block_read(read.owner, read.is_first, read.took.as_secs_f64());
}

/// Shuts the node down if its block sync stays stuck (see [`shut_down_if_stuck_sync`]).
async fn monitor_stuck_sync<N: Network>(
    sync: Arc<BlockSync<N>>,
    signal_handler: Arc<SignalHandler>,
    cdn_fallback: CdnFallback,
) {
    while !signal_handler.is_stopped() {
        tokio::time::sleep(STUCK_SYNC_SHUTDOWN_THRESHOLD / 10).await;
        if shut_down_if_stuck_sync(&sync, &signal_handler, cdn_fallback) {
            break;
        }
    }
}

/// Returns `true` if a node whose block sync has been stuck for `stuck_for` must shut down: after
/// `STUCK_SYNC_SHUTDOWN_THRESHOLD`, unless CDN sync is disabled, since a restart could not help.
fn is_stuck_sync_fatal(stuck_for: Option<Duration>, cdn_fallback: CdnFallback) -> bool {
    cdn_fallback != CdnFallback::Disabled
        && stuck_for.is_some_and(|stuck_for| stuck_for >= STUCK_SYNC_SHUTDOWN_THRESHOLD)
}

/// Shuts the node down, as failed, if its block sync has been stuck long enough (see
/// [`is_stuck_sync_fatal`]), and returns whether it did.
fn shut_down_if_stuck_sync<N: Network>(
    sync: &BlockSync<N>,
    signal_handler: &SignalHandler,
    cdn_fallback: CdnFallback,
) -> bool {
    if !is_stuck_sync_fatal(sync.stuck_for(), cdn_fallback) {
        return false;
    }
    let recovery = match cdn_fallback {
        CdnFallback::Failed => "The startup CDN sync failed (see above): restart the node to retry it",
        _ => "Restart the node to sync the missing blocks from the CDN",
    };
    error!(
        "No connected peer serves the blocks this node needs. Shutting down. {recovery}, or restore a recent \
        ledger snapshot."
    );
    signal_handler.stop_with_error("No connected peer serves the blocks this node needs (see the logs above)".into());
    true
}

/// Answers a `BlockRequest` from a router peer with blocks from `ledger`. Returns `false` if the
/// request cannot be served.
fn send_block_response<N: Network, C: ConsensusStorage<N>>(
    router: &Router<N>,
    ledger: &Ledger<N, C>,
    peer_ip: SocketAddr,
    request: BlockRequest,
) -> bool {
    let response = serve_block_request(
        request,
        router.supports_status_replies(peer_ip),
        || ledger.latest_height(),
        || ledger.vm().block_store().authority_pruned_below(),
        |heights| ledger.get_blocks(heights),
    );
    match response {
        Ok(BlockRequestOutcome::Reply(response)) => {
            router.send(peer_ip, Message::BlockResponse(response));
            true
        }
        Ok(BlockRequestOutcome::Drop) => true,
        Ok(BlockRequestOutcome::OutdatedPeer(status)) => {
            let BlockRequest { start_height, end_height } = request;
            warn!(
                "Disconnecting '{peer_ip}': the peer is on an older version and requested blocks {start_height} to \
                {end_height}, which this node does not serve ({status:?})"
            );
            router.send(peer_ip, Message::Disconnect(DisconnectReason::ProtocolViolation.into()));
            router.disconnect(peer_ip);
            true
        }
        Err(error) => {
            error!("{}", flatten_error(&error));
            false
        }
    }
}

/// A helper to log instructions to recover.
pub fn log_clean_error(storage_mode: &StorageMode) {
    match storage_mode {
        StorageMode::Production => error!("Storage corruption detected! Run `snarkos clean` to reset storage"),
        StorageMode::Development(id) => {
            error!("Storage corruption detected! Run `snarkos clean --dev {id}` to reset storage")
        }
        StorageMode::Custom(path, _) => {
            error!("Storage corruption detected! Run `snarkos clean --path {}` to reset storage", path.display())
        }
        StorageMode::Test(_) => {
            // Ephemeral location - no need for cleanups.
        }
    }
}

/// Starts the notification message loop.
pub fn start_notification_message_loop() -> tokio::task::JoinHandle<()> {
    // let mut interval = tokio::time::interval(std::time::Duration::from_secs(180));
    tokio::spawn(async move {
        //     loop {
        //         interval.tick().await;
        //         // TODO (howardwu): Swap this with the official message for announcements.
        //         // info!("{}", notification_message());
        //     }
    })
}

/// Returns the notification message as a string.
pub fn notification_message() -> String {
    use colored::Colorize;

    let mut output = String::new();
    output += &r#"

 ==================================================================================================

                     🚧 Welcome to Aleo - Calibration Period 🚧

 ==================================================================================================

     During the calibration period, the network will be running in limited capacity.

     This calibration period is to ensure validators are stable and ready for mainnet launch.
     During this period, the objective is to assess, adjust, and align validators' performance,
     stability, and interoperability under varying network conditions.

     Please expect several network resets. With each network reset, software updates will
     be performed to address potential bottlenecks, vulnerabilities, and/or inefficiencies, which
     will ensure optimal performance for the ecosystem of validators, provers, and developers.

 ==================================================================================================

    Duration:
    - Start Date: September 27, 2023
    - End Date: October 18, 2023 (subject to change)

    Participation:
    - Node operators are NOT REQUIRED to participate during this calibration period.

    Network Resets:
    - IMPORTANT: EXPECT MULTIPLE NETWORK RESETS.
    - If participating, BE PREPARED TO RESET YOUR NODE AT ANY TIME.
    - When a reset occurs, RUN THE FOLLOWING TO RESET YOUR NODE:
        - ./scripts/checkout-latest-release.sh mainnet
        - cargo install --locked --path .
        - snarkos clean
        - snarkos start --nodisplay --client

    Communication:
    - Stay ONLINE and MONITOR our Discord and Twitter for community updates.

    Purpose:
    - This period is STRICTLY FOR NETWORK CALIBRATION.
    - This period is NOT INTENDED for general-purpose usage by developers and provers.

    Incentives:
    - There are NO INCENTIVES during this calibration period.

 ==================================================================================================
"#
    .white()
    .bold();

    output
}

#[cfg(test)]
mod tests {
    use super::*;

    use snarkvm::{
        ledger::test_helpers::sample_genesis_block_and_components,
        prelude::{
            TestRng,
            block::Block,
            store::{
                BlockMetadataKey,
                BlockStorage,
                helpers::{
                    Map,
                    rocksdb::{BlockDB, ConsensusDB},
                },
            },
        },
    };
    #[cfg(feature = "dev-network")]
    use snarkvm::{
        ledger::{CheckBlockError, CommitmentsBuildError},
        prelude::ConsensusVersion,
    };

    type CurrentNetwork = snarkvm::prelude::MainnetV0;

    /// The time after which a test fails instead of waiting for a shutdown.
    const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(60);

    /// A ledger that builds its record commitments tree. The build runs, and cannot end by itself before
    /// [`Self::release`].
    pub(crate) struct BuildingLedger {
        pub(crate) ledger: Ledger<CurrentNetwork, ConsensusDB<CurrentNetwork>>,
        pub(crate) genesis: Block<CurrentNetwork>,
        /// The block after the latest one.
        #[cfg(feature = "dev-network")]
        next_block: Block<CurrentNetwork>,
    }

    impl BuildingLedger {
        /// Returns a ledger with beacon blocks up to `tip`.
        pub(crate) async fn new(tip: u32) -> Self {
            tokio::task::spawn_blocking(move || Self::new_blocking(tip)).await.unwrap()
        }

        /// Returns a ledger whose next block is the first of `ConsensusVersion::V25`, which needs the tree.
        #[cfg(feature = "dev-network")]
        pub(crate) async fn below_v25() -> Self {
            Self::new(CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25).unwrap() - 1).await
        }

        fn new_blocking(tip: u32) -> Self {
            let rng = &mut TestRng::default();
            let (genesis, _, key) = sample_genesis_block_and_components(rng);
            let storage_mode = StorageMode::new_test(None);

            let ledger = Ledger::<_, ConsensusDB<_>>::load(genesis.clone(), storage_mode.clone()).unwrap();
            let mut next_block =
                || ledger.prepare_advance_to_next_beacon_block(&key, vec![], vec![], vec![], rng).unwrap();
            while ledger.latest_height() < tip {
                ledger.advance_to_next_block(&next_block()).unwrap();
            }
            let next_block = next_block();
            drop(ledger);

            // The build ends only while no block is between its insert and its commit. It can end before the
            // insert below, so this tries again until the insert comes first.
            for _ in 0..100 {
                // Without the watermark, the next load builds the tree from the first block.
                let storage = BlockDB::<CurrentNetwork>::open(storage_mode.clone()).unwrap();
                storage.block_metadata_map().remove(&BlockMetadataKey::CommitmentsTree).unwrap();
                drop(storage);

                let ledger = Ledger::load(genesis.clone(), storage_mode.clone()).unwrap();
                ledger.vm().block_store().pause_atomic_writes().unwrap();
                ledger.vm().block_store().insert_deferring_block_tree(&next_block).unwrap();
                let building = Self {
                    ledger,
                    genesis: genesis.clone(),
                    #[cfg(feature = "dev-network")]
                    next_block: next_block.clone(),
                };
                if !building.is_ready() {
                    return building;
                }
                building.release();
            }
            panic!("the build of the record commitments tree always ended before the insert");
        }

        /// Returns whether the record commitments tree is ready.
        fn is_ready(&self) -> bool {
            self.ledger.vm().block_store().commitments_progress().unwrap().ready
        }

        /// Discards the inserted block, so that a build that still runs can end.
        fn release(&self) {
            let store = self.ledger.vm().block_store();
            store.abort_atomic();
            store.discard_prepared_block_tree();
            store.unpause_atomic_writes::<true>().unwrap();
        }

        /// Runs `shut_down`, and checks that it returns and that the build does not go on after it.
        pub(crate) async fn check_shut_down_stops_build(&self, shut_down: impl Future<Output = ()>) {
            assert!(!self.is_ready());
            tokio::time::timeout(SHUTDOWN_TIMEOUT, shut_down).await.expect("the shutdown did not return");
            // A build that still runs makes the tree ready within milliseconds.
            self.release();
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert!(!self.is_ready(), "the build went on after the shutdown");
        }

        /// Adds the next block on a thread, which waits for the tree, and returns a future of the result.
        ///
        /// It is not a blocking task of the runtime, as the runtime of a failed test would wait for it.
        ///
        /// Hazard: the test must await the future to its end, which joins the thread. The thread holds a clone of
        /// the ledger. The drop of the last clone closes the database, and RocksDB aborts the process if that
        /// happens while the process exits.
        #[cfg(feature = "dev-network")]
        fn advance(&self) -> impl Future<Output = Result<()>> {
            let (sender, receiver) = tokio::sync::oneshot::channel();
            let (ledger, block) = (self.ledger.clone(), self.next_block.clone());
            let thread = std::thread::spawn(move || sender.send(ledger.advance_to_next_block(&block)));
            async move {
                let result = receiver.await.expect("the thread panicked");
                // The thread has sent its result, so this does not wait for the tree.
                thread.join().expect("the thread panicked").expect("the receiver is still there");
                result
            }
        }

        /// Checks that `result`, of [`Self::advance`], is the error of a stopped build, and that the ledger
        /// has not advanced.
        #[cfg(feature = "dev-network")]
        fn check_stopped(&self, result: Result<()>) {
            let error = result.unwrap_err();
            assert!(
                matches!(
                    error.downcast_ref(),
                    Some(CheckBlockError::<CurrentNetwork>::CommitmentsTreeUnavailable {
                        cause: CommitmentsBuildError::Stopped,
                        ..
                    })
                ),
                "{error:#}"
            );
            assert_eq!(self.ledger.latest_height() + 1, self.next_block.height());
        }

        /// Runs `shut_down` while a block waits for the tree, and checks that the wait ends.
        #[cfg(feature = "dev-network")]
        pub(crate) async fn check_shut_down_ends_wait(&self, shut_down: impl Future<Output = ()>) {
            let mut advance = std::pin::pin!(self.advance());
            assert!(tokio::time::timeout(Duration::from_secs(1), &mut advance).await.is_err());
            tokio::time::timeout(SHUTDOWN_TIMEOUT, shut_down).await.expect("the shutdown did not return");
            let result = tokio::time::timeout(SHUTDOWN_TIMEOUT, advance).await.expect("the block still waits");
            self.check_stopped(result);
        }
    }

    /// Tests that a shutdown that waits for a block, which waits for the record commitments tree, ends.
    #[cfg(feature = "dev-network")]
    #[tokio::test]
    async fn a_shutdown_can_wait_for_a_block_that_waits_for_the_commitments_tree() {
        let building = BuildingLedger::below_v25().await;
        let shut_down = async { building.check_stopped(building.advance().await) };
        tokio::time::timeout(SHUTDOWN_TIMEOUT, stop_commitments_build_during(&building.ledger, shut_down))
            .await
            .expect("the shutdown still waits for the block");
    }

    /// Tests that a block of the CDN sync that waits for the record commitments tree waits until the node is
    /// stopped, and no longer.
    #[cfg(feature = "dev-network")]
    #[tokio::test]
    async fn stop_ends_the_wait_of_cdn_sync_for_the_commitments_tree() {
        let building = BuildingLedger::below_v25().await;
        let stoppable = snarkos_utilities::SimpleStoppable::new();
        let mut advances = std::pin::pin!(wait_for_advances(building.advance(), &building.ledger, &*stoppable));
        assert!(tokio::time::timeout(4 * STOP_POLL_INTERVAL, &mut advances).await.is_err());

        stoppable.stop();
        let result = tokio::time::timeout(SHUTDOWN_TIMEOUT, advances).await.expect("the block still waits");
        building.check_stopped(result);
    }

    #[test]
    fn authority_retention_load_options() {
        assert_eq!(AuthorityRetention::default().load_options().authority_retention, None);
        let min = snarkvm::ledger::store::min_authority_retention_blocks::<CurrentNetwork>();
        let pruning = AuthorityRetention::prune::<CurrentNetwork>(min).unwrap();
        assert_eq!(pruning.load_options().authority_retention, Some(min));
        assert!(AuthorityRetention::prune::<CurrentNetwork>(min - 1).is_err());
    }

    /// Tests that a stuck node shuts down only after the threshold, and never with CDN sync disabled.
    #[test]
    fn stuck_sync_is_fatal_only_with_a_cdn_after_the_threshold() {
        let below = Some(STUCK_SYNC_SHUTDOWN_THRESHOLD - Duration::from_secs(1));
        let at = Some(STUCK_SYNC_SHUTDOWN_THRESHOLD);
        for cdn_fallback in [CdnFallback::Available, CdnFallback::Failed] {
            assert!(!is_stuck_sync_fatal(None, cdn_fallback));
            assert!(!is_stuck_sync_fatal(below, cdn_fallback));
            assert!(is_stuck_sync_fatal(at, cdn_fallback));
        }
        assert!(!is_stuck_sync_fatal(at, CdnFallback::Disabled));
        assert!(!is_stuck_sync_fatal(Some(Duration::MAX), CdnFallback::Disabled));
    }
}
