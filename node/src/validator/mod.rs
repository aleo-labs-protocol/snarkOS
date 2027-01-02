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

mod router;

use crate::{AuthorityRetention, traits::NodeInterface};

use snarkos_account::Account;
#[cfg(feature = "dev-committee-override")]
use snarkos_node_bft::ledger_service::{persist_dev_committee_start_round_if_unwritten, prepare_dev_committee_options};
use snarkos_node_bft::{Gateway, helpers::UpgradeMonitor, ledger_service::CoreLedgerService, spawn_blocking};
use snarkos_node_cdn::CdnBlockSync;
use snarkos_node_consensus::Consensus;
use snarkos_node_network::{ConnectionMode, NodeType, PeerPoolHandling};
use snarkos_node_rest::{Rest, RestVerificationLimits};
use snarkos_node_router::{
    Heartbeat,
    Inbound,
    Outbound,
    Router,
    Routing,
    messages::{PuzzleResponse, UnconfirmedSolution, UnconfirmedTransaction},
};
use snarkos_node_sync::{
    BlockSync,
    Ping,
    links::{LinkOptions, ListenerLinks, advertises_links, is_within_new_peer_grace, route::BUDGET_BYTES},
};
use snarkos_node_tcp::{
    P2P,
    protocols::{Disconnect, Handshake, OnConnect, Reading},
};
use snarkos_node_transport::Budget;
use snarkos_utilities::{DevHotswapConfig, NodeDataDir, SignalHandler, locks::parking_lot::Mutex};

use snarkvm::prelude::{
    Ledger,
    Network,
    block::{Block, Header},
    puzzle::Solution,
    store::{ConsensusStorage, StorageMode},
};

use anyhow::{Context, Result, ensure};
use core::future::Future;
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::task::JoinHandle;

/// A validator is a full node, capable of validating blocks.
#[derive(Clone)]
pub struct Validator<N: Network, C: ConsensusStorage<N>> {
    /// The ledger of the node.
    ledger: Ledger<N, C>,
    /// The consensus module of the node.
    consensus: Consensus<N>,
    /// The router of the node.
    router: Router<N>,
    /// The REST server of the node.
    rest: Option<Rest<N, C, Self>>,
    /// The block synchronization logic (used in the Router impl).
    sync: Arc<BlockSync<N>>,
    /// The spawned handles.
    pub(crate) handles: Arc<Mutex<Vec<JoinHandle<()>>>>,
    /// Keeps track of sending pings.
    ping: Arc<Ping<N>>,
    /// The links of the router, if the build advertises links.
    links: Option<ListenerLinks<N, Router<N>>>,
}

impl<N: Network, C: ConsensusStorage<N>> Validator<N, C> {
    /// Initializes a new validator node.
    pub async fn new(
        node_ip: SocketAddr,
        bft_ip: Option<SocketAddr>,
        rest_ip: Option<SocketAddr>,
        rest_rps: u32,
        rest_verification_limits: RestVerificationLimits,
        history_api_url: Option<String>,
        history_json: bool,
        allow_history_change: bool,
        authority_retention: AuthorityRetention,
        account: Account<N>,
        trusted_peers: &[SocketAddr],
        trusted_validators: &[SocketAddr],
        genesis: Block<N>,
        cdn: Option<http::Uri>,
        storage_mode: StorageMode,
        node_data_dir: NodeDataDir,
        trusted_peers_only: bool,
        dev_txs: bool,
        dev: Option<u16>,
        message_version: u32,
        link_options: LinkOptions,
        #[cfg(feature = "dev-committee-override")] dev_hotswap_config: Option<DevHotswapConfig>,
        #[cfg(not(feature = "dev-committee-override"))] _dev_hotswap_config: Option<DevHotswapConfig>,
        proposal_spent_limit_multiplier: u64,
        signal_handler: Arc<SignalHandler>,
    ) -> Result<Self> {
        // Initialize the ledger, installing the dev committee override (when configured)
        // so that snarkVM's block-sync path honors the hotswap.
        let ledger = {
            let storage_mode = storage_mode.clone();
            let genesis = genesis.clone();

            #[cfg_attr(not(feature = "dev-committee-override"), allow(unused_mut))]
            let mut options = authority_retention.load_options();
            #[cfg(feature = "dev-committee-override")]
            if let Some(cfg) = dev_hotswap_config {
                options = options.with_dev_committee(prepare_dev_committee_options(&node_data_dir, cfg)?);
            }
            spawn_blocking!(Ledger::<N, C>::load_with_options(genesis, storage_mode, options))
        }
        .with_context(|| "Failed to initialize the ledger")?;

        let (warning, coverage_dropped) = ledger
            .vm()
            .finalize_store()
            .configure_history(Vec::new(), false)
            .with_context(|| "Failed to configure program history")?;
        ensure!(
            !coverage_dropped || allow_history_change,
            "{} Restart with `--allow-history-change` to accept reduced coverage.",
            warning.as_deref().unwrap_or("Program history coverage would shrink.")
        );
        if let Some(warning) = warning {
            tracing::warn!("{warning}");
        }
        {
            let ledger = ledger.clone();
            spawn_blocking!(ledger.vm().finalize_store().prepare_history_baseline(ledger.latest_height()))
        }
        .with_context(|| "Failed to save program history settings")?;

        // Later blocks finalized by this node are written as JSON beside the ledger.
        if history_json {
            ledger.vm().finalize_store().set_record_history_json(true);
        }

        // If snarkVM picked the start round itself (no CLI flag and no persisted file),
        // record it now so subsequent restarts are stable.
        #[cfg(feature = "dev-committee-override")]
        if let Some(committee) = ledger.dev_committee() {
            persist_dev_committee_start_round_if_unwritten(&node_data_dir, committee.starting_round())?;
        }

        // Initialize the ledger service.
        let ledger_service = Arc::new(CoreLedgerService::new(ledger.clone(), signal_handler.clone()));

        // Initialize the node router.
        let router = Router::new(
            node_ip,
            NodeType::Validator,
            account.clone(),
            ledger_service.clone(),
            trusted_peers,
            Self::MAXIMUM_NUMBER_OF_PEERS as u16,
            trusted_peers_only,
            node_data_dir.clone(),
            dev.is_some(),
            message_version,
        )
        .await?;

        // Initialize the block synchronization logic.
        let sync = Arc::new(
            BlockSync::new(ledger_service.clone(), ConnectionMode::Gateway).with_trusted_peers_only(trusted_peers_only),
        );
        let locators = sync.get_block_locators()?;
        let ping = Arc::new(Ping::new(router.clone(), locators));

        // Initialize the consensus layer.
        let consensus = Consensus::new(
            account.clone(),
            ledger_service.clone(),
            sync.clone(),
            bft_ip,
            trusted_validators,
            trusted_peers_only,
            storage_mode.clone(),
            node_data_dir.clone(),
            ping.clone(),
            dev,
            proposal_spent_limit_multiplier,
        )
        .await?;

        // The links of the router and those of the gateway share the node's one budget.
        let budget = advertises_links::<N>(router.message_version()).then(|| Budget::new(BUDGET_BYTES));
        if let Some(budget) = &budget {
            let gateway = consensus.bft().primary().gateway();
            gateway.enable_links(link_options, budget.clone());
            gateway.fetch_blocks_for(&sync);
        }

        // Initialize the node.
        let mut node = Self {
            ledger: ledger.clone(),
            consensus: consensus.clone(),
            links: budget.is_some().then(|| ListenerLinks::new(link_options, router.clone())),
            router,
            rest: None,
            sync: sync.clone(),
            ping,
            handles: Default::default(),
        };

        // Stop the node once validators run a consensus version this build lacks.
        node.initialize_upgrade_check(signal_handler.clone());

        // Perform sync with CDN (if enabled).
        let cdn_sync =
            cdn.map(|base_url| Arc::new(CdnBlockSync::new(base_url, ledger.clone(), signal_handler.clone())));

        // Initialize the transaction pool.
        node.initialize_transaction_pool(dev, dev_txs)?;

        // Initialize the REST server.
        if let Some(rest_ip) = rest_ip {
            node.rest = Some(
                Rest::start(
                    rest_ip,
                    rest_rps,
                    history_api_url,
                    Some(consensus),
                    ledger.clone(),
                    Arc::new(node.clone()),
                    cdn_sync.clone(),
                    sync,
                    rest_verification_limits,
                    ledger_service.admission_policy_cache().clone(),
                )
                .await?,
            );
        }

        // Set up everything else after CDN sync is done.
        let cdn_fallback =
            match crate::finish_cdn_sync(cdn_sync, &ledger, &node.sync, &node.ping, &signal_handler).await {
                Ok(cdn_fallback) => cdn_fallback,
                Err(error) => {
                    crate::log_clean_error(&storage_mode);
                    node.shut_down().await;
                    return Err(error);
                }
            };

        // Start the BFT and consensus handlers now that CDN sync is complete. This ensures that
        // committed subdags are only processed after the initial sync from the CDN has finished.
        node.start_consensus_handlers().await?;
        // Initialize the routing.
        node.initialize_routing().await;
        // Start the links of the router, whose listener has its port now.
        if let (Some(links), Some(budget)) = (&node.links, budget) {
            let max_peers = node.router.tcp().config().max_connections.into();
            if let Err(error) = links.start_serving(account, ledger_service, budget, max_peers) {
                node.shut_down().await;
                return Err(error);
            }
            #[cfg(feature = "metrics")]
            {
                links.on_report(Box::new(crate::record_link_serving));
                links.on_block_read(Box::new(crate::record_link_block_read));
            }
        }
        node.spawn(crate::monitor_stuck_sync(node.sync.clone(), signal_handler, cdn_fallback));
        // Initialize the notification message loop.
        node.handles.lock().push(crate::start_notification_message_loop());

        // Return the node.
        Ok(node)
    }

    /// Returns the ledger.
    pub fn ledger(&self) -> &Ledger<N, C> {
        &self.ledger
    }

    /// Returns the REST server.
    pub fn rest(&self) -> &Option<Rest<N, C, Self>> {
        &self.rest
    }

    /// Returns the router.
    pub fn router(&self) -> &Router<N> {
        &self.router
    }

    /// Returns the links of the router, if the build advertises links.
    pub fn links(&self) -> Option<&ListenerLinks<N, Router<N>>> {
        self.links.as_ref()
    }

    /// Returns the links of the BFT gateway, if the build advertises links and the gateway runs.
    pub fn gateway_links(&self) -> Option<ListenerLinks<N, Gateway<N>>> {
        self.consensus.bft().primary().gateway().links()
    }

    /// Starts the BFT and consensus handlers.
    async fn start_consensus_handlers(&self) -> Result<()> {
        self.consensus.start_consensus_handlers().await
    }

    /// Marks the given listener address as a trusted validator of the BFT gateway.
    pub fn add_trusted_validator(&self, listener_addr: SocketAddr) {
        self.consensus.bft().primary().gateway().add_trusted_peer(listener_addr);
    }

    /// Returns the upgrade monitor.
    fn upgrade_monitor(&self) -> &UpgradeMonitor<N> {
        self.consensus.bft().primary().gateway().upgrade_monitor()
    }

    /// Stops the node through `signal_handler` once validators require a consensus upgrade.
    ///
    /// The required upgrade is stored first, so that the requirement outlives the process. Consensus
    /// builds no block in the meantime, as the status is already `Required`.
    fn initialize_upgrade_check(&self, signal_handler: Arc<SignalHandler>) {
        let mut receiver = self.upgrade_monitor().subscribe();
        let record_path = self.upgrade_monitor().record_path().to_path_buf();
        self.spawn(async move {
            let Some(required) =
                receiver.wait_for(|status| status.required().is_some()).await.ok().and_then(|status| status.required())
            else {
                return;
            };
            let stored = tokio::task::spawn_blocking(move || {
                let stored = required.store(&record_path);
                (stored, record_path)
            })
            .await;
            match stored {
                Ok((Ok(()), _)) => (),
                Ok((Err(error), record_path)) => error!(
                    "Unable to record the required upgrade at {} - {error}. Until upgraded, this node stops again only \
                     once its handshakes find the upgrade.",
                    record_path.display()
                ),
                Err(error) => error!("Unable to record the required upgrade - {error}"),
            }
            let error =
                format!("{required}, but this build does not schedule it at that height, and must be upgraded.");
            error!("{error} Shutting down.");
            signal_handler.stop_with_error(error);
        });
    }

    // /// Initialize the transaction pool.
    // fn initialize_transaction_pool(&self, dev: Option<u16>) -> Result<()> {
    //     use snarkvm::{
    //         console::{
    //             account::ViewKey,
    //             program::{Identifier, Literal, Plaintext, ProgramID, Record, Value},
    //             types::U64,
    //         },
    //         ledger::block::transition::Output,
    //     };
    //     use std::str::FromStr;
    //
    //     // Initialize the locator.
    //     let locator = (ProgramID::from_str("credits.aleo")?, Identifier::from_str("split")?);
    //     // Initialize the record name.
    //     let record_name = Identifier::from_str("credits")?;
    //
    //     /// Searches the genesis block for the mint record.
    //     fn search_genesis_for_mint<N: Network>(
    //         block: Block<N>,
    //         view_key: &ViewKey<N>,
    //     ) -> Option<Record<N, Plaintext<N>>> {
    //         for transition in block.transitions().filter(|t| t.is_mint()) {
    //             if let Output::Record(_, _, Some(ciphertext)) = &transition.outputs()[0] {
    //                 if ciphertext.is_owner(view_key) {
    //                     match ciphertext.decrypt(view_key) {
    //                         Ok(record) => return Some(record),
    //                         Err(error) => {
    //                             error!("Failed to decrypt the mint output record - {error}");
    //                             return None;
    //                         }
    //                     }
    //                 }
    //             }
    //         }
    //         None
    //     }
    //
    //     /// Searches the block for the split record.
    //     fn search_block_for_split<N: Network>(
    //         block: Block<N>,
    //         view_key: &ViewKey<N>,
    //     ) -> Option<Record<N, Plaintext<N>>> {
    //         let mut found = None;
    //         // TODO (howardwu): Switch to the iterator when DoubleEndedIterator is supported.
    //         // block.transitions().rev().for_each(|t| {
    //         let splits = block.transitions().filter(|t| t.is_split()).collect::<Vec<_>>();
    //         splits.iter().rev().for_each(|t| {
    //             if found.is_some() {
    //                 return;
    //             }
    //             let Output::Record(_, _, Some(ciphertext)) = &t.outputs()[1] else {
    //                 error!("Failed to find the split output record");
    //                 return;
    //             };
    //             if ciphertext.is_owner(view_key) {
    //                 match ciphertext.decrypt(view_key) {
    //                     Ok(record) => found = Some(record),
    //                     Err(error) => {
    //                         error!("Failed to decrypt the split output record - {error}");
    //                     }
    //                 }
    //             }
    //         });
    //         found
    //     }
    //
    //     let self_ = self.clone();
    //     self.spawn(async move {
    //         // Retrieve the view key.
    //         let view_key = self_.view_key();
    //         // Initialize the record.
    //         let mut record = {
    //             let mut found = None;
    //             let mut height = self_.ledger.latest_height();
    //             while found.is_none() && height > 0 {
    //                 // Retrieve the block.
    //                 let Ok(block) = self_.ledger.get_block(height) else {
    //                     error!("Failed to get block at height {}", height);
    //                     break;
    //                 };
    //                 // Search for the latest split record.
    //                 if let Some(record) = search_block_for_split(block, view_key) {
    //                     found = Some(record);
    //                 }
    //                 // Decrement the height.
    //                 height = height.saturating_sub(1);
    //             }
    //             match found {
    //                 Some(record) => record,
    //                 None => {
    //                     // Retrieve the genesis block.
    //                     let Ok(block) = self_.ledger.get_block(0) else {
    //                         error!("Failed to get the genesis block");
    //                         return;
    //                     };
    //                     // Search the genesis block for the mint record.
    //                     if let Some(record) = search_genesis_for_mint(block, view_key) {
    //                         found = Some(record);
    //                     }
    //                     found.expect("Failed to find the split output record")
    //                 }
    //             }
    //         };
    //         info!("Starting transaction pool...");
    //         // Start the transaction loop.
    //         loop {
    //             tokio::time::sleep(Duration::from_secs(1)).await;
    //             // If the node is running in development mode, only generate if you are allowed.
    //             if let Some(dev) = dev {
    //                 if dev != 0 {
    //                     continue;
    //                 }
    //             }
    //
    //             // Prepare the inputs.
    //             let inputs = [Value::from(record.clone()), Value::from(Literal::U64(U64::new(1)))].into_iter();
    //             // Execute the transaction.
    //             let transaction = match self_.ledger.vm().execute(
    //                 self_.private_key(),
    //                 locator,
    //                 inputs,
    //                 None,
    //                 None,
    //                 &mut rand::rng(),
    //             ) {
    //                 Ok(transaction) => transaction,
    //                 Err(error) => {
    //                     error!("Transaction pool encountered an execution error - {error}");
    //                     continue;
    //                 }
    //             };
    //             // Retrieve the transition.
    //             let Some(transition) = transaction.transitions().next() else {
    //                 error!("Transaction pool encountered a missing transition");
    //                 continue;
    //             };
    //             // Retrieve the second output.
    //             let Output::Record(_, _, Some(ciphertext)) = &transition.outputs()[1] else {
    //                 error!("Transaction pool encountered a missing output");
    //                 continue;
    //             };
    //             // Save the second output record.
    //             let Ok(next_record) = ciphertext.decrypt(view_key) else {
    //                 error!("Transaction pool encountered a decryption error");
    //                 continue;
    //             };
    //             // Broadcast the transaction.
    //             if self_
    //                 .unconfirmed_transaction(
    //                     self_.router.local_ip(),
    //                     UnconfirmedTransaction::from(transaction.clone()),
    //                     transaction.clone(),
    //                 )
    //                 .await
    //             {
    //                 info!("Transaction pool broadcasted the transaction");
    //                 let commitment = next_record.to_commitment(&locator.0, &record_name).unwrap();
    //                 while !self_.ledger.contains_commitment(&commitment).unwrap_or(false) {
    //                     tokio::time::sleep(Duration::from_secs(1)).await;
    //                 }
    //                 info!("Transaction accepted by the ledger");
    //             }
    //             // Save the record.
    //             record = next_record;
    //         }
    //     });
    //     Ok(())
    // }

    /// Initializes the transaction pool (if in development mode).
    ///
    /// Spawns a background task that periodically issues transactions to the network.
    fn initialize_transaction_pool(&self, dev: Option<u16>, dev_txs: bool) -> Result<()> {
        use snarkvm::console::{
            program::{Identifier, Literal, ProgramID, Value},
            types::U64,
        };
        use std::str::FromStr;

        // Initialize the locator.
        let locator = (ProgramID::from_str("credits.aleo")?, Identifier::from_str("transfer_public")?);

        // Determine whether to start the loop.
        match dev {
            // If the node is running in development mode, only generate if you are allowed.
            Some(id) => {
                // If the node is not the first node, or if we should not create dev traffic, do not start the loop.
                if id != 0 || !dev_txs {
                    return Ok(());
                }
            }
            // If the node is not running in development mode, do not generate dev traffic.
            _ => return Ok(()),
        }

        let self_ = self.clone();
        self.spawn(async move {
            tokio::time::sleep(Duration::from_secs(3)).await;
            info!("Starting transaction pool...");

            // Start the transaction loop.
            loop {
                tokio::time::sleep(Duration::from_millis(500)).await;

                // Prepare the inputs.
                let inputs = [Value::from(Literal::Address(self_.address())), Value::from(Literal::U64(U64::new(1)))];
                // Execute the transaction.
                let self__ = self_.clone();
                let transaction = match tokio::task::spawn_blocking(move || {
                    self__.ledger.vm().execute(
                        self__.private_key(),
                        locator,
                        inputs.into_iter(),
                        None,
                        10_000,
                        None,
                        &mut rand::rng(),
                    )
                })
                .await
                {
                    Ok(Ok(transaction)) => transaction,
                    Ok(Err(error)) => {
                        error!("Transaction pool encountered an execution error - {error}");
                        continue;
                    }
                    Err(error) => {
                        error!("Transaction pool encountered an execution error - blocking task failed - {error}");
                        continue;
                    }
                };
                // Broadcast the transaction.
                if self_
                    .unconfirmed_transaction(
                        self_.router.local_ip(),
                        UnconfirmedTransaction::from(transaction.clone()),
                        transaction.clone(),
                    )
                    .await
                {
                    info!("Transaction pool broadcasted the transaction");
                }
            }
        });
        Ok(())
    }

    /// Spawns a task with the given future; it should only be used for long-running tasks.
    pub fn spawn<T: Future<Output = ()> + Send + 'static>(&self, future: T) {
        self.handles.lock().push(tokio::spawn(future));
    }
}

#[async_trait]
impl<N: Network, C: ConsensusStorage<N>> NodeInterface<N> for Validator<N, C> {
    /// Shuts down the node.
    async fn shut_down(&self) {
        info!("Shutting down...");

        // Shut down the node.
        trace!("Shutting down the node...");

        // Shut down the REST instance.
        if let Some(rest) = &self.rest {
            trace!("Shutting down the REST server...");
            rest.shut_down();
        }

        // Abort the tasks.
        trace!("Shutting down the validator...");
        self.handles.lock().iter().for_each(|handle| handle.abort());

        if let Some(links) = &self.links {
            links.shutdown().await;
        }

        // `Consensus::shut_down` waits for the block sync, and a block of that sync can wait for the build of
        // the record commitments tree.
        crate::stop_commitments_build_during(&self.ledger, async {
            // Shut down the router.
            self.router.shut_down().await;

            // Shut down consensus.
            trace!("Shutting down consensus...");
            self.consensus.shut_down().await;
        })
        .await;

        info!("Node has shut down.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::BuildingLedger;
    use snarkos_node_router::messages::Message;
    use snarkvm::prelude::{
        FromBytes,
        MainnetV0,
        VM,
        store::{
            ConsensusStore,
            helpers::{memory::ConsensusMemory, rocksdb::ConsensusDB},
        },
    };

    use anyhow::bail;
    use rand::SeedableRng;
    use rand_chacha::ChaChaRng;
    use std::str::FromStr;

    type CurrentNetwork = MainnetV0;

    /// Returns a validator on the ledger at `storage_mode`.
    async fn sample_validator(
        genesis: Block<CurrentNetwork>,
        storage_mode: StorageMode,
        allow_history_change: bool,
    ) -> Result<Validator<CurrentNetwork, ConsensusDB<CurrentNetwork>>> {
        Validator::new(
            SocketAddr::from_str("127.0.0.1:0")?,
            Some(SocketAddr::from_str("127.0.0.1:0")?),
            None,
            10,
            RestVerificationLimits::max::<CurrentNetwork, ConsensusDB<CurrentNetwork>>(),
            None,
            false,
            allow_history_change,
            Default::default(),
            Account::from_str("APrivateKey1zkp2oVPTci9kKcUprnbzMwq95Di1MQERpYBhEeqvkrDirK1")?,
            &[],
            &[],
            genesis,
            None,
            storage_mode,
            NodeDataDir::new_test(None),
            false,
            false,
            None,
            Message::<CurrentNetwork>::latest_message_version(),
            LinkOptions::default(),
            None,
            1,
            SignalHandler::new(None),
        )
        .await
    }

    /// Tests that the shutdown of a validator stops the build of the record commitments tree.
    #[tokio::test]
    async fn shut_down_stops_the_commitments_build() -> Result<()> {
        let building = BuildingLedger::new(0).await;
        let mut validator = sample_validator(building.genesis.clone(), StorageMode::new_test(None), false).await?;
        validator.ledger = building.ledger.clone();
        building.check_shut_down_stops_build(validator.shut_down()).await;
        Ok(())
    }

    /// Tests that the shutdown of a validator ends the wait of a block for the record commitments tree.
    #[cfg(feature = "dev-network")]
    #[tokio::test]
    async fn shut_down_ends_a_wait_for_the_commitments_tree() -> Result<()> {
        let building = BuildingLedger::below_v25().await;
        let mut validator = sample_validator(building.genesis.clone(), StorageMode::new_test(None), false).await?;
        validator.ledger = building.ledger.clone();
        building.check_shut_down_ends_wait(validator.shut_down()).await;
        Ok(())
    }

    #[tokio::test]
    async fn test_validator_history_change_requires_one_time_consent() -> Result<()> {
        let genesis = Block::<CurrentNetwork>::from_bytes_le(CurrentNetwork::genesis_bytes())?;
        let storage_mode = StorageMode::new_test(Some(Arc::new(tempfile::tempdir()?)));
        tokio::task::spawn_blocking({
            let genesis = genesis.clone();
            let storage_mode = storage_mode.clone();
            move || -> Result<()> {
                let ledger = Ledger::<CurrentNetwork, ConsensusDB<CurrentNetwork>>::load(genesis, storage_mode)?;
                ledger.vm().finalize_store().configure_history(Vec::new(), true)?;
                ledger.vm().finalize_store().prepare_history_baseline(ledger.latest_height())?;
                Ok(())
            }
        })
        .await??;

        for (allow_history_change, accepted) in [(false, false), (true, true), (false, true)] {
            let result = sample_validator(genesis.clone(), storage_mode.clone(), allow_history_change).await;
            if accepted {
                let validator = result?;
                validator.shut_down().await;
            } else {
                let Err(err) = result else { bail!("Validator accepted existing mapping history without an override") };
                assert!(err.to_string().contains("--allow-history-change"), "{err}");
            }
        }
        Ok(())
    }

    /// A validator that syncs over links gives its block sync to its gateway, whose links fetch
    /// for it: block sync takes one fetcher, so a second is refused.
    #[tokio::test]
    async fn a_validator_that_syncs_over_links_fetches_over_the_links_of_its_gateway() -> Result<()> {
        let (options, data_dir) = (LinkOptions::new(false, true), tempfile::tempdir()?);
        let validator = Validator::<CurrentNetwork, ConsensusMemory<CurrentNetwork>>::new(
            SocketAddr::from_str("127.0.0.1:0")?,
            Some(SocketAddr::from_str("127.0.0.1:0")?),
            None,
            10,
            RestVerificationLimits::max::<CurrentNetwork, ConsensusMemory<CurrentNetwork>>(),
            None,
            false,
            false,
            Default::default(),
            Account::from_str("APrivateKey1zkp2oVPTci9kKcUprnbzMwq95Di1MQERpYBhEeqvkrDirK1")?,
            &[],
            &[],
            Block::from_bytes_le(CurrentNetwork::genesis_bytes())?,
            None,
            StorageMode::new_test(None),
            NodeDataDir::new(data_dir.path().into()),
            false,
            false,
            None,
            Message::<CurrentNetwork>::LINK_MESSAGE_VERSION,
            options,
            None,
            1,
            SignalHandler::new(None),
        )
        .await?;
        let gateway_links = validator.gateway_links().unwrap();
        assert_eq!(gateway_links.options(), options);
        let second = gateway_links.fetch_blocks(&validator.sync, |_, _| {}, Default::default()).unwrap_err();
        assert!(second.to_string().ends_with("Block sync already has a fetcher"), "{second}");
        validator.shut_down().await;
        Ok(())
    }

    /// Use `RUST_MIN_STACK=67108864 cargo test --release profiler` to run this test.
    #[ignore]
    #[tokio::test]
    async fn test_profiler() -> Result<()> {
        // Specify the node attributes.
        let node = SocketAddr::from_str("0.0.0.0:4130").unwrap();
        let rest = SocketAddr::from_str("0.0.0.0:3030").unwrap();
        let storage_mode = StorageMode::Development(0);
        let node_data_dir = NodeDataDir::new_development(CurrentNetwork::ID, 0);
        let dev_txs = true;

        // Initialize an (insecure) fixed RNG.
        let mut rng = ChaChaRng::seed_from_u64(snarkos_utilities::DEVELOPMENT_MODE_RNG_SEED);
        // Initialize the account.
        let account = Account::<CurrentNetwork>::new(&mut rng).unwrap();
        // Initialize a new VM.
        let vm = VM::from(ConsensusStore::<CurrentNetwork, ConsensusMemory<CurrentNetwork>>::open(
            StorageMode::new_test(None),
        )?)?;
        // Initialize the genesis block.
        let genesis = vm.genesis_beacon(account.private_key(), &mut rng)?;

        println!("Initializing validator node...");

        let validator = Validator::<CurrentNetwork, ConsensusMemory<CurrentNetwork>>::new(
            node,
            None,
            Some(rest),
            10,
            RestVerificationLimits::max::<CurrentNetwork, ConsensusMemory<CurrentNetwork>>(),
            None,
            false,
            false,
            Default::default(),
            account,
            &[],
            &[],
            genesis,
            None,
            storage_mode,
            node_data_dir,
            false,
            dev_txs,
            None,
            Message::<CurrentNetwork>::latest_message_version(),
            LinkOptions::default(),
            None,
            1,
            SignalHandler::new(None),
        )
        .await
        .unwrap();

        println!("Loaded validator node with {} blocks", validator.ledger.latest_height(),);

        bail!("\n\nRemember to #[ignore] this test!\n\n")
    }
}
