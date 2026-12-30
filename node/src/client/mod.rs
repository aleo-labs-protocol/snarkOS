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

mod router;

use crate::{
    AuthorityRetention,
    bft::{MAX_BATCH_DELAY, helpers::fmt_id, ledger_service::CoreLedgerService, spawn_blocking},
    cdn::CdnBlockSync,
    traits::NodeInterface,
};

use snarkos_account::Account;
use snarkos_node_bft_ledger_service::{AdmissionClass, AdmissionPolicy, AdmissionPolicyCache};
use snarkos_node_network::{ConnectionMode, NodeType, PeerPoolHandling};
use snarkos_node_rest::{Rest, RestVerificationLimits};
use snarkos_node_router::{
    Heartbeat,
    Inbound,
    Outbound,
    Router,
    Routing,
    messages::{Message, UnconfirmedSolution, UnconfirmedTransaction},
};
use snarkos_node_sync::{AdvanceBlockSyncError, BlockSync, Ping};
use snarkos_node_tcp::{
    P2P,
    protocols::{Disconnect, Handshake, OnConnect, Reading},
};
use snarkos_utilities::{NodeDataDir, SignalHandler, Stoppable, locks::parking_lot::Mutex};

use snarkvm::{
    console::network::Network,
    ledger::{
        Ledger,
        TransactionRootsStatus,
        block::{Block, Header},
        narwhal::Data,
        puzzle::{Puzzle, Solution, SolutionID},
        store::{ConsensusStorage, StorageMode},
    },
    prelude::{ProgramID, ToBytes, VM, block::Transaction},
};

use anyhow::{Context, Result, ensure};
use core::future::Future;
use lru::LruCache;
use std::{
    net::SocketAddr,
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{
            AtomicUsize,
            Ordering::{Acquire, Relaxed},
        },
    },
    time::{Duration, Instant},
};
use tokio::{
    task::JoinHandle,
    time::{sleep, timeout},
};

/// The maximum number of solutions to verify in parallel.
/// Note: worst case memory to verify a solution is 0.5 GiB.
const MAX_PARALLEL_SOLUTION_VERIFICATIONS: usize = 20;
/// The capacity for storing unconfirmed deployments.
/// Note: This is an inbound queue capacity, not a Narwhal-enforced capacity.
const CAPACITY_FOR_DEPLOYMENTS: usize = 1 << 10;
/// The capacity for storing unconfirmed executions.
/// Note: This is an inbound queue capacity, not a Narwhal-enforced capacity.
const CAPACITY_FOR_EXECUTIONS: usize = 1 << 10;
/// The capacity for storing unconfirmed solutions.
/// Note: This is an inbound queue capacity, not a Narwhal-enforced capacity.
const CAPACITY_FOR_SOLUTIONS: usize = 1 << 10;
/// The number of times a client re-checks an unconfirmed transaction whose global state root is not yet
/// known, before dropping it.
const STATE_ROOT_RETRIES: u32 = 3;
/// The delay before a client re-checks an unconfirmed transaction whose global state root is not yet known.
/// A block spans at least one batch round, and a client that is one block behind has typically already
/// requested the block from its peers, so one `MAX_BATCH_DELAY` is enough to receive it.
const STATE_ROOT_RETRY_DELAY: Duration = MAX_BATCH_DELAY;
/// The maximum number of unconfirmed transactions waiting for a re-check of their global state root.
const MAX_STATE_ROOT_RETRIES_WAITING: usize = 1 << 10;
/// The maximum total serialized size, in bytes, of the unconfirmed transactions waiting for a re-check of
/// their global state root.
const MAX_STATE_ROOT_RETRY_BYTES_WAITING: usize = 64 << 20;

/// Transaction details needed for propagation, and the number of times the transaction was re-checked
/// because its global state root was not yet known.
/// We preserve the serialized transaction for faster propagation.
type TransactionContents<N> = (SocketAddr, UnconfirmedTransaction<N>, Transaction<N>, u32);
/// Solution details needed for propagation.
/// We preserve the serialized solution for faster propagation.
type SolutionContents<N> = (SocketAddr, UnconfirmedSolution<N>, Solution<N>);

/// A client node is a full node, capable of querying with the network.
#[derive(Clone)]
pub struct Client<N: Network, C: ConsensusStorage<N>> {
    /// The ledger of the node.
    ledger: Ledger<N, C>,
    /// The router of the node.
    router: Router<N>,
    /// The REST server of the node.
    rest: Option<Rest<N, C, Self>>,
    /// The block synchronization logic.
    sync: Arc<BlockSync<N>>,
    /// The genesis block.
    genesis: Block<N>,
    /// The puzzle.
    puzzle: Puzzle<N>,
    /// The unconfirmed solutions queue.
    solution_queue: Arc<Mutex<LruCache<SolutionID<N>, SolutionContents<N>>>>,
    /// The unconfirmed deployments queue.
    deploy_queue: Arc<Mutex<LruCache<N::TransactionID, TransactionContents<N>>>>,
    /// The unconfirmed executions queue.
    execute_queue: Arc<Mutex<LruCache<N::TransactionID, TransactionContents<N>>>>,
    /// The amount of solutions currently being verified.
    num_verifying_solutions: Arc<AtomicUsize>,
    /// The amount of deployments currently being verified.
    num_verifying_deploys: Arc<AtomicUsize>,
    /// The amount of executions currently being verified.
    num_verifying_executions: Arc<AtomicUsize>,
    /// The number of unconfirmed transactions waiting for a re-check of their global state root.
    num_state_root_retries_waiting: Arc<AtomicUsize>,
    /// The total serialized size of the unconfirmed transactions waiting for a re-check of their global state root.
    num_state_root_retry_bytes_waiting: Arc<AtomicUsize>,
    /// The spawned handles.
    pub(crate) handles: Arc<Mutex<Vec<JoinHandle<()>>>>,
    /// Keeps track of sending pings.
    ping: Arc<Ping<N>>,
    /// The signal handling logic.
    signal_handler: Arc<SignalHandler>,
    /// The deployment freeze policy, read at most once per block.
    admission_policy: Arc<AdmissionPolicyCache<N>>,
}

impl<N: Network, C: ConsensusStorage<N>> Client<N, C> {
    /// Initializes a new client node.
    pub async fn new(
        node_ip: SocketAddr,
        rest_ip: Option<SocketAddr>,
        rest_rps: u32,
        rest_verification_limits: RestVerificationLimits,
        history_api_url: Option<String>,
        history_json: bool,
        history_programs: Vec<ProgramID<N>>,
        archival: bool,
        allow_history_change: bool,
        authority_retention: AuthorityRetention,
        account: Account<N>,
        trusted_peers: &[SocketAddr],
        genesis: Block<N>,
        cdn: Option<http::Uri>,
        storage_mode: StorageMode,
        node_data_dir: NodeDataDir,
        trusted_peers_only: bool,
        dev: Option<u16>,
        signal_handler: Arc<SignalHandler>,
    ) -> Result<Self> {
        // Initialize the ledger.
        let ledger = {
            let storage_mode = storage_mode.clone();
            let genesis = genesis.clone();

            spawn_blocking!(Ledger::<N, C>::load_with_options(
                genesis,
                storage_mode,
                authority_retention.load_options()
            ))
        }
        .with_context(|| "Failed to initialize the ledger")?;

        // Later blocks finalized by this node are written as JSON beside the ledger.
        if history_json {
            ledger.vm().finalize_store().set_record_history_json(true);
        }
        let (warning, coverage_dropped) = ledger
            .vm()
            .finalize_store()
            .configure_history(history_programs.clone(), archival)
            .with_context(|| "Failed to configure program history")?;
        ensure!(
            !coverage_dropped || allow_history_change,
            "{} Restart with `--allow-history-change` to accept reduced coverage.",
            warning.as_deref().unwrap_or("Program history coverage would shrink.")
        );
        if let Some(warning) = warning {
            warn!("{warning}");
        }
        let history_coverage = if archival {
            "all programs".to_string()
        } else if history_programs.is_empty() {
            "off".to_string()
        } else {
            history_programs.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
        };
        let height = ledger.latest_height();
        info!("Preparing program history at block {height} (coverage: {history_coverage})...");
        let started = Instant::now();
        // The baseline copies every mapping value of each newly covered program.
        {
            let ledger = ledger.clone();
            spawn_blocking!(ledger.vm().finalize_store().prepare_history_baseline(ledger.latest_height()))
        }
        .with_context(|| "Failed to prepare program history")?;
        info!("Program history prepared at block {height} in {:.2?}", started.elapsed());

        // Initialize the ledger service.
        let ledger_service = Arc::new(CoreLedgerService::<N, C>::new(ledger.clone(), signal_handler.clone()));
        // Initialize the node router.
        let router = Router::new(
            node_ip,
            NodeType::Client,
            account,
            ledger_service.clone(),
            trusted_peers,
            Self::MAXIMUM_NUMBER_OF_PEERS as u16,
            trusted_peers_only,
            node_data_dir.clone(),
            dev.is_some(),
        )
        .await?;

        // Initialize the sync module.
        let sync = Arc::new(
            BlockSync::new(ledger_service.clone(), ConnectionMode::Router).with_trusted_peers_only(trusted_peers_only),
        );

        // Set up the ping logic.
        let locators = sync.get_block_locators()?;
        let ping = Arc::new(Ping::new(router.clone(), locators));

        // Initialize the node.
        let mut node = Self {
            ledger: ledger.clone(),
            router,
            rest: None,
            sync: sync.clone(),
            genesis,
            ping,
            puzzle: ledger.puzzle().clone(),
            solution_queue: Arc::new(Mutex::new(LruCache::new(NonZeroUsize::new(CAPACITY_FOR_SOLUTIONS).unwrap()))),
            deploy_queue: Arc::new(Mutex::new(LruCache::new(NonZeroUsize::new(CAPACITY_FOR_DEPLOYMENTS).unwrap()))),
            execute_queue: Arc::new(Mutex::new(LruCache::new(NonZeroUsize::new(CAPACITY_FOR_EXECUTIONS).unwrap()))),
            num_verifying_solutions: Default::default(),
            num_verifying_deploys: Default::default(),
            num_verifying_executions: Default::default(),
            num_state_root_retries_waiting: Default::default(),
            num_state_root_retry_bytes_waiting: Default::default(),
            handles: Default::default(),
            signal_handler: signal_handler.clone(),
            admission_policy: ledger_service.admission_policy_cache().clone(),
        };

        // Perform sync with CDN (if enabled).
        let cdn_sync = cdn.map(|base_url| {
            trace!("CDN sync is enabled");
            Arc::new(CdnBlockSync::new(base_url, ledger.clone(), signal_handler))
        });

        // Initialize the REST server.
        if let Some(rest_ip) = rest_ip {
            node.rest = Some(
                Rest::start(
                    rest_ip,
                    rest_rps,
                    history_api_url,
                    None,
                    ledger.clone(),
                    Arc::new(node.clone()),
                    cdn_sync.clone(),
                    sync,
                    rest_verification_limits,
                    node.admission_policy.clone(),
                )
                .await?,
            );
        }

        // Set up everything else after CDN sync is done.
        let cdn_fallback =
            match crate::finish_cdn_sync(cdn_sync, &ledger, &node.sync, &node.ping, &node.signal_handler).await {
                Ok(cdn_fallback) => cdn_fallback,
                Err(error) => {
                    crate::log_clean_error(&storage_mode);
                    node.shut_down().await;
                    return Err(error);
                }
            };

        // Initialize the routing.
        node.initialize_routing().await;
        // Initialize the sync module.
        node.initialize_sync();
        node.spawn(crate::monitor_stuck_sync(node.sync.clone(), node.signal_handler.clone(), cdn_fallback));
        // Initialize solution verification.
        node.initialize_solution_verification();
        // Initialize deployment verification.
        node.initialize_deploy_verification();
        // Initialize execution verification.
        node.initialize_execute_verification();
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
}

/// Sync-specific code.
impl<N: Network, C: ConsensusStorage<N>> Client<N, C> {
    /// The maximum time to wait for peer updates before timing out and attempting to issue new requests.
    /// This only exists as a fallback for the (unlikely) case a task does not get notified about updates.
    const MAX_SYNC_INTERVAL: Duration = Duration::from_secs(30);

    /// Spawns the tasks that performs the syncing logic for this client.
    fn initialize_sync(&self) {
        // Start the block request generation loop (outgoing).
        let self_ = self.clone();
        self.spawn(async move {
            let mut next_request_slot = None;
            while !self_.signal_handler.is_stopped() {
                // Wait for peer updates, a peer's block request limit to allow a request, or timeout.
                let deadline = Instant::now() + Self::MAX_SYNC_INTERVAL;
                let deadline = next_request_slot.map_or(deadline, |slot: Instant| slot.min(deadline));
                let _ = tokio::time::timeout_at(deadline.into(), self_.sync.wait_for_peer_update()).await;

                // Perform the sync routine.
                next_request_slot = self_.try_issuing_block_requests().await;
            }

            info!("Stopped block request generation");
        });

        // Start the block response processing loop (incoming).
        let self_ = self.clone();
        self.spawn(async move {
            while !self_.signal_handler.is_stopped() {
                // Wait until there is something to do or until the timeout.
                let _ = timeout(Self::MAX_SYNC_INTERVAL, self_.sync.wait_for_block_responses()).await;

                // Perform the sync routine.
                self_.try_advancing_block_synchronization().await;

                // We perform no additional rate limiting here as
                // requests are already rate-limited.
            }

            debug!("Stopped block response processing");
        });
    }

    /// Client-side version of [`snarkvm_node_bft::Sync::try_advancing_block_synchronization`].
    async fn try_advancing_block_synchronization(&self) {
        let height = self.ledger.latest_height();
        let has_new_blocks = match self.sync.try_advancing_block_synchronization().await {
            Ok(val) => val,
            Err(err) => {
                error!("Block synchronization failed - {err}");
                if let AdvanceBlockSyncError::InvalidBlock { peer_ip, .. } = err {
                    self.router().ip_ban_peer(peer_ip, Some(&err.to_string()));
                }
                // The pass can advance the ledger before it fails.
                self.ledger.latest_height() > height
            }
        };

        // If there are new blocks, we need to update the block locators.
        if has_new_blocks {
            match self.sync.get_block_locators() {
                Ok(locators) => self.ping.update_block_locators(locators),
                Err(err) => error!("Failed to get block locators: {err}"),
            }
        }
    }

    /// Client-side version of `snarkvm_node_bft::Sync::try_block_sync()`.
    async fn try_issuing_block_requests(&self) -> Option<Instant> {
        self.sync.try_issuing_block_requests(self.router()).await
    }

    /// Initializes solution verification.
    fn initialize_solution_verification(&self) {
        // Start the solution verification loop.
        let node = self.clone();
        self.spawn(async move {
            loop {
                // If the Ctrl-C handler registered the signal, stop the node.
                if node.signal_handler.is_stopped() {
                    info!("Shutting down solution verification");
                    break;
                }

                // From the solution cutoff before V25, which retires the prover puzzle, solutions are
                // neither verified nor relayed, so discard the queued solutions.
                if node.router.ledger().is_solution_cutoff_reached() {
                    node.solution_queue.lock().clear();
                }

                // Determine if the queue contains txs to verify.
                let queue_is_empty = node.solution_queue.lock().is_empty();
                // Determine if our verification counter has space to verify new solutions.
                let counter_is_full = node.num_verifying_solutions.load(Acquire) >= MAX_PARALLEL_SOLUTION_VERIFICATIONS;

                // Sleep to allow the queue to be filled or solutions to be validated.
                if queue_is_empty || counter_is_full {
                    sleep(Duration::from_millis(50)).await;
                    continue;
                }

                // Try to verify solutions.
                let mut solution_queue = node.solution_queue.lock();
                while let Some((_, (peer_ip, serialized, solution))) = solution_queue.pop_lru() {
                    // Increment the verification counter.
                    let previous_counter = node.num_verifying_solutions.fetch_add(1, Relaxed);
                    let _node = node.clone();
                    // For each solution, spawn a task to verify it.
                    tokio::task::spawn_blocking(move || {
                        // Check if the prover has reached their solution limit.
                        // While snarkVM will ultimately abort any excess solutions for safety, performing this check
                        // here prevents the to-be aborted solutions from propagating through the network.
                        let prover_address = solution.address();
                        if _node.ledger.is_solution_limit_reached(&prover_address, 0) {
                            debug!("Invalid Solution '{}' - Prover '{prover_address}' has reached their solution limit for the current epoch", fmt_id(solution.id()));
                        } else if let Ok(epoch_hash) = _node.ledger.latest_epoch_hash() {
                            // Retrieve the latest proof target.
                            let proof_target = _node.ledger.latest_block().header().proof_target();
                            // Ensure that the solution is valid for the given epoch.
                            let is_valid = _node.puzzle.check_solution(&solution, epoch_hash, proof_target);
                            #[cfg(feature = "metrics")]
                            snarkos_node_metrics::record_solution_check("client_relay", is_valid.is_ok());

                            match is_valid {
                                // The solution cutoff can be reached while the check runs, and from it
                                // solutions are not relayed.
                                Ok(()) if _node.router.ledger().is_solution_cutoff_reached() => {
                                    trace!(
                                        "Dropping solution '{}' - past the solution cutoff of the prover puzzle",
                                        fmt_id(solution.id())
                                    );
                                }
                                // If the solution is valid, propagate the `UnconfirmedSolution`.
                                Ok(()) => {
                                    let message = Message::UnconfirmedSolution(serialized);
                                    // Propagate the "UnconfirmedSolution".
                                    _node.propagate(message, &[peer_ip]);
                                    #[cfg(feature = "metrics")]
                                    snarkos_node_metrics::increment_counter_1(
                                        snarkos_node_metrics::router::UNCONFIRMED_SOLUTIONS_PROPAGATED,
                                        "site",
                                        "client_verified",
                                    );
                                }
                                // If error occurs after the first 10 blocks of the epoch, log it as a warning, otherwise ignore.
                                Err(error) => {
                                    if _node.ledger.latest_height() % N::NUM_BLOCKS_PER_EPOCH > 10 {
                                        debug!("Failed to verify the solution from peer_ip {peer_ip} - {error}")
                                    }
                                }
                            }
                        } else {
                            warn!("Failed to retrieve the latest epoch hash.");
                        }
                        // Decrement the verification counter.
                        _node.num_verifying_solutions.fetch_sub(1, Relaxed);
                    });
                    // If we are already at capacity, don't verify more solutions.
                    if previous_counter + 1 >= MAX_PARALLEL_SOLUTION_VERIFICATIONS {
                        break;
                    }
                }
            }
        });
    }

    /// Initializes deploy verification.
    fn initialize_deploy_verification(&self) {
        // Start the deploy verification loop.
        let node = self.clone();
        self.spawn(async move {
            loop {
                // If the Ctrl-C handler registered the signal, stop the node.
                if node.signal_handler.is_stopped() {
                    info!("Shutting down deployment verification");
                    break;
                }

                // Determine if the queue contains txs to verify.
                let queue_is_empty = node.deploy_queue.lock().is_empty();
                // Determine if our verification counter has space to verify new txs.
                let counter_is_full =
                    node.num_verifying_deploys.load(Acquire) >= VM::<N, C>::MAX_PARALLEL_DEPLOY_VERIFICATIONS;

                // Sleep to allow the queue to be filled or transactions to be validated.
                if queue_is_empty || counter_is_full {
                    sleep(Duration::from_millis(50)).await;
                    continue;
                }

                // Try to verify deployments.
                while let Some((_, contents)) = node.deploy_queue.lock().pop_lru() {
                    // Increment the verification counter.
                    let previous_counter = node.num_verifying_deploys.fetch_add(1, Relaxed);
                    let _node = node.clone();
                    // For each deployment, spawn a task to verify it.
                    tokio::task::spawn_blocking(move || {
                        let peer_ip = contents.0;
                        // Drop a deployment queued before a freeze or a proof disable passed: it is neither
                        // verified nor propagated. Peers turn away a deployment relayed as the vote passes.
                        if let Err(error) =
                            _node.admission_policy.policy(&_node.ledger).check(AdmissionClass::Deployment)
                        {
                            debug!("Dropping a deployment from peer_ip {peer_ip} - {error}");
                            _node.num_verifying_deploys.fetch_sub(1, Relaxed);
                            return;
                        }
                        // Check if the state root is in the ledger; if not, re-check later, or drop.
                        let Some((_, serialized, transaction, _)) = _node.take_with_known_roots(
                            &_node.deploy_queue,
                            &_node.num_verifying_deploys,
                            "deployment",
                            contents,
                        ) else {
                            return;
                        };
                        // Check the deployment.
                        #[cfg(feature = "metrics")]
                        let timer = snarkos_node_metrics::TransactionCheckTimer::start("client_relay", &transaction);
                        let result = _node.ledger.check_transaction_basic(&transaction, None, &mut rand::rng());
                        #[cfg(feature = "metrics")]
                        timer.finish(&result);
                        match result {
                            Ok(_) => {
                                // Propagate the `UnconfirmedTransaction`.
                                _node.propagate(Message::UnconfirmedTransaction(serialized), &[peer_ip]);
                                #[cfg(feature = "metrics")]
                                snarkos_node_metrics::increment_counter_1(
                                    snarkos_node_metrics::router::UNCONFIRMED_TRANSACTIONS_PROPAGATED,
                                    "site",
                                    "client_verified",
                                );
                            }
                            Err(error) => {
                                debug!("Failed to verify the deployment from peer_ip {peer_ip} - {error}");
                            }
                        }
                        // Decrement the verification counter.
                        _node.num_verifying_deploys.fetch_sub(1, Relaxed);
                    });
                    // If we are already at capacity, don't verify more deployments.
                    if previous_counter + 1 >= VM::<N, C>::MAX_PARALLEL_DEPLOY_VERIFICATIONS {
                        break;
                    }
                }
            }
        });
    }

    /// Initializes execute verification.
    fn initialize_execute_verification(&self) {
        // Start the execute verification loop.
        let node = self.clone();
        self.spawn(async move {
            loop {
                // If the Ctrl-C handler registered the signal, stop the node.
                if node.signal_handler.is_stopped() {
                    info!("Shutting down execution verification");
                    break;
                }

                // Determine if the queue contains txs to verify.
                let queue_is_empty = node.execute_queue.lock().is_empty();
                // Determine if our verification counter has space to verify new txs.
                let counter_is_full =
                    node.num_verifying_executions.load(Acquire) >= VM::<N, C>::MAX_PARALLEL_EXECUTE_VERIFICATIONS;

                // Sleep to allow the queue to be filled or transactions to be validated.
                if queue_is_empty || counter_is_full {
                    sleep(Duration::from_millis(50)).await;
                    continue;
                }

                // Try to verify executions.
                while let Some((_, contents)) = node.execute_queue.lock().pop_lru() {
                    // Increment the verification counter.
                    let previous_counter = node.num_verifying_executions.fetch_add(1, Relaxed);
                    let _node = node.clone();
                    // For each execution, spawn a task to verify it.
                    tokio::task::spawn_blocking(move || {
                        let peer_ip = contents.0;
                        // Drop an execution queued before a proof disable passed: it is neither verified nor
                        // propagated. A transaction without a proof in this queue is verified and propagated.
                        if let Err(error) =
                            AdmissionClass::of(&contents.2).check(|| _node.admission_policy.policy(&_node.ledger))
                        {
                            debug!("Dropping an execution from peer_ip {peer_ip} - {error}");
                            _node.num_verifying_executions.fetch_sub(1, Relaxed);
                            return;
                        }
                        // Check if the state roots are in the ledger; if not, re-check later, or drop.
                        let Some((_, serialized, transaction, _)) = _node.take_with_known_roots(
                            &_node.execute_queue,
                            &_node.num_verifying_executions,
                            "execution",
                            contents,
                        ) else {
                            return;
                        };
                        // Check the execution.
                        #[cfg(feature = "metrics")]
                        let timer = snarkos_node_metrics::TransactionCheckTimer::start("client_relay", &transaction);
                        let result = _node.ledger.check_transaction_basic(&transaction, None, &mut rand::rng());
                        #[cfg(feature = "metrics")]
                        timer.finish(&result);
                        match result {
                            Ok(_) => {
                                // Propagate the `UnconfirmedTransaction`.
                                _node.propagate(Message::UnconfirmedTransaction(serialized), &[peer_ip]);
                                #[cfg(feature = "metrics")]
                                snarkos_node_metrics::increment_counter_1(
                                    snarkos_node_metrics::router::UNCONFIRMED_TRANSACTIONS_PROPAGATED,
                                    "site",
                                    "client_verified",
                                );
                            }
                            Err(error) => {
                                debug!("Failed to verify the execution from peer_ip {peer_ip} - {error}");
                            }
                        }
                        // Decrement the verification counter.
                        _node.num_verifying_executions.fetch_sub(1, Relaxed);
                    });
                    // If we are already at capacity, don't verify more executions.
                    if previous_counter + 1 >= VM::<N, C>::MAX_PARALLEL_EXECUTE_VERIFICATIONS {
                        break;
                    }
                }
            }
        });
    }

    /// Looks up the roots of a transaction that a verification loop took from `queue`, and returns the transaction
    /// if the ledger knows them. Otherwise it releases the verification slot in `num_verifying` and returns
    /// `None`. A transaction with a root of a kind that the next block does not accept is dropped without a
    /// re-check. A transaction with a root that is not yet known, or whose lookup fails, is checked again later,
    /// or dropped (see [`Self::retry_unknown_state_root`]).
    fn take_with_known_roots(
        &self,
        queue: &Arc<Mutex<LruCache<N::TransactionID, TransactionContents<N>>>>,
        num_verifying: &AtomicUsize,
        kind: &str,
        contents: TransactionContents<N>,
    ) -> Option<TransactionContents<N>> {
        let status = self.ledger.transaction_roots_status(&contents.2);
        if matches!(status, Ok(TransactionRootsStatus::Known)) {
            return Some(contents);
        }
        num_verifying.fetch_sub(1, Relaxed);
        let (peer_ip, attempts) = (contents.0, contents.3);
        if matches!(status, Ok(TransactionRootsStatus::WrongKind)) {
            debug!(
                "Dropping {kind} from peer_ip {peer_ip}: it has a root of a kind that the next block does not accept"
            );
        } else if !self.retry_unknown_state_root(queue, contents) {
            debug!(
                "Dropping {kind} from peer_ip {peer_ip}: global state root unknown after {attempts} re-checks, or too many waiting"
            );
        }
        None
    }

    /// Puts a transaction whose global state root is not yet known back into its queue after
    /// `STATE_ROOT_RETRY_DELAY`, with its attempt count incremented, so the verification loop checks it
    /// again. Returns `false`, and leaves the transaction dropped, once it has been re-checked
    /// `STATE_ROOT_RETRIES` times, or if `MAX_STATE_ROOT_RETRIES_WAITING` transactions or
    /// `MAX_STATE_ROOT_RETRY_BYTES_WAITING` bytes are waiting already.
    /// A transaction that is due when its queue is full is dropped too, rather than evict a newer one.
    ///
    /// The caller has released its verification slot; the wait holds none.
    fn retry_unknown_state_root(
        &self,
        queue: &Arc<Mutex<LruCache<N::TransactionID, TransactionContents<N>>>>,
        (peer_ip, serialized, transaction, attempts): TransactionContents<N>,
    ) -> bool {
        if attempts >= STATE_ROOT_RETRIES {
            return false;
        }
        // A transaction that cannot be serialized counts as too large to wait.
        let size = match &serialized.transaction {
            Data::Buffer(bytes) => bytes.len(),
            Data::Object(transaction) => transaction.to_bytes_le().map_or(usize::MAX, |bytes| bytes.len()),
        };
        let waiting = self.num_state_root_retries_waiting.clone();
        let waiting_bytes = self.num_state_root_retry_bytes_waiting.clone();
        let fits = waiting_bytes
            .fetch_update(Relaxed, Relaxed, |num_bytes| {
                num_bytes.checked_add(size).filter(|total| *total <= MAX_STATE_ROOT_RETRY_BYTES_WAITING)
            })
            .is_ok();
        if !fits {
            return false;
        }
        if waiting.fetch_add(1, Relaxed) >= MAX_STATE_ROOT_RETRIES_WAITING {
            waiting.fetch_sub(1, Relaxed);
            waiting_bytes.fetch_sub(size, Relaxed);
            return false;
        }
        let transaction_id = transaction.id();
        debug!(
            "Global state root for transaction '{}' from peer_ip {peer_ip} is not yet known, re-checking in {:?} ({}/{})",
            fmt_id(transaction_id),
            STATE_ROOT_RETRY_DELAY,
            attempts + 1,
            STATE_ROOT_RETRIES
        );
        let queue = queue.clone();
        tokio::spawn(async move {
            sleep(STATE_ROOT_RETRY_DELAY).await;
            waiting.fetch_sub(1, Relaxed);
            waiting_bytes.fetch_sub(size, Relaxed);
            let mut queue = queue.lock();
            // The transaction may have arrived again from another peer meanwhile; that entry is kept,
            // as it has fewer attempts behind it.
            if !queue.contains(&transaction_id) && queue.len() < queue.cap().get() {
                queue.put(transaction_id, (peer_ip, serialized, transaction, attempts + 1));
            }
        });
        true
    }

    /// Spawns a task with the given future; it should only be used for long-running tasks.
    pub fn spawn<T: Future<Output = ()> + Send + 'static>(&self, future: T) {
        self.handles.lock().push(tokio::spawn(future));
    }
}

#[async_trait]
impl<N: Network, C: ConsensusStorage<N>> NodeInterface<N> for Client<N, C> {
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
        trace!("Shutting down the client...");
        self.handles.lock().iter().for_each(|handle| handle.abort());

        // Shut down the router. The abort of a sync task does not end the check or the advance of a block that
        // waits for the record commitments tree, but the stop of the build does.
        crate::stop_commitments_build_during(&self.ledger, self.router.shut_down()).await;

        info!("Node has shut down.");
    }
}

#[cfg(test)]
mod tests {
    use super::{router::tests::sample_client_with, *};
    use crate::tests::BuildingLedger;

    use snarkvm::{
        ledger::{
            block::{Execution, Fee, InclusionRoot},
            store::helpers::memory::ConsensusMemory,
            test_helpers::{sample_deployment_transaction, sample_execution_transaction_with_fee},
        },
        prelude::{Field, FromBytes, MainnetV0, TestRng, Uniform},
    };

    type CurrentNetwork = MainnetV0;

    /// Returns the deployment or the execution with the given root for its execution and its fee.
    fn with_root(
        transaction: Transaction<CurrentNetwork>,
        root: InclusionRoot<CurrentNetwork>,
    ) -> Transaction<CurrentNetwork> {
        let with_root =
            |fee: Fee<CurrentNetwork>| Fee::from_unchecked(fee.transition().clone(), root, fee.authorization().clone());
        match transaction {
            Transaction::Deploy(_, _, owner, deployment, fee) => {
                Transaction::from_deployment(owner, *deployment, with_root(fee)).unwrap()
            }
            Transaction::Execute(_, _, execution, fee) => {
                let execution =
                    Execution::from(execution.transitions().cloned(), root, execution.proof().cloned()).unwrap();
                Transaction::from_execution(execution, fee.map(with_root)).unwrap()
            }
            _ => unreachable!("the samples are a deployment and an execution"),
        }
    }

    /// Looks up the roots of the transaction as its verification loop does after it took the transaction from
    /// its queue. Returns whether the loop goes on to verify the transaction, the change in the number of
    /// verification slots taken, and the change in the number of transactions that wait for a re-check.
    fn take_from_queue<C: ConsensusStorage<CurrentNetwork>>(
        client: &Client<CurrentNetwork, C>,
        transaction: &Transaction<CurrentNetwork>,
    ) -> (bool, isize, isize) {
        let (queue, num_verifying, kind) = match transaction.is_deploy() {
            true => (&client.deploy_queue, &client.num_verifying_deploys, "deployment"),
            false => (&client.execute_queue, &client.num_verifying_executions, "execution"),
        };
        let counts =
            || (num_verifying.load(Relaxed) as isize, client.num_state_root_retries_waiting.load(Relaxed) as isize);
        let before = counts();
        // The loop takes a verification slot before it looks the roots up.
        num_verifying.fetch_add(1, Relaxed);
        let peer_ip = SocketAddr::from(([127, 0, 0, 1], 4130));
        let contents = (peer_ip, UnconfirmedTransaction::from(transaction.clone()), transaction.clone(), 0);
        let is_taken = client.take_with_known_roots(queue, num_verifying, kind, contents).is_some();
        let after = counts();
        // The loop releases the slot of a transaction that it verified.
        if is_taken {
            num_verifying.fetch_sub(1, Relaxed);
        }
        (is_taken, after.0 - before.0, after.1 - before.1)
    }

    /// Tests that a client verifies a deployment and an execution whose roots its ledger knows, checks one with
    /// an unknown global state root again later, and drops one with a root of a kind that the next block does
    /// not accept without a re-check. In the last two cases it releases the verification slot.
    #[tokio::test]
    async fn a_client_drops_a_root_of_the_wrong_kind_without_a_recheck() {
        let genesis = Block::from_bytes_le(CurrentNetwork::genesis_bytes()).unwrap();
        let client = sample_client_with::<ConsensusMemory<CurrentNetwork>>(genesis).await;
        let rng = &mut TestRng::default();
        let known = InclusionRoot::State(client.ledger.latest_state_root());
        let unknown = InclusionRoot::State(Field::<CurrentNetwork>::rand(rng).into());
        // The next block is below `ConsensusVersion::V25`, and accepts a global state root only.
        let wrong_kind = InclusionRoot::Commitments(Field::<CurrentNetwork>::rand(rng).into());

        let deployment = sample_deployment_transaction(2, 0, false, true, rng);
        let execution = sample_execution_transaction_with_fee(true, rng, 0);
        for sample in [deployment, execution] {
            let take = |root| take_from_queue(&client, &with_root(sample.clone(), root));
            assert_eq!(take(known), (true, 1, 0));
            assert_eq!(take(wrong_kind), (false, 0, 0));
            assert_eq!(take(unknown), (false, 0, 1));
        }
        // Nothing went back into a queue at once.
        assert!(client.deploy_queue.lock().is_empty() && client.execute_queue.lock().is_empty());

        client.shut_down().await;
    }

    /// Tests that a client checks a transaction again later while the lookup of its record commitments root
    /// fails, because the ledger still builds its record commitments tree.
    #[cfg(feature = "dev-network")]
    #[tokio::test]
    async fn a_client_checks_a_commitments_root_again_while_the_tree_is_behind() {
        use snarkvm::ledger::store::CommitmentsTreeError;

        let building = BuildingLedger::below_v25().await;
        let mut client = sample_client_with(building.genesis.clone()).await;
        client.ledger = building.ledger.clone();
        let rng = &mut TestRng::default();
        // The next block is the first of `ConsensusVersion::V25`, and accepts a record commitments root.
        let root = InclusionRoot::Commitments(Field::<CurrentNetwork>::rand(rng).into());
        let transaction = with_root(sample_execution_transaction_with_fee(true, rng, 0), root);
        let status = client.ledger.transaction_roots_status(&transaction);
        assert!(matches!(status, Err(CommitmentsTreeError::Behind)), "{status:?}");

        assert_eq!(take_from_queue(&client, &transaction), (false, 0, 1));

        building.check_shut_down_stops_build(client.shut_down()).await;
    }

    /// Tests that the shutdown of a client stops the build of the record commitments tree.
    #[tokio::test]
    async fn shut_down_stops_the_commitments_build() {
        let building = BuildingLedger::new(0).await;
        let mut client = sample_client_with(building.genesis.clone()).await;
        client.ledger = building.ledger.clone();
        building.check_shut_down_stops_build(client.shut_down()).await;
    }

    /// Tests that the shutdown of a client ends the wait of a block for the record commitments tree.
    #[cfg(feature = "dev-network")]
    #[tokio::test]
    async fn shut_down_ends_a_wait_for_the_commitments_tree() {
        let building = BuildingLedger::below_v25().await;
        let mut client = sample_client_with(building.genesis.clone()).await;
        client.ledger = building.ledger.clone();
        building.check_shut_down_ends_wait(client.shut_down()).await;
    }
}
