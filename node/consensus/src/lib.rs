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

mod seen_transactions;
mod transactions_queue;
use seen_transactions::SeenTransactions;
use transactions_queue::{OnVerified, QueueInsertion, Queued, TransactionsQueue};

#[macro_use]
extern crate tracing;

#[cfg(feature = "metrics")]
extern crate snarkos_node_metrics as metrics;

use snarkos_account::Account;
use snarkos_node_bft::{
    BFT,
    MAX_BATCH_DELAY,
    Primary,
    helpers::{
        ConsensusReceiver,
        ConsensusSender,
        PrimaryReceiver,
        PrimarySender,
        Storage as NarwhalStorage,
        fmt_id,
        init_consensus_channels,
        init_primary_channels,
    },
    spawn_blocking,
};
use snarkos_node_bft_ledger_service::{DeploymentsFrozen, LedgerService, check_deployment_not_frozen};
use snarkos_node_bft_storage_service::BFTPersistentStorage;
use snarkos_node_sync::{BlockSync, Ping};
use snarkos_utilities::{
    NodeDataDir,
    locks::parking_lot::{Mutex, RwLock},
};

use snarkvm::{
    ledger::{
        CheckBlockError,
        block::Transaction,
        narwhal::{BatchHeader, Data, Subdag, Transmission, TransmissionID},
        puzzle::{Solution, SolutionID},
        store::StorageMode,
    },
    prelude::*,
    synthesizer::process::aleo_protocol_controls::FreezeWindow,
    utilities::flatten_error,
};

use anyhow::{Context, Result, bail};
use cfg_if::cfg_if;
use indexmap::IndexMap;
use lru::LruCache;
use std::{future::Future, net::SocketAddr, num::NonZeroUsize, sync::Arc};
use tokio::{
    sync::{Notify, Semaphore, oneshot},
    task::JoinHandle,
};

/// The capacity of the queue reserved for deployments.
/// Note: This is an inbound queue capacity, not a Narwhal-enforced capacity.
const CAPACITY_FOR_DEPLOYMENTS: usize = 1 << 10;
/// The capacity of the queue reserved for executions.
/// Note: This is an inbound queue capacity, not a Narwhal-enforced capacity.
const CAPACITY_FOR_EXECUTIONS: usize = 1 << 10;
/// The capacity of the queue reserved for solutions.
/// Note: This is an inbound queue capacity, not a Narwhal-enforced capacity.
const CAPACITY_FOR_SOLUTIONS: usize = 1 << 10;
/// The **suggested** maximum number of deployments in each interval.
/// Note: This is an inbound queue limit, not a Narwhal-enforced limit.
const MAX_DEPLOYMENTS_PER_INTERVAL: usize = 1;
/// The maximum number of fee checks that run at once when transactions are added to the memory pool.
const MAX_PARALLEL_FEE_CHECKS: usize = 16;
/// The maximum number of transactions that wait for a fee check or run one. A transaction over this limit is rejected.
const MAX_PENDING_FEE_CHECKS: usize = 2 * MAX_PARALLEL_FEE_CHECKS;
/// The maximum number of transactions held back until this node learns their global state root.
const MAX_AWAITING_STATE_ROOT: usize = 1 << 10;
/// The maximum total serialized size, in bytes, of the transactions held back until this node learns their
/// global state root.
const MAX_AWAITING_STATE_ROOT_BYTES: usize = 64 << 20;
/// The number of blocks a transaction is held back for an unknown global state root before it is dropped.
const MAX_STATE_ROOT_WAIT_BLOCKS: u32 = 3;

/// What became of a transaction submitted with `Consensus::submit_unconfirmed_transaction`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransactionAdmission {
    /// The transaction is now in the memory pool.
    Inserted,
    /// The transaction is already in the memory pool, or in the BFT on its way to a batch.
    AlreadyQueued,
    /// A transaction with this ID is in the ledger, as accepted, rejected or aborted.
    InLedger,
    /// The memory pool is full, and the transaction's priority fee is too low to evict another.
    PoolFull,
}

/// Where an unconfirmed transaction came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Via {
    /// A peer, by gossip.
    Gossip,
    /// A client of this node, such as the REST API, that checked the transaction's fee.
    Client,
}

/// Transactions held back from the BFT worker until this node learns their global state root.
struct AwaitingStateRoot<N: Network> {
    /// Each transaction whose global state root is unknown, with the block height at which it was held back and
    /// its serialized size.
    entries: Vec<(Queued<N>, u32, usize)>,
    /// Each transaction whose global state root is now known, with its serialized size, in the order the roots
    /// became known. It waits for room in the BFT worker.
    resolved: Vec<(Queued<N>, usize)>,
    /// The number of transactions held back in either list, including any being checked.
    num_entries: usize,
    /// The total serialized size of the transactions held back in either list, including any being checked.
    num_bytes: usize,
    /// The block height at which the entries were last checked, or `None` if the next pass must check them.
    checked_height: Option<u32>,
}

impl<N: Network> Default for AwaitingStateRoot<N> {
    fn default() -> Self {
        Self { entries: Vec::new(), resolved: Vec::new(), num_entries: 0, num_bytes: 0, checked_height: None }
    }
}

impl<N: Network> AwaitingStateRoot<N> {
    /// Holds back the transaction and returns `true`, or drops it and returns `false` if the count or the byte
    /// limit would be exceeded.
    fn push(&mut self, queued: Queued<N>, height: u32, size: usize) -> bool {
        match self.num_entries < MAX_AWAITING_STATE_ROOT && size <= MAX_AWAITING_STATE_ROOT_BYTES - self.num_bytes {
            true => {
                self.num_entries += 1;
                self.num_bytes += size;
                self.entries.push((queued, height, size));
                true
            }
            false => false,
        }
    }

    /// Drops the held-back deployments, including those whose global state root is now known, and returns
    /// their IDs. A deployment taken out to be checked is not here; it is dropped by a later call.
    fn drop_deployments(&mut self) -> Vec<N::TransactionID> {
        let mut dropped = Vec::new();
        let mut num_bytes_dropped = 0;
        let mut keep = |queued: &Queued<N>, size: usize| match queued.transaction.is_deploy() {
            true => {
                dropped.push(queued.transaction.id());
                num_bytes_dropped += size;
                false
            }
            false => true,
        };
        self.entries.retain(|(queued, _, size)| keep(queued, *size));
        self.resolved.retain(|(queued, size)| keep(queued, *size));
        self.num_entries -= dropped.len();
        self.num_bytes -= num_bytes_dropped;
        dropped
    }
}

type BftRunArgs<N> = Arc<Mutex<Option<(ConsensusSender<N>, PrimaryReceiver<N>)>>>;

/// Wrapper around `BFT` that adds additional functionality, such as a mempool.
///
/// Consensus acts as a rate limiter to prevents workers in BFT from being overloaded.
/// Each worker maintains a ready queue (which is essentially also a mempool), but verifies transactions/solutions
/// before enqueuing them.
/// Consensus only passes more transactions/solutions to the BFT layer if its ready queues are not already full.
#[derive(Clone)]
pub struct Consensus<N: Network> {
    /// The ledger.
    ledger: Arc<dyn LedgerService<N>>,
    /// The BFT.
    bft: BFT<N>,
    /// The primary sender.
    primary_sender: PrimarySender<N>,
    /// The unconfirmed solutions queue.
    solutions_queue: Arc<Mutex<LruCache<SolutionID<N>, Solution<N>>>>,
    /// The unconfirmed transactions queue.
    transactions_queue: Arc<RwLock<TransactionsQueue<N>>>,
    /// The recently-seen unconfirmed solutions.
    seen_solutions: Arc<Mutex<LruCache<SolutionID<N>, ()>>>,
    /// The recently-seen unconfirmed transactions.
    seen_transactions: Arc<Mutex<SeenTransactions<N>>>,
    /// The transactions held back until this node learns their global state root.
    awaiting_state_root: Arc<Mutex<AwaitingStateRoot<N>>>,
    /// Bounds the fee checks that run at once.
    fee_check_slots: Arc<Semaphore>,
    /// Bounds the transactions that wait for a fee check or run one.
    pending_fee_checks: Arc<Semaphore>,
    #[cfg(feature = "metrics")]
    transmissions_tracker: Arc<Mutex<metrics::TransmissionTracker<N>>>,
    /// The spawned handles.
    handles: Arc<Mutex<Vec<JoinHandle<()>>>>,
    /// The ping logic.
    ping: Arc<Ping<N>>,
    /// The block sync logic.
    block_sync: Arc<BlockSync<N>>,
    /// Notifies when a block is committed, and relays it to the primary.
    block_commit_notify: Arc<Notify>,
    /// Holds the consensus receiver until [`Self::start_consensus_handlers`] is called.
    consensus_receiver: Arc<Mutex<Option<ConsensusReceiver<N>>>>,
    /// Holds the arguments for `BFT::run` until [`Self::start_consensus_handlers`] is called.
    bft_run_args: BftRunArgs<N>,
}

impl<N: Network> Consensus<N> {
    /// Initializes a new instance of consensus.
    #[allow(clippy::too_many_arguments)]
    pub async fn new(
        account: Account<N>,
        ledger: Arc<dyn LedgerService<N>>,
        block_sync: Arc<BlockSync<N>>,
        ip: Option<SocketAddr>,
        trusted_validators: &[SocketAddr],
        trusted_peers_only: bool,
        storage_mode: StorageMode,
        node_data_dir: NodeDataDir,
        ping: Arc<Ping<N>>,
        dev: Option<u16>,
        proposal_spent_limit_multiplier: u64,
    ) -> Result<Self> {
        // Initialize the primary channels.
        let (primary_sender, primary_receiver) = init_primary_channels::<N>();
        // Initialize the Narwhal transmissions.
        let transmissions = Arc::new(BFTPersistentStorage::open(storage_mode.clone())?);
        // Initialize the Narwhal storage.
        let storage = NarwhalStorage::new(ledger.clone(), transmissions, BatchHeader::<N>::MAX_GC_ROUNDS as u64)
            .with_context(|| "Failed to initialize the BFT storage")?;
        // Initialize the BFT.
        let bft = BFT::new(
            account,
            storage,
            ledger.clone(),
            block_sync.clone(),
            ip,
            trusted_validators,
            trusted_peers_only,
            node_data_dir,
            dev,
            proposal_spent_limit_multiplier,
        )?;
        // Initialize the consensus channels.
        let (consensus_sender, consensus_receiver) = init_consensus_channels();

        // Create a new instance of Consensus.
        let _self = Self {
            ledger,
            bft,
            block_sync,
            primary_sender,
            solutions_queue: Arc::new(Mutex::new(LruCache::new(NonZeroUsize::new(CAPACITY_FOR_SOLUTIONS).unwrap()))),
            transactions_queue: Default::default(),
            seen_solutions: Arc::new(Mutex::new(LruCache::new(NonZeroUsize::new(1 << 16).unwrap()))),
            seen_transactions: Arc::new(Mutex::new(SeenTransactions::new(NonZeroUsize::new(1 << 16).unwrap()))),
            awaiting_state_root: Default::default(),
            fee_check_slots: Arc::new(Semaphore::new(MAX_PARALLEL_FEE_CHECKS)),
            pending_fee_checks: Arc::new(Semaphore::new(MAX_PENDING_FEE_CHECKS)),
            #[cfg(feature = "metrics")]
            // Cover the inbound queues plus transmissions already handed to the BFT: up to
            // `MAX_TRANSMISSIONS_TOLERANCE` in the workers, and as many again in certificates awaiting commit.
            transmissions_tracker: Arc::new(Mutex::new(metrics::TransmissionTracker::new(
                CAPACITY_FOR_DEPLOYMENTS
                    + CAPACITY_FOR_EXECUTIONS
                    + CAPACITY_FOR_SOLUTIONS
                    + 2 * Primary::<N>::MAX_TRANSMISSIONS_TOLERANCE,
            ))),
            handles: Default::default(),
            ping: ping.clone(),
            block_commit_notify: Arc::new(Notify::new()),
            consensus_receiver: Arc::new(Mutex::new(Some(consensus_receiver))),
            bft_run_args: Arc::new(Mutex::new(Some((consensus_sender, primary_receiver)))),
        };

        Ok(_self)
    }

    /// Returns the underlying `BFT` struct.
    pub const fn bft(&self) -> &BFT<N> {
        &self.bft
    }

    pub fn contains_transaction(&self, transaction_id: &N::TransactionID) -> bool {
        self.transactions_queue.read().contains(transaction_id)
    }
}

impl<N: Network> Consensus<N> {
    /// Returns the number of unconfirmed transmissions in the BFT's workers (not in the mempool).
    pub fn num_unconfirmed_transmissions(&self) -> usize {
        self.bft.num_unconfirmed_transmissions()
    }

    /// Returns the number of unconfirmed ratifications in the BFT's workers (not in the mempool).
    pub fn num_unconfirmed_ratifications(&self) -> usize {
        self.bft.num_unconfirmed_ratifications()
    }

    /// Returns the number unconfirmed solutions in the BFT's workers (not in the mempool).
    pub fn num_unconfirmed_solutions(&self) -> usize {
        self.bft.num_unconfirmed_solutions()
    }

    /// Returns the number of unconfirmed transactions.
    pub fn num_unconfirmed_transactions(&self) -> usize {
        self.bft.num_unconfirmed_transactions()
    }
}

impl<N: Network> Consensus<N> {
    /// Returns the unconfirmed transmission IDs.
    pub fn unconfirmed_transmission_ids(&self) -> impl '_ + Iterator<Item = TransmissionID<N>> {
        self.worker_transmission_ids().chain(self.inbound_transmission_ids())
    }

    /// Returns the unconfirmed transmissions.
    pub fn unconfirmed_transmissions(&self) -> impl '_ + Iterator<Item = (TransmissionID<N>, Transmission<N>)> {
        self.worker_transmissions().chain(self.inbound_transmissions())
    }

    /// Returns the unconfirmed solutions.
    pub fn unconfirmed_solutions(&self) -> impl '_ + Iterator<Item = (SolutionID<N>, Data<Solution<N>>)> {
        self.worker_solutions().chain(self.inbound_solutions())
    }

    /// Returns the unconfirmed transactions.
    pub fn unconfirmed_transactions(&self) -> impl '_ + Iterator<Item = (N::TransactionID, Data<Transaction<N>>)> {
        self.worker_transactions().chain(self.inbound_transactions())
    }
}

impl<N: Network> Consensus<N> {
    /// Returns the worker transmission IDs.
    pub fn worker_transmission_ids(&self) -> impl '_ + Iterator<Item = TransmissionID<N>> {
        self.bft.worker_transmission_ids()
    }

    /// Returns the worker transmissions.
    pub fn worker_transmissions(&self) -> impl '_ + Iterator<Item = (TransmissionID<N>, Transmission<N>)> {
        self.bft.worker_transmissions()
    }

    /// Returns the worker solutions.
    pub fn worker_solutions(&self) -> impl '_ + Iterator<Item = (SolutionID<N>, Data<Solution<N>>)> {
        self.bft.worker_solutions()
    }

    /// Returns the worker transactions.
    pub fn worker_transactions(&self) -> impl '_ + Iterator<Item = (N::TransactionID, Data<Transaction<N>>)> {
        self.bft.worker_transactions()
    }
}

impl<N: Network> Consensus<N> {
    /// Returns the transmission IDs in the inbound queue.
    pub fn inbound_transmission_ids(&self) -> impl '_ + Iterator<Item = TransmissionID<N>> {
        self.inbound_transmissions().map(|(id, _)| id)
    }

    /// Returns the transmissions in the inbound queue.
    pub fn inbound_transmissions(&self) -> impl '_ + Iterator<Item = (TransmissionID<N>, Transmission<N>)> {
        self.inbound_transactions()
            .map(|(id, tx)| {
                (
                    TransmissionID::Transaction(id, tx.to_checksum::<N>().unwrap_or_default()),
                    Transmission::Transaction(tx),
                )
            })
            .chain(self.inbound_solutions().map(|(id, solution)| {
                (
                    TransmissionID::Solution(id, solution.to_checksum::<N>().unwrap_or_default()),
                    Transmission::Solution(solution),
                )
            }))
    }

    /// Returns the solutions in the inbound queue.
    pub fn inbound_solutions(&self) -> impl '_ + Iterator<Item = (SolutionID<N>, Data<Solution<N>>)> {
        // Return an iterator over the solutions in the inbound queue.
        self.solutions_queue.lock().clone().into_iter().map(|(id, solution)| (id, Data::Object(solution)))
    }

    /// Returns the transactions in the inbound queue.
    pub fn inbound_transactions(&self) -> impl '_ + Iterator<Item = (N::TransactionID, Data<Transaction<N>>)> {
        // Return an iterator over the deployment and execution transactions in the inbound queue.
        self.transactions_queue.read().transactions().map(|(id, tx)| (id, Data::Object(tx)))
    }
}

impl<N: Network> Consensus<N> {
    /// Adds the given unconfirmed solution to the memory pool, which will then eventually be passed
    /// to the BFT layer for inclusion in a batch.
    pub async fn add_unconfirmed_solution(&self, solution: Solution<N>) -> Result<()> {
        // From the solution cutoff before V25, which retires the prover puzzle, solutions are not accepted.
        if self.ledger.is_solution_cutoff_reached() {
            bail!("Solution '{}' is past the solution cutoff before {}", fmt_id(solution.id()), ConsensusVersion::V25);
        }
        // Calculate the transmission checksum.
        let checksum = Data::<Solution<N>>::Buffer(solution.to_bytes_le()?.into()).to_checksum::<N>()?;
        // Queue the unconfirmed solution.
        {
            let solution_id = solution.id();

            // Check if the transaction was recently seen.
            if self.seen_solutions.lock().put(solution_id, ()).is_some() {
                // If the transaction was recently seen, return early.
                return Ok(());
            }
            // Check if the solution already exists in the ledger.
            if self.ledger.contains_transmission(&TransmissionID::Solution(solution_id, checksum))? {
                bail!("Solution '{}' exists in the ledger (skipping)", fmt_id(solution_id));
            }
            // Add the solution to the memory pool.
            // Note: `push` returns the old entry for a duplicate, or the least recently used entry it evicted.
            let pushed = self.solutions_queue.lock().push(solution_id, solution);
            if matches!(pushed, Some((id, _)) if id == solution_id) {
                bail!("Solution '{}' exists in the memory pool", fmt_id(solution_id));
            }
            #[cfg(feature = "metrics")]
            {
                metrics::increment_counter(metrics::consensus::UNCONFIRMED_SOLUTIONS);
                // An evicted solution can no longer reach a block from this node, so stop tracking it.
                if let Some((evicted_id, _)) = pushed {
                    let evicted = metrics::TrackedId::Solution(evicted_id);
                    metrics::untrack_transmissions(&self.transmissions_tracker, [evicted]);
                }
                metrics::track_transmission(&self.transmissions_tracker, metrics::TrackedId::Solution(solution_id));
            }
            trace!("Received unconfirmed solution '{}' in the queue", fmt_id(solution_id));
        }

        // Try to process the unconfirmed solutions in the memory pool.
        // Not in the caller's task: cancelling the caller would lose the solutions taken from the queue.
        let consensus = self.clone();
        tokio::spawn(async move { consensus.process_unconfirmed_solutions().await }).await?
    }

    /// Processes unconfirmed solutions in the mempool, and passes them to the BFT layer
    /// (if sufficient space is available).
    async fn process_unconfirmed_solutions(&self) -> Result<()> {
        // From the solution cutoff before V25, which retires the prover puzzle, discard the queued solutions.
        if self.ledger.is_solution_cutoff_reached() {
            self.solutions_queue.lock().clear();
            return Ok(());
        }
        // If the memory pool of this node is full, return early.
        let num_unconfirmed_solutions = self.num_unconfirmed_solutions();
        let num_unconfirmed_transmissions = self.num_unconfirmed_transmissions();
        if num_unconfirmed_solutions >= N::MAX_SOLUTIONS
            || num_unconfirmed_transmissions >= Primary::<N>::MAX_TRANSMISSIONS_TOLERANCE
        {
            return Ok(());
        }
        // Retrieve the solutions.
        let solutions = {
            // Determine the available capacity.
            let capacity = N::MAX_SOLUTIONS.saturating_sub(num_unconfirmed_solutions);
            // Acquire the lock on the queue.
            let mut queue = self.solutions_queue.lock();
            // Determine the number of solutions to send.
            let num_solutions = queue.len().min(capacity);
            // Drain the solutions from the queue.
            (0..num_solutions).filter_map(|_| queue.pop_lru().map(|(_, solution)| solution)).collect::<Vec<_>>()
        };
        // Iterate over the solutions.
        for solution in solutions.into_iter() {
            let solution_id = solution.id();
            trace!("Adding unconfirmed solution '{}' to the memory pool...", fmt_id(solution_id));
            // Send the unconfirmed solution to the primary.
            match self.primary_sender.send_unconfirmed_solution(solution_id, Data::Object(solution)).await {
                Ok(true) => {}
                Ok(false) => debug!(
                    "Unable to add unconfirmed solution '{}' to the memory pool. Already exists.",
                    fmt_id(solution_id)
                ),
                Err(err) => {
                    let err = err.context(format!(
                        "Unable to add unconfirmed solution '{}' to the memory pool",
                        fmt_id(solution_id)
                    ));

                    // If the node is synced and the occurs after the first 10 blocks of an epoch, log it as a warning, otherwise trace it.
                    if self.bft.is_synced() && self.ledger.latest_block_height() % N::NUM_BLOCKS_PER_EPOCH > 10 {
                        warn!("{}", flatten_error(err));
                    } else {
                        trace!("{}", flatten_error(err));
                    }
                }
            }
        }
        Ok(())
    }

    /// Returns the deployment freeze window if deployments are frozen for the next block (node policy).
    pub fn deployment_freeze_policy(&self) -> Option<FreezeWindow> {
        self.ledger.deployment_freeze_policy()
    }

    /// Adds the given unconfirmed transaction to the memory pool, which will then eventually be passed
    /// to the BFT layer for inclusion in a batch.
    ///
    /// The fee is checked before the transaction is queued, so a transaction cannot displace another
    /// from the queue on an invalid fee. A valid fee attached to an invalid deployment or execution is
    /// still queued, and fails the BFT worker's full check when it is dequeued.
    ///
    /// The callback runs once the BFT worker has checked the transaction and added it to its ready
    /// queue, so the caller may propagate the transaction. It is dropped if the transaction was
    /// recently seen, is rejected or evicted by the queue, finds too many transactions waiting for a fee
    /// check, fails a check, or its global state root stays unknown to this node, and for a deployment
    /// that a freeze drops. A transaction that is rejected or evicted before a check, whose global state
    /// root stays unknown, or that a freeze drops, is forgotten by the seen cache, so it can be
    /// resubmitted; one that fails a check stays seen.
    pub async fn add_unconfirmed_transaction(
        &self,
        transaction: Transaction<N>,
        on_verified: impl FnOnce() + Send + Sync + 'static,
    ) -> Result<()> {
        // Admit the transaction and, if it entered the queue, try to process the unconfirmed transactions in the
        // memory pool. A task of its own does this, so that a caller that is cancelled cannot leave the transaction
        // seen but not queued, or drop the transactions taken from the queue, or their callbacks.
        let consensus = self.clone();
        tokio::spawn(async move {
            match consensus.admit_unconfirmed_transaction(transaction, Box::new(on_verified)).await? {
                true => consensus.process_unconfirmed_transactions().await,
                false => Ok(()),
            }
        })
        .await?
    }

    /// Adds the given unconfirmed transaction from a peer to the memory pool, or holds it back until this
    /// node knows its global state root (see [`Self::add_unconfirmed_transaction`]).
    ///
    /// This is the gossip path: a transaction seen recently is skipped without error, and every
    /// outcome other than an insertion is an error. Returns `true` if the transaction entered the queue,
    /// and `false` if it was seen recently or is held back.
    async fn admit_unconfirmed_transaction(
        &self,
        transaction: Transaction<N>,
        on_verified: OnVerified,
    ) -> Result<bool> {
        let transaction_id = transaction.id();
        let Some(admission) = self.queue_unconfirmed_transaction(transaction, Via::Gossip, on_verified).await? else {
            // The transaction was seen recently, or is held back.
            return Ok(false);
        };
        match admission {
            TransactionAdmission::Inserted => {
                trace!("Received unconfirmed transaction '{}' in the queue", fmt_id(transaction_id));
                Ok(true)
            }
            TransactionAdmission::AlreadyQueued => {
                bail!("Transaction '{}' exists in the memory pool", fmt_id(transaction_id))
            }
            TransactionAdmission::InLedger => {
                bail!("Transaction '{}' exists in the ledger (skipping)", fmt_id(transaction_id))
            }
            TransactionAdmission::PoolFull => bail!("The memory pool is full"),
        }
    }

    /// Submits a transaction that a client of this node sent, for example over REST, to the memory
    /// pool, and returns what became of it.
    ///
    /// Unlike `add_unconfirmed_transaction`, this does not consult the recently-seen cache, which
    /// deduplicates gossip: a resubmission gets the transaction's current state. Only an inserted
    /// transaction is recorded in that cache, so a transaction rejected for a full pool is evaluated
    /// again when it is resubmitted. It also reports a transaction that has already left the memory
    /// pool for the BFT as `AlreadyQueued`.
    ///
    /// The caller must have checked the transaction's fee; it is not checked again here. The BFT worker checks
    /// the transaction in full before it enters a batch. The callback runs once that check passes, as for
    /// `add_unconfirmed_transaction`; it is dropped unless the transaction is inserted.
    pub async fn submit_unconfirmed_transaction(
        &self,
        transaction: Transaction<N>,
        on_verified: impl FnOnce() + Send + Sync + 'static,
    ) -> Result<TransactionAdmission> {
        let transaction_id = transaction.id();
        let admission = self
            .queue_unconfirmed_transaction(transaction, Via::Client, Box::new(on_verified))
            .await?
            .expect("only the gossip path consults the recently-seen cache or holds a transaction back");
        if admission == TransactionAdmission::Inserted {
            trace!("Received unconfirmed transaction '{}' from a client in the queue", fmt_id(transaction_id));
            // The transaction is in the memory pool, so the caller does not wait for the BFT worker's checks of the
            // transactions taken from it. A task of its own runs them, so that no caller can cancel them.
            let consensus = self.clone();
            tokio::spawn(async move {
                if let Err(err) = consensus.process_unconfirmed_transactions().await {
                    warn!("Failed to process the unconfirmed transactions: {}", flatten_error(err));
                }
            });
        }
        Ok(admission)
    }

    /// Queues the given unconfirmed transaction, and returns what became of it.
    ///
    /// On the gossip path, returns `None` for a transaction seen recently, or held back until this node
    /// knows its global state root. A transaction is seen only with the same bytes, unless the BFT worker
    /// accepted a transaction with its ID: then it is seen with any bytes. An arrival is recorded as seen
    /// only while the memory pool does not hold its ID. Before any proof work, a
    /// transaction the full pool would reject is rejected and forgotten by the seen cache, so it can be
    /// resubmitted; the other transactions seen with its ID stay seen. Then the fee is checked, so a
    /// transaction cannot displace another from the queue on an invalid fee; a transaction that fails
    /// stays seen. The BFT worker can accept a transaction with the same ID during the fee check, so after
    /// it a transaction whose ID is verified is answered `None` as seen, and is not queued. A valid fee
    /// attached to an invalid deployment or execution is still queued, and fails the BFT worker's full
    /// check when it is dequeued.
    async fn queue_unconfirmed_transaction(
        &self,
        transaction: Transaction<N>,
        via: Via,
        on_verified: OnVerified,
    ) -> Result<Option<TransactionAdmission>> {
        let transaction_id = transaction.id();
        let is_deploy = transaction.is_deploy();
        // Turn deployments away while they are frozen, before any other check.
        if is_deploy {
            check_deployment_not_frozen(self.ledger.deployment_freeze_policy()).inspect_err(|_| {
                #[cfg(feature = "metrics")]
                metrics::record_mempool_transaction(
                    metrics::transaction_kind(&transaction),
                    "rejected_deployments_frozen",
                );
            })?;
        }
        // Calculate the transmission checksum.
        let bytes = transaction.to_bytes_le()?;
        let size = bytes.len();
        let checksum = Data::<Transaction<N>>::Buffer(bytes.into()).to_checksum::<N>()?;
        let transmission_id = TransmissionID::Transaction(transaction_id, checksum);
        #[cfg(feature = "metrics")]
        let kind = metrics::transaction_kind(&transaction);

        // Check that the transaction is not a fee transaction.
        if transaction.is_fee() {
            #[cfg(feature = "metrics")]
            metrics::record_mempool_transaction(kind, "rejected_fee_transaction");
            bail!("Transaction '{}' is a fee transaction (skipping)", fmt_id(transaction_id));
        }
        // Read once whether the memory pool holds the transaction ID: the seen check and the queue check below
        // must agree on it.
        let is_queued = self.contains_transaction(&transaction_id);
        // Check if the transaction was recently seen with these bytes, or its ID is verified. While the memory pool
        // holds the ID, the transaction is answered as queued below, and it is not recorded: the queued transaction
        // may have other bytes, which the BFT worker may reject, so this one must be checked if it arrives again
        // after the queue has let go of the ID.
        if via == Via::Gossip {
            let is_seen = {
                let mut seen_transactions = self.seen_transactions.lock();
                if is_queued {
                    seen_transactions.is_seen(&transaction_id, &checksum)
                } else {
                    seen_transactions.insert(transaction_id, checksum, is_deploy)
                }
            };
            if is_seen {
                #[cfg(feature = "metrics")]
                metrics::record_mempool_transaction(kind, "recently_seen");
                return Ok(None);
            }
        }
        // Check if the transaction already exists in the ledger.
        if self.ledger.contains_transmission(&transmission_id)? {
            #[cfg(feature = "metrics")]
            metrics::record_mempool_transaction(kind, "in_ledger");
            return Ok(Some(TransactionAdmission::InLedger));
        }
        // Check that the transaction is not in the mempool, nor, for a client, already in the BFT.
        if is_queued
            || (via == Via::Client
                && self.bft.primary().workers().iter().any(|worker| worker.contains_transmission(transmission_id)))
        {
            #[cfg(feature = "metrics")]
            metrics::record_mempool_transaction(kind, "already_queued");
            return Ok(Some(TransactionAdmission::AlreadyQueued));
        }
        let priority_fee = transaction.priority_fee_amount()?;
        let transaction = match via {
            Via::Client => transaction,
            Via::Gossip => {
                // Before any proof work, check that the memory pool would admit the transaction.
                if !self.transactions_queue.read().would_admit(transaction.is_execute(), priority_fee) {
                    self.seen_transactions.lock().forget_copy(&transaction_id, &checksum);
                    #[cfg(feature = "metrics")]
                    {
                        metrics::record_mempool_transaction(kind, "rejected_pool_full");
                        metrics::increment_counter(metrics::consensus::DROPPED_TRANSACTIONS);
                    }
                    return Ok(Some(TransactionAdmission::PoolFull));
                }
                // Hold back a transaction whose global state root this node does not know yet: its fee check
                // would fail. The BFT worker checks it in full once this node knows the root.
                if !self.knows_state_roots(&transaction) {
                    #[cfg(feature = "metrics")]
                    metrics::record_mempool_transaction(kind, "awaiting_state_root");
                    self.await_state_root(Queued { transaction, checksum, on_verified }, size);
                    return Ok(None);
                }
                // Reject the transaction if too many wait for a fee check. It is forgotten by the seen cache, so it
                // can be resubmitted.
                let Ok(_pending_fee_check) = self.pending_fee_checks.try_acquire() else {
                    self.seen_transactions.lock().forget_copy(&transaction_id, &checksum);
                    #[cfg(feature = "metrics")]
                    metrics::record_mempool_transaction(kind, "rejected_fee_checks_busy");
                    bail!("Too many transactions wait for a fee check");
                };
                match self.check_fee(transaction).await {
                    Ok(transaction) => transaction,
                    // A freeze passed while the admission waited for its fee check. Forget the deployment, so it
                    // can be sent again after the thaw.
                    Err(err) if DeploymentsFrozen::is_in(&err) => {
                        self.forget_frozen_deployment(transaction_id);
                        #[cfg(feature = "metrics")]
                        metrics::record_mempool_transaction(kind, "rejected_deployments_frozen");
                        return Err(err);
                    }
                    Err(err) => {
                        #[cfg(feature = "metrics")]
                        metrics::record_mempool_transaction(kind, "rejected_invalid_fee");
                        return Err(err);
                    }
                }
            }
        };
        // Check again if the ID is verified: the arrival passed the seen check before its fee check, and the BFT
        // worker may have accepted a transaction with the ID since then. Hazard: this check and the insertion
        // below are not atomic, so the worker can still accept one between them, and this one is then queued.
        if via == Via::Gossip && self.seen_transactions.lock().is_verified(&transaction_id) {
            #[cfg(feature = "metrics")]
            metrics::record_mempool_transaction(kind, "recently_seen");
            return Ok(None);
        }
        // Add the transaction to the memory pool, with its callback. The queue decides capacity again.
        let insertion =
            self.transactions_queue.write().insert(transaction_id, transaction, checksum, priority_fee, on_verified);
        #[cfg(feature = "metrics")]
        metrics::record_mempool_transaction(kind, match insertion {
            Ok(QueueInsertion::Inserted | QueueInsertion::InsertedWithEviction(..)) => "accepted",
            Ok(QueueInsertion::Duplicate | QueueInsertion::IdTaken) => "already_queued",
            // The queue returns an error only when it is full.
            Err(_) => "rejected_pool_full",
        });
        // Forget the evicted transaction, so it can be resubmitted: the BFT worker never checked it. The other
        // copies seen under its ID stay seen, and a verified ID stays verified.
        if let Ok(QueueInsertion::InsertedWithEviction(evicted_id, evicted_checksum)) = insertion {
            self.seen_transactions.lock().forget_copy(&evicted_id, &evicted_checksum);
            #[cfg(feature = "metrics")]
            metrics::untrack_transmissions(&self.transmissions_tracker, [metrics::TrackedId::Transaction(evicted_id)]);
        }
        match insertion {
            Ok(QueueInsertion::Inserted | QueueInsertion::InsertedWithEviction(..)) => {
                #[cfg(feature = "metrics")]
                {
                    metrics::increment_counter(metrics::consensus::UNCONFIRMED_TRANSACTIONS);
                    metrics::track_transmission(
                        &self.transmissions_tracker,
                        metrics::TrackedId::Transaction(transaction_id),
                    );
                }
                if via == Via::Client {
                    self.seen_transactions.lock().insert(transaction_id, checksum, is_deploy);
                }
                Ok(Some(TransactionAdmission::Inserted))
            }
            // The queue holds these bytes, which were counted and tracked when they were queued. They stay seen.
            Ok(QueueInsertion::Duplicate) => Ok(Some(TransactionAdmission::AlreadyQueued)),
            // The queue holds other bytes under the ID, which the BFT worker may reject. Forget this copy, so that it
            // is checked if it arrives again after the queue has let go of the ID.
            Ok(QueueInsertion::IdTaken) => {
                if via == Via::Gossip {
                    self.seen_transactions.lock().forget_copy(&transaction_id, &checksum);
                }
                Ok(Some(TransactionAdmission::AlreadyQueued))
            }
            // The queue returns an error only when it is full. Forget the transaction, so it can be resubmitted.
            Err(_) => {
                if via == Via::Gossip {
                    self.seen_transactions.lock().forget_copy(&transaction_id, &checksum);
                }
                Ok(Some(TransactionAdmission::PoolFull))
            }
        }
    }

    /// Processes unconfirmed transactions in the mempool, and passes them to the BFT layer
    /// (if sufficient space is available).
    async fn process_unconfirmed_transactions(&self) -> Result<()> {
        // Drop the deployments while they are frozen, even when the memory pool is full.
        self.drop_frozen_deployments();
        // If the memory pool of this node is full, return early.
        let num_unconfirmed_transmissions = self.num_unconfirmed_transmissions();
        if num_unconfirmed_transmissions >= Primary::<N>::MAX_TRANSMISSIONS_TOLERANCE {
            return Ok(());
        }
        // Determine the available capacity.
        let capacity = Primary::<N>::MAX_TRANSMISSIONS_TOLERANCE.saturating_sub(num_unconfirmed_transmissions);
        // Retrieve the held-back transactions whose global state root this node now knows, then the queued ones.
        let mut transactions = self.take_awaited_transactions(capacity);
        let capacity = capacity.saturating_sub(transactions.len());
        // Held-back deployments count against the interval's deployment budget.
        let deployment_budget = MAX_DEPLOYMENTS_PER_INTERVAL
            .saturating_sub(transactions.iter().filter(|queued| queued.transaction.is_deploy()).count());
        transactions.extend({
            // Acquire the lock on the transactions queue.
            let mut tx_queue = self.transactions_queue.write();
            // Determine the number of deployments to send. None are sent while deployments are frozen.
            // A deployment queued after the drop above stays queued: the next call drops and forgets it
            // during the freeze, or sends it after the thaw. Sending it would have the worker refuse it
            // while consensus still records it as seen. The policy is read under the queue lock, so a
            // deployment sent here was queued, and recorded as seen, before the freeze, and the first
            // forget for the freeze forgets it.
            let num_deployments = match self.ledger.deployment_freeze_policy() {
                Some(_) => 0,
                None => tx_queue.deployments.len().min(capacity).min(deployment_budget),
            };
            // Determine the number of executions to send.
            let num_executions = tx_queue.executions.len().min(capacity.saturating_sub(num_deployments));
            // Create an iterator which will select interleaved deployments and executions within the capacity.
            // Note: interleaving ensures we will never have consecutive invalid deployments blocking the queue.
            let selector_iter = (0..num_deployments).map(|_| true).interleave((0..num_executions).map(|_| false));
            // Drain the transactions from the queue, interleaving deployments and executions.
            let queued = selector_iter
                .filter_map(
                    |select_deployment| {
                        if select_deployment { tx_queue.deployments.pop() } else { tx_queue.executions.pop() }
                    },
                )
                .map(|(_, queued)| queued)
                .collect_vec();
            #[cfg(feature = "metrics")]
            {
                metrics::gauge(
                    metrics::consensus::DEPLOYMENTS_PRIORITY_QUEUE_SIZE,
                    tx_queue.deployments.priority_len() as f64,
                );
                metrics::gauge(
                    metrics::consensus::DEPLOYMENTS_ZERO_FEE_QUEUE_SIZE,
                    tx_queue.deployments.zero_fee_len() as f64,
                );
                metrics::gauge(
                    metrics::consensus::EXECUTIONS_PRIORITY_QUEUE_SIZE,
                    tx_queue.executions.priority_len() as f64,
                );
                metrics::gauge(
                    metrics::consensus::EXECUTIONS_ZERO_FEE_QUEUE_SIZE,
                    tx_queue.executions.zero_fee_len() as f64,
                );
            }
            queued
        });
        // Iterate over the transactions.
        for queued in transactions {
            // Hold back a transaction whose global state root this node does not know yet: the worker's
            // check would fail on it.
            if !self.knows_state_roots(&queued.transaction) {
                // A transaction that cannot be serialized counts as too large to hold back.
                let size = queued.transaction.to_bytes_le().map_or(usize::MAX, |bytes| bytes.len());
                self.await_state_root(queued, size);
                continue;
            }
            let Queued { transaction, on_verified, .. } = queued;
            let transaction_id = transaction.id();
            let is_deploy = transaction.is_deploy();
            // Determine the type of the transaction. The fee type is technically not possible here.
            let tx_type_str = match transaction {
                Transaction::Deploy(..) => "deployment",
                Transaction::Execute(..) => "execution",
                Transaction::Fee(..) => "fee",
                Transaction::SignedExecution(..) => "signed execution",
            };
            trace!("Adding unconfirmed {tx_type_str} transaction '{}' to the memory pool...", fmt_id(transaction_id));
            // Send the unconfirmed transaction to the primary, and run the callback once it is verified.
            match self.primary_sender.send_unconfirmed_transaction(transaction_id, Data::Object(transaction)).await {
                // A freeze can pass after the worker accepts a deployment, so read it again before the
                // callback relays the deployment. The primary drops it from the ready queue instead of
                // proposing it. It is forgotten as seen here, since the freeze's one pass over the seen
                // cache may have run already, so its owner can send it again after the thaw.
                Ok(true)
                    if is_deploy
                        && let Err(err) = check_deployment_not_frozen(self.ledger.deployment_freeze_policy()) =>
                {
                    self.seen_transactions.lock().forget([&transaction_id]);
                    debug!("Not relaying unconfirmed deployment '{}' - {err}", fmt_id(transaction_id))
                }
                // The worker accepted the transaction. Hazard: without the mark, a copy with the same fee and
                // another execution proof passes the fee check and reaches the queue with no proof work.
                Ok(true) => {
                    self.seen_transactions.lock().mark_verified(transaction_id, is_deploy);
                    on_verified()
                }
                // The worker or the ledger holds a transaction with this ID, with these bytes or, in the ledger,
                // any bytes. The worker did not check this one, so the ID is not marked as verified.
                Ok(false) => debug!(
                    "Unable to add unconfirmed {tx_type_str} transaction '{}' to the memory pool. Already exists.",
                    fmt_id(transaction_id)
                ),
                // A freeze passed while the worker checked the deployment. It is forgotten as seen here, since
                // the freeze's one pass over the seen cache may have run already, so its owner can send it
                // again after the thaw.
                Err(err) if DeploymentsFrozen::is_in(&err) => {
                    self.forget_frozen_deployment(transaction_id);
                    debug!("Not adding unconfirmed deployment '{}' - {err}", fmt_id(transaction_id))
                }
                Err(err) => {
                    // If the BFT is synced, then log the warning.
                    if self.bft.is_synced() {
                        let err = err.context(format!(
                            "Unable to add unconfirmed {tx_type_str} transaction '{}' to the memory pool",
                            fmt_id(transaction_id)
                        ));
                        warn!("{}", flatten_error(err));
                    }
                }
            }
        }
        Ok(())
    }

    /// Checks the fee of the given transaction, or the whole transaction if it has no fee, and returns the
    /// transaction. The record a private fee consumes must not be spent in the ledger; then the ledger
    /// checks the fee (see [`LedgerService::check_fee`]), at most `MAX_PARALLEL_FEE_CHECKS` at a time. The
    /// deployment or execution proof is left to the BFT worker.
    async fn check_fee(&self, transaction: Transaction<N>) -> Result<Transaction<N>> {
        // The fee proof is valid for a record that is already spent.
        if let Some(fee) = transaction.fee_transition() {
            for serial_number in fee.serial_numbers() {
                if self.ledger.contains_serial_number(serial_number)? {
                    bail!("Transaction '{}' pays its fee with a spent record", fmt_id(transaction.id()));
                }
            }
        }
        let _slot = self.fee_check_slots.acquire().await?;
        self.ledger.check_fee(transaction).await
    }

    /// While deployments are frozen, drops the queued deployments, and those held back until this node learns
    /// their global state root, instead of sending them to the BFT. Nothing is charged, and their owners can send
    /// them again after the freeze. The worker also refuses them.
    fn drop_frozen_deployments(&self) {
        if let Some(freeze) = self.ledger.deployment_freeze_policy() {
            // Drop the deployments. Each lock is released before the next is taken.
            let mut dropped = self.transactions_queue.write().deployments.clear();
            dropped.extend(self.awaiting_state_root.lock().drop_deployments());
            // Forget the deployments seen so far (once per freeze), including those dropped from the
            // BFT's ready queue, and the ones just dropped, which may have been recorded after the
            // first forget. So a resend after the freeze is not ignored as recently seen.
            let mut seen_transactions = self.seen_transactions.lock();
            seen_transactions.forget_deployments(freeze);
            seen_transactions.forget(&dropped);
            drop(seen_transactions);
            if !dropped.is_empty() {
                // A dropped deployment can no longer reach a block from this node, so stop tracking it.
                #[cfg(feature = "metrics")]
                metrics::untrack_transmissions(
                    &self.transmissions_tracker,
                    dropped.iter().map(|transaction_id| metrics::TrackedId::Transaction(*transaction_id)),
                );
                debug!(
                    "Dropped {} queued or held-back deployments - deployments are frozen until block {}",
                    dropped.len(),
                    freeze.end
                );
            }
        }
    }

    /// Returns `false` if the ledger does not contain a global state root that the transaction refers to.
    /// A failed lookup counts as known, so that the worker's check reports the error.
    fn knows_state_roots(&self, transaction: &Transaction<N>) -> bool {
        [
            transaction.execution().map(|execution| execution.global_state_root()),
            transaction.fee_transition().map(|fee| fee.global_state_root()),
        ]
        .into_iter()
        .flatten()
        .all(|state_root| self.ledger.contains_state_root(&state_root).unwrap_or(true))
    }

    /// Forgets a deployment that a freeze refused: the seen cache forgets its ID, with every copy seen under it
    /// and its verified mark, so that the deployment can be resubmitted after the thaw, and the metrics stop
    /// tracking it.
    fn forget_frozen_deployment(&self, transaction_id: N::TransactionID) {
        self.seen_transactions.lock().forget([&transaction_id]);
        #[cfg(feature = "metrics")]
        metrics::untrack_transmissions(&self.transmissions_tracker, [metrics::TrackedId::Transaction(transaction_id)]);
    }

    /// Forgets a transaction with an unknown global state root that is dropped before the BFT worker checked
    /// it: the seen cache forgets the copy with this checksum, so that it can be resubmitted, and the metrics
    /// stop tracking the ID. The other copies seen under the ID stay seen, and a verified ID stays verified.
    fn forget_unchecked_copy(&self, transaction_id: N::TransactionID, checksum: N::TransmissionChecksum) {
        self.seen_transactions.lock().forget_copy(&transaction_id, &checksum);
        #[cfg(feature = "metrics")]
        metrics::untrack_transmissions(&self.transmissions_tracker, [metrics::TrackedId::Transaction(transaction_id)]);
    }

    /// Holds back a transaction of the given serialized size until this node learns its global state root. If
    /// too many transactions or bytes are held back already, drops it instead, and forgets that copy in the seen
    /// cache so that it can be resubmitted.
    fn await_state_root(&self, queued: Queued<N>, size: usize) {
        let transaction_id = queued.transaction.id();
        let checksum = queued.checksum;
        let height = self.ledger.latest_block_height();
        if !self.awaiting_state_root.lock().push(queued, height, size) {
            self.forget_unchecked_copy(transaction_id, checksum);
            debug!(
                "Dropping transaction '{}': its global state root is unknown, and too many are waiting",
                fmt_id(transaction_id)
            );
            return;
        }
        debug!("Holding back transaction '{}' until its global state root is known", fmt_id(transaction_id));
    }

    /// Takes up to `capacity` held-back transactions whose global state root this node now knows, and at most
    /// `MAX_DEPLOYMENTS_PER_INTERVAL` deployments among them, or none while deployments are frozen. Checks the unknown roots once per block height. A
    /// transaction whose root is known but that does not fit stays held back, however long it has waited, and can
    /// be taken by any later call. Drops a transaction whose root is still unknown after
    /// `MAX_STATE_ROOT_WAIT_BLOCKS`, and forgets that copy in the seen cache so that it can be resubmitted.
    fn take_awaited_transactions(&self, capacity: usize) -> Vec<Queued<N>> {
        let height = self.ledger.latest_block_height();
        let entries = {
            let mut awaiting = self.awaiting_state_root.lock();
            if awaiting.entries.is_empty() && awaiting.resolved.is_empty() {
                return Vec::new();
            }
            match awaiting.checked_height == Some(height) {
                true => Vec::new(),
                false => {
                    awaiting.checked_height = Some(height);
                    std::mem::take(&mut awaiting.entries)
                }
            }
        };
        // Check the unknown state roots without holding the lock.
        let mut waiting = Vec::new();
        let mut resolved = Vec::new();
        let (mut num_entries_released, mut num_bytes_released) = (0, 0);
        for (queued, since, size) in entries {
            if self.knows_state_roots(&queued.transaction) {
                resolved.push((queued, size));
            } else if height.saturating_sub(since) < MAX_STATE_ROOT_WAIT_BLOCKS {
                waiting.push((queued, since, size));
            } else {
                num_entries_released += 1;
                num_bytes_released += size;
                let transaction_id = queued.transaction.id();
                self.forget_unchecked_copy(transaction_id, queued.checksum);
                debug!("Dropping transaction '{}': its global state root is still unknown", fmt_id(transaction_id));
            }
        }
        let mut awaiting = self.awaiting_state_root.lock();
        // A pass at a newer height may have checked the entries while this pass checked its own. The entries this
        // pass returns were not checked at that height, so the next pass checks all entries.
        if !waiting.is_empty() && awaiting.checked_height != Some(height) {
            awaiting.checked_height = None;
        }
        awaiting.entries.extend(waiting);
        awaiting.resolved.extend(resolved);
        // Take the transactions that fit, in the order their roots became known. No deployment is taken while
        // deployments are frozen: it stays held back until the next call drops and forgets it, or sends it
        // after the thaw. The policy is read under the lock, as for the queue.
        let max_deployments = match self.ledger.deployment_freeze_policy() {
            Some(_) => 0,
            None => MAX_DEPLOYMENTS_PER_INTERVAL,
        };
        let mut ready = Vec::new();
        let mut num_deployments = 0;
        for (queued, size) in std::mem::take(&mut awaiting.resolved) {
            let is_deployment = queued.transaction.is_deploy();
            if ready.len() < capacity && (!is_deployment || num_deployments < max_deployments) {
                num_deployments += usize::from(is_deployment);
                num_entries_released += 1;
                num_bytes_released += size;
                ready.push(queued);
            } else {
                awaiting.resolved.push((queued, size));
            }
        }
        awaiting.num_entries -= num_entries_released;
        awaiting.num_bytes -= num_bytes_released;
        ready
    }
}

impl<N: Network> Consensus<N> {
    /// Starts the BFT and consensus handlers.
    ///
    /// This consumes the deferred state stored during construction and must only be invoked once,
    /// after the node has finished syncing from the CDN, so that no blocks are committed during
    /// the initial sync.
    pub async fn start_consensus_handlers(&self) -> Result<()> {
        info!("Starting the consensus instance...");

        // Take the BFT run arguments stored during construction and start the BFT handlers.
        let Some((consensus_sender, primary_receiver)) = self.bft_run_args.lock().take() else {
            bail!("The consensus handlers have already been started");
        };
        self.bft
            .clone()
            .run(Some(self.ping.clone()), Some(consensus_sender), self.primary_sender.clone(), primary_receiver)
            .await?;

        // Take the consensus receiver stored during construction and start the consensus handlers.
        let Some(consensus_receiver) = self.consensus_receiver.lock().take() else {
            bail!("The consensus handlers have already been started");
        };
        let ConsensusReceiver { mut rx_consensus_subdag } = consensus_receiver;

        // Process the committed subdag and transmissions from the BFT.
        let self_ = self.clone();
        self.spawn(async move {
            while let Some((committed_subdag, transmissions, callback)) = rx_consensus_subdag.recv().await {
                self_.process_bft_subdag(committed_subdag, transmissions, callback).await;
            }
        });

        // Process the unconfirmed transactions in the memory pool.
        //
        // Local proposals and block commits wake this loop to refill available worker capacity.
        // The timeout serves as a fallback for startup or idle periods when blocks are not being produced.
        let self_ = self.clone();
        self.spawn(async move {
            loop {
                tokio::select! {
                    _ = self_.bft.primary().wait_for_proposal() => {}
                    _ = self_.block_commit_notify.notified() => {}
                    _ = tokio::time::sleep(MAX_BATCH_DELAY) => {}
                }
                // Process the unconfirmed transactions in the memory pool.
                if let Err(err) = self_.process_unconfirmed_transactions().await {
                    warn!("{}", flatten_error(err.context("Cannot process unconfirmed transactions")));
                }
                // Process the unconfirmed solutions in the memory pool.
                if let Err(err) = self_.process_unconfirmed_solutions().await {
                    warn!("{}", flatten_error(err.context("Cannot process unconfirmed solutions")));
                }
            }
        });

        Ok(())
    }

    /// Attempts to build a new block from the given subDAG, and (tries to) advance the legder to it.
    ///
    /// # Returns
    /// - `Ok(true)` if the ledger was advanced to the next block.
    /// - `Ok(false)` if the block may be valide but the ledger already advanced.
    /// - `Err(anyhow::Error)` for incorrect blocks and any other error.
    async fn process_bft_subdag(
        &self,
        subdag: Subdag<N>,
        transmissions: IndexMap<TransmissionID<N>, Transmission<N>>,
        callback: oneshot::Sender<Result<bool>>,
    ) {
        // Try to advance to the next block.
        let self_ = self.clone();
        let transmissions_ = transmissions.clone();
        let result = spawn_blocking! { self_.try_advance_to_next_block(subdag, transmissions_).with_context(|| "Unable to advance to the next block") };

        // If the block failed to advance, reinsert the transmissions into the memory pool.
        match result {
            Ok(true) => {
                // On success, notify that the BFT workers have freed capacity for more transmissions.
                self.block_commit_notify.notify_one();
            }
            Ok(false) | Err(_) => self.reinsert_transmissions(transmissions).await,
        }

        callback.send(result).ok();
    }

    /// Attempts to advance the ledger to the next block, and updates the metrics (if enabled) accordingly.
    ///
    /// # Returns
    /// - `Ok(true)` if the ledger was advanced to the next block.
    /// - `Ok(false)` if the block may be valid but the ledger already advanced.
    /// - `Err(anyhow::Error)` for incorrect blocks and any other error.
    fn try_advance_to_next_block(
        &self,
        subdag: Subdag<N>,
        transmissions: IndexMap<TransmissionID<N>, Transmission<N>>,
    ) -> Result<bool> {
        #[cfg(feature = "metrics")]
        let start = subdag.leader_certificate().batch_header().timestamp();
        #[cfg(feature = "metrics")]
        let num_committed_certificates = subdag.values().map(|c| c.len()).sum::<usize>();
        #[cfg(feature = "metrics")]
        let current_block_timestamp = self.ledger.latest_block().header().metadata().timestamp();

        // Create the candidate next block.
        #[cfg(feature = "metrics")]
        let mut stages = Vec::with_capacity(3);
        let result: Result<_> = (|| {
            let ledger_update = self.ledger.begin_ledger_update()?;

            let prepare_instant = std::time::Instant::now();
            let block = match ledger_update.prepare_advance_to_next_quorum_block(subdag, transmissions) {
                Ok(block) => block,
                Err(CheckBlockError::BlockAlreadyExists { .. }) => {
                    debug!("The given block hash already exists in the ledger");
                    return Ok(None);
                }
                Err(CheckBlockError::InvalidHeight { .. }) => {
                    debug!("The ledger advanced while we were constructing the next block");
                    return Ok(None);
                }
                Err(CheckBlockError::InvalidRound { new, previous }) => {
                    debug!("The subDAG round is too low. Expected >{previous}, got {new}");
                    return Ok(None);
                }
                Err(err) => return Err(err.into_anyhow()),
            };
            let prepare_elapsed = prepare_instant.elapsed();
            trace!("prepare_advance_to_next_quorum_block took {:.3}s", prepare_elapsed.as_secs_f64());
            #[cfg(feature = "metrics")]
            stages.push((metrics::consensus::PREPARE_ADVANCE_SECS, prepare_elapsed));

            let check_instant = std::time::Instant::now();
            cfg_if! {
                if #[cfg(feature = "dev-committee-override")] {
                    // If we are using a hotswapped dev committee, skip checking the block.
                    let result = if self.ledger.dev_committee_for_round(block.round())?.is_some() {
                        Ok(block)
                    } else {
                        ledger_update.check_next_block(block)
                    };
                } else {
                    let result = ledger_update.check_next_block(block);
                }
            }

            let block = match result {
                Ok(block) => block,
                Err(CheckBlockError::BlockAlreadyExists { .. }) => {
                    debug!("The given block hash already exists in the ledger");
                    return Ok(None);
                }
                Err(CheckBlockError::InvalidHeight { .. }) => {
                    debug!("The ledger advanced while we were constructing the next block");
                    return Ok(None);
                }
                Err(CheckBlockError::InvalidRound { new, previous }) => {
                    debug!("The subDAG round is too low. Expected >{previous}, got {new}");
                    return Ok(None);
                }
                Err(err) => return Err(err.into_anyhow()),
            };

            let check_elapsed = check_instant.elapsed();
            trace!("check_next_block took {:.3}s", check_elapsed.as_secs_f64());
            #[cfg(feature = "metrics")]
            stages.push((metrics::consensus::CHECK_NEXT_BLOCK_SECS, check_elapsed));

            let block_height = block.height();

            // Build no block while validators may run a consensus version this build lacks. The BFT
            // retries the subdag with its next commit. A subdag that the ledger already passed has
            // returned early above, so this function reports `Ok(false)`, which lets the BFT mark it
            // as committed.
            self.bft.primary().gateway().ensure_block_may_be_built(block_height)?;

            // Advance to the next block.
            let advance_instant = std::time::Instant::now();
            ledger_update.advance_to_next_block(&block)?;
            let advance_elapsed = advance_instant.elapsed();
            trace!("advance_to_next_block took {:.3}s", advance_elapsed.as_secs_f64());
            #[cfg(feature = "metrics")]
            stages.push((metrics::consensus::ADVANCE_TO_NEXT_BLOCK_SECS, advance_elapsed));

            Ok(Some(block))
        })();
        #[cfg(feature = "metrics")]
        for (metric, elapsed) in stages {
            metrics::histogram(metric, elapsed.as_secs_f64());
        }
        let Some(block) = result? else { return Ok(false) };
        let block_height = block.height();

        #[cfg(feature = "metrics")]
        // Fetch the committee lookback for the latest round.
        // Note: Do not abort here if this returns an error, because the committee is only needed for telemetry,
        // not for block advancement itself.
        let latest_committee = self.ledger.get_committee_lookback_for_round(block.round());

        // If the next block starts a new epoch, clear the existing solutions.
        if block_height.is_multiple_of(N::NUM_BLOCKS_PER_EPOCH) {
            // Clear the solutions queue.
            self.solutions_queue.lock().clear();
            // Clear the worker solutions.
            self.bft.primary().clear_worker_solutions();
        }

        // Notify peers that we have a new block.
        match self.block_sync.get_block_locators() {
            Ok(locators) => self.ping.update_block_locators(locators),
            Err(err) => error!(
                "{}",
                flatten_error(err.context("Failed to generate new block locators after block advancement"))
            ),
        }

        // Make block sync aware of the new block.
        self.block_sync.set_sync_height(block_height);

        // TODO(kaimast): This should also remove any transmissions/solutions contained in the block from the mempool.
        // Removal currently happens when Consensus eventually passes them to the worker, which then just discards them.

        #[cfg(feature = "metrics")]
        {
            let now_utc = snarkos_node_bft::helpers::now_utc();
            let elapsed_secs = (now_utc.unix_timestamp() - start) as f64;
            let next_block_timestamp = block.header().metadata().timestamp();
            let next_block_utc = snarkos_node_bft::helpers::to_utc_datetime(next_block_timestamp);
            // Both endpoints are on-chain block timestamps (`i64` seconds by protocol design), so this
            // value can only ever be a whole number of seconds without a snarkVM protocol change.
            let block_latency = next_block_timestamp - current_block_timestamp;
            let block_lag = (now_utc - next_block_utc).whole_seconds() as f64;

            let proof_target = block.header().proof_target();
            let coinbase_target = block.header().coinbase_target();
            let cumulative_proof_target = block.header().cumulative_proof_target();

            // Calculate latency for all transmissions included in this block.
            metrics::add_transmission_latency_metric(&self.transmissions_tracker, &block);
            // The epoch boundary above cleared every unconfirmed solution (in the queue and in the workers),
            // and none of them can be included anymore, so stop tracking them. This runs after the latency
            // samples so that solutions included in this block are still recorded.
            if block_height.is_multiple_of(N::NUM_BLOCKS_PER_EPOCH) {
                metrics::untrack_solutions(&self.transmissions_tracker);
            }

            metrics::gauge(metrics::consensus::COMMITTED_CERTIFICATES, num_committed_certificates as f64);
            metrics::histogram(metrics::consensus::CERTIFICATE_COMMIT_LATENCY, elapsed_secs);
            metrics::histogram(metrics::consensus::BLOCK_LATENCY, block_latency as f64);
            metrics::histogram(metrics::consensus::BLOCK_LAG, block_lag);
            metrics::gauge(metrics::blocks::PROOF_TARGET, proof_target as f64);
            metrics::gauge(metrics::blocks::COINBASE_TARGET, coinbase_target as f64);
            metrics::gauge(metrics::blocks::CUMULATIVE_PROOF_TARGET, cumulative_proof_target as f64);

            // If telemetry is enabled, update participation scores.
            #[cfg(feature = "metrics")]
            {
                let telemetry = self.bft().primary().gateway().validator_telemetry();

                // Publish the vintage of the snapshot the scores are read from, and the number of
                // updates that never reached it. The scores are eventually consistent, so a reader
                // comparing them against block height needs both to tell a lagging snapshot and a
                // lossy one apart from an actual change in participation.
                metrics::gauge(
                    metrics::consensus::VALIDATOR_PARTICIPATION_GC_ROUND,
                    telemetry.published_gc_round() as f64,
                );
                metrics::gauge(metrics::consensus::VALIDATOR_PARTICIPATION_DROPPED, telemetry.num_dropped() as f64);

                match latest_committee {
                    Ok(latest_committee) => {
                        // Retrieve the individual participation scores.
                        let participation_scores = telemetry.get_participation_scores(&latest_committee);

                        // Export the certificate and signature participation scores as individual gauges.
                        for (address, (certificate_score, signature_score)) in participation_scores {
                            let address_str = address.to_string();
                            metrics::gauge_label(
                                metrics::consensus::VALIDATOR_CERTIFICATE_PARTICIPATION,
                                "validator_address",
                                address_str.clone(),
                                certificate_score,
                            );
                            metrics::gauge_label(
                                metrics::consensus::VALIDATOR_SIGNATURE_PARTICIPATION,
                                "validator_address",
                                address_str,
                                signature_score,
                            );
                        }
                    }
                    Err(err) => warn!("{}", flatten_error(err.context("Failed to get latest committee for telemetry"))),
                }
            }
        }

        Ok(true)
    }

    /// Reinserts the given transmissions into the memory pool.
    async fn reinsert_transmissions(&self, transmissions: IndexMap<TransmissionID<N>, Transmission<N>>) {
        // Iterate over the transmissions.
        for (transmission_id, transmission) in transmissions.into_iter() {
            // Reinsert the transmission into the memory pool.
            match self.reinsert_transmission(transmission_id, transmission).await {
                Ok(true) => {}
                Ok(false) => debug!(
                    "Unable to reinsert transmission {}:{} into the memory pool. Already exists.",
                    fmt_id(transmission_id),
                    fmt_id(transmission_id.checksum().unwrap_or_default())
                ),
                Err(err) => {
                    let is_frozen = DeploymentsFrozen::is_in(&err);
                    let err = err.context(format!(
                        "Unable to reinsert transmission {}.{} into the memory pool",
                        fmt_id(transmission_id),
                        fmt_id(transmission_id.checksum().unwrap_or_default())
                    ));
                    // A deployment refused during a freeze is expected.
                    match is_frozen {
                        true => debug!("{}", flatten_error(err)),
                        false => warn!("{}", flatten_error(err)),
                    }
                }
            }
        }
    }

    /// Reinserts the given transmission into the memory pool.
    ///
    /// # Returns
    /// - `Ok(true)` if the transmission was added to the memory pool.
    /// - `Ok(false)` if the transmission was valid but already exists in the memory pool.
    /// - `Err(anyhow::Error)` if the transmission was invalid.
    async fn reinsert_transmission(
        &self,
        transmission_id: TransmissionID<N>,
        transmission: Transmission<N>,
    ) -> Result<bool> {
        // Initialize a callback sender and receiver.
        let (callback, callback_receiver) = oneshot::channel();
        // Send the transmission to the primary.
        match (transmission_id, transmission) {
            (TransmissionID::Ratification, Transmission::Ratification) => return Ok(true),
            (TransmissionID::Solution(solution_id, _), Transmission::Solution(solution)) => {
                // Send the solution to the primary.
                self.primary_sender.tx_unconfirmed_solution.send((solution_id, solution, callback)).await?;
            }
            (TransmissionID::Transaction(transaction_id, _), Transmission::Transaction(transaction)) => {
                // Send the transaction to the primary.
                self.primary_sender.tx_unconfirmed_transaction.send((transaction_id, transaction, callback)).await?;
            }
            _ => bail!("Mismatching `(transmission_id, transmission)` pair in consensus"),
        }
        // Await the callback.
        callback_receiver.await?
    }

    /// Spawns a task with the given future; it should only be used for long-running tasks.
    fn spawn<T: Future<Output = ()> + Send + 'static>(&self, future: T) {
        self.handles.lock().push(tokio::spawn(future));
    }

    /// Shuts down the consensus and BFT layers.
    pub async fn shut_down(&self) {
        info!("Shutting down consensus...");
        // Shut down the BFT.
        self.bft.shut_down().await;
        // Abort the tasks.
        self.handles.lock().iter().for_each(|handle| handle.abort());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transactions_queue::tests::{
        checksum,
        copies_with_other_proofs,
        sample_deployment_transaction,
        sample_execution_transaction,
        sample_execution_transaction_with_priority_fee,
    };

    use snarkos_node_bft_ledger_service::{CoreLedgerService, MockLedgerService};
    use snarkos_node_network::{ConnectionMode, NodeType};
    use snarkos_node_router::test_helpers::sample_router;
    use snarkos_utilities::SimpleStoppable;
    use snarkvm::{
        ledger::{
            Ledger,
            block::{Execution, Fee},
            committee::test_helpers::sample_committee,
            puzzle::PartialSolution,
            store::helpers::memory::ConsensusMemory,
            test_helpers::{sample_execution_transaction_with_fee, sample_genesis_block},
        },
        prelude::{MainnetV0, TestRng},
    };
    use std::{collections::HashSet, fmt::Debug, hash::Hash, net::Ipv4Addr, time::Duration};
    use tokio::sync::{SemaphorePermit, mpsc, oneshot};

    type CurrentNetwork = MainnetV0;

    /// Returns a consensus instance over the given ledger. Its handlers are not started, so nothing reaches the BFT.
    async fn sample_consensus(
        ledger: Arc<MockLedgerService<CurrentNetwork>>,
        rng: &mut TestRng,
    ) -> Consensus<CurrentNetwork> {
        sample_consensus_at(ledger, None, rng).await
    }

    /// Returns a consensus instance whose BFT runs, over a ledger at snarkVM's sample genesis block, the receiver of
    /// what the consensus sends to its primary, and the ledger's global state root. The BFT receives on channels of
    /// its own, and the consensus handlers are not started.
    async fn sample_running_consensus(
        rng: &mut TestRng,
    ) -> (Consensus<CurrentNetwork>, PrimaryReceiver<CurrentNetwork>, <CurrentNetwork as Network>::StateRoot) {
        let genesis = sample_genesis_block(rng);
        let ledger = tokio::task::spawn_blocking(move || {
            Ledger::<CurrentNetwork, ConsensusMemory<CurrentNetwork>>::load(genesis, StorageMode::new_test(None))
        })
        .await
        .expect("the ledger task panicked")
        .expect("couldn't load the ledger");
        let state_root = ledger.latest_state_root();
        let ledger = Arc::new(CoreLedgerService::new(ledger, SimpleStoppable::new()));
        let consensus = sample_consensus_at(ledger, Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))), rng).await;
        let (_, primary_receiver) = consensus.bft_run_args.lock().take().expect("the BFT has not run yet");
        let (bft_sender, bft_receiver) = init_primary_channels();
        consensus.bft.clone().run(None, None, bft_sender, bft_receiver).await.expect("couldn't run the BFT");
        (consensus, primary_receiver, state_root)
    }

    /// Returns the execution transaction with the given global state root for its execution and its fee. Its proofs do
    /// not verify, which neither the memory pool nor these tests check.
    fn with_state_root(
        transaction: Transaction<CurrentNetwork>,
        state_root: <CurrentNetwork as Network>::StateRoot,
    ) -> Transaction<CurrentNetwork> {
        let Transaction::Execute(_, _, execution, Some(fee)) = transaction else {
            unreachable!("the sample is an execution with a fee")
        };
        let execution = Execution::from(execution.transitions().cloned(), state_root, execution.proof().cloned())
            .expect("the sample's transitions form an execution");
        let fee = Fee::from_unchecked(fee.transition().clone(), state_root, fee.authorization().clone());
        Transaction::from_execution(execution, Some(fee)).expect("the execution and fee form a transaction")
    }

    /// Returns a consensus instance over the given ledger, with its gateway at the given address.
    async fn sample_consensus_at(
        ledger: Arc<dyn LedgerService<CurrentNetwork>>,
        ip: Option<SocketAddr>,
        rng: &mut TestRng,
    ) -> Consensus<CurrentNetwork> {
        let router = sample_router(NodeType::Validator, 0, 10, &[], false, rng).await;
        let ping = Arc::new(Ping::new_nosync((*router).clone()));
        let block_sync = Arc::new(BlockSync::new(ledger.clone(), ConnectionMode::Gateway));
        Consensus::new(
            Account::new(rng).unwrap(),
            ledger,
            block_sync,
            ip,
            &[],
            false,
            StorageMode::new_test(None),
            NodeDataDir::new_test(None),
            ping,
            None,
            1,
        )
        .await
        .unwrap()
    }

    fn noop() -> OnVerified {
        Box::new(|| {})
    }

    /// Returns what became of the transaction, which arrives by gossip.
    async fn arrive(
        consensus: &Consensus<CurrentNetwork>,
        transaction: &Transaction<CurrentNetwork>,
    ) -> Option<TransactionAdmission> {
        consensus.queue_unconfirmed_transaction(transaction.clone(), Via::Gossip, noop()).await.unwrap()
    }

    /// Holds every fee check slot and starts the gossip arrival of the transaction. Returns the slots, and the
    /// admission, which waits in its fee check until the slots are dropped.
    async fn arrive_and_wait_in_fee_check<'a>(
        consensus: &'a Consensus<CurrentNetwork>,
        transaction: &Transaction<CurrentNetwork>,
    ) -> (SemaphorePermit<'a>, JoinHandle<Result<Option<TransactionAdmission>>>) {
        let slots = consensus.fee_check_slots.acquire_many(MAX_PARALLEL_FEE_CHECKS as u32).await.unwrap();
        let admission = {
            let (consensus, transaction) = (consensus.clone(), transaction.clone());
            tokio::spawn(async move { consensus.queue_unconfirmed_transaction(transaction, Via::Gossip, noop()).await })
        };
        wait_until(|| consensus.pending_fee_checks.available_permits() < MAX_PENDING_FEE_CHECKS).await;
        (slots, admission)
    }

    fn is_seen(
        consensus: &Consensus<CurrentNetwork>,
        transaction_id: &<CurrentNetwork as Network>::TransactionID,
    ) -> bool {
        consensus.seen_transactions.lock().contains(transaction_id)
    }

    #[tokio::test]
    async fn an_invalid_fee_is_rejected_and_stays_seen() {
        let mut rng = TestRng::default();
        let invalid = sample_execution_transaction(&mut rng);
        let valid = sample_execution_transaction(&mut rng);
        let ledger = Arc::new(MockLedgerService::new(sample_committee(&mut rng)).with_invalid_fees([invalid.id()]));
        let consensus = sample_consensus(ledger.clone(), &mut rng).await;

        assert!(consensus.admit_unconfirmed_transaction(invalid.clone(), noop()).await.is_err());
        assert!(!consensus.contains_transaction(&invalid.id()));
        assert!(is_seen(&consensus, &invalid.id()));
        assert_eq!(ledger.num_fee_checks(), 1);

        // A resubmission is ignored without another fee check.
        consensus.admit_unconfirmed_transaction(invalid.clone(), noop()).await.unwrap();
        assert!(!consensus.contains_transaction(&invalid.id()));
        assert_eq!(ledger.num_fee_checks(), 1);

        consensus.admit_unconfirmed_transaction(valid.clone(), noop()).await.unwrap();
        assert!(consensus.contains_transaction(&valid.id()));
        assert_eq!(ledger.num_fee_checks(), 2);
    }

    /// A copy of a transaction with the same ID, other bytes and an invalid fee does not stop the transaction
    /// itself, which arrives later.
    #[tokio::test]
    async fn a_copy_with_an_invalid_fee_does_not_stop_the_valid_transaction() {
        let mut rng = TestRng::default();
        let valid = sample_execution_transaction(&mut rng);
        let (invalid, _) = copies_with_other_proofs(&valid);
        let ledger =
            Arc::new(MockLedgerService::new(sample_committee(&mut rng)).with_invalid_fee_copies([invalid.clone()]));
        let consensus = sample_consensus(ledger.clone(), &mut rng).await;

        // The copy fails its fee check. The same bytes again are ignored without another fee check.
        assert!(consensus.admit_unconfirmed_transaction(invalid.clone(), noop()).await.is_err());
        assert!(!consensus.admit_unconfirmed_transaction(invalid.clone(), noop()).await.unwrap());
        assert!(!consensus.contains_transaction(&valid.id()));
        assert_eq!(ledger.num_fee_checks(), 1);

        // The valid transaction is checked and queued.
        assert!(consensus.admit_unconfirmed_transaction(valid.clone(), noop()).await.unwrap());
        assert!(consensus.contains_transaction(&valid.id()));
        assert_eq!(ledger.num_fee_checks(), 2);

        // Each of the two is now recently seen.
        for transaction in [&valid, &invalid] {
            assert_eq!(arrive(&consensus, transaction).await, None);
        }
        assert_eq!(ledger.num_fee_checks(), 2);
    }

    /// A transaction that arrives while a copy with other bytes holds its ID in the queue is admitted when it
    /// arrives again, after the copy has left the queue.
    #[tokio::test]
    async fn a_transaction_answered_as_queued_for_a_copy_is_admitted_when_it_arrives_again() {
        let mut rng = TestRng::default();
        let valid = sample_execution_transaction(&mut rng);
        let (_, copy) = copies_with_other_proofs(&valid);
        let ledger = Arc::new(MockLedgerService::new(sample_committee(&mut rng)));
        let consensus = sample_consensus(ledger.clone(), &mut rng).await;

        // The copy passes its fee check, and holds the ID in the queue.
        assert_eq!(arrive(&consensus, &copy).await, Some(TransactionAdmission::Inserted));
        // The valid transaction is answered as already queued, without a fee check, each time it arrives.
        for _ in 0..2 {
            assert_eq!(arrive(&consensus, &valid).await, Some(TransactionAdmission::AlreadyQueued));
        }
        assert_eq!(ledger.num_fee_checks(), 1);

        // The copy leaves the queue, as it does for the full check of the BFT worker.
        let (_, queued) = consensus.transactions_queue.write().executions.pop().unwrap();
        assert!(queued.transaction == copy);

        // The valid transaction arrives again, and is checked and queued. The copy is still recently seen.
        assert_eq!(arrive(&consensus, &valid).await, Some(TransactionAdmission::Inserted));
        assert_eq!(ledger.num_fee_checks(), 2);
        assert_eq!(arrive(&consensus, &copy).await, None);
        assert_eq!(arrive(&consensus, &valid).await, None);
    }

    /// A transaction whose ID a copy with other bytes takes in the queue during its fee check is admitted when
    /// it arrives again, after the copy has left the queue.
    #[tokio::test]
    async fn a_transaction_that_loses_the_queue_to_a_copy_is_admitted_when_it_arrives_again() {
        let mut rng = TestRng::default();
        let valid = sample_execution_transaction(&mut rng);
        let (_, copy) = copies_with_other_proofs(&valid);
        let ledger = Arc::new(MockLedgerService::new(sample_committee(&mut rng)));
        let consensus = sample_consensus(ledger.clone(), &mut rng).await;

        // The admission of the valid transaction waits in its fee check.
        let (slots, admission) = arrive_and_wait_in_fee_check(&consensus, &valid).await;
        // The copy enters the queue first, then the slots are released.
        let priority_fee = copy.priority_fee_amount().unwrap();
        let insertion =
            consensus.transactions_queue.write().insert(copy.id(), copy.clone(), checksum(&copy), priority_fee, noop());
        assert_eq!(insertion.unwrap(), QueueInsertion::Inserted);
        drop(slots);
        assert_eq!(admission.await.unwrap().unwrap(), Some(TransactionAdmission::AlreadyQueued));
        assert_eq!(ledger.num_fee_checks(), 1);

        // The copy leaves the queue. The valid transaction arrives again, and is checked and queued.
        assert!(consensus.transactions_queue.write().executions.pop().is_some());
        assert_eq!(arrive(&consensus, &valid).await, Some(TransactionAdmission::Inserted));
        assert_eq!(ledger.num_fee_checks(), 2);
    }

    /// A transaction whose own bytes enter the queue during its fee check, as they do when a client submits them,
    /// stays recently seen.
    #[tokio::test]
    async fn a_transaction_queued_with_the_same_bytes_during_its_fee_check_stays_seen() {
        let mut rng = TestRng::default();
        let transaction = sample_execution_transaction(&mut rng);
        let ledger = Arc::new(MockLedgerService::new(sample_committee(&mut rng)));
        let consensus = sample_consensus(ledger.clone(), &mut rng).await;

        // The admission waits in its fee check.
        let (slots, admission) = arrive_and_wait_in_fee_check(&consensus, &transaction).await;
        // The same bytes enter the queue first, then the slots are released.
        let priority_fee = transaction.priority_fee_amount().unwrap();
        let insertion = consensus.transactions_queue.write().insert(
            transaction.id(),
            transaction.clone(),
            checksum(&transaction),
            priority_fee,
            noop(),
        );
        assert_eq!(insertion.unwrap(), QueueInsertion::Inserted);
        drop(slots);
        assert_eq!(admission.await.unwrap().unwrap(), Some(TransactionAdmission::AlreadyQueued));

        // The transaction is recently seen, both while it is queued and after it has left the queue.
        assert_eq!(arrive(&consensus, &transaction).await, None);
        assert!(consensus.transactions_queue.write().executions.pop().is_some());
        assert_eq!(arrive(&consensus, &transaction).await, None);
        assert_eq!(ledger.num_fee_checks(), 1);
    }

    /// A copy of a verified transaction, with the same ID, the fee intact and another execution proof, gets no
    /// fee check when it arrives by gossip.
    ///
    /// The BFT worker does not run over the mock ledger. The test takes the transaction from the queue and marks
    /// its ID as verified in place of the worker.
    #[tokio::test]
    async fn a_copy_of_a_verified_transaction_gets_no_fee_check() {
        let mut rng = TestRng::default();
        let valid = sample_execution_transaction(&mut rng);
        let (_, copy) = copies_with_other_proofs(&valid);
        let ledger = Arc::new(MockLedgerService::new(sample_committee(&mut rng)));
        let consensus = sample_consensus(ledger.clone(), &mut rng).await;

        // The transaction arrives by gossip, passes its fee check, and leaves the queue for the worker.
        assert_eq!(arrive(&consensus, &valid).await, Some(TransactionAdmission::Inserted));
        let (_, queued) = consensus.transactions_queue.write().executions.pop().unwrap();
        assert!(queued.transaction == valid);
        consensus.seen_transactions.lock().mark_verified(valid.id(), false);

        // The copy is recently seen. It gets no fee check and no place in the queue.
        assert_eq!(arrive(&consensus, &copy).await, None);
        assert!(!consensus.contains_transaction(&valid.id()));
        assert_eq!(ledger.num_fee_checks(), 1);
    }
    /// A copy whose ID the BFT worker verifies while the copy waits in its fee check does not enter the queue.
    ///
    /// The BFT worker does not run over the mock ledger. The test marks the ID as verified in place of the worker.
    #[tokio::test]
    async fn a_copy_whose_id_is_verified_during_its_fee_check_is_not_queued() {
        let mut rng = TestRng::default();
        let valid = sample_execution_transaction(&mut rng);
        let (_, copy) = copies_with_other_proofs(&valid);
        let ledger = Arc::new(MockLedgerService::new(sample_committee(&mut rng)));
        let consensus = sample_consensus(ledger.clone(), &mut rng).await;

        // The copy passes the seen check, and waits in its fee check.
        let (slots, admission) = arrive_and_wait_in_fee_check(&consensus, &copy).await;
        // The ID is verified, then the slots are released.
        consensus.seen_transactions.lock().mark_verified(valid.id(), false);
        drop(slots);
        // The copy is answered as recently seen, and gets no place in the queue.
        assert_eq!(admission.await.unwrap().unwrap(), None);
        assert!(!consensus.contains_transaction(&valid.id()));
        assert_eq!(ledger.num_fee_checks(), 1);
    }

    /// A transaction that arrives while a copy with other bytes holds its ID in the queue is not recorded as
    /// seen, so it does not push out the record of another copy of its ID.
    #[tokio::test]
    async fn a_transaction_answered_as_queued_leaves_the_seen_copies_of_its_id() {
        let mut rng = TestRng::default();
        let valid = sample_execution_transaction(&mut rng);
        let (_, copy) = copies_with_other_proofs(&valid);
        let ledger = Arc::new(MockLedgerService::new(sample_committee(&mut rng)));
        let consensus = sample_consensus(ledger.clone(), &mut rng).await;

        // The copy holds the ID in the queue. Its checksum and made-up ones fill the record of the ID.
        assert_eq!(arrive(&consensus, &copy).await, Some(TransactionAdmission::Inserted));
        let made_up = 1..SeenTransactions::<CurrentNetwork>::MAX_CHECKSUMS_PER_ID as u128;
        for checksum in made_up.clone() {
            assert!(!consensus.seen_transactions.lock().insert(valid.id(), checksum, false));
        }

        // The valid transaction is answered as already queued, without a fee check.
        assert_eq!(arrive(&consensus, &valid).await, Some(TransactionAdmission::AlreadyQueued));
        assert_eq!(ledger.num_fee_checks(), 1);

        // Every copy recorded before is still recently seen.
        assert_eq!(arrive(&consensus, &copy).await, None);
        for checksum in made_up {
            assert!(consensus.seen_transactions.lock().insert(valid.id(), checksum, false));
        }
    }

    /// A transaction that is turned away before it is queued is forgotten alone: a copy with the same ID, other
    /// bytes and an invalid fee stays recently seen.
    #[tokio::test]
    async fn a_transaction_that_is_turned_away_leaves_a_copy_of_it_seen() {
        let mut rng = TestRng::default();
        let valid = sample_execution_transaction_with_priority_fee(&mut rng, Some(0));
        let (invalid, _) = copies_with_other_proofs(&valid);
        let ledger =
            Arc::new(MockLedgerService::new(sample_committee(&mut rng)).with_invalid_fee_copies([invalid.clone()]));
        let consensus = sample_consensus(ledger.clone(), &mut rng).await;

        // The copy fails its fee check, and stays seen.
        assert!(consensus.queue_unconfirmed_transaction(invalid.clone(), Via::Gossip, noop()).await.is_err());
        assert_eq!(ledger.num_fee_checks(), 1);

        // The valid transaction is turned away while too many transactions wait for a fee check.
        let pending = consensus.pending_fee_checks.try_acquire_many(MAX_PENDING_FEE_CHECKS as u32).unwrap();
        assert!(consensus.queue_unconfirmed_transaction(valid.clone(), Via::Gossip, noop()).await.is_err());
        drop(pending);
        assert_eq!(arrive(&consensus, &invalid).await, None);

        // The valid transaction is turned away by the queue, which fills during its fee check.
        let (slots, admission) = arrive_and_wait_in_fee_check(&consensus, &valid).await;
        for _ in 0..CAPACITY_FOR_EXECUTIONS {
            let queued = sample_execution_transaction_with_priority_fee(&mut rng, Some(0));
            let priority_fee = queued.priority_fee_amount().unwrap();
            let checksum = checksum(&queued);
            let insertion =
                consensus.transactions_queue.write().insert(queued.id(), queued, checksum, priority_fee, noop());
            assert_eq!(insertion.unwrap(), QueueInsertion::Inserted);
        }
        drop(slots);
        assert_eq!(admission.await.unwrap().unwrap(), Some(TransactionAdmission::PoolFull));
        assert_eq!(arrive(&consensus, &invalid).await, None);

        // The valid transaction is turned away by the full pool before its fee check.
        assert_eq!(arrive(&consensus, &valid).await, Some(TransactionAdmission::PoolFull));
        assert_eq!(arrive(&consensus, &invalid).await, None);

        // The copy is recently seen when the pool has room again, so its fee is not checked again.
        assert!(consensus.transactions_queue.write().executions.pop().is_some());
        assert_eq!(arrive(&consensus, &invalid).await, None);
        assert_eq!(ledger.num_fee_checks(), 2);
    }

    #[tokio::test]
    async fn a_full_pool_rejects_before_the_fee_check_and_forgets_the_transaction() {
        let mut rng = TestRng::default();
        let ledger = Arc::new(MockLedgerService::new(sample_committee(&mut rng)));
        let consensus = sample_consensus(ledger.clone(), &mut rng).await;

        // Fill the execution queue with transactions without a priority fee.
        let queued: Vec<_> = (0..CAPACITY_FOR_EXECUTIONS)
            .map(|_| sample_execution_transaction_with_priority_fee(&mut rng, Some(0)))
            .collect();
        for transaction in &queued {
            consensus.admit_unconfirmed_transaction(transaction.clone(), noop()).await.unwrap();
        }
        assert_eq!(ledger.num_fee_checks(), CAPACITY_FOR_EXECUTIONS);

        // Another one without a priority fee is rejected before its fee check, and forgotten, so a
        // resubmission is evaluated again.
        let rejected = sample_execution_transaction_with_priority_fee(&mut rng, Some(0));
        for _ in 0..2 {
            assert!(consensus.admit_unconfirmed_transaction(rejected.clone(), noop()).await.is_err());
            assert!(!is_seen(&consensus, &rejected.id()));
        }
        assert_eq!(ledger.num_fee_checks(), CAPACITY_FOR_EXECUTIONS);

        // One with a priority fee evicts the oldest, which is forgotten too.
        let priority = sample_execution_transaction_with_priority_fee(&mut rng, Some(1));
        consensus.admit_unconfirmed_transaction(priority.clone(), noop()).await.unwrap();
        assert!(consensus.contains_transaction(&priority.id()));
        assert!(!consensus.contains_transaction(&queued[0].id()));
        assert!(!is_seen(&consensus, &queued[0].id()));
    }

    /// A transaction that a higher priority fee evicts from the queue is forgotten alone: another copy seen
    /// under its ID stays seen, and a verified ID stays verified.
    ///
    /// The BFT worker does not run over the mock ledger. The test marks an ID as verified in place of the worker.
    #[tokio::test]
    async fn an_evicted_transaction_is_forgotten_alone() {
        let mut rng = TestRng::default();
        // The two transactions that the queue evicts, oldest first, and a copy of each.
        let first = sample_execution_transaction_with_priority_fee(&mut rng, Some(0));
        let second = sample_execution_transaction_with_priority_fee(&mut rng, Some(0));
        let (invalid, _) = copies_with_other_proofs(&first);
        let (_, copy) = copies_with_other_proofs(&second);
        let ledger =
            Arc::new(MockLedgerService::new(sample_committee(&mut rng)).with_invalid_fee_copies([invalid.clone()]));
        let consensus = sample_consensus(ledger.clone(), &mut rng).await;

        // The copy of the first transaction fails its fee check, and stays seen.
        assert!(consensus.queue_unconfirmed_transaction(invalid.clone(), Via::Gossip, noop()).await.is_err());
        // The two transactions enter the queue, and others without a priority fee fill it.
        for transaction in [&first, &second] {
            assert_eq!(arrive(&consensus, transaction).await, Some(TransactionAdmission::Inserted));
        }
        for _ in 2..CAPACITY_FOR_EXECUTIONS {
            let transaction = sample_execution_transaction_with_priority_fee(&mut rng, Some(0));
            assert_eq!(arrive(&consensus, &transaction).await, Some(TransactionAdmission::Inserted));
        }
        let num_fee_checks = ledger.num_fee_checks();

        // A priority fee evicts the first transaction. The copy of it is still recently seen.
        let priority = sample_execution_transaction_with_priority_fee(&mut rng, Some(1));
        assert_eq!(arrive(&consensus, &priority).await, Some(TransactionAdmission::Inserted));
        assert!(!consensus.contains_transaction(&first.id()));
        assert_eq!(arrive(&consensus, &invalid).await, None);
        // The evicted transaction is forgotten: it is evaluated again, and the full pool turns it away.
        assert_eq!(arrive(&consensus, &first).await, Some(TransactionAdmission::PoolFull));

        // The ID of the second transaction is verified, and another priority fee evicts the transaction.
        consensus.seen_transactions.lock().mark_verified(second.id(), false);
        let priority = sample_execution_transaction_with_priority_fee(&mut rng, Some(1));
        assert_eq!(arrive(&consensus, &priority).await, Some(TransactionAdmission::Inserted));
        assert!(!consensus.contains_transaction(&second.id()));
        // The ID is still verified: a copy with another execution proof is recently seen.
        assert_eq!(arrive(&consensus, &copy).await, None);
        assert_eq!(ledger.num_fee_checks(), num_fee_checks + 2);
    }

    #[tokio::test]
    async fn a_spent_fee_record_is_rejected_before_the_fee_check() {
        let mut rng = TestRng::default();
        let transaction = sample_execution_transaction_with_fee(true, &mut rng, 0);
        let fee = transaction.fee_transition().unwrap();
        let ledger = Arc::new(
            MockLedgerService::new(sample_committee(&mut rng)).with_spent_serial_numbers(fee.serial_numbers().copied()),
        );
        let consensus = sample_consensus(ledger.clone(), &mut rng).await;

        assert!(consensus.admit_unconfirmed_transaction(transaction.clone(), noop()).await.is_err());
        assert!(!consensus.contains_transaction(&transaction.id()));
        assert_eq!(ledger.num_fee_checks(), 0);
    }

    #[tokio::test]
    async fn a_transaction_with_an_unknown_state_root_waits_for_the_ledger() {
        let mut rng = TestRng::default();
        let waiting = sample_execution_transaction(&mut rng);
        let state_root = waiting.fee_transition().unwrap().global_state_root();
        let ledger =
            Arc::new(MockLedgerService::new(sample_committee(&mut rng)).with_unknown_state_roots([state_root]));
        let consensus = sample_consensus(ledger.clone(), &mut rng).await;

        // The transaction is held back, without a fee check.
        consensus.admit_unconfirmed_transaction(waiting.clone(), noop()).await.unwrap();
        assert!(!consensus.contains_transaction(&waiting.id()));
        assert_eq!(ledger.num_fee_checks(), 0);
        assert_eq!(consensus.awaiting_state_root.lock().entries.len(), 1);

        // It stays held back until the ledger advances and knows the root.
        ledger.advance_height();
        assert!(consensus.take_awaited_transactions(10).is_empty());
        ledger.learn_state_root(&state_root);
        assert!(consensus.take_awaited_transactions(10).is_empty(), "checked once per height");
        ledger.advance_height();
        let ready = consensus.take_awaited_transactions(10);
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].transaction.id(), waiting.id());
        assert!(consensus.awaiting_state_root.lock().entries.is_empty());
        assert_eq!(consensus.awaiting_state_root.lock().num_bytes, 0);
    }

    #[tokio::test]
    async fn held_back_transactions_are_limited_in_bytes() {
        let mut rng = TestRng::default();
        let waiting = sample_execution_transaction(&mut rng);
        let size = waiting.to_bytes_le().unwrap().len();
        let state_root = waiting.fee_transition().unwrap().global_state_root();
        let ledger =
            Arc::new(MockLedgerService::new(sample_committee(&mut rng)).with_unknown_state_roots([state_root]));
        let consensus = sample_consensus(ledger.clone(), &mut rng).await;

        // One byte too many: the transaction is dropped and forgotten.
        consensus.awaiting_state_root.lock().num_bytes = MAX_AWAITING_STATE_ROOT_BYTES - size + 1;
        consensus.admit_unconfirmed_transaction(waiting.clone(), noop()).await.unwrap();
        assert!(consensus.awaiting_state_root.lock().entries.is_empty());
        assert!(!is_seen(&consensus, &waiting.id()));

        // Exactly enough room: the transaction is held back.
        consensus.awaiting_state_root.lock().num_bytes = MAX_AWAITING_STATE_ROOT_BYTES - size;
        consensus.admit_unconfirmed_transaction(waiting.clone(), noop()).await.unwrap();
        assert_eq!(consensus.awaiting_state_root.lock().entries.len(), 1);
        assert_eq!(consensus.awaiting_state_root.lock().num_bytes, MAX_AWAITING_STATE_ROOT_BYTES);

        // Its bytes are released once it leaves.
        ledger.learn_state_root(&state_root);
        ledger.advance_height();
        assert_eq!(consensus.take_awaited_transactions(10).len(), 1);
        assert_eq!(consensus.awaiting_state_root.lock().num_bytes, MAX_AWAITING_STATE_ROOT_BYTES - size);
    }

    #[tokio::test]
    async fn a_transaction_whose_state_root_stays_unknown_is_dropped_and_forgotten() {
        let mut rng = TestRng::default();
        let waiting = sample_execution_transaction(&mut rng);
        let state_root = waiting.fee_transition().unwrap().global_state_root();
        let ledger =
            Arc::new(MockLedgerService::new(sample_committee(&mut rng)).with_unknown_state_roots([state_root]));
        let consensus = sample_consensus(ledger.clone(), &mut rng).await;

        consensus.admit_unconfirmed_transaction(waiting.clone(), noop()).await.unwrap();
        for _ in 1..MAX_STATE_ROOT_WAIT_BLOCKS {
            ledger.advance_height();
            assert!(consensus.take_awaited_transactions(10).is_empty());
            assert!(is_seen(&consensus, &waiting.id()));
        }
        ledger.advance_height();
        assert!(consensus.take_awaited_transactions(10).is_empty());
        assert!(consensus.awaiting_state_root.lock().entries.is_empty());
        assert_eq!(consensus.awaiting_state_root.lock().num_bytes, 0);
        assert!(!is_seen(&consensus, &waiting.id()));
    }

    /// A held-back transaction that is dropped before any check is forgotten alone: its ID stays verified, so
    /// another transaction with the ID that arrives by gossip gets no fee check. It is dropped when its wait
    /// for the state root expires, and when too many transactions are held back.
    ///
    /// The BFT worker does not run over the mock ledger. The test marks the ID as verified in place of the worker.
    #[tokio::test]
    async fn a_dropped_held_back_transaction_leaves_its_id_verified() {
        let mut rng = TestRng::default();
        let verified = sample_execution_transaction(&mut rng);
        // A copy with the same ID and a global state root that the ledger does not know.
        let state_root = <CurrentNetwork as Network>::StateRoot::from(Field::rand(&mut rng));
        let waiting = with_state_root(verified.clone(), state_root);
        assert_eq!(waiting.id(), verified.id());
        let ledger =
            Arc::new(MockLedgerService::new(sample_committee(&mut rng)).with_unknown_state_roots([state_root]));
        let consensus = sample_consensus(ledger.clone(), &mut rng).await;

        // The copy is held back, and its ID is verified. Its wait for the state root expires, and it is dropped.
        assert_eq!(arrive(&consensus, &waiting).await, None);
        assert_eq!(consensus.awaiting_state_root.lock().entries.len(), 1);
        consensus.seen_transactions.lock().mark_verified(waiting.id(), false);
        for _ in 0..MAX_STATE_ROOT_WAIT_BLOCKS {
            ledger.advance_height();
            assert!(consensus.take_awaited_transactions(10).is_empty());
        }
        assert!(consensus.awaiting_state_root.lock().entries.is_empty());
        // The ID is still verified: the transaction is recently seen.
        assert_eq!(arrive(&consensus, &verified).await, None);

        // The copy is held back again, as it is when it leaves the queue with its state root unknown. Too many
        // transactions are held back, and it is dropped.
        consensus.awaiting_state_root.lock().num_entries = MAX_AWAITING_STATE_ROOT;
        consensus.await_state_root(queued(&waiting), waiting.to_bytes_le().unwrap().len());
        assert!(consensus.awaiting_state_root.lock().entries.is_empty());
        // The ID is still verified: the transaction is recently seen.
        assert_eq!(arrive(&consensus, &verified).await, None);
        assert!(!consensus.contains_transaction(&verified.id()));
        assert_eq!(ledger.num_fee_checks(), 0);
    }

    #[tokio::test]
    async fn a_held_back_transaction_whose_root_is_known_waits_for_room() {
        let mut rng = TestRng::default();
        let waiting = sample_execution_transaction(&mut rng);
        let state_root = waiting.fee_transition().unwrap().global_state_root();
        let ledger =
            Arc::new(MockLedgerService::new(sample_committee(&mut rng)).with_unknown_state_roots([state_root]));
        let consensus = sample_consensus(ledger.clone(), &mut rng).await;

        consensus.admit_unconfirmed_transaction(waiting.clone(), noop()).await.unwrap();
        ledger.learn_state_root(&state_root);
        // There is no room until long past the deadline, and the transaction stays held back.
        for _ in 0..=MAX_STATE_ROOT_WAIT_BLOCKS {
            ledger.advance_height();
            assert!(consensus.take_awaited_transactions(0).is_empty());
            assert!(is_seen(&consensus, &waiting.id()));
        }
        ledger.advance_height();
        let ready = consensus.take_awaited_transactions(10);
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].transaction.id(), waiting.id());
        let awaiting = consensus.awaiting_state_root.lock();
        assert_eq!((awaiting.entries.len(), awaiting.num_entries, awaiting.num_bytes), (0, 0, 0));
    }

    #[tokio::test]
    async fn the_count_limit_includes_transactions_being_rechecked() {
        let mut rng = TestRng::default();
        let waiting = sample_execution_transaction(&mut rng);
        let state_root = waiting.fee_transition().unwrap().global_state_root();
        let ledger =
            Arc::new(MockLedgerService::new(sample_committee(&mut rng)).with_unknown_state_roots([state_root]));
        let consensus = sample_consensus(ledger.clone(), &mut rng).await;

        // A full count, with every entry taken out for a recheck: the transaction is dropped and forgotten.
        consensus.awaiting_state_root.lock().num_entries = MAX_AWAITING_STATE_ROOT;
        consensus.admit_unconfirmed_transaction(waiting.clone(), noop()).await.unwrap();
        assert!(consensus.awaiting_state_root.lock().entries.is_empty());
        assert!(!is_seen(&consensus, &waiting.id()));
    }

    #[tokio::test]
    async fn held_back_deployments_count_against_the_deployment_budget() {
        let mut rng = TestRng::default();
        let deployment = sample_deployment_transaction(&mut rng);
        let size = deployment.to_bytes_le().unwrap().len();
        let ledger = Arc::new(MockLedgerService::new(sample_committee(&mut rng)));
        let consensus = sample_consensus(ledger.clone(), &mut rng).await;

        {
            let mut awaiting = consensus.awaiting_state_root.lock();
            for _ in 0..=MAX_DEPLOYMENTS_PER_INTERVAL {
                assert!(awaiting.push(queued(&deployment), 0, size));
            }
        }
        ledger.advance_height();
        assert_eq!(consensus.take_awaited_transactions(10).len(), MAX_DEPLOYMENTS_PER_INTERVAL);
        {
            let awaiting = consensus.awaiting_state_root.lock();
            assert_eq!((awaiting.entries.len(), awaiting.resolved.len(), awaiting.num_entries), (0, 1, 1));
        }
        // The next pass takes the remaining deployment without waiting for another block.
        assert_eq!(consensus.take_awaited_transactions(10).len(), 1);
        let awaiting = consensus.awaiting_state_root.lock();
        assert_eq!((awaiting.resolved.len(), awaiting.num_entries, awaiting.num_bytes), (0, 0, 0));
    }

    #[tokio::test]
    async fn a_held_back_transaction_whose_root_is_known_is_taken_without_waiting_for_a_block() {
        let mut rng = TestRng::default();
        let waiting = sample_execution_transaction(&mut rng);
        let state_root = waiting.fee_transition().unwrap().global_state_root();
        let ledger =
            Arc::new(MockLedgerService::new(sample_committee(&mut rng)).with_unknown_state_roots([state_root]));
        let consensus = sample_consensus(ledger.clone(), &mut rng).await;

        consensus.admit_unconfirmed_transaction(waiting.clone(), noop()).await.unwrap();
        ledger.learn_state_root(&state_root);
        ledger.advance_height();
        // This pass finds the root, but there is no room.
        assert!(consensus.take_awaited_transactions(0).is_empty());
        // A later pass at the same height takes the transaction.
        let ready = consensus.take_awaited_transactions(10);
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].transaction.id(), waiting.id());
    }

    #[tokio::test]
    async fn a_caller_cancelled_during_the_fee_check_does_not_lose_the_transaction() {
        let mut rng = TestRng::default();
        let transaction = sample_execution_transaction(&mut rng);
        let consensus = sample_consensus(Arc::new(MockLedgerService::new(sample_committee(&mut rng))), &mut rng).await;

        // Hold every fee check slot, so that the admission waits in the fee check.
        let slots = consensus.fee_check_slots.acquire_many(MAX_PARALLEL_FEE_CHECKS as u32).await.unwrap();
        let caller = {
            let (consensus, transaction) = (consensus.clone(), transaction.clone());
            tokio::spawn(async move { consensus.add_unconfirmed_transaction(transaction, || {}).await })
        };
        wait_until(|| is_seen(&consensus, &transaction.id())).await;
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        drop(slots);
        // The admission finishes, and the transaction reaches the memory pool. The drain that follows panics,
        // because the primary does not run in this test.
        wait_until(|| consensus.contains_transaction(&transaction.id())).await;
    }

    /// A freeze that passes while a deployment waits for a fee check slot stops the check, and the deployment
    /// can be sent again after the thaw.
    #[tokio::test]
    async fn a_freeze_that_passes_during_the_wait_for_a_fee_check_refuses_the_deployment() {
        let mut rng = TestRng::default();
        let deployment = sample_deployment_transaction(&mut rng);
        let ledger = Arc::new(MockLedgerService::new(sample_committee(&mut rng)));
        let consensus = sample_consensus(ledger.clone(), &mut rng).await;

        // Hold every fee check slot, so that the admission waits for one.
        let slots = consensus.fee_check_slots.acquire_many(MAX_PARALLEL_FEE_CHECKS as u32).await.unwrap();
        let admission = {
            let (consensus, deployment) = (consensus.clone(), deployment.clone());
            tokio::spawn(async move { consensus.admit_unconfirmed_transaction(deployment, noop()).await })
        };
        wait_until(|| is_seen(&consensus, &deployment.id())).await;
        // A freeze passes, then the slots are released.
        ledger.set_deployment_freeze(Some(FREEZE));
        drop(slots);
        let error = admission.await.unwrap().unwrap_err();
        assert!(DeploymentsFrozen::is_in(&error), "{error}");
        assert_eq!(ledger.num_fee_checks(), 0);
        assert!(!is_seen(&consensus, &deployment.id()));
        assert!(!consensus.contains_transaction(&deployment.id()));

        // After the thaw, the same deployment is checked and admitted.
        ledger.set_deployment_freeze(None);
        assert!(consensus.admit_unconfirmed_transaction(deployment.clone(), noop()).await.unwrap());
        assert_eq!(ledger.num_fee_checks(), 1);
        assert!(consensus.contains_transaction(&deployment.id()));
    }

    #[tokio::test]
    async fn a_transaction_over_the_pending_fee_check_limit_is_rejected_and_forgotten() {
        let mut rng = TestRng::default();
        let ledger = Arc::new(MockLedgerService::new(sample_committee(&mut rng)));
        let consensus = sample_consensus(ledger.clone(), &mut rng).await;
        let transaction = sample_execution_transaction(&mut rng);

        // While the limit is reached, the transaction is rejected before its fee check, and forgotten.
        let pending = consensus.pending_fee_checks.try_acquire_many(MAX_PENDING_FEE_CHECKS as u32).unwrap();
        for _ in 0..2 {
            assert!(consensus.admit_unconfirmed_transaction(transaction.clone(), noop()).await.is_err());
            assert!(!is_seen(&consensus, &transaction.id()));
        }
        assert_eq!(ledger.num_fee_checks(), 0);

        // Once the pending checks finish, a resubmission is checked and queued.
        drop(pending);
        consensus.admit_unconfirmed_transaction(transaction.clone(), noop()).await.unwrap();
        assert_eq!(ledger.num_fee_checks(), 1);
        assert!(consensus.contains_transaction(&transaction.id()));
        assert_eq!(consensus.pending_fee_checks.available_permits(), MAX_PENDING_FEE_CHECKS);
    }

    #[tokio::test]
    async fn a_transaction_returned_by_an_older_sweep_is_checked_again_at_the_same_height() {
        let mut rng = TestRng::default();
        let waiting = sample_execution_transaction(&mut rng);
        let later = sample_execution_transaction(&mut rng);
        let state_root = waiting.fee_transition().unwrap().global_state_root();
        let later_state_root = later.fee_transition().unwrap().global_state_root();
        let ledger = Arc::new(
            MockLedgerService::new(sample_committee(&mut rng)).with_unknown_state_roots([state_root, later_state_root]),
        );
        let consensus = sample_consensus(ledger.clone(), &mut rng).await;
        consensus.admit_unconfirmed_transaction(waiting.clone(), noop()).await.unwrap();

        // Sweep A finds the root unknown, and pauses before it returns the transaction.
        let barrier = Arc::new(std::sync::Barrier::new(2));
        ledger.pause_next_lookup_of_state_root(state_root, barrier.clone());
        let sweep_a = {
            let consensus = consensus.clone();
            std::thread::spawn(move || consensus.take_awaited_transactions(10))
        };
        barrier.wait();
        // Meanwhile another transaction is held back, the root becomes known in the next block, and sweep B checks
        // the held-back transactions at the new height.
        consensus.admit_unconfirmed_transaction(later, noop()).await.unwrap();
        ledger.learn_state_root(&state_root);
        ledger.advance_height();
        assert!(consensus.take_awaited_transactions(10).iter().all(|queued| queued.transaction.id() != waiting.id()));
        // Sweep A returns the transaction.
        barrier.wait();
        assert!(sweep_a.join().unwrap().is_empty());

        // A later pass at the same height checks it again, and takes it.
        let ready = consensus.take_awaited_transactions(10);
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].transaction.id(), waiting.id());
    }

    #[tokio::test]
    async fn a_submitted_transaction_runs_its_callback_once_the_worker_accepts_it() {
        let mut rng = TestRng::default();
        let (consensus, PrimaryReceiver { mut rx_unconfirmed_transaction, .. }, state_root) =
            sample_running_consensus(&mut rng).await;
        let transaction = with_state_root(sample_execution_transaction(&mut rng), state_root);
        let verified = Arc::new(std::sync::atomic::AtomicBool::new(false));

        // The submission returns once the transaction is in the memory pool, before the worker's check.
        let on_verified = {
            let verified = verified.clone();
            move || verified.store(true, std::sync::atomic::Ordering::SeqCst)
        };
        let admission = consensus.submit_unconfirmed_transaction(transaction.clone(), on_verified).await.unwrap();
        assert_eq!(admission, TransactionAdmission::Inserted);
        let (id, _, callback) = tokio::time::timeout(Duration::from_secs(10), rx_unconfirmed_transaction.recv())
            .await
            .expect("the submission never reached the primary")
            .expect("the channel is open");
        assert_eq!(id, transaction.id());
        // The callback waits for the worker's check.
        assert!(!verified.load(std::sync::atomic::Ordering::SeqCst));

        callback.send(Ok(true)).ok();
        wait_until(|| verified.load(std::sync::atomic::Ordering::SeqCst)).await;
    }

    /// A copy of a transaction that the BFT worker accepted, with the same ID, the fee intact and another
    /// execution proof, is recently seen: it gets no fee check and no place in the queue.
    ///
    /// The test answers the primary's channel in place of the worker. The transaction enters by a client's
    /// submission, which runs no fee check: the ledger of a consensus whose BFT runs rejects the fee proof of the
    /// sample, on the gossip path too.
    #[tokio::test]
    async fn a_copy_of_a_transaction_the_worker_accepted_is_recently_seen() {
        let mut rng = TestRng::default();
        let (consensus, PrimaryReceiver { mut rx_unconfirmed_transaction, .. }, state_root) =
            sample_running_consensus(&mut rng).await;
        let valid = with_state_root(sample_execution_transaction(&mut rng), state_root);
        let (_, copy) = copies_with_other_proofs(&valid);
        let verified = Arc::new(std::sync::atomic::AtomicBool::new(false));

        // The transaction is queued, leaves the queue for the worker, and the worker accepts it.
        let on_verified = {
            let verified = verified.clone();
            move || verified.store(true, std::sync::atomic::Ordering::SeqCst)
        };
        let admission = consensus.submit_unconfirmed_transaction(valid.clone(), on_verified).await.unwrap();
        assert_eq!(admission, TransactionAdmission::Inserted);
        let (id, _, callback) = tokio::time::timeout(Duration::from_secs(10), rx_unconfirmed_transaction.recv())
            .await
            .expect("the submission never reached the primary")
            .expect("the channel is open");
        assert_eq!(id, valid.id());
        callback.send(Ok(true)).ok();
        wait_until(|| verified.load(std::sync::atomic::Ordering::SeqCst)).await;
        assert!(!consensus.contains_transaction(&valid.id()));

        // The copy arrives by gossip. It is answered as recently seen, before the fee check, and is not queued.
        assert_eq!(arrive(&consensus, &copy).await, None);
        assert!(!consensus.contains_transaction(&valid.id()));
        assert_eq!(consensus.awaiting_state_root.lock().num_entries, 0);
    }

    #[tokio::test]
    async fn a_cancelled_submission_does_not_lose_the_transactions_taken_from_the_queue() {
        let mut rng = TestRng::default();
        let (consensus, PrimaryReceiver { mut rx_unconfirmed_transaction, .. }, state_root) =
            sample_running_consensus(&mut rng).await;
        let transactions: Vec<_> =
            (0..3).map(|_| with_state_root(sample_execution_transaction(&mut rng), state_root)).collect();
        let (submitted, queued) = transactions.split_last().expect("there are transactions");
        for transaction in queued {
            let priority_fee = transaction.priority_fee_amount().expect("the sample has a public fee");
            consensus
                .transactions_queue
                .write()
                .insert(transaction.id(), transaction.clone(), checksum(transaction), priority_fee, noop())
                .expect("the queue has room");
        }

        // The submission queues its transaction, and a task of its own takes every transaction from the queue and waits
        // for the primary to answer the first.
        let caller = {
            let (consensus, submitted) = (consensus.clone(), submitted.clone());
            tokio::spawn(async move { consensus.submit_unconfirmed_transaction(submitted, || {}).await })
        };
        let (first_id, _, first_callback) =
            tokio::time::timeout(Duration::from_secs(10), rx_unconfirmed_transaction.recv())
                .await
                .expect("the submission never reached the primary")
                .expect("the channel is open");
        assert_eq!(consensus.transactions_queue.read().transactions().count(), 0);

        // The caller is cancelled if it has not returned yet, and the primary answers afterwards.
        caller.abort();
        let _ = caller.await;
        first_callback.send(Ok(true)).ok();

        // The other transactions taken from the queue still reach the primary.
        let rest = transactions.iter().map(|transaction| transaction.id()).filter(|id| *id != first_id).collect();
        answer_hand_offs(&mut rx_unconfirmed_transaction, rest).await;
    }

    #[tokio::test]
    async fn a_cancelled_caller_does_not_lose_the_solutions_taken_from_the_queue() {
        let mut rng = TestRng::default();
        let (consensus, PrimaryReceiver { mut rx_unconfirmed_solution, .. }, _) =
            sample_running_consensus(&mut rng).await;
        let solutions: Vec<_> = (0..3)
            .map(|_| {
                let private_key = PrivateKey::<CurrentNetwork>::new(&mut rng).expect("couldn't sample a private key");
                let address = Address::try_from(private_key).expect("a private key has an address");
                let partial_solution = PartialSolution::new(rng.random(), address, rng.random())
                    .expect("couldn't sample a partial solution");
                Solution::new(partial_solution, rng.random())
            })
            .collect();
        let (added, queued) = solutions.split_last().expect("there are solutions");
        for solution in queued {
            consensus.solutions_queue.lock().push(solution.id(), *solution);
        }

        // The caller takes every solution from the queue, and waits for the primary to answer the first.
        let caller = {
            let (consensus, added) = (consensus.clone(), *added);
            tokio::spawn(async move { consensus.add_unconfirmed_solution(added).await })
        };
        let (first_id, _, first_callback) =
            tokio::time::timeout(Duration::from_secs(10), rx_unconfirmed_solution.recv())
                .await
                .expect("the solution never reached the primary")
                .expect("the channel is open");
        assert_eq!(consensus.solutions_queue.lock().len(), 0);

        // The caller is cancelled, and the primary answers afterwards.
        caller.abort();
        assert!(caller.await.expect_err("the caller was aborted").is_cancelled());
        first_callback.send(Ok(true)).ok();

        // The other solutions taken from the queue still reach the primary.
        let rest = solutions.iter().map(|solution| solution.id()).filter(|id| *id != first_id).collect();
        answer_hand_offs(&mut rx_unconfirmed_solution, rest).await;
    }

    /// Answers each hand-off to the primary as a success until every given ID has arrived. Panics after 10 s.
    async fn answer_hand_offs<Id: Eq + Hash + Debug, Item>(
        receiver: &mut mpsc::Receiver<(Id, Item, oneshot::Sender<Result<bool>>)>,
        mut ids: HashSet<Id>,
    ) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while !ids.is_empty() {
                let (id, _, callback) = receiver.recv().await.expect("the channel is open");
                assert!(ids.remove(&id), "unexpected hand-off of {id:?}");
                callback.send(Ok(true)).ok();
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{} items taken from the queue never reached the primary", ids.len()));
    }

    #[tokio::test]
    async fn a_transaction_that_does_not_enter_the_queue_does_not_drain_it() {
        let mut rng = TestRng::default();
        let held_back = sample_execution_transaction(&mut rng);
        let state_root = held_back.fee_transition().unwrap().global_state_root();
        let ledger =
            Arc::new(MockLedgerService::new(sample_committee(&mut rng)).with_unknown_state_roots([state_root]));
        let consensus = sample_consensus(ledger.clone(), &mut rng).await;

        // Neither a transaction held back nor one seen recently reaches the drain. The drain fails here, because
        // the primary does not run in this test.
        consensus.add_unconfirmed_transaction(held_back, || {}).await.unwrap();
        ledger.learn_state_root(&state_root);
        let seen = sample_execution_transaction_with_priority_fee(&mut rng, Some(0));
        assert!(consensus.admit_unconfirmed_transaction(seen.clone(), noop()).await.unwrap());
        consensus.add_unconfirmed_transaction(seen, || {}).await.unwrap();
    }

    /// Waits up to 10 s for the condition to hold.
    async fn wait_until(condition: impl Fn() -> bool) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while !condition() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }

    /// The freeze window the freeze tests use.
    const FREEZE: FreezeWindow = FreezeWindow { start: 20, end: 30 };

    #[tokio::test]
    async fn a_frozen_deployment_is_refused_before_any_check() {
        let mut rng = TestRng::default();
        let deployment = sample_deployment_transaction(&mut rng);
        let ledger = Arc::new(MockLedgerService::new(sample_committee(&mut rng)).with_deployment_freeze(FREEZE));
        let consensus = sample_consensus(ledger.clone(), &mut rng).await;

        let error = consensus.admit_unconfirmed_transaction(deployment.clone(), noop()).await.unwrap_err();
        assert!(DeploymentsFrozen::is_in(&error), "{error}");
        // A client's submission, such as a REST broadcast, is refused the same way.
        let error = consensus.submit_unconfirmed_transaction(deployment.clone(), || {}).await.unwrap_err();
        assert!(DeploymentsFrozen::is_in(&error), "{error}");
        assert!(!consensus.contains_transaction(&deployment.id()));
        assert!(!is_seen(&consensus, &deployment.id()));
        assert_eq!(ledger.num_fee_checks(), 0);

        // After the thaw, the same deployment is admitted.
        ledger.set_deployment_freeze(None);
        assert!(consensus.admit_unconfirmed_transaction(deployment.clone(), noop()).await.unwrap());
        assert!(consensus.contains_transaction(&deployment.id()));
    }

    #[tokio::test]
    async fn a_freeze_drops_and_forgets_queued_and_held_back_deployments() {
        let mut rng = TestRng::default();
        let deployment = sample_deployment_transaction(&mut rng);
        let state_root = deployment.fee_transition().unwrap().global_state_root();
        let execution = sample_execution_transaction(&mut rng);
        let execution_state_root = execution.fee_transition().unwrap().global_state_root();
        let execution_size = execution.to_bytes_le().unwrap().len();
        let ledger = Arc::new(
            MockLedgerService::new(sample_committee(&mut rng))
                .with_unknown_state_roots([state_root, execution_state_root]),
        );
        let consensus = sample_consensus(ledger.clone(), &mut rng).await;

        // Both are held back for their global state root.
        assert!(!consensus.admit_unconfirmed_transaction(deployment.clone(), noop()).await.unwrap());
        assert!(!consensus.admit_unconfirmed_transaction(execution.clone(), noop()).await.unwrap());
        assert_eq!(consensus.awaiting_state_root.lock().num_entries, 2);
        assert!(is_seen(&consensus, &deployment.id()));

        // A freeze passes: the next pass drops the held-back deployment and forgets it, and keeps the execution.
        ledger.set_deployment_freeze(Some(FREEZE));
        consensus.drop_frozen_deployments();
        {
            let awaiting = consensus.awaiting_state_root.lock();
            assert_eq!((awaiting.entries.len(), awaiting.num_entries, awaiting.num_bytes), (1, 1, execution_size));
            assert_eq!(awaiting.entries[0].0.transaction.id(), execution.id());
        }
        assert!(!is_seen(&consensus, &deployment.id()));
        assert!(is_seen(&consensus, &execution.id()));

        // After the thaw, the same deployment is admitted again once its root is known.
        ledger.set_deployment_freeze(None);
        ledger.learn_state_root(&state_root);
        assert!(consensus.admit_unconfirmed_transaction(deployment.clone(), noop()).await.unwrap());
        assert!(consensus.contains_transaction(&deployment.id()));

        // A freeze drops the queued deployment and forgets it too.
        ledger.set_deployment_freeze(Some(FREEZE));
        consensus.drop_frozen_deployments();
        assert!(!consensus.contains_transaction(&deployment.id()));
        assert!(!is_seen(&consensus, &deployment.id()));
    }

    #[tokio::test]
    async fn a_held_back_deployment_is_not_taken_while_frozen() {
        let mut rng = TestRng::default();
        let deployment = sample_deployment_transaction(&mut rng);
        let state_root = deployment.fee_transition().unwrap().global_state_root();
        let ledger =
            Arc::new(MockLedgerService::new(sample_committee(&mut rng)).with_unknown_state_roots([state_root]));
        let consensus = sample_consensus(ledger.clone(), &mut rng).await;

        assert!(!consensus.admit_unconfirmed_transaction(deployment.clone(), noop()).await.unwrap());
        // Its root becomes known, but a freeze has passed: it stays held back.
        ledger.learn_state_root(&state_root);
        ledger.advance_height();
        ledger.set_deployment_freeze(Some(FREEZE));
        assert!(consensus.take_awaited_transactions(10).is_empty());
        assert_eq!(consensus.awaiting_state_root.lock().resolved.len(), 1);
        // After the thaw, it is taken.
        ledger.set_deployment_freeze(None);
        let ready = consensus.take_awaited_transactions(10);
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].transaction.id(), deployment.id());
    }

    fn queued(transaction: &Transaction<CurrentNetwork>) -> Queued<CurrentNetwork> {
        Queued { transaction: transaction.clone(), checksum: checksum(transaction), on_verified: Box::new(|| ()) }
    }

    /// A freeze drops the held-back deployments, whether or not their global state root is known yet,
    /// keeps the executions, and releases the dropped deployments' count and bytes.
    #[test]
    fn test_awaiting_state_root_drops_deployments() {
        let rng = &mut TestRng::default();
        let unresolved_deployment =
            snarkvm::ledger::test_helpers::sample_deployment_transaction(2, 0, false, true, rng);
        let resolved_deployment = snarkvm::ledger::test_helpers::sample_deployment_transaction(2, 0, false, false, rng);
        let unresolved_execution = sample_execution_transaction(rng);
        let resolved_execution = sample_execution_transaction(rng);

        let mut awaiting = AwaitingStateRoot::<CurrentNetwork>::default();
        for (transaction, size) in [
            (&unresolved_deployment, 100),
            (&resolved_deployment, 200),
            (&unresolved_execution, 10),
            (&resolved_execution, 20),
        ] {
            assert!(awaiting.push(queued(transaction), 1, size));
        }
        // The global state roots of the second deployment and the second execution become known.
        let (unresolved, resolved): (Vec<_>, Vec<_>) =
            std::mem::take(&mut awaiting.entries).into_iter().partition(|(queued, ..)| {
                [unresolved_deployment.id(), unresolved_execution.id()].contains(&queued.transaction.id())
            });
        awaiting.entries = unresolved;
        awaiting.resolved = resolved.into_iter().map(|(queued, _, size)| (queued, size)).collect();

        assert_eq!(awaiting.drop_deployments(), vec![unresolved_deployment.id(), resolved_deployment.id()]);
        assert_eq!(awaiting.num_entries, 2);
        assert_eq!(awaiting.num_bytes, 30);
        let entry_ids = awaiting.entries.iter().map(|(queued, ..)| queued.transaction.id()).collect_vec();
        assert_eq!(entry_ids, vec![unresolved_execution.id()]);
        let resolved_ids = awaiting.resolved.iter().map(|(queued, _)| queued.transaction.id()).collect_vec();
        assert_eq!(resolved_ids, vec![resolved_execution.id()]);
        // Nothing is left to drop.
        assert!(awaiting.drop_deployments().is_empty());
    }
}
