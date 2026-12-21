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
    BeginLedgerUpdateError,
    CommitteeNotFound,
    DeploymentFreezeCache,
    LedgerService,
    LedgerUpdateService,
    check_unless_frozen,
    deserialize_solution_strict,
    deserialize_transaction_strict,
    fmt_id,
    spawn_blocking,
};

#[cfg(feature = "dev-committee-override")]
use snarkos_utilities::{DevHotswapConfig, NodeDataDir};
use snarkos_utilities::{
    Stoppable,
    cfg_into_iter,
    locks::parking_lot::{Mutex, MutexGuard, RwLock},
};

#[cfg(feature = "dev-committee-override")]
use snarkvm::ledger::DevCommitteeOptions;
use snarkvm::{
    ledger::{
        Block,
        CheckBlockError,
        Ledger,
        PendingBlock,
        Transaction,
        authority::Authority,
        committee::Committee,
        narwhal::{BatchCertificate, Data, Subdag, Transmission, TransmissionID},
        puzzle::{Solution, SolutionID},
        store::ConsensusStorage,
    },
    prelude::{
        Address,
        ConsensusVersion,
        Field,
        Network,
        Result,
        bail,
        consensus_config_value_by_version,
        transaction_compute_spend_in_microcredits,
    },
    synthesizer::process::aleo_protocol_controls::FreezeWindow,
};

use anyhow::{anyhow, ensure};
use indexmap::IndexMap;
use rayon::prelude::*;
use tracing::debug;

use std::{
    fmt,
    ops::{Deref, Range},
    sync::Arc,
};

/// A core ledger service.
#[allow(clippy::type_complexity)]
pub struct CoreLedgerService<N: Network, C: ConsensusStorage<N>> {
    ledger: Ledger<N, C>,
    latest_leader: Arc<RwLock<Option<(u64, Address<N>)>>>,
    stoppable: Arc<dyn Stoppable>,
    /// Serializes the updates of the ledger. A [`LedgerUpdate`] holds it.
    ///
    /// Hazard: it stays held across the check and the advance of a block, which use `rayon` inside
    /// snarkVM. That is safe only while no `rayon` task takes this lock. The lock check of
    /// `snarkos_utilities::locks` does not see the `rayon` work of snarkVM.
    update_lock: Arc<Mutex<()>>,
    /// The deployment freeze policy, read at most once per block.
    deployment_freeze: Arc<DeploymentFreezeCache<N>>,
}

/// A transactional update to the ledger.
pub struct LedgerUpdate<'a, N: Network, C: ConsensusStorage<N>> {
    ledger: Ledger<N, C>,
    _lock: MutexGuard<'a, ()>,
}

impl<'a, N: Network, C: ConsensusStorage<N>> LedgerUpdateService<N> for LedgerUpdate<'a, N, C> {
    fn check_block_subdag(
        &self,
        block: Block<N>,
        prefix: &[PendingBlock<N>],
    ) -> Result<PendingBlock<N>, CheckBlockError<N>> {
        self.ledger.check_block_subdag(block, prefix)
    }

    fn check_block_content(&self, block: PendingBlock<N>) -> Result<Block<N>, CheckBlockError<N>> {
        self.ledger.check_block_content(block, &mut rand::rng())
    }

    /// Checks the given block is valid next block.
    fn check_next_block(&self, block: Block<N>) -> Result<Block<N>, CheckBlockError<N>> {
        let pending = self.ledger.check_block_subdag(block, &[])?;
        self.check_block_content(pending)
    }

    /// Returns a candidate for the next block in the ledger, using a committed subdag and its transmissions.
    fn prepare_advance_to_next_quorum_block(
        &self,
        subdag: Subdag<N>,
        transmissions: IndexMap<TransmissionID<N>, Transmission<N>>,
    ) -> Result<Block<N>, CheckBlockError<N>> {
        let block = self.ledger.prepare_advance_to_next_quorum_block(subdag, transmissions, &mut rand::rng())?;

        // The caller orders the subdag before it begins this update, so a block added in between
        // can hold some of its certificates. A block that commits them again forks this node.
        if let Authority::Quorum(subdag) = block.authority() {
            for certificate_id in subdag.certificate_ids() {
                if self.ledger.contains_certificate(&certificate_id)? {
                    return Err(anyhow!(
                        "Certificate '{}' of the subdag for round {} is already in the ledger",
                        fmt_id(certificate_id),
                        subdag.anchor_round()
                    )
                    .into());
                }
            }
        }

        Ok(block)
    }

    /// Adds the given block as the next block in the ledger.
    fn advance_to_next_block(&self, block: &Block<N>) -> Result<()> {
        // Advance to the next block.
        self.ledger.advance_to_next_block(block)?;
        // Update BFT metrics.
        #[cfg(feature = "metrics")]
        {
            let num_sol = block.solutions().len();
            let num_tx = block.transactions().len();

            metrics::gauge(metrics::bft::HEIGHT, block.height() as f64);
            metrics::gauge(metrics::bft::LAST_COMMITTED_ROUND, block.round() as f64);
            metrics::increment_gauge(metrics::blocks::SOLUTIONS, num_sol as f64);
            metrics::increment_gauge(metrics::blocks::TRANSACTIONS, num_tx as f64);
            metrics::update_block_metrics(block);
        }

        tracing::info!("Advanced to block {} at round {} - {}\n", block.height(), block.round(), block.hash());
        Ok(())
    }
}

impl<N: Network, C: ConsensusStorage<N>> CoreLedgerService<N, C> {
    /// Initializes a new core ledger service.
    pub fn new(ledger: Ledger<N, C>, stoppable: Arc<dyn Stoppable>) -> Self {
        // Initialize the block height and consensus version metrics.
        #[cfg(feature = "metrics")]
        {
            let height = ledger.latest_block().height();
            metrics::gauge(metrics::bft::HEIGHT, height as f64);
            metrics::gauge(
                metrics::consensus::VERSION,
                N::CONSENSUS_VERSION(height).map_or(0.0, |version| version as u16 as f64),
            );
        }

        Self {
            ledger,
            latest_leader: Default::default(),
            stoppable,
            update_lock: Default::default(),
            deployment_freeze: Default::default(),
        }
    }

    /// Returns the deployment freeze policy cache. A node shares it with its REST server and router,
    /// so the policy is read from the ledger at most once per block.
    pub fn deployment_freeze(&self) -> &Arc<DeploymentFreezeCache<N>> {
        &self.deployment_freeze
    }

    /// Returns the deterministic dev committee for rounds at or after the hotswap start,
    /// reading from the snarkVM `Ledger` (which owns the committee under `--dev-on-prod`).
    #[cfg(feature = "dev-committee-override")]
    fn dev_committee_for_round(&self, round: u64) -> Result<Option<Committee<N>>> {
        let Some(dev_committee) = self.ledger.dev_committee() else {
            return Ok(None);
        };
        if round < dev_committee.starting_round() {
            return Ok(None);
        }
        Ok(Some(dev_committee.clone()))
    }
}

/// Resolves the dev committee's starting round prior to loading the ledger.
///
/// Resolution order (highest priority first):
/// 1. The round persisted to `<node_data_dir>/dev-committee-state` from a previous run.
/// 2. `None` — defer to snarkVM, which falls back to the latest block's round at load time
///    and is then persisted by [`persist_dev_committee_start_round_if_unwritten`].
#[cfg(feature = "dev-committee-override")]
pub fn prepare_dev_committee_options(
    node_data_dir: &NodeDataDir,
    config: DevHotswapConfig,
) -> Result<DevCommitteeOptions> {
    let path = node_data_dir.dev_committee_state_path();
    let path_str = path.display();

    let start_round = if path.exists() {
        let contents = std::fs::read_to_string(&path)
            .map_err(|err| anyhow::anyhow!("Failed to read dev committee state from {path_str} - {err}"))?;
        let r = contents.trim().parse::<u64>().map_err(|err| {
            anyhow::anyhow!("Failed to parse dev committee state at {path_str} ({contents}) - {err}",)
        })?;
        tracing::info!("Loaded the dev committee starting round {r} from {path_str}");
        Some(r)
    } else {
        None
    };

    Ok(DevCommitteeOptions {
        start_round,
        dev_num_validators: config.dev_num_validators,
        seed: snarkos_utilities::DEVELOPMENT_MODE_RNG_SEED,
    })
}

/// Persists the given `start_round` to `<node_data_dir>/dev-committee-state` if the file
/// doesn't already exist. Called after the ledger loads with a dev committee, so that the
/// round chosen by snarkVM (its `latest_round()` default) survives restarts.
#[cfg(feature = "dev-committee-override")]
pub fn persist_dev_committee_start_round_if_unwritten(node_data_dir: &NodeDataDir, start_round: u64) -> Result<()> {
    let path = node_data_dir.dev_committee_state_path();
    if !path.exists() {
        write_dev_committee_start_round(&path, start_round)?;
        tracing::info!("Persisted the dev committee starting round {start_round} to {}", path.display());
    }
    Ok(())
}

/// Writes the given `start_round` to the dev committee state file at `path`, creating the
/// parent directory if needed.
#[cfg(feature = "dev-committee-override")]
fn write_dev_committee_start_round(path: &std::path::Path, start_round: u64) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.exists()
    {
        std::fs::create_dir_all(parent).map_err(|err| {
            anyhow::anyhow!("Failed to create dev committee state directory {} - {err}", parent.display())
        })?;
    }
    std::fs::write(path, start_round.to_string())
        .map_err(|err| anyhow::anyhow!("Failed to write dev committee state to {} - {err}", path.display()))?;
    Ok(())
}

impl<N: Network, C: ConsensusStorage<N>> fmt::Debug for CoreLedgerService<N, C> {
    /// Implements a custom `fmt::Debug` for `CoreLedgerService`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoreLedgerService").field("current_committee", &self.current_committee()).finish()
    }
}

#[async_trait]
impl<N: Network, C: ConsensusStorage<N>> LedgerService<N> for CoreLedgerService<N, C> {
    /// Returns the latest round in the ledger.
    fn latest_round(&self) -> u64 {
        self.ledger.latest_round()
    }

    /// Returns the latest block height in the ledger.
    fn latest_block_height(&self) -> u32 {
        self.ledger.latest_height()
    }

    /// Returns the authority-pruning watermark of the block store.
    fn authority_pruned_below(&self) -> Result<Option<u32>> {
        self.ledger.vm().block_store().authority_pruned_below()
    }

    /// Returns the latest block in the ledger.
    fn latest_block(&self) -> Block<N> {
        self.ledger.latest_block()
    }

    /// Returns the latest restrictions ID in the ledger.
    fn latest_restrictions_id(&self) -> Field<N> {
        self.ledger.vm().restrictions().restrictions_id()
    }

    /// Returns the latest cached leader and its associated round.
    fn latest_leader(&self) -> Option<(u64, Address<N>)> {
        *self.latest_leader.read()
    }

    /// Updates the latest cached leader and its associated round.
    fn update_latest_leader(&self, round: u64, leader: Address<N>) {
        *self.latest_leader.write() = Some((round, leader));
    }

    /// Returns `true` if the given block height exists in the ledger.
    fn contains_block_height(&self, height: u32) -> bool {
        self.ledger.contains_block_height(height).unwrap_or(false)
    }

    /// Returns the block height for the given block hash, if it exists.
    fn get_block_height(&self, hash: &N::BlockHash) -> Result<u32> {
        self.ledger.get_height(hash)
    }

    /// Returns the block hash for the given block height, if it exists.
    fn get_block_hash(&self, height: u32) -> Result<N::BlockHash> {
        self.ledger.get_hash(height)
    }

    /// Returns the block round for the given block height, if it exists.
    fn get_block_round(&self, height: u32) -> Result<u64> {
        self.ledger.get_block(height).map(|block| block.round())
    }

    /// Returns the block for the given block height.
    fn get_block(&self, height: u32) -> Result<Block<N>> {
        self.ledger.get_block(height)
    }

    /// Returns the blocks in the given block range.
    /// The range is inclusive of the start and exclusive of the end.
    fn get_blocks(&self, heights: Range<u32>) -> Result<Vec<Block<N>>> {
        cfg_into_iter!(heights).map(|height| self.get_block(height)).collect()
    }

    /// Returns the solution for the given solution ID.
    fn get_solution(&self, solution_id: &SolutionID<N>) -> Result<Option<Solution<N>>> {
        self.ledger.try_get_solution(solution_id)
    }

    /// Returns the unconfirmed transaction for the given transaction ID.
    fn get_unconfirmed_transaction(&self, transaction_id: N::TransactionID) -> Result<Option<Transaction<N>>> {
        self.ledger.try_get_unconfirmed_transaction(&transaction_id)
    }

    /// Returns the batch certificate for the given batch certificate ID.
    fn get_batch_certificate(&self, certificate_id: &Field<N>) -> Result<BatchCertificate<N>> {
        match self.ledger.get_batch_certificate(certificate_id) {
            Ok(Some(certificate)) => Ok(certificate),
            Ok(None) => bail!("No batch certificate found for certificate ID {certificate_id} in the ledger"),
            Err(error) => Err(error),
        }
    }

    /// Returns the current committee.
    fn current_committee(&self) -> Result<Committee<N>> {
        #[cfg(feature = "dev-committee-override")]
        {
            if let Some(dev_committee) = self.ledger.dev_committee() {
                return Ok(dev_committee.clone());
            }
        }

        self.ledger.latest_committee()
    }

    /// Returns the committee for the given round.
    fn get_committee_for_round(&self, round: u64) -> Result<Committee<N>> {
        match self.ledger.get_committee_for_round(round)? {
            Some(committee) => Ok(committee),
            None => Err(CommitteeNotFound { round }.into()),
        }
    }

    /// Returns the committee lookback for the given round.
    fn get_committee_lookback_for_round(&self, round: u64) -> Result<Committee<N>> {
        #[cfg(feature = "dev-committee-override")]
        {
            if let Some(dev_committee) = self.dev_committee_for_round(round)? {
                return Ok(dev_committee);
            }
        }

        // Get the round number for the previous committee. Note, we subtract 2 from odd rounds,
        // because committees are updated in even rounds.
        let previous_round = match round.is_multiple_of(2) {
            true => round.saturating_sub(1),
            false => round.saturating_sub(2),
        };

        // Get the committee lookback round.
        let committee_lookback_round = previous_round.saturating_sub(Committee::<N>::COMMITTEE_LOOKBACK_RANGE);

        // Retrieve the committee for the committee lookback round.
        self.get_committee_for_round(committee_lookback_round)
    }

    /// Returns the deterministic hotswapped dev committee for the given round, if active.
    #[cfg(feature = "dev-committee-override")]
    fn dev_committee_for_round(&self, round: u64) -> Result<Option<Committee<N>>> {
        CoreLedgerService::dev_committee_for_round(self, round)
    }

    /// Returns `true` if the ledger contains the given certificate ID in block history.
    fn contains_certificate(&self, certificate_id: &Field<N>) -> Result<bool> {
        self.ledger.contains_certificate(certificate_id)
    }

    /// Returns `true` if the transmission exists in the ledger.
    fn contains_transmission(&self, transmission_id: &TransmissionID<N>) -> Result<bool> {
        match transmission_id {
            TransmissionID::Ratification => Ok(false),
            TransmissionID::Solution(solution_id, _) => self.ledger.contains_solution_id(solution_id),
            TransmissionID::Transaction(transaction_id, _) => self.ledger.contains_transaction_id(transaction_id),
        }
    }

    /// Returns `true` if the ledger contains the given global state root.
    fn contains_state_root(&self, state_root: &N::StateRoot) -> Result<bool> {
        self.ledger.contains_state_root(state_root)
    }

    /// Ensures that the given transmission is not a fee and matches the given transmission ID.
    fn ensure_transmission_is_well_formed(
        &self,
        transmission_id: TransmissionID<N>,
        transmission: &mut Transmission<N>,
    ) -> Result<()> {
        match (transmission_id, transmission) {
            (TransmissionID::Ratification, Transmission::Ratification) => {
                bail!("Ratification transmissions are currently not supported.")
            }
            (
                TransmissionID::Transaction(expected_transaction_id, expected_checksum),
                Transmission::Transaction(transaction_data),
            ) => {
                // Deserialize the transaction. If the transaction exceeds the maximum size, then return an error.
                let transaction = deserialize_transaction_strict(transaction_data.clone())?;
                // Ensure the transaction ID matches the expected transaction ID.
                if transaction.id() != expected_transaction_id {
                    bail!(
                        "Received mismatching transaction ID - expected {}, found {}",
                        fmt_id(expected_transaction_id),
                        fmt_id(transaction.id()),
                    );
                }

                // Ensure the transmission checksum matches the expected checksum.
                let checksum = transaction_data.to_checksum::<N>()?;
                if checksum != expected_checksum {
                    bail!(
                        "Received mismatching checksum for transaction {} - expected {expected_checksum} but found {checksum}",
                        fmt_id(expected_transaction_id)
                    );
                }

                // Ensure the transaction is not a fee transaction.
                if transaction.is_fee() {
                    bail!("Received a fee transaction in a transmission");
                }

                // Update the transmission with the deserialized transaction.
                *transaction_data = Data::Object(transaction);
            }
            (
                TransmissionID::Solution(expected_solution_id, expected_checksum),
                Transmission::Solution(solution_data),
            ) => {
                match deserialize_solution_strict(solution_data.clone()) {
                    Ok(solution) => {
                        if solution.id() != expected_solution_id {
                            bail!(
                                "Received mismatching solution ID - expected {}, found {}",
                                fmt_id(expected_solution_id),
                                fmt_id(solution.id()),
                            );
                        }

                        // Ensure the transmission checksum matches the expected checksum.
                        let checksum = solution_data.to_checksum::<N>()?;
                        if checksum != expected_checksum {
                            bail!(
                                "Received mismatching checksum for solution {} - expected {expected_checksum} but found {checksum}",
                                fmt_id(expected_solution_id)
                            );
                        }

                        // Update the transmission with the deserialized solution.
                        *solution_data = Data::Object(solution);
                    }
                    Err(err) => {
                        bail!("Failed to deserialize solution: {err}");
                    }
                }
            }
            _ => {
                bail!("Mismatching `(transmission_id, transmission)` pair");
            }
        }

        Ok(())
    }

    /// Checks the given solution is well-formed.
    async fn check_solution_basic(&self, solution_id: SolutionID<N>, solution: Data<Solution<N>>) -> Result<()> {
        // Deserialize the solution.
        let solution = spawn_blocking!(deserialize_solution_strict(solution))?;
        // Ensure the solution ID matches in the solution.
        if solution_id != solution.id() {
            bail!("Invalid solution - expected {solution_id}, found {}", solution.id());
        }

        // Check if the prover has reached their solution limit.
        // While snarkVM will ultimately abort any excess solutions for safety, performing this check
        // here prevents the to-be aborted solutions from propagating through the network.
        let prover_address = solution.address();
        if self.ledger.is_solution_limit_reached(&prover_address, 0) {
            bail!(
                "Invalid Solution '{}' - Prover '{prover_address}' has reached their solution limit for the current epoch",
                fmt_id(solution.id())
            );
        }
        // Compute the current epoch hash.
        let epoch_hash = self.ledger.latest_epoch_hash()?;
        // Retrieve the current proof target.
        let proof_target = self.ledger.latest_proof_target();

        // Ensure that the solution is valid for the given epoch.
        let puzzle = self.ledger.puzzle().clone();
        match spawn_blocking!(puzzle.check_solution(&solution, epoch_hash, proof_target)) {
            Ok(()) => Ok(()),
            Err(e) => bail!("Invalid solution '{}' for the current epoch - {e}", fmt_id(solution_id)),
        }
    }

    /// Returns the deployment freeze window, if deployments are frozen for the next block (node policy).
    fn deployment_freeze_policy(&self) -> Option<FreezeWindow> {
        self.deployment_freeze.policy(&self.ledger)
    }

    /// Checks the given transaction is well-formed and unique.
    async fn check_transaction_basic(
        &self,
        transaction_id: N::TransactionID,
        transaction: Transaction<N>,
    ) -> Result<()> {
        check_transaction_id_and_kind(transaction_id, &transaction)?;
        // Check the transaction is well-formed.
        let ledger = self.ledger.clone();
        spawn_blocking!(ledger.check_transaction_basic(&transaction, None, &mut rand::rng()))
    }

    /// Checks the fee of the given transaction, or the whole transaction if it has no fee, on a blocking
    /// thread, and returns the transaction.
    async fn check_fee(&self, transaction: Transaction<N>) -> Result<Transaction<N>> {
        let ledger = self.ledger.clone();
        let deployment_freeze = self.deployment_freeze.clone();
        spawn_blocking!({
            // A freeze can pass while the admission waits for a fee check slot or a thread, so the freeze is read
            // again just before the check.
            check_unless_frozen(
                transaction.is_deploy(),
                || deployment_freeze.policy(&ledger),
                || match transaction.fee_transition() {
                    // A transaction without a fee is checked in full: the VM applies its own fee exemption.
                    None => ledger.check_transaction_basic(&transaction, None, &mut rand::rng()),
                    Some(_) => ledger.vm().check_fee(&transaction, None, false),
                },
            )
            .map(|()| transaction)
        })
    }

    /// Returns `true` if the ledger contains the given serial number.
    fn contains_serial_number(&self, serial_number: &Field<N>) -> Result<bool> {
        self.ledger.contains_serial_number(serial_number)
    }

    /// Checks a transaction that this node admits from its own memory pool. The deployment freeze is
    /// read again inside the blocking task, just before the check, so a freeze that passes while the
    /// task waits for a thread keeps the deployment from being verified.
    async fn check_transaction_for_admission(
        &self,
        transaction_id: N::TransactionID,
        transaction: Transaction<N>,
    ) -> Result<()> {
        check_transaction_id_and_kind(transaction_id, &transaction)?;
        // Check the transaction is well-formed, unless it is a deployment and deployments are frozen.
        let ledger = self.ledger.clone();
        let deployment_freeze = self.deployment_freeze.clone();
        spawn_blocking!(check_unless_frozen(
            transaction.is_deploy(),
            || deployment_freeze.policy(&ledger),
            || ledger.check_transaction_basic(&transaction, None, &mut rand::rng()),
        ))
    }

    fn check_block_subdag(
        &self,
        block: Block<N>,
        prefix: &[PendingBlock<N>],
    ) -> std::result::Result<PendingBlock<N>, CheckBlockError<N>> {
        self.ledger.check_block_subdag(block, prefix)
    }

    /// Begins a ledger update.
    ///
    /// # Returns
    /// - `Ok(Some(LedgerUpdate<N, C>))` if the ledger update was successfully started.
    /// - `Ok(None)` if the node is stopped.
    /// - `Err(anyhow::Error)` if we failed to acquire the update lock.
    fn begin_ledger_update<'a>(&'a self) -> Result<Box<dyn LedgerUpdateService<N> + 'a>, BeginLedgerUpdateError> {
        if self.stoppable.is_stopped() {
            return Err(BeginLedgerUpdateError::ShuttingDown);
        }

        Ok(Box::new(LedgerUpdate { ledger: self.ledger.clone(), _lock: self.update_lock.lock() }))
    }

    /// Runs the transaction checks and the proof-target computation of the block, so that
    /// `check_next_block` finds them in the VM's and the puzzle's caches when the ledger reaches it.
    fn prefetch_block_checks(&self, block: &Block<N>) {
        let height = block.height();

        // `VM::check_speculate` builds this list and makes this call for the block, so the cache keys match.
        // A transaction the check rejects, for example one that executes a program a queued block
        // deploys first, is not cached and is verified in full when the ledger reaches the block.
        let transactions = block.transactions();
        if !transactions.is_empty() {
            let result = transactions
                .iter()
                .map(|transaction| transaction.to_rejected_id().map(|rejected_id| (transaction.deref(), rejected_id)))
                .collect::<Result<Vec<_>>>()
                .and_then(|transactions| self.ledger.vm().check_transactions(&transactions, &mut rand::rng()));
            if let Err(error) = result {
                debug!("Prefetching the transaction checks of block {height} failed: {error}");
            }
        }

        // The proof targets are cached by solution ID, and `check_next_block` looks them up the same way.
        if let Some(solutions) = block.solutions().deref()
            && let Err(error) = self.ledger.puzzle().get_proof_targets(solutions)
        {
            debug!("Prefetching the proof targets of block {height} failed: {error}");
        }
    }

    /// Returns the spend for a transaction in microcredits.
    /// This is used to limit the amount of compute in the block generation hot
    /// path. This does NOT represent the full costs which a user has to pay.
    fn transaction_spend_in_microcredits(
        &self,
        transaction: &Transaction<N>,
        consensus_version: ConsensusVersion,
    ) -> Result<u64> {
        let transaction_spend_limit =
            consensus_config_value_by_version!(N, TRANSACTION_SPEND_LIMIT, consensus_version).unwrap();
        let id = transaction.id();

        let compute_spend =
            transaction_compute_spend_in_microcredits(self.ledger.vm().process(), transaction, consensus_version)?;
        ensure!(
            compute_spend <= transaction_spend_limit,
            "Transaction '{id}' exceeds the transaction spend limit with compute_spend: '{compute_spend}'"
        );

        Ok(compute_spend)
    }

    fn is_stopped(&self) -> bool {
        self.stoppable.is_stopped()
    }
}

/// Ensures that the transaction has the expected ID and is not a fee transaction, before it is checked.
fn check_transaction_id_and_kind<N: Network>(
    transaction_id: N::TransactionID,
    transaction: &Transaction<N>,
) -> Result<()> {
    // Ensure the transaction ID matches in the transaction.
    if transaction_id != transaction.id() {
        bail!("Invalid transaction - expected {transaction_id}, found {}", transaction.id());
    }
    // Check if the transmission is a fee transaction.
    if transaction.is_fee() {
        bail!("Invalid transaction - 'Transaction::fee' type is not valid at this stage ({})", transaction.id());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use snarkos_utilities::SimpleStoppable;
    use snarkvm::{
        ledger::store::{ConsensusStore, StorageMode, helpers::memory::ConsensusMemory},
        prelude::{Ledger, MainnetV0, PrivateKey, TestRng, VM, Value},
    };
    use std::str::FromStr;

    type CurrentNetwork = MainnetV0;
    type CurrentLedger = Ledger<CurrentNetwork, ConsensusMemory<CurrentNetwork>>;
    type CurrentConsensusStore = ConsensusStore<CurrentNetwork, ConsensusMemory<CurrentNetwork>>;

    /// Tests that prefetching the checks of a block ahead of the tip fills the VM's cache of partially
    /// verified transactions with the block's transactions, and leaves the ledger where it was.
    #[test]
    fn test_prefetch_block_checks_fills_transaction_cache() {
        let rng = &mut TestRng::default();
        let private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();

        // Initialize a ledger at genesis.
        let store = CurrentConsensusStore::open(StorageMode::new_test(None)).unwrap();
        let genesis = VM::from(store).unwrap().genesis_beacon(&private_key, rng).unwrap();
        let ledger = CurrentLedger::load(genesis, StorageMode::new_test(None)).unwrap();

        // Create the next block, with a public transfer.
        let address = Address::try_from(&private_key).unwrap();
        let inputs = [Value::from_str(&address.to_string()).unwrap(), Value::from_str("1u64").unwrap()];
        let transaction = ledger
            .vm()
            .execute(&private_key, ("credits.aleo", "transfer_public"), inputs.into_iter(), None, 0, None, rng)
            .unwrap();
        let block =
            ledger.prepare_advance_to_next_beacon_block(&private_key, vec![], vec![], vec![transaction], rng).unwrap();
        assert_eq!(block.transactions().num_accepted(), 1);

        // Preparing the block verified the transaction, so start from an empty cache.
        let cache = ledger.vm().partially_verified_transactions();
        cache.write().clear();

        let service = CoreLedgerService::new(ledger.clone(), SimpleStoppable::new());
        service.prefetch_block_checks(&block);
        assert_eq!(cache.read().len(), 1);
        assert_eq!(ledger.latest_height(), 0);

        // The same call with the warm cache, as the full check of the block makes it, adds nothing.
        service.prefetch_block_checks(&block);
        assert_eq!(cache.read().len(), 1);
    }
}
