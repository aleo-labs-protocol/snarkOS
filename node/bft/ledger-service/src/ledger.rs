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
    AdmissionClass,
    AdmissionPolicy,
    AdmissionPolicyCache,
    BeginLedgerUpdateError,
    CommitteeNotFound,
    LedgerService,
    LedgerUpdateService,
    check_if_admissible,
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
    console::account::Identity,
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
        ConsensusVersion,
        Field,
        Network,
        Result,
        bail,
        consensus_config_value_by_version,
        transaction_compute_spend_in_microcredits,
    },
    synthesizer::process::aleo_protocol_controls::ProtocolVote,
};

use anyhow::{anyhow, ensure};
use indexmap::IndexMap;
use rayon::prelude::*;

use std::{
    collections::{HashMap, HashSet},
    fmt,
    ops::Range,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

#[derive(Clone, Copy, Debug)]
pub(crate) struct PendingFee<N: Network> {
    payer: Identity<N>,
    id: N::TransactionID,
    amount: u64,
    expires: u32,
    round: u64,
}

impl<N: Network> PendingFee<N> {
    pub(crate) fn from_transaction(transaction: &Transaction<N>, round: u64) -> Result<Option<Self>> {
        let (payer, expires) = match transaction {
            Transaction::Builtin(..) | Transaction::SignedExecution(..) => {
                let header = transaction.intent_header().ok_or_else(|| anyhow!("Missing signed header"))?;
                (header.signer, header.expires_at)
            }
            Transaction::Deploy(_, _, _, _, fee) | Transaction::Execute(_, _, _, Some(fee)) if fee.is_fee_public() => {
                (Identity::Old(fee.payer().ok_or_else(|| anyhow!("Missing public payer"))?), u32::MAX)
            }
            _ => return Ok(None),
        };
        Ok(Some(Self { payer, id: transaction.id(), amount: *transaction.fee_amount()?, expires, round }))
    }
}

/// Until publication each proposal holds one reference to each transaction. After
/// publication the fee stays reserved until commitment, expiry or garbage collection.
#[derive(Default)]
#[must_use]
pub struct PublicFeeReservation(Vec<(Arc<AtomicU64>, u64)>);

/// The balance cannot cover a single candidate and no live proposal holds its fee.
#[derive(Debug, thiserror::Error)]
#[error("Insufficient balance for pending public fees")]
pub struct UnreservedPublicFee;

impl PublicFeeReservation {
    pub fn publish(self) {
        for (published_round, round) in self.0 {
            published_round.fetch_max(round, Ordering::Relaxed);
        }
    }
}

#[derive(Clone, Debug)]
struct ReservedFee<N: Network> {
    fee: PendingFee<N>,
    // Round zero means no proposal containing this fee has been published.
    published_round: Arc<AtomicU64>,
}

impl<N: Network> ReservedFee<N> {
    fn is_live(&mut self, height: u32, gc_round: u64) -> bool {
        if self.fee.round <= gc_round || self.fee.expires <= height {
            return false;
        }
        // An outstanding proposal still holds a reference. Exclusive access observes all completed publications.
        Arc::get_mut(&mut self.published_round).is_none_or(|round| *round.get_mut() > gc_round)
    }
}

/// The public fees in the primary's own proposals, for each payer. This is a local policy for what to propose.
///
/// Hazard: a peer's proposal must not be checked against these fees. The balance of one payer can cover a
/// different transaction at each validator, so such a check can stop every proposal from reaching a quorum.
#[derive(Debug)]
pub(crate) struct PendingFees<N: Network> {
    by_payer: HashMap<Identity<N>, HashMap<N::TransactionID, ReservedFee<N>>>,
    gc_round: u64,
}

impl<N: Network> Default for PendingFees<N> {
    fn default() -> Self {
        Self { by_payer: HashMap::new(), gc_round: 0 }
    }
}

impl<N: Network> PendingFees<N> {
    pub(crate) fn reserve(
        &mut self,
        fees: &[PendingFee<N>],
        height: u32,
        gc_round: u64,
        balance: impl Fn(Identity<N>) -> Result<u64>,
        committed: impl Fn(&N::TransactionID) -> Result<bool>,
    ) -> Result<PublicFeeReservation> {
        if gc_round > self.gc_round {
            self.gc_round = gc_round;
            self.by_payer.retain(|_, pending| {
                pending.retain(|_, f| f.is_live(height, gc_round));
                !pending.is_empty()
            });
        }

        // Stage only the affected accounts. A rejected batch cannot reserve a prefix of its fees.
        let mut holds = Vec::with_capacity(fees.len());
        let mut staged = HashMap::new();
        let mut seen = HashSet::new();
        let mut new_candidate = false;
        for fee in fees {
            ensure!(seen.insert(fee.id), "Duplicate transaction in batch");
            ensure!(fee.round > self.gc_round && fee.expires > height && !committed(&fee.id)?, "Stale public fee");
            if let std::collections::hash_map::Entry::Vacant(entry) = staged.entry(fee.payer) {
                let mut live = HashMap::new();
                if let Some(pending) = self.by_payer.get_mut(&fee.payer) {
                    for (id, old) in pending {
                        if old.is_live(height, self.gc_round) && !committed(id)? {
                            live.insert(*id, old.clone());
                        }
                    }
                }
                entry.insert(live);
            }
            // Distinct envelopes with the same transaction ID can pay only once.
            let pending = staged.entry(fee.payer).or_default();
            let entry = pending.entry(fee.id).or_insert_with(|| {
                new_candidate = fees.len() == 1;
                ReservedFee { fee: *fee, published_round: Arc::default() }
            });
            ensure!(entry.fee.amount == fee.amount && entry.fee.expires == fee.expires, "Conflicting public fee");
            entry.fee.round = entry.fee.round.max(fee.round);
            holds.push((entry.published_round.clone(), fee.round));
        }
        for (payer, pending) in &staged {
            let mut remaining = balance(*payer)?;
            for reserved in pending.values() {
                let Some(rest) = remaining.checked_sub(reserved.fee.amount) else {
                    if new_candidate {
                        bail!(UnreservedPublicFee);
                    }
                    bail!("Insufficient balance for pending public fees");
                };
                remaining = rest;
            }
        }
        self.by_payer.extend(staged);
        Ok(PublicFeeReservation(holds))
    }
}

/// A core ledger service.
#[allow(clippy::type_complexity)]
pub struct CoreLedgerService<N: Network, C: ConsensusStorage<N>> {
    ledger: Ledger<N, C>,
    latest_leader: Arc<RwLock<Option<(u64, Identity<N>)>>>,
    stoppable: Arc<dyn Stoppable>,
    /// Serializes the updates of the ledger. A [`LedgerUpdate`] holds it.
    ///
    /// Hazard: it stays held across the check and the advance of a block, which use `rayon` inside
    /// snarkVM. That is safe only while no `rayon` task takes this lock. The lock check of
    /// `snarkos_utilities::locks` does not see the `rayon` work of snarkVM.
    update_lock: Arc<Mutex<()>>,
    pending_fees: Mutex<PendingFees<N>>,
    /// The admission policy, read at most once per block.
    admission_policy: Arc<AdmissionPolicyCache<N>>,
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
            pending_fees: Default::default(),
            admission_policy: Default::default(),
        }
    }

    /// Returns the admission policy cache. A node shares it with its REST server and router,
    /// so the policy is read from the ledger at most once per block.
    pub fn admission_policy_cache(&self) -> &Arc<AdmissionPolicyCache<N>> {
        &self.admission_policy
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

    /// Returns the hash of the latest block in the ledger.
    fn latest_block_hash(&self) -> N::BlockHash {
        self.ledger.latest_hash()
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
    fn latest_leader(&self) -> Option<(u64, Identity<N>)> {
        *self.latest_leader.read()
    }

    /// Updates the latest cached leader and its associated round.
    fn update_latest_leader(&self, round: u64, leader: Identity<N>) {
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

    /// Returns `true` if the ledger contains each root that the transaction refers to, as a root that a transaction
    /// for the next block can carry (see `Ledger::contains_transaction_roots`).
    fn contains_transaction_roots(&self, transaction: &Transaction<N>) -> Result<bool> {
        self.ledger.contains_transaction_roots(transaction)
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

    /// Returns the admission policy for the next block: the deployment freeze and the proof switch (node policy).
    fn admission_policy(&self) -> AdmissionPolicy {
        self.admission_policy.policy(&self.ledger)
    }

    /// Returns `true` if the protocol vote would pass in the next block, given the committed state.
    fn check_protocol_vote(&self, vote: &ProtocolVote<N>) -> Result<bool> {
        self.ledger.vm().check_protocol_vote(vote, self.ledger.latest_height().saturating_add(1))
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

    /// Checks the fee of the given transaction, or the whole transaction if it has no fee transition, on a
    /// blocking thread, and returns the transaction.
    async fn check_fee(&self, transaction: Transaction<N>) -> Result<Transaction<N>> {
        let ledger = self.ledger.clone();
        let admission_policy = self.admission_policy.clone();
        spawn_blocking!({
            // A vote can pass while the admission waits for a fee check slot or a thread, so the policy is read
            // again just before the check.
            check_if_admissible(
                AdmissionClass::of(&transaction),
                || admission_policy.policy(&ledger),
                || match transaction.fee_transition() {
                    // A transaction without a fee transition is checked in full: the VM applies its own fee
                    // exemption to an execution, and checks the signature and the call of a signed execution.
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

    /// Checks a transaction that this node admits from its own memory pool. The admission policy is
    /// read again inside the blocking task, just before the check, so a vote that passes while the
    /// task waits for a thread keeps the transaction from being verified.
    async fn check_transaction_for_admission(
        &self,
        transaction_id: N::TransactionID,
        transaction: Transaction<N>,
    ) -> Result<()> {
        check_transaction_id_and_kind(transaction_id, &transaction)?;
        // Check the transaction is well-formed, unless the admission policy turns it away.
        let ledger = self.ledger.clone();
        let admission_policy = self.admission_policy.clone();
        spawn_blocking!(check_if_admissible(
            AdmissionClass::of(&transaction),
            || admission_policy.policy(&ledger),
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

    /// Reserves the public fees of the validator's own candidates, which already passed transaction validation.
    fn reserve_public_fees(
        &self,
        transactions: &[&Transaction<N>],
        round: u64,
        gc_round: u64,
    ) -> Result<PublicFeeReservation> {
        use snarkvm::console::program::{Literal, Plaintext, ProgramID, Value};
        if !N::identities_active(self.latest_block_height().saturating_add(1)) {
            return Ok(PublicFeeReservation::default());
        }
        let mut fees = Vec::new();
        for tx in transactions {
            if let Some(fee) = PendingFee::from_transaction(tx, round)? {
                fees.push(fee);
            }
        }
        if fees.is_empty() {
            return Ok(PublicFeeReservation::default());
        }
        let _guard = self.update_lock.lock();
        let height = self.latest_block_height().checked_add(1).ok_or_else(|| anyhow!("Candidate height overflow"))?;
        self.pending_fees.lock().reserve(
            &fees,
            height,
            gc_round,
            |payer| {
                let key = Plaintext::from(payer);
                let balance = self.ledger.vm().finalize_store().get_value_confirmed(
                    ProgramID::credits(),
                    "account".parse()?,
                    &key,
                )?;
                match balance {
                    Some(Value::Plaintext(Plaintext::Literal(Literal::U64(amount), _))) => Ok(*amount),
                    None => Ok(0),
                    _ => bail!("Invalid public balance"),
                }
            },
            |id| self.ledger.contains_transaction_id(id),
        )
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
mod reservation_tests {
    use super::*;
    use snarkvm::{
        console::account::{MlDsa65SigningKey, ShortIdentity},
        prelude::{MainnetV0 as N, TestRng, Uniform},
    };

    fn fee(payer: Identity<N>, id: u64, amount: u64) -> PendingFee<N> {
        PendingFee { payer, id: Field::<N>::from_u64(id).into(), amount, expires: 100, round: 9 }
    }

    #[test]
    fn public_fee_extraction() -> Result<()> {
        use snarkvm::ledger::{
            block::{Identity, IntentAction, IntentBody, SignedIntent},
            test_helpers::{sample_deployment_transaction, sample_execution_transaction_with_fee},
        };
        let rng = &mut TestRng::fixed(67);
        for private in [false, true] {
            for tx in [
                sample_execution_transaction_with_fee(private, rng, 0),
                sample_deployment_transaction(1, 0, false, private, rng),
            ] {
                let pending = PendingFee::from_transaction(&tx, 8)?;
                if private {
                    assert!(pending.is_none());
                } else {
                    let pending = pending.ok_or_else(|| anyhow!("Expected a public fee"))?;
                    assert_eq!(pending.id, tx.id());
                    assert_eq!(pending.amount, *tx.fee_amount()?);
                    assert_eq!(Some(pending.payer.legacy()?), tx.fee_transition().and_then(|fee| fee.payer()));
                }
            }
        }
        let key = MlDsa65SigningKey::from_seed(&[69; 32]);
        let address = ShortIdentity::from_ml_dsa_65_public_key(&key.public_key())?;
        let body = IntentBody::<N> {
            network: N::ID,
            genesis: Field::<N>::from_u64(1).into(),
            state_root: Field::<N>::from_u64(2).into(),
            expires_at: 123,
            base_fee: 10000,
            priority_fee: 7,
            salt: [11; 32],
            signer: Identity::New(address),
            action: IntentAction::transfer_public(Identity::Old(snarkvm::prelude::Address::rand(rng)), 12345),
        };
        let tx = Transaction::from_intent(SignedIntent::sign_ml_dsa_65(body, &key)?)?;
        assert!(tx.is_signed_execution());
        let pending = PendingFee::from_transaction(&tx, 8)?.ok_or_else(|| anyhow!("Expected a transfer fee"))?;
        let vote = snarkvm::ledger::test_helpers::sample_builtin_transaction(rng);
        let vote_fee = PendingFee::from_transaction(&vote, 8)?.ok_or_else(|| anyhow!("Expected a vote fee"))?;
        assert_eq!((vote_fee.id, vote_fee.amount), (vote.id(), *vote.fee_amount()?));
        assert_eq!(pending.payer, Identity::New(address));
        assert_eq!((pending.id, pending.amount, pending.expires, pending.round), (tx.id(), 10007, 123, 8));
        Ok(())
    }

    #[test]
    fn independent_payers_atomic_rejection_and_replay() -> Result<()> {
        let mut fees = PendingFees::default();
        let payer = Identity::<N>::Old(snarkvm::prelude::Address::rand(&mut TestRng::fixed(68)));
        let other = Identity::New(ShortIdentity::from_ml_dsa_65_public_key(
            &MlDsa65SigningKey::from_seed(&[42; 32]).public_key(),
        )?);
        let first = fee(payer, 1, 8);
        let second = fee(payer, 2, 3);
        let third = fee(other, 3, 10);
        let mut reserve = |batch: &[PendingFee<N>]| fees.reserve(batch, 1, 0, |_| Ok(10), |_| Ok(false));
        reserve(&[first])?.publish();
        reserve(&[first])?.publish();
        assert!(reserve(&[first, first]).is_err());
        assert!(reserve(&[third, second]).is_err());
        reserve(&[fee(other, 4, 10), fee(payer, 5, 2)])?.publish();
        assert!(reserve(&[third]).is_err());
        assert!(reserve(&[fee(payer, 6, u64::MAX)]).is_err());
        Ok(())
    }

    #[test]
    fn insufficient_balance_distinguishes_a_new_fee_from_a_live_retry() -> Result<()> {
        let payer = Identity::<N>::Old(snarkvm::prelude::Address::rand(&mut TestRng::fixed(73)));
        let mut fees = PendingFees::default();
        let first = fee(payer, 1, 8);
        let next = fee(payer, 2, 3);
        let mut reserve = |batch: &[PendingFee<N>], balance| fees.reserve(batch, 1, 0, |_| Ok(balance), |_| Ok(false));
        let held = reserve(&[first], 10)?;
        assert!(reserve(&[next], 10).is_err_and(|e| e.is::<UnreservedPublicFee>()));
        assert!(reserve(&[first], 7).is_err_and(|e| !e.is::<UnreservedPublicFee>()));
        held.publish();
        assert!(reserve(&[first], 7).is_err_and(|e| !e.is::<UnreservedPublicFee>()));
        assert!(reserve(&[first, next], 10).is_err_and(|e| !e.is::<UnreservedPublicFee>()));
        reserve(&[fee(payer, 3, 2)], 10)?.publish();
        Ok(())
    }

    #[test]
    fn release_on_commit_expiry_or_gc() -> Result<()> {
        let payer = Identity::<N>::Old(snarkvm::prelude::Address::rand(&mut TestRng::fixed(69)));
        for (height, gc, committed) in [(2, 0, true), (100, 0, false), (2, 9, false)] {
            let mut fees = PendingFees::default();
            let first = fee(payer, 1, 10);
            fees.reserve(&[first], 1, 0, |_| Ok(10), |_| Ok(false))?.publish();
            let next = PendingFee { expires: 101, round: 10, ..fee(payer, 2, 10) };
            fees.reserve(&[next], height, gc, |_| Ok(10), |id| Ok(committed && id == &first.id))?.publish();
            assert!(fees.reserve(&[first], height, gc, |_| Ok(100), |id| Ok(committed && id == &first.id)).is_err());
        }
        Ok(())
    }

    #[test]
    fn unpublished_proposals_release_only_their_own_holds() -> Result<()> {
        let payer = Identity::<N>::Old(snarkvm::prelude::Address::rand(&mut TestRng::fixed(71)));
        let mut fees = PendingFees::default();
        let mut reserve = |id| fees.reserve(&[fee(payer, id, 10)], 1, 0, |_| Ok(10), |_| Ok(false));
        let first = reserve(1)?;
        let second = reserve(1)?;
        drop(first);
        assert!(reserve(2).is_err());
        drop(second);
        let third = reserve(2)?;
        reserve(2)?.publish();
        drop(third);
        assert!(reserve(3).is_err());
        Ok(())
    }

    #[test]
    fn only_published_retries_extend_the_gc_round() -> Result<()> {
        let payer = Identity::<N>::Old(snarkvm::prelude::Address::rand(&mut TestRng::fixed(72)));
        for publish_retry in [false, true] {
            let mut fees = PendingFees::default();
            let first = fee(payer, 1, 10);
            let later = PendingFee { round: first.round + 1, ..first };
            let next = PendingFee { round: later.round + 1, ..fee(payer, 2, 10) };
            let mut reserve = |entry, gc| fees.reserve(&[entry], 1, gc, |_| Ok(10), |_| Ok(false));
            let original = reserve(first, 0)?;
            let retry = reserve(later, 0)?;
            if publish_retry {
                retry.publish();
            } else {
                drop(retry);
            }
            original.publish();
            assert!(reserve(next, first.round - 1).is_err());
            assert_eq!(reserve(next, first.round).is_err(), publish_retry);
            reserve(next, later.round)?.publish();
        }
        Ok(())
    }

    #[test]
    fn competing_batches_share_one_balance() {
        let payer = Identity::<N>::Old(snarkvm::prelude::Address::rand(&mut TestRng::fixed(70)));
        let fees = Mutex::new(PendingFees::default());
        std::thread::scope(|scope| {
            let handles = (1..=8)
                .map(|id| {
                    let fees = &fees;
                    scope.spawn(move || {
                        fees.lock()
                            .reserve(&[fee(payer, id, 4)], 1, 0, |_| Ok(10), |_| Ok(false))
                            .map(PublicFeeReservation::publish)
                            .is_ok()
                    })
                })
                .collect::<Vec<_>>();
            assert_eq!(handles.into_iter().filter_map(|h| h.join().ok()).filter(|ok| *ok).count(), 2);
        });
    }
}
