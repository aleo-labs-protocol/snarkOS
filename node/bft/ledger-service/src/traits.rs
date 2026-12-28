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

use crate::{AdmissionClass, AdmissionPolicy};

use snarkvm::{
    console::account::Identity,
    ledger::{
        Block,
        CheckBlockError,
        PendingBlock,
        Transaction,
        committee::Committee,
        narwhal::{BatchCertificate, Data, Subdag, Transmission, TransmissionID},
        puzzle::{Solution, SolutionID},
    },
    prelude::{ConsensusVersion, Field, Network, Result},
    synthesizer::process::aleo_protocol_controls::ProtocolVote,
};

use indexmap::IndexMap;
use std::ops::Range;

/// Errors that can occur when attempting to start a ledger update.
#[derive(Debug, thiserror::Error)]
pub enum BeginLedgerUpdateError {
    #[error("Node is shutting down.")]
    ShuttingDown,
}

/// The ledger holds no committee for the given round.
///
/// A ledger that has not yet advanced to `round` returns this error for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("No committee found for round {round} in the ledger")]
pub struct CommitteeNotFound {
    pub round: u64,
}

/// Allows performing updates to the ledger and prevents concurrent updates while the object is alive.
pub trait LedgerUpdateService<N: Network> {
    /// Checks the given block is valid subdag.
    fn check_block_subdag(
        &self,
        block: Block<N>,
        prefix: &[PendingBlock<N>],
    ) -> Result<PendingBlock<N>, CheckBlockError<N>>;
    /// Checks the given pending block has valid content and can be appended to the ledger.
    fn check_block_content(&self, block: PendingBlock<N>) -> Result<Block<N>, CheckBlockError<N>>;
    /// Checks the given block is a valid next block for the ledger.
    fn check_next_block(&self, block: Block<N>) -> Result<Block<N>, CheckBlockError<N>>;
    /// Prepares the next block in the ledger, using a committed subdag and its transmissions.
    ///
    /// Returns an error if a certificate of the subdag is already in the ledger.
    fn prepare_advance_to_next_quorum_block(
        &self,
        subdag: Subdag<N>,
        transmissions: IndexMap<TransmissionID<N>, Transmission<N>>,
    ) -> Result<Block<N>, CheckBlockError<N>>;
    /// Advances the ledger to the next block.
    fn advance_to_next_block(&self, block: &Block<N>) -> Result<()>;
}

/// How many blocks before the height of `ConsensusVersion::V25`, which retires the prover puzzle,
/// a node stops taking in solutions: it proposes none, and it ignores the ones its peers send or
/// advertise. Validators keep signing batch proposals that contain solutions until V25 itself, so
/// that a proposal made just before this cutoff can still gather a quorum of signatures.
///
/// This is the margin at which a build without V25 stops building blocks: `snarkos-node-bft`
/// asserts that it equals its `REQUIRED_UPGRADE_SAFETY_MARGIN`.
pub const SOLUTION_CUTOFF_MARGIN: u32 = 100;

/// Returns `true` if a block at `next_height` is at or after the solution cutoff, which is
/// [`SOLUTION_CUTOFF_MARGIN`] blocks before the given height of `ConsensusVersion::V25`.
///
/// An unscheduled V25 (`u32::MAX`) has no solution cutoff. A V25 height below the margin, as on a
/// test network, puts the cutoff at genesis.
pub const fn is_at_or_after_solution_cutoff(next_height: u32, v25_height: u32) -> bool {
    v25_height != u32::MAX && next_height >= v25_height.saturating_sub(SOLUTION_CUTOFF_MARGIN)
}

/// Returns `true` if the block after the given height is at or after the solution cutoff of the network.
pub fn is_solution_cutoff_reached_after<N: Network>(latest_height: u32) -> bool {
    N::CONSENSUS_HEIGHT(ConsensusVersion::V25)
        .is_ok_and(|v25_height| is_at_or_after_solution_cutoff(latest_height.saturating_add(1), v25_height))
}

#[async_trait]
pub trait LedgerService<N: Network>: std::fmt::Debug + Send + Sync {
    /// Returns the latest round in the ledger.
    fn latest_round(&self) -> u64;

    /// Returns the latest block height in the ledger.
    fn latest_block_height(&self) -> u32;

    /// Returns the hash of the latest block in the ledger.
    fn latest_block_hash(&self) -> N::BlockHash;

    /// Returns `true` if the prover puzzle is retired for the next block, which is from `ConsensusVersion::V25`.
    fn is_puzzle_retired(&self) -> bool {
        N::CONSENSUS_VERSION(self.latest_block_height().saturating_add(1))
            .is_ok_and(|version| version >= ConsensusVersion::V25)
    }

    /// Returns `true` if the next block is at or after the solution cutoff, which is
    /// [`SOLUTION_CUTOFF_MARGIN`] blocks before `ConsensusVersion::V25`, so it turns `true` that
    /// many blocks before [`Self::is_puzzle_retired`] does. It is `false` at every height while V25
    /// is unscheduled.
    fn is_solution_cutoff_reached(&self) -> bool {
        is_solution_cutoff_reached_after::<N>(self.latest_block_height())
    }

    /// Returns the latest block in the ledger.
    fn latest_block(&self) -> Block<N>;

    /// Returns the latest restrictions ID in the ledger.
    fn latest_restrictions_id(&self) -> Field<N>;

    /// Returns the latest cached leader and its associated round.
    fn latest_leader(&self) -> Option<(u64, Identity<N>)>;

    /// Updates the latest cached leader and its associated round.
    fn update_latest_leader(&self, round: u64, leader: Identity<N>);

    /// Returns `true` if the given block height exists in the ledger.
    fn contains_block_height(&self, height: u32) -> bool;

    /// Returns the block height for the given block hash, if it exists.
    fn get_block_height(&self, hash: &N::BlockHash) -> Result<u32>;

    /// Returns the block hash for the given block height, if it exists.
    fn get_block_hash(&self, height: u32) -> Result<N::BlockHash>;

    /// Returns the block round for the given block height, if it exists.
    fn get_block_round(&self, height: u32) -> Result<u64>;

    /// Returns the block for the given block height.
    fn get_block(&self, height: u32) -> Result<Block<N>>;

    /// Returns the blocks in the given block range.
    /// The range is inclusive of the start and exclusive of the end.
    fn get_blocks(&self, heights: Range<u32>) -> Result<Vec<Block<N>>>;

    /// Returns the authority-pruning watermark `W`: the blocks at heights `1..W` have had their
    /// authority pruned and cannot be served. `None` if nothing has been pruned.
    fn authority_pruned_below(&self) -> Result<Option<u32>>;

    /// Returns the solution for the given solution ID, or `None` if no such solution exists.
    fn get_solution(&self, solution_id: &SolutionID<N>) -> Result<Option<Solution<N>>>;

    /// Returns the unconfirmed transaction for the given transaction ID, or `None` if no such transaction exists.
    fn get_unconfirmed_transaction(&self, transaction_id: N::TransactionID) -> Result<Option<Transaction<N>>>;

    /// Returns the batch certificate for the given batch certificate ID.
    fn get_batch_certificate(&self, certificate_id: &Field<N>) -> Result<BatchCertificate<N>>;

    /// Returns the current committee.
    fn current_committee(&self) -> Result<Committee<N>>;

    /// Returns the committee for the given round.
    fn get_committee_for_round(&self, round: u64) -> Result<Committee<N>>;

    /// Returns the committee lookback for the given round.
    fn get_committee_lookback_for_round(&self, round: u64) -> Result<Committee<N>>;

    /// Returns the deterministic hotswapped dev committee for the given round, if active.
    #[cfg(feature = "dev-committee-override")]
    fn dev_committee_for_round(&self, _round: u64) -> Result<Option<Committee<N>>> {
        Ok(None)
    }

    /// Returns `true` if the ledger contains the given certificate ID.
    fn contains_certificate(&self, certificate_id: &Field<N>) -> Result<bool>;

    /// Returns `true` if the ledger contains the given transmission ID.
    fn contains_transmission(&self, transmission_id: &TransmissionID<N>) -> Result<bool>;

    /// Returns `true` if the ledger contains each root that the transaction refers to, as a root that a transaction
    /// for the next block can carry (see `Ledger::contains_transaction_roots`).
    fn contains_transaction_roots(&self, transaction: &Transaction<N>) -> Result<bool>;

    /// Ensures that the given transmission is not a fee and matches the given transmission ID.
    fn ensure_transmission_is_well_formed(
        &self,
        transmission_id: TransmissionID<N>,
        transmission: &mut Transmission<N>,
    ) -> Result<()>;

    /// Checks the given solution is well-formed.
    async fn check_solution_basic(&self, solution_id: SolutionID<N>, solution: Data<Solution<N>>) -> Result<()>;

    /// Returns the admission policy for the next block: the deployment freeze and the proof switch of
    /// the `varuna` proof system. This is node policy: a node turns away the transactions the policy refuses, instead of admitting,
    /// forwarding or proposing them.
    fn admission_policy(&self) -> AdmissionPolicy {
        AdmissionPolicy::default()
    }

    /// Returns `true` if the protocol vote would pass in the next block, given the committed state.
    /// This checks the vote only, not the built-in transaction that carries it.
    fn check_protocol_vote(&self, _vote: &ProtocolVote<N>) -> Result<bool> {
        Ok(false)
    }

    /// Checks the given transaction is well-formed and unique.
    async fn check_transaction_basic(
        &self,
        transaction_id: N::TransactionID,
        transaction: Transaction<N>,
    ) -> Result<()>;

    /// Checks the fee of the given transaction, and returns the transaction: the fee proof and its binding
    /// to the deployment or execution, the base fee against the cost, the spend limit, the maximum fee,
    /// the public payer's confirmed balance, and the fee's global state root. The deployment or execution
    /// itself is not checked.
    ///
    /// A transaction without a fee transition is checked in full, as by [`Self::check_transaction_basic`]:
    /// the VM decides whether an execution is exempt from the fee, and checks the signature and the call of a
    /// signed execution.
    ///
    /// Only the memory pool's admission uses this. A deployment is refused, unchecked, if deployments are
    /// frozen when the check is about to start.
    async fn check_fee(&self, transaction: Transaction<N>) -> Result<Transaction<N>>;

    /// Returns `true` if the ledger contains the given serial number.
    fn contains_serial_number(&self, serial_number: &Field<N>) -> Result<bool>;

    /// Checks a transaction that this node admits from its own memory pool, as
    /// [`Self::check_transaction_basic`] does, but turns the transaction away if the admission policy
    /// refuses it when the check is about to start.
    ///
    /// Only local admission uses this. A transaction in a peer's batch proposal or certificate is
    /// checked with [`Self::check_transaction_basic`], so a node still signs over and stores it.
    async fn check_transaction_for_admission(
        &self,
        transaction_id: N::TransactionID,
        transaction: Transaction<N>,
    ) -> Result<()> {
        AdmissionClass::of(&transaction).check(|| self.admission_policy())?;
        self.check_transaction_basic(transaction_id, transaction).await
    }

    /// Start a transactional update to the ledger.
    ///
    /// Note: This may block and should only be called from a blocking task.
    fn begin_ledger_update<'a>(&'a self) -> Result<Box<dyn LedgerUpdateService<N> + 'a>, BeginLedgerUpdateError>;

    /// Checks that the subDAG in a given block is valid, but does not fully verify the block.
    fn check_block_subdag(
        &self,
        block: Block<N>,
        prefix: &[PendingBlock<N>],
    ) -> std::result::Result<PendingBlock<N>, CheckBlockError<N>>;

    /// Returns the spent cost for a transaction in microcredits.
    fn transaction_spend_in_microcredits(
        &self,
        transaction: &Transaction<N>,
        consensus_version: ConsensusVersion,
    ) -> Result<u64>;

    /// Reserves the public fees of the validator's own proposal, on a blocking thread. Only validators track pending
    /// batches.
    fn reserve_public_fees(
        &self,
        _transactions: &[&Transaction<N>],
        _round: u64,
        _gc_round: u64,
    ) -> Result<crate::PublicFeeReservation> {
        Ok(crate::PublicFeeReservation::default())
    }

    fn is_stopped(&self) -> bool;
}

#[cfg(test)]
mod tests {
    use super::*;
    use snarkvm::prelude::MainnetV0;

    #[test]
    fn the_solution_cutoff_is_the_margin_before_v25() {
        for v25_height in [SOLUTION_CUTOFF_MARGIN + 1, 1_000, 22_437_000, u32::MAX - 1] {
            let cutoff_height = v25_height - SOLUTION_CUTOFF_MARGIN;
            assert!(!is_at_or_after_solution_cutoff(0, v25_height));
            assert!(!is_at_or_after_solution_cutoff(cutoff_height - 1, v25_height));
            assert!(is_at_or_after_solution_cutoff(cutoff_height, v25_height));
            assert!(is_at_or_after_solution_cutoff(cutoff_height + 1, v25_height));
            // The cutoff is reached wherever the puzzle is retired.
            assert!(is_at_or_after_solution_cutoff(v25_height - 1, v25_height));
            assert!(is_at_or_after_solution_cutoff(v25_height, v25_height));
            assert!(is_at_or_after_solution_cutoff(u32::MAX, v25_height));
        }
    }

    #[test]
    fn the_solution_cutoff_saturates_at_genesis() {
        // A V25 within the margin of genesis, as on a test network, puts the cutoff at genesis.
        for v25_height in [0, 1, 28, SOLUTION_CUTOFF_MARGIN - 1, SOLUTION_CUTOFF_MARGIN] {
            for next_height in [0, 1, v25_height, u32::MAX] {
                assert!(is_at_or_after_solution_cutoff(next_height, v25_height));
            }
        }
    }

    #[test]
    fn an_unscheduled_v25_has_no_solution_cutoff() {
        for next_height in
            [0, 1, u32::MAX - SOLUTION_CUTOFF_MARGIN - 1, u32::MAX - SOLUTION_CUTOFF_MARGIN, u32::MAX - 1, u32::MAX]
        {
            assert!(!is_at_or_after_solution_cutoff(next_height, u32::MAX));
        }
    }

    #[test]
    fn the_solution_cutoff_of_a_network_follows_its_v25_height() {
        type N = MainnetV0;

        match N::CONSENSUS_HEIGHT(ConsensusVersion::V25).unwrap() {
            // While V25 is unscheduled, the cutoff is never reached.
            u32::MAX => {
                for latest_height in [0, 1, u32::MAX - SOLUTION_CUTOFF_MARGIN - 1, u32::MAX - 1, u32::MAX] {
                    assert!(!is_solution_cutoff_reached_after::<N>(latest_height));
                }
            }
            // Once V25 is scheduled, the cutoff is reached when the next block is at the margin before it.
            v25_height => {
                let cutoff_height = v25_height.saturating_sub(SOLUTION_CUTOFF_MARGIN);
                if let Some(latest_height) = cutoff_height.checked_sub(2) {
                    assert!(!is_solution_cutoff_reached_after::<N>(latest_height));
                }
                assert!(is_solution_cutoff_reached_after::<N>(cutoff_height.saturating_sub(1)));
                assert!(is_solution_cutoff_reached_after::<N>(cutoff_height));
                assert!(is_solution_cutoff_reached_after::<N>(v25_height));
                assert!(is_solution_cutoff_reached_after::<N>(u32::MAX));
            }
        }
    }
}
