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
    BeginLedgerUpdateError,
    CommitteeNotFound,
    LedgerService,
    LedgerUpdateService,
    PendingFee,
    PendingFees,
    PublicFeeReservation,
    VoteState,
    fmt_id,
};
use snarkvm::{
    console::account::Identity,
    ledger::{
        Block,
        CheckBlockError,
        PendingBlock,
        Transaction,
        block::{InclusionRoot, PROOF_SWITCH_CONSENSUS_VERSION},
        committee::Committee,
        narwhal::{BatchCertificate, Data, Subdag, Transmission, TransmissionID},
        puzzle::{Solution, SolutionID},
    },
    prelude::{ConsensusVersion, Field, Network, Result, Zero, bail, consensus_config_value},
    synthesizer::process::aleo_protocol_controls::{
        DEPLOYMENT_FREEZE_VOTE_CONSENSUS_VERSION,
        FreezeWindow,
        ProtocolVote,
        ProtocolVoteMessage,
    },
};

use indexmap::IndexMap;
use snarkos_utilities::locks::parking_lot::Mutex;
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    ops::Range,
    sync::{
        Arc,
        Barrier,
        Condvar,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::ThreadId,
    time::Duration,
};
use tracing::*;

/// A gate on which the vote tallies of [`MockLedgerService`] wait until a test opens it. A tally that waits
/// longer than [`TallyGate::TIMEOUT`] panics, so that a test whose tally blocks the thread that would open the
/// gate fails instead of hanging.
#[derive(Debug, Default)]
pub struct TallyGate {
    is_open: std::sync::Mutex<bool>,
    opened: Condvar,
}

impl TallyGate {
    /// The longest time that a tally waits on the gate.
    pub const TIMEOUT: Duration = Duration::from_secs(30);

    /// Opens the gate: every tally that waits on it, and every later one, goes on.
    pub fn open(&self) {
        // The lock is poisoned only if a waiting tally panicked while it held the lock, which it does not do.
        *self.is_open.lock().unwrap() = true;
        self.opened.notify_all();
    }

    /// Waits until the gate is open. Panics after `TIMEOUT`.
    fn wait(&self) {
        // The lock is poisoned only if a waiting tally panicked while it held the lock, which it does not do.
        let is_open = self.is_open.lock().unwrap();
        // As above.
        let (_is_open, result) = self.opened.wait_timeout_while(is_open, Self::TIMEOUT, |is_open| !*is_open).unwrap();
        assert!(
            !result.timed_out(),
            "[MockLedgerService] A tally waited {:?} on a gate that no test opened",
            Self::TIMEOUT
        );
    }
}

/// A mock ledger service that always returns `false`, unless configured otherwise.
#[derive(Debug)]
pub struct MockLedgerService<N: Network> {
    committee: Committee<N>,
    /// The first round that the ledger has no lookback committee for, if any.
    first_round_without_committee: Option<u64>,
    height_to_round_and_hash: Mutex<BTreeMap<u32, (u64, N::BlockHash)>>,
    unreadable_certificate_ids: HashSet<Field<N>>,
    /// The transmission IDs the ledger knows without being able to produce a transmission for them,
    /// as is the case for the ones it recorded as aborted.
    known_transmission_ids: Mutex<HashSet<TransmissionID<N>>>,
    /// The transmission IDs for which the containment check returns an error, as a failed ledger read would.
    unreadable_transmission_ids: HashSet<TransmissionID<N>>,
    /// The hashes of the blocks that `check_next_block` accepts.
    valid_block_hashes: HashSet<N::BlockHash>,
    /// The errors with which `check_next_block` fails a block before its usual answer, by block hash: one
    /// for each call, in order.
    check_errors: Mutex<HashMap<N::BlockHash, VecDeque<CheckBlockError<N>>>>,
    /// The hashes of the blocks for which `advance_to_next_block` returns an error, as a failed ledger write
    /// would.
    unwritable_block_hashes: HashSet<N::BlockHash>,
    /// Whether `begin_ledger_update` fails, as on a node that is shutting down.
    is_shutting_down: AtomicBool,
    /// The IDs of the transactions whose fee check fails.
    invalid_fee_transaction_ids: HashSet<N::TransactionID>,
    /// The transactions whose fee check fails, compared in full.
    invalid_fee_transactions: Vec<Transaction<N>>,
    /// Transactions that pass validation but do not fit alongside pending public fees.
    unreserved_fee_ids: HashSet<N::TransactionID>,
    /// The block that the ledger returns as its latest one, and prepares as the next one for any subdag.
    block: Option<Block<N>>,
    /// The serial numbers the ledger contains.
    spent_serial_numbers: HashSet<Field<N>>,
    /// The global state roots the ledger does not contain.
    unknown_state_roots: Mutex<HashSet<N::StateRoot>>,
    /// A global state root whose next lookup, once answered, waits twice on the barrier: once to signal the
    /// caller, and once to resume.
    paused_state_root: Mutex<Option<(N::StateRoot, Arc<Barrier>)>>,
    /// Whether the lookup of the roots of a transaction fails.
    root_lookup_fails: AtomicBool,
    /// The number of fee checks run.
    num_fee_checks: AtomicUsize,
    /// The admission policy the ledger reports for the next block, apart from its vote state.
    admission_policy: Mutex<AdmissionPolicy>,
    /// The vote messages that `check_protocol_vote` reports as passing.
    passing_votes: Mutex<HashSet<ProtocolVoteMessage>>,
    /// The vote messages on which `check_protocol_vote` panics.
    panicking_votes: Mutex<HashSet<ProtocolVoteMessage>>,
    /// The consensus version of the next block. As the VM does, the checks refuse a signed execution
    /// before the consensus version of the function that it calls, and a built-in transaction before the
    /// consensus version of its action. No vote passes before the consensus version of its message.
    consensus_version: Mutex<ConsensusVersion>,
    /// The thread that each call of `check_protocol_vote` ran on, in order.
    vote_tally_threads: Mutex<Vec<ThreadId>>,
    /// The gate on which each call of `check_protocol_vote` waits, if any.
    tally_gate: Mutex<Option<Arc<TallyGate>>>,
    /// The committed nonce of the proof switch of `varuna`.
    proof_switch_nonce: Mutex<u64>,
    /// The committed nonce of the deployment freeze.
    deployment_freeze_nonce: Mutex<u64>,
    /// The number of calls of `current_committee`.
    num_committee_reads: AtomicUsize,
    /// Whether the ledger reports the solution cutoff as reached, regardless of its height.
    is_solution_cutoff_reached: bool,
    /// The call of `is_puzzle_retired`, counting from 0, from which the ledger reports the prover puzzle
    /// as retired, regardless of its height, or `None` if it never does.
    puzzle_retired_from_check: Option<usize>,
    /// The number of calls of `is_puzzle_retired`.
    num_puzzle_retired_checks: AtomicUsize,
    /// The confirmed public balance of every account, or `None` if public fees are not reserved.
    public_balance: Option<u64>,
    /// The public fees that `reserve_public_fees` holds.
    pending_fees: Mutex<PendingFees<N>>,
    /// The restrictions ID the ledger reports.
    restrictions_id: Field<N>,
}

impl<N: Network> MockLedgerService<N> {
    /// Initializes a new mock ledger service.
    pub fn new(committee: Committee<N>) -> Self {
        Self {
            committee,
            first_round_without_committee: None,
            height_to_round_and_hash: Default::default(),
            unreadable_certificate_ids: Default::default(),
            known_transmission_ids: Default::default(),
            unreadable_transmission_ids: Default::default(),
            valid_block_hashes: Default::default(),
            check_errors: Default::default(),
            unwritable_block_hashes: Default::default(),
            is_shutting_down: Default::default(),
            invalid_fee_transaction_ids: Default::default(),
            invalid_fee_transactions: Default::default(),
            unreserved_fee_ids: Default::default(),
            block: None,
            spent_serial_numbers: Default::default(),
            unknown_state_roots: Default::default(),
            paused_state_root: Default::default(),
            root_lookup_fails: Default::default(),
            num_fee_checks: Default::default(),
            admission_policy: Default::default(),
            passing_votes: Default::default(),
            panicking_votes: Default::default(),
            consensus_version: Mutex::new(ConsensusVersion::latest()),
            vote_tally_threads: Default::default(),
            tally_gate: Default::default(),
            proof_switch_nonce: Default::default(),
            deployment_freeze_nonce: Default::default(),
            num_committee_reads: Default::default(),
            is_solution_cutoff_reached: false,
            puzzle_retired_from_check: None,
            num_puzzle_retired_checks: Default::default(),
            public_balance: None,
            pending_fees: Default::default(),
            restrictions_id: Field::zero(),
        }
    }

    /// Initializes a new mock ledger service at the specified height.
    pub fn new_at_height(committee: Committee<N>, height: u32) -> Self {
        let height_to_hash: BTreeMap<_, _> =
            (0..=height).map(|i| (i, (i as u64 * 2, Field::<N>::from_u32(i).into()))).collect();
        Self { height_to_round_and_hash: Mutex::new(height_to_hash), ..Self::new(committee) }
    }

    /// Makes the lookback committee of `round`, and of every later round, unknown.
    pub fn with_no_committee_from(mut self, round: u64) -> Self {
        self.first_round_without_committee = Some(round);
        self
    }

    /// Initializes a new mock ledger service at the specified height, with every block in round 0, so that a
    /// primary on it starts at round 1. `reserve_public_fees` reserves against the given balance of each account.
    pub fn new_with_public_balance(committee: Committee<N>, height: u32, balance: u64) -> Self {
        let height_to_hash = (0..=height).map(|i| (i, (0, Field::<N>::from_u32(i).into()))).collect();
        Self {
            height_to_round_and_hash: Mutex::new(height_to_hash),
            public_balance: Some(balance),
            ..Self::new(committee)
        }
    }

    /// Initializes a new mock ledger service that knows the given transmission IDs.
    ///
    /// The real ledger reports an aborted transmission ID as contained while holding no transmission
    /// for it; this models that, which the default mock cannot do.
    pub fn new_with_known_transmission_ids(
        committee: Committee<N>,
        known_transmission_ids: HashSet<TransmissionID<N>>,
    ) -> Self {
        Self { known_transmission_ids: Mutex::new(known_transmission_ids), ..Self::new(committee) }
    }

    /// Makes the mock report the solution cutoff as reached and the prover puzzle as not yet
    /// retired, as a ledger in the last blocks before the V25 height does.
    pub fn with_solution_cutoff_reached(mut self) -> Self {
        self.is_solution_cutoff_reached = true;
        self
    }

    /// Makes the mock report the prover puzzle as retired, and with it the solution cutoff as
    /// reached, without a ledger at the V25 height.
    pub fn with_retired_puzzle(self) -> Self {
        self.with_puzzle_retired_from_check(0)
    }

    /// Makes the mock report the solution cutoff as reached, and the prover puzzle as retired from the
    /// given call of `is_puzzle_retired` on, counting from 0, as a ledger that reaches the V25 height
    /// between the calls does.
    pub fn with_puzzle_retired_from_check(mut self, check: usize) -> Self {
        self.is_solution_cutoff_reached = true;
        self.puzzle_retired_from_check = Some(check);
        self
    }

    /// Makes `check_next_block` accept the blocks with the given hashes.
    pub fn with_valid_block_hashes(mut self, hashes: impl IntoIterator<Item = N::BlockHash>) -> Self {
        self.valid_block_hashes.extend(hashes);
        self
    }

    /// Makes `check_next_block` fail the block with the given hash with each of `errors`, one for each call
    /// and in order, before its usual answer.
    pub fn with_check_errors(self, hash: N::BlockHash, errors: impl IntoIterator<Item = CheckBlockError<N>>) -> Self {
        self.check_errors.lock().entry(hash).or_default().extend(errors);
        self
    }

    /// Makes `advance_to_next_block` fail for the blocks with the given hashes, as a failed ledger write would.
    pub fn with_unwritable_block_hashes(mut self, hashes: impl IntoIterator<Item = N::BlockHash>) -> Self {
        self.unwritable_block_hashes.extend(hashes);
        self
    }

    /// Makes `begin_ledger_update` fail from now on, as on a node that is shutting down.
    pub fn shut_down(&self) {
        self.is_shutting_down.store(true, Ordering::SeqCst);
    }

    /// Makes the containment check fail for the given certificate IDs.
    pub fn with_unreadable_certificate_ids(mut self, ids: impl IntoIterator<Item = Field<N>>) -> Self {
        self.unreadable_certificate_ids.extend(ids);
        self
    }

    /// Makes the containment check fail for the given transmission IDs.
    pub fn with_unreadable_transmission_ids(
        mut self,
        unreadable_transmission_ids: impl IntoIterator<Item = TransmissionID<N>>,
    ) -> Self {
        self.unreadable_transmission_ids.extend(unreadable_transmission_ids);
        self
    }

    /// Makes the ledger return the given block as its latest one, and prepare and accept it as the next one.
    pub fn with_block(mut self, block: Block<N>) -> Self {
        self.valid_block_hashes.insert(block.hash());
        self.block = Some(block);
        self
    }

    /// Makes the ledger report the given restrictions ID.
    pub fn with_restrictions_id(mut self, restrictions_id: Field<N>) -> Self {
        self.restrictions_id = restrictions_id;
        self
    }

    /// Makes the ledger contain the given transmission ID.
    pub fn add_transmission_id(&self, transmission_id: TransmissionID<N>) {
        self.known_transmission_ids.lock().insert(transmission_id);
    }

    /// Makes the fee check fail for the transactions with the given IDs.
    pub fn with_invalid_fees(mut self, transaction_ids: impl IntoIterator<Item = N::TransactionID>) -> Self {
        self.invalid_fee_transaction_ids.extend(transaction_ids);
        self
    }

    /// Makes the fee check fail for exactly the given transactions. A transaction with the same ID and other
    /// bytes, such as another proof, passes.
    pub fn with_invalid_fee_copies(mut self, transactions: impl IntoIterator<Item = Transaction<N>>) -> Self {
        self.invalid_fee_transactions.extend(transactions);
        self
    }

    pub fn with_unreserved_fees(mut self, transaction_ids: impl IntoIterator<Item = N::TransactionID>) -> Self {
        self.unreserved_fee_ids.extend(transaction_ids);
        self
    }

    /// Makes the ledger contain the given serial numbers.
    pub fn with_spent_serial_numbers(mut self, serial_numbers: impl IntoIterator<Item = Field<N>>) -> Self {
        self.spent_serial_numbers.extend(serial_numbers);
        self
    }

    /// Makes the ledger not contain the given global state roots, until [`Self::learn_state_root`].
    pub fn with_unknown_state_roots(self, state_roots: impl IntoIterator<Item = N::StateRoot>) -> Self {
        self.unknown_state_roots.lock().extend(state_roots);
        self
    }

    /// Makes the ledger contain the given global state root.
    pub fn learn_state_root(&self, state_root: &N::StateRoot) {
        self.unknown_state_roots.lock().remove(state_root);
    }

    /// Makes the lookup of the roots of a transaction fail, or succeed again.
    pub fn set_root_lookup_fails(&self, fails: bool) {
        self.root_lookup_fails.store(fails, Ordering::Relaxed);
    }

    /// Pauses the next lookup of the given global state root after it is answered (see `paused_state_root`).
    pub fn pause_next_lookup_of_state_root(&self, state_root: N::StateRoot, barrier: Arc<Barrier>) {
        *self.paused_state_root.lock() = Some((state_root, barrier));
    }

    /// Advances the latest block height by one.
    pub fn advance_height(&self) {
        let mut heights = self.height_to_round_and_hash.lock();
        let height = heights.last_key_value().map_or(1, |(height, _)| height + 1);
        heights.insert(height, (height as u64 * 2, Field::<N>::from_u32(height).into()));
    }

    /// Returns the number of fee checks run.
    pub fn num_fee_checks(&self) -> usize {
        self.num_fee_checks.load(Ordering::Relaxed)
    }

    /// Reports the given deployment freeze for the next block.
    pub fn with_deployment_freeze(self, freeze: FreezeWindow) -> Self {
        self.set_deployment_freeze(Some(freeze));
        self
    }

    /// Reports the given deployment freeze, or none, for the next block from now on.
    pub fn set_deployment_freeze(&self, freeze: Option<FreezeWindow>) {
        self.admission_policy.lock().deployments = freeze;
    }

    /// Reports the given proof switch window, or none, for the next block from now on.
    pub fn set_proof_switch(&self, window: Option<FreezeWindow>) {
        self.admission_policy.lock().proofs = window;
    }

    /// Reports a protocol vote with the given message as passing, or not, from now on.
    pub fn set_vote_passes(&self, message: impl Into<ProtocolVoteMessage>, passes: bool) {
        let message = message.into();
        match passes {
            true => self.passing_votes.lock().insert(message),
            false => self.passing_votes.lock().remove(&message),
        };
    }

    /// Makes `check_protocol_vote` panic on a vote with the given message from now on.
    pub fn set_vote_panics(&self, message: impl Into<ProtocolVoteMessage>) {
        self.panicking_votes.lock().insert(message.into());
    }

    /// Returns the thread that each call of `check_protocol_vote` ran on, in order.
    pub fn vote_tally_threads(&self) -> Vec<ThreadId> {
        self.vote_tally_threads.lock().clone()
    }

    /// Makes each call of `check_protocol_vote` from now on wait on the given gate, after it records its thread,
    /// or no longer wait.
    pub fn set_tally_gate(&self, gate: Option<Arc<TallyGate>>) {
        *self.tally_gate.lock() = gate;
    }

    /// Reports the given committed nonce of the proof switch of `varuna` from now on. It is zero until a test sets
    /// another.
    pub fn set_proof_switch_nonce(&self, nonce: u64) {
        *self.proof_switch_nonce.lock() = nonce;
    }

    /// Reports the given committed nonce of the deployment freeze from now on. It is zero until a test sets
    /// another.
    pub fn set_deployment_freeze_nonce(&self, nonce: u64) {
        *self.deployment_freeze_nonce.lock() = nonce;
    }

    /// Returns the number of calls of `current_committee`.
    pub fn num_committee_reads(&self) -> usize {
        self.num_committee_reads.load(Ordering::Relaxed)
    }

    /// Sets the consensus version of the next block from now on. It is the latest version until a test
    /// sets another.
    pub fn set_consensus_version(&self, version: ConsensusVersion) {
        *self.consensus_version.lock() = version;
    }

    /// Fails for a signed execution or a built-in transaction that the VM refuses at the consensus version
    /// of the next block.
    fn check_signed_transaction_is_active(&self, transaction: &Transaction<N>) -> Result<()> {
        let version = *self.consensus_version.lock();
        if let Some(signed) = transaction.signed_execution()
            && version < signed.body.call.function()?.consensus_version()
        {
            bail!("[MockLedgerService] Signed executions are inactive at {version:?}");
        }
        if let Some(signed) = transaction.builtin()
            && version < signed.body.action.consensus_version()
        {
            bail!(
                "[MockLedgerService] Built-in '{}' transactions are inactive at {version:?}",
                signed.body.function_name()
            );
        }
        Ok(())
    }
}

#[async_trait]
impl<N: Network> LedgerService<N> for MockLedgerService<N> {
    /// Returns the latest round in the ledger.
    fn latest_round(&self) -> u64 {
        *self.height_to_round_and_hash.lock().keys().last().unwrap_or(&0) as u64
    }

    /// Returns the latest block height in the canonical ledger.
    fn latest_block_height(&self) -> u32 {
        self.height_to_round_and_hash.lock().last_key_value().map(|(height, _)| *height).unwrap_or(0)
    }

    /// Returns the hash of the latest block in the canonical ledger.
    fn latest_block_hash(&self) -> N::BlockHash {
        self.height_to_round_and_hash.lock().last_key_value().map(|(_, (_, hash))| *hash).unwrap_or_default()
    }

    /// Returns `true` if the mock was made to report the prover puzzle as retired from this call on.
    fn is_puzzle_retired(&self) -> bool {
        let check = self.num_puzzle_retired_checks.fetch_add(1, Ordering::SeqCst);
        self.puzzle_retired_from_check.is_some_and(|from| check >= from)
    }

    /// Returns `true` if the mock was made to report the solution cutoff as reached.
    fn is_solution_cutoff_reached(&self) -> bool {
        self.is_solution_cutoff_reached
    }

    /// Returns the configured block.
    fn latest_block(&self) -> Block<N> {
        self.block.clone().expect("the mock ledger has no block")
    }

    /// Returns the latest restrictions ID in the ledger.
    fn latest_restrictions_id(&self) -> Field<N> {
        self.restrictions_id
    }

    /// Returns the latest cached leader and its associated round.
    fn latest_leader(&self) -> Option<(u64, Identity<N>)> {
        None
    }

    /// Updates the latest cached leader and its associated round.
    fn update_latest_leader(&self, _round: u64, _leader: Identity<N>) {}

    /// Returns `true` if the given block height exists in the canonical ledger.
    fn contains_block_height(&self, height: u32) -> bool {
        self.height_to_round_and_hash.lock().contains_key(&height)
    }

    /// Returns the canonical block height for the given block hash, if it exists.
    fn get_block_height(&self, hash: &N::BlockHash) -> Result<u32> {
        match self
            .height_to_round_and_hash
            .lock()
            .iter()
            .find_map(|(height, (_, h))| if h == hash { Some(*height) } else { None })
        {
            Some(height) => Ok(height),
            None => bail!("Missing block {hash}"),
        }
    }

    /// Returns the canonical block hash for the given block height, if it exists.
    fn get_block_hash(&self, height: u32) -> Result<N::BlockHash> {
        match self.height_to_round_and_hash.lock().get(&height).cloned() {
            Some((_, hash)) => Ok(hash),
            None => bail!("Missing block {height}"),
        }
    }

    /// Returns the block round for the given block height, if it exists.
    fn get_block_round(&self, height: u32) -> Result<u64> {
        match self
            .height_to_round_and_hash
            .lock()
            .iter()
            .find_map(|(h, (round, _))| if *h == height { Some(*round) } else { None })
        {
            Some(round) => Ok(round),
            None => bail!("Missing block {height}"),
        }
    }

    /// Returns the block for the given block height.
    fn get_block(&self, _height: u32) -> Result<Block<N>> {
        unreachable!("MockLedgerService does not support get_block")
    }

    /// Returns the configured block if its height is in the given range.
    /// The range is inclusive of the start and exclusive of the end.
    fn get_blocks(&self, heights: Range<u32>) -> Result<Vec<Block<N>>> {
        Ok(self.block.iter().filter(|block| heights.contains(&block.height())).cloned().collect())
    }

    /// Returns `None`: the mock ledger prunes nothing.
    fn authority_pruned_below(&self) -> Result<Option<u32>> {
        Ok(None)
    }

    /// Returns the solution for the given solution ID.
    fn get_solution(&self, _solution_id: &SolutionID<N>) -> Result<Option<Solution<N>>> {
        unreachable!("MockLedgerService does not support get_solution")
    }

    /// Returns the unconfirmed transaction for the given transaction ID.
    fn get_unconfirmed_transaction(&self, _transaction_id: N::TransactionID) -> Result<Option<Transaction<N>>> {
        // Note: this deliberately does not panic, unlike the other getters. A caller that finds a
        // transmission ID contained but unretrievable reaches this on its way to establishing that
        // the ID was aborted, and the mock holds no transactions to hand back.
        Ok(None)
    }

    /// Returns the batch certificate for the given batch certificate ID.
    fn get_batch_certificate(&self, _certificate_id: &Field<N>) -> Result<BatchCertificate<N>> {
        unreachable!("MockLedgerService does not support get_batch_certificate")
    }

    /// Returns the current committee.
    fn current_committee(&self) -> Result<Committee<N>> {
        self.num_committee_reads.fetch_add(1, Ordering::Relaxed);
        Ok(self.committee.clone())
    }

    /// Returns the committee for the given round.
    fn get_committee_for_round(&self, _round: u64) -> Result<Committee<N>> {
        Ok(self.committee.clone())
    }

    /// Returns the committee lookback for the given round, unless the mock was configured not to know it.
    fn get_committee_lookback_for_round(&self, round: u64) -> Result<Committee<N>> {
        if self.first_round_without_committee.is_some_and(|first| round >= first) {
            return Err(CommitteeNotFound { round }.into());
        }
        Ok(self.committee.clone())
    }

    /// Returns `false`, unless the mock was configured to fail on the certificate ID.
    fn contains_certificate(&self, certificate_id: &Field<N>) -> Result<bool> {
        if self.unreadable_certificate_ids.contains(certificate_id) {
            bail!("[MockLedgerService] Unable to read certificate ID {}", fmt_id(certificate_id));
        }
        trace!("[MockLedgerService] Contains certificate ID {} - false", fmt_id(certificate_id));
        Ok(false)
    }

    /// Returns `false`, unless the mock was configured to know the transmission ID or to fail on it.
    fn contains_transmission(&self, transmission_id: &TransmissionID<N>) -> Result<bool> {
        if self.unreadable_transmission_ids.contains(transmission_id) {
            bail!("[MockLedgerService] Unable to read transmission ID {}", fmt_id(transmission_id));
        }
        let contains = self.known_transmission_ids.lock().contains(transmission_id);
        trace!(
            "[MockLedgerService] Contains transmission ID {}.{} - {contains}",
            fmt_id(transmission_id),
            fmt_id(transmission_id.checksum().unwrap_or_default())
        );
        Ok(contains)
    }

    /// Returns `true`, unless the mock was configured not to know a root of the transaction.
    fn contains_transaction_roots(&self, transaction: &Transaction<N>) -> Result<bool> {
        if self.root_lookup_fails.load(Ordering::Relaxed) {
            bail!("[MockLedgerService] Unable to read the roots of transaction {}", fmt_id(transaction.id()));
        }
        for root in transaction.inclusion_roots() {
            // The mock knows every record commitments root.
            let InclusionRoot::State(state_root) = root else { continue };
            let contains = !self.unknown_state_roots.lock().contains(&state_root);
            let barrier = {
                let mut paused = self.paused_state_root.lock();
                match paused.as_ref() {
                    Some((paused_root, _)) if *paused_root == state_root => paused.take().map(|(_, barrier)| barrier),
                    _ => None,
                }
            };
            if let Some(barrier) = barrier {
                barrier.wait();
                barrier.wait();
            }
            if !contains {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Ensures that the given transmission is not a fee and matches the given transmission ID.
    fn ensure_transmission_is_well_formed(
        &self,
        transmission_id: TransmissionID<N>,
        _transmission: &mut Transmission<N>,
    ) -> Result<()> {
        trace!(
            "[MockLedgerService] Ensure transmission ID matches {}.{} - Ok",
            fmt_id(transmission_id),
            fmt_id(transmission_id.checksum().unwrap_or_default())
        );
        Ok(())
    }

    /// Checks the given solution is well-formed.
    async fn check_solution_basic(&self, solution_id: SolutionID<N>, _solution: Data<Solution<N>>) -> Result<()> {
        trace!("[MockLedgerService] Check solution basic {:?} - Ok", fmt_id(solution_id));
        Ok(())
    }

    /// Accepts the transaction, unless the mock was configured to fail its fee check, or it is a signed execution
    /// or a built-in transaction that the consensus version of the next block refuses.
    async fn check_transaction_basic(
        &self,
        transaction_id: N::TransactionID,
        transaction: Transaction<N>,
    ) -> Result<()> {
        self.check_signed_transaction_is_active(&transaction)?;
        if self.invalid_fee_transaction_ids.contains(&transaction_id) {
            bail!("[MockLedgerService] Invalid fee in transaction {}", fmt_id(transaction_id));
        }
        trace!("[MockLedgerService] Check transaction basic {:?} - Ok", fmt_id(transaction_id));
        Ok(())
    }

    /// Returns the transaction, unless the mock was configured to fail its fee check, or it is a signed
    /// execution or a built-in transaction that the consensus version of the next block refuses or whose
    /// signature does not verify.
    async fn check_fee(&self, transaction: Transaction<N>) -> Result<Transaction<N>> {
        // As the core ledger does, refuse a transaction that the admission policy turns away before the check.
        self.admission_policy().check(AdmissionClass::of(&transaction))?;
        self.num_fee_checks.fetch_add(1, Ordering::Relaxed);
        // The ledger checks a signed execution or a built-in transaction in full in place of a fee check,
        // including its signature.
        self.check_signed_transaction_is_active(&transaction)?;
        if let Some(signed) = transaction.signed_execution() {
            signed.verify()?;
        }
        if let Some(signed) = transaction.builtin() {
            signed.verify()?;
        }
        if self.invalid_fee_transaction_ids.contains(&transaction.id())
            || self.invalid_fee_transactions.contains(&transaction)
        {
            bail!("[MockLedgerService] Invalid fee in transaction {}", fmt_id(transaction.id()));
        }
        trace!("[MockLedgerService] Check fee {:?} - Ok", fmt_id(transaction.id()));
        Ok(transaction)
    }

    /// Returns `false`, unless the mock was configured to contain the serial number.
    fn contains_serial_number(&self, serial_number: &Field<N>) -> Result<bool> {
        Ok(self.spent_serial_numbers.contains(serial_number))
    }

    fn check_block_subdag(
        &self,
        _block: Block<N>,
        _prefix: &[PendingBlock<N>],
    ) -> Result<PendingBlock<N>, CheckBlockError<N>> {
        unimplemented!();
    }

    /// Begins a ledger update.
    fn begin_ledger_update<'a>(&'a self) -> Result<Box<dyn LedgerUpdateService<N> + 'a>, BeginLedgerUpdateError> {
        if self.is_shutting_down.load(Ordering::SeqCst) {
            return Err(BeginLedgerUpdateError::ShuttingDown);
        }
        Ok(Box::new(MockLedgerUpdate { ledger: self }))
    }

    /// Returns the spent cost for a transaction in microcredits.
    fn transaction_spend_in_microcredits(
        &self,
        _transaction: &Transaction<N>,
        consensus_version: ConsensusVersion,
    ) -> Result<u64> {
        let height = N::CONSENSUS_HEIGHT(consensus_version).unwrap();
        Ok(consensus_config_value!(N, TRANSACTION_SPEND_LIMIT, height).unwrap())
    }

    fn reserve_public_fees(
        &self,
        transactions: &[&Transaction<N>],
        round: u64,
        gc_round: u64,
    ) -> Result<PublicFeeReservation> {
        if transactions.iter().any(|tx| self.unreserved_fee_ids.contains(&tx.id())) {
            bail!(crate::UnreservedPublicFee);
        }
        let Some(balance) = self.public_balance else {
            return Ok(PublicFeeReservation::default());
        };
        let fees = transactions
            .iter()
            .filter_map(|transaction| PendingFee::from_transaction(transaction, round).transpose())
            .collect::<Result<Vec<_>>>()?;
        let height = self.latest_block_height().saturating_add(1);
        self.pending_fees.lock().reserve(&fees, height, gc_round, |_| Ok(balance), |_| Ok(false))
    }

    fn is_stopped(&self) -> bool {
        // No ledger to check against.
        false
    }

    /// Returns the configured admission policy. The vote state of each control is its configured nonce at the
    /// height after the latest one, from the consensus version of the votes on the control.
    fn admission_policy(&self) -> AdmissionPolicy {
        let version = *self.consensus_version.lock();
        let height = self.latest_block_height() + 1;
        let vote_state = |from: ConsensusVersion, nonce: &Mutex<u64>| {
            (version >= from).then(|| VoteState { height, nonce: *nonce.lock() })
        };
        AdmissionPolicy {
            switch_votes: vote_state(PROOF_SWITCH_CONSENSUS_VERSION, &self.proof_switch_nonce),
            freeze_votes: vote_state(DEPLOYMENT_FREEZE_VOTE_CONSENSUS_VERSION, &self.deployment_freeze_nonce),
            ..*self.admission_policy.lock()
        }
    }

    /// Returns `true` if a test set the vote message as passing, from the consensus version of the message.
    /// Panics if a test set it to panic.
    fn check_protocol_vote(&self, vote: &ProtocolVote<N>) -> Result<bool> {
        self.vote_tally_threads.lock().push(std::thread::current().id());
        // The lock is released before the wait.
        let gate = self.tally_gate.lock().clone();
        if let Some(gate) = gate {
            gate.wait();
        }
        let panics = self.panicking_votes.lock().contains(&vote.vote);
        assert!(!panics, "[MockLedgerService] The tally of the vote panics");
        let is_active = *self.consensus_version.lock() >= vote.vote.consensus_version();
        Ok(is_active && self.passing_votes.lock().contains(&vote.vote))
    }
}

/// A ledger update on a [`MockLedgerService`]. `check_next_block` first fails a block with the
/// errors set for it, one for each call. After them, it accepts only the blocks marked valid. It
/// fails the others with `NotQuorumBlock` if the block is a Beacon block, with `InvalidRound` if the
/// round is not above the latest round, and with `VerificationFailed` otherwise.
struct MockLedgerUpdate<'a, N: Network> {
    ledger: &'a MockLedgerService<N>,
}

impl<N: Network> LedgerUpdateService<N> for MockLedgerUpdate<'_, N> {
    fn check_block_subdag(
        &self,
        _block: Block<N>,
        _prefix: &[PendingBlock<N>],
    ) -> Result<PendingBlock<N>, CheckBlockError<N>> {
        unimplemented!();
    }

    fn check_block_content(&self, _block: PendingBlock<N>) -> Result<Block<N>, CheckBlockError<N>> {
        unimplemented!();
    }

    fn check_next_block(&self, block: Block<N>) -> Result<Block<N>, CheckBlockError<N>> {
        if let Some(error) = self.ledger.check_errors.lock().get_mut(&block.hash()).and_then(VecDeque::pop_front) {
            return Err(error);
        }
        if self.ledger.valid_block_hashes.contains(&block.hash()) {
            return Ok(block);
        }
        if block.authority().is_beacon() {
            return Err(CheckBlockError::NotQuorumBlock);
        }
        let latest_round = self.ledger.get_block_round(self.ledger.latest_block_height())?;
        if block.round() <= latest_round {
            return Err(CheckBlockError::InvalidRound { new: block.round(), previous: latest_round });
        }
        Err(CheckBlockError::VerificationFailed { inner: anyhow::anyhow!("invalid block") })
    }

    fn prepare_advance_to_next_quorum_block(
        &self,
        _subdag: Subdag<N>,
        _transmissions: IndexMap<TransmissionID<N>, Transmission<N>>,
    ) -> Result<Block<N>, CheckBlockError<N>> {
        Ok(self.ledger.block.clone().expect("the mock ledger has no block"))
    }

    fn advance_to_next_block(&self, block: &Block<N>) -> Result<()> {
        if self.ledger.unwritable_block_hashes.contains(&block.hash()) {
            bail!("failed ledger write");
        }
        self.ledger.height_to_round_and_hash.lock().insert(block.height(), (block.round(), block.hash()));
        Ok(())
    }
}
