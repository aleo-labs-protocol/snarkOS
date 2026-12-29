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

use std::{
    cmp::Reverse,
    collections::{BTreeMap, HashMap, HashSet, hash_map::Entry},
    num::NonZeroUsize,
};

use anyhow::{Result, bail};
use indexmap::IndexMap;
use lru::LruCache;
use snarkvm::{
    ledger::Transaction,
    prelude::*,
    synthesizer::process::aleo_protocol_controls::{ProtocolVote, ProtocolVoteMessage},
};

use crate::{CAPACITY_FOR_DEPLOYMENTS, CAPACITY_FOR_EXECUTIONS, hand_offs::HandOff};

/// The result of a successful insertion into the transactions queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueInsertion<ID, Checksum> {
    /// The transaction was added to the queue.
    Inserted,
    /// The transaction was added to the queue, and the lower-priority transaction with this ID and this
    /// checksum was evicted.
    InsertedWithEviction(ID, Checksum),
    /// The transaction was already in the queue, with the same checksum; nothing changed.
    Duplicate,
    /// A transaction with the same ID and another checksum was already in the queue; nothing changed.
    IdTaken,
}

/// The ID of a transaction, and the checksum of its bytes.
pub type TransactionCopy<N> = (<N as Network>::TransactionID, <N as Network>::TransmissionChecksum);

/// Runs once the BFT worker has checked a queued transaction and added it to its ready queue.
pub type OnVerified = Box<dyn FnOnce() + Send + Sync>;

/// A queued transaction, the checksum of its bytes, and the callback to run once the BFT worker verifies it.
/// Evicting the entry drops the callback.
pub struct Queued<N: Network> {
    pub transaction: Transaction<N>,
    pub checksum: N::TransmissionChecksum,
    pub on_verified: OnVerified,
    /// The hand-off to the BFT worker, once the transaction is taken to be sent.
    pub hand_off: Option<HandOff<N>>,
}

impl<N: Network> Queued<N> {
    /// Returns a transaction that is not on its way to the BFT worker.
    pub fn new(transaction: Transaction<N>, checksum: N::TransmissionChecksum, on_verified: OnVerified) -> Self {
        Self { transaction, checksum, on_verified, hand_off: None }
    }
}

/// A transaction that carries a protocol vote that passed its tally.
pub struct HeldVote<N: Network> {
    pub transaction_id: N::TransactionID,
    pub queued: Queued<N>,
    /// The hash of the latest block, read before the last tally of the vote. The tally read the state of that
    /// block or of a later one. While that block is the latest, a tally decides as the last one did.
    pub tallied_on: N::BlockHash,
}

pub struct TransactionsQueue<N: Network> {
    pub deployments: TransactionsQueueInner<N>,
    /// The executions and the signed executions, which compete by priority fee alone.
    pub executions: TransactionsQueueInner<N>,
    /// The protocol votes that pass on the committed state, at most one per vote message. The
    /// message names its control, so votes on two controls do not share a place. They are
    /// outside the queues: no priority fee evicts them, a full queue does not refuse them, and
    /// [`Self::take_votes`] gives them before any other transaction.
    votes: IndexMap<ProtocolVoteMessage, HeldVote<N>>,
    /// The hash of a latest block, and the messages of the votes that [`Self::first_votes_on`] gave on it, one vote
    /// per message. Each of those votes passed a tally, so the set holds only messages that a quorum of the
    /// committee signed and that pass on one state. The first call for another block empties it.
    sent_votes: (N::BlockHash, HashSet<ProtocolVoteMessage>),
}

impl<N: Network> Default for TransactionsQueue<N> {
    fn default() -> Self {
        Self {
            deployments: TransactionsQueueInner::new(CAPACITY_FOR_DEPLOYMENTS),
            executions: TransactionsQueueInner::new(CAPACITY_FOR_EXECUTIONS),
            votes: Default::default(),
            sent_votes: Default::default(),
        }
    }
}

impl<N: Network> TransactionsQueue<N> {
    pub fn contains(&self, transaction_id: &N::TransactionID) -> bool {
        self.executions.contains(transaction_id)
            || self.deployments.contains(transaction_id)
            || self.votes.values().any(|vote| vote.transaction_id == *transaction_id)
    }

    /// Returns the checksum of the transaction that the memory pool holds under the given ID.
    fn checksum_of(&self, transaction_id: &N::TransactionID) -> Option<N::TransmissionChecksum> {
        let held = || self.votes.values().find(|vote| vote.transaction_id == *transaction_id).map(|vote| &vote.queued);
        let queued = self.executions.get(transaction_id).or_else(|| self.deployments.get(transaction_id)).or_else(held);
        queued.map(|queued| queued.checksum)
    }

    /// Returns `true` if a vote with the given message is held outside the queues.
    pub fn holds_vote(&self, message: &ProtocolVoteMessage) -> bool {
        self.votes.contains_key(message)
    }

    /// Returns `true` if [`Self::first_votes_on`] gave a vote with the given message on `tip`.
    pub fn sent_vote_on(&self, message: &ProtocolVoteMessage, tip: N::BlockHash) -> bool {
        self.sent_votes.0 == tip && self.sent_votes.1.contains(message)
    }

    /// The number of votes held outside the queues.
    #[cfg(test)]
    pub fn num_votes(&self) -> usize {
        self.votes.len()
    }

    /// Holds the transaction, which carries a vote with the given message, outside the queues, unless the
    /// transaction is in the memory pool already. If a vote with the message is held already, or was sent on the
    /// block of this vote's tally (see [`Self::sent_vote_on`]), it gives the transaction back, for the caller to
    /// queue it as any signed execution.
    pub fn try_insert_vote(
        &mut self,
        message: ProtocolVoteMessage,
        vote: HeldVote<N>,
    ) -> Result<QueueInsertion<N::TransactionID, N::TransmissionChecksum>, Queued<N>> {
        if let Some(checksum) = self.checksum_of(&vote.transaction_id) {
            let is_same = checksum == vote.queued.checksum;
            return Ok(if is_same { QueueInsertion::Duplicate } else { QueueInsertion::IdTaken });
        }
        if self.sent_vote_on(&message, vote.tallied_on) {
            return Err(vote.queued);
        }
        match self.votes.entry(message) {
            indexmap::map::Entry::Vacant(entry) => {
                entry.insert(vote);
                Ok(QueueInsertion::Inserted)
            }
            indexmap::map::Entry::Occupied(_) => Err(vote.queued),
        }
    }

    /// Takes every held vote, in the order of arrival.
    pub fn take_votes(&mut self) -> Vec<HeldVote<N>> {
        self.votes.drain(..).map(|(_, vote)| vote).collect()
    }

    /// Splits the votes taken by [`Self::take_votes`]: returns the ones that still pass, in their order, and the
    /// IDs and checksums of the others, which are dropped with their callbacks. A vote last tallied on `tip`, the latest block,
    /// passes. Any other vote passes if `passes` accepts it.
    pub fn split_votes(
        votes: Vec<HeldVote<N>>,
        tip: N::BlockHash,
        passes: impl Fn(&ProtocolVote<N>) -> bool,
    ) -> (Vec<Queued<N>>, Vec<TransactionCopy<N>>) {
        let mut passing = Vec::with_capacity(votes.len());
        let mut dropped = Vec::new();
        for HeldVote { transaction_id, queued, tallied_on } in votes {
            match tallied_on == tip || queued.transaction.protocol_vote().is_some_and(&passes) {
                true => passing.push(queued),
                false => dropped.push((transaction_id, queued.checksum)),
            }
        }
        (passing, dropped)
    }

    /// Splits the votes that pass, in their order: returns the ones to send on `tip`, the latest block, then the
    /// others. On one latest block, one vote per vote message is sent: the signatures of a vote do not cover the
    /// transaction that carries it, so any account can send copies of a vote that passes. A vote is not sent if
    /// an earlier call with the same `tip` gave a vote with its message.
    pub fn first_votes_on(&mut self, tip: N::BlockHash, passing: Vec<Queued<N>>) -> (Vec<Queued<N>>, Vec<Queued<N>>) {
        if self.sent_votes.0 != tip {
            self.sent_votes = (tip, HashSet::new());
        }
        let sent = &mut self.sent_votes.1;
        passing.into_iter().partition(|queued| match queued.transaction.protocol_vote() {
            Some(vote) => sent.insert(vote.vote),
            None => true,
        })
    }

    /// Returns `true` if [`Self::insert`] would now admit a new deployment, or a new execution or signed
    /// execution, of the given priority fee: the queue has room, or the priority fee is at least the lowest
    /// queued one, which it evicts.
    pub fn would_admit(&self, is_deploy: bool, priority_fee: U64<N>) -> bool {
        match is_deploy {
            true => self.deployments.would_admit(priority_fee),
            false => self.executions.would_admit(priority_fee),
        }
    }

    /// Inserts the transaction, with the checksum of its bytes, into the queue of its kind.
    pub fn insert(
        &mut self,
        transaction_id: N::TransactionID,
        transaction: Transaction<N>,
        checksum: N::TransmissionChecksum,
        priority_fee: U64<N>,
        on_verified: OnVerified,
    ) -> Result<QueueInsertion<N::TransactionID, N::TransmissionChecksum>> {
        #[cfg(feature = "metrics")]
        let kind = metrics::transaction_kind(&transaction);
        let result = match transaction.is_deploy() {
            true => self.deployments.insert(transaction_id, transaction, checksum, priority_fee, on_verified),
            false => self.executions.insert(transaction_id, transaction, checksum, priority_fee, on_verified),
        };

        #[cfg(feature = "metrics")]
        {
            if let Ok(QueueInsertion::InsertedWithEviction(..)) = result {
                metrics::increment_counter_1(metrics::consensus::MEMPOOL_EVICTED, "kind", kind);
            }
            self.update_metrics();
        }

        result
    }

    /// Pops the transactions to send in one interval, `capacity` at most: up to `max_deployments`
    /// deployments, then executions and signed executions in the capacity that remains.
    /// Each queue gives its transactions in its own order, and the two queues are interleaved.
    /// Note: interleaving ensures we will never have consecutive invalid deployments blocking the queue.
    pub fn pop_interval(&mut self, capacity: usize, max_deployments: usize) -> Vec<Queued<N>> {
        let num_deployments = self.deployments.len().min(capacity).min(max_deployments);
        let num_executions = self.executions.len().min(capacity - num_deployments);
        (0..num_deployments)
            .map(|_| true)
            .interleave((0..num_executions).map(|_| false))
            .filter_map(|select_deployment| match select_deployment {
                true => self.deployments.pop(),
                false => self.executions.pop(),
            })
            .map(|(_, queued)| queued)
            .collect()
    }

    /// Records the queue sizes.
    #[cfg(feature = "metrics")]
    pub fn update_metrics(&self) {
        metrics::gauge(metrics::consensus::DEPLOYMENTS_PRIORITY_QUEUE_SIZE, self.deployments.priority_len() as f64);
        metrics::gauge(metrics::consensus::DEPLOYMENTS_ZERO_FEE_QUEUE_SIZE, self.deployments.zero_fee_len() as f64);
        metrics::gauge(metrics::consensus::EXECUTIONS_PRIORITY_QUEUE_SIZE, self.executions.priority_len() as f64);
        metrics::gauge(metrics::consensus::EXECUTIONS_ZERO_FEE_QUEUE_SIZE, self.executions.zero_fee_len() as f64);
    }

    pub fn transactions(&self) -> impl Iterator<Item = (N::TransactionID, Transaction<N>)> + use<N> {
        self.votes
            .values()
            .map(|vote| (vote.transaction_id, vote.queued.transaction.clone()))
            .chain(self.deployments.transactions())
            .chain(self.executions.transactions())
            .collect::<Vec<_>>()
            .into_iter()
    }
}

pub struct TransactionsQueueInner<N: Network> {
    capacity: usize,
    fifo_queue: LruCache<N::TransactionID, Queued<N>>,
    priority_queue: PriorityQueue<N>,
}

impl<N: Network> TransactionsQueueInner<N> {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            fifo_queue: LruCache::new(NonZeroUsize::new(capacity).unwrap()),
            priority_queue: Default::default(),
        }
    }

    pub fn len(&self) -> usize {
        self.fifo_queue.len().saturating_add(self.priority_queue.len())
    }

    /// The number of transactions in the priority queue.
    #[cfg(feature = "metrics")]
    pub fn priority_len(&self) -> usize {
        self.priority_queue.len()
    }

    /// The number of transactions in the zero-fee queue.
    #[cfg(feature = "metrics")]
    pub fn zero_fee_len(&self) -> usize {
        self.fifo_queue.len()
    }

    fn contains(&self, transaction_id: &N::TransactionID) -> bool {
        self.fifo_queue.contains(transaction_id) || self.priority_queue.transactions.contains_key(transaction_id)
    }

    /// Returns the queued transaction with the given ID. Its recency does not change.
    fn get(&self, transaction_id: &N::TransactionID) -> Option<&Queued<N>> {
        self.fifo_queue.peek(transaction_id).or_else(|| self.priority_queue.transactions.get(transaction_id))
    }

    /// Returns the queued transactions.
    fn transactions(&self) -> impl Iterator<Item = (N::TransactionID, Transaction<N>)> + '_ {
        self.priority_queue
            .transactions
            .iter()
            .chain(self.fifo_queue.iter())
            .map(|(id, queued)| (*id, queued.transaction.clone()))
    }

    /// Returns `true` if `insert` would admit a new transaction with the given priority fee.
    fn would_admit(&self, priority_fee: U64<N>) -> bool {
        if self.len() < self.capacity {
            return true;
        }
        match (self.priority_queue.len() < self.capacity, *priority_fee) {
            (_, 0) => false,
            (true, _) => true,
            (false, _) => self.priority_queue.would_admit(priority_fee),
        }
    }

    fn insert(
        &mut self,
        transaction_id: N::TransactionID,
        transaction: Transaction<N>,
        checksum: N::TransmissionChecksum,
        priority_fee: U64<N>,
        on_verified: OnVerified,
    ) -> Result<QueueInsertion<N::TransactionID, N::TransmissionChecksum>> {
        // Duplicates are a no-op: they must not evict anything or refresh recency.
        // Note: the transaction ID is the root of the transaction tree, which includes a leaf for the fee
        // transition. A transaction with the same ID therefore always has the same priority fee, and a
        // resubmission with a higher fee has a different ID, so there is nothing to replace here.
        // The ID does not cover the proofs or the signature, so the queued transaction may have other bytes,
        // which its checksum tells apart.
        if let Some(queued) = self.get(&transaction_id) {
            let is_same = queued.checksum == checksum;
            return Ok(if is_same { QueueInsertion::Duplicate } else { QueueInsertion::IdTaken });
        }
        let queued = Queued::new(transaction, checksum, on_verified);

        // If the queue is not full, insert in the appropriate queue.
        if self.len() < self.capacity {
            if priority_fee.is_zero() {
                self.fifo_queue.put(transaction_id, queued);
            } else {
                self.priority_queue.insert(transaction_id, queued, priority_fee);
            }

            debug_assert!(self.len() <= self.capacity, "The mempool exceeded its capacity");
            return Ok(QueueInsertion::Inserted);
        }

        let insertion = match (self.priority_queue.len() < self.capacity, *priority_fee) {
            (_, 0) => {
                #[cfg(feature = "metrics")]
                metrics::increment_counter(metrics::consensus::DROPPED_TRANSACTIONS);

                bail!("The memory pool is full")
            }
            // Invariant: if the queue is at capacity but the priority queue
            // isn't equal to the capacity, the low-priority queue must be non-empty.
            (true, _fee) => {
                debug_assert!(
                    !self.fifo_queue.is_empty(),
                    "The low-priority queue must be non-empty when the mempool is full"
                );

                // Remove an entry from the low-priority queue to make room for the high-priority transaction.
                let evicted = self.fifo_queue.pop_lru().map(|(evicted_id, evicted)| (evicted_id, evicted.checksum));
                if evicted.is_some() {
                    #[cfg(feature = "metrics")]
                    metrics::increment_counter(metrics::consensus::DROPPED_TRANSACTIONS);
                }

                self.priority_queue.insert(transaction_id, queued, priority_fee);
                evicted.map_or(QueueInsertion::Inserted, |(id, checksum)| {
                    QueueInsertion::InsertedWithEviction(id, checksum)
                })
            }
            // Invariant: if the queue is at capacity but the priority queue is
            // equal to the capacity, the low-priority queue must be empty.
            (false, _fee) => {
                debug_assert!(
                    self.fifo_queue.is_empty(),
                    "The low-priority queue must be empty when the priority queue is full"
                );

                let evicted = self.priority_queue.compare_insert(transaction_id, queued, priority_fee)?;
                evicted.map_or(QueueInsertion::Inserted, |(id, checksum)| {
                    QueueInsertion::InsertedWithEviction(id, checksum)
                })
            }
        };

        debug_assert!(self.len() <= self.capacity, "The mempool exceeded its capacity");
        Ok(insertion)
    }

    pub fn pop(&mut self) -> Option<(N::TransactionID, Queued<N>)> {
        self.priority_queue.pop().or_else(|| self.fifo_queue.pop_lru())
    }

    /// Pops the next transaction, without its callback.
    #[cfg(test)]
    fn pop_transaction(&mut self) -> Option<(N::TransactionID, Transaction<N>)> {
        self.pop().map(|(id, queued)| (id, queued.transaction))
    }

    /// Removes the transactions that `removes` selects, and returns their IDs. The transactions that stay
    /// keep their order.
    pub fn remove_where(&mut self, removes: impl Fn(&Transaction<N>) -> bool) -> Vec<N::TransactionID> {
        let mut transaction_ids: Vec<_> = self
            .fifo_queue
            .iter()
            .filter(|(_, queued)| removes(&queued.transaction))
            .map(|(transaction_id, _)| *transaction_id)
            .collect();
        for transaction_id in &transaction_ids {
            self.fifo_queue.pop(transaction_id);
        }
        transaction_ids.extend(self.priority_queue.remove_where(removes));
        transaction_ids
    }

    /// Removes the given transaction, and returns `true` if it was queued.
    pub fn remove(&mut self, transaction_id: &N::TransactionID) -> bool {
        self.fifo_queue.pop(transaction_id).is_some() || self.priority_queue.remove(transaction_id)
    }

    /// Removes every transaction, and returns the IDs of those removed.
    pub fn clear(&mut self) -> Vec<N::TransactionID> {
        let mut transaction_ids: Vec<_> = self.fifo_queue.iter().map(|(transaction_id, _)| *transaction_id).collect();
        transaction_ids.extend(self.priority_queue.transactions.keys().copied());
        self.fifo_queue.clear();
        self.priority_queue = Default::default();
        transaction_ids
    }
}

struct PriorityQueue<N: Network> {
    /// A counter to ensure fifo ordering for transmissions with the same fee.
    counter: u64,
    /// A map of transmissions ordered by fee and by fifo sequence.
    transaction_ids: BTreeMap<(Reverse<U64<N>>, u64), N::TransactionID>,
    /// A map of transmission IDs to transmissions.
    transactions: HashMap<N::TransactionID, Queued<N>>,
}

impl<N: Network> Default for PriorityQueue<N> {
    /// Initializes a new instance of the priority queue.
    fn default() -> Self {
        Self { counter: Default::default(), transaction_ids: Default::default(), transactions: Default::default() }
    }
}

impl<N: Network> PriorityQueue<N> {
    fn len(&self) -> usize {
        self.transactions.len()
    }

    fn insert(&mut self, transaction_id: N::TransactionID, queued: Queued<N>, fee: U64<N>) {
        if let Entry::Vacant(entry) = self.transactions.entry(transaction_id) {
            // Insert the transaction into the map.
            entry.insert(queued);
            // Sort by fee (highest first) and counter (fifo).
            self.transaction_ids.insert((Reverse(fee), self.counter), transaction_id);
            // Increment the counter.
            self.counter += 1;
        }
    }

    /// Removes the transactions that `removes` selects, and returns their IDs.
    fn remove_where(&mut self, removes: impl Fn(&Transaction<N>) -> bool) -> Vec<N::TransactionID> {
        let mut transaction_ids = Vec::new();
        self.transactions.retain(|transaction_id, queued| {
            let is_removed = removes(&queued.transaction);
            if is_removed {
                transaction_ids.push(*transaction_id);
            }
            !is_removed
        });
        self.transaction_ids.retain(|_, transaction_id| self.transactions.contains_key(transaction_id));
        transaction_ids
    }

    /// Returns `true` if `compare_insert` would accept the given fee.
    fn would_admit(&self, fee: U64<N>) -> bool {
        self.transaction_ids.last_key_value().is_none_or(|((Reverse(lowest_fee), _), _)| *lowest_fee <= fee)
    }

    /// Inserts the transaction in place of the one with the lowest fee, and returns the ID and the checksum
    /// of the one it evicted. Fails if the lowest fee is higher than the given fee.
    fn compare_insert(
        &mut self,
        transaction_id: N::TransactionID,
        queued: Queued<N>,
        fee: U64<N>,
    ) -> Result<Option<(N::TransactionID, N::TransmissionChecksum)>> {
        // Make sure the collection isn't empty.
        if self.transaction_ids.is_empty() {
            return Ok(None);
        }

        // If the lowest fee in the collection is higher than the new fee, reject the new transaction.
        //
        // SAFETY: the empty check guarantees an item will be returned
        let ((Reverse(lowest_fee), _), _) = self.transaction_ids.last_key_value().expect("item must be present");
        if lowest_fee > &fee {
            #[cfg(feature = "metrics")]
            metrics::increment_counter(metrics::consensus::DROPPED_TRANSACTIONS);

            bail!("The memory pool is full");
        }

        // Otherwise, remove the current value and insert the new.
        //
        // SAFETY: the empty check guarantees an item will be returned
        let (_, id) = self.transaction_ids.pop_last().expect("item must be present");
        // The two maps hold the same IDs.
        let evicted = self.transactions.remove(&id).map(|evicted| (id, evicted.checksum));

        #[cfg(feature = "metrics")]
        metrics::increment_counter(metrics::consensus::DROPPED_TRANSACTIONS);

        self.insert(transaction_id, queued, fee);
        Ok(evicted)
    }

    fn remove(&mut self, transaction_id: &N::TransactionID) -> bool {
        if self.transactions.remove(transaction_id).is_none() {
            return false;
        }
        self.transaction_ids.retain(|_, id| id != transaction_id);
        true
    }

    fn pop(&mut self) -> Option<(N::TransactionID, Queued<N>)> {
        let (_, transaction_id) = self.transaction_ids.pop_first()?;
        self.transactions.remove(&transaction_id).map(|queued| (transaction_id, queued))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use snarkos_utilities::test_fixture::cached_fixture;
    use snarkvm::{
        ledger::{
            block::{
                BuiltinAction,
                BuiltinBody,
                Execution,
                Fee,
                FeeAuthorization,
                Input,
                Output,
                SignedBuiltin,
                SignedCall,
                SignedExecution,
                SignedExecutionBody,
                Transition,
            },
            committee::{Committee, test_helpers::sample_committee_and_keys_for_round},
            narwhal::Data,
            test_helpers::{self, sample_signed_execution_transaction, sample_signed_execution_transaction_of},
        },
        prelude::{Address, MainnetV0, PrivateKey, Signature, TestRng, Uniform},
        synthesizer::process::aleo_protocol_controls::{
            ACTION_FREEZE,
            FREEZE_DELAY,
            FreezeVote,
            ProofSwitchVote,
            ProofSystem,
        },
    };

    use std::sync::OnceLock;

    type CurrentNetwork = MainnetV0;

    /// Returns a sample execution transaction and a sample deployment transaction, both with a
    /// public fee. Every call returns the same two transactions, whatever `rng` is.
    ///
    /// The samples are one fixture: snarkVM proves both fees against its sample genesis block, which
    /// a process has to build first, at the cost of two more proofs.
    fn samples(rng: &mut TestRng) -> &'static (Transaction<CurrentNetwork>, Transaction<CurrentNetwork>) {
        static SAMPLES: OnceLock<(Transaction<CurrentNetwork>, Transaction<CurrentNetwork>)> = OnceLock::new();
        SAMPLES.get_or_init(|| {
            cached_fixture(
                "transactions-queue-samples",
                &[],
                |(execution, deployment): &(Transaction<CurrentNetwork>, Transaction<CurrentNetwork>)| {
                    let mut bytes = execution.to_bytes_le().unwrap();
                    deployment.write_le(&mut bytes).unwrap();
                    bytes
                },
                |mut bytes| Some((Transaction::read_le(&mut bytes).ok()?, Transaction::read_le(&mut bytes).ok()?)),
                || {
                    (
                        test_helpers::sample_execution_transaction_with_fee(false, rng, 0),
                        test_helpers::sample_deployment_transaction(2, 0, false, false, rng),
                    )
                },
            )
        })
    }

    /// Samples an execution transaction with an ID of its own.
    ///
    /// Only the commitment of the fee transition is sampled; the rest is the same for every call. The
    /// fee proof is not made for that commitment and does not verify, which the queue never checks.
    pub(crate) fn sample_execution_transaction(rng: &mut TestRng) -> Transaction<CurrentNetwork> {
        sample_execution_transaction_with_priority_fee(rng, None)
    }

    /// Samples an execution transaction with an ID of its own, as [`sample_execution_transaction`] does,
    /// with the given priority fee in microcredits instead of the sample's.
    pub(crate) fn sample_execution_transaction_with_priority_fee(
        rng: &mut TestRng,
        priority_fee: Option<u64>,
    ) -> Transaction<CurrentNetwork> {
        let Transaction::Execute(_, _, execution, Some(fee)) = &samples(rng).0 else {
            unreachable!("the sample is an execution with a fee")
        };

        let transition = fee.transition();
        let mut inputs = transition.inputs().to_vec();
        if let Some(priority_fee) = priority_fee {
            // The priority fee is the second input of a public fee.
            inputs[1] = Input::Public(Field::rand(rng), Some(Plaintext::from(Literal::U64(U64::new(priority_fee)))));
        }
        let transition = Transition::new(
            *transition.program_id(),
            *transition.function_name(),
            inputs,
            transition.outputs().to_vec(),
            *transition.tpk(),
            Field::rand(rng),
            *transition.scm(),
        )
        .unwrap();
        let fee = Fee::from_unchecked(transition, fee.global_state_root(), fee.authorization().clone());

        Transaction::from_execution(execution.as_ref().clone(), Some(fee)).unwrap()
    }

    /// Returns the sample deployment transaction, as snarkVM built it. Every call returns the same
    /// transaction, whatever `rng` is.
    pub(crate) fn sample_deployment_transaction(rng: &mut TestRng) -> Transaction<CurrentNetwork> {
        samples(rng).1.clone()
    }

    /// Returns two copies of the execution transaction, each with the same ID and other bytes. The first carries
    /// the proof of the execution as the proof of its fee. The second carries the proof of the fee as the proof
    /// of its execution, and its fee is intact.
    pub(crate) fn copies_with_other_proofs(
        transaction: &Transaction<CurrentNetwork>,
    ) -> (Transaction<CurrentNetwork>, Transaction<CurrentNetwork>) {
        let Transaction::Execute(_, _, execution, Some(fee)) = transaction else {
            unreachable!("the sample is an execution with a fee")
        };
        let execution_proof = execution.proof().cloned().expect("the sample's execution has a proof");
        let fee_proof = fee.authorization().proof().cloned().expect("the sample's fee has a proof");

        let other_fee = Fee::from_unchecked(
            fee.transition().clone(),
            fee.global_state_root(),
            FeeAuthorization::Proof(Box::new(execution_proof)),
        );
        let other_execution =
            Execution::from(execution.transitions().cloned(), execution.global_state_root(), Some(fee_proof))
                .expect("the sample's transitions form an execution");
        let copies = (
            Transaction::from_execution(execution.as_ref().clone(), Some(other_fee)),
            Transaction::from_execution(other_execution, Some(fee.clone())),
        );
        let copies = (copies.0.expect("the fee fits the execution"), copies.1.expect("the fee fits the execution"));

        for copy in [&copies.0, &copies.1] {
            assert_eq!(copy.id(), transaction.id());
            assert_ne!(checksum(copy), checksum(transaction));
        }
        assert_ne!(checksum(&copies.0), checksum(&copies.1));
        copies
    }

    /// Returns the checksum of the transaction's bytes.
    pub(crate) fn checksum<N: Network>(transaction: &Transaction<N>) -> N::TransmissionChecksum {
        Data::Object(transaction.clone()).to_checksum::<N>().expect("a transaction has a checksum")
    }

    impl<N: Network> TransactionsQueueInner<N> {
        /// Inserts the transaction with the checksum of its bytes.
        fn enqueue(
            &mut self,
            transaction_id: N::TransactionID,
            transaction: Transaction<N>,
            priority_fee: U64<N>,
            on_verified: OnVerified,
        ) -> Result<QueueInsertion<N::TransactionID, N::TransmissionChecksum>> {
            let checksum = checksum(&transaction);
            self.insert(transaction_id, transaction, checksum, priority_fee, on_verified)
        }
    }

    /// Returns the given execution or deployment transaction with a signature in place of the proof of its public
    /// fee, and the given fee payer. The signature is not made for that fee and does not verify, which the queue
    /// and the mock ledger never check.
    pub(crate) fn with_signature_fee(
        transaction: Transaction<CurrentNetwork>,
        payer: Address<CurrentNetwork>,
        rng: &mut TestRng,
    ) -> Transaction<CurrentNetwork> {
        let fee = transaction.fee_transition().expect("the sample has a fee");
        let transition = fee.transition();
        // The payer is the first argument of the future that a public fee outputs last.
        let mut outputs = transition.outputs().to_vec();
        let Some(Output::Future(future_id, Some(future))) = outputs.pop() else {
            unreachable!("a public fee outputs a future last")
        };
        let mut arguments = future.arguments().to_vec();
        arguments[0] = Argument::Plaintext(Plaintext::from(Literal::Address(payer)));
        let future = Future::new(*future.program_id(), *future.function_name(), arguments);
        outputs.push(Output::Future(future_id, Some(future)));
        let transition = Transition::new(
            *transition.program_id(),
            *transition.function_name(),
            transition.inputs().to_vec(),
            outputs,
            *transition.tpk(),
            Field::rand(rng),
            *transition.scm(),
        )
        .unwrap();
        let signature = PrivateKey::new(rng).unwrap().sign(&[Field::rand(rng)], rng).unwrap();
        let authorization = FeeAuthorization::new_signature(signature, Field::rand(rng));
        let fee = Fee::from_unchecked(transition, fee.global_state_root(), authorization);
        match transaction {
            Transaction::Deploy(_, _, owner, deployment, _) => {
                Transaction::from_deployment(owner, *deployment, fee).unwrap()
            }
            Transaction::Execute(_, _, execution, _) => Transaction::from_execution(*execution, Some(fee)).unwrap(),
            _ => unreachable!("the sample is a deployment or an execution"),
        }
    }

    /// Samples a signed execution of a transfer from the account of the given key, which expires at the given height.
    pub(crate) fn sample_signed_execution_from(
        key: &PrivateKey<CurrentNetwork>,
        expires_at: u32,
        state_root: <CurrentNetwork as Network>::StateRoot,
        rng: &mut TestRng,
    ) -> Transaction<CurrentNetwork> {
        let body = SignedExecutionBody::new(
            Field::<CurrentNetwork>::rand(rng).into(),
            state_root,
            expires_at,
            0,
            rng.random(),
            Address::try_from(key).unwrap(),
            test_helpers::sample_transfer_public_call(Uniform::rand(rng), 1),
        )
        .unwrap();
        Transaction::from_signed_execution(SignedExecution::sign_legacy(body, key, rng).unwrap()).unwrap()
    }

    /// Samples one call of each staking function, with inputs that the body of the function accepts from
    /// a random signer.
    pub(crate) fn sample_staking_calls(rng: &mut TestRng) -> [SignedCall<CurrentNetwork>; 5] {
        [
            test_helpers::sample_bond_validator_call(Uniform::rand(rng), 1_000_000, 5),
            test_helpers::sample_bond_public_call(Uniform::rand(rng), Uniform::rand(rng), 1_000_000),
            test_helpers::sample_unbond_public_call(Uniform::rand(rng), 1),
            test_helpers::sample_claim_unbond_public_call(Uniform::rand(rng)),
            test_helpers::sample_set_validator_state_call(false),
        ]
    }

    /// Returns a committee of four members with equal stakes, and their private keys. Every call returns the
    /// same committee.
    pub(crate) fn sample_vote_committee() -> &'static (Committee<CurrentNetwork>, Vec<PrivateKey<CurrentNetwork>>) {
        static COMMITTEE: OnceLock<(Committee<CurrentNetwork>, Vec<PrivateKey<CurrentNetwork>>)> = OnceLock::new();
        COMMITTEE.get_or_init(|| sample_committee_and_keys_for_round(1, 4, &mut TestRng::fixed(1)))
    }

    /// Returns the vote entry of the given key: its address and its signature over the vote message.
    pub(crate) fn sign_vote(
        key: &PrivateKey<CurrentNetwork>,
        message: impl Into<ProtocolVoteMessage>,
        rng: &mut TestRng,
    ) -> (Address<CurrentNetwork>, Signature<CurrentNetwork>) {
        let signature = key.sign(&message.into().to_fields::<CurrentNetwork>().unwrap(), rng).unwrap();
        (Address::try_from(key).unwrap(), signature)
    }

    /// Samples a built-in `protocol_vote` transaction that carries the given vote message, signed by every
    /// member of [`sample_vote_committee`], with the given priority fee.
    pub(crate) fn sample_vote_transaction(
        rng: &mut TestRng,
        message: impl Into<ProtocolVoteMessage>,
        priority_fee: u64,
    ) -> Transaction<CurrentNetwork> {
        let message = message.into();
        let entries = sample_vote_committee().1.iter().map(|key| sign_vote(key, message, rng)).collect();
        sample_vote_transaction_with_entries(rng, message, entries, priority_fee)
    }

    /// Samples a built-in `protocol_vote` transaction that carries the given vote message and entries, with
    /// the given priority fee. One random key signs the transaction.
    pub(crate) fn sample_vote_transaction_with_entries(
        rng: &mut TestRng,
        message: impl Into<ProtocolVoteMessage>,
        entries: Vec<(Address<CurrentNetwork>, Signature<CurrentNetwork>)>,
        priority_fee: u64,
    ) -> Transaction<CurrentNetwork> {
        let key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        sample_vote_transaction_of(rng, &key, message, entries, priority_fee)
    }

    /// Samples a built-in `protocol_vote` transaction that carries the given vote message and entries, with
    /// the given priority fee. The given key signs the transaction.
    pub(crate) fn sample_vote_transaction_of(
        rng: &mut TestRng,
        key: &PrivateKey<CurrentNetwork>,
        message: impl Into<ProtocolVoteMessage>,
        entries: Vec<(Address<CurrentNetwork>, Signature<CurrentNetwork>)>,
        priority_fee: u64,
    ) -> Transaction<CurrentNetwork> {
        let signer = Address::try_from(key).unwrap();
        let vote = ProtocolVote::new(message, entries).unwrap();
        let body = BuiltinBody::new(
            Field::<CurrentNetwork>::rand(rng).into(),
            Field::<CurrentNetwork>::rand(rng).into(),
            rng.random_range(1_000..u32::MAX),
            priority_fee,
            rng.random(),
            signer,
            BuiltinAction::ProtocolVote(Box::new(vote)),
        )
        .unwrap();
        Transaction::from_builtin(SignedBuiltin::sign_legacy(body, key, rng).unwrap()).unwrap()
    }

    /// Returns a vote message to disable proofs, on nonce 0. The messages of two indices differ in their expiry
    /// height only.
    pub(crate) fn sample_vote_message(index: u32) -> ProofSwitchVote {
        ProofSwitchVote {
            network_id: CurrentNetwork::ID,
            system: ProofSystem::Varuna,
            action: ProofSwitchVote::ACTION_DISABLE,
            nonce: 0,
            expires: 1_000_000 + index,
        }
    }

    /// Returns a vote message to freeze deployments, on nonce 0. It agrees with the message that
    /// [`sample_vote_message`] returns for index 0 on every member that both messages have.
    pub(crate) fn sample_freeze_vote_message() -> FreezeVote {
        FreezeVote {
            network_id: CurrentNetwork::ID,
            action: ACTION_FREEZE,
            duration: FREEZE_DELAY + 1,
            nonce: 0,
            expires: 1_000_000,
        }
    }

    fn noop() -> OnVerified {
        Box::new(|| {})
    }

    #[test]
    fn insert_and_pop_low_priority_transactions() {
        let mut rng = TestRng::default();

        /* Executions */

        // Test low-priority execution transaction.
        let execution_transaction = sample_execution_transaction(&mut rng);
        let execution_id = execution_transaction.id();
        let zero_fee = U64::new(0);

        let mut transactions_queue = TransactionsQueue::<CurrentNetwork>::default();
        assert!(!transactions_queue.contains(&execution_id));
        transactions_queue
            .insert(execution_id, execution_transaction.clone(), checksum(&execution_transaction), zero_fee, noop())
            .unwrap();

        // Check execution was put into the right queue.
        assert!(transactions_queue.contains(&execution_id));
        assert!(transactions_queue.executions.contains(&execution_id));
        assert!(!transactions_queue.deployments.contains(&execution_id));

        // Pop the execution transaction.
        let (popped_execution_id, popped_execution_transaction) =
            transactions_queue.executions.pop_transaction().unwrap();
        assert_eq!(popped_execution_id, execution_id);
        assert_eq!(popped_execution_transaction, execution_transaction);
        assert!(!transactions_queue.contains(&execution_id));

        /* Deployments */

        // Test low-priority deployment transaction.
        let deployment_transaction = sample_deployment_transaction(&mut rng);
        let deployment_id = deployment_transaction.id();

        assert!(!transactions_queue.contains(&deployment_id));
        transactions_queue
            .insert(deployment_id, deployment_transaction.clone(), checksum(&deployment_transaction), zero_fee, noop())
            .unwrap();

        // Check deployment was put into the right queue.
        assert!(transactions_queue.contains(&deployment_id));
        assert!(transactions_queue.deployments.contains(&deployment_id));
        assert!(!transactions_queue.executions.contains(&deployment_id));

        // Pop the deployment transaction.
        let (popped_deployment_id, popped_deployment_transaction) =
            transactions_queue.deployments.pop_transaction().unwrap();
        assert_eq!(popped_deployment_id, deployment_id);
        assert_eq!(popped_deployment_transaction, deployment_transaction);
        assert!(!transactions_queue.contains(&deployment_id));
    }

    #[test]
    fn insert_and_pop_high_priority_transactions() {
        let mut rng = TestRng::default();

        /* Executions */

        // Test high-priority execution transaction.
        let execution_transaction = sample_execution_transaction(&mut rng);
        let execution_id = execution_transaction.id();
        let high_fee = U64::new(100);

        let mut transactions_queue = TransactionsQueue::<CurrentNetwork>::default();
        assert!(!transactions_queue.contains(&execution_id));
        transactions_queue
            .insert(execution_id, execution_transaction.clone(), checksum(&execution_transaction), high_fee, noop())
            .unwrap();

        // Check execution was put into the priority queue.
        assert!(transactions_queue.contains(&execution_id));
        assert!(transactions_queue.executions.contains(&execution_id));
        assert!(transactions_queue.executions.priority_queue.transactions.contains_key(&execution_id));

        // Pop the execution transaction.
        let (popped_execution_id, popped_execution_transaction) =
            transactions_queue.executions.pop_transaction().unwrap();
        assert_eq!(popped_execution_id, execution_id);
        assert_eq!(popped_execution_transaction, execution_transaction);
        assert!(!transactions_queue.contains(&execution_id));

        /* Deployments */

        // Test high-priority deployment transaction.
        let deployment_transaction = sample_deployment_transaction(&mut rng);
        let deployment_id = deployment_transaction.id();

        assert!(!transactions_queue.contains(&deployment_id));
        transactions_queue
            .insert(deployment_id, deployment_transaction.clone(), checksum(&deployment_transaction), high_fee, noop())
            .unwrap();

        // Check deployment was put into the priority queue.
        assert!(transactions_queue.contains(&deployment_id));
        assert!(transactions_queue.deployments.contains(&deployment_id));
        assert!(transactions_queue.deployments.priority_queue.transactions.contains_key(&deployment_id));

        // Pop the deployment transaction.
        let (popped_deployment_id, popped_deployment_transaction) =
            transactions_queue.deployments.pop_transaction().unwrap();
        assert_eq!(popped_deployment_id, deployment_id);
        assert_eq!(popped_deployment_transaction, deployment_transaction);
        assert!(!transactions_queue.contains(&deployment_id));
    }

    #[test]
    fn insert_and_pop_ordering_with_eviction() {
        let mut rng = TestRng::default();

        let executions: Vec<_> = (0..10)
            .map(|_| {
                let execution_transaction = sample_execution_transaction(&mut rng);
                (execution_transaction.id(), execution_transaction)
            })
            .collect();

        let mut executions_queue = TransactionsQueueInner::new(4);
        executions_queue.enqueue(executions[0].0, executions[0].1.clone(), U64::new(300), noop()).unwrap();
        executions_queue.enqueue(executions[1].0, executions[1].1.clone(), U64::new(0), noop()).unwrap();
        executions_queue.enqueue(executions[2].0, executions[2].1.clone(), U64::new(100), noop()).unwrap();
        executions_queue.enqueue(executions[3].0, executions[3].1.clone(), U64::new(200), noop()).unwrap();
        assert_eq!(executions_queue.len(), 4);

        // Insert a high-priority transaction and evict the remaining low-priority transactions.
        executions_queue.enqueue(executions[4].0, executions[4].1.clone(), U64::new(50), noop()).unwrap();
        assert_eq!(executions_queue.fifo_queue.len(), 0);
        assert_eq!(executions_queue.priority_queue.len(), 4);
        assert!(executions_queue.priority_queue.transactions.contains_key(&executions[4].0));
        assert!(!executions_queue.priority_queue.transactions.contains_key(&executions[1].0));

        // Insert a high-priority transaction and evict the lowest high-priority transaction.
        executions_queue.enqueue(executions[5].0, executions[5].1.clone(), U64::new(150), noop()).unwrap();
        assert_eq!(executions_queue.fifo_queue.len(), 0);
        assert_eq!(executions_queue.priority_queue.len(), 4);
        assert!(!executions_queue.priority_queue.transactions.contains_key(&executions[4].0));
        assert!(executions_queue.priority_queue.transactions.contains_key(&executions[5].0));

        // Try to insert a low-priority transaction and expect an error.
        assert!(executions_queue.enqueue(executions[6].0, executions[6].1.clone(), U64::new(0), noop()).is_err());

        // Pop the transactions in the correct order.
        assert_eq!(executions_queue.pop_transaction().unwrap(), executions[0]);
        assert_eq!(executions_queue.pop_transaction().unwrap(), executions[3]);
        assert_eq!(executions_queue.pop_transaction().unwrap(), executions[5]);
        assert_eq!(executions_queue.pop_transaction().unwrap(), executions[2]);

        // Check the queue is empty.
        assert_eq!(executions_queue.len(), 0);
        assert_eq!(executions_queue.fifo_queue.len(), 0);
        assert_eq!(executions_queue.priority_queue.len(), 0);
        assert!(executions_queue.pop_transaction().is_none());

        // Insert a low-priority transaction and expect it to be inserted into the queue.
        executions_queue.enqueue(executions[6].0, executions[6].1.clone(), U64::new(0), noop()).unwrap();
        assert_eq!(executions_queue.len(), 1);
        assert_eq!(executions_queue.fifo_queue.len(), 1);
        assert_eq!(executions_queue.priority_queue.len(), 0);
    }

    #[test]
    fn insert_reports_queue_insertion() {
        let mut rng = TestRng::default();

        let executions: Vec<_> = (0..5)
            .map(|_| {
                let execution_transaction = sample_execution_transaction(&mut rng);
                (execution_transaction.id(), execution_transaction)
            })
            .collect();
        let evicted = |i: usize| QueueInsertion::InsertedWithEviction(executions[i].0, checksum(&executions[i].1));

        let mut executions_queue = TransactionsQueueInner::new(2);
        let mut insert = |i: usize, fee: u64| {
            executions_queue.enqueue(executions[i].0, executions[i].1.clone(), U64::new(fee), noop())
        };

        assert_eq!(insert(0, 0).unwrap(), QueueInsertion::Inserted);
        assert_eq!(insert(0, 0).unwrap(), QueueInsertion::Duplicate);
        assert_eq!(insert(1, 100).unwrap(), QueueInsertion::Inserted);
        // A full queue rejects a zero-fee transaction.
        assert!(insert(2, 0).is_err());
        // A priority transaction evicts the zero-fee transaction.
        assert_eq!(insert(3, 200).unwrap(), evicted(0));
        // A full priority queue evicts its lowest fee for a fee at least as high.
        assert_eq!(insert(4, 100).unwrap(), evicted(1));
        // A full priority queue rejects a lower fee.
        assert!(insert(2, 50).is_err());
    }

    #[test]
    fn insert_tells_a_duplicate_from_a_copy_with_other_bytes() {
        let mut rng = TestRng::default();
        let transaction = sample_execution_transaction(&mut rng);
        let id = transaction.id();
        let (other_fee_proof, other_execution_proof) = copies_with_other_proofs(&transaction);

        // The zero-fee queue holds the transaction for no fee, and the priority queue for a fee.
        for fee in [0, 100].map(U64::new) {
            let mut executions_queue = TransactionsQueueInner::new(2);
            let mut insert = |transaction: &Transaction<CurrentNetwork>| {
                executions_queue.insert(id, transaction.clone(), checksum(transaction), fee, noop())
            };

            // The same checksum is a duplicate. Another checksum under the ID is not.
            assert_eq!(insert(&transaction).unwrap(), QueueInsertion::Inserted);
            assert_eq!(insert(&transaction).unwrap(), QueueInsertion::Duplicate);
            assert_eq!(insert(&other_fee_proof).unwrap(), QueueInsertion::IdTaken);
            assert_eq!(insert(&other_execution_proof).unwrap(), QueueInsertion::IdTaken);

            // The queue still holds the first transaction alone, with its checksum.
            let (queued_id, queued) = executions_queue.pop().unwrap();
            assert_eq!((queued_id, queued.checksum), (id, checksum(&transaction)));
            assert_eq!(queued.transaction, transaction);
            assert!(executions_queue.pop().is_none());
        }
    }

    #[test]
    fn duplicate_low_priority_insert_keeps_recency() {
        let mut rng = TestRng::default();

        let executions: Vec<_> = (0..2)
            .map(|_| {
                let execution_transaction = sample_execution_transaction(&mut rng);
                (execution_transaction.id(), execution_transaction)
            })
            .collect();

        let mut executions_queue = TransactionsQueueInner::new(4);
        executions_queue.enqueue(executions[0].0, executions[0].1.clone(), U64::new(0), noop()).unwrap();
        executions_queue.enqueue(executions[1].0, executions[1].1.clone(), U64::new(0), noop()).unwrap();

        // Re-inserting the oldest transaction must not refresh its position.
        executions_queue.enqueue(executions[0].0, executions[0].1.clone(), U64::new(0), noop()).unwrap();
        assert_eq!(executions_queue.len(), 2);

        assert_eq!(executions_queue.pop_transaction().unwrap(), executions[0]);
        assert_eq!(executions_queue.pop_transaction().unwrap(), executions[1]);
    }

    #[test]
    fn zero_fee_insert_when_full_is_rejected() {
        let mut rng = TestRng::default();

        let executions: Vec<_> = (0..5)
            .map(|_| {
                let execution_transaction = sample_execution_transaction(&mut rng);
                (execution_transaction.id(), execution_transaction)
            })
            .collect();

        // Fill the queue: 2 priority and 2 zero-fee transactions.
        let mut executions_queue = TransactionsQueueInner::new(4);
        executions_queue.enqueue(executions[0].0, executions[0].1.clone(), U64::new(100), noop()).unwrap();
        executions_queue.enqueue(executions[1].0, executions[1].1.clone(), U64::new(200), noop()).unwrap();
        executions_queue.enqueue(executions[2].0, executions[2].1.clone(), U64::new(0), noop()).unwrap();
        executions_queue.enqueue(executions[3].0, executions[3].1.clone(), U64::new(0), noop()).unwrap();
        assert_eq!(executions_queue.len(), 4);

        // A new zero-fee transaction is rejected and nothing is evicted.
        assert!(executions_queue.enqueue(executions[4].0, executions[4].1.clone(), U64::new(0), noop()).is_err());
        assert_eq!(executions_queue.len(), 4);
        assert_eq!(executions_queue.fifo_queue.len(), 2);
        assert!(executions_queue.contains(&executions[2].0));
        assert!(executions_queue.contains(&executions[3].0));
        assert!(!executions_queue.contains(&executions[4].0));

        // Pop the transactions in the correct order.
        assert_eq!(executions_queue.pop_transaction().unwrap(), executions[1]);
        assert_eq!(executions_queue.pop_transaction().unwrap(), executions[0]);
        assert_eq!(executions_queue.pop_transaction().unwrap(), executions[2]);
        assert_eq!(executions_queue.pop_transaction().unwrap(), executions[3]);
        assert!(executions_queue.pop_transaction().is_none());
    }

    #[test]
    fn would_admit_mirrors_insert() {
        let mut rng = TestRng::default();

        let executions: Vec<_> = (0..7)
            .map(|_| {
                let execution_transaction = sample_execution_transaction(&mut rng);
                (execution_transaction.id(), execution_transaction)
            })
            .collect();
        // Checks that `would_admit` predicts the outcome of `insert`.
        let check = |queue: &mut TransactionsQueueInner<CurrentNetwork>, i: usize, fee: u64| {
            let expected = queue.would_admit(U64::new(fee));
            let len = queue.len();
            let admitted = queue.enqueue(executions[i].0, executions[i].1.clone(), U64::new(fee), noop()).is_ok();
            assert_eq!(expected, admitted, "fee {fee} at length {len}");
        };

        // Not full: any fee is admitted.
        let mut queue = TransactionsQueueInner::new(3);
        check(&mut queue, 0, 0);
        check(&mut queue, 1, 100);
        check(&mut queue, 2, 0);
        // Full, with zero-fee transactions: a zero fee is rejected, a priority fee evicts.
        check(&mut queue, 3, 0);
        check(&mut queue, 3, 50);
        check(&mut queue, 4, 200);
        // Full of priority transactions (50, 100, 200): a fee below the lowest is rejected, an equal one evicts.
        assert_eq!(queue.priority_queue.len(), 3);
        check(&mut queue, 5, 0);
        check(&mut queue, 5, 49);
        check(&mut queue, 5, 50);
        check(&mut queue, 6, 300);
        assert_eq!(queue.len(), 3);

        // The outer queue routes by kind: a full queue of executions and signed executions does not reject a
        // deployment.
        let transactions_queue = TransactionsQueue::<CurrentNetwork> { executions: queue, ..Default::default() };
        assert!(!transactions_queue.would_admit(false, U64::new(0)));
        assert!(!transactions_queue.would_admit(false, U64::new(99)));
        assert!(transactions_queue.would_admit(false, U64::new(100)));
        assert!(transactions_queue.would_admit(true, U64::new(0)));
    }

    #[test]
    fn duplicate_insert_when_full_is_noop() {
        let mut rng = TestRng::default();

        let executions: Vec<_> = (0..4)
            .map(|_| {
                let execution_transaction = sample_execution_transaction(&mut rng);
                (execution_transaction.id(), execution_transaction)
            })
            .collect();

        // A full queue with both priority and zero-fee transactions.
        let mut executions_queue = TransactionsQueueInner::new(4);
        executions_queue.enqueue(executions[0].0, executions[0].1.clone(), U64::new(100), noop()).unwrap();
        executions_queue.enqueue(executions[1].0, executions[1].1.clone(), U64::new(200), noop()).unwrap();
        executions_queue.enqueue(executions[2].0, executions[2].1.clone(), U64::new(0), noop()).unwrap();
        executions_queue.enqueue(executions[3].0, executions[3].1.clone(), U64::new(0), noop()).unwrap();

        // Re-inserting any of them must not evict anything.
        for (fee, execution) in [(100, &executions[0]), (200, &executions[1]), (0, &executions[2]), (0, &executions[3])]
        {
            executions_queue.enqueue(execution.0, execution.1.clone(), U64::new(fee), noop()).unwrap();
            assert_eq!(executions_queue.len(), 4);
            assert_eq!(executions_queue.fifo_queue.len(), 2);
            assert!(executions.iter().all(|(id, _)| executions_queue.contains(id)));
        }

        // A full priority queue: re-inserting a duplicate must not evict the lowest-fee transaction.
        let mut executions_queue = TransactionsQueueInner::new(4);
        for (i, fee) in [100, 200, 300, 400].into_iter().enumerate() {
            executions_queue.enqueue(executions[i].0, executions[i].1.clone(), U64::new(fee), noop()).unwrap();
        }
        executions_queue.enqueue(executions[1].0, executions[1].1.clone(), U64::new(200), noop()).unwrap();
        assert_eq!(executions_queue.len(), 4);
        assert!(executions.iter().all(|(id, _)| executions_queue.contains(id)));
    }

    type TransactionID = <CurrentNetwork as Network>::TransactionID;

    /// Inserts the transaction with the given priority fee, and returns its ID and the result.
    fn insert_with_fee(
        queue: &mut TransactionsQueue<CurrentNetwork>,
        transaction: Transaction<CurrentNetwork>,
        priority_fee: u64,
    ) -> (TransactionID, Result<QueueInsertion<TransactionID, <CurrentNetwork as Network>::TransmissionChecksum>>) {
        let id = transaction.id();
        let checksum = checksum(&transaction);
        (id, queue.insert(id, transaction, checksum, U64::new(priority_fee), noop()))
    }

    #[test]
    fn remove_takes_a_transaction_out_of_either_queue() {
        let mut rng = TestRng::default();
        let mut queue = TransactionsQueueInner::new(4);
        let transactions: Vec<_> = (0..3).map(|_| sample_execution_transaction(&mut rng)).collect();
        for (transaction, fee) in transactions.iter().zip([0, 5, 5]) {
            queue.enqueue(transaction.id(), transaction.clone(), U64::new(fee), noop()).unwrap();
        }

        for transaction in &transactions[..2] {
            assert!(queue.remove(&transaction.id()));
            assert!(!queue.remove(&transaction.id()));
            assert!(!queue.contains(&transaction.id()));
        }
        assert_eq!(queue.len(), 1);
        assert_eq!(queue.pop_transaction().unwrap().1, transactions[2]);
        assert!(queue.pop_transaction().is_none());
    }

    /// One interval takes at most the given number of deployments, and fills the capacity that remains
    /// from the queue the executions and the signed executions share.
    #[test]
    fn pop_interval_keeps_the_deployment_budget_and_the_capacity() {
        let mut rng = TestRng::default();
        let mut queue = TransactionsQueue::<CurrentNetwork>::default();
        for priority_fee in 1..=4 {
            let (_, result) = insert_with_fee(&mut queue, sample_signed_execution_transaction(&mut rng), priority_fee);
            assert_eq!(result.unwrap(), QueueInsertion::Inserted);
            let (_, result) = insert_with_fee(&mut queue, sample_execution_transaction(&mut rng), priority_fee);
            assert_eq!(result.unwrap(), QueueInsertion::Inserted);
        }
        let (_, result) = insert_with_fee(&mut queue, sample_deployment_transaction(&mut rng), 0);
        assert_eq!(result.unwrap(), QueueInsertion::Inserted);
        assert_eq!((queue.deployments.len(), queue.executions.len()), (1, 8));
        let kinds = |popped: &[Queued<CurrentNetwork>]| {
            let count = |is_kind: fn(&Transaction<CurrentNetwork>) -> bool| {
                popped.iter().filter(|queued| is_kind(&queued.transaction)).count()
            };
            (count(Transaction::is_deploy), count(Transaction::is_execute), count(Transaction::is_signed_execution))
        };

        // No capacity, no transactions.
        assert!(queue.pop_interval(0, 1).is_empty());
        // A zero budget sends no deployment. The two highest fees are a signed execution's and an execution's.
        assert_eq!(kinds(&queue.pop_interval(2, 0)), (0, 1, 1));
        // The budget bounds the deployments; the shared queue takes the rest, with no bound per kind.
        assert_eq!(kinds(&queue.pop_interval(5, 1)), (1, 2, 2));
        assert_eq!(kinds(&queue.pop_interval(usize::MAX, usize::MAX)), (0, 1, 1));
        assert_eq!((queue.deployments.len(), queue.executions.len()), (0, 0));
    }

    /// A staking signed execution is queued as a signed transfer is: whatever function it calls, it
    /// shares the queue of the executions.
    #[test]
    fn staking_signed_executions_are_queued_with_the_executions() {
        let mut rng = TestRng::default();
        let mut queue = TransactionsQueue::<CurrentNetwork>::default();
        let mut functions = vec![];
        for (index, call) in sample_staking_calls(&mut rng).into_iter().enumerate() {
            functions.push(call.function_name.to_string());
            let genesis = Field::<CurrentNetwork>::rand(&mut rng).into();
            let state_root = Field::<CurrentNetwork>::rand(&mut rng).into();
            let transaction = sample_signed_execution_transaction_of(genesis, state_root, call, &mut rng);
            assert!(transaction.is_signed_execution());
            assert_eq!(insert_with_fee(&mut queue, transaction, 7).1.unwrap(), QueueInsertion::Inserted);
            assert_eq!((queue.deployments.len(), queue.executions.len()), (0, index + 1));
        }
        assert_eq!(functions, [
            "bond_validator",
            "bond_public",
            "unbond_public",
            "claim_unbond_public",
            "set_validator_state"
        ]);
        let popped = queue.pop_interval(usize::MAX, 0);
        assert!(popped.len() == 5 && popped.iter().all(|queued| queued.transaction.is_signed_execution()));
    }

    /// A signed execution is queued with the executions, and leaves the queue in the order of the
    /// priority fees, whichever kind pays more.
    #[test]
    fn signed_executions_and_executions_pop_in_priority_fee_order() {
        let mut rng = TestRng::default();
        let signed_execution = sample_signed_execution_transaction(&mut rng);
        let execution = sample_execution_transaction(&mut rng);
        let deployment = sample_deployment_transaction(&mut rng);
        assert!(signed_execution.is_signed_execution() && execution.is_execute() && deployment.is_deploy());

        let mut queue = TransactionsQueue::<CurrentNetwork>::default();
        assert!(queue.would_admit(false, U64::new(7)));
        assert_eq!(insert_with_fee(&mut queue, signed_execution.clone(), 7).1.unwrap(), QueueInsertion::Inserted);
        assert_eq!(insert_with_fee(&mut queue, signed_execution.clone(), 7).1.unwrap(), QueueInsertion::Duplicate);
        assert!(queue.contains(&signed_execution.id()));
        assert_eq!((queue.deployments.len(), queue.executions.len()), (0, 1));
        assert_eq!(queue.transactions().map(|(id, _)| id).collect::<Vec<_>>(), vec![signed_execution.id()]);
        assert!(queue.deployments.pop().is_none());
        assert_eq!(queue.executions.pop_transaction().unwrap(), (signed_execution.id(), signed_execution.clone()));
        assert!(!queue.contains(&signed_execution.id()));

        // Each kind pays more in turn, and is inserted first in turn.
        for (signed_execution_fee, execution_fee) in [(5, 3), (3, 5), (0, 3), (3, 0)] {
            for signed_execution_first in [true, false] {
                let mut queue = TransactionsQueue::<CurrentNetwork>::default();
                match signed_execution_first {
                    true => {
                        insert_with_fee(&mut queue, signed_execution.clone(), signed_execution_fee).1.unwrap();
                        insert_with_fee(&mut queue, execution.clone(), execution_fee).1.unwrap();
                    }
                    false => {
                        insert_with_fee(&mut queue, execution.clone(), execution_fee).1.unwrap();
                        insert_with_fee(&mut queue, signed_execution.clone(), signed_execution_fee).1.unwrap();
                    }
                }
                let popped: Vec<_> =
                    queue.pop_interval(usize::MAX, 0).into_iter().map(|queued| queued.transaction.id()).collect();
                let expected = match signed_execution_fee > execution_fee {
                    true => vec![signed_execution.id(), execution.id()],
                    false => vec![execution.id(), signed_execution.id()],
                };
                assert_eq!(
                    popped, expected,
                    "signed execution fee {signed_execution_fee}, execution fee {execution_fee}"
                );
            }
        }

        // With equal fees, the first inserted leaves first, whichever kind it is.
        for fee in [0, 3] {
            let mut queue = TransactionsQueue::<CurrentNetwork>::default();
            insert_with_fee(&mut queue, execution.clone(), fee).1.unwrap();
            insert_with_fee(&mut queue, signed_execution.clone(), fee).1.unwrap();
            let popped: Vec<_> =
                queue.pop_interval(usize::MAX, 0).into_iter().map(|queued| queued.transaction.id()).collect();
            assert_eq!(popped, vec![execution.id(), signed_execution.id()]);
        }
    }

    /// A vote is held outside the queues, one per vote message. A second vote with a held message is given back.
    /// A deployment freeze vote and a proof switch vote do not share a message, whatever their members.
    /// `take_votes` and `split_votes` give the votes that still pass, in the order of arrival, and the IDs of the
    /// others. A vote last tallied on the latest block passes without a tally.
    #[test]
    fn votes_are_held_once_per_message_and_taken_if_they_still_pass() {
        let mut rng = TestRng::default();
        let mut queue = TransactionsQueue::<CurrentNetwork>::default();
        let [old_tip, tip]: [<CurrentNetwork as Network>::BlockHash; 2] =
            [1, 2].map(|i| Field::<CurrentNetwork>::from_u32(i).into());
        let held = |transaction: &Transaction<CurrentNetwork>, tallied_on| HeldVote {
            transaction_id: transaction.id(),
            queued: Queued::new(transaction.clone(), checksum(transaction), noop()),
            tallied_on,
        };
        let messages: [ProtocolVoteMessage; 3] =
            [sample_vote_message(0).into(), sample_vote_message(1).into(), sample_freeze_vote_message().into()];
        let [first_message, second_message, third_message] = messages;
        let first = sample_vote_transaction(&mut rng, first_message, 0);
        let replay = sample_vote_transaction(&mut rng, first_message, 0);
        let second = sample_vote_transaction(&mut rng, second_message, 0);
        let third = sample_vote_transaction(&mut rng, third_message, 0);

        // The held vote keeps the message: another vote with it is given back.
        assert_eq!(queue.try_insert_vote(first_message, held(&first, old_tip)).ok(), Some(QueueInsertion::Inserted));
        assert!(queue.holds_vote(&first_message) && !queue.holds_vote(&second_message));
        let given_back = queue.try_insert_vote(first_message, held(&replay, old_tip)).err().unwrap();
        assert_eq!(given_back.transaction.id(), replay.id());
        // A transaction in the memory pool already is a duplicate, and holds no message.
        assert_eq!(queue.try_insert_vote(second_message, held(&first, old_tip)).ok(), Some(QueueInsertion::Duplicate));
        // A transaction with the ID of one in the memory pool and other bytes is not a duplicate.
        let mut other_bytes = held(&first, old_tip);
        other_bytes.queued.checksum = other_bytes.queued.checksum.wrapping_add(1);
        assert_eq!(queue.try_insert_vote(second_message, other_bytes).ok(), Some(QueueInsertion::IdTaken));
        assert!(!queue.holds_vote(&second_message));
        assert_eq!(queue.try_insert_vote(second_message, held(&second, old_tip)).ok(), Some(QueueInsertion::Inserted));
        assert_eq!(queue.try_insert_vote(third_message, held(&third, tip)).ok(), Some(QueueInsertion::Inserted));
        assert!(messages.iter().all(|message| queue.holds_vote(message)));
        assert!(queue.contains(&first.id()) && queue.contains(&second.id()) && !queue.contains(&replay.id()));
        assert_eq!(queue.num_votes(), 3);
        assert_eq!((queue.deployments.len(), queue.executions.len()), (0, 0));
        let ids = queue.transactions().map(|(id, _)| id).collect::<Vec<_>>();
        assert_eq!(ids, vec![first.id(), second.id(), third.id()]);
        // The queues do not give the votes.
        assert!(queue.pop_interval(usize::MAX, usize::MAX).is_empty());

        // Only the second vote still passes its tally. The third was tallied on the latest block, so it passes
        // without a tally.
        let (passing, dropped) = TransactionsQueue::split_votes(queue.take_votes(), tip, |vote| {
            assert_ne!(vote.vote, third_message);
            vote.vote == second_message
        });
        let passing = passing.iter().map(|queued| queued.transaction.id()).collect::<Vec<_>>();
        assert_eq!(passing, vec![second.id(), third.id()]);
        assert_eq!(dropped, vec![(first.id(), checksum(&first))]);
        assert_eq!(queue.num_votes(), 0);
        assert!(!queue.contains(&first.id()) && !queue.contains(&second.id()));
        // The message is free again.
        assert!(queue.try_insert_vote(first_message, held(&replay, old_tip)).is_ok());
        let (passing, dropped) = TransactionsQueue::split_votes(queue.take_votes(), tip, |_| true);
        assert_eq!((passing.len(), dropped.len()), (1, 0));
    }

    /// `first_votes_on` gives one vote per vote message on one latest block, over all its calls with that block,
    /// and the other votes apart. A freeze vote and a proof switch vote that agree on every member that both
    /// messages have are two messages. A vote tallied on that block, whose message was given, is not held. A
    /// call with another block forgets the messages.
    #[test]
    fn one_vote_per_message_is_given_on_one_block() {
        let mut rng = TestRng::default();
        let mut queue = TransactionsQueue::<CurrentNetwork>::default();
        let [tip, next_tip]: [<CurrentNetwork as Network>::BlockHash; 2] =
            [1, 2].map(|i| Field::<CurrentNetwork>::from_u32(i).into());
        let queued =
            |transaction: &Transaction<CurrentNetwork>| Queued::new(transaction.clone(), checksum(transaction), noop());
        let ids = |(first, others): (Vec<Queued<CurrentNetwork>>, Vec<Queued<CurrentNetwork>>)| {
            [first, others].map(|votes| votes.iter().map(|queued| queued.transaction.id()).collect::<Vec<_>>())
        };
        let [message, other_message]: [ProtocolVoteMessage; 2] =
            [sample_freeze_vote_message().into(), sample_vote_message(0).into()];
        let [first, second, third, fourth] = std::array::from_fn(|_| sample_vote_transaction(&mut rng, message, 0));
        let other = sample_vote_transaction(&mut rng, other_message, 0);

        assert!(!queue.sent_vote_on(&message, tip));
        let split = queue.first_votes_on(tip, vec![queued(&first), queued(&second), queued(&other)]);
        assert_eq!(ids(split), [vec![first.id(), other.id()], vec![second.id()]]);
        assert!(queue.sent_vote_on(&message, tip) && queue.sent_vote_on(&other_message, tip));
        assert!(!queue.sent_vote_on(&message, next_tip));
        assert_eq!(ids(queue.first_votes_on(tip, vec![queued(&third)])), [vec![], vec![third.id()]]);

        // A vote tallied on the block is given back. A vote tallied on another block is held.
        let held = |transaction: &Transaction<CurrentNetwork>, tallied_on| HeldVote {
            transaction_id: transaction.id(),
            queued: queued(transaction),
            tallied_on,
        };
        let given_back = queue.try_insert_vote(message, held(&third, tip)).err().unwrap();
        assert_eq!(given_back.transaction.id(), third.id());
        assert_eq!(queue.try_insert_vote(message, held(&third, next_tip)).ok(), Some(QueueInsertion::Inserted));

        // A call with another block forgets the messages, even if it gives no vote.
        assert!(ids(queue.first_votes_on(next_tip, Vec::new())).iter().all(Vec::is_empty));
        assert!(!queue.sent_vote_on(&message, tip) && !queue.sent_vote_on(&message, next_tip));
        assert_eq!(ids(queue.first_votes_on(tip, vec![queued(&fourth)])), [vec![fourth.id()], vec![]]);
    }

    /// `remove_where` removes the selected transactions from both the priority and the zero-fee queue, and
    /// the transactions that stay leave in the order they had.
    #[test]
    fn remove_where_keeps_the_order_of_the_rest() {
        let mut rng = TestRng::default();
        let mut queue = TransactionsQueue::<CurrentNetwork>::default();
        // Signed executions and executions alternate, with the fees 3, 2, 1, 0, 0 for each kind.
        let (mut transfers, mut executions) = (vec![], vec![]);
        for priority_fee in [3, 2, 1, 0, 0] {
            transfers.push(insert_with_fee(&mut queue, sample_signed_execution_transaction(&mut rng), priority_fee).0);
            executions.push(insert_with_fee(&mut queue, sample_execution_transaction(&mut rng), priority_fee).0);
        }
        assert_eq!(queue.executions.len(), 10);

        let removed = queue.executions.remove_where(Transaction::is_execute);
        assert_eq!(removed.len(), executions.len());
        assert!(executions.iter().all(|id| removed.contains(id)));
        assert!(executions.iter().all(|id| !queue.contains(id)));
        assert_eq!(queue.executions.len(), 5);
        // The signed executions leave by priority fee, then in the order of arrival.
        let popped: Vec<_> = std::iter::from_fn(|| queue.executions.pop_transaction()).map(|(id, _)| id).collect();
        assert_eq!(popped, transfers);
        // Nothing is left behind in either queue.
        assert!(queue.executions.remove_where(|_| true).is_empty());
        assert!(queue.executions.would_admit(U64::new(0)));
    }

    /// A full queue of executions and signed executions evicts and refuses by priority fee, whatever the kinds
    /// of the transaction that arrives and of the one that leaves.
    #[test]
    fn a_full_executions_queue_evicts_and_refuses_by_fee_regardless_of_kind() {
        let mut rng = TestRng::default();
        // Each entry is whether the transaction is a signed execution, and its priority fee.
        let full_queue = |rng: &mut TestRng, fees: [(bool, u64); 2]| {
            let mut queue = TransactionsQueue::<CurrentNetwork> {
                executions: TransactionsQueueInner::new(2),
                ..Default::default()
            };
            let ids = fees.map(|(is_signed_execution, fee)| {
                let transaction = match is_signed_execution {
                    true => sample_signed_execution_transaction(rng),
                    false => sample_execution_transaction(rng),
                };
                let (id, result) = insert_with_fee(&mut queue, transaction, fee);
                assert_eq!(result.unwrap(), QueueInsertion::Inserted);
                id
            });
            (queue, ids)
        };
        let (signed_execution, execution) = (true, false);

        // A higher fee evicts the lowest fee: a signed execution evicts an execution, and an execution a
        // signed execution.
        for (low, high) in [(execution, signed_execution), (signed_execution, execution)] {
            let (mut queue, [low_id, high_id]) = full_queue(&mut rng, [(low, 10), (high, 20)]);
            assert!(queue.would_admit(false, U64::new(15)));
            assert!(!queue.would_admit(false, U64::new(9)));
            assert!(!queue.would_admit(false, U64::new(0)));
            // A lower fee is refused, and nothing leaves.
            assert!(insert_with_fee(&mut queue, sample_signed_execution_transaction(&mut rng), 9).1.is_err());
            assert!(insert_with_fee(&mut queue, sample_execution_transaction(&mut rng), 0).1.is_err());
            assert!(queue.contains(&low_id) && queue.contains(&high_id));
            // The transaction of the kind that holds the higher fee arrives, and evicts the other kind.
            let arriving = match high {
                true => sample_signed_execution_transaction(&mut rng),
                false => sample_execution_transaction(&mut rng),
            };
            let (id, result) = insert_with_fee(&mut queue, arriving, 15);
            assert!(matches!(result.unwrap(), QueueInsertion::InsertedWithEviction(evicted, _) if evicted == low_id));
            assert!(!queue.contains(&low_id) && queue.contains(&high_id) && queue.contains(&id));
            assert_eq!(queue.executions.len(), 2);
        }

        // A priority fee evicts a zero-fee transaction of either kind; a zero fee is refused.
        for zero_fee in [execution, signed_execution] {
            let (mut queue, [zero_id, _]) = full_queue(&mut rng, [(zero_fee, 0), (execution, 0)]);
            assert!(insert_with_fee(&mut queue, sample_signed_execution_transaction(&mut rng), 0).1.is_err());
            let (_, result) = insert_with_fee(&mut queue, sample_signed_execution_transaction(&mut rng), 1);
            assert!(matches!(result.unwrap(), QueueInsertion::InsertedWithEviction(evicted, _) if evicted == zero_id));
        }
    }
}
