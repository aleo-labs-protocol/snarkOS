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
    collections::{BTreeMap, HashMap, hash_map::Entry},
    num::NonZeroUsize,
};

use anyhow::{Result, bail};
use lru::LruCache;
use snarkvm::{ledger::Transaction, prelude::*};

use crate::{CAPACITY_FOR_DEPLOYMENTS, CAPACITY_FOR_EXECUTIONS};

/// The result of a successful insertion into the transactions queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueInsertion<ID> {
    /// The transaction was added to the queue.
    Inserted,
    /// The transaction was added to the queue, and the lower-priority transaction with this ID was evicted.
    InsertedWithEviction(ID),
    /// The transaction was already in the queue; nothing changed.
    Duplicate,
}

/// Runs once the BFT worker has checked a queued transaction and added it to its ready queue.
pub type OnVerified = Box<dyn FnOnce() + Send + Sync>;

/// A queued transaction, and the callback to run once the BFT worker verifies it.
/// Evicting the entry drops the callback.
pub struct Queued<N: Network> {
    pub transaction: Transaction<N>,
    pub on_verified: OnVerified,
}

pub struct TransactionsQueue<N: Network> {
    pub deployments: TransactionsQueueInner<N>,
    pub executions: TransactionsQueueInner<N>,
}

impl<N: Network> Default for TransactionsQueue<N> {
    fn default() -> Self {
        Self {
            deployments: TransactionsQueueInner::new(CAPACITY_FOR_DEPLOYMENTS),
            executions: TransactionsQueueInner::new(CAPACITY_FOR_EXECUTIONS),
        }
    }
}

impl<N: Network> TransactionsQueue<N> {
    pub fn contains(&self, transaction_id: &N::TransactionID) -> bool {
        self.executions.contains(transaction_id) || self.deployments.contains(transaction_id)
    }

    /// Returns `true` if [`Self::insert`] would now admit a new transaction of the given kind and priority
    /// fee: the queue has room, or the priority fee is at least the lowest queued one, which it evicts.
    pub fn would_admit(&self, is_execute: bool, priority_fee: U64<N>) -> bool {
        match is_execute {
            true => self.executions.would_admit(priority_fee),
            false => self.deployments.would_admit(priority_fee),
        }
    }

    pub fn insert(
        &mut self,
        transaction_id: N::TransactionID,
        transaction: Transaction<N>,
        priority_fee: U64<N>,
        on_verified: OnVerified,
    ) -> Result<QueueInsertion<N::TransactionID>> {
        let is_execute = transaction.is_execute();
        let result = if is_execute {
            self.executions.insert(transaction_id, transaction, priority_fee, on_verified)
        } else {
            self.deployments.insert(transaction_id, transaction, priority_fee, on_verified)
        };

        #[cfg(feature = "metrics")]
        {
            if let Ok(QueueInsertion::InsertedWithEviction(_)) = result {
                let kind = if is_execute { "execute" } else { "deploy" };
                metrics::increment_counter_1(metrics::consensus::MEMPOOL_EVICTED, "kind", kind);
            }
            self.update_metrics();
        }

        result
    }

    /// Sets the memory-pool size gauges: the length of each queue, and the transactions and bytes in all.
    #[cfg(feature = "metrics")]
    pub fn update_metrics(&self) {
        metrics::gauge(metrics::consensus::DEPLOYMENTS_PRIORITY_QUEUE_SIZE, self.deployments.priority_len() as f64);
        metrics::gauge(metrics::consensus::DEPLOYMENTS_ZERO_FEE_QUEUE_SIZE, self.deployments.zero_fee_len() as f64);
        metrics::gauge(metrics::consensus::EXECUTIONS_PRIORITY_QUEUE_SIZE, self.executions.priority_len() as f64);
        metrics::gauge(metrics::consensus::EXECUTIONS_ZERO_FEE_QUEUE_SIZE, self.executions.zero_fee_len() as f64);
        let size = self.deployments.len() + self.executions.len();
        metrics::gauge(metrics::consensus::MEMPOOL_SIZE, size as f64);
        let bytes = self.deployments.bytes() + self.executions.bytes();
        metrics::gauge(metrics::consensus::MEMPOOL_BYTES, bytes as f64);
    }

    pub fn transactions(&self) -> impl Iterator<Item = (N::TransactionID, Transaction<N>)> + use<N> {
        self.deployments.transactions().chain(self.executions.transactions()).collect::<Vec<_>>().into_iter()
    }
}

pub struct TransactionsQueueInner<N: Network> {
    capacity: usize,
    fifo_queue: LruCache<N::TransactionID, Queued<N>>,
    priority_queue: PriorityQueue<N>,
    /// The serialized size of each queued transaction.
    sizes: HashMap<N::TransactionID, usize>,
    /// The sum of `sizes`.
    bytes: usize,
}

impl<N: Network> TransactionsQueueInner<N> {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            fifo_queue: LruCache::new(NonZeroUsize::new(capacity).unwrap()),
            priority_queue: Default::default(),
            sizes: Default::default(),
            bytes: 0,
        }
    }

    /// The serialized bytes of the queued transactions.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Records the size of a transaction that entered the queue.
    fn add_size(&mut self, transaction_id: N::TransactionID, size: usize) {
        if let Some(previous) = self.sizes.insert(transaction_id, size) {
            self.bytes = self.bytes.saturating_sub(previous);
        }
        self.bytes = self.bytes.saturating_add(size);
    }

    /// Forgets the size of a transaction that left the queue.
    fn remove_size(&mut self, transaction_id: &N::TransactionID) {
        if let Some(size) = self.sizes.remove(transaction_id) {
            self.bytes = self.bytes.saturating_sub(size);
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
        priority_fee: U64<N>,
        on_verified: OnVerified,
    ) -> Result<QueueInsertion<N::TransactionID>> {
        let size = serialized_size(&transaction);
        let insertion = self.insert_queued(transaction_id, transaction, priority_fee, on_verified);
        match insertion {
            Ok(QueueInsertion::Inserted) => self.add_size(transaction_id, size),
            Ok(QueueInsertion::InsertedWithEviction(evicted_id)) => {
                self.remove_size(&evicted_id);
                self.add_size(transaction_id, size);
            }
            Ok(QueueInsertion::Duplicate) | Err(_) => (),
        }
        insertion
    }

    fn insert_queued(
        &mut self,
        transaction_id: N::TransactionID,
        transaction: Transaction<N>,
        priority_fee: U64<N>,
        on_verified: OnVerified,
    ) -> Result<QueueInsertion<N::TransactionID>> {
        let queued = Queued { transaction, on_verified };
        // Duplicates are a no-op: they must not evict anything or refresh recency.
        // Note: the transaction ID is the root of the transaction tree, which includes a leaf for the fee
        // transition. A transaction with the same ID therefore always has the same priority fee, and a
        // resubmission with a higher fee has a different ID, so there is nothing to replace here.
        if self.contains(&transaction_id) {
            return Ok(QueueInsertion::Duplicate);
        }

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
                let evicted = self.fifo_queue.pop_lru().map(|(evicted_id, _)| evicted_id);
                if evicted.is_some() {
                    #[cfg(feature = "metrics")]
                    metrics::increment_counter(metrics::consensus::DROPPED_TRANSACTIONS);
                }

                self.priority_queue.insert(transaction_id, queued, priority_fee);
                evicted.map_or(QueueInsertion::Inserted, QueueInsertion::InsertedWithEviction)
            }
            // Invariant: if the queue is at capacity but the priority queue is
            // equal to the capacity, the low-priority queue must be empty.
            (false, _fee) => {
                debug_assert!(
                    self.fifo_queue.is_empty(),
                    "The low-priority queue must be empty when the priority queue is full"
                );

                let evicted = self.priority_queue.compare_insert(transaction_id, queued, priority_fee)?;
                evicted.map_or(QueueInsertion::Inserted, QueueInsertion::InsertedWithEviction)
            }
        };

        debug_assert!(self.len() <= self.capacity, "The mempool exceeded its capacity");
        Ok(insertion)
    }

    pub fn pop(&mut self) -> Option<(N::TransactionID, Queued<N>)> {
        let popped = self.priority_queue.pop().or_else(|| self.fifo_queue.pop_lru());
        if let Some((transaction_id, _)) = &popped {
            self.remove_size(transaction_id);
        }
        popped
    }

    /// Pops the next transaction, without its callback.
    #[cfg(test)]
    fn pop_transaction(&mut self) -> Option<(N::TransactionID, Transaction<N>)> {
        self.pop().map(|(id, queued)| (id, queued.transaction))
    }

    /// Removes every transaction, and returns the IDs of those removed.
    pub fn clear(&mut self) -> Vec<N::TransactionID> {
        let mut transaction_ids: Vec<_> = self.fifo_queue.iter().map(|(transaction_id, _)| *transaction_id).collect();
        transaction_ids.extend(self.priority_queue.transactions.keys().copied());
        self.fifo_queue.clear();
        self.priority_queue = Default::default();
        self.sizes.clear();
        self.bytes = 0;
        transaction_ids
    }
}

/// Returns the serialized size of `transaction`, without keeping its bytes.
fn serialized_size<N: Network>(transaction: &Transaction<N>) -> usize {
    struct Counter(usize);
    impl std::io::Write for Counter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut counter = Counter(0);
    // Serializing a well-formed transaction cannot fail; a failure counts what was written.
    let _ = transaction.write_le(&mut counter);
    counter.0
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

    /// Returns `true` if `compare_insert` would accept the given fee.
    fn would_admit(&self, fee: U64<N>) -> bool {
        self.transaction_ids.last_key_value().is_none_or(|((Reverse(lowest_fee), _), _)| *lowest_fee <= fee)
    }

    fn compare_insert(
        &mut self,
        transaction_id: N::TransactionID,
        queued: Queued<N>,
        fee: U64<N>,
    ) -> Result<Option<N::TransactionID>> {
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
        self.transactions.remove(&id);

        #[cfg(feature = "metrics")]
        metrics::increment_counter(metrics::consensus::DROPPED_TRANSACTIONS);

        self.insert(transaction_id, queued, fee);
        Ok(Some(id))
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
            block::{Fee, Input, Transition},
            test_helpers,
        },
        prelude::{MainnetV0, TestRng},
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
        let fee = Fee::from_unchecked(transition, fee.global_state_root(), fee.proof().cloned());

        Transaction::from_execution(execution.as_ref().clone(), Some(fee)).unwrap()
    }

    /// Returns the sample deployment transaction, as snarkVM built it. Every call returns the same
    /// transaction, whatever `rng` is.
    pub(crate) fn sample_deployment_transaction(rng: &mut TestRng) -> Transaction<CurrentNetwork> {
        samples(rng).1.clone()
    }

    fn noop() -> OnVerified {
        Box::new(|| {})
    }

    #[test]
    fn queue_tracks_transaction_bytes() {
        let mut rng = TestRng::default();
        let execution = sample_execution_transaction(&mut rng);
        let deployment = sample_deployment_transaction(&mut rng);
        let execution_size = execution.to_bytes_le().unwrap().len();
        let deployment_size = deployment.to_bytes_le().unwrap().len();

        let mut queue = TransactionsQueue::<CurrentNetwork>::default();
        queue.insert(execution.id(), execution.clone(), U64::new(0), noop()).unwrap();
        queue.insert(deployment.id(), deployment.clone(), U64::new(0), noop()).unwrap();
        // A duplicate adds nothing.
        queue.insert(execution.id(), execution.clone(), U64::new(0), noop()).unwrap();
        assert_eq!(queue.executions.bytes(), execution_size);
        assert_eq!(queue.deployments.bytes(), deployment_size);

        queue.executions.pop().unwrap();
        assert_eq!(queue.executions.bytes(), 0);
        queue.deployments.clear();
        assert_eq!(queue.deployments.bytes(), 0);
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
        transactions_queue.insert(execution_id, execution_transaction.clone(), zero_fee, noop()).unwrap();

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
        transactions_queue.insert(deployment_id, deployment_transaction.clone(), zero_fee, noop()).unwrap();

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
        transactions_queue.insert(execution_id, execution_transaction.clone(), high_fee, noop()).unwrap();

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
        transactions_queue.insert(deployment_id, deployment_transaction.clone(), high_fee, noop()).unwrap();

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
        executions_queue.insert(executions[0].0, executions[0].1.clone(), U64::new(300), noop()).unwrap();
        executions_queue.insert(executions[1].0, executions[1].1.clone(), U64::new(0), noop()).unwrap();
        executions_queue.insert(executions[2].0, executions[2].1.clone(), U64::new(100), noop()).unwrap();
        executions_queue.insert(executions[3].0, executions[3].1.clone(), U64::new(200), noop()).unwrap();
        assert_eq!(executions_queue.len(), 4);

        // Insert a high-priority transaction and evict the remaining low-priority transactions.
        executions_queue.insert(executions[4].0, executions[4].1.clone(), U64::new(50), noop()).unwrap();
        assert_eq!(executions_queue.fifo_queue.len(), 0);
        assert_eq!(executions_queue.priority_queue.len(), 4);
        assert!(executions_queue.priority_queue.transactions.contains_key(&executions[4].0));
        assert!(!executions_queue.priority_queue.transactions.contains_key(&executions[1].0));

        // Insert a high-priority transaction and evict the lowest high-priority transaction.
        executions_queue.insert(executions[5].0, executions[5].1.clone(), U64::new(150), noop()).unwrap();
        assert_eq!(executions_queue.fifo_queue.len(), 0);
        assert_eq!(executions_queue.priority_queue.len(), 4);
        assert!(!executions_queue.priority_queue.transactions.contains_key(&executions[4].0));
        assert!(executions_queue.priority_queue.transactions.contains_key(&executions[5].0));

        // Try to insert a low-priority transaction and expect an error.
        assert!(executions_queue.insert(executions[6].0, executions[6].1.clone(), U64::new(0), noop()).is_err());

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
        executions_queue.insert(executions[6].0, executions[6].1.clone(), U64::new(0), noop()).unwrap();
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

        let mut executions_queue = TransactionsQueueInner::new(2);
        let mut insert = |i: usize, fee: u64| {
            executions_queue.insert(executions[i].0, executions[i].1.clone(), U64::new(fee), noop())
        };

        assert_eq!(insert(0, 0).unwrap(), QueueInsertion::Inserted);
        assert_eq!(insert(0, 0).unwrap(), QueueInsertion::Duplicate);
        assert_eq!(insert(1, 100).unwrap(), QueueInsertion::Inserted);
        // A full queue rejects a zero-fee transaction.
        assert!(insert(2, 0).is_err());
        // A priority transaction evicts the zero-fee transaction.
        assert_eq!(insert(3, 200).unwrap(), QueueInsertion::InsertedWithEviction(executions[0].0));
        // A full priority queue evicts its lowest fee for a fee at least as high.
        assert_eq!(insert(4, 100).unwrap(), QueueInsertion::InsertedWithEviction(executions[1].0));
        // A full priority queue rejects a lower fee.
        assert!(insert(2, 50).is_err());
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
        executions_queue.insert(executions[0].0, executions[0].1.clone(), U64::new(0), noop()).unwrap();
        executions_queue.insert(executions[1].0, executions[1].1.clone(), U64::new(0), noop()).unwrap();

        // Re-inserting the oldest transaction must not refresh its position.
        executions_queue.insert(executions[0].0, executions[0].1.clone(), U64::new(0), noop()).unwrap();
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
        executions_queue.insert(executions[0].0, executions[0].1.clone(), U64::new(100), noop()).unwrap();
        executions_queue.insert(executions[1].0, executions[1].1.clone(), U64::new(200), noop()).unwrap();
        executions_queue.insert(executions[2].0, executions[2].1.clone(), U64::new(0), noop()).unwrap();
        executions_queue.insert(executions[3].0, executions[3].1.clone(), U64::new(0), noop()).unwrap();
        assert_eq!(executions_queue.len(), 4);

        // A new zero-fee transaction is rejected and nothing is evicted.
        assert!(executions_queue.insert(executions[4].0, executions[4].1.clone(), U64::new(0), noop()).is_err());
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
            let admitted = queue.insert(executions[i].0, executions[i].1.clone(), U64::new(fee), noop()).is_ok();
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

        // The outer queue routes by kind: a full execution queue does not reject a deployment.
        let transactions_queue = TransactionsQueue::<CurrentNetwork> { executions: queue, ..Default::default() };
        assert!(!transactions_queue.would_admit(true, U64::new(0)));
        assert!(transactions_queue.would_admit(false, U64::new(0)));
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
        executions_queue.insert(executions[0].0, executions[0].1.clone(), U64::new(100), noop()).unwrap();
        executions_queue.insert(executions[1].0, executions[1].1.clone(), U64::new(200), noop()).unwrap();
        executions_queue.insert(executions[2].0, executions[2].1.clone(), U64::new(0), noop()).unwrap();
        executions_queue.insert(executions[3].0, executions[3].1.clone(), U64::new(0), noop()).unwrap();

        // Re-inserting any of them must not evict anything.
        for (fee, execution) in [(100, &executions[0]), (200, &executions[1]), (0, &executions[2]), (0, &executions[3])]
        {
            executions_queue.insert(execution.0, execution.1.clone(), U64::new(fee), noop()).unwrap();
            assert_eq!(executions_queue.len(), 4);
            assert_eq!(executions_queue.fifo_queue.len(), 2);
            assert!(executions.iter().all(|(id, _)| executions_queue.contains(id)));
        }

        // A full priority queue: re-inserting a duplicate must not evict the lowest-fee transaction.
        let mut executions_queue = TransactionsQueueInner::new(4);
        for (i, fee) in [100, 200, 300, 400].into_iter().enumerate() {
            executions_queue.insert(executions[i].0, executions[i].1.clone(), U64::new(fee), noop()).unwrap();
        }
        executions_queue.insert(executions[1].0, executions[1].1.clone(), U64::new(200), noop()).unwrap();
        assert_eq!(executions_queue.len(), 4);
        assert!(executions.iter().all(|(id, _)| executions_queue.contains(id)));
    }
}
