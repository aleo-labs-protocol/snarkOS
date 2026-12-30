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

#[cfg(not(test))]
use crate::Gateway;
use crate::{
    MAX_FETCH_TIMEOUT,
    MAX_WORKERS,
    ProposedBatch,
    ProposedBatchState,
    Transport,
    events::{Event, TransmissionRequest, TransmissionResponse},
    helpers::{Pending, Ready, Storage, WorkerReceiver, fmt_id, max_redundant_requests, spawn_until_cancelled},
    spawn_blocking,
};
use snarkos_node_bft_ledger_service::{AdmissionClass, LedgerService, deserialize_transaction_strict};
use snarkos_utilities::{
    locks::parking_lot::{Mutex, RwLock},
    time::timeout,
};
use snarkvm::{
    console::prelude::*,
    ledger::{
        Transaction,
        narwhal::{BatchHeader, Data, Transmission, TransmissionID},
        puzzle::{Solution, SolutionID},
    },
    synthesizer::process::aleo_protocol_controls::ProtocolVoteMessage,
};

use anyhow::Context;
use indexmap::{IndexMap, IndexSet};
use rand::seq::IteratorRandom;

use std::{collections::HashSet, future::Future, net::SocketAddr, sync::Arc};
use tokio::{sync::oneshot, task::JoinHandle};
use tokio_util::sync::CancellationToken;

/// Where a transmission from a peer comes from. It decides which checks `Worker::insert_transmission_from_peer` applies.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum TransmissionSource {
    /// Fetched in response to a worker ping. The ready-queue capacity limit applies, and deployments
    /// are turned away while they are frozen.
    Ping,
    /// Fetched to materialize a peer's batch proposal before signing it. Every transmission is kept.
    PeerProposal,
}

/// A worker's main role is maintaining a queue of verified ("ready") transmissions,
/// which will eventually be fetched by the primary when the primary generates a new batch.
#[derive(Clone)]
pub struct Worker<N: Network> {
    /// The worker ID.
    id: u8,
    /// The gateway.
    #[cfg(not(test))]
    gateway: Arc<Gateway<N>>,
    #[cfg(test)]
    gateway: Arc<dyn Transport<N>>,
    /// The storage.
    storage: Storage<N>,
    /// The ledger service.
    ledger: Arc<dyn LedgerService<N>>,
    /// The proposed batch.
    proposed_batch: Arc<ProposedBatch<N>>,
    /// The ready queue.
    ready: Arc<RwLock<Ready<N>>>,
    /// The hash of a latest block, and the messages of the votes that went to the front of the ready queue on it,
    /// one vote per message (see [`Self::takes_front_place`]). Each of those votes passed a tally, so the set
    /// holds only messages that a quorum of the committee signed and that pass on one state. The first vote
    /// that passes on another block empties it.
    front_votes: Arc<Mutex<(N::BlockHash, HashSet<ProtocolVoteMessage>)>>,
    /// The pending transmissions queue.
    pending: Arc<Pending<TransmissionID<N>, Transmission<N>>>,
    /// The spawned handles.
    handles: Arc<Mutex<Vec<JoinHandle<()>>>>,
    /// Cancelled on shutdown; the untracked tasks of `spawn_until_shutdown` run until it is.
    shutdown: CancellationToken,
}

impl<N: Network> Worker<N> {
    /// Initializes a new worker instance.
    pub fn new(
        id: u8,
        #[cfg(not(test))] gateway: Arc<Gateway<N>>,
        #[cfg(test)] gateway: Arc<dyn Transport<N>>,
        storage: Storage<N>,
        ledger: Arc<dyn LedgerService<N>>,
        proposed_batch: Arc<ProposedBatch<N>>,
    ) -> Result<Self> {
        // Ensure the worker ID is valid.
        ensure!(id < MAX_WORKERS, "Invalid worker ID '{id}'");
        // Return the worker.
        Ok(Self {
            id,
            gateway,
            storage,
            ledger,
            proposed_batch,
            ready: Default::default(),
            front_votes: Default::default(),
            pending: Default::default(),
            handles: Default::default(),
            shutdown: Default::default(),
        })
    }

    /// Run the worker instance.
    pub fn run(&self, receiver: WorkerReceiver<N>) {
        info!("Starting worker instance {} of the memory pool...", self.id);
        // Start the worker handlers.
        self.start_handlers(receiver);
    }

    /// Returns the worker ID.
    pub const fn id(&self) -> u8 {
        self.id
    }

    /// Returns a reference to the pending transmissions queue.
    pub fn pending(&self) -> &Arc<Pending<TransmissionID<N>, Transmission<N>>> {
        &self.pending
    }
}

impl<N: Network> Worker<N> {
    /// The maximum number of transmissions allowed in a worker.
    pub const MAX_TRANSMISSIONS_PER_WORKER: usize =
        BatchHeader::<N>::MAX_TRANSMISSIONS_PER_BATCH / MAX_WORKERS as usize;
    /// The maximum number of transmissions allowed in a worker ping.
    pub const MAX_TRANSMISSIONS_PER_WORKER_PING: usize = BatchHeader::<N>::MAX_TRANSMISSIONS_PER_BATCH / 10;

    /// Returns the number of transmissions in the ready queue.
    pub fn num_transmissions(&self) -> usize {
        self.ready.read().num_transmissions()
    }

    /// Returns the number of ratifications in the ready queue.
    pub fn num_ratifications(&self) -> usize {
        self.ready.read().num_ratifications()
    }

    /// Returns the number of solutions in the ready queue.
    pub fn num_solutions(&self) -> usize {
        self.ready.read().num_solutions()
    }

    /// Returns the number of transactions in the ready queue.
    pub fn num_transactions(&self) -> usize {
        self.ready.read().num_transactions()
    }
}

impl<N: Network> Worker<N> {
    /// Returns the transmission IDs in the ready queue.
    pub fn transmission_ids(&self) -> IndexSet<TransmissionID<N>> {
        self.ready.read().transmission_ids()
    }

    /// Returns the transmissions in the ready queue.
    pub fn transmissions(&self) -> IndexMap<TransmissionID<N>, Transmission<N>> {
        self.ready.read().transmissions()
    }

    /// Returns the solutions in the ready queue.
    pub fn solutions(&self) -> impl '_ + Iterator<Item = (SolutionID<N>, Data<Solution<N>>)> {
        self.ready.read().solutions().into_iter()
    }

    /// Returns the transactions in the ready queue.
    pub fn transactions(&self) -> impl '_ + Iterator<Item = (N::TransactionID, Data<Transaction<N>>)> {
        self.ready.read().transactions().into_iter()
    }
}

impl<N: Network> Worker<N> {
    /// Clears the solutions from the ready queue.
    pub(super) fn clear_solutions(&self) {
        self.ready.write().clear_solutions()
    }
}

impl<N: Network> Worker<N> {
    // Helper to print the transmission ID and checksum (if any).
    fn format_transmission_id(&self, transmission_id: TransmissionID<N>) -> String {
        if let Some(checksum) = transmission_id.checksum() {
            // fmt_id will suffix with `..`, so we should not use `.`  as a separator.
            format!("{}:{}", fmt_id(transmission_id), fmt_id(checksum))
        } else {
            fmt_id(transmission_id)
        }
    }

    /// Returns `true` if the transmission ID exists in the ready queue, proposed batch, storage, or ledger.
    ///
    /// Note that the storage check is the retrievable one: an ID that BFT storage knows only as
    /// aborted holds no payload, so the worker still wants the bytes - to retain what a fetch just
    /// produced, and to serve them to peers. The ledger check is deliberately the wider one, since
    /// an ID the ledger knows - confirmed, rejected, or aborted - must not re-enter the queue.
    pub fn contains_transmission(&self, transmission_id: impl Into<TransmissionID<N>>) -> bool {
        let transmission_id = transmission_id.into();
        // Check if the transmission ID exists in the ready queue, proposed batch, storage, or ledger.
        self.ready.read().contains(transmission_id)
            || matches!(&*self.proposed_batch.read(), ProposedBatchState::Certifying(p) if p.contains_transmission(transmission_id))
            || self.storage.contains_retrievable_transmission(transmission_id)
            || self.ledger.contains_transmission(&transmission_id).unwrap_or(false)
    }

    /// Returns the transmission if it exists in the ready queue, proposed batch, storage.
    ///
    /// Note: We explicitly forbid retrieving a transmission from the ledger, as transmissions
    /// in the ledger are not guaranteed to be invalid for the current batch.
    pub fn get_transmission(&self, transmission_id: TransmissionID<N>) -> Option<Transmission<N>> {
        // Check if the transmission ID exists in the ready queue.
        if let Some(transmission) = self.ready.read().get(transmission_id) {
            return Some(transmission);
        }
        // Check if the transmission ID exists in storage.
        if let Some(transmission) = self.storage.get_transmission(transmission_id) {
            return Some(transmission);
        }
        // Check if the transmission ID exists in the proposed batch.
        if let Some(transmission) = match &*self.proposed_batch.read() {
            ProposedBatchState::Certifying(p) => p.get_transmission(transmission_id),
            _ => None,
        } {
            return Some(transmission.clone());
        }
        None
    }

    /// Returns the transmissions if it exists in the worker, or requests it from the specified peer.
    pub async fn get_or_fetch_transmission(
        &self,
        peer_ip: SocketAddr,
        transmission_id: TransmissionID<N>,
    ) -> Result<(TransmissionID<N>, Transmission<N>)> {
        // Attempt to get the transmission from the worker.
        if let Some(transmission) = self.get_transmission(transmission_id) {
            return Ok((transmission_id, transmission));
        }
        // Send a transmission request to the peer.
        let (candidate_id, transmission) = self.send_transmission_request(peer_ip, transmission_id).await?;
        // Ensure the transmission ID matches.
        ensure!(candidate_id == transmission_id, "Invalid transmission ID");
        // Return the transmission.
        Ok((transmission_id, transmission))
    }

    /// Inserts the transmission at the front of the ready queue.
    pub(crate) fn insert_front(&self, key: TransmissionID<N>, value: Transmission<N>) {
        self.ready.write().insert_front(key, value);
    }

    /// Returns `true` if a vote with the given message went to the front of the ready queue on `tip`.
    fn has_front_vote(&self, message: &ProtocolVoteMessage, tip: N::BlockHash) -> bool {
        let front_votes = self.front_votes.lock();
        front_votes.0 == tip && front_votes.1.contains(message)
    }

    /// Records that a vote with the given message goes to the front of the ready queue on `tip`, the latest
    /// block read before the tally of the vote. Returns `false` if one did already on `tip`.
    fn takes_front_place(&self, message: ProtocolVoteMessage, tip: N::BlockHash) -> bool {
        let mut front_votes = self.front_votes.lock();
        if front_votes.0 != tip {
            *front_votes = (tip, HashSet::new());
        }
        front_votes.1.insert(message)
    }

    /// Removes and returns the transmission at the front of the ready queue.
    pub(crate) fn remove_front(&self) -> Option<(TransmissionID<N>, Transmission<N>)> {
        self.ready.write().remove_front()
    }

    /// Reinserts the specified transmission into the ready queue.
    pub(crate) fn reinsert(&self, transmission_id: TransmissionID<N>, transmission: Transmission<N>) -> bool {
        // Check if the transmission ID exists.
        if !self.contains_transmission(transmission_id) {
            // Insert the transmission into the ready queue.
            return self.ready.write().insert(transmission_id, transmission);
        }
        false
    }

    /// Broadcasts a worker ping event.
    pub(crate) fn broadcast_ping(&self) {
        // Retrieve the transmission IDs.
        let transmission_ids = self
            .ready
            .read()
            .transmission_ids()
            .into_iter()
            .sample(&mut rand::rng(), Self::MAX_TRANSMISSIONS_PER_WORKER_PING)
            .into_iter()
            .collect::<IndexSet<_>>();

        // Broadcast the ping event.
        if !transmission_ids.is_empty() {
            self.gateway.broadcast(Event::WorkerPing(transmission_ids.into()));
        }
    }
}

impl<N: Network> Worker<N> {
    /// Handles the incoming transmission ID from a worker ping event.
    fn process_transmission_id_from_ping(&self, peer_ip: SocketAddr, transmission_id: TransmissionID<N>) {
        // From the solution cutoff before V25, which retires the prover puzzle, solutions are not fetched.
        // Note: This only drops the IDs that peers advertise. The solutions of a batch are fetched
        // through `get_or_fetch_transmission`, which must keep working for as long as a certified
        // batch may contain them.
        if matches!(transmission_id, TransmissionID::Solution(..)) && self.ledger.is_solution_cutoff_reached() {
            return;
        }
        // Check if the transmission ID exists.
        if self.contains_transmission(transmission_id) {
            return;
        }
        // If the ready queue is full, then skip this transmission.
        // Note: We must prioritize the unconfirmed solutions and unconfirmed transactions, not transmissions.
        if self.ready.read().num_transmissions() > Self::MAX_TRANSMISSIONS_PER_WORKER {
            return;
        }
        // Attempt to fetch the transmission from the peer.
        let self_ = self.clone();
        self.spawn_until_shutdown(async move {
            // Send a transmission request to the peer.
            match self_.send_transmission_request(peer_ip, transmission_id).await {
                // If the transmission was fetched, then process it.
                Ok((candidate_id, transmission)) => {
                    // Ensure the transmission ID matches.
                    if candidate_id == transmission_id {
                        // Insert the transmission into the ready queue.
                        // Note: This method checks `contains_transmission` again, because by the time the transmission is fetched,
                        // it could have already been inserted into the ready queue.
                        self_.process_transmission_from_ping(peer_ip, transmission_id, transmission);
                    }
                }
                // If the transmission was not fetched, then attempt to fetch it again.
                Err(e) => {
                    warn!(
                        "Worker {} - Failed to fetch transmission '{}' from '{peer_ip}' (ping) - {e}",
                        self_.id,
                        self_.format_transmission_id(transmission_id),
                    );
                }
            }
        });
    }

    /// Handles a transmission fetched in response to a worker ping event.
    ///
    /// Unlike [`Worker::process_transmission_from_peer`], this enforces the ready-queue capacity
    /// limit (atomically with the insertion), dropping the transmission if the queue is full.
    ///
    /// This is required to close a time-of-check-to-time-of-use race: the capacity check in
    /// `process_transmission_id_from_ping` runs before the transmission is fetched asynchronously,
    /// so without a re-check at insertion time, many concurrent fetches could each observe a
    /// non-full ready queue and then collectively exceed `MAX_TRANSMISSIONS_PER_WORKER`.
    ///
    /// Note: We must prioritize the unconfirmed solutions and unconfirmed transactions, not
    /// transmissions fetched from peer pings, which is why the limit is enforced on this path.
    fn process_transmission_from_ping(
        &self,
        peer_ip: SocketAddr,
        transmission_id: TransmissionID<N>,
        transmission: Transmission<N>,
    ) {
        self.insert_transmission_from_peer(peer_ip, transmission_id, transmission, TransmissionSource::Ping);
    }

    /// Handles the incoming transmission from a peer.
    ///
    /// Note: This does *not* enforce the ready-queue capacity limit, because this path also
    /// materializes the transmissions of a peer's batch proposal prior to signing it (see
    /// `Primary::insert_missing_transmissions_into_workers`); dropping a transmission there would
    /// cause the node to sign a batch whose transmissions it does not hold. The capacity limit is
    /// enforced only on the worker-ping path, via [`Worker::process_transmission_from_ping`].
    pub(crate) fn process_transmission_from_peer(
        &self,
        peer_ip: SocketAddr,
        transmission_id: TransmissionID<N>,
        transmission: Transmission<N>,
    ) {
        self.insert_transmission_from_peer(peer_ip, transmission_id, transmission, TransmissionSource::PeerProposal);
    }

    /// Inserts a peer-provided transmission into the ready queue.
    ///
    /// If `source` is `TransmissionSource::Ping`, the transmission is dropped when the ready queue is
    /// already full, when it is a deployment and deployments are frozen, or when it is a solution
    /// and the solution cutoff is reached. Callers that must retain the transmission (e.g.
    /// materializing a peer's batch proposal before signing it) must pass
    /// `TransmissionSource::PeerProposal`. See [`Worker::process_transmission_from_ping`] and
    /// [`Worker::process_transmission_from_peer`].
    fn insert_transmission_from_peer(
        &self,
        peer_ip: SocketAddr,
        transmission_id: TransmissionID<N>,
        transmission: Transmission<N>,
        source: TransmissionSource,
    ) {
        // If the transmission ID already exists, then do not store it.
        if self.contains_transmission(transmission_id) {
            return;
        }
        // Ensure the transmission ID and transmission type matches.
        let is_well_formed = match (&transmission_id, &transmission) {
            (TransmissionID::Solution(_, _), Transmission::Solution(_)) => true,
            (TransmissionID::Transaction(_, _), Transmission::Transaction(_)) => true,
            // Note: We explicitly forbid inserting ratifications into the ready queue,
            // as the protocol currently does not support ratifications.
            (TransmissionID::Ratification, Transmission::Ratification) => false,
            // All other combinations are clearly invalid.
            _ => false,
        };
        // If the transmission type does not match the transmission ID, then do not store it.
        if !is_well_formed {
            return;
        }
        // On the worker-ping path, turn away a transaction that the admission policy refuses: a deployment
        // while deployments are frozen, and every transaction that carries a proof while proofs are
        // disabled. It is classed by its first bytes, without deserializing it. A peer's batch proposal is
        // not filtered here, so this node never refuses to sign over such a transaction.
        let class = match &transmission {
            Transmission::Transaction(transaction) => AdmissionClass::of_data(transaction),
            _ => AdmissionClass::Signed,
        };
        let policy = match class {
            AdmissionClass::Signed => Default::default(),
            _ => self.ledger.admission_policy(),
        };
        if source == TransmissionSource::Ping
            && let Err(error) = policy.check(class)
        {
            trace!(
                "Worker {} - Skipping transmission '{}' - {error}",
                self.id,
                self.format_transmission_id(transmission_id)
            );
            return;
        }
        // On the worker-ping path, drop a solution whose fetch began before the solution cutoff and ended
        // after it. A peer's batch proposal is not filtered here, as this node signs one until V25.
        if source == TransmissionSource::Ping
            && matches!(transmission_id, TransmissionID::Solution(..))
            && self.ledger.is_solution_cutoff_reached()
        {
            return;
        }
        // If the transmission is a deserialized execution, capture it so it can be verified
        // immediately below (only if it is actually inserted). This takes heavy transaction
        // verification out of the hot path during block generation. While proofs are disabled, no block
        // verifies an execution, so an execution from a peer's batch proposal is not verified here either.
        let execution_to_verify = match (transmission_id, &transmission) {
            (TransmissionID::Transaction(tx_id, _), Transmission::Transaction(Data::Object(tx)))
                if tx.is_execute() && !policy.turns_away_proofs() =>
            {
                Some((tx_id, tx.clone()))
            }
            _ => None,
        };
        // Insert the transmission into the ready queue. When the capacity limit is enforced, the
        // check is performed atomically with the insertion (i.e. under a single write lock), so that
        // concurrent inserts cannot collectively exceed `MAX_TRANSMISSIONS_PER_WORKER`.
        let inserted = {
            let mut ready = self.ready.write();
            // If the ready queue is full, then skip this transmission.
            if source == TransmissionSource::Ping && ready.num_transmissions() > Self::MAX_TRANSMISSIONS_PER_WORKER {
                return;
            }
            ready.insert(transmission_id, transmission)
        };
        // If the transmission was newly inserted, then process it further.
        if inserted {
            // Eagerly verify a newly-inserted execution to warm the verification cache.
            if let Some((tx_id, tx)) = execution_to_verify {
                #[cfg(feature = "metrics")]
                let site = match source {
                    TransmissionSource::Ping => "worker_ping",
                    TransmissionSource::PeerProposal => "peer_proposal",
                };
                let self_ = self.clone();
                self.spawn_until_shutdown(async move {
                    #[cfg(feature = "metrics")]
                    let timer = metrics::TransactionCheckTimer::start(site, &tx);
                    let _result = self_.ledger.check_transaction_basic(tx_id, tx).await;
                    #[cfg(feature = "metrics")]
                    timer.finish(&_result);
                });
            }
            trace!(
                "Worker {} - Added transmission '{}' from '{peer_ip}'",
                self.id,
                self.format_transmission_id(transmission_id),
            );
        }
    }

    /// Handles the incoming unconfirmed solution.
    /// Note: This method assumes the incoming solution is valid and does not exist in the ledger.
    ///
    /// # Returns
    /// - `Ok(true)` if the solution was added to the ready queue.
    /// - `Ok(false)` if the solution was valid but already exists in the ready queue.
    /// - `Err(anyhow::Error)` if the solution is invalid.
    pub(crate) async fn process_unconfirmed_solution(
        &self,
        solution_id: SolutionID<N>,
        solution: Data<Solution<N>>,
    ) -> Result<bool> {
        // Construct the transmission.
        let transmission = Transmission::Solution(solution.clone());
        // Compute the checksum.
        let checksum = solution.to_checksum::<N>()?;
        // Construct the transmission ID.
        let transmission_id = TransmissionID::Solution(solution_id, checksum);
        // Remove the solution ID from the pending queue.
        self.pending.remove(transmission_id, Some(transmission.clone()));
        // Check if the solution exists.
        if self.contains_transmission(transmission_id) {
            return Ok(false);
        }
        // From the solution cutoff before V25, which retires the prover puzzle, solutions are not
        // added to the ready queue.
        if self.ledger.is_solution_cutoff_reached() {
            bail!("Solution '{}' is past the solution cutoff before {}", fmt_id(solution_id), ConsensusVersion::V25);
        }
        // Check that the solution is well-formed and unique.
        let result = self.ledger.check_solution_basic(solution_id, solution).await;
        #[cfg(feature = "metrics")]
        metrics::record_solution_check("worker", result.is_ok());
        result?;
        // Adds the solution to the ready queue.
        if self.ready.write().insert(transmission_id, transmission) {
            trace!(
                "Worker {} - Added unconfirmed solution '{}'",
                self.id,
                self.format_transmission_id(transmission_id),
            );
        }
        Ok(true)
    }

    /// Handles the incoming unconfirmed transaction.
    ///
    /// # Returns
    /// - `Ok(true)` if the transaction was added to the ready queue.
    /// - `Ok(false)` if the transaction was valid but already exists in the ready queue.
    /// - `Err(anyhow::Error)` if the transaction was invalid.
    pub(crate) async fn process_unconfirmed_transaction(
        &self,
        transaction_id: N::TransactionID,
        transaction: Data<Transaction<N>>,
    ) -> Result<bool> {
        // Construct the transmission.
        let transmission = Transmission::Transaction(transaction.clone());
        // Compute the checksum.
        let checksum = transaction.to_checksum::<N>()?;
        // Construct the transmission ID.
        let transmission_id = TransmissionID::Transaction(transaction_id, checksum);
        // Remove the transaction from the pending queue.
        self.pending.remove(transmission_id, Some(transmission.clone()));
        // Check if the transaction ID exists.
        if self.contains_transmission(transmission_id) {
            return Ok(false);
        }
        // Turn away a transaction that the admission policy refuses, before it is deserialized and before
        // any check of the fee or proofs: a deployment while deployments are frozen, and every transaction
        // that carries a proof while proofs are disabled. Consensus drops such queued transactions before
        // sending them here, but not the transmissions it reinserts after it fails to advance to a block.
        // One already held, from a peer's batch, is reported as held instead: the primary drops it at the
        // next proposal.
        let class = AdmissionClass::of_data(&transaction);
        class.check(|| self.ledger.admission_policy())?;
        // Deserialize the transaction. If the transaction exceeds the maximum size, then return an error.
        let transaction = spawn_blocking!(deserialize_transaction_strict(transaction))?;
        // A protocol vote goes to the front of the ready queue if it passes on the committed state, and is the
        // first one with its message to do so on the latest block.
        let vote = transaction.protocol_vote().cloned();

        // Check that the transaction is well-formed and unique.
        #[cfg(feature = "metrics")]
        let timer = metrics::TransactionCheckTimer::start("worker", &transaction);
        // The ledger reads the admission policy again when the check is about to start, since a vote
        // can pass while the transaction waits to be deserialized or for a thread to check it.
        let result = self.ledger.check_transaction_for_admission(transaction_id, transaction).await;
        #[cfg(feature = "metrics")]
        timer.finish(&result);
        result?;
        // A vote can also pass during the check. Read the policy again before the transaction can be proposed.
        class.check(|| self.ledger.admission_policy())?;
        // Adds the transaction to the ready queue: a vote that passes at the front, so that the next batch
        // of this node proposes it first, and every other transaction at the back. On one latest block, one
        // vote per vote message goes to the front: the signatures of a vote do not cover the transaction that
        // carries it, so any account can send copies of a vote that passes. A copy is not tallied. The vote is
        // tallied on a blocking thread, and a vote that this node cannot tally goes to the back.
        let is_first_passing_vote = match vote {
            Some(vote) => {
                let message = vote.vote;
                // The latest block is read before the tally, so that the tally reads its state or a later one.
                let tip = self.ledger.latest_block_hash();
                let ledger = self.ledger.clone();
                !self.has_front_vote(&message, tip)
                    && spawn_blocking!(ledger.check_protocol_vote(&vote)).unwrap_or(false)
                    && self.takes_front_place(message, tip)
            }
            None => false,
        };
        let inserted = match is_first_passing_vote {
            true => self.ready.write().insert_front(transmission_id, transmission),
            false => self.ready.write().insert(transmission_id, transmission),
        };
        if inserted {
            trace!(
                "Worker {} - Added unconfirmed transaction '{}'",
                self.id,
                self.format_transmission_id(transmission_id),
            );
        }
        Ok(true)
    }
}

impl<N: Network> Worker<N> {
    /// Starts the worker handlers.
    fn start_handlers(&self, receiver: WorkerReceiver<N>) {
        let WorkerReceiver { mut rx_worker_ping, mut rx_transmission_request, mut rx_transmission_response } = receiver;

        // Start the pending queue expiration loop.
        let self_ = self.clone();
        self.spawn(async move {
            loop {
                // Sleep briefly.
                snarkos_utilities::time::sleep(MAX_FETCH_TIMEOUT).await;

                // Remove the expired pending certificate requests.
                let self__ = self_.clone();
                let _ = spawn_blocking!({
                    self__.pending.clear_expired_callbacks();
                    Ok(())
                });
            }
        });

        // Process the ping events.
        let self_ = self.clone();
        self.spawn(async move {
            while let Some((peer_ip, transmission_id)) = rx_worker_ping.recv().await {
                self_.process_transmission_id_from_ping(peer_ip, transmission_id);
            }
        });

        // Process the transmission requests.
        let self_ = self.clone();
        self.spawn(async move {
            while let Some((peer_ip, transmission_request)) = rx_transmission_request.recv().await {
                self_.send_transmission_response(peer_ip, transmission_request);
            }
        });

        // Process the transmission responses.
        let self_ = self.clone();
        self.spawn(async move {
            while let Some((peer_ip, transmission_response)) = rx_transmission_response.recv().await {
                // Process the transmission response.
                let self__ = self_.clone();
                let _ = spawn_blocking!({
                    self__.finish_transmission_request(peer_ip, transmission_response);
                    Ok(())
                });
            }
        });
    }

    /// Sends a transmission request to the specified peer.
    async fn send_transmission_request(
        &self,
        peer_ip: SocketAddr,
        transmission_id: TransmissionID<N>,
    ) -> Result<(TransmissionID<N>, Transmission<N>)> {
        // Initialize a oneshot channel.
        let (callback_sender, callback_receiver) = oneshot::channel();
        // Determine the maximum number of redundant requests.
        let num_redundant_requests = max_redundant_requests(self.ledger.clone(), self.storage.current_round())?;
        // Insert the transmission ID into the pending queue, and determine if we should send a
        // transmission request to the peer.
        let mut num_sent_requests = 0;
        let should_send_request =
            self.pending.insert_request(transmission_id, peer_ip, callback_sender, |num_sent, sent_peers| {
                num_sent_requests = num_sent;
                // Establish whether the peers who already got the request collectively hold sufficient stake.
                #[cfg(test)]
                let stake_redundancy_reached = || Ok::<_, anyhow::Error>(true);
                #[cfg(not(test))]
                let stake_redundancy_reached =
                    || crate::helpers::request_stake_redundancy_reached(&self.gateway, sent_peers);
                // Each peer can only receive one request at a time.
                // We send at most `num_redundant_requests` requests, unless the stake redundancy factor hasn't been reached.
                Ok(!sent_peers.contains(&peer_ip)
                    && (num_sent < num_redundant_requests || !stake_redundancy_reached()?))
            })?;

        if should_send_request {
            trace!("Requesting transmission {} from peer '{peer_ip}'", self.format_transmission_id(transmission_id));
            // Send the transmission request to the peer.
            if self.gateway.send(peer_ip, Event::TransmissionRequest(transmission_id.into())).await.is_none() {
                bail!(
                    "Unable to fetch transmission {} - failed to send request",
                    self.format_transmission_id(transmission_id)
                )
            }
        } else {
            debug!(
                "Skipped sending request for transmission {} to '{peer_ip}' ({num_sent_requests} redundant requests)",
                self.format_transmission_id(transmission_id)
            );
        }

        // Wait for the transmission to be fetched.
        let transmission = timeout(MAX_FETCH_TIMEOUT, callback_receiver)
            .await
            .with_context(|| {
                format!("Unable to fetch transmission {} (timeout)", self.format_transmission_id(transmission_id))
            })?
            .with_context(|| {
                format!("Unable to fetch transmission {}", self.format_transmission_id(transmission_id))
            })?;

        Ok((transmission_id, transmission))
    }

    /// Handles the incoming transmission response.
    /// This method ensures the transmission response is well-formed and matches the transmission ID.
    fn finish_transmission_request(&self, peer_ip: SocketAddr, response: TransmissionResponse<N>) {
        let TransmissionResponse { transmission_id, mut transmission } = response;
        // Check if the peer IP exists in the pending queue for the given transmission ID.
        let exists = self.pending.get_peers(transmission_id).unwrap_or_default().contains(&peer_ip);
        // If the peer IP exists, finish the pending request.
        if exists {
            // Ensure the transmission is not a fee and matches the transmission ID.
            let result = self.ledger.ensure_transmission_is_well_formed(transmission_id, &mut transmission);
            #[cfg(feature = "metrics")]
            metrics::increment_counter_1(
                metrics::bft::TRANSMISSION_RESPONSES,
                "outcome",
                if result.is_ok() { "well_formed" } else { "malformed" },
            );
            match result {
                Ok(()) => {
                    trace!(
                        "Received valid transmission response from peer '{peer_ip}' for transmission '{}'",
                        self.format_transmission_id(transmission_id)
                    );
                    // Remove the transmission ID from the pending queue.
                    self.pending.remove(transmission_id, Some(transmission));
                }
                Err(err) => warn!("Failed to finish transmission response from peer '{peer_ip}': {err}"),
            };
        }
    }

    /// Sends the requested transmission to the specified peer.
    fn send_transmission_response(&self, peer_ip: SocketAddr, request: TransmissionRequest<N>) {
        let TransmissionRequest { transmission_id } = request;
        // Attempt to retrieve the transmission.
        if let Some(transmission) = self.get_transmission(transmission_id) {
            // Send the transmission response to the peer.
            let self_ = self.clone();
            self.spawn_until_shutdown(async move {
                self_.gateway.send(peer_ip, Event::TransmissionResponse((transmission_id, transmission).into())).await;
            });
        }
    }

    /// Spawns a task with the given future; it should only be used for long-running tasks.
    fn spawn<T: Future<Output = ()> + Send + 'static>(&self, future: T) {
        self.handles.lock().push(tokio::spawn(future));
    }

    /// Spawns a short-lived task with the given future. It is not tracked in `handles`, which is never
    /// pruned; instead, once the worker shuts down, it stops at its first await that is not ready, or
    /// never runs if it is spawned after that. As with a bare spawn, a panic in it is not reported.
    fn spawn_until_shutdown<T: Future<Output = ()> + Send + 'static>(&self, future: T) {
        spawn_until_cancelled(&self.shutdown, future);
    }

    /// Shuts down the worker.
    pub(crate) fn shut_down(&self) {
        trace!("Shutting down worker {}...", self.id);
        // Stop the short-lived tasks.
        self.shutdown.cancel();
        // Abort the tasks.
        self.handles.lock().iter().for_each(|handle| handle.abort());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        helpers::CALLBACK_EXPIRATION_IN_SECS,
        test_helpers::{sample_freeze_vote_transaction, sample_transaction, sample_vote_transaction},
    };
    use snarkos_node_bft_ledger_service::{
        AdmissionPolicy,
        BeginLedgerUpdateError,
        DeploymentsFrozen,
        LedgerService,
        LedgerUpdateService,
        ProofsDisabled,
        carries_proof,
        is_deployment,
    };
    use snarkos_node_bft_storage_service::BFTMemoryService;
    use snarkvm::{
        console::{network::Network, types::Field},
        ledger::{
            Block,
            CheckBlockError,
            PendingBlock,
            TransactionRootsStatus,
            committee::Committee,
            narwhal::{BatchCertificate, Transmission, TransmissionID},
            store::CommitmentsTreeError,
            test_helpers::{sample_deployment_transaction, sample_signed_execution_transaction},
        },
        prelude::{Address, ToBytes},
        synthesizer::process::aleo_protocol_controls::{FreezeWindow, ProtocolVote, ProtocolVoteMessage},
    };

    use bytes::Bytes;
    use mockall::mock;
    use rand::RngExt;
    use std::{io, ops::Range, time::Duration};

    type CurrentNetwork = snarkvm::prelude::MainnetV0;

    const ITERATIONS: usize = 100;

    const FREEZE: FreezeWindow = FreezeWindow { start: 20, end: 30 };
    const DISABLED: FreezeWindow = FreezeWindow { start: 20, end: u32::MAX };

    mock! {
        Gateway<N: Network> {}
        #[async_trait]
        impl<N:Network> Transport<N> for Gateway<N> {
            fn broadcast(&self, event: Event<N>);
            fn broadcast_until(&self, event: Event<N>, token: tokio_util::sync::CancellationToken);
            async fn send(&self, peer_ip: SocketAddr, event: Event<N>) -> Option<oneshot::Receiver<io::Result<()>>>;
        }
    }

    mock! {
        #[derive(Debug)]
        Ledger<N: Network> {}
        #[async_trait]
        impl<N: Network> LedgerService<N> for Ledger<N> {
            fn latest_round(&self) -> u64;
            fn latest_block_height(&self) -> u32;
            fn latest_block_hash(&self) -> N::BlockHash;
            fn is_puzzle_retired(&self) -> bool;
            fn is_solution_cutoff_reached(&self) -> bool;
            fn latest_block(&self) -> Block<N>;
            fn latest_restrictions_id(&self) -> Field<N>;
            fn latest_leader(&self) -> Option<(u64, Address<N>)>;
            fn update_latest_leader(&self, round: u64, leader: Address<N>);
            fn contains_block_height(&self, height: u32) -> bool;
            fn get_block_height(&self, hash: &N::BlockHash) -> Result<u32>;
            fn get_block_hash(&self, height: u32) -> Result<N::BlockHash>;
            fn get_block_round(&self, height: u32) -> Result<u64>;
            fn get_block(&self, height: u32) -> Result<Block<N>>;
            fn get_blocks(&self, heights: Range<u32>) -> Result<Vec<Block<N>>>;
            fn authority_pruned_below(&self) -> Result<Option<u32>>;
            fn get_solution(&self, solution_id: &SolutionID<N>) -> Result<Option<Solution<N>>>;
            fn get_unconfirmed_transaction(&self, transaction_id: N::TransactionID) -> Result<Option<Transaction<N>>>;
            fn get_batch_certificate(&self, certificate_id: &Field<N>) -> Result<BatchCertificate<N>>;
            fn current_committee(&self) -> Result<Committee<N>>;
            fn get_committee_for_round(&self, round: u64) -> Result<Committee<N>>;
            fn get_committee_lookback_for_round(&self, round: u64) -> Result<Committee<N>>;
            fn contains_certificate(&self, certificate_id: &Field<N>) -> Result<bool>;
            fn contains_transmission(&self, transmission_id: &TransmissionID<N>) -> Result<bool>;
            fn transaction_roots_status(
                &self,
                transaction: &Transaction<N>,
            ) -> Result<TransactionRootsStatus, CommitmentsTreeError<N>>;
            fn ensure_transmission_is_well_formed(
                &self,
                transmission_id: TransmissionID<N>,
                transmission: &mut Transmission<N>,
            ) -> Result<()>;
            async fn check_solution_basic(
                &self,
                solution_id: SolutionID<N>,
                solution: Data<Solution<N>>,
            ) -> Result<()>;
            async fn check_transaction_basic(
                &self,
                transaction_id: N::TransactionID,
                transaction: Transaction<N>,
            ) -> Result<()>;
            async fn check_fee(&self, transaction: Transaction<N>) -> Result<Transaction<N>>;
            fn contains_serial_number(&self, serial_number: &Field<N>) -> Result<bool>;
            fn check_block_subdag(&self, _block: Block<N>, _prefix: &[PendingBlock<N>]) -> Result<PendingBlock<N>, CheckBlockError<N>>;
            fn begin_ledger_update<'a>(&'a self) -> Result<Box<dyn LedgerUpdateService<N> + 'a>, BeginLedgerUpdateError>;
            fn transaction_spend_in_microcredits(&self, transaction: &Transaction<N>, consensus_version: ConsensusVersion) -> Result<u64>;
            fn is_stopped(&self) -> bool;
            fn admission_policy(&self) -> AdmissionPolicy;
            fn check_protocol_vote(&self, vote: &ProtocolVote<N>) -> Result<bool>;
        }
    }

    #[cfg_attr(not(shuttle), tokio::test)]
    async fn test_max_redundant_requests() {
        let num_nodes: u16 = CurrentNetwork::MAX_CERTIFICATES.first().unwrap().1;

        let rng = &mut TestRng::default();
        // Sample a committee.
        let committee =
            snarkvm::ledger::committee::test_helpers::sample_committee_for_round_and_size(0, num_nodes, rng);
        let committee_clone = committee.clone();
        // Setup the mock ledger.
        let mut mock_ledger = MockLedger::default();
        mock_ledger.expect_admission_policy().returning(AdmissionPolicy::default);
        mock_ledger.expect_current_committee().returning(move || Ok(committee.clone()));
        mock_ledger.expect_get_committee_lookback_for_round().returning(move |_| Ok(committee_clone.clone()));
        mock_ledger.expect_contains_transmission().returning(|_| Ok(false));
        mock_ledger.expect_check_solution_basic().returning(|_, _| Ok(()));
        let ledger: Arc<dyn LedgerService<CurrentNetwork>> = Arc::new(mock_ledger);

        // Ensure the maximum number of redundant requests is correct and consistent across iterations.
        assert_eq!(max_redundant_requests(ledger, 0).unwrap(), 6, "Update me if the formula changes");
    }

    #[cfg_attr(not(shuttle), tokio::test)]
    async fn test_process_transmission() {
        let rng = &mut TestRng::default();
        // Sample a committee.
        let committee = snarkvm::ledger::committee::test_helpers::sample_committee(rng);
        let committee_clone = committee.clone();
        // Setup the mock gateway and ledger.
        let gateway = MockGateway::default();
        let mut mock_ledger = MockLedger::default();
        mock_ledger.expect_admission_policy().returning(AdmissionPolicy::default);
        mock_ledger.expect_current_committee().returning(move || Ok(committee.clone()));
        mock_ledger.expect_get_committee_lookback_for_round().returning(move |_| Ok(committee_clone.clone()));
        mock_ledger.expect_contains_transmission().returning(|_| Ok(false));
        mock_ledger.expect_check_solution_basic().returning(|_, _| Ok(()));
        let ledger: Arc<dyn LedgerService<CurrentNetwork>> = Arc::new(mock_ledger);
        // Initialize the storage.
        let storage = Storage::<CurrentNetwork>::new(ledger.clone(), Arc::new(BFTMemoryService::new()), 1).unwrap();

        // Create the Worker.
        let worker = Worker::new(0, Arc::new(gateway), storage, ledger, Default::default()).unwrap();
        let data =
            |rng: &mut TestRng| Data::Buffer(Bytes::from((0..512).map(|_| rng.random::<u8>()).collect::<Vec<_>>()));
        let transmission_id = TransmissionID::Solution(
            rng.random::<u64>().into(),
            rng.random::<<CurrentNetwork as Network>::TransmissionChecksum>(),
        );
        let peer_ip = SocketAddr::from(([127, 0, 0, 1], 1234));
        let transmission = Transmission::Solution(data(rng));

        // Process the transmission.
        worker.process_transmission_from_peer(peer_ip, transmission_id, transmission.clone());
        assert!(worker.contains_transmission(transmission_id));
        assert!(worker.ready.read().contains(transmission_id));
        assert_eq!(worker.get_transmission(transmission_id), Some(transmission));
        // Take the transmission from the ready set.
        assert!(worker.ready.write().remove_front().is_some());
        assert!(!worker.ready.read().contains(transmission_id));
    }

    /// Returns a worker whose ledger reports the solution cutoff as given, and whose gateway
    /// accepts every request without answering it.
    fn worker_at_solution_cutoff(is_solution_cutoff_reached: bool, rng: &mut TestRng) -> Worker<CurrentNetwork> {
        // Sample a committee.
        let committee = snarkvm::ledger::committee::test_helpers::sample_committee(rng);
        let committee_clone = committee.clone();
        // Setup the mock gateway and ledger.
        let mut gateway = MockGateway::default();
        gateway.expect_send().returning(|_, _| {
            let (_tx, rx) = oneshot::channel();
            Some(rx)
        });
        let mut mock_ledger = MockLedger::default();
        mock_ledger.expect_current_committee().returning(move || Ok(committee.clone()));
        mock_ledger.expect_get_committee_lookback_for_round().returning(move |_| Ok(committee_clone.clone()));
        mock_ledger.expect_contains_transmission().returning(|_| Ok(false));
        mock_ledger.expect_ensure_transmission_is_well_formed().returning(|_, _| Ok(()));
        // The worker follows the solution cutoff alone: the ledger does not expect `is_puzzle_retired`.
        mock_ledger.expect_is_solution_cutoff_reached().returning(move || is_solution_cutoff_reached);
        let ledger: Arc<dyn LedgerService<CurrentNetwork>> = Arc::new(mock_ledger);
        // Initialize the storage.
        let storage = Storage::<CurrentNetwork>::new(ledger.clone(), Arc::new(BFTMemoryService::new()), 1).unwrap();

        // Create the Worker.
        Worker::new(0, Arc::new(gateway), storage, ledger, Default::default()).unwrap()
    }

    /// Returns a random solution transmission ID.
    fn sample_solution_transmission_id(rng: &mut TestRng) -> TransmissionID<CurrentNetwork> {
        TransmissionID::Solution(
            rng.random::<u64>().into(),
            rng.random::<<CurrentNetwork as Network>::TransmissionChecksum>(),
        )
    }

    /// Returns random bytes in place of a solution.
    fn sample_solution_data(rng: &mut TestRng) -> Data<Solution<CurrentNetwork>> {
        Data::Buffer(Bytes::from((0..512).map(|_| rng.random::<u8>()).collect::<Vec<_>>()))
    }

    /// Returns a random transaction transmission ID.
    fn sample_transaction_transmission_id(rng: &mut TestRng) -> TransmissionID<CurrentNetwork> {
        TransmissionID::Transaction(
            <CurrentNetwork as Network>::TransactionID::default(),
            rng.random::<<CurrentNetwork as Network>::TransmissionChecksum>(),
        )
    }

    /// Waits until the worker has a pending request for the given transmission ID.
    async fn wait_for_pending_request(
        worker: &Worker<CurrentNetwork>,
        transmission_id: TransmissionID<CurrentNetwork>,
    ) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !worker.pending.contains(transmission_id) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    /// Before the solution cutoff, a solution ID from a worker ping is fetched.
    #[cfg_attr(not(shuttle), tokio::test)]
    async fn test_process_transmission_id_from_ping_fetches_solutions_before_the_solution_cutoff() {
        let rng = &mut TestRng::default();
        let worker = worker_at_solution_cutoff(false, rng);
        let peer_ip = SocketAddr::from(([127, 0, 0, 1], 1234));
        let solution_id = sample_solution_transmission_id(rng);

        worker.process_transmission_id_from_ping(peer_ip, solution_id);
        wait_for_pending_request(&worker, solution_id).await;
    }

    /// From the solution cutoff, a solution ID from a worker ping is not fetched, while a transaction ID still is.
    #[cfg_attr(not(shuttle), tokio::test)]
    async fn test_process_transmission_id_from_ping_skips_solutions_from_the_solution_cutoff() {
        let rng = &mut TestRng::default();
        let worker = worker_at_solution_cutoff(true, rng);
        let peer_ip = SocketAddr::from(([127, 0, 0, 1], 1234));
        let solution_id = sample_solution_transmission_id(rng);
        let transaction_id = sample_transaction_transmission_id(rng);

        // Process the solution ID first. The transaction ID's fetch shows when both have been handled.
        worker.process_transmission_id_from_ping(peer_ip, solution_id);
        worker.process_transmission_id_from_ping(peer_ip, transaction_id);
        wait_for_pending_request(&worker, transaction_id).await;
        assert!(!worker.pending.contains(solution_id));
    }

    /// A solution whose fetch a worker ping began before the solution cutoff is not queued once the
    /// cutoff is reached. The solution of a peer's batch still is, as a validator signs such a
    /// batch until V25 and has to hold its transmissions.
    #[cfg_attr(not(shuttle), tokio::test)]
    async fn test_process_transmission_from_ping_drops_solutions_from_the_solution_cutoff() {
        let rng = &mut TestRng::default();
        let peer_ip = SocketAddr::from(([127, 0, 0, 1], 1234));

        // Before the cutoff, the solution is queued.
        let worker = worker_at_solution_cutoff(false, rng);
        let solution_id = sample_solution_transmission_id(rng);
        worker.process_transmission_from_ping(peer_ip, solution_id, Transmission::Solution(sample_solution_data(rng)));
        assert!(worker.ready.read().contains(solution_id));

        // From the cutoff, the solution from a worker ping is dropped.
        let worker = worker_at_solution_cutoff(true, rng);
        let solution_id = sample_solution_transmission_id(rng);
        worker.process_transmission_from_ping(peer_ip, solution_id, Transmission::Solution(sample_solution_data(rng)));
        assert!(!worker.ready.read().contains(solution_id));
        assert_eq!(worker.num_transmissions(), 0);

        // The solution of a peer's batch is kept.
        let solution_id = sample_solution_transmission_id(rng);
        let solution = Transmission::Solution(sample_solution_data(rng));
        worker.process_transmission_from_peer(peer_ip, solution_id, solution.clone());
        assert_eq!(worker.get_transmission(solution_id), Some(solution));
    }

    /// From the solution cutoff, a worker still fetches a solution on request, as it has to for
    /// the solutions of a certified batch.
    #[cfg_attr(not(shuttle), tokio::test)]
    async fn test_get_or_fetch_solution_from_the_solution_cutoff() {
        let rng = &mut TestRng::default();
        let worker = worker_at_solution_cutoff(true, rng);
        let peer_ip = SocketAddr::from(([127, 0, 0, 1], 1234));
        let solution_id = sample_solution_transmission_id(rng);
        let solution = Transmission::Solution(sample_solution_data(rng));

        // Request the solution from the peer.
        let worker_ = worker.clone();
        let fetch = tokio::spawn(async move { worker_.get_or_fetch_transmission(peer_ip, solution_id).await });
        wait_for_pending_request(&worker, solution_id).await;
        // Fake the transmission response.
        worker.finish_transmission_request(peer_ip, TransmissionResponse {
            transmission_id: solution_id,
            transmission: solution.clone(),
        });
        // The solution was fetched.
        assert_eq!(fetch.await.unwrap().unwrap(), (solution_id, solution));
        assert!(!worker.pending.contains(solution_id));
    }

    #[cfg_attr(not(shuttle), tokio::test)]
    async fn test_process_transmission_from_ping_respects_capacity() {
        let rng = &mut TestRng::default();
        // Sample a committee.
        let committee = snarkvm::ledger::committee::test_helpers::sample_committee(rng);
        let committee_clone = committee.clone();
        // Setup the mock gateway and ledger.
        let gateway = MockGateway::default();
        let mut mock_ledger = MockLedger::default();
        mock_ledger.expect_admission_policy().returning(AdmissionPolicy::default);
        mock_ledger.expect_current_committee().returning(move || Ok(committee.clone()));
        mock_ledger.expect_get_committee_lookback_for_round().returning(move |_| Ok(committee_clone.clone()));
        mock_ledger.expect_contains_transmission().returning(|_| Ok(false));
        mock_ledger.expect_is_solution_cutoff_reached().returning(|| false);
        let ledger: Arc<dyn LedgerService<CurrentNetwork>> = Arc::new(mock_ledger);
        // Initialize the storage.
        let storage = Storage::<CurrentNetwork>::new(ledger.clone(), Arc::new(BFTMemoryService::new()), 1).unwrap();

        // Create the Worker.
        let worker = Worker::new(0, Arc::new(gateway), storage, ledger, Default::default()).unwrap();
        let data =
            |rng: &mut TestRng| Data::Buffer(Bytes::from((0..512).map(|_| rng.random::<u8>()).collect::<Vec<_>>()));
        let peer_ip = SocketAddr::from(([127, 0, 0, 1], 1234));

        // Emulate the asynchronous worker-ping fetch path inserting far more transmissions than the
        // per-worker limit. Each fetched transmission is inserted via `process_transmission_from_ping`,
        // exactly as it would be when a `send_transmission_request` future resolves. Without an insertion
        // time capacity check, the TOCTOU in `process_transmission_id_from_ping` lets these accumulate
        // without bound.
        let num_to_insert = Worker::<CurrentNetwork>::MAX_TRANSMISSIONS_PER_WORKER * 4;
        for _ in 0..num_to_insert {
            let transmission_id = TransmissionID::Solution(
                rng.random::<u64>().into(),
                rng.random::<<CurrentNetwork as Network>::TransmissionChecksum>(),
            );
            let transmission = Transmission::Solution(data(rng));
            worker.process_transmission_from_ping(peer_ip, transmission_id, transmission);
        }

        // The worker-ping path must not grow the ready queue beyond the per-worker limit.
        // At most one extra transmission is tolerated (the insertion that crosses the boundary).
        assert!(
            worker.num_transmissions() <= Worker::<CurrentNetwork>::MAX_TRANSMISSIONS_PER_WORKER + 1,
            "ready queue exceeded the per-worker limit: {} > {}",
            worker.num_transmissions(),
            Worker::<CurrentNetwork>::MAX_TRANSMISSIONS_PER_WORKER + 1,
        );
    }

    #[cfg_attr(not(shuttle), tokio::test)]
    async fn test_process_transmission_from_peer_ignores_capacity() {
        let rng = &mut TestRng::default();
        // Sample a committee.
        let committee = snarkvm::ledger::committee::test_helpers::sample_committee(rng);
        let committee_clone = committee.clone();
        // Setup the mock gateway and ledger.
        let gateway = MockGateway::default();
        let mut mock_ledger = MockLedger::default();
        mock_ledger.expect_admission_policy().returning(AdmissionPolicy::default);
        mock_ledger.expect_current_committee().returning(move || Ok(committee.clone()));
        mock_ledger.expect_get_committee_lookback_for_round().returning(move |_| Ok(committee_clone.clone()));
        mock_ledger.expect_contains_transmission().returning(|_| Ok(false));
        let ledger: Arc<dyn LedgerService<CurrentNetwork>> = Arc::new(mock_ledger);
        // Initialize the storage.
        let storage = Storage::<CurrentNetwork>::new(ledger.clone(), Arc::new(BFTMemoryService::new()), 1).unwrap();

        // Create the Worker.
        let worker = Worker::new(0, Arc::new(gateway), storage, ledger, Default::default()).unwrap();
        let data =
            |rng: &mut TestRng| Data::Buffer(Bytes::from((0..512).map(|_| rng.random::<u8>()).collect::<Vec<_>>()));
        let peer_ip = SocketAddr::from(([127, 0, 0, 1], 1234));

        // The batch-materialization path (`process_transmission_from_peer`) must retain every
        // transmission, even beyond the per-worker limit, so the node never signs a peer's batch
        // whose transmissions it does not hold.
        let num_to_insert = Worker::<CurrentNetwork>::MAX_TRANSMISSIONS_PER_WORKER * 4;
        for _ in 0..num_to_insert {
            let transmission_id = TransmissionID::Solution(
                rng.random::<u64>().into(),
                rng.random::<<CurrentNetwork as Network>::TransmissionChecksum>(),
            );
            let transmission = Transmission::Solution(data(rng));
            worker.process_transmission_from_peer(peer_ip, transmission_id, transmission);
        }

        // Every transmission was retained.
        assert_eq!(worker.num_transmissions(), num_to_insert);
    }

    #[cfg_attr(not(shuttle), tokio::test)]
    async fn test_send_transmission() {
        let rng = &mut TestRng::default();
        // Sample a committee.
        let committee = snarkvm::ledger::committee::test_helpers::sample_committee(rng);
        let committee_clone = committee.clone();
        // Setup the mock gateway and ledger.
        let mut gateway = MockGateway::default();
        gateway.expect_send().returning(|_, _| {
            let (_tx, rx) = oneshot::channel();
            Some(rx)
        });
        let mut mock_ledger = MockLedger::default();
        mock_ledger.expect_admission_policy().returning(AdmissionPolicy::default);
        mock_ledger.expect_current_committee().returning(move || Ok(committee.clone()));
        mock_ledger.expect_get_committee_lookback_for_round().returning(move |_| Ok(committee_clone.clone()));
        mock_ledger.expect_ensure_transmission_is_well_formed().returning(|_, _| Ok(()));
        let ledger: Arc<dyn LedgerService<CurrentNetwork>> = Arc::new(mock_ledger);
        // Initialize the storage.
        let storage = Storage::<CurrentNetwork>::new(ledger.clone(), Arc::new(BFTMemoryService::new()), 1).unwrap();

        // Create the Worker.
        let worker = Worker::new(0, Arc::new(gateway), storage, ledger, Default::default()).unwrap();
        let transmission_id = TransmissionID::Solution(
            rng.random::<u64>().into(),
            rng.random::<<CurrentNetwork as Network>::TransmissionChecksum>(),
        );
        let worker_ = worker.clone();
        let peer_ip = SocketAddr::from(([127, 0, 0, 1], 1234));
        let _ = worker_.send_transmission_request(peer_ip, transmission_id).await;
        assert!(worker.pending.contains(transmission_id));
        let peer_ip = SocketAddr::from(([127, 0, 0, 1], 1234));
        // Fake the transmission response.
        worker.finish_transmission_request(peer_ip, TransmissionResponse {
            transmission_id,
            transmission: Transmission::Solution(Data::Buffer(Bytes::from(vec![0; 512]))),
        });
        // Check the transmission was removed from the pending set.
        assert!(!worker.pending.contains(transmission_id));
    }

    #[cfg_attr(not(shuttle), tokio::test)]
    async fn test_process_solution_ok() {
        let rng = &mut TestRng::default();
        // Sample a committee.
        let committee = snarkvm::ledger::committee::test_helpers::sample_committee(rng);
        let committee_clone = committee.clone();
        // Setup the mock gateway and ledger.
        let mut gateway = MockGateway::default();
        gateway.expect_send().returning(|_, _| {
            let (_tx, rx) = oneshot::channel();
            Some(rx)
        });
        let mut mock_ledger = MockLedger::default();
        mock_ledger.expect_admission_policy().returning(AdmissionPolicy::default);
        mock_ledger.expect_current_committee().returning(move || Ok(committee.clone()));
        mock_ledger.expect_get_committee_lookback_for_round().returning(move |_| Ok(committee_clone.clone()));
        mock_ledger.expect_contains_transmission().returning(|_| Ok(false));
        mock_ledger.expect_check_solution_basic().returning(|_, _| Ok(()));
        mock_ledger.expect_is_solution_cutoff_reached().returning(|| false);
        let ledger: Arc<dyn LedgerService<CurrentNetwork>> = Arc::new(mock_ledger);
        // Initialize the storage.
        let storage = Storage::<CurrentNetwork>::new(ledger.clone(), Arc::new(BFTMemoryService::new()), 1).unwrap();

        // Create the Worker.
        let worker = Worker::new(0, Arc::new(gateway), storage, ledger, Default::default()).unwrap();
        let solution = Data::Buffer(Bytes::from((0..512).map(|_| rng.random::<u8>()).collect::<Vec<_>>()));
        let solution_id = rng.random::<u64>().into();
        let solution_checksum = solution.to_checksum::<CurrentNetwork>().unwrap();
        let transmission_id = TransmissionID::Solution(solution_id, solution_checksum);
        let worker_ = worker.clone();
        let peer_ip = SocketAddr::from(([127, 0, 0, 1], 1234));
        let _ = worker_.send_transmission_request(peer_ip, transmission_id).await;
        assert!(worker.pending.contains(transmission_id));
        let result = worker.process_unconfirmed_solution(solution_id, solution).await;
        assert!(result.is_ok());
        assert!(!worker.pending.contains(transmission_id));
        assert!(worker.ready.read().contains(transmission_id));
    }

    #[cfg_attr(not(shuttle), tokio::test)]
    async fn test_process_solution_nok() {
        let rng = &mut TestRng::default();
        // Sample a committee.
        let committee = snarkvm::ledger::committee::test_helpers::sample_committee(rng);
        let committee_clone = committee.clone();
        // Setup the mock gateway and ledger.
        let mut gateway = MockGateway::default();
        gateway.expect_send().returning(|_, _| {
            let (_tx, rx) = oneshot::channel();
            Some(rx)
        });
        let mut mock_ledger = MockLedger::default();
        mock_ledger.expect_admission_policy().returning(AdmissionPolicy::default);
        mock_ledger.expect_current_committee().returning(move || Ok(committee.clone()));
        mock_ledger.expect_get_committee_lookback_for_round().returning(move |_| Ok(committee_clone.clone()));
        mock_ledger.expect_contains_transmission().returning(|_| Ok(false));
        mock_ledger.expect_check_solution_basic().returning(|_, _| Err(anyhow!("")));
        mock_ledger.expect_is_solution_cutoff_reached().returning(|| false);
        let ledger: Arc<dyn LedgerService<CurrentNetwork>> = Arc::new(mock_ledger);
        // Initialize the storage.
        let storage = Storage::<CurrentNetwork>::new(ledger.clone(), Arc::new(BFTMemoryService::new()), 1).unwrap();

        // Create the Worker.
        let worker = Worker::new(0, Arc::new(gateway), storage, ledger, Default::default()).unwrap();
        let solution_id = rng.random::<u64>().into();
        let solution = Data::Buffer(Bytes::from((0..512).map(|_| rng.random::<u8>()).collect::<Vec<_>>()));
        let checksum = solution.to_checksum::<CurrentNetwork>().unwrap();
        let transmission_id = TransmissionID::Solution(solution_id, checksum);
        let worker_ = worker.clone();
        let peer_ip = SocketAddr::from(([127, 0, 0, 1], 1234));
        let _ = worker_.send_transmission_request(peer_ip, transmission_id).await;
        assert!(worker.pending.contains(transmission_id));
        let result = worker.process_unconfirmed_solution(solution_id, solution).await;
        assert!(result.is_err());
        assert!(!worker.pending.contains(transmission_id));
        assert!(!worker.ready.read().contains(transmission_id));
    }

    /// From the solution cutoff, a solution is not added to the ready queue, but it still resolves a pending request.
    #[cfg_attr(not(shuttle), tokio::test)]
    async fn test_process_solution_from_the_solution_cutoff() {
        let rng = &mut TestRng::default();
        // The ledger does not expect `check_solution_basic`: the solution is refused before it is checked.
        let worker = worker_at_solution_cutoff(true, rng);
        let solution = sample_solution_data(rng);
        let solution_id = rng.random::<u64>().into();
        let solution_checksum = solution.to_checksum::<CurrentNetwork>().unwrap();
        let transmission_id = TransmissionID::Solution(solution_id, solution_checksum);
        let peer_ip = SocketAddr::from(([127, 0, 0, 1], 1234));
        let _ = worker.send_transmission_request(peer_ip, transmission_id).await;
        assert!(worker.pending.contains(transmission_id));
        let result = worker.process_unconfirmed_solution(solution_id, solution).await;
        assert!(result.is_err());
        assert!(!worker.pending.contains(transmission_id));
        assert!(!worker.ready.read().contains(transmission_id));
    }

    #[cfg_attr(not(shuttle), tokio::test)]
    async fn test_process_transaction_ok() {
        let rng = &mut TestRng::default();
        // Sample a committee.
        let committee = snarkvm::ledger::committee::test_helpers::sample_committee(rng);
        let committee_clone = committee.clone();
        // Setup the mock gateway and ledger.
        let mut gateway = MockGateway::default();
        gateway.expect_send().returning(|_, _| {
            let (_tx, rx) = oneshot::channel();
            Some(rx)
        });
        let mut mock_ledger = MockLedger::default();
        mock_ledger.expect_admission_policy().returning(AdmissionPolicy::default);
        mock_ledger.expect_current_committee().returning(move || Ok(committee.clone()));
        mock_ledger.expect_get_committee_lookback_for_round().returning(move |_| Ok(committee_clone.clone()));
        mock_ledger.expect_contains_transmission().returning(|_| Ok(false));
        mock_ledger.expect_check_transaction_basic().returning(|_, _| Ok(()));
        let ledger: Arc<dyn LedgerService<CurrentNetwork>> = Arc::new(mock_ledger);
        // Initialize the storage.
        let storage = Storage::<CurrentNetwork>::new(ledger.clone(), Arc::new(BFTMemoryService::new()), 1).unwrap();

        // Create the Worker.
        let worker = Worker::new(0, Arc::new(gateway), storage, ledger, Default::default()).unwrap();
        let transaction = sample_transaction(rng);
        let transaction_id = transaction.id();
        let transaction_data = Data::Object(transaction);
        let checksum = transaction_data.to_checksum::<CurrentNetwork>().unwrap();
        let transmission_id = TransmissionID::Transaction(transaction_id, checksum);
        let worker_ = worker.clone();
        let peer_ip = SocketAddr::from(([127, 0, 0, 1], 1234));
        let _ = worker_.send_transmission_request(peer_ip, transmission_id).await;
        assert!(worker.pending.contains(transmission_id));
        let result = worker.process_unconfirmed_transaction(transaction_id, transaction_data).await;
        assert!(result.is_ok());
        assert!(!worker.pending.contains(transmission_id));
        assert!(worker.ready.read().contains(transmission_id));
    }

    #[cfg_attr(not(shuttle), tokio::test)]
    async fn test_process_transaction_nok() {
        let mut rng = &mut TestRng::default();
        // Sample a committee.
        let committee = snarkvm::ledger::committee::test_helpers::sample_committee(rng);
        let committee_clone = committee.clone();
        // Setup the mock gateway and ledger.
        let mut gateway = MockGateway::default();
        gateway.expect_send().returning(|_, _| {
            let (_tx, rx) = oneshot::channel();
            Some(rx)
        });
        let mut mock_ledger = MockLedger::default();
        mock_ledger.expect_current_committee().returning(move || Ok(committee.clone()));
        mock_ledger.expect_get_committee_lookback_for_round().returning(move |_| Ok(committee_clone.clone()));
        mock_ledger.expect_contains_transmission().returning(|_| Ok(false));
        mock_ledger.expect_check_transaction_basic().returning(|_, _| Err(anyhow!("")));
        // The random transaction below reads as a deployment if its second byte is zero.
        mock_ledger.expect_admission_policy().returning(AdmissionPolicy::default);
        let ledger: Arc<dyn LedgerService<CurrentNetwork>> = Arc::new(mock_ledger);
        // Initialize the storage.
        let storage = Storage::<CurrentNetwork>::new(ledger.clone(), Arc::new(BFTMemoryService::new()), 1).unwrap();

        // Create the Worker.
        let worker = Worker::new(0, Arc::new(gateway), storage, ledger, Default::default()).unwrap();
        let transaction_id: <CurrentNetwork as Network>::TransactionID = Field::<CurrentNetwork>::rand(&mut rng).into();
        let transaction = Data::Buffer(Bytes::from((0..512).map(|_| rng.random::<u8>()).collect::<Vec<_>>()));
        let checksum = transaction.to_checksum::<CurrentNetwork>().unwrap();
        let transmission_id = TransmissionID::Transaction(transaction_id, checksum);
        let worker_ = worker.clone();
        let peer_ip = SocketAddr::from(([127, 0, 0, 1], 1234));
        let _ = worker_.send_transmission_request(peer_ip, transmission_id).await;
        assert!(worker.pending.contains(transmission_id));
        let result = worker.process_unconfirmed_transaction(transaction_id, transaction).await;
        assert!(result.is_err());
        assert!(!worker.pending.contains(transmission_id));
        assert!(!worker.ready.read().contains(transmission_id));
    }

    #[cfg_attr(not(shuttle), tokio::test)]
    async fn test_deployments_frozen() {
        let rng = &mut TestRng::default();
        // Sample a committee.
        let committee = snarkvm::ledger::committee::test_helpers::sample_committee(rng);
        let committee_clone = committee.clone();
        // Setup the mock gateway and a ledger that reports a deployment freeze.
        let gateway = MockGateway::default();
        let mut mock_ledger = MockLedger::default();
        mock_ledger.expect_current_committee().returning(move || Ok(committee.clone()));
        mock_ledger.expect_get_committee_lookback_for_round().returning(move |_| Ok(committee_clone.clone()));
        mock_ledger.expect_contains_transmission().returning(|_| Ok(false));
        mock_ledger.expect_admission_policy().returning(|| AdmissionPolicy::deployments_frozen(FREEZE));
        // A frozen deployment is turned away before its fee or proofs are checked.
        mock_ledger.expect_check_transaction_basic().never();
        let ledger: Arc<dyn LedgerService<CurrentNetwork>> = Arc::new(mock_ledger);
        // Initialize the storage.
        let storage = Storage::<CurrentNetwork>::new(ledger.clone(), Arc::new(BFTMemoryService::new()), 1).unwrap();

        // Create the Worker.
        let worker = Worker::new(0, Arc::new(gateway), storage, ledger, Default::default()).unwrap();
        let deployment = sample_deployment_transaction(2, 0, false, true, rng);
        let transaction_id = deployment.id();
        // Use the serialized form, as a deployment arrives from a peer.
        let deployment = Data::Buffer(deployment.to_bytes_le().unwrap().into());
        let checksum = deployment.to_checksum::<CurrentNetwork>().unwrap();
        let transmission_id = TransmissionID::Transaction(transaction_id, checksum);
        let peer_ip = SocketAddr::from(([127, 0, 0, 1], 1234));

        // The node's own memory pool (fed by REST and by peers through `Consensus`) refuses it.
        let error = worker.process_unconfirmed_transaction(transaction_id, deployment.clone()).await.unwrap_err();
        assert!(error.to_string().contains("frozen") && error.to_string().contains("30"), "{error}");
        assert!(!worker.ready.read().contains(transmission_id));

        // A deployment fetched after a worker ping is dropped.
        worker.process_transmission_from_ping(peer_ip, transmission_id, Transmission::Transaction(deployment.clone()));
        assert!(!worker.ready.read().contains(transmission_id));

        // A deployment in a peer's batch proposal is still stored, so this node never refuses to sign over it.
        worker.process_transmission_from_peer(peer_ip, transmission_id, Transmission::Transaction(deployment.clone()));
        assert!(worker.ready.read().contains(transmission_id));
        // Submitted again through the memory pool, the deployment is reported as already held, not refused.
        assert!(!worker.process_unconfirmed_transaction(transaction_id, deployment).await.unwrap());
    }

    /// A signed execution is not a deployment: the worker admits it during a deployment freeze, on
    /// the ledger's check, from the memory pool and from a worker ping.
    #[cfg_attr(not(shuttle), tokio::test)]
    async fn test_signed_executions_are_admitted_during_a_deployment_freeze() {
        let rng = &mut TestRng::default();
        // Sample a committee.
        let committee = snarkvm::ledger::committee::test_helpers::sample_committee(rng);
        let committee_clone = committee.clone();
        // Setup the mock gateway and a ledger that reports a deployment freeze and accepts every check.
        let gateway = MockGateway::default();
        let mut mock_ledger = MockLedger::default();
        mock_ledger.expect_current_committee().returning(move || Ok(committee.clone()));
        mock_ledger.expect_get_committee_lookback_for_round().returning(move |_| Ok(committee_clone.clone()));
        mock_ledger.expect_contains_transmission().returning(|_| Ok(false));
        mock_ledger.expect_admission_policy().returning(|| AdmissionPolicy::deployments_frozen(FREEZE));
        mock_ledger.expect_check_transaction_basic().times(1).returning(|_, _| Ok(()));
        let ledger: Arc<dyn LedgerService<CurrentNetwork>> = Arc::new(mock_ledger);
        // Initialize the storage.
        let storage = Storage::<CurrentNetwork>::new(ledger.clone(), Arc::new(BFTMemoryService::new()), 1).unwrap();

        // Create the Worker.
        let worker = Worker::new(0, Arc::new(gateway), storage, ledger, Default::default()).unwrap();
        let signed_execution = sample_signed_execution_transaction(rng);
        let transaction_id = signed_execution.id();
        // Use the serialized form, as a transaction arrives from a peer.
        let signed_execution = Data::Buffer(signed_execution.to_bytes_le().unwrap().into());
        assert!(!is_deployment(&signed_execution));
        let checksum = signed_execution.to_checksum::<CurrentNetwork>().unwrap();
        let transmission_id = TransmissionID::Transaction(transaction_id, checksum);
        let peer_ip = SocketAddr::from(([127, 0, 0, 1], 1234));

        // The node's own memory pool admits it, on the ledger's check.
        assert!(worker.process_unconfirmed_transaction(transaction_id, signed_execution.clone()).await.unwrap());
        assert!(worker.ready.read().contains(transmission_id));
        // Submitted again, it is reported as already held.
        assert!(!worker.process_unconfirmed_transaction(transaction_id, signed_execution.clone()).await.unwrap());

        // A signed execution fetched after a worker ping is kept.
        assert_eq!(worker.remove_front().map(|(id, _)| id), Some(transmission_id));
        assert!(!worker.ready.read().contains(transmission_id));
        worker.process_transmission_from_ping(peer_ip, transmission_id, Transmission::Transaction(signed_execution));
        assert!(worker.ready.read().contains(transmission_id));
    }

    /// Has `policy` take effect after the first `admitting_reads` reads of the policy, sends the transaction
    /// to the worker's local admission, and checks that it is turned away after `expected_checks` checks.
    /// Returns the refusal.
    async fn check_vote_passes_during_admission(
        transaction: Transaction<CurrentNetwork>,
        policy: AdmissionPolicy,
        admitting_reads: usize,
        expected_checks: usize,
    ) -> anyhow::Error {
        let rng = &mut TestRng::default();
        // Sample a committee.
        let committee = snarkvm::ledger::committee::test_helpers::sample_committee(rng);
        let committee_clone = committee.clone();
        // Setup the mock gateway and a ledger whose policy changes to a freeze after some reads.
        let gateway = MockGateway::default();
        let mut mock_ledger = MockLedger::default();
        mock_ledger.expect_current_committee().returning(move || Ok(committee.clone()));
        mock_ledger.expect_get_committee_lookback_for_round().returning(move |_| Ok(committee_clone.clone()));
        mock_ledger.expect_contains_transmission().returning(|_| Ok(false));
        let reads = std::sync::atomic::AtomicUsize::new(0);
        mock_ledger.expect_admission_policy().returning(move || {
            match reads.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < admitting_reads {
                true => AdmissionPolicy::default(),
                false => policy,
            }
        });
        mock_ledger.expect_check_transaction_basic().times(expected_checks).returning(|_, _| Ok(()));
        let ledger: Arc<dyn LedgerService<CurrentNetwork>> = Arc::new(mock_ledger);
        // Initialize the storage.
        let storage = Storage::<CurrentNetwork>::new(ledger.clone(), Arc::new(BFTMemoryService::new()), 1).unwrap();

        // Create the Worker.
        let worker = Worker::new(0, Arc::new(gateway), storage, ledger, Default::default()).unwrap();
        let transaction_id = transaction.id();
        let transaction = Data::Buffer(transaction.to_bytes_le().unwrap().into());
        let checksum = transaction.to_checksum::<CurrentNetwork>().unwrap();
        let transmission_id = TransmissionID::Transaction(transaction_id, checksum);

        let error = worker.process_unconfirmed_transaction(transaction_id, transaction).await.unwrap_err();
        assert!(!worker.ready.read().contains(transmission_id));
        error
    }

    /// Checks that a freeze that passes after `admitting_reads` reads of the policy turns a deployment away.
    async fn check_freeze_passes_during_admission(admitting_reads: usize, expected_checks: usize) {
        let deployment = sample_deployment_transaction(2, 0, false, true, &mut TestRng::default());
        let policy = AdmissionPolicy::deployments_frozen(FREEZE);
        let error = check_vote_passes_during_admission(deployment, policy, admitting_reads, expected_checks).await;
        assert!(DeploymentsFrozen::is_in(&error), "{error}");
        assert!(error.to_string().contains("frozen") && error.to_string().contains("30"), "{error}");
    }

    /// A freeze that passes after the worker's first read, while the deployment waits to be deserialized
    /// or for a thread, keeps the deployment from being checked.
    #[cfg_attr(not(shuttle), tokio::test)]
    async fn test_deployment_freeze_passes_before_check() {
        check_freeze_passes_during_admission(1, 0).await;
    }

    /// A freeze that passes while the deployment is checked keeps it out of the ready queue.
    #[cfg_attr(not(shuttle), tokio::test)]
    async fn test_deployment_freeze_passes_during_check() {
        check_freeze_passes_during_admission(2, 1).await;
    }

    /// While proofs are disabled, the worker turns a deployment, an execution and a fee transaction away,
    /// from its memory pool and from a worker ping, before it deserializes or checks them. It stores one
    /// from a peer's batch proposal, and does not verify it.
    #[cfg_attr(not(shuttle), tokio::test)]
    async fn test_proofs_disabled() {
        let rng = &mut TestRng::default();
        // Sample a committee.
        let committee = snarkvm::ledger::committee::test_helpers::sample_committee(rng);
        let committee_clone = committee.clone();
        // Setup the mock gateway and a ledger that reports disabled proofs.
        let gateway = MockGateway::default();
        let mut mock_ledger = MockLedger::default();
        mock_ledger.expect_current_committee().returning(move || Ok(committee.clone()));
        mock_ledger.expect_get_committee_lookback_for_round().returning(move |_| Ok(committee_clone.clone()));
        mock_ledger.expect_contains_transmission().returning(|_| Ok(false));
        mock_ledger.expect_admission_policy().returning(|| AdmissionPolicy::proofs_disabled(DISABLED));
        // No proof is checked: not on admission, and not for an execution in a peer's batch proposal.
        mock_ledger.expect_check_transaction_basic().never();
        let ledger: Arc<dyn LedgerService<CurrentNetwork>> = Arc::new(mock_ledger);
        // Initialize the storage.
        let storage = Storage::<CurrentNetwork>::new(ledger.clone(), Arc::new(BFTMemoryService::new()), 1).unwrap();

        // Create the Worker.
        let worker = Worker::new(0, Arc::new(gateway), storage, ledger, Default::default()).unwrap();
        let peer_ip = SocketAddr::from(([127, 0, 0, 1], 1234));
        let execution = sample_transaction(rng);
        for transaction in [
            sample_deployment_transaction(2, 0, false, true, rng),
            execution.clone(),
            snarkvm::ledger::test_helpers::sample_fee_public_transaction(rng),
        ] {
            let transaction_id = transaction.id();
            // Use the serialized form, as a transaction arrives from a peer. The bytes after the version and
            // the variant are not a transaction, so the worker fails if it deserializes them.
            let mut bytes = transaction.to_bytes_le().unwrap();
            bytes.truncate(2);
            bytes.extend([0xff; 64]);
            let transaction = Data::Buffer(bytes.into());
            assert!(carries_proof(&transaction));
            let checksum = transaction.to_checksum::<CurrentNetwork>().unwrap();
            let transmission_id = TransmissionID::Transaction(transaction_id, checksum);

            // The node's own memory pool (fed by REST and by peers through `Consensus`) refuses it.
            let error = worker.process_unconfirmed_transaction(transaction_id, transaction.clone()).await.unwrap_err();
            assert!(ProofsDisabled::is_in(&error), "{error}");
            assert!(!worker.ready.read().contains(transmission_id));

            // One fetched after a worker ping is dropped.
            worker.process_transmission_from_ping(
                peer_ip,
                transmission_id,
                Transmission::Transaction(transaction.clone()),
            );
            assert!(!worker.ready.read().contains(transmission_id));

            // One in a peer's batch proposal is still stored, so this node never refuses to sign over it.
            worker.process_transmission_from_peer(
                peer_ip,
                transmission_id,
                Transmission::Transaction(transaction.clone()),
            );
            assert!(worker.ready.read().contains(transmission_id));
            // Submitted again through the memory pool, it is reported as already held, not refused.
            assert!(!worker.process_unconfirmed_transaction(transaction_id, transaction).await.unwrap());
        }

        // A deserialized execution in a peer's batch proposal is stored, and is not verified.
        let transaction_id = execution.id();
        let execution = Data::Object(execution);
        let transmission_id =
            TransmissionID::Transaction(transaction_id, execution.to_checksum::<CurrentNetwork>().unwrap());
        worker.process_transmission_from_peer(peer_ip, transmission_id, Transmission::Transaction(execution));
        assert!(worker.ready.read().contains(transmission_id));
    }

    /// A signed execution carries no proof: the worker admits it while proofs are disabled, on the
    /// ledger's check, from the memory pool and from a worker ping, and does not read the policy for it.
    #[cfg_attr(not(shuttle), tokio::test)]
    async fn test_signed_executions_are_admitted_while_proofs_are_disabled() {
        let rng = &mut TestRng::default();
        // Sample a committee.
        let committee = snarkvm::ledger::committee::test_helpers::sample_committee(rng);
        let committee_clone = committee.clone();
        // Setup the mock gateway and a ledger that reports disabled proofs and accepts every check.
        let gateway = MockGateway::default();
        let mut mock_ledger = MockLedger::default();
        mock_ledger.expect_current_committee().returning(move || Ok(committee.clone()));
        mock_ledger.expect_get_committee_lookback_for_round().returning(move |_| Ok(committee_clone.clone()));
        mock_ledger.expect_contains_transmission().returning(|_| Ok(false));
        mock_ledger.expect_admission_policy().never().returning(|| AdmissionPolicy::proofs_disabled(DISABLED));
        mock_ledger.expect_check_transaction_basic().times(1).returning(|_, _| Ok(()));
        let ledger: Arc<dyn LedgerService<CurrentNetwork>> = Arc::new(mock_ledger);
        // Initialize the storage.
        let storage = Storage::<CurrentNetwork>::new(ledger.clone(), Arc::new(BFTMemoryService::new()), 1).unwrap();

        // Create the Worker.
        let worker = Worker::new(0, Arc::new(gateway), storage, ledger, Default::default()).unwrap();
        let signed_execution = sample_signed_execution_transaction(rng);
        let transaction_id = signed_execution.id();
        // Use the serialized form, as a transaction arrives from a peer.
        let signed_execution = Data::Buffer(signed_execution.to_bytes_le().unwrap().into());
        assert!(!carries_proof(&signed_execution));
        let checksum = signed_execution.to_checksum::<CurrentNetwork>().unwrap();
        let transmission_id = TransmissionID::Transaction(transaction_id, checksum);
        let peer_ip = SocketAddr::from(([127, 0, 0, 1], 1234));

        // The node's own memory pool admits it, on the ledger's check.
        assert!(worker.process_unconfirmed_transaction(transaction_id, signed_execution.clone()).await.unwrap());
        assert!(worker.ready.read().contains(transmission_id));

        // A signed execution fetched after a worker ping is kept.
        assert_eq!(worker.remove_front().map(|(id, _)| id), Some(transmission_id));
        assert!(!worker.ready.read().contains(transmission_id));
        worker.process_transmission_from_ping(peer_ip, transmission_id, Transmission::Transaction(signed_execution));
        assert!(worker.ready.read().contains(transmission_id));
    }

    /// A proof switch vote that passes on the committed state, the first with its message, goes to the front of
    /// the ready queue. A vote that does not pass goes to the back, as any signed execution does. The policy
    /// is not read for either.
    /// The votes are tallied on a thread other than the one that admits them.
    #[cfg_attr(not(shuttle), tokio::test)]
    async fn test_passing_votes_go_to_the_front_of_the_ready_queue() {
        let rng = &mut TestRng::default();
        // Sample a committee.
        let committee = snarkvm::ledger::committee::test_helpers::sample_committee(rng);
        let committee_clone = committee.clone();
        // Setup the mock gateway and a ledger that accepts every check, and passes the votes with nonce 1.
        let gateway = MockGateway::default();
        let mut mock_ledger = MockLedger::default();
        mock_ledger.expect_current_committee().returning(move || Ok(committee.clone()));
        mock_ledger.expect_get_committee_lookback_for_round().returning(move |_| Ok(committee_clone.clone()));
        mock_ledger.expect_contains_transmission().returning(|_| Ok(false));
        mock_ledger.expect_admission_policy().never().returning(|| AdmissionPolicy::proofs_disabled(DISABLED));
        mock_ledger.expect_check_transaction_basic().times(4).returning(|_, _| Ok(()));
        mock_ledger.expect_latest_block_hash().returning(Default::default);
        let tally_threads = Arc::new(Mutex::new(Vec::new()));
        let tally_threads_clone = tally_threads.clone();
        mock_ledger.expect_check_protocol_vote().times(2).returning(move |vote| {
            tally_threads_clone.lock().push(std::thread::current().id());
            Ok(matches!(vote.vote, ProtocolVoteMessage::ProofSwitch(message) if message.nonce == 1))
        });
        let ledger: Arc<dyn LedgerService<CurrentNetwork>> = Arc::new(mock_ledger);
        // Initialize the storage.
        let storage = Storage::<CurrentNetwork>::new(ledger.clone(), Arc::new(BFTMemoryService::new()), 1).unwrap();

        // Create the Worker.
        let worker = Worker::new(0, Arc::new(gateway), storage, ledger, Default::default()).unwrap();
        let add = |transaction: Transaction<CurrentNetwork>| {
            let worker = worker.clone();
            async move {
                let transaction_id = transaction.id();
                let data = Data::Buffer(transaction.to_bytes_le().unwrap().into());
                let checksum = data.to_checksum::<CurrentNetwork>().unwrap();
                assert!(worker.process_unconfirmed_transaction(transaction_id, data).await.unwrap());
                TransmissionID::Transaction(transaction_id, checksum)
            }
        };

        let first = add(sample_signed_execution_transaction(rng)).await;
        let failing_vote = add(sample_vote_transaction(rng, 0)).await;
        let second = add(sample_signed_execution_transaction(rng)).await;
        let passing_vote = add(sample_vote_transaction(rng, 1)).await;
        let order: Vec<_> = std::iter::from_fn(|| worker.remove_front()).map(|(id, _)| id).collect();
        assert_eq!(order, vec![passing_vote, first, failing_vote, second]);
        // A `tokio::test` runs its tasks on the thread of the test. Shuttle runs every task, the blocking ones
        // included, on one thread.
        #[cfg(not(shuttle))]
        {
            let tally_threads = tally_threads.lock().clone();
            assert!(tally_threads.iter().all(|thread| *thread != std::thread::current().id()), "{tally_threads:?}");
        }
    }

    /// On one latest block, one passing vote per vote message goes to the front of the ready queue. A copy is not
    /// tallied and goes to the back, as any signed execution does, even after the first vote left the queue.
    /// A vote with another message goes to the front, also if it is of another kind and has the same nonce.
    /// After a block, one copy goes to the front again.
    #[cfg_attr(not(shuttle), tokio::test)]
    async fn test_one_vote_per_message_goes_to_the_front_on_one_block() {
        let rng = &mut TestRng::default();
        // Sample a committee.
        let committee = snarkvm::ledger::committee::test_helpers::sample_committee(rng);
        let committee_clone = committee.clone();
        // Setup the mock gateway and a ledger that accepts every check, and passes every vote.
        let gateway = MockGateway::default();
        let mut mock_ledger = MockLedger::default();
        mock_ledger.expect_current_committee().returning(move || Ok(committee.clone()));
        mock_ledger.expect_get_committee_lookback_for_round().returning(move |_| Ok(committee_clone.clone()));
        mock_ledger.expect_contains_transmission().returning(|_| Ok(false));
        mock_ledger.expect_check_transaction_basic().returning(|_, _| Ok(()));
        let tip = Arc::new(Mutex::new(<CurrentNetwork as Network>::BlockHash::default()));
        let tip_clone = tip.clone();
        mock_ledger.expect_latest_block_hash().returning(move || *tip_clone.lock());
        // The tallies are the ones of the first vote, of the vote with another message, and of the copy after the
        // block.
        mock_ledger.expect_check_protocol_vote().times(3).returning(|_| Ok(true));
        let ledger: Arc<dyn LedgerService<CurrentNetwork>> = Arc::new(mock_ledger);
        // Initialize the storage.
        let storage = Storage::<CurrentNetwork>::new(ledger.clone(), Arc::new(BFTMemoryService::new()), 1).unwrap();

        // Create the Worker.
        let worker = Worker::new(0, Arc::new(gateway), storage, ledger, Default::default()).unwrap();
        let add = |transaction: Transaction<CurrentNetwork>| {
            let worker = worker.clone();
            async move {
                let transaction_id = transaction.id();
                let data = Data::Buffer(transaction.to_bytes_le().unwrap().into());
                let checksum = data.to_checksum::<CurrentNetwork>().unwrap();
                assert!(worker.process_unconfirmed_transaction(transaction_id, data).await.unwrap());
                TransmissionID::Transaction(transaction_id, checksum)
            }
        };
        let drain = || std::iter::from_fn(|| worker.remove_front()).map(|(id, _)| id).collect::<Vec<_>>();

        let plain = add(sample_signed_execution_transaction(rng)).await;
        let first = add(sample_freeze_vote_transaction(rng, 1)).await;
        let copy = add(sample_freeze_vote_transaction(rng, 1)).await;
        let other = add(sample_vote_transaction(rng, 1)).await;
        assert_eq!(drain(), vec![other, first, plain, copy]);

        // The first vote left the ready queue, as it does for a proposal. The latest block is the same.
        let plain = add(sample_signed_execution_transaction(rng)).await;
        let copy = add(sample_freeze_vote_transaction(rng, 1)).await;
        assert_eq!(drain(), vec![plain, copy]);

        *tip.lock() = Field::<CurrentNetwork>::from_u32(1).into();
        let plain = add(sample_signed_execution_transaction(rng)).await;
        let later = add(sample_freeze_vote_transaction(rng, 1)).await;
        let copy = add(sample_freeze_vote_transaction(rng, 1)).await;
        assert_eq!(drain(), vec![later, plain, copy]);
    }

    /// Checks that a disable that passes after `admitting_reads` reads of the policy turns an execution away.
    async fn check_disable_passes_during_admission(admitting_reads: usize, expected_checks: usize) {
        let execution = sample_transaction(&mut TestRng::default());
        let policy = AdmissionPolicy::proofs_disabled(DISABLED);
        let error = check_vote_passes_during_admission(execution, policy, admitting_reads, expected_checks).await;
        assert!(ProofsDisabled::is_in(&error), "{error}");
    }

    /// A disable that passes after the worker's first read, while the execution waits to be deserialized
    /// or for a thread, keeps the execution from being checked.
    #[cfg_attr(not(shuttle), tokio::test)]
    async fn test_proof_disable_passes_before_check() {
        check_disable_passes_during_admission(1, 0).await;
    }

    /// A disable that passes while the execution is checked keeps it out of the ready queue.
    #[cfg_attr(not(shuttle), tokio::test)]
    async fn test_proof_disable_passes_during_check() {
        check_disable_passes_during_admission(2, 1).await;
    }

    #[cfg_attr(not(shuttle), tokio::test)]
    async fn test_flood_transmission_requests() {
        let rng = &mut TestRng::default();
        // Sample a committee.
        let committee = snarkvm::ledger::committee::test_helpers::sample_committee(rng);
        let committee_clone = committee.clone();
        // Setup the mock gateway and ledger.
        let mut gateway = MockGateway::default();
        gateway.expect_send().returning(|_, _| {
            let (_tx, rx) = oneshot::channel();
            Some(rx)
        });
        let mut mock_ledger = MockLedger::default();
        mock_ledger.expect_admission_policy().returning(AdmissionPolicy::default);
        mock_ledger.expect_current_committee().returning(move || Ok(committee.clone()));
        mock_ledger.expect_get_committee_lookback_for_round().returning(move |_| Ok(committee_clone.clone()));
        mock_ledger.expect_contains_transmission().returning(|_| Ok(false));
        mock_ledger.expect_check_transaction_basic().returning(|_, _| Ok(()));
        let ledger: Arc<dyn LedgerService<CurrentNetwork>> = Arc::new(mock_ledger);
        // Initialize the storage.
        let storage = Storage::<CurrentNetwork>::new(ledger.clone(), Arc::new(BFTMemoryService::new()), 1).unwrap();

        // Create the Worker.
        let worker = Worker::new(0, Arc::new(gateway), storage, ledger, Default::default()).unwrap();
        let transaction = sample_transaction(rng);
        let transaction_id = transaction.id();
        let transaction_data = Data::Object(transaction);
        let checksum = transaction_data.to_checksum::<CurrentNetwork>().unwrap();
        let transmission_id = TransmissionID::Transaction(transaction_id, checksum);

        // Determine the number of redundant requests are sent.
        let num_redundant_requests =
            max_redundant_requests(worker.ledger.clone(), worker.storage.current_round()).unwrap();
        let num_flood_requests = num_redundant_requests * 10;
        let mut peer_ips =
            (0..num_flood_requests).map(|i| SocketAddr::from(([127, 0, 0, 1], 1234 + i as u16))).collect_vec();
        let first_peer_ip = peer_ips[0];

        // Flood the pending queue with transmission requests.
        for i in 1..=num_flood_requests {
            let worker_ = worker.clone();
            let peer_ip = peer_ips.pop().unwrap();
            tokio::spawn(async move {
                let _ = worker_.send_transmission_request(peer_ip, transmission_id).await;
            });
            snarkos_utilities::time::sleep(Duration::from_millis(10)).await;
            // Check that the number of sent requests does not exceed the maximum number of redundant requests.
            assert!(worker.pending.num_sent_requests(transmission_id) <= num_redundant_requests);
            assert_eq!(worker.pending.num_callbacks(transmission_id), i);
        }
        // Check that the number of sent requests does not exceed the maximum number of redundant requests.
        assert_eq!(worker.pending.num_sent_requests(transmission_id), num_redundant_requests);
        assert_eq!(worker.pending.num_callbacks(transmission_id), num_flood_requests);

        // Let all the requests expire.
        snarkos_utilities::time::sleep(Duration::from_secs(CALLBACK_EXPIRATION_IN_SECS as u64 + 1)).await;
        assert_eq!(worker.pending.num_sent_requests(transmission_id), 0);
        assert_eq!(worker.pending.num_callbacks(transmission_id), 0);

        // Flood the pending queue with transmission requests again, this time to a single peer
        for i in 1..=num_flood_requests {
            let worker_ = worker.clone();
            tokio::spawn(async move {
                let _ = worker_.send_transmission_request(first_peer_ip, transmission_id).await;
            });
            snarkos_utilities::time::sleep(Duration::from_millis(10)).await;
            assert!(worker.pending.num_sent_requests(transmission_id) <= num_redundant_requests);
            assert_eq!(worker.pending.num_callbacks(transmission_id), i);
        }
        // Check that the number of sent requests does not exceed the maximum number of redundant requests.
        assert_eq!(worker.pending.num_sent_requests(transmission_id), 1);
        assert_eq!(worker.pending.num_callbacks(transmission_id), num_flood_requests);

        // Check that fulfilling a transmission request clears the pending queue.
        let result = worker.process_unconfirmed_transaction(transaction_id, transaction_data).await;
        assert!(result.is_ok());
        assert_eq!(worker.pending.num_sent_requests(transmission_id), 0);
        assert_eq!(worker.pending.num_callbacks(transmission_id), 0);
        assert!(!worker.pending.contains(transmission_id));
        assert!(worker.ready.read().contains(transmission_id));
    }

    #[cfg_attr(not(shuttle), tokio::test)]
    async fn test_storage_gc_on_initialization() {
        let rng = &mut TestRng::default();

        for _ in 0..ITERATIONS {
            // Mock the ledger round.
            let max_gc_rounds = rng.random_range(50..=100);
            let latest_ledger_round = rng.random_range((max_gc_rounds + 1)..1000);
            let expected_gc_round = latest_ledger_round - max_gc_rounds;

            // Sample a committee.
            let committee =
                snarkvm::ledger::committee::test_helpers::sample_committee_for_round(latest_ledger_round, rng);

            // Setup the mock gateway and ledger.
            let mut mock_ledger = MockLedger::default();
            mock_ledger.expect_admission_policy().returning(AdmissionPolicy::default);
            mock_ledger.expect_current_committee().returning(move || Ok(committee.clone()));

            let ledger: Arc<dyn LedgerService<CurrentNetwork>> = Arc::new(mock_ledger);
            // Initialize the storage.
            let storage =
                Storage::<CurrentNetwork>::new(ledger.clone(), Arc::new(BFTMemoryService::new()), max_gc_rounds)
                    .unwrap();

            // Ensure that the storage GC round is correct.
            assert_eq!(storage.gc_round(), expected_gc_round);
        }
    }

    /// The async tests of this module under the `shuttle` scheduler; see `snarkos_utilities::locks`.
    /// Run them with `cargo shuttle-test -p snarkos-node-bft --lib shuttle_tests`.
    ///
    /// Each one runs in many orders of the steps of its tasks; see
    /// `snarkos_utilities::shuttle_test::check_async`.
    #[cfg(shuttle)]
    mod shuttle_tests {
        use super::*;
        use snarkos_utilities::{
            shuttle_test::{assert_occurred, check_async},
            time::sleep,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};

        /// The number of task orders that each test runs with each scheduler.
        const ITERATIONS: usize = 200;

        /// The response to a transmission request arrives at the instant at which the request
        /// times out. The request fails or succeeds, depending on which of the two tasks runs
        /// first. The response clears the pending request in both cases.
        #[test]
        fn response_arrives_at_the_fetch_timeout() {
            static NUM_FETCHED: AtomicUsize = AtomicUsize::new(0);
            static NUM_TIMED_OUT: AtomicUsize = AtomicUsize::new(0);

            check_async(ITERATIONS, || async {
                let rng = &mut TestRng::default();
                let committee = snarkvm::ledger::committee::test_helpers::sample_committee(rng);
                let committee_clone = committee.clone();
                let mut gateway = MockGateway::default();
                gateway.expect_send().returning(|_, _| Some(oneshot::channel().1));
                let mut mock_ledger = MockLedger::default();
                mock_ledger.expect_admission_policy().returning(AdmissionPolicy::default);
                mock_ledger.expect_current_committee().returning(move || Ok(committee.clone()));
                mock_ledger.expect_get_committee_lookback_for_round().returning(move |_| Ok(committee_clone.clone()));
                mock_ledger.expect_ensure_transmission_is_well_formed().returning(|_, _| Ok(()));
                let ledger: Arc<dyn LedgerService<CurrentNetwork>> = Arc::new(mock_ledger);
                let storage =
                    Storage::<CurrentNetwork>::new(ledger.clone(), Arc::new(BFTMemoryService::new()), 1).unwrap();
                let worker = Worker::new(0, Arc::new(gateway), storage, ledger, Default::default()).unwrap();

                let transmission_id = TransmissionID::Solution(
                    rng.random::<u64>().into(),
                    rng.random::<<CurrentNetwork as Network>::TransmissionChecksum>(),
                );
                let peer_ip = SocketAddr::from(([127, 0, 0, 1], 1234));

                let request = {
                    let worker = worker.clone();
                    tokio::spawn(async move { worker.send_transmission_request(peer_ip, transmission_id).await })
                };
                let response = {
                    let worker = worker.clone();
                    tokio::spawn(async move {
                        sleep(MAX_FETCH_TIMEOUT).await;
                        worker.finish_transmission_request(peer_ip, TransmissionResponse {
                            transmission_id,
                            transmission: Transmission::Solution(Data::Buffer(Bytes::from(vec![0; 512]))),
                        });
                    })
                };

                let fetched = request.await.unwrap();
                response.await.unwrap();
                match fetched {
                    Ok((id, _)) => {
                        assert_eq!(id, transmission_id);
                        NUM_FETCHED.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(error) => {
                        assert!(format!("{error:#}").contains("timeout"), "{error:#}");
                        NUM_TIMED_OUT.fetch_add(1, Ordering::Relaxed);
                    }
                }
                assert!(!worker.pending.contains(transmission_id));
            });

            // Both orders must occur, or the test does not cover the race.
            assert_occurred(NUM_FETCHED.load(Ordering::Relaxed), "the response never came first");
            assert_occurred(NUM_TIMED_OUT.load(Ordering::Relaxed), "the timeout never came first");
        }

        /// A second request for a transmission starts at the instant at which the response to the
        /// first one arrives. The peer answers each request that it gets after one second, so no
        /// request may time out: the second request gets the response of the first one, or it
        /// sends a request of its own.
        #[test]
        fn request_starts_as_the_response_arrives() {
            const RESPONSE_DELAY: Duration = Duration::from_secs(1);
            static NUM_FETCHED: AtomicUsize = AtomicUsize::new(0);
            static NUM_SENT: AtomicUsize = AtomicUsize::new(0);

            check_async(ITERATIONS, || async {
                let rng = &mut TestRng::default();
                let committee = snarkvm::ledger::committee::test_helpers::sample_committee(rng);
                let committee_clone = committee.clone();
                let (request_sender, mut request_receiver) = tokio::sync::mpsc::unbounded_channel();
                let num_requests = Arc::new(AtomicUsize::new(0));
                let num_requests_ = num_requests.clone();
                let mut gateway = MockGateway::default();
                gateway.expect_send().returning(move |_, _| {
                    num_requests_.fetch_add(1, Ordering::Relaxed);
                    request_sender.send(()).unwrap();
                    Some(oneshot::channel().1)
                });
                let mut mock_ledger = MockLedger::default();
                mock_ledger.expect_admission_policy().returning(AdmissionPolicy::default);
                mock_ledger.expect_current_committee().returning(move || Ok(committee.clone()));
                mock_ledger.expect_get_committee_lookback_for_round().returning(move |_| Ok(committee_clone.clone()));
                mock_ledger.expect_ensure_transmission_is_well_formed().returning(|_, _| Ok(()));
                let ledger: Arc<dyn LedgerService<CurrentNetwork>> = Arc::new(mock_ledger);
                let storage =
                    Storage::<CurrentNetwork>::new(ledger.clone(), Arc::new(BFTMemoryService::new()), 1).unwrap();
                let worker = Worker::new(0, Arc::new(gateway), storage, ledger, Default::default()).unwrap();

                let transmission_id = TransmissionID::Solution(
                    rng.random::<u64>().into(),
                    rng.random::<<CurrentNetwork as Network>::TransmissionChecksum>(),
                );
                let peer_ip = SocketAddr::from(([127, 0, 0, 1], 1234));

                // The peer. It waits for requests for ever, so nothing joins it.
                {
                    let worker = worker.clone();
                    drop(tokio::spawn(async move {
                        while request_receiver.recv().await.is_some() {
                            sleep(RESPONSE_DELAY).await;
                            worker.finish_transmission_request(peer_ip, TransmissionResponse {
                                transmission_id,
                                transmission: Transmission::Solution(Data::Buffer(Bytes::from(vec![0; 512]))),
                            });
                        }
                    }));
                }

                let first_request = {
                    let worker = worker.clone();
                    tokio::spawn(async move { worker.send_transmission_request(peer_ip, transmission_id).await })
                };
                let second_request = {
                    let worker = worker.clone();
                    tokio::spawn(async move {
                        sleep(RESPONSE_DELAY).await;
                        worker.send_transmission_request(peer_ip, transmission_id).await
                    })
                };

                first_request.await.unwrap().unwrap();
                if let Err(error) = second_request.await.unwrap() {
                    panic!("the second request got no response: {error:#}");
                }
                match num_requests.load(Ordering::Relaxed) {
                    1 => NUM_FETCHED.fetch_add(1, Ordering::Relaxed),
                    2 => NUM_SENT.fetch_add(1, Ordering::Relaxed),
                    num_requests => panic!("the worker sent {num_requests} requests"),
                };
            });

            // Both orders must occur, or the test does not cover the race.
            assert_occurred(NUM_FETCHED.load(Ordering::Relaxed), "the second request never came first");
            assert_occurred(NUM_SENT.load(Ordering::Relaxed), "the response never came first");
        }

        #[test]
        fn test_max_redundant_requests() {
            check_async(ITERATIONS, super::test_max_redundant_requests);
        }

        #[test]
        fn test_process_transmission() {
            check_async(ITERATIONS, super::test_process_transmission);
        }

        #[test]
        fn test_process_transmission_from_ping_respects_capacity() {
            check_async(ITERATIONS, super::test_process_transmission_from_ping_respects_capacity);
        }

        #[test]
        fn test_process_transmission_from_peer_ignores_capacity() {
            check_async(ITERATIONS, super::test_process_transmission_from_peer_ignores_capacity);
        }

        #[test]
        fn test_send_transmission() {
            check_async(ITERATIONS, super::test_send_transmission);
        }

        #[test]
        fn test_process_solution_ok() {
            check_async(ITERATIONS, super::test_process_solution_ok);
        }

        #[test]
        fn test_process_solution_nok() {
            check_async(ITERATIONS, super::test_process_solution_nok);
        }

        #[test]
        fn test_process_transaction_ok() {
            check_async(ITERATIONS, super::test_process_transaction_ok);
        }

        #[test]
        fn test_process_transaction_nok() {
            check_async(ITERATIONS, super::test_process_transaction_nok);
        }

        #[test]
        fn test_deployments_frozen() {
            check_async(ITERATIONS, super::test_deployments_frozen);
        }

        #[test]
        fn test_signed_executions_are_admitted_during_a_deployment_freeze() {
            check_async(ITERATIONS, super::test_signed_executions_are_admitted_during_a_deployment_freeze);
        }

        #[test]
        fn test_deployment_freeze_passes_before_check() {
            check_async(ITERATIONS, super::test_deployment_freeze_passes_before_check);
        }

        #[test]
        fn test_deployment_freeze_passes_during_check() {
            check_async(ITERATIONS, super::test_deployment_freeze_passes_during_check);
        }

        #[test]
        fn test_proofs_disabled() {
            check_async(ITERATIONS, super::test_proofs_disabled);
        }

        #[test]
        fn test_signed_executions_are_admitted_while_proofs_are_disabled() {
            check_async(ITERATIONS, super::test_signed_executions_are_admitted_while_proofs_are_disabled);
        }

        #[test]
        fn test_passing_votes_go_to_the_front_of_the_ready_queue() {
            check_async(ITERATIONS, super::test_passing_votes_go_to_the_front_of_the_ready_queue);
        }

        #[test]
        fn test_one_vote_per_message_goes_to_the_front_on_one_block() {
            check_async(ITERATIONS, super::test_one_vote_per_message_goes_to_the_front_on_one_block);
        }

        #[test]
        fn test_proof_disable_passes_before_check() {
            check_async(ITERATIONS, super::test_proof_disable_passes_before_check);
        }

        #[test]
        fn test_proof_disable_passes_during_check() {
            check_async(ITERATIONS, super::test_proof_disable_passes_during_check);
        }

        #[test]
        fn test_flood_transmission_requests() {
            check_async(ITERATIONS, super::test_flood_transmission_requests);
        }

        #[test]
        fn test_storage_gc_on_initialization() {
            check_async(ITERATIONS, super::test_storage_gc_on_initialization);
        }

        #[test]
        fn test_process_transmission_id_from_ping_fetches_solutions_before_the_solution_cutoff() {
            check_async(
                ITERATIONS,
                super::test_process_transmission_id_from_ping_fetches_solutions_before_the_solution_cutoff,
            );
        }

        #[test]
        fn test_process_transmission_id_from_ping_skips_solutions_from_the_solution_cutoff() {
            check_async(
                ITERATIONS,
                super::test_process_transmission_id_from_ping_skips_solutions_from_the_solution_cutoff,
            );
        }

        #[test]
        fn test_process_transmission_from_ping_drops_solutions_from_the_solution_cutoff() {
            check_async(
                ITERATIONS,
                super::test_process_transmission_from_ping_drops_solutions_from_the_solution_cutoff,
            );
        }

        #[test]
        fn test_get_or_fetch_solution_from_the_solution_cutoff() {
            check_async(ITERATIONS, super::test_get_or_fetch_solution_from_the_solution_cutoff);
        }

        #[test]
        fn test_process_solution_from_the_solution_cutoff() {
            check_async(ITERATIONS, super::test_process_solution_from_the_solution_cutoff);
        }
    }
}

#[cfg(test)]
mod prop_tests {
    use super::*;
    use crate::Gateway;
    use snarkos_node_bft_ledger_service::MockLedgerService;
    use snarkvm::{
        console::account::Address,
        ledger::committee::{Committee, MIN_VALIDATOR_STAKE},
    };

    use rand::RngExt;
    use test_strategy::proptest;

    type CurrentNetwork = snarkvm::prelude::MainnetV0;

    // Initializes a new test committee.
    fn new_test_committee(n: u16) -> Committee<CurrentNetwork> {
        let mut members = IndexMap::with_capacity(n as usize);
        for i in 0..n {
            // Sample the address.
            let rng = &mut TestRng::fixed(i as u64);
            let address = Address::new(rng.random());
            info!("Validator {i}: {address}");
            members.insert(address, (MIN_VALIDATOR_STAKE, false, rng.random_range(0..100)));
        }
        // Initialize the committee.
        Committee::<CurrentNetwork>::new(1u64, members).unwrap()
    }

    #[proptest]
    fn worker_initialization(
        #[strategy(0..MAX_WORKERS)] id: u8,
        gateway: Gateway<CurrentNetwork>,
        storage: Storage<CurrentNetwork>,
    ) {
        let committee = new_test_committee(4);
        let ledger: Arc<dyn LedgerService<CurrentNetwork>> = Arc::new(MockLedgerService::new(committee));
        let worker = Worker::new(id, Arc::new(gateway), storage, ledger, Default::default()).unwrap();
        assert_eq!(worker.id(), id);
    }

    #[proptest]
    fn invalid_worker_id(
        #[strategy(MAX_WORKERS..)] id: u8,
        gateway: Gateway<CurrentNetwork>,
        storage: Storage<CurrentNetwork>,
    ) {
        let committee = new_test_committee(4);
        let ledger: Arc<dyn LedgerService<CurrentNetwork>> = Arc::new(MockLedgerService::new(committee));
        let worker = Worker::new(id, Arc::new(gateway), storage, ledger, Default::default());
        // TODO once Worker implements Debug, simplify this with `unwrap_err`
        if let Err(error) = worker {
            assert_eq!(error.to_string(), format!("Invalid worker ID '{id}'"));
        }
    }
}
