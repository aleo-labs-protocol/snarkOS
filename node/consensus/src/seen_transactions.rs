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

use lru::LruCache;
use snarkos_node_bft_ledger_service::AdmissionClass;
use snarkvm::{prelude::Network, synthesizer::process::aleo_protocol_controls::FreezeWindow};
use std::num::NonZeroUsize;

/// The recently-seen unconfirmed transactions.
///
/// A transaction ID does not cover the proofs or the signature of a transaction, so transactions with
/// different bytes can share one ID. The cache tells them apart by the checksum of their bytes: a
/// transaction is seen only if its ID was seen with its checksum. A verified ID is the exception: once
/// the BFT worker accepted a transaction with the ID, every transaction with the ID is seen, whatever
/// its checksum.
///
/// Hazard: a verified ID must answer "seen" for other bytes. A fee is bound to the ID of its execution
/// and not to the execution proof, so a copy of a verified transaction with the fee intact and another
/// execution proof passes the fee check. Its sender does no proof work, and the copy takes a place in
/// the queue at the priority fee of the verified transaction and costs the BFT worker a full check.
pub struct SeenTransactions<N: Network> {
    seen: LruCache<N::TransactionID, SeenCopies<N>>,
    /// The freeze for which the deployments were last forgotten.
    forgotten_for: Option<FreezeWindow>,
    /// The proof switch window for which the proof-carrying transactions were last forgotten.
    forgotten_for_proofs: Option<FreezeWindow>,
}

/// The copies seen of the transactions with one ID.
struct SeenCopies<N: Network> {
    /// The admission class of the transaction.
    class: AdmissionClass,
    /// Whether the BFT worker accepted a transaction with this ID. Every checksum of a verified ID is
    /// seen, and none is recorded.
    is_verified: bool,
    /// The checksums of the copies, oldest first. There are at most `MAX_CHECKSUMS_PER_ID`.
    checksums: Vec<N::TransmissionChecksum>,
}

impl<N: Network> SeenTransactions<N> {
    /// The maximum number of checksums kept for one transaction ID.
    pub const MAX_CHECKSUMS_PER_ID: usize = 4;

    /// Initializes an empty cache for the given number of transaction IDs.
    pub fn new(capacity: NonZeroUsize) -> Self {
        Self { seen: LruCache::new(capacity), forgotten_for: None, forgotten_for_proofs: None }
    }

    /// Records the transaction with the given ID and checksum as seen, and returns `true` if it was
    /// already seen. A transaction with a verified ID is already seen, and its checksum is not recorded.
    ///
    /// When the ID already holds `MAX_CHECKSUMS_PER_ID` other checksums, the oldest one is dropped, so
    /// the copy it stood for is checked again if it returns. Hazard: answering "seen" for a full ID
    /// instead would let a few invalid copies of a transaction shut out the valid one.
    pub fn insert(
        &mut self,
        transaction_id: N::TransactionID,
        checksum: N::TransmissionChecksum,
        class: AdmissionClass,
    ) -> bool {
        // Most transaction IDs are seen with one checksum.
        let copies = self.seen.get_or_insert_mut(transaction_id, || SeenCopies {
            class,
            is_verified: false,
            checksums: Vec::with_capacity(1),
        });
        if copies.is_verified || copies.checksums.contains(&checksum) {
            return true;
        }
        if copies.checksums.len() == Self::MAX_CHECKSUMS_PER_ID {
            copies.checksums.remove(0);
        }
        copies.checksums.push(checksum);
        false
    }

    /// Returns `true` if the transaction with the given ID and checksum was seen recently, or if the ID
    /// is verified. Unlike [`Self::insert`], it records nothing, so no checksum is dropped. An ID in the
    /// cache counts as used.
    pub fn is_seen(&mut self, transaction_id: &N::TransactionID, checksum: &N::TransmissionChecksum) -> bool {
        self.seen.get(transaction_id).is_some_and(|copies| copies.is_verified || copies.checksums.contains(checksum))
    }

    /// Marks the given transaction ID as verified: the BFT worker accepted a transaction with this ID.
    /// From then on every transaction with the ID is seen, whatever its checksum, until the ID is
    /// forgotten or leaves the cache. An ID that is not in the cache enters it.
    pub fn mark_verified(&mut self, transaction_id: N::TransactionID, class: AdmissionClass) {
        let copies = self.seen.get_or_insert_mut(transaction_id, || SeenCopies {
            class,
            is_verified: false,
            checksums: Vec::new(),
        });
        copies.is_verified = true;
    }

    /// Returns `true` if the given transaction ID is verified. The ID does not count as used.
    pub fn is_verified(&self, transaction_id: &N::TransactionID) -> bool {
        self.seen.peek(transaction_id).is_some_and(|copies| copies.is_verified)
    }

    /// Returns `true` if a transaction with the given ID was seen recently, whatever its checksum.
    #[cfg(test)]
    pub fn contains(&self, transaction_id: &N::TransactionID) -> bool {
        self.seen.contains(transaction_id)
    }

    /// Forgets the transaction with the given ID and checksum. The other copies seen under the ID stay
    /// seen, and a verified ID stays verified, so every copy of it stays seen.
    pub fn forget_copy(&mut self, transaction_id: &N::TransactionID, checksum: &N::TransmissionChecksum) {
        if let Some(copies) = self.seen.peek_mut(transaction_id) {
            copies.checksums.retain(|seen| seen != checksum);
            if copies.checksums.is_empty() && !copies.is_verified {
                self.seen.pop(transaction_id);
            }
        }
    }

    /// Forgets the transactions with the given IDs, whatever their checksums. A verified ID is no longer
    /// verified.
    ///
    /// Hazard: this is for a transaction that the admission policy refuses: a freeze must forget a verified
    /// deployment, and disabled proofs must forget a verified execution. A caller that drops one unchecked
    /// transaction must use [`Self::forget_copy`]: a forget by ID removes the mark that another transaction
    /// with the ID earned.
    pub fn forget<'a>(&mut self, transaction_ids: impl IntoIterator<Item = &'a N::TransactionID>) {
        for transaction_id in transaction_ids {
            self.seen.pop(transaction_id);
        }
    }

    /// Forgets every deployment seen so far, once per freeze.
    ///
    /// A freeze drops the queued deployments, both here and in the BFT's ready queue. Forgetting them
    /// lets their owners send the same transactions again after the freeze, instead of having them
    /// ignored as recently seen. A freeze refuses new deployments before they are recorded, so after
    /// the first call for a freeze there is nothing new to forget, except a deployment that was
    /// checked just before the freeze and recorded just after; the caller forgets those with
    /// [`Self::forget`] as it drops them from the queue.
    pub fn forget_deployments(&mut self, freeze: FreezeWindow) {
        if self.forgotten_for == Some(freeze) {
            return;
        }
        self.forgotten_for = Some(freeze);
        self.forget_where(|class| class == AdmissionClass::Deployment);
    }

    /// Forgets every deployment and execution seen so far, once per proof switch window.
    ///
    /// Disabled proofs drop the queued deployments and executions, as a freeze drops the deployments,
    /// and this lets their owners send the same transactions again after proofs are enabled. A vote
    /// writes a window that starts in the block after it, so each disable has a window of its own.
    /// Transactions without a proof stay seen.
    pub fn forget_proof_carrying(&mut self, window: FreezeWindow) {
        if self.forgotten_for_proofs == Some(window) {
            return;
        }
        self.forgotten_for_proofs = Some(window);
        self.forget_where(|class| class != AdmissionClass::Signed);
    }

    /// Forgets every transaction of a class that `forgets` selects, whatever its checksums. A verified ID
    /// is no longer verified.
    fn forget_where(&mut self, forgets: impl Fn(AdmissionClass) -> bool) {
        let transaction_ids: Vec<_> = self
            .seen
            .iter()
            .filter(|(_, copies)| forgets(copies.class))
            .map(|(transaction_id, _)| *transaction_id)
            .collect();
        for transaction_id in transaction_ids {
            self.seen.pop(&transaction_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transactions_queue::{QueueInsertion, TransactionsQueue};
    use snarkvm::{
        ledger::test_helpers::{
            sample_deployment_transaction,
            sample_execution_transaction_with_fee,
            sample_signed_execution_transaction,
        },
        prelude::{Field, MainnetV0, TestRng, U64, Uniform, Zero},
    };

    type CurrentNetwork = MainnetV0;

    /// A deployment queued before a freeze and dropped by it is queued again when resent after the
    /// thaw. An execution seen before the freeze is still recognized as seen.
    #[test]
    fn test_resend_after_freeze_drops_a_deployment() {
        let rng = &mut TestRng::default();
        let deployment = sample_deployment_transaction(2, 0, false, true, rng);
        let execution = sample_execution_transaction_with_fee(false, rng, 0);
        let mut seen = SeenTransactions::<CurrentNetwork>::new(NonZeroUsize::new(16).unwrap());
        let mut queue = TransactionsQueue::<CurrentNetwork>::default();

        // Before the freeze: both are seen and queued.
        assert!(!seen.insert(deployment.id(), 0, AdmissionClass::Deployment));
        assert!(!seen.insert(execution.id(), 0, AdmissionClass::Proof));
        assert_eq!(
            queue.insert(deployment.id(), deployment.clone(), 0, U64::zero(), Box::new(|| ())).unwrap(),
            QueueInsertion::Inserted
        );

        // A freeze passes: the queued deployment is dropped and forgotten.
        let freeze = FreezeWindow { start: 20, end: 30 };
        assert_eq!(queue.deployments.clear(), vec![deployment.id()]);
        seen.forget_deployments(freeze);

        // After the thaw, the same deployment is not recently seen, and is queued again.
        assert!(!seen.insert(deployment.id(), 0, AdmissionClass::Deployment));
        assert_eq!(
            queue.insert(deployment.id(), deployment.clone(), 0, U64::zero(), Box::new(|| ())).unwrap(),
            QueueInsertion::Inserted
        );
        // The execution is still recently seen.
        assert!(seen.insert(execution.id(), 0, AdmissionClass::Proof));

        // The same freeze does not forget again, but a deployment recorded after the first forget (one
        // checked just before the freeze passed) is forgotten when it is dropped from the queue.
        seen.forget_deployments(freeze);
        assert!(seen.insert(deployment.id(), 0, AdmissionClass::Deployment));
        seen.forget(&queue.deployments.clear());
        assert!(!seen.insert(deployment.id(), 0, AdmissionClass::Deployment));
        // A new freeze forgets the deployments again.
        seen.forget_deployments(FreezeWindow { start: 40, end: 50 });
        assert!(!seen.insert(deployment.id(), 0, AdmissionClass::Deployment));
    }

    /// A transaction is seen only with its own checksum. Forgetting one copy keeps the others, and
    /// forgetting an ID or the deployments forgets every copy.
    #[test]
    fn test_copies_under_one_id_are_told_apart() {
        let rng = &mut TestRng::default();
        let deployment_id = sample_deployment_transaction(2, 0, false, true, rng).id();
        let execution_id = sample_execution_transaction_with_fee(false, rng, 0).id();
        let mut seen = SeenTransactions::<CurrentNetwork>::new(NonZeroUsize::new(16).unwrap());

        // The same bytes are seen the second time. Other bytes under the same ID are not.
        assert!(!seen.insert(execution_id, 1, AdmissionClass::Proof));
        assert!(seen.insert(execution_id, 1, AdmissionClass::Proof));
        assert!(!seen.insert(execution_id, 2, AdmissionClass::Proof));
        assert!(seen.insert(execution_id, 1, AdmissionClass::Proof));
        assert!(seen.insert(execution_id, 2, AdmissionClass::Proof));

        // Forgetting one copy keeps the other.
        seen.forget_copy(&execution_id, &2);
        assert!(seen.insert(execution_id, 1, AdmissionClass::Proof));
        assert!(!seen.insert(execution_id, 2, AdmissionClass::Proof));
        // Forgetting a copy that was not seen changes nothing.
        seen.forget_copy(&execution_id, &3);
        seen.forget_copy(&deployment_id, &1);
        assert!(seen.insert(execution_id, 1, AdmissionClass::Proof));
        assert!(seen.insert(execution_id, 2, AdmissionClass::Proof));

        // Forgetting the ID forgets every copy.
        seen.forget([&execution_id]);
        assert!(!seen.contains(&execution_id));
        assert!(!seen.insert(execution_id, 1, AdmissionClass::Proof));
        assert!(!seen.insert(execution_id, 2, AdmissionClass::Proof));
        // Forgetting the last copy forgets the ID.
        seen.forget_copy(&execution_id, &1);
        assert!(seen.contains(&execution_id));
        seen.forget_copy(&execution_id, &2);
        assert!(!seen.contains(&execution_id));

        // A freeze forgets every copy of a deployment, and no copy of an execution.
        assert!(!seen.insert(deployment_id, 1, AdmissionClass::Deployment));
        assert!(!seen.insert(deployment_id, 2, AdmissionClass::Deployment));
        assert!(!seen.insert(execution_id, 1, AdmissionClass::Proof));
        seen.forget_deployments(FreezeWindow { start: 20, end: 30 });
        assert!(!seen.contains(&deployment_id));
        assert!(!seen.insert(deployment_id, 1, AdmissionClass::Deployment));
        assert!(!seen.insert(deployment_id, 2, AdmissionClass::Deployment));
        assert!(seen.insert(execution_id, 1, AdmissionClass::Proof));
    }

    /// Every copy of a verified ID is seen, and none is recorded. Forgetting a copy keeps the ID verified.
    /// Forgetting the ID or the deployments does not.
    #[test]
    fn test_verified_id_is_seen_with_every_checksum() {
        let rng = &mut TestRng::default();
        let deployment_id = sample_deployment_transaction(2, 0, false, true, rng).id();
        let execution_id = sample_execution_transaction_with_fee(false, rng, 0).id();
        let mut seen = SeenTransactions::<CurrentNetwork>::new(NonZeroUsize::new(16).unwrap());

        // One copy is seen, then the ID is verified.
        assert!(!seen.insert(execution_id, 1, AdmissionClass::Proof));
        assert!(!seen.is_seen(&execution_id, &2));
        seen.mark_verified(execution_id, AdmissionClass::Proof);
        // Every copy is seen, by a lookup and by an insertion, and no other checksum is recorded.
        for checksum in 1..=3 {
            assert!(seen.is_seen(&execution_id, &checksum));
            assert!(seen.insert(execution_id, checksum, AdmissionClass::Proof));
        }
        assert_eq!(seen.seen.peek(&execution_id).unwrap().checksums, vec![1]);

        // Forgetting the recorded copy keeps the ID, and every copy of it is still seen.
        seen.forget_copy(&execution_id, &1);
        assert!(seen.seen.peek(&execution_id).unwrap().checksums.is_empty());
        for checksum in 1..=3 {
            assert!(seen.is_seen(&execution_id, &checksum));
            assert!(seen.insert(execution_id, checksum, AdmissionClass::Proof));
        }

        // Forgetting the ID forgets that it is verified.
        seen.forget([&execution_id]);
        assert!(!seen.contains(&execution_id));
        assert!(!seen.is_seen(&execution_id, &1));
        assert!(!seen.insert(execution_id, 1, AdmissionClass::Proof));
        assert!(!seen.insert(execution_id, 2, AdmissionClass::Proof));

        // An ID that is not in the cache enters it as verified, with no checksum.
        seen.mark_verified(deployment_id, AdmissionClass::Deployment);
        assert!(seen.seen.peek(&deployment_id).unwrap().checksums.is_empty());
        assert!(seen.is_seen(&deployment_id, &1));
        assert!(seen.insert(deployment_id, 2, AdmissionClass::Deployment));

        // A freeze forgets a verified deployment, and no verified execution.
        seen.mark_verified(execution_id, AdmissionClass::Proof);
        seen.forget_deployments(FreezeWindow { start: 20, end: 30 });
        assert!(!seen.contains(&deployment_id));
        assert!(!seen.insert(deployment_id, 1, AdmissionClass::Deployment));
        assert!(seen.insert(execution_id, 3, AdmissionClass::Proof));
    }

    /// More copies of one ID than the cache keeps are never answered as seen before they arrive, and the
    /// cache holds a bounded number of IDs and of checksums per ID.
    #[test]
    fn test_checksums_per_id_are_bounded() {
        const CAPACITY: usize = 16;
        let max = SeenTransactions::<CurrentNetwork>::MAX_CHECKSUMS_PER_ID as u128;
        let rng = &mut TestRng::default();
        let mut seen = SeenTransactions::<CurrentNetwork>::new(NonZeroUsize::new(CAPACITY).unwrap());

        let transaction_ids: Vec<<CurrentNetwork as Network>::TransactionID> =
            (0..3 * CAPACITY).map(|_| Field::<CurrentNetwork>::rand(rng).into()).collect();
        for transaction_id in transaction_ids.iter().copied() {
            for checksum in 0..3 * max {
                assert!(!seen.insert(transaction_id, checksum, AdmissionClass::Proof));
                assert!(seen.seen.len() <= CAPACITY);
                assert!(seen.seen.iter().all(|(_, copies)| copies.checksums.len() as u128 <= max));
            }
        }
        // The last ID keeps its newest checksums.
        let transaction_id = transaction_ids[3 * CAPACITY - 1];
        let newest: Vec<_> = (2 * max..3 * max).collect();
        assert_eq!(seen.seen.peek(&transaction_id).unwrap().checksums, newest);

        // A copy that arrives after many others is not seen the first time, and is seen the second time.
        assert!(!seen.insert(transaction_id, u128::MAX, AdmissionClass::Proof));
        assert!(seen.insert(transaction_id, u128::MAX, AdmissionClass::Proof));
        // A copy whose checksum was dropped is not seen.
        assert!(!seen.insert(transaction_id, 0, AdmissionClass::Proof));
    }

    /// A lookup records nothing: a copy that is not seen stays unseen, and the copies of a full ID stay
    /// seen. A lookup counts as a use of the ID.
    #[test]
    fn test_is_seen_records_nothing() {
        let max = SeenTransactions::<CurrentNetwork>::MAX_CHECKSUMS_PER_ID as u128;
        let rng = &mut TestRng::default();
        let mut seen = SeenTransactions::<CurrentNetwork>::new(NonZeroUsize::new(2).unwrap());
        let mut sample_id =
            || -> <CurrentNetwork as Network>::TransactionID { Field::<CurrentNetwork>::rand(rng).into() };
        let (full_id, other_id, new_id) = (sample_id(), sample_id(), sample_id());

        // An ID that was never seen stays out of the cache.
        assert!(!seen.is_seen(&full_id, &0));
        assert!(!seen.contains(&full_id));

        for checksum in 0..max {
            assert!(!seen.insert(full_id, checksum, AdmissionClass::Proof));
        }
        assert!(!seen.insert(other_id, 0, AdmissionClass::Proof));

        // One more checksum is not seen, twice, and every checksum of the full ID is still seen.
        for _ in 0..2 {
            assert!(!seen.is_seen(&full_id, &max));
        }
        assert!((0..max).all(|checksum| seen.is_seen(&full_id, &checksum)));
        assert_eq!(seen.seen.peek(&full_id).unwrap().checksums, (0..max).collect::<Vec<_>>());

        // The cache holds two IDs. The lookups used the full ID last, so a new ID pushes out the other one.
        assert!(!seen.insert(new_id, 0, AdmissionClass::Proof));
        assert!(seen.is_seen(&full_id, &0));
        assert!(!seen.is_seen(&other_id, &0));
    }

    /// The verified mark of an ID is read without a change to the ID's place in the cache.
    #[test]
    fn test_is_verified_reads_the_mark_alone() {
        let rng = &mut TestRng::default();
        let mut seen = SeenTransactions::<CurrentNetwork>::new(NonZeroUsize::new(2).unwrap());
        let mut sample_id =
            || -> <CurrentNetwork as Network>::TransactionID { Field::<CurrentNetwork>::rand(rng).into() };
        let (verified_id, seen_id, new_id) = (sample_id(), sample_id(), sample_id());

        // An ID is verified only after it is marked. An ID that was never seen stays out of the cache.
        assert!(!seen.insert(verified_id, 0, AdmissionClass::Proof));
        assert!(!seen.is_verified(&verified_id));
        seen.mark_verified(verified_id, AdmissionClass::Proof);
        assert!(!seen.insert(seen_id, 0, AdmissionClass::Proof));
        assert!(seen.is_verified(&verified_id));
        assert!(!seen.is_verified(&seen_id));
        assert!(!seen.is_verified(&new_id));
        assert!(!seen.contains(&new_id));

        // Forgetting a copy keeps the mark.
        seen.forget_copy(&verified_id, &0);
        assert!(seen.is_verified(&verified_id));

        // The cache holds two IDs. The lookups did not use the verified ID, so a new ID pushes it out.
        assert!(!seen.insert(new_id, 0, AdmissionClass::Proof));
        assert!(!seen.is_verified(&verified_id));
        assert!(!seen.contains(&verified_id));
        assert!(seen.contains(&seen_id));
    }

    /// A deployment and an execution seen before proofs are disabled, and dropped then, are not
    /// recently seen when resent after an enable. A signed execution stays seen throughout.
    #[test]
    fn test_resend_after_proofs_are_disabled() {
        let rng = &mut TestRng::default();
        let deployment = sample_deployment_transaction(2, 0, false, true, rng);
        let execution = sample_execution_transaction_with_fee(false, rng, 0);
        let signed_execution = sample_signed_execution_transaction(rng);
        let mut seen = SeenTransactions::<CurrentNetwork>::new(NonZeroUsize::new(16).unwrap());
        let insert_all = |seen: &mut SeenTransactions<CurrentNetwork>| {
            (
                seen.insert(deployment.id(), 0, AdmissionClass::Deployment),
                seen.insert(execution.id(), 0, AdmissionClass::Proof),
                seen.insert(signed_execution.id(), 0, AdmissionClass::Signed),
            )
        };
        assert_eq!(insert_all(&mut seen), (false, false, false));

        // A disable passes: the proof-carrying transactions are forgotten, the signed execution is not.
        let window = FreezeWindow { start: 20, end: u32::MAX };
        seen.forget_proof_carrying(window);
        assert_eq!(insert_all(&mut seen), (false, false, true));
        // The same window does not forget again.
        seen.forget_proof_carrying(window);
        assert_eq!(insert_all(&mut seen), (true, true, true));
        // A later disable has a window of its own, and forgets again.
        seen.forget_proof_carrying(FreezeWindow { start: 90, end: u32::MAX });
        assert_eq!(insert_all(&mut seen), (false, false, true));
        // A deployment freeze forgets the deployments only.
        seen.forget_deployments(FreezeWindow { start: 100, end: 110 });
        assert_eq!(insert_all(&mut seen), (false, true, true));
    }
}
