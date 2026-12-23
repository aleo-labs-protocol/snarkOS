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

/// The recently-seen unconfirmed transactions, and the admission class of each one.
pub struct SeenTransactions<N: Network> {
    seen: LruCache<N::TransactionID, AdmissionClass>,
    /// The freeze for which the deployments were last forgotten.
    forgotten_for: Option<FreezeWindow>,
    /// The proof switch window for which the proof-carrying transactions were last forgotten.
    forgotten_for_proofs: Option<FreezeWindow>,
}

impl<N: Network> SeenTransactions<N> {
    /// Initializes an empty cache with the given capacity.
    pub fn new(capacity: NonZeroUsize) -> Self {
        Self { seen: LruCache::new(capacity), forgotten_for: None, forgotten_for_proofs: None }
    }

    /// Records the transaction as seen, and returns `true` if it was already seen.
    pub fn insert(&mut self, transaction_id: N::TransactionID, class: AdmissionClass) -> bool {
        self.seen.put(transaction_id, class).is_some()
    }

    /// Returns `true` if the transaction was seen recently.
    #[cfg(test)]
    pub fn contains(&self, transaction_id: &N::TransactionID) -> bool {
        self.seen.contains(transaction_id)
    }

    /// Forgets the given transactions.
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
        self.forget_where(|class| class != AdmissionClass::Proofless);
    }

    /// Forgets every transaction of a class that `forgets` selects.
    fn forget_where(&mut self, forgets: impl Fn(AdmissionClass) -> bool) {
        let transaction_ids: Vec<_> =
            self.seen.iter().filter(|(_, class)| forgets(**class)).map(|(transaction_id, _)| *transaction_id).collect();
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
            sample_proofless_execution_transaction,
        },
        prelude::{MainnetV0, TestRng, U64, Zero},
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
        assert!(!seen.insert(deployment.id(), AdmissionClass::Deployment));
        assert!(!seen.insert(execution.id(), AdmissionClass::Proof));
        assert_eq!(
            queue.insert(deployment.id(), deployment.clone(), U64::zero(), Box::new(|| ())).unwrap(),
            QueueInsertion::Inserted
        );

        // A freeze passes: the queued deployment is dropped and forgotten.
        let freeze = FreezeWindow { start: 20, end: 30 };
        assert_eq!(queue.deployments.clear(), vec![deployment.id()]);
        seen.forget_deployments(freeze);

        // After the thaw, the same deployment is not recently seen, and is queued again.
        assert!(!seen.insert(deployment.id(), AdmissionClass::Deployment));
        assert_eq!(
            queue.insert(deployment.id(), deployment.clone(), U64::zero(), Box::new(|| ())).unwrap(),
            QueueInsertion::Inserted
        );
        // The execution is still recently seen.
        assert!(seen.insert(execution.id(), AdmissionClass::Proof));

        // The same freeze does not forget again, but a deployment recorded after the first forget (one
        // checked just before the freeze passed) is forgotten when it is dropped from the queue.
        seen.forget_deployments(freeze);
        assert!(seen.insert(deployment.id(), AdmissionClass::Deployment));
        seen.forget(&queue.deployments.clear());
        assert!(!seen.insert(deployment.id(), AdmissionClass::Deployment));
        // A new freeze forgets the deployments again.
        seen.forget_deployments(FreezeWindow { start: 40, end: 50 });
        assert!(!seen.insert(deployment.id(), AdmissionClass::Deployment));
    }

    /// A deployment and an execution seen before proofs are disabled, and dropped then, are not
    /// recently seen when resent after an enable. A proof-less execution stays seen throughout.
    #[test]
    fn test_resend_after_proofs_are_disabled() {
        let rng = &mut TestRng::default();
        let deployment = sample_deployment_transaction(2, 0, false, true, rng);
        let execution = sample_execution_transaction_with_fee(false, rng, 0);
        let proofless = sample_proofless_execution_transaction(rng);
        let mut seen = SeenTransactions::<CurrentNetwork>::new(NonZeroUsize::new(16).unwrap());
        let insert_all = |seen: &mut SeenTransactions<CurrentNetwork>| {
            (
                seen.insert(deployment.id(), AdmissionClass::Deployment),
                seen.insert(execution.id(), AdmissionClass::Proof),
                seen.insert(proofless.id(), AdmissionClass::Proofless),
            )
        };
        assert_eq!(insert_all(&mut seen), (false, false, false));

        // A disable passes: the proof-carrying transactions are forgotten, the proof-less execution is not.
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
