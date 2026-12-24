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

use snarkvm::{
    console::account::Identity,
    ledger::narwhal::{BatchHeader, TransmissionID},
    prelude::Network,
};

use std::collections::HashMap;

/// The pending transaction of a payer.
struct Holder<N: Network> {
    /// The transmission ID of the transaction. The transaction ID alone does not commit to the signature.
    transmission_id: TransmissionID<N>,
    /// The first block height that cannot include the transaction, if it has one.
    expires_at: Option<u32>,
    /// The block height at which the transaction entered the memory pool, or left it for the BFT.
    height: u32,
}

/// The payers with a pending transaction whose fee a signature authorizes, at most one transaction per payer.
///
/// A payer must be taken only for a transaction whose fee was checked: anyone can name any payer in a
/// transaction that is not checked.
pub struct PendingPayers<N: Network> {
    /// The pending transaction of each payer.
    holders: HashMap<Identity<N>, Holder<N>>,
    /// The payer of each pending transaction.
    payers: HashMap<N::TransactionID, Identity<N>>,
    /// The block height of the last expiry run, if any.
    last_expiry_height: Option<u32>,
}

impl<N: Network> Default for PendingPayers<N> {
    fn default() -> Self {
        Self { holders: Default::default(), payers: Default::default(), last_expiry_height: None }
    }
}

impl<N: Network> PendingPayers<N> {
    /// The number of blocks after which a transaction that left the memory pool for the BFT releases its payer.
    pub const MAX_AGE: u32 = BatchHeader::<N>::MAX_GC_ROUNDS as u32;

    /// Returns `true` if no payer has a pending transaction.
    pub fn is_empty(&self) -> bool {
        self.holders.is_empty()
    }

    /// Returns the pending transaction of the given payer, unless it is the given transaction.
    pub fn conflict(&self, payer: &Identity<N>, transmission_id: &TransmissionID<N>) -> Option<TransmissionID<N>> {
        self.holders.get(payer).map(|holder| holder.transmission_id).filter(|holder| holder != transmission_id)
    }

    /// Returns `true` if the given transaction is the pending transaction of the given payer.
    pub fn holds(&self, payer: &Identity<N>, transmission_id: &TransmissionID<N>) -> bool {
        self.holders.get(payer).is_some_and(|holder| holder.transmission_id == *transmission_id)
    }

    /// Makes the given transaction the pending transaction of the given payer, from the given block height. Returns
    /// `false`, and changes nothing, if the payer has another one.
    pub fn take(
        &mut self,
        payer: Identity<N>,
        transmission_id: TransmissionID<N>,
        expires_at: Option<u32>,
        height: u32,
    ) -> bool {
        let Some(transaction_id) = transmission_id.transaction() else { return false };
        if self.conflict(&payer, &transmission_id).is_some() {
            return false;
        }
        self.holders.insert(payer, Holder { transmission_id, expires_at, height });
        self.payers.insert(transaction_id, payer);
        true
    }

    /// Counts the age of the given transactions, which left the memory pool for the BFT, from the given block height.
    pub fn left_queue(&mut self, transaction_ids: impl IntoIterator<Item = N::TransactionID>, height: u32) {
        for transaction_id in transaction_ids {
            if let Some(holder) = self.payers.get(&transaction_id).and_then(|payer| self.holders.get_mut(payer)) {
                holder.height = height;
            }
        }
    }

    /// Releases the payer of the given transaction. A pending transaction with the same transaction ID and another
    /// checksum keeps its payer.
    pub fn release(&mut self, transmission_id: &TransmissionID<N>) {
        if let Some(transaction_id) = transmission_id.transaction()
            && let Some(payer) = self.payers.get(&transaction_id)
            && self.holds(payer, transmission_id)
        {
            self.release_id(&transaction_id);
        }
    }

    /// Releases the payer of the pending transaction with the given transaction ID, whatever its checksum.
    pub fn release_id(&mut self, transaction_id: &N::TransactionID) {
        if let Some(payer) = self.payers.remove(transaction_id) {
            self.holders.remove(&payer);
        }
    }

    /// Returns `true` if [`Self::expire`] has not run at the given block height.
    pub fn must_expire(&self, height: u32) -> bool {
        self.last_expiry_height != Some(height)
    }

    /// Releases the payers of the transactions that no block after the given height can include, and returns the IDs
    /// of those transactions. Also releases the payers of the transactions that left the memory pool
    /// [`Self::MAX_AGE`] blocks ago; `is_queued` tells whether a transaction is still in the memory pool.
    pub fn expire(&mut self, height: u32, is_queued: impl Fn(&N::TransactionID) -> bool) -> Vec<N::TransactionID> {
        self.last_expiry_height = Some(height);
        let mut expired = Vec::new();
        let mut aged = Vec::new();
        for (transaction_id, payer) in &self.payers {
            let Some(holder) = self.holders.get(payer) else { continue };
            // The next block is at `height + 1`, and a block includes the transaction only below `expires_at`.
            if holder.expires_at.is_some_and(|expires_at| expires_at <= height.saturating_add(1)) {
                expired.push(*transaction_id);
            } else if height.saturating_sub(holder.height) >= Self::MAX_AGE && !is_queued(transaction_id) {
                aged.push(*transaction_id);
            }
        }
        for transaction_id in expired.iter().chain(&aged) {
            self.release_id(transaction_id);
        }
        expired
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use snarkvm::prelude::{Address, Field, MainnetV0, Rng, TestRng, Uniform};

    type CurrentNetwork = MainnetV0;

    const MAX_AGE: u32 = PendingPayers::<CurrentNetwork>::MAX_AGE;

    fn sample_id(rng: &mut TestRng) -> TransmissionID<CurrentNetwork> {
        TransmissionID::Transaction(Field::<CurrentNetwork>::rand(rng).into(), rng.random())
    }

    #[test]
    fn a_payer_has_one_pending_transaction() {
        let rng = &mut TestRng::default();
        let mut payers = PendingPayers::<CurrentNetwork>::default();
        let (payer, other_payer) = (Identity::Old(Address::rand(rng)), Identity::Old(Address::rand(rng)));
        let (first, second) = (sample_id(rng), sample_id(rng));

        assert!(payers.take(payer, first, None, 0));
        assert!(payers.holds(&payer, &first));
        assert_eq!(payers.conflict(&payer, &first), None);
        assert_eq!(payers.conflict(&payer, &second), Some(first));
        assert!(!payers.take(payer, second, None, 0));
        assert!(payers.holds(&payer, &first));
        // Another payer is independent.
        assert!(payers.take(other_payer, second, None, 0));

        // Once released, the payer is free.
        payers.release(&first);
        assert!(payers.take(payer, sample_id(rng), None, 0));
        assert!(payers.holds(&other_payer, &second));
    }

    #[test]
    fn short_identities_hold_and_release_their_own_transactions() {
        use snarkvm::console::account::{ReceiveHash, ShortIdentity};
        let rng = &mut TestRng::default();
        let mut payers = PendingPayers::<CurrentNetwork>::default();
        let account = |tag| Identity::New(ShortIdentity::from_spend(&[1; 64], ReceiveHash::public_only([tag; 64])));
        let (first, second) = (sample_id(rng), sample_id(rng));
        assert!(payers.take(account(1), first, None, 0));
        assert!(!payers.take(account(1), second, None, 0));
        assert!(payers.take(account(2), second, None, 0));
        payers.release(&first);
        assert!(payers.holds(&account(2), &second));
        assert!(payers.take(account(1), sample_id(rng), None, 1));
    }

    #[test]
    fn a_copy_with_another_checksum_does_not_release_the_payer() {
        let rng = &mut TestRng::default();
        let mut payers = PendingPayers::<CurrentNetwork>::default();
        let payer = Identity::Old(Address::rand(rng));
        let transaction_id = Field::<CurrentNetwork>::rand(rng).into();
        let (valid, copy) =
            (TransmissionID::Transaction(transaction_id, 1), TransmissionID::Transaction(transaction_id, 2));

        assert!(payers.take(payer, valid, None, 0));
        assert!(!payers.take(payer, copy, None, 0));
        payers.release(&copy);
        assert!(payers.holds(&payer, &valid));
        // A settled transaction releases its payer by its ID.
        payers.release_id(&transaction_id);
        assert!(payers.is_empty() && payers.payers.is_empty());
    }

    #[test]
    fn a_payer_is_released_when_no_later_block_can_include_its_transaction() {
        let rng = &mut TestRng::default();
        let mut payers = PendingPayers::<CurrentNetwork>::default();
        let (payer, id) = (Identity::Old(Address::rand(rng)), sample_id(rng));
        assert!(payers.take(payer, id, Some(20), 5));

        // The block at height 19 can include the transaction, and the one at height 20 cannot.
        assert!(payers.expire(18, |_| false).is_empty());
        assert!(payers.holds(&payer, &id));
        // A transaction in the memory pool expires too.
        assert_eq!(payers.expire(19, |_| true), vec![id.transaction().unwrap()]);
        assert!(payers.is_empty());
    }

    #[test]
    fn a_payer_is_released_by_age_once_its_transaction_left_the_pool() {
        let rng = &mut TestRng::default();
        let mut payers = PendingPayers::<CurrentNetwork>::default();
        let (payer, id) = (Identity::Old(Address::rand(rng)), sample_id(rng));
        assert!(payers.take(payer, id, None, 5));

        assert!(payers.must_expire(5));
        payers.expire(5 + MAX_AGE - 1, |_| false);
        assert!(!payers.must_expire(5 + MAX_AGE - 1) && payers.must_expire(5 + MAX_AGE));
        assert!(payers.holds(&payer, &id));
        // In the memory pool, the transaction keeps its payer at any age.
        payers.expire(5 + MAX_AGE, |queued| Some(*queued) == id.transaction());
        assert!(payers.holds(&payer, &id));
        // The age counts from the last time the transaction took the payer.
        assert!(payers.take(payer, id, None, 5 + MAX_AGE));
        payers.expire(5 + 2 * MAX_AGE - 1, |_| false);
        assert!(payers.holds(&payer, &id));
        assert!(payers.expire(5 + 2 * MAX_AGE, |_| false).is_empty());
        assert!(payers.is_empty());
    }
}
