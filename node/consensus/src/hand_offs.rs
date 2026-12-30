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

use snarkos_utilities::locks::parking_lot::Mutex;

use snarkvm::prelude::Network;

use std::{collections::HashMap, sync::Arc};

/// The transactions on their way to the BFT worker, and how many times each one is.
#[derive(Clone)]
pub struct HandOffs<N: Network>(Arc<Mutex<HashMap<N::TransactionID, usize>>>);

impl<N: Network> Default for HandOffs<N> {
    fn default() -> Self {
        Self(Default::default())
    }
}

impl<N: Network> HandOffs<N> {
    /// Starts a hand-off of the given transaction, which ends when the returned guard is dropped.
    pub fn start(&self, transaction_id: N::TransactionID) -> HandOff<N> {
        *self.0.lock().entry(transaction_id).or_default() += 1;
        HandOff { hand_offs: self.clone(), transaction_id }
    }

    /// Returns `true` if the given transaction is on its way to the BFT worker.
    pub fn contains(&self, transaction_id: &N::TransactionID) -> bool {
        self.0.lock().contains_key(transaction_id)
    }
}

/// A hand-off of a transaction to the BFT worker.
pub struct HandOff<N: Network> {
    hand_offs: HandOffs<N>,
    transaction_id: N::TransactionID,
}

impl<N: Network> Drop for HandOff<N> {
    fn drop(&mut self) {
        let mut hand_offs = self.hand_offs.0.lock();
        if let Some(count) = hand_offs.get_mut(&self.transaction_id) {
            *count -= 1;
            if *count == 0 {
                hand_offs.remove(&self.transaction_id);
            }
        }
    }
}
