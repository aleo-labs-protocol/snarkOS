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

//! The node's budget for the bytes of the reply items that its connections hold: the items in
//! assembly, and the item that each reply returned last.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const KIB: u64 = 1024;
/// The largest budget, in KiB: what a semaphore holds on every platform.
const MAX_KIB: u64 = (1 << 29) - 1;

/// How many bytes of bulk items a node may hold while they are still being received, and while
/// the reader of a reply works on the item that the reply returned last (see `Response::next`).
/// Cheap to clone; clones share the budget. Items wait for it first come, first served: a small
/// item waits behind a large one that the budget does not cover yet.
///
/// A connection has a share of it, `share_bytes`: its items wait for the share first, and none
/// is above the share (`Route::max_item_bytes`). So the items of one connection hold at most a
/// quarter of the budget, or 1 KiB of a budget below 4 KiB.
#[derive(Debug, Clone)]
pub struct Budget {
    /// A permit for each KiB that no item is charged for.
    free: Arc<Semaphore>,
    total_kib: u32,
}

impl Budget {
    /// The bytes of the default budget.
    pub const DEFAULT_BYTES: u64 = 1024 * 1024 * 1024;

    /// A budget of `bytes`, rounded up to whole KiB: at least 1 KiB, and at most 2^29 - 1 KiB.
    pub fn new(bytes: u64) -> Self {
        let total_kib = bytes.div_ceil(KIB).clamp(1, MAX_KIB) as u32;
        Self { free: Arc::new(Semaphore::new(total_kib as usize)), total_kib }
    }

    /// The whole budget.
    pub fn total_bytes(&self) -> u64 {
        u64::from(self.total_kib) * KIB
    }

    /// The share of one connection: a quarter of the budget, in whole KiB, and at least 1 KiB.
    pub fn share_bytes(&self) -> u64 {
        u64::from(self.share_kib()) * KIB
    }

    fn share_kib(&self) -> u32 {
        (self.total_kib / 4).max(1)
    }

    /// The part of the budget that no item is charged for. An item that waits for the budget may
    /// already hold what was available.
    pub fn available_bytes(&self) -> u64 {
        self.free.available_permits() as u64 * KIB
    }

    /// The share of a new connection.
    pub(crate) fn share(&self) -> Share {
        Share { free: Arc::new(Semaphore::new(self.share_kib() as usize)), budget: self.clone() }
    }
}

impl Default for Budget {
    fn default() -> Self {
        Self::new(Self::DEFAULT_BYTES)
    }
}

/// The share that one connection has of the node's budget. Cheap to clone; clones are the share of
/// the same connection.
#[derive(Debug, Clone)]
pub(crate) struct Share {
    /// A permit for each KiB of the share that no item of the connection is charged for.
    free: Arc<Semaphore>,
    budget: Budget,
}

impl Share {
    /// Waits until the share of the connection covers an item of `bytes`, which is at most the
    /// share, and then until the budget of the node does: each first come first served, and in
    /// whole KiB, rounded up. `None` for an empty item, which is not charged.
    ///
    /// An item that waits for its share holds nothing of the budget, and one that has both needs
    /// nothing more to be received. Dropping the future gives back what it took.
    ///
    /// `has_share` is set once the share covers the item: from then on it waits for the budget.
    pub(crate) async fn charge_telling(&self, bytes: u64, has_share: &AtomicBool) -> Option<Charge> {
        let kib = bytes.div_ceil(KIB);
        if kib == 0 {
            return None;
        }
        let share_kib = self.budget.share_kib();
        debug_assert!(kib <= u64::from(share_kib), "an item of {bytes} bytes is above the share");
        let kib = kib.min(u64::from(share_kib)) as u32;
        // The semaphores are never closed.
        let share = self.free.clone().acquire_many_owned(kib).await.ok()?;
        has_share.store(true, Ordering::Relaxed);
        let budget = self.budget.free.clone().acquire_many_owned(kib).await.ok()?;
        Some(Charge { _budget: budget, _share: share })
    }

    /// As `charge_telling`, for a caller that does not ask what the item waits for.
    #[cfg(test)]
    pub(crate) async fn charge(&self, bytes: u64) -> Option<Charge> {
        self.charge_telling(bytes, &AtomicBool::new(false)).await
    }

    /// The whole share.
    pub(crate) fn total_bytes(&self) -> u64 {
        self.budget.share_bytes()
    }

    /// The part of the share that no item is charged for. An item that waits for the share may
    /// already hold what was available.
    #[cfg(test)]
    pub(crate) fn available_bytes(&self) -> u64 {
        self.free.available_permits() as u64 * KIB
    }
}

/// What an item is charged from when its length has arrived. Dropping it gives that back to the
/// budget and to the share of the connection.
pub(crate) struct Charge {
    _budget: OwnedSemaphorePermit,
    _share: OwnedSemaphorePermit,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::{Future, poll_fn},
        pin::Pin,
        task::Poll,
    };

    #[test]
    fn budget_rounding() {
        for (bytes, kib) in [(0, 1), (1, 1), (1024, 1), (1025, 2), (u64::MAX, MAX_KIB)] {
            let budget = Budget::new(bytes);
            assert_eq!((budget.total_bytes(), budget.available_bytes()), (kib * KIB, kib * KIB), "{bytes}");
        }
        assert_eq!(Budget::default().total_bytes(), 1 << 30);
        assert_eq!(Budget::DEFAULT_BYTES, 1 << 30);
    }

    #[test]
    fn a_share_is_a_quarter() {
        for (kib, share_kib) in [(1, 1), (3, 1), (4, 1), (7, 1), (8, 2), (1024, 256), (1 << 20, 1 << 18)] {
            let budget = Budget::new(kib * KIB);
            assert_eq!(budget.share_bytes(), share_kib * KIB, "{kib}");
            assert_eq!(budget.share().available_bytes(), share_kib * KIB, "{kib}");
        }
        assert_eq!(Budget::default().share_bytes(), 256 << 20);
    }

    #[tokio::test]
    async fn charges_are_rounded_up() {
        let budget = Budget::new(16 * KIB);
        let (share, other) = (budget.share(), budget.share());
        assert!(share.charge(0).await.is_none());
        assert_eq!((share.available_bytes(), budget.available_bytes()), (4 * KIB, 16 * KIB));

        let one = share.charge(1).await;
        assert_eq!((share.available_bytes(), budget.available_bytes()), (3 * KIB, 15 * KIB));
        let two = share.charge(KIB + 1).await;
        assert_eq!((share.available_bytes(), budget.available_bytes()), (KIB, 13 * KIB));
        // Clones share the budget, and the share. Another connection has a share of its own.
        assert_eq!((share.clone().available_bytes(), budget.clone().available_bytes()), (KIB, 13 * KIB));
        assert_eq!(other.available_bytes(), 4 * KIB);
        drop((one, two));
        assert_eq!((share.available_bytes(), budget.available_bytes()), (4 * KIB, 16 * KIB));

        // The whole share.
        let all = share.charge(share.total_bytes()).await;
        assert_eq!((share.available_bytes(), budget.available_bytes()), (0, 12 * KIB));
        assert_eq!(other.available_bytes(), 4 * KIB);
        drop(all);
        assert_eq!((share.available_bytes(), budget.available_bytes()), (4 * KIB, 16 * KIB));
    }

    #[tokio::test]
    async fn a_dropped_wait_for_the_budget_gives_the_share_back() {
        let budget = Budget::new(8 * KIB);
        let share = budget.share();
        let mut all = Vec::new();
        for _ in 0..4 {
            all.push(budget.share().charge(2 * KIB).await);
        }
        assert_eq!(budget.available_bytes(), 0);

        // The item has its share and waits for the budget.
        let mut waiting = Box::pin(share.charge(KIB));
        assert!(std::future::poll_fn(|cx| std::task::Poll::Ready(waiting.as_mut().poll(cx).is_pending())).await);
        assert_eq!(share.available_bytes(), KIB);
        drop(waiting);
        assert_eq!(share.available_bytes(), 2 * KIB);
        drop(all);
        assert_eq!(budget.available_bytes(), 8 * KIB);
    }

    #[tokio::test]
    async fn first_come_first_served_holds_for_the_share_and_the_budget() {
        /// Polls a charge once.
        async fn poll(charge: &mut Pin<Box<impl Future<Output = Option<Charge>>>>) -> Poll<Option<Charge>> {
            poll_fn(|cx| Poll::Ready(charge.as_mut().poll(cx))).await
        }

        // The share: 2 KiB of its 4 are free. The large item waits for them, and holds them.
        let budget = Budget::new(16 * KIB);
        let share = budget.share();
        let held = share.charge(2 * KIB).await;
        let (mut large, mut small) = (Box::pin(share.charge(4 * KIB)), Box::pin(share.charge(KIB)));
        assert!(poll(&mut large).await.is_pending() && poll(&mut small).await.is_pending());
        assert_eq!((share.available_bytes(), budget.available_bytes()), (0, 14 * KIB));
        // The small item, which the share covered all along, waits until the large one is given back.
        drop(held);
        let charged = poll(&mut large).await;
        assert!(charged.is_ready() && poll(&mut small).await.is_pending());
        drop(charged);
        assert!(poll(&mut small).await.is_ready());
        assert_eq!((share.available_bytes(), budget.available_bytes()), (4 * KIB, 16 * KIB));

        // The budget: 2 KiB of its 16 are free. The large item has its share and waits for the budget.
        let shares: [Share; 5] = std::array::from_fn(|_| budget.share());
        let _full = [shares[0].charge(4 * KIB).await, shares[1].charge(4 * KIB).await, shares[2].charge(4 * KIB).await];
        let held = shares[3].charge(2 * KIB).await;
        let (mut large, mut small) = (Box::pin(shares[4].charge(4 * KIB)), Box::pin(shares[3].charge(KIB)));
        assert!(poll(&mut large).await.is_pending() && poll(&mut small).await.is_pending());
        assert_eq!((shares[3].available_bytes(), shares[4].available_bytes(), budget.available_bytes()), (KIB, 0, 0));
        // What is given back goes to the large item, and the small one waits for what that leaves.
        drop(held);
        let charged = poll(&mut large).await;
        assert!(charged.is_ready() && poll(&mut small).await.is_pending());
        drop(charged);
        assert!(poll(&mut small).await.is_ready());
    }
}
