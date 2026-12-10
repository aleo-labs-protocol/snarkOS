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

//! `parking_lot` locks that count, per thread, the guards that the thread holds.
//!
//! The guards are not `Send`, so a guard is released on the thread that took it, and a
//! thread-local count stays exact. Hazard: a guard passed to `std::mem::forget`, or one that
//! `leak` or a `force_unlock` method bypasses, stays counted, or is not counted, for the rest of
//! the life of the thread.

use ::parking_lot::lock_api::{self, GuardNoSend};
use std::cell::Cell;

thread_local! {
    static HELD_GUARDS: Cell<usize> = const { Cell::new(0) };
}

fn acquired() {
    HELD_GUARDS.with(|held| held.set(held.get() + 1));
}

fn released() {
    HELD_GUARDS.with(|held| held.set(held.get().checked_sub(1).expect("the count of held guards went below zero")));
}

/// Returns the number of guards of these locks that the current thread holds.
pub(super) fn held_guards() -> usize {
    HELD_GUARDS.with(Cell::get)
}

pub struct RawMutex(::parking_lot::RawMutex);

// SAFETY: every method forwards to `parking_lot::RawMutex`, which upholds the contract.
unsafe impl lock_api::RawMutex for RawMutex {
    type GuardMarker = GuardNoSend;

    const INIT: Self = Self(::parking_lot::RawMutex::INIT);

    fn lock(&self) {
        self.0.lock();
        acquired();
    }

    fn try_lock(&self) -> bool {
        let locked = self.0.try_lock();
        if locked {
            acquired();
        }
        locked
    }

    unsafe fn unlock(&self) {
        released();
        // SAFETY: the caller holds the lock, as `lock_api::RawMutex::unlock` requires.
        unsafe { self.0.unlock() }
    }

    fn is_locked(&self) -> bool {
        self.0.is_locked()
    }
}

pub struct RawRwLock(::parking_lot::RawRwLock);

// SAFETY: every method forwards to `parking_lot::RawRwLock`, which upholds the contract.
unsafe impl lock_api::RawRwLock for RawRwLock {
    type GuardMarker = GuardNoSend;

    const INIT: Self = Self(::parking_lot::RawRwLock::INIT);

    fn lock_shared(&self) {
        self.0.lock_shared();
        acquired();
    }

    fn try_lock_shared(&self) -> bool {
        let locked = self.0.try_lock_shared();
        if locked {
            acquired();
        }
        locked
    }

    unsafe fn unlock_shared(&self) {
        released();
        // SAFETY: the caller holds a shared lock, as `lock_api::RawRwLock::unlock_shared` requires.
        unsafe { self.0.unlock_shared() }
    }

    fn lock_exclusive(&self) {
        self.0.lock_exclusive();
        acquired();
    }

    fn try_lock_exclusive(&self) -> bool {
        let locked = self.0.try_lock_exclusive();
        if locked {
            acquired();
        }
        locked
    }

    unsafe fn unlock_exclusive(&self) {
        released();
        // SAFETY: the caller holds the exclusive lock, as `lock_api::RawRwLock::unlock_exclusive`
        // requires.
        unsafe { self.0.unlock_exclusive() }
    }

    fn is_locked(&self) -> bool {
        self.0.is_locked()
    }

    fn is_locked_exclusive(&self) -> bool {
        self.0.is_locked_exclusive()
    }
}

pub type Mutex<T> = lock_api::Mutex<RawMutex, T>;
pub type RwLock<T> = lock_api::RwLock<RawRwLock, T>;
pub type MutexGuard<'a, T> = lock_api::MutexGuard<'a, RawMutex, T>;
pub type RwLockReadGuard<'a, T> = lock_api::RwLockReadGuard<'a, RawRwLock, T>;
pub type RwLockWriteGuard<'a, T> = lock_api::RwLockWriteGuard<'a, RawRwLock, T>;
