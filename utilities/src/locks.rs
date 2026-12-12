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

//! The lock types that snarkOS crates use.
//!
//! Building with `--cfg locktick` swaps every lock for its instrumented counterpart from the
//! `locktick` crate, which records where each lock and guard is taken. `.cargo/config.toml`
//! defines the cargo aliases that set the cfg.
//!
//! `locktick` comes from snarkVM's re-export, `snarkvm::utilities::locktick`, so these locks and
//! snarkVM's register with one copy of the crate, and [`spawn_lock_reporter`] logs both. Hazard: a
//! direct dependency on `locktick` can build a second copy, whose `lock_snapshots` misses
//! snarkVM's locks.
//!
//! Building with `--cfg shuttle` swaps the `parking_lot` locks for the ones of the `shuttle`
//! concurrency testing tool, and the types of [`crate::atomic`] with them. A shuttle test runs
//! its threads and tasks one at a time, and picks which one runs next at each operation on these
//! types.
//!
//! In that build, the `tokio` dependency of a workspace crate is the package
//! `shuttle-tokio-impl`: its `Cargo.toml` names one package for `cfg(shuttle)` and the other
//! one for `cfg(not(shuttle))`. The [`tokio`] locks are thus shuttle's as well, and so are the
//! tasks, the channels and the timers. The exceptions are `snarkos-cli` and
//! `snarkos-ledger-distribution`, which build a `tokio` runtime with options that shuttle's
//! runtime does not have. `snarkos-cli` and the `snarkos` binary do not compile in that build.
//!
//! Hazards of that build:
//! - These types panic outside a shuttle test, so the build can run no test that takes a lock
//!   without one. A `#[tokio::test]` is a shuttle test there.
//! - A `tokio` type of a crate that has the two entries is not the type of the same name in a
//!   crate that does not. A new crate that exchanges such a type with them needs the entries too.
//! - `tokio::time` has no clock: its `sleep` ends as soon as shuttle runs the task again, and its
//!   `timeout` ends only when the test expires it. [`crate::time`] has one, for the code that
//!   takes its timers from there.
//! - snarkVM keeps its own locks and the real `tokio`. Shuttle does not see them: no switch
//!   happens at them, and a test deadlocks if one thread waits for such a lock while its holder
//!   is switched out.
//! - `tokio::io`, `tokio::net`, `tokio::fs` and `tokio::signal` stay the real ones, and so do the
//!   types of `tokio-util` and `tokio-stream`. Shuttle does not see them either, and a socket or
//!   a signal handler has no `tokio` runtime to register with.
//! - The two cfgs are mutually exclusive.
//!
//! The submodules mirror the layout of `locktick`. A lock's methods return the guard alias of
//! its submodule in every build. Under `--cfg locktick` that guard is a `locktick::LockGuard`
//! that dereferences to the plain guard, and under `--cfg shuttle` it is the guard of shuttle's
//! lock. Code that passes a guard to an associated function of the plain guard type, such as
//! `parking_lot::MutexGuard::map`, compiles only in a release build without the cfgs.
//!
//! `clippy.toml` disallows the lock types of `parking_lot`, `tokio` and `locktick` everywhere
//! else. Turning these type aliases into `pub use` re-exports would make that lint flag every
//! user of them.
//!
//! # Locks, `rayon` and `tokio`
//!
//! The rules below apply to every lock of this module. Each module documents the order of its
//! own locks next to them, for example `certificate_updates` in the storage of the BFT.
//!
//! - A thread that waits for `rayon` holds no lock that a `rayon` task can wait for. The `rayon`
//!   workers that the thread needs can be busy with tasks that wait for the lock, and then no side
//!   can go on. A wait for `rayon` is a `cfg_*` iterator, `rayon::join`, `rayon::scope` or
//!   `ThreadPool::install`, and also each call into snarkVM that uses `rayon`, such as the check
//!   or the advance of a block, or the verification of a proof or a transaction.
//! - A read lock is enough for that deadlock. The `RwLock` of `parking_lot` is fair: a new reader
//!   waits behind a queued writer, and that writer can wait for the read lock that the thread
//!   holds.
//! - To work in parallel on data under a lock, copy what the work needs, release the lock, and
//!   then start the parallel work.
//! - A lock may stay held across `rayon` only when no `rayon` task takes it. A hazard note at the
//!   lock says so, as on the update lock of the ledger service of the BFT and on the pending
//!   blocks of the BFT sync.
//! - A tokio worker does not wait for `rayon`, and does not wait for a lock that another thread
//!   holds across `rayon`. The runtime has one worker for each core, so each such wait takes a
//!   worker from every other task. That work runs in `tokio::task::spawn_blocking`. Hazard: the
//!   code does not meet this rule yet. Several BFT paths wait for `rayon` on a tokio worker, for
//!   example the check of an incoming certificate, the transmissions of a peer's proposal, and
//!   block sync.
//!
//! A build with `debug_assertions` and neither cfg, such as the one of `cargo test`, counts the
//! guards of the [`parking_lot`] locks that each thread holds, and [`assert_no_lock_held`] panics
//! on a thread that holds one. The `cfg_*` macros of this crate call it before they hand work to
//! `rayon`. A thread that waits for `rayon` while it holds a lock can deadlock: the `rayon`
//! workers that it waits for can be busy with tasks that wait for that lock. In that build, the
//! types of these locks differ from the ones of `parking_lot`: they have only the methods of
//! `lock_api::Mutex` and `lock_api::RwLock` for a plain raw lock, so no upgradable, recursive or
//! timed lock, and no `Condvar`.
//! The [`tokio`] locks are not counted, since their guards can move to another thread at an
//! `.await`.
//!
//! Hazards of the check:
//! - It sees only the `cfg_*` macros of this crate. A direct call of `rayon`, and the `rayon`
//!   work inside snarkVM, such as in a ledger call, escape it.
//! - It counts the guards of one thread. A thread that holds a lock while it waits for another
//!   thread that runs `rayon` escapes it.
//! - It panics, and a panic fails a test only where the test sees it. A panic in a spawned task
//!   that nobody awaits is lost, the sync loop logs one and goes on, and `spawn_blocking` and the
//!   REST handlers turn one into an error.
//! - A `rayon` worker that holds a guard and waits for `rayon` can run another queued task. A
//!   check in that task counts the guard of the outer one, and the panic names the inner site.

#![allow(clippy::disallowed_types)]

#[cfg(all(debug_assertions, not(locktick), not(shuttle)))]
mod counted;

#[cfg(all(locktick, shuttle))]
compile_error!("`--cfg locktick` and `--cfg shuttle` both replace the locks of `snarkos_utilities::locks`: set one");

#[cfg(not(locktick))]
type Guard<G> = G;
#[cfg(locktick)]
type Guard<G> = ::snarkvm::utilities::locktick::LockGuard<G>;

/// Synchronous locks from `parking_lot`.
pub mod parking_lot {
    use super::Guard;

    /// The module whose guards the locks of `backend` hand out, wrapped or not.
    #[cfg(all(debug_assertions, not(locktick), not(shuttle)))]
    use super::counted as guards;
    #[cfg(any(locktick, all(not(shuttle), not(debug_assertions))))]
    use ::parking_lot as guards;
    #[cfg(shuttle)]
    use ::shuttle_parking_lot as guards;

    #[cfg(locktick)]
    use ::snarkvm::utilities::locktick::parking_lot as backend;
    #[cfg(not(locktick))]
    use guards as backend;

    pub type Mutex<T> = backend::Mutex<T>;
    pub type RwLock<T> = backend::RwLock<T>;
    pub type MutexGuard<'a, T> = Guard<guards::MutexGuard<'a, T>>;
    pub type RwLockReadGuard<'a, T> = Guard<guards::RwLockReadGuard<'a, T>>;
    pub type RwLockWriteGuard<'a, T> = Guard<guards::RwLockWriteGuard<'a, T>>;
}

/// Asynchronous locks from `tokio::sync`.
pub mod tokio {
    use super::Guard;

    #[cfg(locktick)]
    use ::snarkvm::utilities::locktick::tokio as backend;
    #[cfg(not(locktick))]
    use ::tokio::sync as backend;

    pub type Mutex<T> = backend::Mutex<T>;
    pub type RwLock<T> = backend::RwLock<T>;
    pub type MutexGuard<'a, T> = Guard<::tokio::sync::MutexGuard<'a, T>>;
    pub type RwLockReadGuard<'a, T> = Guard<::tokio::sync::RwLockReadGuard<'a, T>>;
    pub type RwLockWriteGuard<'a, T> = Guard<::tokio::sync::RwLockWriteGuard<'a, T>>;
}

/// Panics if the current thread holds a guard of a [`parking_lot`] lock.
///
/// Call it before code that waits for `rayon`. It does nothing in a build that does not count the
/// guards, such as a release build or one with `--cfg locktick` or `--cfg shuttle`.
#[track_caller]
#[inline]
pub fn assert_no_lock_held() {
    #[cfg(all(debug_assertions, not(locktick), not(shuttle)))]
    {
        let held = counted::held_guards();
        assert!(
            held == 0,
            "this thread enters `rayon` while it holds {held} guard(s) of `snarkos_utilities::locks::parking_lot`, \
             which can deadlock: a `rayon` worker that this thread waits for can wait for one of these locks"
        );
    }
}

/// Under `--cfg locktick`, spawns a thread that logs every lock guard that is held or waited
/// for, every three seconds. Otherwise, does nothing.
pub fn spawn_lock_reporter() {
    #[cfg(locktick)]
    std::thread::spawn(|| {
        loop {
            tracing::info!("[locktick] checking for active lock guards");
            let ts = std::time::Instant::now();
            let mut infos = ::snarkvm::utilities::locktick::lock_snapshots();
            infos.sort_unstable_by(|l1, l2| l1.location.cmp(&l2.location));

            for lock in infos {
                let mut guards = lock.known_guards.values().filter(|g| g.is_in_use()).collect::<Vec<_>>();
                guards.sort_unstable_by(|g1, g2| g1.location.cmp(&g2.location));

                for guard in guards {
                    let location = &guard.location;
                    let kind = guard.kind;
                    let num_uses = guard.num_uses;
                    let active_users = guard.num_active_uses();
                    let avg_duration = guard.avg_duration();
                    let avg_wait_time = guard.avg_wait_time();
                    let num_waiting = guard.num_waiting();
                    tracing::info!(
                        "[locktick] {location} ({:?}): {num_uses}; {active_users} active; {num_waiting} waiting; avg d: {:?}; avg w: {:?}",
                        kind,
                        avg_duration,
                        avg_wait_time
                    );
                }
            }
            tracing::debug!("[locktick] finished the check in {:?}", ts.elapsed());
            std::thread::sleep(std::time::Duration::from_secs(3));
        }
    });
}

#[cfg(all(test, debug_assertions, not(locktick), not(shuttle)))]
mod tests {
    use super::{assert_no_lock_held, parking_lot::*};

    #[test]
    #[should_panic(expected = "holds 1 guard(s)")]
    fn mutex_guard_is_counted() {
        let mutex = Mutex::new(());
        let _guard = mutex.lock();
        assert_no_lock_held();
    }

    #[test]
    #[should_panic(expected = "holds 2 guard(s)")]
    fn read_and_write_guards_are_counted() {
        let (first, second) = (RwLock::new(()), RwLock::new(()));
        let _read = first.read();
        let _write = second.write();
        assert_no_lock_held();
    }

    #[test]
    fn released_guards_are_not_counted() {
        let (mutex, rwlock) = (Mutex::new(()), RwLock::new(()));
        drop(mutex.lock());
        drop((rwlock.read(), rwlock.read()));
        drop(rwlock.write());
        assert_no_lock_held();
    }

    #[test]
    fn guards_of_other_threads_and_failed_attempts_are_not_counted() {
        let (mutex, rwlock) = (Mutex::new(()), RwLock::new(()));
        let _guard = mutex.lock();
        let _write = rwlock.write();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                assert!(mutex.try_lock().is_none());
                assert!(rwlock.try_read().is_none());
                assert!(rwlock.try_write().is_none());
                assert_no_lock_held();
            });
        });
    }
}
