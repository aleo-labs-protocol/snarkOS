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

//! The `rayon` macros of `snarkvm::utilities`, each behind a call to
//! [`assert_no_lock_held`](crate::locks::assert_no_lock_held).
//!
//! `clippy.toml` disallows snarkVM's macros of these names. A macro expands to `::snarkvm::...`,
//! so the crate that calls it needs a `snarkvm` dependency with the `utilities` feature.
//!
//! Hazard: the check runs where the iterator is made. An iterator made before a lock is taken
//! and consumed while the lock is held escapes it.

/// Asserts that the thread holds no lock, then expands to `snarkvm::utilities::cfg_iter!`.
#[macro_export]
macro_rules! cfg_iter {
    ($($args:tt)*) => {{
        $crate::locks::assert_no_lock_held();
        #[allow(clippy::disallowed_macros)]
        let iter = ::snarkvm::utilities::cfg_iter!($($args)*);
        iter
    }};
}

/// Asserts that the thread holds no lock, then expands to `snarkvm::utilities::cfg_iter_mut!`.
#[macro_export]
macro_rules! cfg_iter_mut {
    ($($args:tt)*) => {{
        $crate::locks::assert_no_lock_held();
        #[allow(clippy::disallowed_macros)]
        let iter = ::snarkvm::utilities::cfg_iter_mut!($($args)*);
        iter
    }};
}

/// Asserts that the thread holds no lock, then expands to `snarkvm::utilities::cfg_into_iter!`.
#[macro_export]
macro_rules! cfg_into_iter {
    ($($args:tt)*) => {{
        $crate::locks::assert_no_lock_held();
        #[allow(clippy::disallowed_macros)]
        let iter = ::snarkvm::utilities::cfg_into_iter!($($args)*);
        iter
    }};
}

/// Asserts that the thread holds no lock, then expands to `snarkvm::utilities::cfg_sorted_by!`.
#[macro_export]
macro_rules! cfg_sorted_by {
    ($($args:tt)*) => {{
        $crate::locks::assert_no_lock_held();
        #[allow(clippy::disallowed_macros)]
        let iter = ::snarkvm::utilities::cfg_sorted_by!($($args)*);
        iter
    }};
}
