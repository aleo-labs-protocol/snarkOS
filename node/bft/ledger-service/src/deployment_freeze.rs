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

//! Node policy for the deployment freeze (`aleo_protocol_controls.aleo`).
//!
//! From the block after a freeze passes until its `end`, a node turns every deployment away before it
//! checks the fee or the proofs, before it admits the deployment to its mempool, and before it
//! forwards it. Consensus rejects (and charges) a frozen deployment that still reaches a block; this
//! policy keeps honest deployments from getting that far.

use snarkvm::{
    ledger::{Transaction, narwhal::Data},
    prelude::{Network, Result},
    synthesizer::process::aleo_protocol_controls::FreezeWindow,
};

use std::{
    sync::RwLock,
    time::{Duration, Instant},
};

/// How often a failed read of the deployment freeze is logged as a warning. Others are logged at debug.
const FAILURE_WARNING_INTERVAL: Duration = Duration::from_secs(60);

/// The error for a deployment that arrives while deployments are frozen.
///
/// It is a type of its own, so that callers can tell a policy refusal from a failed check, for
/// example to answer a REST request with 422 whatever the sync status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "Deployments are frozen by validator vote (aleo_protocol_controls.aleo) until block {end}; from that block, create the deployment transaction again and send the new one"
)]
pub struct DeploymentsFrozen {
    /// The first height after the freeze.
    pub end: u32,
}

impl DeploymentsFrozen {
    /// Returns `true` if `error`, or an error it wraps, is a [`DeploymentsFrozen`].
    pub fn is_in(error: &anyhow::Error) -> bool {
        error.chain().any(|cause| cause.is::<Self>())
    }
}

/// Returns an error if a deployment arrives while `policy`, the freeze window that applies to the
/// next block, is set. Callers that may see other transactions check that it is a deployment first.
pub fn check_deployment_not_frozen(policy: Option<FreezeWindow>) -> Result<()> {
    match policy {
        Some(freeze) => Err(DeploymentsFrozen { end: freeze.end }.into()),
        None => Ok(()),
    }
}

/// Runs `check` on a transaction, unless it is a deployment and `policy` reports a freeze when the
/// check is about to start.
///
/// Callers run this inside the blocking task that verifies the transaction, so that a freeze that
/// passes while the task waits for a thread keeps the verification from running.
pub fn check_unless_frozen<T>(
    is_deploy: bool,
    policy: impl FnOnce() -> Option<FreezeWindow>,
    check: impl FnOnce() -> Result<T>,
) -> Result<T> {
    if is_deploy {
        check_deployment_not_frozen(policy())?;
    }
    check()
}

/// Returns `true` if the transaction is a deployment, without deserializing a buffered transaction.
///
/// A serialized transaction starts with its version (1) and its variant (0 for a deployment). Bytes
/// with another version do not deserialize, so this returns `false` for them, and they are rejected
/// when deserialized. The router, the worker, and the primary all use this check.
pub fn is_deployment<N: Network>(transaction: &Data<Transaction<N>>) -> bool {
    match transaction {
        Data::Object(transaction) => transaction.is_deploy(),
        Data::Buffer(bytes) => bytes.starts_with(&[1, 0]),
    }
}

/// Caches the deployment freeze policy for the current tip, so it is read from the ledger at most once per block.
#[derive(Debug)]
pub struct DeploymentFreezeCache<N: Network> {
    /// The tip the cached value was read at, and the value.
    cached: RwLock<Option<(N::BlockHash, Option<FreezeWindow>)>>,
    /// When a failed read was last logged as a warning.
    last_failure_warning: RwLock<Option<Instant>>,
}

impl<N: Network> Default for DeploymentFreezeCache<N> {
    fn default() -> Self {
        Self { cached: RwLock::new(None), last_failure_warning: RwLock::new(None) }
    }
}

impl<N: Network> DeploymentFreezeCache<N> {
    /// Returns the freeze window if deployments should be turned away for the block after `tip`.
    ///
    /// `read` is called only when the tip has changed since the last successful read. Callers that
    /// miss at the same time wait for one read, which is made under the write lock. A failed read is
    /// logged and treated as no freeze, since this is node policy and consensus still enforces the
    /// freeze. It is not cached, so the next call reads again, and it is logged as a warning at most once
    /// every `FAILURE_WARNING_INTERVAL`.
    pub fn policy_at(
        &self,
        tip: N::BlockHash,
        read: impl FnOnce() -> Result<Option<FreezeWindow>>,
    ) -> Option<FreezeWindow> {
        if let Some((cached_tip, freeze)) = *self.cached.read().unwrap_or_else(|e| e.into_inner())
            && cached_tip == tip
        {
            return freeze;
        }
        let mut cached = self.cached.write().unwrap_or_else(|e| e.into_inner());
        // Another caller may have read the policy for this tip while this one waited for the lock.
        if let Some((cached_tip, freeze)) = *cached
            && cached_tip == tip
        {
            return freeze;
        }
        match read() {
            Ok(freeze) => {
                *cached = Some((tip, freeze));
                freeze
            }
            Err(error) => {
                drop(cached);
                let now = Instant::now();
                let mut last_warning = self.last_failure_warning.write().unwrap_or_else(|e| e.into_inner());
                if last_warning.is_none_or(|last| now.duration_since(last) >= FAILURE_WARNING_INTERVAL) {
                    *last_warning = Some(now);
                    tracing::warn!("Failed to read the deployment freeze - {error}");
                } else {
                    tracing::debug!("Failed to read the deployment freeze - {error}");
                }
                None
            }
        }
    }

    /// Returns the freeze window if the ledger's committed freeze applies to the next block.
    pub fn policy<C: snarkvm::ledger::store::ConsensusStorage<N>>(
        &self,
        ledger: &snarkvm::ledger::Ledger<N, C>,
    ) -> Option<FreezeWindow> {
        // Read the tip's hash and height together, so the policy is for the block after that tip.
        let (tip, height) = ledger.latest_hash_and_height();
        self.policy_at(tip, || ledger.vm().deployment_freeze_policy_at(height.saturating_add(1)))
    }

    /// Records `freeze` as the policy for the block after `tip`, as a ledger read at `tip` would.
    /// Tests use this to exercise the receive paths without voting a freeze.
    #[cfg(any(test, feature = "mock"))]
    pub fn set_policy_at(&self, tip: N::BlockHash, freeze: Option<FreezeWindow>) {
        *self.cached.write().unwrap_or_else(|e| e.into_inner()) = Some((tip, freeze));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use snarkvm::prelude::{MainnetV0, TestRng, ToBytes, anyhow};

    type CurrentNetwork = MainnetV0;

    /// A freeze reported when the check is about to start keeps a deployment from being checked, and
    /// the refusal is recognized through added context. Other transactions are checked whatever the policy.
    #[test]
    fn test_check_unless_frozen() {
        let freeze = FreezeWindow { start: 20, end: 30 };
        let error = check_unless_frozen(true, || Some(freeze), || -> Result<()> { panic!("must not be checked") })
            .unwrap_err()
            .context("while admitting a deployment");
        assert!(DeploymentsFrozen::is_in(&error), "{error:?}");
        assert!(format!("{error:#}").contains("until block 30"), "{error:#}");

        let mut checks = 0;
        let mut check = || {
            checks += 1;
            Ok(())
        };
        check_unless_frozen(true, || None, &mut check).unwrap();
        check_unless_frozen(false, || Some(freeze), &mut check).unwrap();
        assert_eq!(checks, 2);
        // A failed check is not a freeze refusal.
        let error = check_unless_frozen(true, || None, || -> Result<()> { Err(anyhow!("invalid proof")) }).unwrap_err();
        assert!(!DeploymentsFrozen::is_in(&error));
    }

    #[test]
    fn test_policy_reads_once_per_tip() {
        let cache = DeploymentFreezeCache::<CurrentNetwork>::default();
        let tip = Default::default();
        let freeze = FreezeWindow { start: 20, end: 30 };
        let mut reads = 0;
        assert_eq!(
            cache.policy_at(tip, || {
                reads += 1;
                Ok(Some(freeze))
            }),
            Some(freeze)
        );
        assert_eq!(cache.policy_at(tip, || panic!("the cached value must be used")), Some(freeze));
        assert_eq!(reads, 1);
        // A recorded value replaces the ledger read for its tip.
        cache.set_policy_at(tip, None);
        assert_eq!(cache.policy_at(tip, || panic!("the recorded value must be used")), None);
    }

    #[test]
    fn test_policy_concurrent_misses_read_once() {
        let cache = DeploymentFreezeCache::<CurrentNetwork>::default();
        let tip = Default::default();
        let freeze = FreezeWindow { start: 20, end: 30 };
        let reads = std::sync::atomic::AtomicUsize::new(0);
        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    barrier.wait();
                    let policy = cache.policy_at(tip, || {
                        reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        std::thread::sleep(std::time::Duration::from_millis(50));
                        Ok(Some(freeze))
                    });
                    assert_eq!(policy, Some(freeze));
                });
            }
        });
        assert_eq!(reads.into_inner(), 1);
    }

    #[test]
    fn test_policy_does_not_cache_a_failed_read() {
        let cache = DeploymentFreezeCache::<CurrentNetwork>::default();
        let tip = Default::default();
        let freeze = FreezeWindow { start: 20, end: 30 };
        // A failed read is treated as no freeze, and is not cached. It is logged as a warning at most
        // once every FAILURE_WARNING_INTERVAL.
        assert_eq!(cache.policy_at(tip, || Err(anyhow!("storage error"))), None);
        let warned_at = cache.last_failure_warning.read().unwrap().unwrap();
        assert_eq!(cache.policy_at(tip, || Err(anyhow!("storage error"))), None);
        assert_eq!(*cache.last_failure_warning.read().unwrap(), Some(warned_at));
        // The next call for the same tip reads again, and caches what it reads.
        assert_eq!(cache.policy_at(tip, || Ok(Some(freeze))), Some(freeze));
        assert_eq!(cache.policy_at(tip, || panic!("the cached value must be used")), Some(freeze));
    }

    #[test]
    fn test_is_deployment() {
        use snarkvm::ledger::test_helpers::{
            sample_deployment_transaction,
            sample_execution_transaction_with_fee,
            sample_fee_public_transaction,
        };
        let buffer = |bytes: Vec<u8>| Data::<Transaction<CurrentNetwork>>::Buffer(bytes.into());

        let rng = &mut TestRng::default();
        let deployment = sample_deployment_transaction(2, 0, false, true, rng);
        let execution = sample_execution_transaction_with_fee(true, rng, 0);
        let fee = sample_fee_public_transaction(rng);
        // The bytes snarkVM writes are read the same as the transaction they encode.
        for (transaction, expected) in [(&deployment, true), (&execution, false), (&fee, false)] {
            assert_eq!(is_deployment(&buffer(transaction.to_bytes_le().unwrap())), expected);
            assert_eq!(is_deployment(&Data::Object(transaction.clone())), expected);
        }

        // Bytes with another transaction version are not taken for a deployment.
        let mut bytes = deployment.to_bytes_le().unwrap();
        bytes[0] = 2;
        assert!(!is_deployment(&buffer(bytes)));
        // Nor are bytes too short to hold a version and a variant.
        assert!(!is_deployment(&buffer(vec![])));
        assert!(!is_deployment(&buffer(vec![1])));
    }

    #[test]
    fn test_check_deployment_not_frozen() {
        let freeze = FreezeWindow { start: 20, end: 30 };
        // A deployment during a freeze is refused, and the error names the end height.
        let message = check_deployment_not_frozen(Some(freeze)).unwrap_err().to_string();
        assert!(message.contains("frozen") && message.contains("30"), "{message}");
        // A deployment outside a freeze is allowed.
        assert!(check_deployment_not_frozen(None).is_ok());
    }
}
