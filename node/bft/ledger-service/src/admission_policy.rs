// Copyright (c) 2019-2027 Provable Inc.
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

//! Node admission policy for the controls of `aleo_protocol_controls.aleo`: the deployment freeze
//! and the proof switch of the `varuna` proof system.
//!
//! From the block after a freeze passes until its `end`, a node turns every deployment away before it
//! checks the fee or the proofs, before it admits the deployment to its mempool, and before it
//! forwards it. Consensus rejects (and charges) a frozen deployment that still reaches a block; this
//! policy keeps honest deployments from getting that far.
//!
//! Each proof system has a switch of its own. `varuna` is the only proof system, so every transaction
//! that carries a proof rests on it: deployments, executions and fee transactions. From the block after
//! a disable of `varuna` passes until an enable passes, a node turns every such transaction away in the
//! same way. A signed execution or a built-in transaction carries no proof, and is admitted
//! throughout.
//!
//! Hazard: this policy does not ask which proof system a transaction rests on. With a second
//! `ProofSystem`, it must.

use snarkvm::{
    ledger::{Transaction, narwhal::Data},
    prelude::{ConsensusVersion, Identifier, Literal, Network, Plaintext, Result, Value, bail},
    synthesizer::process::aleo_protocol_controls::{
        DEPLOYMENT_FREEZE_KEY,
        DEPLOYMENT_FREEZE_VOTE_CONSENSUS_VERSION,
        FreezeWindow,
        NONCE_MAPPING,
        PROOF_SWITCH_CONSENSUS_VERSION,
        ProofSystem,
        ProtocolVoteMessage,
        apply_freeze_vote,
        control_key,
        protocol_controls_program_id,
    },
};

use std::{
    str::FromStr,
    sync::RwLock,
    time::{Duration, Instant},
};

/// How often a failed read of the admission policy is logged as a warning. Others are logged at debug.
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

/// The error for a transaction that carries a proof and arrives while proofs are disabled, that is,
/// while the `varuna` proof system is disabled.
///
/// It is a type of its own for the same reason as [`DeploymentsFrozen`]. It names no end height: the
/// state lasts until validators vote to enable proofs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "Proofs are disabled by validator vote (aleo_protocol_controls.aleo): deployments, executions and fee transactions are refused until validators vote to enable proofs; built-in transactions are accepted"
)]
pub struct ProofsDisabled;

impl ProofsDisabled {
    /// Returns `true` if `error`, or an error it wraps, is a [`ProofsDisabled`].
    pub fn is_in(error: &anyhow::Error) -> bool {
        error.chain().any(|cause| cause.is::<Self>())
    }
}

/// Returns `true` if `error`, or an error it wraps, is a refusal by the admission policy.
pub fn is_policy_refusal(error: &anyhow::Error) -> bool {
    DeploymentsFrozen::is_in(error) || ProofsDisabled::is_in(error)
}

/// How the admission policy treats a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionClass {
    /// A deployment: turned away during a deployment freeze, and while proofs are disabled.
    Deployment,
    /// An execution or a fee transaction: turned away while proofs are disabled.
    Proof,
    /// A transaction without a proof (a signed execution or a built-in): never turned away.
    Signed,
}

impl AdmissionClass {
    /// Returns the class of a transaction.
    pub fn of<N: Network>(transaction: &Transaction<N>) -> Self {
        match transaction {
            Transaction::Deploy(..) => Self::Deployment,
            Transaction::Execute(..) | Transaction::Fee(..) => Self::Proof,
            Transaction::SignedExecution(..) | Transaction::Builtin(..) => Self::Signed,
        }
    }

    /// Returns the class of a transaction, without deserializing a buffered transaction.
    ///
    /// A serialized transaction starts with its version (1) and its variant: 0 for a deployment, 1 for
    /// an execution, 2 for a fee, 3 for a built-in and 4 for a signed execution. Bytes with another
    /// version or variant do not deserialize, so they are classed as carrying no proof, and are rejected
    /// when deserialized. The router, the worker, and the primary all use this check.
    pub fn of_data<N: Network>(transaction: &Data<Transaction<N>>) -> Self {
        match transaction {
            Data::Object(transaction) => Self::of(transaction),
            Data::Buffer(bytes) => match bytes.get(..2) {
                Some([1, 0]) => Self::Deployment,
                Some([1, 1 | 2]) => Self::Proof,
                _ => Self::Signed,
            },
        }
    }

    /// Returns an error if `policy` turns a transaction of this class away. `policy` is not read for a
    /// transaction without a proof.
    pub fn check(self, policy: impl FnOnce() -> AdmissionPolicy) -> Result<()> {
        match self {
            Self::Signed => Ok(()),
            _ => policy().check(self),
        }
    }
}

/// Returns `true` if the transaction is a deployment, without deserializing a buffered transaction.
pub fn is_deployment<N: Network>(transaction: &Data<Transaction<N>>) -> bool {
    AdmissionClass::of_data(transaction) == AdmissionClass::Deployment
}

/// Returns `true` if the transaction is a deployment, an execution or a fee transaction, without
/// deserializing a buffered transaction.
pub fn carries_proof<N: Network>(transaction: &Data<Transaction<N>>) -> bool {
    AdmissionClass::of_data(transaction) != AdmissionClass::Signed
}

/// The committed state of one control of `aleo_protocol_controls.aleo` that a protocol vote on it is tallied
/// against in the next block, apart from the window of the control.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoteState {
    /// The height of the next block.
    pub height: u32,
    /// The committed `nonce[k]` of the control, which is zero until a vote on it passes.
    pub nonce: u64,
}

/// The node policy for the next block: the committed windows that turn transactions away, and the state that
/// decides which protocol votes the memory pool can exempt from its limits. A window that this node could
/// not read is `None`, as one that is not set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmissionPolicy {
    /// The deployment freeze (`freeze[0u8]`), if deployments are frozen for the next block.
    pub deployments: Option<FreezeWindow>,
    /// The switch window of the `varuna` proof system (`freeze[1u8]`), if `varuna` is disabled for the
    /// next block. Every transaction that carries a proof rests on `varuna`.
    pub proofs: Option<FreezeWindow>,
    /// The state of the switch of `varuna` for the votes on it, or `None` if no vote passes in the next block:
    /// the proof switch is not enforced in it, or this node could not read the state.
    pub switch_votes: Option<VoteState>,
    /// The state of the deployment freeze for the votes on it that a built-in transaction carries, or `None` if
    /// no such vote passes in the next block: the block is before
    /// `DEPLOYMENT_FREEZE_VOTE_CONSENSUS_VERSION`, or this node could not read the state.
    pub freeze_votes: Option<VoteState>,
}

impl AdmissionPolicy {
    /// Returns the policy of a deployment freeze with proofs enabled.
    pub const fn deployments_frozen(freeze: FreezeWindow) -> Self {
        Self { deployments: Some(freeze), proofs: None, switch_votes: None, freeze_votes: None }
    }

    /// Returns the policy of disabled proofs without a deployment freeze.
    pub const fn proofs_disabled(window: FreezeWindow) -> Self {
        Self { deployments: None, proofs: Some(window), switch_votes: None, freeze_votes: None }
    }

    /// Returns `false` if a protocol vote with the given message fails in the next block whatever its entries,
    /// as the tally decides from the committed state. The policy has no state for a control whose votes do not
    /// pass in the next block, and then no message on that control may pass.
    ///
    /// A proof switch vote fails if the message is for another network, carries a reserved action, has expired,
    /// is not on the committed nonce, or does not change the switch state. A disable changes it while proofs
    /// are enabled, and an enable while they are disabled.
    ///
    /// A deployment freeze vote fails if `apply_freeze_vote` refuses the message: it is for another network,
    /// has expired, is not on the committed nonce, or carries an action or a duration that is not valid. A
    /// thaw may pass while no freeze is set, and a freeze while one is.
    pub fn may_pass_vote<N: Network>(&self, message: &ProtocolVoteMessage) -> bool {
        match message {
            ProtocolVoteMessage::DeploymentFreeze(message) => self.freeze_votes.is_some_and(|state| {
                // The rule reads the window only for the start that a passing freeze writes, so the window that
                // the policy holds serves: the committed one while it turns deployments away, and none otherwise.
                let window = self.deployments.unwrap_or_default();
                apply_freeze_vote::<N>(message, state.height, state.nonce, window).is_some()
            }),
            ProtocolVoteMessage::ProofSwitch(message) => {
                // `switch_votes` and `proofs` are the state of `varuna`. A second proof system needs a state of its
                // own.
                let ProofSystem::Varuna = message.system;
                let Some(state) = self.switch_votes else {
                    return false;
                };
                message.validate().is_ok()
                    && message.network_id == N::ID
                    && state.height < message.expires
                    && message.nonce == state.nonce
                    && message.disables() != self.proofs.is_some()
            }
        }
    }

    /// Returns `true` if the policy turns deployments away.
    pub const fn turns_away_deployments(&self) -> bool {
        self.deployments.is_some() || self.proofs.is_some()
    }

    /// Returns `true` if the policy turns every transaction that carries a proof away.
    pub const fn turns_away_proofs(&self) -> bool {
        self.proofs.is_some()
    }

    /// Returns an error if the policy turns a transaction of the given class away. Disabled proofs take
    /// precedence over a deployment freeze, since a deployment is not accepted when the freeze ends.
    pub fn check(&self, class: AdmissionClass) -> Result<()> {
        match (class, self.proofs, self.deployments) {
            (AdmissionClass::Signed, ..) => Ok(()),
            (_, Some(_), _) => Err(ProofsDisabled.into()),
            (AdmissionClass::Deployment, None, Some(freeze)) => Err(DeploymentsFrozen { end: freeze.end }.into()),
            (_, None, _) => Ok(()),
        }
    }
}

/// Runs `check` on a transaction of the given class, unless `policy` turns it away when the check is
/// about to start. `policy` is not read for a transaction without a proof.
///
/// Callers run this inside the blocking task that verifies the transaction, so that a vote that
/// passes while the task waits for a thread keeps the verification from running.
pub fn check_if_admissible<T>(
    class: AdmissionClass,
    policy: impl FnOnce() -> AdmissionPolicy,
    check: impl FnOnce() -> Result<T>,
) -> Result<T> {
    class.check(policy)?;
    check()
}

/// Caches the admission policy for the current tip, so it is read from the ledger at most once per block.
#[derive(Debug)]
pub struct AdmissionPolicyCache<N: Network> {
    /// The tip the cached value was read at, and the value.
    cached: RwLock<Option<(N::BlockHash, AdmissionPolicy)>>,
    /// When a failed read was last logged as a warning.
    last_failure_warning: RwLock<Option<Instant>>,
}

impl<N: Network> Default for AdmissionPolicyCache<N> {
    fn default() -> Self {
        Self { cached: RwLock::new(None), last_failure_warning: RwLock::new(None) }
    }
}

impl<N: Network> AdmissionPolicyCache<N> {
    /// Returns the admission policy for the block after `tip`.
    ///
    /// `read` is called only when the tip has changed since the last complete read. It returns the policy
    /// that it could read, and the error of a part that it could not (see [`read_policy`]). Callers that
    /// miss at the same time wait for one read, which is made under the write lock. The policy of a read
    /// with an error serves this call only: it is not cached, so the next call reads again, and the error
    /// is logged as a warning at most once every `FAILURE_WARNING_INTERVAL`.
    pub fn policy_at(
        &self,
        tip: N::BlockHash,
        read: impl FnOnce() -> (AdmissionPolicy, Result<()>),
    ) -> AdmissionPolicy {
        if let Some((cached_tip, policy)) = *self.cached.read().unwrap_or_else(|e| e.into_inner())
            && cached_tip == tip
        {
            return policy;
        }
        let mut cached = self.cached.write().unwrap_or_else(|e| e.into_inner());
        // Another caller may have read the policy for this tip while this one waited for the lock.
        if let Some((cached_tip, policy)) = *cached
            && cached_tip == tip
        {
            return policy;
        }
        let (policy, outcome) = read();
        match outcome {
            Ok(()) => *cached = Some((tip, policy)),
            Err(error) => {
                drop(cached);
                let now = Instant::now();
                let mut last_warning = self.last_failure_warning.write().unwrap_or_else(|e| e.into_inner());
                if last_warning.is_none_or(|last| now.duration_since(last) >= FAILURE_WARNING_INTERVAL) {
                    *last_warning = Some(now);
                    tracing::warn!("Failed to read the admission policy - {error}");
                } else {
                    tracing::debug!("Failed to read the admission policy - {error}");
                }
            }
        }
        policy
    }

    /// Returns the admission policy that the ledger's committed freeze and the committed switch of the
    /// `varuna` proof system give the next block.
    pub fn policy<C: snarkvm::ledger::store::ConsensusStorage<N>>(
        &self,
        ledger: &snarkvm::ledger::Ledger<N, C>,
    ) -> AdmissionPolicy {
        // Read the tip's hash and height together, so the policy is for the block after that tip.
        let (tip, height) = ledger.latest_hash_and_height();
        self.policy_at(tip, || {
            let next_height = height.saturating_add(1);
            let deployments = ledger.vm().deployment_freeze_policy_at(next_height);
            let proofs = ledger.vm().proof_switch_policy_at(ProofSystem::Varuna, next_height);
            read_policy::<N>(next_height, deployments, proofs, |key| read_nonce(ledger, key))
        })
    }

    /// Records `policy` as the policy for the block after `tip`, as a ledger read at `tip` would.
    /// Tests use this to exercise the receive paths without a vote.
    #[cfg(any(test, feature = "mock"))]
    pub fn set_policy_at(&self, tip: N::BlockHash, policy: AdmissionPolicy) {
        *self.cached.write().unwrap_or_else(|e| e.into_inner()) = Some((tip, policy));
    }
}

/// Returns the admission policy for the block at `next_height`, and the error of the first read that failed.
/// `deployments` is the read of the deployment freeze, and `proofs` the read of the switch window of `varuna`.
/// `nonce` reads the committed nonce of the control under a key, and is called only for a control whose
/// votes can pass at `next_height` and whose window could be read.
///
/// Each read stands alone: the policy holds every part that could be read. A window that could not be read
/// is `None`, so the node turns nothing away for that control, since this is node policy and consensus still
/// enforces the freeze and the switch. A vote on a control is tallied against the window and the nonce of
/// that control. If either could not be read, the policy holds no vote state of that control, and it keeps
/// the vote state of the other control: the node exempts no vote from its limits on a state that it could
/// not read.
fn read_policy<N: Network>(
    next_height: u32,
    deployments: Result<Option<FreezeWindow>>,
    proofs: Result<Option<FreezeWindow>>,
    nonce: impl Fn(u8) -> Result<u64>,
) -> (AdmissionPolicy, Result<()>) {
    /// Returns what was read, or `None` for a read that failed. `outcome` keeps the first error.
    fn keep<T>(read: Result<T>, outcome: &mut Result<()>) -> Option<T> {
        match read {
            Ok(value) => Some(value),
            Err(error) => {
                if outcome.is_ok() {
                    *outcome = Err(error);
                }
                None
            }
        }
    }
    let mut outcome = Ok(());
    let deployments = keep(deployments, &mut outcome);
    let proofs = keep(proofs, &mut outcome);
    // Reads the vote state of the control under `key`, if its window was read and the next block is at the
    // consensus version from which votes on it pass.
    let mut vote_state = |key: u8, is_window_read: bool, from: ConsensusVersion| {
        let reads_nonce = is_window_read && N::CONSENSUS_VERSION(next_height).is_ok_and(|version| version >= from);
        reads_nonce
            .then(|| nonce(key))
            .and_then(|nonce| keep(nonce, &mut outcome))
            .map(|nonce| VoteState { height: next_height, nonce })
    };
    let switch_votes = vote_state(ProofSystem::Varuna.control_key(), proofs.is_some(), PROOF_SWITCH_CONSENSUS_VERSION);
    let freeze_votes =
        vote_state(DEPLOYMENT_FREEZE_KEY, deployments.is_some(), DEPLOYMENT_FREEZE_VOTE_CONSENSUS_VERSION);
    let (deployments, proofs) = (deployments.flatten(), proofs.flatten());
    (AdmissionPolicy { deployments, proofs, switch_votes, freeze_votes }, outcome)
}

/// Returns the committed `nonce[key]` of a control, or zero if none is set, as the tally of a protocol vote on
/// the control reads it.
fn read_nonce<N: Network, C: snarkvm::ledger::store::ConsensusStorage<N>>(
    ledger: &snarkvm::ledger::Ledger<N, C>,
    key: u8,
) -> Result<u64> {
    let program_id = protocol_controls_program_id::<N>();
    let mapping = Identifier::from_str(NONCE_MAPPING)?;
    let key = control_key::<N>(key);
    match ledger.vm().finalize_store().get_value_confirmed(program_id, mapping, &key)? {
        None => Ok(0),
        Some(Value::Plaintext(Plaintext::Literal(Literal::U64(nonce), _))) => Ok(*nonce),
        Some(value) => bail!("Invalid value in '{program_id}/{mapping}' for key '{key}': {value}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use snarkvm::{
        ledger::test_helpers::{
            self,
            sample_builtin_transaction,
            sample_signed_execution_transaction,
            sample_signed_execution_transaction_of,
        },
        prelude::{Field, MainnetV0, TestRng, ToBytes, Uniform, anyhow},
        synthesizer::process::aleo_protocol_controls::{
            ACTION_FREEZE,
            ACTION_THAW,
            FREEZE_DELAY,
            FreezeVote,
            MAX_FREEZE_BLOCKS,
            ProofSwitchVote,
        },
    };

    type CurrentNetwork = MainnetV0;

    const FREEZE: FreezeWindow = FreezeWindow { start: 20, end: 30 };
    const DISABLED: FreezeWindow = FreezeWindow { start: 20, end: u32::MAX };

    /// A freeze reported when the check is about to start keeps a deployment from being checked, and
    /// the refusal is recognized through added context. Other transactions are checked whatever the policy.
    #[test]
    fn test_check_if_admissible_during_a_freeze() {
        let frozen = || AdmissionPolicy::deployments_frozen(FREEZE);
        let error =
            check_if_admissible(AdmissionClass::Deployment, frozen, || -> Result<()> { panic!("must not be checked") })
                .unwrap_err()
                .context("while admitting a deployment");
        assert!(DeploymentsFrozen::is_in(&error), "{error:?}");
        assert!(!ProofsDisabled::is_in(&error), "{error:?}");
        assert!(is_policy_refusal(&error));
        assert!(format!("{error:#}").contains("until block 30"), "{error:#}");

        let mut checks = 0;
        let mut check = || {
            checks += 1;
            Ok(())
        };
        check_if_admissible(AdmissionClass::Deployment, AdmissionPolicy::default, &mut check).unwrap();
        check_if_admissible(AdmissionClass::Proof, frozen, &mut check).unwrap();
        check_if_admissible(AdmissionClass::Signed, frozen, &mut check).unwrap();
        assert_eq!(checks, 3);
        // A failed check is not a policy refusal.
        let error = check_if_admissible(AdmissionClass::Deployment, AdmissionPolicy::default, || -> Result<()> {
            Err(anyhow!("invalid proof"))
        })
        .unwrap_err();
        assert!(!is_policy_refusal(&error));
    }

    /// Disabled proofs keep a deployment, an execution and a fee transaction from being checked. A
    /// signed execution is checked, and the policy is not read for it.
    #[test]
    fn test_check_if_admissible_while_proofs_are_disabled() {
        let disabled = || AdmissionPolicy::proofs_disabled(DISABLED);
        for class in [AdmissionClass::Deployment, AdmissionClass::Proof] {
            let error = check_if_admissible(class, disabled, || -> Result<()> { panic!("must not be checked") })
                .unwrap_err()
                .context("while admitting a transaction");
            assert!(ProofsDisabled::is_in(&error), "{error:?}");
            assert!(!DeploymentsFrozen::is_in(&error), "{error:?}");
            assert!(is_policy_refusal(&error));
        }
        let mut checks = 0;
        check_if_admissible(
            AdmissionClass::Signed,
            || panic!("the policy must not be read"),
            || {
                checks += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(checks, 1);
    }

    /// A signed execution of each staking function carries no proof, from its bytes and as an object. The
    /// policy admits it while proofs are disabled, with or without a deployment freeze, and is not read for it.
    #[test]
    fn test_staking_signed_executions_are_admitted_while_proofs_are_disabled() {
        let rng = &mut TestRng::default();
        let calls = [
            test_helpers::sample_bond_validator_call(Uniform::rand(rng), 1_000_000, 5),
            test_helpers::sample_bond_public_call(Uniform::rand(rng), Uniform::rand(rng), 1_000_000),
            test_helpers::sample_unbond_public_call(Uniform::rand(rng), 1),
            test_helpers::sample_claim_unbond_public_call(Uniform::rand(rng)),
            test_helpers::sample_set_validator_state_call(true),
        ];
        let disabled = AdmissionPolicy::proofs_disabled(DISABLED);
        let both = AdmissionPolicy { deployments: Some(FREEZE), proofs: Some(DISABLED), ..Default::default() };
        let mut functions = vec![];
        for call in calls {
            functions.push(call.function_name.to_string());
            let genesis = Field::<CurrentNetwork>::rand(rng).into();
            let state_root = Field::<CurrentNetwork>::rand(rng).into();
            let transaction = sample_signed_execution_transaction_of(genesis, state_root, call, rng);
            let bytes = transaction.to_bytes_le().unwrap();
            assert_eq!(bytes[..2], [1, 4]);
            let class = AdmissionClass::of(&transaction);
            assert_eq!(class, AdmissionClass::Signed);
            for data in [Data::Buffer(bytes.into()), Data::Object(transaction)] {
                assert_eq!(AdmissionClass::of_data(&data), AdmissionClass::Signed);
                assert!(!carries_proof(&data) && !is_deployment(&data));
            }
            for policy in [disabled, both] {
                assert!(policy.turns_away_proofs());
                policy.check(class).unwrap();
            }
            let mut checks = 0;
            check_if_admissible(
                class,
                || panic!("the policy must not be read"),
                || {
                    checks += 1;
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(checks, 1);
        }
        assert_eq!(functions, [
            "bond_validator",
            "bond_public",
            "unbond_public",
            "claim_unbond_public",
            "set_validator_state"
        ]);
    }

    /// A proof switch vote may pass only on the committed state of the switch, as the tally decides: for this
    /// network, with a known action, before its expiry height, on the committed nonce, and changing the switch
    /// state. No message may pass while the policy has no vote state of the switch.
    #[test]
    fn test_may_pass_vote() {
        let state = VoteState { height: 100, nonce: 3 };
        let enabled = AdmissionPolicy { switch_votes: Some(state), ..Default::default() };
        let disabled = AdmissionPolicy { switch_votes: Some(state), ..AdmissionPolicy::proofs_disabled(DISABLED) };
        let disable = ProofSwitchVote {
            network_id: CurrentNetwork::ID,
            system: ProofSystem::Varuna,
            action: ProofSwitchVote::ACTION_DISABLE,
            nonce: 3,
            expires: 101,
        };
        let enable = ProofSwitchVote { action: ProofSwitchVote::ACTION_ENABLE, ..disable };
        let may_pass =
            |policy: AdmissionPolicy, message: ProofSwitchVote| policy.may_pass_vote::<CurrentNetwork>(&message.into());

        assert!(may_pass(enabled, disable) && may_pass(disabled, enable));
        // A vote that does not change the switch state.
        assert!(!may_pass(enabled, enable) && !may_pass(disabled, disable));
        for message in [
            ProofSwitchVote { network_id: CurrentNetwork::ID + 1, ..disable },
            ProofSwitchVote { action: 3, ..disable },
            ProofSwitchVote { expires: 100, ..disable },
            ProofSwitchVote { nonce: 2, ..disable },
            ProofSwitchVote { nonce: 4, ..disable },
        ] {
            assert!(!may_pass(enabled, message), "{message:?}");
        }
        assert!(!may_pass(AdmissionPolicy::default(), disable));
        assert!(!may_pass(AdmissionPolicy { switch_votes: None, ..disabled }, enable));
        // The vote state of the deployment freeze does not serve a proof switch vote.
        assert!(!may_pass(AdmissionPolicy { freeze_votes: Some(state), ..Default::default() }, disable));
    }

    /// A deployment freeze vote may pass only as `apply_freeze_vote` decides on the committed nonce: for this
    /// network, with a valid action and duration, before its expiry height, and on the committed nonce. The
    /// freeze window does not decide. No message may pass while the policy has no vote state of the freeze, as
    /// it has none before `DEPLOYMENT_FREEZE_VOTE_CONSENSUS_VERSION`.
    #[test]
    fn test_may_pass_freeze_vote() {
        let state = VoteState { height: 100, nonce: 3 };
        let thawed = AdmissionPolicy { freeze_votes: Some(state), ..Default::default() };
        let frozen = AdmissionPolicy { freeze_votes: Some(state), ..AdmissionPolicy::deployments_frozen(FREEZE) };
        let freeze = FreezeVote {
            network_id: CurrentNetwork::ID,
            action: ACTION_FREEZE,
            duration: FREEZE_DELAY + 1,
            nonce: 3,
            expires: 101,
        };
        let thaw = FreezeVote { action: ACTION_THAW, duration: 0, ..freeze };
        let may_pass =
            |policy: AdmissionPolicy, message: FreezeVote| policy.may_pass_vote::<CurrentNetwork>(&message.into());

        // A freeze may renew a freeze, and a thaw may pass with no freeze to end.
        for policy in [thawed, frozen] {
            assert!(may_pass(policy, freeze) && may_pass(policy, thaw));
            assert!(may_pass(policy, FreezeVote { duration: MAX_FREEZE_BLOCKS, ..freeze }));
        }
        for message in [
            FreezeVote { network_id: CurrentNetwork::ID + 1, ..freeze },
            FreezeVote { action: 0, ..freeze },
            FreezeVote { action: 3, ..freeze },
            FreezeVote { duration: FREEZE_DELAY, ..freeze },
            FreezeVote { duration: MAX_FREEZE_BLOCKS + 1, ..freeze },
            FreezeVote { duration: 1, ..thaw },
            FreezeVote { expires: 100, ..freeze },
            FreezeVote { nonce: 2, ..freeze },
            FreezeVote { nonce: 4, ..freeze },
        ] {
            assert!(!may_pass(thawed, message) && !may_pass(frozen, message), "{message:?}");
        }
        // A vote fails at a height whose delayed start does not fit a block height, a thaw too.
        let last_heights = VoteState { height: u32::MAX - FREEZE_DELAY + 1, nonce: 3 };
        let late = AdmissionPolicy { freeze_votes: Some(last_heights), ..Default::default() };
        assert!(!may_pass(late, FreezeVote { expires: u32::MAX, ..freeze }));
        assert!(!may_pass(late, FreezeVote { expires: u32::MAX, ..thaw }));
        // The nonce must have a successor.
        let last_nonce =
            AdmissionPolicy { freeze_votes: Some(VoteState { height: 100, nonce: u64::MAX }), ..Default::default() };
        assert!(!may_pass(last_nonce, FreezeVote { nonce: u64::MAX, ..freeze }));

        assert!(!may_pass(AdmissionPolicy::default(), freeze));
        assert!(!may_pass(AdmissionPolicy::deployments_frozen(FREEZE), thaw));
        // The vote state of the proof switch does not serve a deployment freeze vote.
        assert!(!may_pass(AdmissionPolicy { switch_votes: Some(state), ..Default::default() }, freeze));
    }

    #[test]
    fn test_admission_policy_check() {
        use AdmissionClass::*;
        let none = AdmissionPolicy::default();
        let frozen = AdmissionPolicy::deployments_frozen(FREEZE);
        let disabled = AdmissionPolicy::proofs_disabled(DISABLED);
        let both = AdmissionPolicy { deployments: Some(FREEZE), proofs: Some(DISABLED), ..Default::default() };

        // No window turns nothing away.
        assert!(!none.turns_away_deployments() && !none.turns_away_proofs());
        for class in [Deployment, Proof, Signed] {
            assert!(none.check(class).is_ok());
        }
        // A deployment freeze turns deployments away, and the error names the end height.
        assert!(frozen.turns_away_deployments() && !frozen.turns_away_proofs());
        let message = frozen.check(Deployment).unwrap_err().to_string();
        assert!(message.contains("frozen") && message.contains("30"), "{message}");
        assert!(frozen.check(Proof).is_ok());
        assert!(frozen.check(Signed).is_ok());
        // Disabled proofs turn every proof-carrying transaction away, with or without a freeze.
        for policy in [disabled, both] {
            assert!(policy.turns_away_deployments() && policy.turns_away_proofs());
            for class in [Deployment, Proof] {
                assert!(ProofsDisabled::is_in(&policy.check(class).unwrap_err()));
            }
            assert!(policy.check(Signed).is_ok());
        }
    }

    #[test]
    fn test_policy_reads_once_per_tip() {
        let cache = AdmissionPolicyCache::<CurrentNetwork>::default();
        let tip = Default::default();
        let policy = AdmissionPolicy { deployments: Some(FREEZE), proofs: Some(DISABLED), ..Default::default() };
        let mut reads = 0;
        assert_eq!(
            cache.policy_at(tip, || {
                reads += 1;
                (policy, Ok(()))
            }),
            policy
        );
        assert_eq!(cache.policy_at(tip, || panic!("the cached value must be used")), policy);
        assert_eq!(reads, 1);
        // A recorded value replaces the ledger read for its tip.
        cache.set_policy_at(tip, AdmissionPolicy::default());
        assert_eq!(cache.policy_at(tip, || panic!("the recorded value must be used")), AdmissionPolicy::default());
    }

    #[test]
    fn test_policy_concurrent_misses_read_once() {
        let cache = AdmissionPolicyCache::<CurrentNetwork>::default();
        let tip = Default::default();
        let expected = AdmissionPolicy::deployments_frozen(FREEZE);
        let reads = std::sync::atomic::AtomicUsize::new(0);
        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    barrier.wait();
                    let policy = cache.policy_at(tip, || {
                        reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        std::thread::sleep(std::time::Duration::from_millis(50));
                        (expected, Ok(()))
                    });
                    assert_eq!(policy, expected);
                });
            }
        });
        assert_eq!(reads.into_inner(), 1);
    }

    #[test]
    fn test_policy_does_not_cache_a_failed_read() {
        let cache = AdmissionPolicyCache::<CurrentNetwork>::default();
        let tip = Default::default();
        let policy = AdmissionPolicy::proofs_disabled(DISABLED);
        // A read whose windows fail gives a policy that turns nothing away, which is not cached. The error is
        // logged as a warning at most once every FAILURE_WARNING_INTERVAL.
        let error = || Err(anyhow!("storage error"));
        let failed = || read_policy::<CurrentNetwork>(u32::MAX, error(), error(), |_| panic!("not read"));
        assert_eq!(cache.policy_at(tip, failed), AdmissionPolicy::default());
        let warned_at = cache.last_failure_warning.read().unwrap().unwrap();
        assert_eq!(cache.policy_at(tip, failed), AdmissionPolicy::default());
        assert_eq!(*cache.last_failure_warning.read().unwrap(), Some(warned_at));
        // The next call for the same tip reads again, and caches what it reads.
        assert_eq!(cache.policy_at(tip, || (policy, Ok(()))), policy);
        assert_eq!(cache.policy_at(tip, || panic!("the cached value must be used")), policy);
    }

    /// While the nonce of a control cannot be read, the policy keeps both windows and the vote state of the
    /// other control, and holds no vote state of that control, so that no vote on it may pass. That policy is
    /// not cached: the next call for the same tip reads again, and caches the complete policy.
    #[test]
    fn test_policy_keeps_the_windows_without_the_nonce_of_a_control() {
        // The last height is at the version of the votes under every schedule.
        let next_height = u32::MAX;
        let switch_key = ProofSystem::Varuna.control_key();
        assert_ne!(switch_key, DEPLOYMENT_FREEZE_KEY);
        let state = |nonce| Some(VoteState { height: next_height, nonce });
        // The node holds nonce 3 for the switch, and nonce 5 for the deployment freeze.
        let complete = AdmissionPolicy {
            deployments: Some(FREEZE),
            proofs: Some(DISABLED),
            switch_votes: state(3),
            freeze_votes: state(5),
        };
        let read = |unreadable: &[u8]| {
            read_policy::<CurrentNetwork>(next_height, Ok(Some(FREEZE)), Ok(Some(DISABLED)), |key| match key {
                key if unreadable.contains(&key) => Err(anyhow!("storage error")),
                key if key == switch_key => Ok(3),
                _ => Ok(5),
            })
        };
        for (unreadable, partial) in [
            (&[DEPLOYMENT_FREEZE_KEY][..], AdmissionPolicy { freeze_votes: None, ..complete }),
            (&[switch_key][..], AdmissionPolicy { switch_votes: None, ..complete }),
            (&[DEPLOYMENT_FREEZE_KEY, switch_key][..], AdmissionPolicy {
                switch_votes: None,
                freeze_votes: None,
                ..complete
            }),
        ] {
            let cache = AdmissionPolicyCache::<CurrentNetwork>::default();
            let tip = Default::default();
            let policy = cache.policy_at(tip, || read(unreadable));
            assert_eq!(policy, partial, "{unreadable:?}");
            assert!(policy.check(AdmissionClass::Deployment).is_err() && policy.check(AdmissionClass::Proof).is_err());
            assert!(cache.last_failure_warning.read().unwrap().is_some());
            assert_eq!(cache.policy_at(tip, || read(&[])), complete, "{unreadable:?}");
            assert_eq!(cache.policy_at(tip, || panic!("the cached value must be used")), complete);
        }

        // Before the version of the votes, the policy holds no vote state, and no nonce is read.
        let (policy, outcome) =
            read_policy::<CurrentNetwork>(1, Ok(Some(FREEZE)), Ok(Some(DISABLED)), |_| panic!("not read"));
        let windows_only = AdmissionPolicy { switch_votes: None, freeze_votes: None, ..complete };
        assert_eq!((policy, outcome.is_ok()), (windows_only, true));
    }

    /// While the window of one control cannot be read, the policy keeps the other window. It holds no vote state
    /// of that control (see `test_may_pass_vote`), whose nonce it does not read, and it keeps the vote state of
    /// the other control. That policy is not cached: the next call for the same tip reads again, and caches the
    /// complete policy.
    #[test]
    fn test_policy_keeps_the_window_that_it_could_read() {
        fn error<T>(message: &'static str) -> Result<T> {
            Err(anyhow!(message))
        }
        // The last height is at the version of the votes under every schedule.
        let next_height = u32::MAX;
        let switch_key = ProofSystem::Varuna.control_key();
        assert_ne!(switch_key, DEPLOYMENT_FREEZE_KEY);
        let state = |nonce| Some(VoteState { height: next_height, nonce });
        // The node holds nonce 3 for the switch, and nonce 5 for the deployment freeze.
        let complete = AdmissionPolicy {
            deployments: Some(FREEZE),
            proofs: Some(DISABLED),
            switch_votes: state(3),
            freeze_votes: state(5),
        };
        let nonce = |key: u8| -> Result<u64> { Ok(if key == switch_key { 3 } else { 5 }) };
        let read_complete = || read_policy::<CurrentNetwork>(next_height, Ok(Some(FREEZE)), Ok(Some(DISABLED)), nonce);

        // The switch window cannot be read while deployments are frozen.
        let cache = AdmissionPolicyCache::<CurrentNetwork>::default();
        let tip = Default::default();
        let partial = cache.policy_at(tip, || {
            read_policy::<CurrentNetwork>(next_height, Ok(Some(FREEZE)), error("storage error"), |key| {
                assert_eq!(key, DEPLOYMENT_FREEZE_KEY, "the nonce of the switch must not be read");
                nonce(key)
            })
        });
        assert_eq!(partial, AdmissionPolicy { proofs: None, switch_votes: None, ..complete });
        assert!(partial.check(AdmissionClass::Deployment).is_err());
        assert!(cache.last_failure_warning.read().unwrap().is_some());
        assert_eq!(cache.policy_at(tip, read_complete), complete);
        assert_eq!(cache.policy_at(tip, || panic!("the cached value must be used")), complete);

        // The deployment freeze cannot be read while proofs are disabled.
        let cache = AdmissionPolicyCache::<CurrentNetwork>::default();
        let partial = cache.policy_at(tip, || {
            read_policy::<CurrentNetwork>(next_height, error("storage error"), Ok(Some(DISABLED)), |key| {
                assert_eq!(key, switch_key, "the nonce of the deployment freeze must not be read");
                nonce(key)
            })
        });
        assert_eq!(partial, AdmissionPolicy { deployments: None, freeze_votes: None, ..complete });
        assert!(partial.check(AdmissionClass::Proof).is_err());
        assert!(cache.last_failure_warning.read().unwrap().is_some());
        assert_eq!(cache.policy_at(tip, read_complete), complete);
        assert_eq!(cache.policy_at(tip, || panic!("the cached value must be used")), complete);

        // Neither window can be read: the error of the first read is the one reported.
        let (policy, outcome) =
            read_policy::<CurrentNetwork>(next_height, error("first"), error("second"), |_| panic!("not read"));
        assert_eq!(policy, AdmissionPolicy::default());
        assert_eq!(outcome.unwrap_err().to_string(), "first");
        // The deployment freeze and the nonce of the switch cannot be read.
        let (policy, outcome) =
            read_policy::<CurrentNetwork>(next_height, error("first"), Ok(Some(DISABLED)), |_| error("second"));
        assert_eq!(policy, AdmissionPolicy::proofs_disabled(DISABLED));
        assert_eq!(outcome.unwrap_err().to_string(), "first");
        // Neither nonce can be read: the nonce of the switch is read first.
        let (policy, outcome) =
            read_policy::<CurrentNetwork>(next_height, Ok(Some(FREEZE)), Ok(Some(DISABLED)), |key| {
                error(if key == switch_key { "first" } else { "second" })
            });
        assert_eq!(policy, AdmissionPolicy { switch_votes: None, freeze_votes: None, ..complete });
        assert_eq!(outcome.unwrap_err().to_string(), "first");
    }

    /// The class read from the bytes snarkVM writes is the class of the transaction they encode, for
    /// each of the five kinds.
    #[test]
    fn test_admission_class() {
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
        let builtin = sample_builtin_transaction(rng);
        let signed_execution = sample_signed_execution_transaction(rng);
        for (transaction, class) in [
            (&deployment, AdmissionClass::Deployment),
            (&execution, AdmissionClass::Proof),
            (&fee, AdmissionClass::Proof),
            (&builtin, AdmissionClass::Signed),
            (&signed_execution, AdmissionClass::Signed),
        ] {
            let bytes = buffer(transaction.to_bytes_le().unwrap());
            let object = Data::Object(transaction.clone());
            assert_eq!(AdmissionClass::of(transaction), class);
            for data in [&bytes, &object] {
                assert_eq!(AdmissionClass::of_data(data), class);
                assert_eq!(is_deployment(data), class == AdmissionClass::Deployment);
                assert_eq!(carries_proof(data), class != AdmissionClass::Signed);
            }
        }
        // The built-in is the only kind whose bytes begin `[1, 3]`, and the signed execution the only kind
        // whose bytes begin `[1, 4]`.
        assert_eq!(builtin.to_bytes_le().unwrap()[..2], [1, 3]);
        assert_eq!(signed_execution.to_bytes_le().unwrap()[..2], [1, 4]);

        // Bytes with another transaction version are not taken for a proof-carrying transaction.
        for transaction in [&deployment, &execution, &fee] {
            let mut bytes = transaction.to_bytes_le().unwrap();
            bytes[0] = 2;
            assert_eq!(AdmissionClass::of_data(&buffer(bytes)), AdmissionClass::Signed);
        }
        // Nor are bytes too short to hold a version and a variant.
        assert_eq!(AdmissionClass::of_data(&buffer(vec![])), AdmissionClass::Signed);
        assert_eq!(AdmissionClass::of_data(&buffer(vec![1])), AdmissionClass::Signed);
    }
}
