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

//! Fixtures that cost proofs to build, shared by the test processes of this binary.

use snarkos_utilities::test_fixture::cached_fixture;
use snarkvm::{
    ledger::{
        Block,
        Transaction,
        block::{BuiltinAction, Fee, Transition},
        test_helpers::{self, sample_builtin_transaction_of},
    },
    prelude::{Address, Field, FromBytes, Network, PrivateKey, TestRng, ToBytes, Uniform},
    synthesizer::process::aleo_protocol_controls::{
        ACTION_FREEZE,
        FREEZE_DELAY,
        FreezeVote,
        ProofSwitchVote,
        ProofSystem,
        ProtocolVote,
        ProtocolVoteMessage,
    },
};

use std::sync::OnceLock;

type CurrentNetwork = snarkvm::prelude::MainnetV0;

/// The samples are one fixture: snarkVM builds the transaction from its sample genesis block, which
/// costs two of the three proofs.
fn samples(rng: &mut TestRng) -> &'static (Block<CurrentNetwork>, Transaction<CurrentNetwork>) {
    static SAMPLES: OnceLock<(Block<CurrentNetwork>, Transaction<CurrentNetwork>)> = OnceLock::new();
    SAMPLES.get_or_init(|| {
        cached_fixture(
            "samples",
            &[],
            |(block, transaction): &(Block<CurrentNetwork>, Transaction<CurrentNetwork>)| {
                let mut bytes = block.to_bytes_le().unwrap();
                transaction.write_le(&mut bytes).unwrap();
                bytes
            },
            |mut bytes| Some((Block::read_le(&mut bytes).ok()?, Transaction::read_le(&mut bytes).ok()?)),
            || {
                (
                    test_helpers::sample_genesis_block(rng),
                    test_helpers::sample_execution_transaction_with_fee(false, rng, 0),
                )
            },
        )
    })
}

/// Returns a sample genesis block. Every call returns the same block, whatever `rng` is.
pub(crate) fn sample_genesis_block(rng: &mut TestRng) -> Block<CurrentNetwork> {
    samples(rng).0.clone()
}

/// Samples an execution transaction with a public fee and an ID of its own.
///
/// Only the commitment of the fee transition is sampled; the rest is the same for every call. The
/// fee proof is not made for that commitment and does not verify, so this is only for tests in which
/// nothing verifies the transaction.
pub(crate) fn sample_transaction(rng: &mut TestRng) -> Transaction<CurrentNetwork> {
    let Transaction::Execute(_, _, execution, Some(fee)) = &samples(rng).1 else {
        unreachable!("the sample is an execution with a fee")
    };

    let transition = fee.transition();
    let transition = Transition::new(
        *transition.program_id(),
        *transition.function_name(),
        transition.inputs().to_vec(),
        transition.outputs().to_vec(),
        *transition.tpk(),
        Field::rand(rng),
        *transition.scm(),
    )
    .unwrap();
    let fee = Fee::from_unchecked(transition, fee.global_state_root(), fee.authorization().clone());

    Transaction::from_execution(execution.as_ref().clone(), Some(fee)).unwrap()
}

/// Samples a built-in `protocol_vote` transaction with a vote to disable proofs at the given nonce, signed
/// by one random key. Nothing in these tests tallies it.
pub(crate) fn sample_vote_transaction(rng: &mut TestRng, nonce: u64) -> Transaction<CurrentNetwork> {
    let message = ProofSwitchVote {
        network_id: CurrentNetwork::ID,
        system: ProofSystem::Varuna,
        action: ProofSwitchVote::ACTION_DISABLE,
        nonce,
        expires: 1_000_000,
    };
    sample_vote_transaction_of(rng, message.into())
}

/// Samples a built-in `protocol_vote` transaction with a vote to freeze deployments at the given nonce, signed
/// by one random key. Nothing in these tests tallies it.
pub(crate) fn sample_freeze_vote_transaction(rng: &mut TestRng, nonce: u64) -> Transaction<CurrentNetwork> {
    let message = FreezeVote {
        network_id: CurrentNetwork::ID,
        action: ACTION_FREEZE,
        duration: FREEZE_DELAY + 1,
        nonce,
        expires: 1_000_000,
    };
    sample_vote_transaction_of(rng, message.into())
}

/// Samples a built-in `protocol_vote` transaction with the given vote message, signed by one random key.
fn sample_vote_transaction_of(rng: &mut TestRng, message: ProtocolVoteMessage) -> Transaction<CurrentNetwork> {
    let key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
    let signer = Address::try_from(&key).unwrap();
    let signature = key.sign(&message.to_fields::<CurrentNetwork>().unwrap(), rng).unwrap();
    let vote = ProtocolVote::new_legacy(message, vec![(signer, signature)]).unwrap();
    let genesis = Field::<CurrentNetwork>::rand(rng).into();
    let state_root = Field::<CurrentNetwork>::rand(rng).into();
    sample_builtin_transaction_of(genesis, state_root, BuiltinAction::ProtocolVote(Box::new(vote)), rng)
}
