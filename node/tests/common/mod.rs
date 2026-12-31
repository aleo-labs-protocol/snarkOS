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

pub mod node;
pub mod test_peer;

use std::str::FromStr;

use snarkos_account::Account;
use snarkos_node_sync::locators::{BlockLocators, CHECKPOINT_INTERVAL};
use snarkvm::prelude::{Field, FromBytes, MainnetV0 as CurrentNetwork, Network, PrivateKey, TestRng, block::Block};

/// Returns a fixed account.
pub fn sample_account(rng: &mut TestRng) -> Account<CurrentNetwork> {
    let private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
    Account::<CurrentNetwork>::try_from(&private_key).unwrap()
}

/// Returns the genesis block that every node of a test shares. A `dev-network` build cannot load the
/// one of the current network, as its proof targets differ.
pub fn sample_genesis_block() -> Block<CurrentNetwork> {
    if cfg!(feature = "dev-network") {
        return snarkvm::ledger::test_helpers::sample_genesis_block(&mut TestRng::fixed(0));
    }
    Block::<CurrentNetwork>::from_bytes_le(CurrentNetwork::genesis_bytes()).unwrap()
}

/// Returns block locators up to `tip` that agree with the node's genesis block.
pub fn locators(tip: u32) -> BlockLocators<CurrentNetwork> {
    assert!(tip < CHECKPOINT_INTERVAL);
    let genesis_hash = sample_genesis_block().hash();
    let hash = |height: u32| match height {
        0 => (0, genesis_hash),
        _ => (height, Field::<CurrentNetwork>::from_u32(height).into()),
    };
    BlockLocators::new((0..=tip).map(hash).collect(), [hash(0)].into_iter().collect()).unwrap()
}

/// Enables logging in tests.
pub fn initialize_logger(verbosity: u8) {
    let verbosity_str = match verbosity {
        0 => "info",
        1 => "debug",
        2..=4 => "trace",
        _ => "info",
    };

    // Filter out undesirable logs.
    let filter = tracing_subscriber::EnvFilter::from_str(verbosity_str)
        .unwrap()
        .add_directive("snarkos=off".parse().unwrap())
        .add_directive("tokio_util=off".parse().unwrap())
        .add_directive("mio=off".parse().unwrap());

    // Initialize tracing.
    let _ = tracing_subscriber::fmt().with_env_filter(filter).with_target(verbosity > 2).try_init();
}
