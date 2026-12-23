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

use crate::common::test_peer::sample_genesis_block;

use snarkos_account::Account;
use snarkos_node::{
    AuthorityRetention,
    Client,
    Validator,
    rest::RestVerificationLimits,
    router::messages::Message,
    sync::links::LinkOptions,
};
use snarkos_utilities::{NodeDataDir, SignalHandler};

use snarkvm::prelude::{
    MainnetV0 as CurrentNetwork,
    block::Block,
    store::{ConsensusStorage, StorageMode, helpers::memory::ConsensusMemory},
};

use std::{net::SocketAddr, path::Path, str::FromStr};

/// The message version of a node whose build advertises links.
pub const LINK_VERSION: u32 = Message::<CurrentNetwork>::LINK_MESSAGE_VERSION;
/// The options of a node that dials links and does not fetch blocks over them.
pub const DIALS: LinkOptions = LinkOptions::new(true, false);

/// The message version that a node of this build sends: below `LINK_VERSION` in a test build.
pub fn build_version() -> u32 {
    Message::<CurrentNetwork>::latest_message_version()
}

pub async fn client() -> Client<CurrentNetwork, ConsensusMemory<CurrentNetwork>> {
    client_with(sample_genesis_block(), StorageMode::new_test(None), Default::default()).await
}

/// Returns a client that loads its ledger from `genesis` and `storage_mode`, keeping the authority
/// data `authority_retention` sets.
pub async fn client_with<C: ConsensusStorage<CurrentNetwork>>(
    genesis: Block<CurrentNetwork>,
    storage_mode: StorageMode,
    authority_retention: AuthorityRetention,
) -> Client<CurrentNetwork, C> {
    let account = Account::from_str("APrivateKey1zkp2oVPTci9kKcUprnbzMwq95Di1MQERpYBhEeqvkrDirK1").unwrap();
    let data_dir = NodeDataDir::new_test(None);
    client_of(account, genesis, storage_mode, authority_retention, data_dir, build_version(), LinkOptions::default())
        .await
}

/// Returns a client with `account`, with a new ledger, that advertises links and dials them, and
/// keeps its files in `data_dir`: a node that shuts down with peers writes them there.
pub async fn linked_client(
    account: Account<CurrentNetwork>,
    data_dir: &Path,
) -> Client<CurrentNetwork, ConsensusMemory<CurrentNetwork>> {
    client_on(account, sample_genesis_block(), StorageMode::new_test(None), data_dir, LINK_VERSION, DIALS).await
}

/// Returns a client with `account` that sends `message_version` and has the link options
/// `link_options`, that loads its ledger from `genesis` and `storage_mode` and keeps its files in
/// `data_dir`.
pub async fn client_on<C: ConsensusStorage<CurrentNetwork>>(
    account: Account<CurrentNetwork>,
    genesis: Block<CurrentNetwork>,
    storage_mode: StorageMode,
    data_dir: &Path,
    message_version: u32,
    link_options: LinkOptions,
) -> Client<CurrentNetwork, C> {
    let data_dir = NodeDataDir::new(data_dir.into());
    client_of(account, genesis, storage_mode, Default::default(), data_dir, message_version, link_options).await
}

async fn client_of<C: ConsensusStorage<CurrentNetwork>>(
    account: Account<CurrentNetwork>,
    genesis: Block<CurrentNetwork>,
    storage_mode: StorageMode,
    authority_retention: AuthorityRetention,
    data_dir: NodeDataDir,
    message_version: u32,
    link_options: LinkOptions,
) -> Client<CurrentNetwork, C> {
    Client::new(
        "127.0.0.1:0".parse().unwrap(),
        None,
        10,
        RestVerificationLimits::max::<CurrentNetwork, C>(),
        None,   // No history compatibility mode.
        false,  // Do not write JSON history.
        vec![], // Do not record program finalize history.
        false,  // Do not record all program history.
        false,  // Do not accept reduced history coverage.
        authority_retention,
        account,
        &[],
        genesis,
        None, // No CDN.
        storage_mode,
        data_dir,
        false, // Connect to untrusted peers.
        None,
        message_version,
        link_options,
        SignalHandler::new(None),
    )
    .await
    .expect("couldn't create client instance")
}

pub async fn validator() -> Validator<CurrentNetwork, ConsensusMemory<CurrentNetwork>> {
    let (genesis, storage_mode) = (sample_genesis_block(), StorageMode::new_test(None));
    validator_with(None, genesis, storage_mode, NodeDataDir::new_test(None), build_version(), LinkOptions::default())
        .await
}

/// Returns a validator that advertises links and dials them, and keeps its files in `data_dir`,
/// with a gateway on a port of the system's choice.
pub async fn linked_validator(data_dir: &Path) -> Validator<CurrentNetwork, ConsensusMemory<CurrentNetwork>> {
    validator_on(data_dir, LINK_VERSION, DIALS).await
}

/// Returns a validator whose gateway runs, that sends `message_version` in its handshakes and
/// keeps its files in `data_dir`.
pub async fn validator_on(
    data_dir: &Path,
    message_version: u32,
    link_options: LinkOptions,
) -> Validator<CurrentNetwork, ConsensusMemory<CurrentNetwork>> {
    let (genesis, storage_mode) = (sample_genesis_block(), StorageMode::new_test(None));
    validator_at(genesis, storage_mode, data_dir, message_version, link_options).await
}

/// As [`validator_on`], for a validator that loads its ledger from `genesis` and `storage_mode`.
pub async fn validator_at<C: ConsensusStorage<CurrentNetwork>>(
    genesis: Block<CurrentNetwork>,
    storage_mode: StorageMode,
    data_dir: &Path,
    message_version: u32,
    link_options: LinkOptions,
) -> Validator<CurrentNetwork, C> {
    let (bft_ip, data_dir) = (Some("127.0.0.1:0".parse().unwrap()), NodeDataDir::new(data_dir.into()));
    validator_with(bft_ip, genesis, storage_mode, data_dir, message_version, link_options).await
}

async fn validator_with<C: ConsensusStorage<CurrentNetwork>>(
    bft_ip: Option<SocketAddr>,
    genesis: Block<CurrentNetwork>,
    storage_mode: StorageMode,
    data_dir: NodeDataDir,
    message_version: u32,
    link_options: LinkOptions,
) -> Validator<CurrentNetwork, C> {
    Validator::new(
        "127.0.0.1:0".parse().unwrap(),
        bft_ip,
        None,
        10,
        RestVerificationLimits::max::<CurrentNetwork, C>(),
        None,  // No history compatibility mode.
        false, // Do not write JSON history.
        false, // Do not accept reduced history coverage.
        Default::default(),
        Account::<CurrentNetwork>::from_str("APrivateKey1zkp2oVPTci9kKcUprnbzMwq95Di1MQERpYBhEeqvkrDirK1").unwrap(),
        &[],
        &[],
        genesis,
        None, // No CDN.
        storage_mode,
        data_dir,
        false, // This test requires validators to connect to peers.
        false, // No dev traffic in production mode.
        None,
        message_version,
        link_options,
        None, // No dev committee hotswap in production mode.
        1,    // Leave the batch spend limit unchanged.
        SignalHandler::new(None),
    )
    .await
    .expect("couldn't create validator instance")
}
