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

#[allow(dead_code)]
mod common;

use crate::common::primary::{TestNetwork, TestNetworkConfig};
use snarkos_node_bft::MAX_FETCH_TIMEOUT;

use std::time::Duration;

use deadline::deadline;
use tokio::time::sleep;

#[test_log::test(tokio::test(flavor = "multi_thread"))]
#[ignore = "long-running e2e test"]
async fn test_state_coherence() {
    const N: u16 = 4;
    const TRANSMISSION_INTERVAL_MS: u64 = 10;

    let mut network = tokio::task::spawn_blocking(|| {
        TestNetwork::new(TestNetworkConfig {
            num_nodes: N,
            bft: false,
            connect_all: true,
            fire_transmissions: Some(TRANSMISSION_INTERVAL_MS),
            log_connections: true,
        })
    })
    .await
    .unwrap();

    network.start().await;

    // TODO(nkls): the easiest would be to assert on the anchor or bullshark's output, once
    // implemented.

    std::future::pending::<()>().await;
}

#[test_log::test(tokio::test(flavor = "multi_thread"))]
async fn test_quorum_threshold() {
    // Start N nodes but don't connect them.
    const N: u16 = 4;
    const TRANSMISSION_INTERVAL_MS: u64 = 10;

    let mut network = tokio::task::spawn_blocking(|| {
        TestNetwork::new(TestNetworkConfig {
            num_nodes: N,
            bft: false,
            connect_all: false,
            fire_transmissions: None,
            log_connections: true,
        })
    })
    .await
    .unwrap();
    network.start().await;

    // Check each node is at round 1 (0 is genesis).
    for validators in network.validators.values() {
        assert_eq!(validators.primary.current_round(), 1);
    }

    // Start the cannons for node 0.
    network.fire_transmissions_at(0, TRANSMISSION_INTERVAL_MS);

    sleep(MAX_FETCH_TIMEOUT).await;

    // Check each node is still at round 1.
    for validator in network.validators.values() {
        assert_eq!(validator.primary.current_round(), 1);
    }

    // Connect the first two nodes and start the cannons for node 1.
    network.connect_validators(0, 1).await;
    network.fire_transmissions_at(1, TRANSMISSION_INTERVAL_MS);

    sleep(MAX_FETCH_TIMEOUT).await;

    // Check each node is still at round 1.
    for validator in network.validators.values() {
        assert_eq!(validator.primary.current_round(), 1);
    }

    // Connect the third node and start the cannons for it.
    network.connect_validators(0, 2).await;
    network.connect_validators(1, 2).await;
    network.fire_transmissions_at(2, TRANSMISSION_INTERVAL_MS);

    // Check the nodes reach quorum and advance through the rounds.
    const TARGET_ROUND: u64 = 4;
    let net = network.clone();
    deadline!(Duration::from_secs(20), move || { net.is_round_reached(TARGET_ROUND) });
}

#[test_log::test(tokio::test(flavor = "multi_thread"))]
async fn test_quorum_break() {
    // Start N nodes, connect them and start the cannons for each.
    const N: u16 = 4;
    const TRANSMISSION_INTERVAL_MS: u64 = 10;
    let mut network = tokio::task::spawn_blocking(|| {
        TestNetwork::new(TestNetworkConfig {
            num_nodes: N,
            bft: false,
            connect_all: true,
            fire_transmissions: Some(TRANSMISSION_INTERVAL_MS),
            log_connections: true,
        })
    })
    .await
    .unwrap();
    network.start().await;

    // Check the nodes have started advancing through the rounds.
    const TARGET_ROUND: u64 = 4;
    // Note: cloning the network is fine because the primaries it wraps are `Arc`ed.
    let network_clone = network.clone();
    deadline!(Duration::from_secs(20), move || { network_clone.is_round_reached(TARGET_ROUND) });

    // Break the quorum by disconnecting two nodes.
    const NUM_NODES: u16 = 2;
    network.disconnect(NUM_NODES).await;

    // Check the nodes have stopped advancing through the rounds.
    assert!(network.is_halted().await);
}

#[test_log::test(tokio::test(flavor = "multi_thread"))]
async fn test_storage_coherence() {
    // Start N nodes, connect them and start the cannons for each.
    const N: u16 = 4;
    const TRANSMISSION_INTERVAL_MS: u64 = 10;
    let mut network = tokio::task::spawn_blocking(|| {
        TestNetwork::new(TestNetworkConfig {
            num_nodes: N,
            bft: false,
            connect_all: true,
            fire_transmissions: Some(TRANSMISSION_INTERVAL_MS),
            log_connections: true,
        })
    })
    .await
    .unwrap();
    network.start().await;

    // Check the nodes have started advancing through the rounds.
    const TARGET_ROUND: u64 = 12;
    // Note: cloning the network is fine because the primaries it wraps are `Arc`ed.
    let network_clone = network.clone();
    deadline!(Duration::from_secs(40), move || { network_clone.is_round_reached(TARGET_ROUND) });

    // Check the committee is coherent across the network up to the target round. We skip the
    // genesis round.
    assert!(network.is_committee_coherent(1..TARGET_ROUND));

    // Check the round certificates are coherent across the network. We skip the genesis round and
    // check only up to 3 rounds before the the target round, because the network advances when
    // quorum is reached, not when all the nodes have completed the round and received certificates.
    assert!(network.is_certificate_round_coherent(1..TARGET_ROUND - 2));
}

/// Networks of validators with legacy addresses and with short identities, on a ledger on which short
/// identities are active.
#[cfg(feature = "dev-network")]
mod mixed_validators {
    use crate::common::{
        CurrentNetwork,
        utils::{fire_unconfirmed_solutions, fire_unconfirmed_transactions},
    };
    use snarkos_account::Account;
    use snarkos_node_bft::{
        MAX_BATCH_DELAY,
        Primary,
        ValidatorAccount,
        helpers::{Storage, init_primary_channels},
        ledger_service::MockLedgerService,
        storage_service::BFTMemoryService,
    };
    use snarkos_node_network::{ConnectionMode, PeerPoolHandling};
    use snarkos_node_sync::BlockSync;
    use snarkos_utilities::NodeDataDir;
    use snarkvm::{
        console::account::{Identity, MlDsa65SigningKey, P521SigningKey, ReceiveHash, ValidatorSigningKey},
        ledger::{
            committee::{Committee, MIN_VALIDATOR_STAKE},
            narwhal::BatchHeader,
        },
        prelude::{Field, Network, TestRng},
    };

    use std::{
        collections::{BTreeMap, HashSet},
        path::Path,
        sync::Arc,
        time::Duration,
    };

    use deadline::deadline;
    use tokio::{task::JoinHandle, time::sleep};

    const TRANSMISSION_INTERVAL_MS: u64 = 10;

    #[derive(Clone, Copy, PartialEq)]
    enum Scheme {
        Legacy,
        MlDsa65,
        P521,
    }

    /// Returns the account of validator `id`, which is the same on every call.
    fn account(id: u8, scheme: Scheme) -> ValidatorAccount<CurrentNetwork> {
        let transport = Account::new(&mut TestRng::fixed(id as u64)).unwrap();
        let signer = match scheme {
            Scheme::Legacy => return transport.into(),
            Scheme::MlDsa65 => {
                let key = MlDsa65SigningKey::from_seed(&[id + 1; 32]);
                ValidatorSigningKey::MlDsa65(Box::new(key), ReceiveHash::ZERO_TAG)
            }
            Scheme::P521 => {
                let mut scalar = [0; 66];
                scalar[65] = id + 1;
                let key = P521SigningKey::from_slice(&scalar).unwrap();
                ValidatorSigningKey::P521(Box::new(key), ReceiveHash::ZERO_TAG)
            }
        };
        ValidatorAccount::with_identity(transport, signer).unwrap()
    }

    struct Validator {
        primary: Primary<CurrentNetwork>,
        cannons: [JoinHandle<()>; 2],
    }

    impl Validator {
        /// Starts validator `id`. A second start with the same `data_dir` is a restart.
        async fn start(id: u8, scheme: Scheme, committee: &Committee<CurrentNetwork>, data_dir: &Path) -> Self {
            let height = CurrentNetwork::CONSENSUS_HEIGHT(snarkvm::prelude::ConsensusVersion::latest()).unwrap();
            assert!(CurrentNetwork::identities_active(height));
            let genesis = snarkvm::ledger::test_helpers::sample_genesis_block(&mut TestRng::fixed(0));
            let ledger = Arc::new(MockLedgerService::new_at_height(committee.clone(), height).with_block(genesis));
            let storage = Storage::new(
                ledger.clone(),
                Arc::new(BFTMemoryService::new()),
                BatchHeader::<CurrentNetwork>::MAX_GC_ROUNDS as u64,
            )
            .unwrap();
            let block_sync = Arc::new(BlockSync::new(ledger.clone(), ConnectionMode::Gateway));
            let primary = Primary::new(
                account(id, scheme),
                storage,
                ledger,
                block_sync,
                Some("127.0.0.1:0".parse().unwrap()),
                &[],
                false,
                NodeDataDir::new(data_dir.join(id.to_string())),
                None,
                1,
            )
            .unwrap();
            let (sender, receiver) = init_primary_channels();
            primary.run(None, None, None, sender.clone(), receiver).await.unwrap();
            let cannons = [
                fire_unconfirmed_solutions(&sender, id as u16, TRANSMISSION_INTERVAL_MS),
                fire_unconfirmed_transactions(&sender, id as u16, TRANSMISSION_INTERVAL_MS),
            ];
            Self { primary, cannons }
        }

        async fn connect(&self, other: &Self) {
            let address = other.primary.gateway().local_ip();
            self.primary.gateway().connect(address).unwrap().await.unwrap().unwrap();
        }

        async fn shut_down(self) {
            self.cannons.iter().for_each(JoinHandle::abort);
            self.primary.shut_down().await;
        }
    }

    fn committee(members: &[(Scheme, u64)]) -> Committee<CurrentNetwork> {
        let members = members
            .iter()
            .enumerate()
            .map(|(id, (scheme, stake))| {
                (*account(id as u8, *scheme).identity(), (stake * MIN_VALIDATOR_STAKE, true, 0))
            })
            .collect();
        Committee::new_typed(1, members).unwrap()
    }

    /// Returns the batch IDs in the certificates of the given validators, by round and author.
    fn batches(validators: &[&Validator]) -> BTreeMap<(u64, String), HashSet<Field<CurrentNetwork>>> {
        let mut batches = BTreeMap::<_, HashSet<_>>::new();
        for validator in validators {
            let storage = validator.primary.storage();
            for round in 1..=storage.current_round() {
                for certificate in storage.get_certificates_for_round(round) {
                    batches
                        .entry((round, certificate.author().to_string()))
                        .or_default()
                        .insert(certificate.batch_id());
                }
            }
        }
        batches
    }

    /// A quorum counts stake. The one validator with a short identity holds 4 of 10 units, so the
    /// other four of the five validators cannot advance without it, and it needs only two of them.
    #[test_log::test(tokio::test(flavor = "multi_thread"))]
    async fn test_quorum_counts_the_stake_of_a_short_identity() {
        use Scheme::*;
        for heavy in [MlDsa65, P521] {
            let members = [(heavy, 8), (Legacy, 3), (Legacy, 3), (Legacy, 3), (Legacy, 3)];
            let committee = committee(&members);
            let data_dir = tempfile::tempdir().unwrap();

            // The four validators with 12 of 20 units, fully connected, stay in the first round.
            let mut light = Vec::with_capacity(4);
            for id in 1..5 {
                let validator = Validator::start(id, Legacy, &committee, data_dir.path()).await;
                for other in &light {
                    validator.connect(other).await;
                }
                light.push(validator);
            }
            sleep(MAX_BATCH_DELAY * 4).await;
            assert!(light.iter().all(|validator| validator.primary.current_round() == 1));
            for validator in light.drain(2..) {
                validator.shut_down().await;
            }

            // Two of them and the validator with the short identity hold 14 of 20 units.
            let heavy_validator = Validator::start(0, heavy, &committee, data_dir.path()).await;
            for validator in &light {
                heavy_validator.connect(validator).await;
            }
            let primaries = light.iter().chain([&heavy_validator]).map(|v| v.primary.clone()).collect::<Vec<_>>();
            deadline!(Duration::from_secs(60), move || primaries.iter().all(|primary| primary.current_round() >= 4));

            for validator in light.into_iter().chain([heavy_validator]) {
                validator.shut_down().await;
            }
        }
    }

    /// Validators with keys of each kind certify batches together. One of each kind restarts from its
    /// proposal cache with an empty storage, and rejoins without certifying a second batch in a round.
    #[test_log::test(tokio::test(flavor = "multi_thread"))]
    async fn test_mixed_validators_certify_and_restart() {
        use Scheme::*;
        let schemes = [Legacy, MlDsa65, P521, Legacy];
        let committee = committee(&schemes.map(|scheme| (scheme, 1)));
        let data_dir = tempfile::tempdir().unwrap();
        let mut validators = BTreeMap::new();
        for (id, scheme) in schemes.into_iter().enumerate() {
            let validator = Validator::start(id as u8, scheme, &committee, data_dir.path()).await;
            for other in validators.values() {
                validator.connect(other).await;
            }
            validators.insert(id, validator);
        }

        let mut target_round = 4;
        for (id, scheme) in schemes.into_iter().enumerate().take(3) {
            let primaries = validators.values().map(|v| v.primary.clone()).collect::<Vec<_>>();
            deadline!(Duration::from_secs(60), move || primaries.iter().all(|p| p.current_round() >= target_round));

            let restarted = validators.remove(&id).unwrap();
            let before = batches(&[&restarted]);
            restarted.shut_down().await;
            let restarted = Validator::start(id as u8, scheme, &committee, data_dir.path()).await;
            for other in validators.values() {
                restarted.connect(other).await;
            }
            validators.insert(id, restarted);
            target_round = validators.values().map(|v| v.primary.current_round()).max().unwrap() + 4;

            // No validator has certified two batches in a round, before or after the restart.
            let mut all = batches(&validators.values().collect::<Vec<_>>());
            before.into_iter().for_each(|(key, ids)| all.entry(key).or_default().extend(ids));
            assert!(all.values().all(|ids| ids.len() == 1), "{all:?}");
        }
        let primaries = validators.values().map(|v| v.primary.clone()).collect::<Vec<_>>();
        deadline!(Duration::from_secs(60), move || primaries.iter().all(|p| p.current_round() >= target_round));

        let all = validators.values().collect::<Vec<_>>();
        assert!(batches(&all).values().all(|ids| ids.len() == 1));
        // Each validator authored a certificate, and certificates carry endorsements of both kinds.
        let storage = all[0].primary.storage();
        let certificates = (1..=storage.current_round())
            .flat_map(|round| storage.get_certificates_for_round(round))
            .collect::<Vec<_>>();
        let authors = certificates.iter().map(|certificate| certificate.author()).collect::<HashSet<_>>();
        assert_eq!(authors.len(), schemes.len());
        assert!(certificates.iter().any(|certificate| {
            let signers = certificate.validator_signatures().map(|s| s.identity().unwrap()).collect::<Vec<_>>();
            signers.iter().any(|signer| matches!(signer, Identity::Old(_)))
                && signers.iter().any(|signer| matches!(signer, Identity::New(_)))
        }));

        for validator in validators.into_values() {
            validator.shut_down().await;
        }
    }
}
