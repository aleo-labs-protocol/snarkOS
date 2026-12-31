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

use super::Gateway;
use crate::{ValidatorAccount, spawn_blocking};
use snarkos_node_bft_events::DisconnectReason;
use snarkos_node_tcp::ConnectError;
use snarkvm::{
    console::account::{AccountSignature, Address, Identity, Signature, ValidatorSigningContext},
    prelude::{FromBytes, IoResult, Network, Result, ToBytes, ensure, error},
};
use std::net::SocketAddr;

/// The validator signs the handshake transcript. The transport binds that proof to its metadata.
pub struct ValidatorProof<N: Network> {
    transport: Address<N>,
    transport_signature: Signature<N>,
    validator_signature: AccountSignature<N>,
}

impl<N: Network> ValidatorProof<N> {
    fn sign(account: &ValidatorAccount<N>, genesis: N::BlockHash, transcript: &[u8], metadata: &[u8]) -> Result<Self> {
        let transport = account.transport().address();
        let binding = validator_binding::<N>(genesis, transcript, metadata, transport)?;
        let rng = &mut rand::rng();
        let validator_signature =
            account.signer().sign(&ValidatorSigningContext::PeerAuth { binding: transcript }, rng)?;
        let mut binding = binding;
        validator_signature.write_le(&mut binding)?;
        let transport_signature = account.transport().sign_bytes(&binding, rng)?;
        Ok(Self { transport, transport_signature, validator_signature })
    }

    /// Returns the transport address that the proof binds to the validator identity.
    pub const fn transport(&self) -> Address<N> {
        self.transport
    }

    /// Returns the claimed validator identity. The claim holds only once `verify` succeeds.
    pub fn identity(&self) -> Result<Identity<N>> {
        let identity = self.validator_signature.identity()?;
        ensure!(matches!(identity, Identity::New(_)), "Expected a short identity proof");
        Ok(identity)
    }

    /// Checks both signatures over the handshake transcript and the metadata of the prover.
    pub fn verify(
        &self,
        genesis: N::BlockHash,
        transcript: &[u8],
        metadata: &[u8],
        identity: &Identity<N>,
    ) -> Result<()> {
        let mut binding = validator_binding::<N>(genesis, transcript, metadata, self.transport)?;
        self.validator_signature.write_le(&mut binding)?;
        ensure!(self.transport_signature.verify_bytes(&self.transport, &binding), "Invalid transport binding");
        self.validator_signature.verify_for(identity, &ValidatorSigningContext::PeerAuth { binding: transcript })
    }
}

fn validator_binding<N: Network>(
    genesis: N::BlockHash,
    transcript: &[u8],
    metadata: &[u8],
    transport: Address<N>,
) -> Result<Vec<u8>> {
    let mut binding = b"snarkos/gateway/validator-binding/v1".to_vec();
    N::ID.write_le(&mut binding)?;
    genesis.write_le(&mut binding)?;
    u16::try_from(transcript.len())?.write_le(&mut binding)?;
    binding.extend_from_slice(transcript);
    u16::try_from(metadata.len())?.write_le(&mut binding)?;
    binding.extend_from_slice(metadata);
    transport.write_le(&mut binding)?;
    Ok(binding)
}

impl<N: Network> ValidatorProof<N> {
    fn encode(&self) -> IoResult<Vec<u8>> {
        let mut bytes = Vec::new();
        self.transport.write_le(&mut bytes)?;
        self.transport_signature.write_le(&mut bytes)?;
        self.validator_signature.write_le(&mut bytes)?;
        Ok(bytes)
    }

    /// Reads a proof, which must span all of `bytes`.
    pub fn decode(mut bytes: &[u8]) -> IoResult<Self> {
        let transport = Address::read_le(&mut bytes)?;
        let transport_signature = Signature::read_le(&mut bytes)?;
        let validator_signature = AccountSignature::read_le(&mut bytes)?;
        if !bytes.is_empty() {
            return Err(error("Trailing validator proof bytes"));
        }
        Ok(Self { transport, transport_signature, validator_signature })
    }
}

/// Splits the third handshake message of a short identity into its metadata and its proof. The proof
/// is empty if it follows in a message of its own.
pub fn split_initiator_payload(mut bytes: &[u8]) -> IoResult<(&[u8], &[u8])> {
    let len = usize::from(u16::read_le(&mut bytes)?);
    bytes.split_at_checked(len).ok_or_else(|| error("Truncated validator handshake metadata"))
}

impl<N: Network> Gateway<N> {
    pub(super) fn sign_validator_proof(
        &self,
        genesis: [u8; 32],
        transcript: &[u8],
        metadata: &[u8],
    ) -> Result<Vec<u8>, ConnectError> {
        let genesis = N::BlockHash::from_bytes_le(&genesis).map_err(ConnectError::other)?;
        let proof = ValidatorProof::sign(&self.account, genesis, transcript, metadata).map_err(ConnectError::other)?;
        proof.encode().map_err(ConnectError::other)
    }

    pub(super) async fn verify_validator_proof(
        &self,
        listener_addr: SocketAddr,
        transport: Address<N>,
        genesis: [u8; 32],
        transcript: Vec<u8>,
        metadata: Vec<u8>,
        proof: Vec<u8>,
    ) -> Result<Identity<N>, DisconnectReason> {
        let reason = DisconnectReason::InvalidChallengeResponse;
        let genesis = N::BlockHash::from_bytes_le(&genesis).map_err(|_| reason)?;
        let proof = ValidatorProof::<N>::decode(&proof).map_err(|_| reason)?;
        let identity = proof.identity().map_err(|_| reason)?;
        if proof.transport != transport || identity == self.validator_address() {
            return Err(reason);
        }
        if !self.accepts_peer_identity(listener_addr, &identity) {
            return Err(DisconnectReason::UnauthorizedValidator);
        }
        spawn_blocking!(proof.verify(genesis, &transcript, &metadata, &identity)).map_err(|_| reason)?;
        Ok(identity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::Storage;
    use snarkos_account::Account;
    use snarkos_node_bft_ledger_service::MockLedgerService;
    use snarkos_node_bft_storage_service::BFTMemoryService;
    use snarkos_node_tcp::{P2P, protocols::Handshake};
    use snarkos_utilities::NodeDataDir;
    use snarkvm::{
        console::account::{MlDsa65SigningKey, P521SigningKey, ValidatorSigningKey},
        ledger::committee::{Committee, MIN_VALIDATOR_STAKE},
        prelude::{Field, TestRng, TestnetV0},
    };
    use std::{sync::Arc, time::Duration};

    #[test]
    fn short_identity_proof_authenticates_the_transport_and_full_metadata() -> Result<()> {
        type N = TestnetV0;
        let rng = &mut TestRng::default();
        let mut scalar = [0; 66];
        scalar[65] = 1;
        let signers = [
            ValidatorSigningKey::P521(
                Box::new(P521SigningKey::from_slice(&scalar)?),
                snarkvm::console::account::ReceiveHash::from_digest([53; 64]),
            ),
            ValidatorSigningKey::MlDsa65(
                Box::new(MlDsa65SigningKey::from_seed(&[4; 32])),
                snarkvm::console::account::ReceiveHash::from_digest([53; 64]),
            ),
        ];
        let genesis = <N as Network>::BlockHash::from(Field::<N>::from_u64(7));
        let binding = b"initiator transcript";
        let metadata = b"claimed consensus identity, version, schedule and listener port";
        for signer in signers {
            let account = ValidatorAccount::<N>::with_identity(Account::new(rng)?, signer)?;
            let proof = ValidatorProof::sign(&account, genesis, binding, metadata)?;
            let bytes = proof.encode()?;
            assert_eq!(bytes.len(), 32 + 128 + proof.validator_signature.to_bytes_le()?.len());
            assert!(bytes.ends_with(&proof.validator_signature.to_bytes_le()?));
            let mut trailing = bytes.clone();
            trailing.push(0);
            assert!(ValidatorProof::<N>::decode(&trailing).is_err());
            let mut proof = ValidatorProof::<N>::decode(&bytes)?;
            let identity = proof.identity()?;
            assert_eq!(&identity, account.identity());
            assert_eq!(account.transport().address(), proof.transport);
            proof.verify(genesis, binding, metadata, &identity)?;
            assert!(proof.verify(genesis, b"responder transcript", metadata, &identity).is_err());
            assert!(proof.verify(genesis, binding, b"modified metadata", &identity).is_err());
            assert!(proof.verify(Default::default(), binding, metadata, &identity).is_err());
            assert!(proof.verify(genesis, binding, metadata, &Identity::Old(account.transport().address())).is_err());

            // A transport signature must cover the validator proof as well as the metadata.
            let other = Account::new(rng)?;
            proof.transport = other.address();
            let other_binding = validator_binding::<N>(genesis, binding, metadata, proof.transport)?;
            proof.transport_signature = other.sign_bytes(&other_binding, rng)?;
            assert!(proof.verify(genesis, binding, metadata, &identity).is_err());

            proof.validator_signature = AccountSignature::Old(proof.transport_signature);
            assert!(proof.identity().is_err());
        }
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn short_identity_validators_complete_the_gateway_handshake() -> Result<()> {
        type N = TestnetV0;
        let rng = &mut TestRng::default();
        let mut scalar = [0; 66];
        scalar[65] = 1;
        let transports = (0..5).map(|_| Account::new(rng)).collect::<Result<Vec<_>>>()?;
        let validator = |index: usize| -> Result<ValidatorAccount<N>> {
            let transport = transports[index].clone();
            match index {
                0 | 1 => {
                    let signer = MlDsa65SigningKey::from_seed(&[4 + index as u8; 32]);
                    ValidatorAccount::with_identity(
                        transport,
                        ValidatorSigningKey::MlDsa65(
                            Box::new(signer),
                            snarkvm::console::account::ReceiveHash::from_digest([53; 64]),
                        ),
                    )
                }
                2 => {
                    let signer = P521SigningKey::from_slice(&scalar)?;
                    ValidatorAccount::with_identity(
                        transport,
                        ValidatorSigningKey::P521(
                            Box::new(signer),
                            snarkvm::console::account::ReceiveHash::from_digest([53; 64]),
                        ),
                    )
                }
                _ => Ok(ValidatorAccount::from(transport)),
            }
        };
        let accounts = (0..transports.len()).map(validator).collect::<Result<Vec<_>>>()?;
        let members = accounts.iter().map(|account| (account.address(), (MIN_VALIDATOR_STAKE, true, 0))).collect();
        let committee = Committee::new_typed(1, members)?;
        let data_dir = tempfile::tempdir()?;
        let gateway = |index, tip| -> Result<Gateway<N>> {
            let ledger = Arc::new(MockLedgerService::new_at_height(committee.clone(), tip));
            let storage = Storage::new(ledger.clone(), Arc::new(BFTMemoryService::new()), 10)?;
            Gateway::new(
                validator(index)?,
                storage,
                ledger.clone(),
                Some("127.0.0.1:0".parse()?),
                &[],
                false,
                NodeDataDir::new(data_dir.path().to_path_buf()),
                None,
            )
        };

        if !N::identities_active(u32::MAX) {
            assert!(!gateway(3, 0)?.supports_validator_proofs());
            for signer in [0, 2] {
                let error =
                    gateway(signer, 0).err().expect("An unscheduled network cannot authenticate a short identity");
                assert!(error.to_string().contains("require V26"), "{error}");
            }
            return Ok(());
        }
        let activation = N::CONSENSUS_HEIGHT(snarkvm::prelude::IDENTITY_CONSENSUS_VERSION)?;
        assert!((2..u32::MAX).contains(&activation));
        assert!(!gateway(3, activation - 2)?.supports_validator_proofs());
        assert!(gateway(0, activation - 2).is_err());
        assert!(gateway(3, activation - 1)?.supports_validator_proofs());
        assert!(gateway(0, activation)?.supports_validator_proofs());

        // Each pair opens fresh connections with both peers taking a turn as the initiator.
        for (first, second) in [(0, 1), (0, 2), (0, 3), (2, 3), (3, 4)] {
            for (initiator, responder) in [(first, second), (second, first)] {
                let initiator = gateway(initiator, activation - 1)?;
                let responder = gateway(responder, activation)?;
                initiator.enable_handshake().await;
                responder.enable_handshake().await;
                let initiator_addr = initiator.tcp().enable_listener().await?;
                let responder_addr = responder.tcp().enable_listener().await?;

                initiator.tcp().connect(responder_addr).await?;
                assert_eq!(initiator.resolve_validator(responder_addr), Some(responder.validator_address()));
                let authenticated = async {
                    loop {
                        if let Some(address) = responder.resolve_validator(initiator_addr) {
                            return address;
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                };
                assert_eq!(
                    tokio::time::timeout(Duration::from_secs(5), authenticated).await?,
                    initiator.validator_address()
                );

                initiator.tcp().shut_down().await;
                responder.tcp().shut_down().await;
            }
        }
        Ok(())
    }
}
