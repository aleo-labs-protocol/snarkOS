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

use super::*;

use snarkvm::{
    ledger::narwhal::Data,
    prelude::{Field, FromBytes, ToBytes},
};

use snarkvm::console::{
    account::{AccountSignature, PrivateKey, ValidatorSigningContext, ValidatorSigningKey},
    prelude::{CryptoRng, Rng},
};
use std::{borrow::Cow, io::Read};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChallengeResponse<N: Network> {
    pub genesis_header: Header<N>,
    pub restrictions_id: Field<N>,
    pub signature: Data<Signature<N>>,
    pub nonce: u64,
    pub validator_signature: Option<AccountSignature<N>>,
}

impl<N: Network> ChallengeResponse<N> {
    /// The validator signs both nonces. The transport also signs the metadata and validator proof.
    pub fn signed<R: Rng + CryptoRng>(
        key: &PrivateKey<N>,
        signer: Option<&ValidatorSigningKey<N>>,
        genesis_header: Header<N>,
        restrictions_id: Field<N>,
        challenge: u64,
        nonce: u64,
        rng: &mut R,
    ) -> snarkvm::prelude::Result<Self> {
        let mut data = [challenge.to_le_bytes(), nonce.to_le_bytes()].concat();
        let validator_signature = match signer {
            None | Some(ValidatorSigningKey::Legacy(_)) => None,
            Some(signer) => {
                let proof = signer.sign(&ValidatorSigningContext::P2pPeer { binding: &data }, rng)?;
                Address::try_from(key)?.write_le(&mut data)?;
                genesis_header.write_le(&mut data)?;
                restrictions_id.write_le(&mut data)?;
                proof.write_le(&mut data)?;
                Some(proof)
            }
        };
        Ok(Self {
            genesis_header,
            restrictions_id,
            nonce,
            signature: Data::Object(key.sign_bytes(&data, rng)?),
            validator_signature,
        })
    }

    /// This authenticates the presented identity. Committee membership is checked by the consensus gateway.
    pub fn verify(&self, transport: Address<N>, challenge: u64, signature: &Signature<N>) -> bool {
        let mut data = [challenge.to_le_bytes(), self.nonce.to_le_bytes()].concat();
        if let Some(proof) = &self.validator_signature
            && (!matches!(proof, AccountSignature::New(_))
                || proof.verify(&ValidatorSigningContext::P2pPeer { binding: &data }).is_err()
                || transport.write_le(&mut data).is_err()
                || self.genesis_header.write_le(&mut data).is_err()
                || self.restrictions_id.write_le(&mut data).is_err()
                || proof.write_le(&mut data).is_err())
        {
            return false;
        }
        signature.verify_bytes(&transport, &data)
    }
}

impl<N: Network> MessageTrait for ChallengeResponse<N> {
    /// Returns the message name.
    #[inline]
    fn name(&self) -> Cow<'static, str> {
        "ChallengeResponse".into()
    }
}

impl<N: Network> ToBytes for ChallengeResponse<N> {
    fn write_le<W: io::Write>(&self, mut writer: W) -> io::Result<()> {
        if let Some(proof) = &self.validator_signature {
            2u8.write_le(&mut writer)?;
            proof.write_le(&mut writer)?;
        }
        self.genesis_header.write_le(&mut writer)?;
        self.restrictions_id.write_le(&mut writer)?;
        self.signature.write_le(&mut writer)?;
        self.nonce.write_le(&mut writer)
    }
}

impl<N: Network> FromBytes for ChallengeResponse<N> {
    fn read_le<R: io::Read>(mut reader: R) -> io::Result<Self> {
        let tag = u8::read_le(&mut reader)?;
        let (genesis_header, validator_signature) = match tag {
            1 => (Header::read_le([tag].as_slice().chain(&mut reader))?, None),
            // A syncing client can authenticate an active peer before its local tip reaches
            // `IDENTITY_CONSENSUS_VERSION`.
            // Only the BFT gateway grants committee privileges.
            2 if N::identities_active(u32::MAX) => {
                let proof = AccountSignature::read_le(&mut reader)?;
                if !matches!(proof, AccountSignature::New(_)) {
                    return Err(error("Expected a validator identity"));
                }
                (Header::read_le(&mut reader)?, Some(proof))
            }
            _ => return Err(error("Invalid challenge response version")),
        };
        Ok(Self {
            genesis_header,
            validator_signature,
            restrictions_id: Field::read_le(&mut reader)?,
            signature: Data::read_le(&mut reader)?,
            nonce: u64::read_le(reader)?,
        })
    }
}

#[cfg(any(test, feature = "test-helpers"))]
pub mod prop_tests {
    #![cfg_attr(not(test), allow(unused_imports))]
    use crate::{ChallengeResponse, samples::sample_genesis_block};
    use snarkvm::{
        console::prelude::{FromBytes, ToBytes},
        ledger::narwhal::Data,
        prelude::{Field, PrivateKey, Signature, block::Header},
        utilities::rand::{TestRng, Uniform},
    };

    use bytes::{Buf, BufMut, BytesMut};
    use proptest::prelude::{BoxedStrategy, ProptestConfig, Strategy, any};
    use test_strategy::proptest;

    type CurrentNetwork = snarkvm::prelude::MainnetV0;

    #[cfg(test)]
    #[test]
    fn short_identity_p2p_proof_binds_transport_and_nonces() -> snarkvm::prelude::Result<()> {
        use snarkvm::{
            console::account::{MlDsa65SigningKey, ReceiveHash, ValidatorSigningKey},
            prelude::{Address, Network},
        };
        type N = CurrentNetwork;
        let rng = &mut TestRng::fixed(4055);
        let key = PrivateKey::<N>::new(rng)?;
        let transport = Address::try_from(&key)?;
        let voter =
            ValidatorSigningKey::MlDsa65(Box::new(MlDsa65SigningKey::from_seed(&[53; 32])), ReceiveHash::ZERO_TAG);
        let header = *sample_genesis_block(rng).header();
        let response = ChallengeResponse::signed(&key, Some(&voter), header, Field::from_u64(3), 11, 12, rng)?;
        let bytes = response.to_bytes_le()?;
        assert_eq!(bytes[0], 2);
        assert!(bytes.len() + 2 <= crate::MAX_SMALL_MESSAGE_SIZE);
        if !N::identities_active(u32::MAX) {
            assert!(ChallengeResponse::<N>::from_bytes_le(&bytes).is_err());
            return Ok(());
        }
        let mut decoded = ChallengeResponse::<N>::from_bytes_le(&bytes)?;
        let signature = decoded.signature.clone().deserialize_blocking()?;
        assert!(decoded.verify(transport, 11, &signature));
        assert!(!decoded.verify(transport, 12, &signature));
        assert!(!decoded.verify(Address::try_from(PrivateKey::<N>::new(rng)?)?, 11, &signature));
        decoded.validator_signature = None;
        assert!(!decoded.verify(transport, 11, &signature));
        let legacy = ChallengeResponse::signed(&key, None, header, Field::from_u64(3), 11, 12, rng)?;
        assert_eq!(legacy.to_bytes_le()?[0], 1);
        assert!(legacy.verify(transport, 11, &legacy.signature.clone().deserialize_blocking()?));
        Ok(())
    }

    pub fn any_restrictions_id() -> Field<CurrentNetwork> {
        Uniform::rand(&mut TestRng::default())
    }

    pub fn any_signature() -> BoxedStrategy<Signature<CurrentNetwork>> {
        (0..64)
            .prop_map(|message_size| {
                let rng = &mut TestRng::default();
                let message: Vec<_> = (0..message_size).map(|_| Uniform::rand(rng)).collect();
                let private_key = PrivateKey::new(rng).unwrap();
                Signature::sign(&private_key, &message, rng).unwrap()
            })
            .boxed()
    }

    pub fn any_genesis_header() -> BoxedStrategy<Header<CurrentNetwork>> {
        any::<u64>().prop_map(|seed| *sample_genesis_block(&mut TestRng::fixed(seed)).header()).boxed()
    }

    pub fn any_challenge_response() -> BoxedStrategy<ChallengeResponse<CurrentNetwork>> {
        (any_genesis_header(), any_signature(), any::<u64>())
            .prop_map(|(genesis_header, sig, nonce)| ChallengeResponse {
                genesis_header,
                restrictions_id: any_restrictions_id(),
                signature: Data::Object(sig),
                validator_signature: None,
                nonce,
            })
            .boxed()
    }

    #[proptest(ProptestConfig { cases: 10, ..ProptestConfig::default() })]
    fn challenge_response_roundtrip(#[strategy(any_challenge_response())] original: ChallengeResponse<CurrentNetwork>) {
        let mut buf = BytesMut::default().writer();
        ChallengeResponse::write_le(&original, &mut buf).unwrap();

        let deserialized: ChallengeResponse<CurrentNetwork> =
            ChallengeResponse::read_le(buf.into_inner().reader()).unwrap();

        assert_eq!(original.genesis_header, deserialized.genesis_header);
        assert_eq!(
            original.signature.deserialize_blocking().unwrap(),
            deserialized.signature.deserialize_blocking().unwrap()
        );
    }
}
