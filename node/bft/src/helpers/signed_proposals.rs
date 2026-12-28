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

use snarkos_node_sync::locators::NUM_RECENT_BLOCKS;
use snarkvm::{
    console::{
        account::{AccountSignature, Address, Identity, Signature},
        network::Network,
        types::Field,
    },
    ledger::{committee::Committee, narwhal::BatchHeader},
    prelude::{FromBytes, IoResult, Read, Result, ToBytes, Write, ensure, error},
};

use std::{collections::HashMap, ops::Deref};

/// A vote and its signed batch header for a mixed committee.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CachedEndorsement<N: Network> {
    Legacy(Signature<N>),
    WithHeader(Box<(BatchHeader<N>, AccountSignature<N>)>),
}

impl<N: Network> CachedEndorsement<N> {
    pub(crate) fn new(header: BatchHeader<N>, signature: AccountSignature<N>, mixed_roster: bool) -> Self {
        match signature {
            AccountSignature::Old(signature) if !mixed_roster && header.genesis_hash().is_none() => {
                Self::Legacy(signature)
            }
            signature => Self::WithHeader(Box::new((header, signature))),
        }
    }

    pub(crate) fn signature(&self) -> AccountSignature<N> {
        match self {
            Self::Legacy(signature) => AccountSignature::Old(*signature),
            Self::WithHeader(batch) => batch.1.clone(),
        }
    }

    pub(crate) fn header(&self) -> Option<&BatchHeader<N>> {
        match self {
            Self::Legacy(_) => None,
            Self::WithHeader(batch) => Some(&batch.0),
        }
    }

    /// Validates the header, the endorsement and its signer against the batch's historical committee.
    ///
    /// Without a `committee`, this skips the committee checks only.
    pub(crate) fn validate(
        &self,
        expected_signer: &Identity<N>,
        committee: Option<&Committee<N>>,
        header: &BatchHeader<N>,
        genesis: N::BlockHash,
    ) -> Result<()> {
        header.verify_author(genesis)?;
        if let Some(cached_header) = self.header() {
            ensure!(
                cached_header.unsigned_batch_bytes()? == header.unsigned_batch_bytes()?,
                "Cached vote is for different batch contents"
            );
        }
        if let Some(committee) = committee {
            ensure!(
                header.round() >= committee.starting_round() && header.committee_id() == committee.id(),
                "Cached vote does not match the historical committee"
            );
            ensure!(
                committee.is_committee_member(header.author_identity()),
                "Cached vote is for an author outside the historical committee"
            );
        }
        let signer = header.verify_endorsement(&self.signature(), genesis)?;
        ensure!(
            &signer == expected_signer && committee.is_none_or(|committee| committee.is_committee_member(signer)),
            "Cached vote signer is not the local historical committee member"
        );
        Ok(())
    }
}

type Endorsements<N> = HashMap<Identity<N>, (u64, Field<N>, CachedEndorsement<N>)>;

/// The recently signed proposals, indexed by author.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedProposals<N: Network>(pub Endorsements<N>);

impl<N: Network> SignedProposals<N> {
    /// Ensures the cached votes are associated with the local validator address.
    pub fn is_valid(&self, expected_signer: Identity<N>) -> bool {
        self.0.iter().all(|(author, (round, batch_id, vote))| {
            vote.header().is_none_or(|header| {
                (header.author(), header.round(), header.batch_id()) == (*author, *round, *batch_id)
            }) && vote.signature().identity().is_ok_and(|signer| signer == expected_signer)
        })
    }
}

// The high bit flags a cache with explicit endorsement variants.
const TYPED_ENDORSEMENTS: u32 = 1 << 31;

impl<N: Network> ToBytes for SignedProposals<N> {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        let typed = self.0.values().any(|(_, _, vote)| vote.header().is_some());
        let count = u32::try_from(self.0.len()).map_err(error)?;
        (count | if typed { TYPED_ENDORSEMENTS } else { 0 }).write_le(&mut writer)?;
        for (address, (round, batch_id, vote)) in &self.0 {
            if typed {
                address.write_le(&mut writer)?;
            } else {
                address.legacy().map_err(error)?.write_le(&mut writer)?;
            }
            round.write_le(&mut writer)?;
            batch_id.write_le(&mut writer)?;
            if typed {
                vote.header().is_some().write_le(&mut writer)?;
            }
            match vote {
                CachedEndorsement::Legacy(signature) => signature.write_le(&mut writer)?,
                CachedEndorsement::WithHeader(batch) => {
                    let (header, signature) = batch.as_ref();
                    header.write_le(&mut writer)?;
                    signature.write_le(&mut writer)?;
                }
            }
        }

        Ok(())
    }
}

impl<N: Network> FromBytes for SignedProposals<N> {
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        // Read the number of signed proposals.
        let count = u32::read_le(&mut reader)?;
        let typed = count & TYPED_ENDORSEMENTS != 0;
        let num_signed_proposals = count & !TYPED_ENDORSEMENTS;

        let max_certificates = N::LATEST_MAX_CERTIFICATES();
        // Ensure the number of signed proposals is within bounds
        if num_signed_proposals as usize > max_certificates as usize * NUM_RECENT_BLOCKS {
            return Err(error(format!(
                "Number of signed proposals ({num_signed_proposals}) is greater than the maximum ({max_certificates} * {NUM_RECENT_BLOCKS})",
            )));
        }
        // Deserialize the signed proposals.
        let mut signed_proposals = HashMap::with_capacity(num_signed_proposals as usize);
        for _ in 0..num_signed_proposals {
            // Read the address.
            let address =
                if typed { Identity::read_le(&mut reader)? } else { Identity::Old(Address::read_le(&mut reader)?) };
            // Read the round.
            let round = FromBytes::read_le(&mut reader)?;
            // Read the batch id.
            let batch_id = FromBytes::read_le(&mut reader)?;
            let vote = if typed && bool::read_le(&mut reader)? {
                let header = BatchHeader::read_le(&mut reader)?;
                let signature = AccountSignature::read_le(&mut reader)?;
                CachedEndorsement::WithHeader(Box::new((header, signature)))
            } else {
                CachedEndorsement::Legacy(FromBytes::read_le(&mut reader)?)
            };
            if signed_proposals.insert(address, (round, batch_id, vote)).is_some() {
                return Err(error("Duplicate cached proposal author"));
            }
        }

        if typed != signed_proposals.values().any(|(_, _, vote)| vote.header().is_some()) {
            return Err(error("Noncanonical cached endorsement table"));
        }
        Ok(Self(signed_proposals))
    }
}

impl<N: Network> Deref for SignedProposals<N> {
    type Target = Endorsements<N>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<N: Network> Default for SignedProposals<N> {
    /// Initializes a new instance of the signed proposals.
    fn default() -> Self {
        Self(Default::default())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rand::RngExt;
    use snarkvm::{
        console::{account::PrivateKey, network::MainnetV0},
        utilities::{TestRng, Uniform},
    };

    type CurrentNetwork = MainnetV0;

    const ITERATIONS: usize = 10;

    pub(crate) fn sample_signed_proposals(
        signer: &PrivateKey<CurrentNetwork>,
        rng: &mut TestRng,
    ) -> SignedProposals<CurrentNetwork> {
        let mut signed_proposals: HashMap<_, _> = Default::default();
        for _ in 0..CurrentNetwork::LATEST_MAX_CERTIFICATES() {
            let private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
            let address = Address::try_from(&private_key).unwrap();

            // Add the signed proposal to the map.
            let round = rng.random();
            let batch_id = Field::rand(rng);
            let signature = signer.sign(&[batch_id], rng).unwrap();
            signed_proposals.insert(address.into(), (round, batch_id, CachedEndorsement::Legacy(signature)));
        }

        SignedProposals(signed_proposals)
    }

    #[test]
    fn test_bytes() {
        let rng = &mut TestRng::default();
        let singer_private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();

        for _ in 0..ITERATIONS {
            let expected = sample_signed_proposals(&singer_private_key, rng);
            // Check the byte representation.
            let expected_bytes = expected.to_bytes_le().unwrap();
            assert_eq!(expected, SignedProposals::read_le(&expected_bytes[..]).unwrap());
        }
    }

    #[test]
    fn short_identity_cached_vote_roundtrip() -> Result<()> {
        use snarkvm::console::account::{MlDsa65SigningKey, ReceiveHash, ValidatorSigningKey};
        let rng = &mut TestRng::fixed(4055);
        let key = |seed| {
            ValidatorSigningKey::<CurrentNetwork>::MlDsa65(
                Box::new(MlDsa65SigningKey::from_seed(&[seed; 32])),
                ReceiveHash::from_digest([seed; 64]),
            )
        };
        let author = key(51);
        let voter = key(52);
        let genesis = Field::<CurrentNetwork>::rand(rng).into();
        let header = BatchHeader::new_with_signer(
            &author,
            genesis,
            1,
            1,
            Field::rand(rng),
            Default::default(),
            Default::default(),
            rng,
        )?;
        let signature = header.sign_endorsement(&voter, genesis, rng)?;
        let entry = (header.round(), header.batch_id(), CachedEndorsement::new(header, signature, true));
        let expected = SignedProposals(HashMap::from([(author.identity()?, entry)]));
        let bytes = expected.to_bytes_le()?;
        let actual = SignedProposals::from_bytes_le(&bytes)?;
        assert_eq!(actual, expected);
        assert!(actual.is_valid(voter.identity()?));
        assert!(!actual.is_valid(author.identity()?));
        assert!(SignedProposals::<CurrentNetwork>::from_bytes_le(&bytes[..bytes.len() - 1]).is_err());
        Ok(())
    }

    #[test]
    fn test_is_valid() {
        let rng = &mut TestRng::default();

        for _ in 0..ITERATIONS {
            let singer_private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
            let singer_address = Address::try_from(&singer_private_key).unwrap();
            let signed_proposals = sample_signed_proposals(&singer_private_key, rng);
            // Ensure that the signed proposals are valid.
            assert!(signed_proposals.is_valid(singer_address.into()));
        }
    }
}
