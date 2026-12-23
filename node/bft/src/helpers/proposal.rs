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

#[cfg(test)]
use snarkvm::prelude::Address;
use snarkvm::{
    console::{
        account::{ValidatorIdentity, ValidatorSignature},
        network::Network,
        types::Field,
    },
    ledger::{
        committee::Committee,
        narwhal::{BatchCertificate, BatchHeader, Transmission, TransmissionID},
    },
    prelude::{FromBytes, IoResult, Itertools, Read, Result, ToBytes, Write, ensure, error},
};

use indexmap::{IndexMap, IndexSet};
use std::collections::HashSet;

/// A pending proposal by a validator.
///
/// When a validator creates and broadcasts a proposal, it collects endorsing signatures from other validators.
/// When the validator has enough endorsements, it turns the proposal into a certificate.
/// This struct holds the information about the pending proposal, in the proposing validator's state,
/// between the creation of the proposal and its turning into a certificate.
///
/// Invariant: `batch_header.transmission_ids()` contains the same elements as `transmissions.keys()`.
/// [`Proposal::new`] and [`Proposal::read_le`] establish the invariant, by checking the condition;
/// none of the other functions modifies the batch header or the transmissions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal<N: Network> {
    /// The proposed batch header.
    batch_header: BatchHeader<N>,
    /// The proposed transmissions.
    transmissions: IndexMap<TransmissionID<N>, Transmission<N>>,
    /// The set of endorsing signatures accumulated so far from other validators
    /// (excludes the signature of the proposal author, which is in the `batch_header` component).
    signatures: IndexSet<ValidatorSignature<N>>,
    /// The addresses of the author and of the `signatures`.
    /// Only [`Proposal::from_parts`] and [`Proposal::add_signature`] write `signatures` and `signers`.
    signers: HashSet<ValidatorIdentity<N>>,
}

impl<N: Network> Proposal<N> {
    fn from_parts(
        batch_header: BatchHeader<N>,
        transmissions: IndexMap<TransmissionID<N>, Transmission<N>>,
        signatures: IndexSet<ValidatorSignature<N>>,
    ) -> Result<Self> {
        let mut signers = HashSet::with_capacity(signatures.len() + 1);
        signers.insert(batch_header.author());
        for signature in &signatures {
            let signer = signature.identity()?;
            ensure!(signers.insert(signer), "Duplicate proposal signer {signer}");
        }
        Ok(Self { batch_header, transmissions, signatures, signers })
    }

    /// Initializes a new instance of the proposal.
    ///
    /// The `committee` input is the active (i.e. lookback) committee for the batch round.
    /// A crucial protocol safety check made in this constructor is that the proposal author (the current validator),
    /// is a member of that committee, because only members of the committee can propose batches.
    pub fn new(
        committee: Committee<N>,
        batch_header: BatchHeader<N>,
        transmissions: IndexMap<TransmissionID<N>, Transmission<N>>,
    ) -> Result<Self> {
        // Ensure the committee is for the batch round.
        ensure!(batch_header.round() >= committee.starting_round(), "Batch round must be >= the committee round");
        // Ensure the batch author is a member of the committee.
        ensure!(
            committee.contains_validator_identity(&batch_header.author_identity())?,
            "The batch author is not a committee member"
        );
        // Ensure the transmission IDs match in the batch header and transmissions.
        ensure!(
            batch_header.transmission_ids().len() == transmissions.len(),
            "The transmission IDs do not match in the batch header and transmissions"
        );
        for (a, b) in batch_header.transmission_ids().iter().zip_eq(transmissions.keys()) {
            ensure!(a == b, "The transmission IDs do not match in the batch header and transmissions");
        }
        // Return the proposal.
        Self::from_parts(batch_header, transmissions, Default::default())
    }

    /// Returns the proposed batch header.
    pub const fn batch_header(&self) -> &BatchHeader<N> {
        &self.batch_header
    }

    /// Returns the proposed batch ID.
    pub const fn batch_id(&self) -> Field<N> {
        self.batch_header.batch_id()
    }

    /// Returns the round of the batch header.
    pub const fn round(&self) -> u64 {
        self.batch_header.round()
    }

    /// Returns the timestamp of the batch header.
    pub const fn timestamp(&self) -> i64 {
        self.batch_header.timestamp()
    }

    /// Returns the transmissions.
    pub const fn transmissions(&self) -> &IndexMap<TransmissionID<N>, Transmission<N>> {
        &self.transmissions
    }

    /// Returns the transmissions.
    pub fn into_transmissions(self) -> IndexMap<TransmissionID<N>, Transmission<N>> {
        self.transmissions
    }

    /// Returns all the signers, including author and endorsers.
    pub const fn signers(&self) -> &HashSet<ValidatorIdentity<N>> {
        &self.signers
    }

    /// Returns the non-signers, i.e. the committee members that have not signed the proposal.
    pub fn nonsigners(&self, committee: &Committee<N>) -> HashSet<ValidatorIdentity<N>> {
        committee.members().keys().filter(|address| !self.signers.contains(*address)).copied().collect()
    }

    /// Returns `true` if the signers of the batch (author and endorsers)
    /// have reached the quorum threshold for the committee.
    pub fn is_quorum_threshold_reached(&self, committee: &Committee<N>) -> bool {
        // Check if the batch has reached the quorum threshold.
        committee.is_quorum_threshold_reached(&self.signers)
    }

    /// Returns `true` if the proposal contains the given transmission ID.
    pub fn contains_transmission(&self, transmission_id: impl Into<TransmissionID<N>>) -> bool {
        self.transmissions.contains_key(&transmission_id.into())
    }

    /// Returns the `transmission` for the given `transmission ID`.
    pub fn get_transmission(&self, transmission_id: impl Into<TransmissionID<N>>) -> Option<&Transmission<N>> {
        self.transmissions.get(&transmission_id.into())
    }

    /// Adds an endorsing signature to the proposal, if the signature is valid
    /// and the signer is a committee member that has not already signed the proposal
    /// (this implicitly checks that the signature is not from the author).
    ///
    /// # Returns
    ///  - `Ok(true)` for a new and valid signature.
    ///  - `Ok(false)` for a valid but already existing signature.
    ///  - `Err(err)` for invalid signatures and other errors.
    pub fn add_signature(
        &mut self,
        signer: ValidatorIdentity<N>,
        signature: ValidatorSignature<N>,
        committee: &Committee<N>,
        genesis: N::BlockHash,
    ) -> Result<bool> {
        if committee.has_transparent_members() {
            ensure!(self.batch_header.committee_id() == committee.id(), "Proposal has a different committee ID");
        }
        let identity = signature.identity()?;
        ensure!(
            committee.contains_validator_identity(&identity)?,
            "Signature from a non-committee member - '{signer}'"
        );
        ensure!(identity == signer, "Signature verification failed");
        if self.signers.contains(&signer) {
            return Ok(false);
        }
        self.batch_header.verify_endorsement(&signature, genesis)?;
        self.signatures.insert(signature);
        self.signers.insert(signer);
        Ok(true)
    }

    pub(crate) fn needs_genesis(&self) -> bool {
        self.batch_header.genesis_hash().is_some()
            || self.signatures.iter().any(|signature| signature.as_legacy().is_none())
    }

    /// Validates the author and all cached endorsements against the batch's historical committee.
    pub(crate) fn validate(&self, committee: &Committee<N>, genesis: N::BlockHash) -> Result<()> {
        ensure!(
            self.round() >= committee.starting_round() && self.batch_header.committee_id() == committee.id(),
            "Cached proposal does not match the historical committee"
        );
        ensure!(
            committee.contains_validator_identity(&self.batch_header.author_identity())?,
            "Cached proposal author is not in the historical committee"
        );
        self.batch_header.verify_author(genesis)?;
        for signature in &self.signatures {
            let identity = self.batch_header.verify_endorsement(signature, genesis)?;
            ensure!(
                committee.contains_validator_identity(&identity)?,
                "Cached endorsement is not from a historical committee member"
            );
        }
        Ok(())
    }

    /// Returns the batch certificate and transmissions.
    pub fn to_certificate(
        &self,
        committee: &Committee<N>,
        genesis: N::BlockHash,
    ) -> Result<(BatchCertificate<N>, IndexMap<TransmissionID<N>, Transmission<N>>)> {
        // Ensure the quorum threshold has been reached.
        ensure!(self.is_quorum_threshold_reached(committee), "The quorum threshold has not been reached");
        // Create the batch certificate.
        let certificate = BatchCertificate::from_with_signatures(
            self.batch_header.clone(),
            genesis,
            self.signatures.iter().cloned(),
        )?;
        // Return the certificate and transmissions.
        Ok((certificate, self.transmissions.clone()))
    }
}

// The high bit distinguishes a typed signature list from the original Schnorr list.
const TYPED_SIGNATURES: u32 = 1 << 31;

impl<N: Network> ToBytes for Proposal<N> {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        // Write the batch header.
        self.batch_header.write_le(&mut writer)?;
        // Write the number of transmissions.
        u32::try_from(self.transmissions.len()).map_err(error)?.write_le(&mut writer)?;
        // Write the transmissions.
        for (transmission_id, transmission) in &self.transmissions {
            transmission_id.write_le(&mut writer)?;
            transmission.write_le(&mut writer)?;
        }
        let typed = self.signatures.iter().any(|signature| signature.as_legacy().is_none());
        let count = u32::try_from(self.signatures.len()).map_err(error)?;
        (count | if typed { TYPED_SIGNATURES } else { 0 }).write_le(&mut writer)?;
        for signature in &self.signatures {
            match signature.as_legacy() {
                Some(signature) if !typed => signature.write_le(&mut writer)?,
                _ => signature.write_le(&mut writer)?,
            }
        }
        Ok(())
    }
}

impl<N: Network> FromBytes for Proposal<N> {
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        // Read the batch header.
        let batch_header: BatchHeader<N> = FromBytes::read_le(&mut reader)?;
        // Read the number of transmissions.
        let num_transmissions = u32::read_le(&mut reader)?;
        // Ensure the number of transmissions is within bounds (this is an early safety check).
        if num_transmissions as usize > BatchHeader::<N>::MAX_TRANSMISSIONS_PER_BATCH {
            return Err(error("Invalid number of transmissions in the proposal"));
        }
        // Read the transmissions.
        let mut transmissions = IndexMap::default();
        for _ in 0..num_transmissions {
            let transmission_id = FromBytes::read_le(&mut reader)?;
            let transmission = FromBytes::read_le(&mut reader)?;
            if transmissions.insert(transmission_id, transmission).is_some() {
                return Err(error("Duplicate transmission in the proposal"));
            }
        }
        // Read the number of signatures.
        let signature_count = u32::read_le(&mut reader)?;
        let typed = signature_count & TYPED_SIGNATURES != 0;
        let num_signatures = signature_count & !TYPED_SIGNATURES;
        // Ensure the number of signatures is within bounds (this is an early safety check).
        if num_signatures as usize > Committee::<N>::max_committee_size() as usize {
            return Err(error("Invalid number of signatures in the proposal"));
        }
        // Read the signatures.
        let mut signatures = IndexSet::default();
        for _ in 0..num_signatures {
            let signature = if typed {
                ValidatorSignature::read_le(&mut reader)?
            } else {
                ValidatorSignature::Legacy(FromBytes::read_le(&mut reader)?)
            };
            if !signatures.insert(signature) {
                return Err(error("Duplicate signature in the proposal"));
            }
        }

        if typed != signatures.iter().any(|signature| signature.as_legacy().is_none()) {
            return Err(error("Noncanonical signature list in the proposal"));
        }

        // Ensure the transmission IDs match in the batch header and transmissions.
        if batch_header.transmission_ids().len() != transmissions.len() {
            return Err(error("The transmission IDs do not match in the batch header and transmissions"));
        }
        for (a, b) in batch_header.transmission_ids().iter().zip_eq(transmissions.keys()) {
            if a != b {
                return Err(error("The transmission IDs do not match in the batch header and transmissions"));
            }
        }

        Self::from_parts(batch_header, transmissions, signatures).map_err(error)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::helpers::{now, storage::tests::sample_transmissions};
    use snarkvm::{
        console::{account::PrivateKey, network::MainnetV0},
        ledger::committee::test_helpers::sample_committee_for_round_and_members,
        utilities::TestRng,
    };

    type CurrentNetwork = MainnetV0;

    const ITERATIONS: usize = 10;

    pub(crate) fn sample_proposal(rng: &mut TestRng) -> Proposal<CurrentNetwork> {
        let certificate = snarkvm::ledger::narwhal::batch_certificate::test_helpers::sample_batch_certificate(rng);
        let (_, transmissions) = sample_transmissions(&certificate, rng);

        let transmissions =
            certificate.transmission_ids().iter().map(|id| (*id, transmissions.get(id).unwrap().0.clone())).collect();

        let batch_header = certificate.batch_header().clone();
        let signatures = certificate.validator_signatures().cloned().collect();

        Proposal::from_parts(batch_header, transmissions, signatures).unwrap()
    }

    /// Returns a committee of `num_members` validators, their private keys, and an empty proposal by the first one.
    fn sample_empty_proposal(
        num_members: usize,
        rng: &mut TestRng,
    ) -> (Committee<CurrentNetwork>, Vec<PrivateKey<CurrentNetwork>>, Proposal<CurrentNetwork>) {
        let private_keys: Vec<_> = (0..num_members).map(|_| PrivateKey::new(rng).unwrap()).collect();
        let addresses = private_keys.iter().map(|key| Address::try_from(key).unwrap()).collect();
        let committee = sample_committee_for_round_and_members(1, addresses, rng);
        let batch_header =
            BatchHeader::new(&private_keys[0], 1, now(), committee.id(), Default::default(), Default::default(), rng)
                .unwrap();
        let proposal = Proposal::new(committee.clone(), batch_header, Default::default()).unwrap();
        (committee, private_keys, proposal)
    }

    /// Derives the signers from the author's signature and the endorsing signatures.
    fn derive_signers(proposal: &Proposal<CurrentNetwork>) -> HashSet<ValidatorIdentity<CurrentNetwork>> {
        proposal
            .signatures
            .iter()
            .chain(Some(proposal.batch_header.validator_signature()))
            .map(|signature| signature.identity().unwrap())
            .collect()
    }

    /// Checks `signers`, `nonsigners` and `is_quorum_threshold_reached` against the derived signers.
    fn check_signers(proposal: &Proposal<CurrentNetwork>, committee: &Committee<CurrentNetwork>) {
        let expected = derive_signers(proposal);
        assert_eq!(expected.len(), proposal.signatures.len() + 1);
        assert_eq!(*proposal.signers(), expected);

        let expected_nonsigners: HashSet<_> =
            committee.members().keys().copied().filter(|address| !expected.contains(address)).collect();
        assert_eq!(proposal.nonsigners(committee), expected_nonsigners);

        let is_quorum = committee.is_quorum_threshold_reached(&expected);
        assert_eq!(proposal.is_quorum_threshold_reached(committee), is_quorum);
        assert_eq!(proposal.to_certificate(committee, Default::default()).is_ok(), is_quorum);
    }

    #[test]
    fn test_bytes() {
        let rng = &mut TestRng::default();

        for _ in 0..ITERATIONS {
            let expected = sample_proposal(rng);
            // Check the byte representation.
            let expected_bytes = expected.to_bytes_le().unwrap();
            let recovered = Proposal::read_le(&expected_bytes[..]).unwrap();
            assert_eq!(expected, recovered);
            assert_eq!(*recovered.signers(), derive_signers(&expected));
            assert_eq!(*expected.signers(), derive_signers(&expected));
        }
    }

    #[test]
    fn test_bytes_layout() {
        let rng = &mut TestRng::default();

        let (committee, private_keys, mut proposal) = sample_empty_proposal(4, rng);
        for private_key in &private_keys[1..3] {
            let signature = private_key.sign(&[proposal.batch_id()], rng).unwrap();
            assert!(
                proposal
                    .add_signature(
                        Address::try_from(private_key).unwrap().into(),
                        ValidatorSignature::Legacy(signature),
                        &committee,
                        Default::default()
                    )
                    .unwrap()
            );
        }

        // The header, the number of transmissions, the number of signatures, and the signatures in insertion order.
        let mut expected_bytes = proposal.batch_header.to_bytes_le().unwrap();
        expected_bytes.extend(0u32.to_le_bytes());
        expected_bytes.extend(2u32.to_le_bytes());
        for signature in &proposal.signatures {
            expected_bytes.extend(signature.as_legacy().unwrap().to_bytes_le().unwrap());
        }
        assert_eq!(proposal.to_bytes_le().unwrap(), expected_bytes);

        let recovered = Proposal::read_le(&expected_bytes[..]).unwrap();
        assert_eq!(recovered, proposal);
        check_signers(&recovered, &committee);
    }

    #[test]
    fn test_add_signature() {
        let rng = &mut TestRng::default();

        let (committee, private_keys, mut proposal) = sample_empty_proposal(10, rng);
        let author = ValidatorIdentity::Legacy(Address::try_from(&private_keys[0]).unwrap());
        assert_eq!(*proposal.signers(), HashSet::from([author]));
        check_signers(&proposal, &committee);

        // The author is already a signer.
        let signature = private_keys[0].sign(&[proposal.batch_id()], rng).unwrap();
        assert!(
            !proposal
                .add_signature(author, ValidatorSignature::Legacy(signature), &committee, Default::default())
                .unwrap()
        );
        assert!(proposal.signatures.is_empty());
        check_signers(&proposal, &committee);

        for private_key in &private_keys[1..] {
            let signer = ValidatorIdentity::Legacy(Address::try_from(private_key).unwrap());
            let signature = private_key.sign(&[proposal.batch_id()], rng).unwrap();
            assert!(
                proposal
                    .add_signature(signer, ValidatorSignature::Legacy(signature), &committee, Default::default())
                    .unwrap()
            );
            assert!(proposal.signatures.contains(&ValidatorSignature::Legacy(signature)));
            check_signers(&proposal, &committee);

            // A second signature by the same signer is not added, whether it is the same signature or a new one.
            let num_signatures = proposal.signatures.len();
            assert!(
                !proposal
                    .add_signature(signer, ValidatorSignature::Legacy(signature), &committee, Default::default())
                    .unwrap()
            );
            let other_signature = private_key.sign(&[proposal.batch_id()], rng).unwrap();
            assert!(
                !proposal
                    .add_signature(signer, ValidatorSignature::Legacy(other_signature), &committee, Default::default())
                    .unwrap()
            );
            assert_eq!(proposal.signatures.len(), num_signatures);
            check_signers(&proposal, &committee);

            // The proposal survives a round trip through its bytes.
            let recovered = Proposal::read_le(&proposal.to_bytes_le().unwrap()[..]).unwrap();
            assert_eq!(recovered, proposal);
            check_signers(&recovered, &committee);
        }
        assert!(proposal.nonsigners(&committee).is_empty());
        assert!(proposal.is_quorum_threshold_reached(&committee));
    }

    #[test]
    fn test_add_signature_rejects_invalid() {
        let rng = &mut TestRng::default();

        let (committee, private_keys, mut proposal) = sample_empty_proposal(4, rng);
        let batch_id = proposal.batch_id();
        let signer = ValidatorIdentity::Legacy(Address::try_from(&private_keys[1]).unwrap());
        let other = ValidatorIdentity::Legacy(Address::try_from(&private_keys[2]).unwrap());

        // A signature by a non-member.
        let outsider_key = PrivateKey::new(rng).unwrap();
        let outsider = ValidatorIdentity::Legacy(Address::try_from(&outsider_key).unwrap());
        let signature = outsider_key.sign(&[batch_id], rng).unwrap();
        assert!(
            proposal
                .add_signature(outsider, ValidatorSignature::Legacy(signature), &committee, Default::default())
                .is_err()
        );

        // A signature over another message.
        let signature = private_keys[1].sign(&[batch_id + Field::from_u8(1)], rng).unwrap();
        assert!(
            proposal
                .add_signature(signer, ValidatorSignature::Legacy(signature), &committee, Default::default())
                .is_err()
        );

        // A signature by a member other than the claimed signer.
        let signature = private_keys[1].sign(&[batch_id], rng).unwrap();
        assert!(
            proposal
                .add_signature(other, ValidatorSignature::Legacy(signature), &committee, Default::default())
                .is_err()
        );

        // A signature by a non-member, claimed for a member.
        let signature = outsider_key.sign(&[batch_id], rng).unwrap();
        assert!(
            proposal
                .add_signature(signer, ValidatorSignature::Legacy(signature), &committee, Default::default())
                .is_err()
        );

        // None of the rejected signatures changes the proposal.
        assert!(proposal.signatures.is_empty());
        check_signers(&proposal, &committee);
        assert_eq!(proposal.nonsigners(&committee).len(), 3);

        // The rejected signers can still sign.
        for private_key in &private_keys[1..3] {
            let signature = private_key.sign(&[batch_id], rng).unwrap();
            assert!(
                proposal
                    .add_signature(
                        Address::try_from(private_key).unwrap().into(),
                        ValidatorSignature::Legacy(signature),
                        &committee,
                        Default::default()
                    )
                    .unwrap()
            );
            check_signers(&proposal, &committee);
        }
    }
}

#[cfg(test)]
mod prop_tests {
    use crate::helpers::{
        Proposal,
        now,
        storage::prop_tests::{AnyTransmission, AnyTransmissionID, CryptoTestRng},
    };
    use snarkos_node_bft_events::committee_prop_tests::{CommitteeContext, ValidatorSet};
    use snarkvm::ledger::narwhal::BatchHeader;

    use indexmap::IndexMap;
    use proptest::sample::{Selector, size_range};
    use test_strategy::proptest;

    #[proptest]
    fn initialize_proposal(
        context: CommitteeContext,
        #[any(size_range(1..16).lift())] transmissions: Vec<(AnyTransmissionID, AnyTransmission)>,
        selector: Selector,
        mut rng: CryptoTestRng,
    ) {
        let CommitteeContext(committee, ValidatorSet(validators)) = context;

        let signer = selector.select(&validators);
        let mut transmission_map = IndexMap::new();

        for (AnyTransmissionID(id), AnyTransmission(t)) in transmissions.iter() {
            transmission_map.insert(*id, t.clone());
        }

        let header = BatchHeader::new(
            &signer.private_key,
            committee.starting_round(),
            now(),
            committee.id(),
            transmission_map.keys().cloned().collect(),
            Default::default(),
            &mut rng,
        )
        .unwrap();
        let proposal = Proposal::new(committee, header.clone(), transmission_map.clone()).unwrap();
        assert_eq!(proposal.batch_id(), header.batch_id());
    }
}
