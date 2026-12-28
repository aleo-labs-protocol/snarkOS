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

use crate::helpers::{Proposal, SignedProposals};
use snarkos_utilities::NodeDataDir;

#[cfg(test)]
use snarkvm::prelude::Address;
use snarkvm::{
    console::{account::Identity, network::Network, program::SUBDAG_CERTIFICATES_DEPTH},
    ledger::narwhal::BatchCertificate,
    prelude::{FromBytes, IoResult, Read, Result, ToBytes, Write, anyhow, bail, error},
};

use indexmap::IndexSet;
use std::{fs, path::Path};

/// A helper type for the cache of proposal and signed proposals.
#[derive(Debug, PartialEq, Eq)]
pub struct ProposalCache<N: Network> {
    /// The latest round this node was on prior to the reboot.
    latest_round: u64,
    /// The latest proposal this node has created.
    proposal: Option<Proposal<N>>,
    /// The signed proposals this node has received.
    signed_proposals: SignedProposals<N>,
    /// The pending certificates in storage that have not been included in the ledger.
    pending_certificates: IndexSet<BatchCertificate<N>>,
}

impl<N: Network> ProposalCache<N> {
    /// Initializes a new instance of the proposal cache.
    pub fn new(
        latest_round: u64,
        proposal: Option<Proposal<N>>,
        signed_proposals: SignedProposals<N>,
        pending_certificates: IndexSet<BatchCertificate<N>>,
    ) -> Self {
        Self { latest_round, proposal, signed_proposals, pending_certificates }
    }

    /// Ensure that the proposal and every signed proposal is associated with the `expected_signer`.
    pub fn is_valid(&self, expected_signer: Identity<N>) -> bool {
        self.proposal
            .as_ref()
            .map(|proposal| {
                proposal.batch_header().author() == expected_signer && self.latest_round == proposal.round()
            })
            .unwrap_or(true)
            && self.signed_proposals.is_valid(expected_signer)
    }

    /// Returns `true` if a proposal cache exists for the given network and `dev`.
    pub fn exists(node_data_dir: &NodeDataDir) -> bool {
        node_data_dir.current_proposal_cache_path().exists()
    }

    /// Load the proposal cache from the file system and ensure that the proposal cache is valid.
    pub fn load(expected_signer: Identity<N>, node_data_dir: &NodeDataDir) -> Result<Self> {
        // Construct the proposal cache file system path.
        let path = node_data_dir.current_proposal_cache_path();

        let bytes = fs::read(&path)
            .map_err(|error| anyhow!("Couldn't read the proposal stored at {} - {error}", path.display()))?;
        let mut bytes = bytes.as_slice();
        let proposal_cache = Self::read_le(&mut bytes)
            .map_err(|error| anyhow!("Couldn't deserialize the proposal stored at {} - {error}", path.display()))?;
        if !bytes.is_empty() {
            bail!("Unexpected bytes after the proposal stored at {}", path.display());
        }

        // Ensure the proposal cache is valid.
        if !proposal_cache.is_valid(expected_signer) {
            bail!("The proposal cache at {} is invalid for the given address {expected_signer}", path.display());
        }

        info!("Loaded the proposal cache from {} at round {}", path.display(), proposal_cache.latest_round);

        Ok(proposal_cache)
    }

    /// Store the proposal cache to the file system.
    pub fn store(&self, node_data_dir: &NodeDataDir) -> Result<()> {
        let path = node_data_dir.current_proposal_cache_path();
        debug!("Storing the proposal cache to {}...", path.display());

        // Serialize the proposal cache.
        let bytes = self.to_bytes_le()?;
        // Store the proposal cache to a temporary file, sync it, and rename it over the cache path,
        // so that a crash mid-write never leaves a torn cache file.
        let tmp_path = path.with_extension("tmp");
        let write_tmp = || -> std::io::Result<()> {
            // Create the node data directory, if it does not exist yet.
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut file = fs::File::create(&tmp_path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(&tmp_path, &path)?;
            // Sync the parent directory, so that the rename itself survives a crash.
            sync_parent_dir(&path)
        };
        write_tmp().map_err(|err| anyhow!("Couldn't write the proposal cache to {} - {err}", path.display()))?;

        Ok(())
    }

    /// Returns the latest round, proposal, signed proposals, and pending certificates.
    pub fn into(self) -> (u64, Option<Proposal<N>>, SignedProposals<N>, IndexSet<BatchCertificate<N>>) {
        (self.latest_round, self.proposal, self.signed_proposals, self.pending_certificates)
    }
}

/// Syncs the directory containing `path`, making a rename into it durable.
fn sync_parent_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    tests::DIR_SYNCS.with(|count| count.set(count.get() + 1));
    // Directories cannot be opened for syncing on Windows, where the rename is already durable.
    #[cfg(unix)]
    {
        let parent = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

impl<N: Network> ToBytes for ProposalCache<N> {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        // Serialize the `latest_round`.
        self.latest_round.write_le(&mut writer)?;
        // Serialize the `proposal`.
        self.proposal.is_some().write_le(&mut writer)?;
        if let Some(proposal) = &self.proposal {
            proposal.write_le(&mut writer)?;
        }
        // Serialize the `signed_proposals`.
        self.signed_proposals.write_le(&mut writer)?;
        // Write the number of pending certificates.
        u32::try_from(self.pending_certificates.len()).map_err(error)?.write_le(&mut writer)?;
        // Serialize the pending certificates.
        for certificate in &self.pending_certificates {
            certificate.write_le(&mut writer)?;
        }

        Ok(())
    }
}

impl<N: Network> FromBytes for ProposalCache<N> {
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        // Deserialize `latest_round`.
        let latest_round = u64::read_le(&mut reader)?;
        // Deserialize `proposal`.
        let has_proposal: bool = FromBytes::read_le(&mut reader)?;
        let proposal = match has_proposal {
            true => Some(Proposal::read_le(&mut reader)?),
            false => None,
        };
        // Deserialize `signed_proposals`.
        let signed_proposals = SignedProposals::read_le(&mut reader)?;
        // Read the number of pending certificates.
        let num_certificates = u32::read_le(&mut reader)?;
        // Ensure the number of certificates is within bounds.
        if num_certificates > 2u32.saturating_pow(SUBDAG_CERTIFICATES_DEPTH as u32) {
            return Err(error(format!(
                "Number of certificates ({num_certificates}) exceeds the maximum ({})",
                2u32.saturating_pow(SUBDAG_CERTIFICATES_DEPTH as u32)
            )));
        };
        // Deserialize the pending certificates.
        let pending_certificates =
            (0..num_certificates).map(|_| BatchCertificate::read_le(&mut reader)).collect::<IoResult<IndexSet<_>>>()?;

        Ok(Self::new(latest_round, proposal, signed_proposals, pending_certificates))
    }
}

impl<N: Network> Default for ProposalCache<N> {
    /// Initializes a new instance of the proposal cache.
    fn default() -> Self {
        Self::new(0, None, Default::default(), Default::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::{proposal::tests::sample_proposal, signed_proposals::tests::sample_signed_proposals};
    use snarkvm::{
        console::{account::PrivateKey, network::MainnetV0},
        ledger::narwhal::batch_certificate::test_helpers::sample_batch_certificates,
        utilities::TestRng,
    };

    type CurrentNetwork = MainnetV0;

    const ITERATIONS: usize = 10;

    thread_local! {
        /// The number of parent directory syncs on this thread.
        pub(super) static DIR_SYNCS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    pub(crate) fn sample_proposal_cache(
        signer: &PrivateKey<CurrentNetwork>,
        rng: &mut TestRng,
    ) -> ProposalCache<CurrentNetwork> {
        let proposal = sample_proposal(rng);
        let signed_proposals = sample_signed_proposals(signer, rng);
        let round = proposal.round();
        let pending_certificates = sample_batch_certificates(rng);

        ProposalCache::new(round, Some(proposal), signed_proposals, pending_certificates)
    }

    #[cfg(feature = "dev-network")]
    #[test]
    fn test_mixed_cache_round_trip_checks_genesis_and_historical_roster() -> Result<()> {
        use crate::helpers::{CachedEndorsement, now};
        use indexmap::IndexMap;
        use snarkvm::{
            console::account::{MlDsa65SigningKey, P521SigningKey, ValidatorSigningKey},
            ledger::{
                committee::{Committee, MIN_VALIDATOR_STAKE},
                narwhal::BatchHeader,
            },
            prelude::{Field, TestnetV0},
        };

        type N = TestnetV0;
        let rng = &mut TestRng::default();
        let mut scalar = [0; 66];
        scalar[65] = 1;
        let p521 = ValidatorSigningKey::P521(
            Box::new(P521SigningKey::from_slice(&scalar)?),
            snarkvm::console::account::ReceiveHash::from_digest([53; 64]),
        );
        let ml_dsa = ValidatorSigningKey::MlDsa65(
            Box::new(MlDsa65SigningKey::from_seed(&[3; 32])),
            snarkvm::console::account::ReceiveHash::from_digest([53; 64]),
        );
        let legacy = ValidatorSigningKey::Legacy(PrivateKey::new(rng)?);
        let extra = ValidatorSigningKey::Legacy(PrivateKey::new(rng)?);
        let mut members = IndexMap::new();
        for key in [&p521, &ml_dsa, &legacy, &extra] {
            let identity = key.identity()?;
            members.insert(identity, (MIN_VALIDATOR_STAKE, true, 0));
        }
        let committee = Committee::<N>::new_typed(1, members.clone())?;
        let genesis = <N as Network>::BlockHash::from(Field::<N>::from_u64(9));
        let header = BatchHeader::new_with_signer(
            &p521,
            genesis,
            1,
            now(),
            committee.id(),
            Default::default(),
            Default::default(),
            rng,
        )?;
        let local_signer = p521.identity()?;
        let mut proposal = Proposal::new(committee.clone(), header.clone(), Default::default())?;
        let ml_vote = header.sign_endorsement(&ml_dsa, genesis, rng)?;
        let event = crate::events::Event::BatchSignature(crate::events::BatchSignature {
            batch_id: header.batch_id(),
            signature: ml_vote.clone(),
        });
        assert_eq!(crate::events::Event::from_bytes_le(&event.to_bytes_le()?)?, event);
        use crate::events::{Event, EventCodec};
        use snarkvm::ledger::narwhal::BatchCertificate;
        use tokio_util::codec::{Decoder, Encoder};
        let certificate = BatchCertificate::from_with_signatures(header.clone(), genesis, [ml_vote.clone()])?;
        let mut codec = EventCodec::<N>::default();
        for message in [event, Event::CertificateResponse(certificate.clone().into())] {
            let mut frame = bytes::BytesMut::new();
            codec.encode(message.clone(), &mut frame)?;
            assert!(frame.ends_with(&ml_vote.to_bytes_le()?));
            assert_eq!(codec.decode(&mut frame)?.unwrap().to_bytes_le()?, message.to_bytes_le()?);
            assert!(frame.is_empty());
        }
        let mut proposal_event = Event::BatchPropose(header.clone().into());
        proposal_event.serialize_payload()?;
        let Event::BatchPropose(msg) = proposal_event else { unreachable!() };
        assert_eq!(msg.batch_header.deserialize_blocking()?.to_bytes_le()?, header.to_bytes_le()?);
        let mut certification = Event::BatchCertified(certificate.clone().into());
        certification.serialize_payload()?;
        let Event::BatchCertified(msg) = certification else { unreachable!() };
        assert_eq!(msg.certificate.deserialize_blocking()?.to_bytes_le()?, certificate.to_bytes_le()?);
        for (identity, vote) in
            [(ml_dsa.identity()?, ml_vote), (legacy.identity()?, header.sign_endorsement(&legacy, genesis, rng)?)]
        {
            assert!(proposal.add_signature(identity, vote, &committee, genesis)?);
        }
        let peer_header = BatchHeader::new_with_signer(
            &ml_dsa,
            genesis,
            1,
            now(),
            committee.id(),
            Default::default(),
            Default::default(),
            rng,
        )?;
        let vote =
            CachedEndorsement::new(peer_header.clone(), peer_header.sign_endorsement(&p521, genesis, rng)?, true);
        let votes = SignedProposals(
            [(peer_header.author(), (peer_header.round(), peer_header.batch_id(), vote))].into_iter().collect(),
        );
        let dir = tempfile::tempdir()?;
        let data_dir = NodeDataDir::new(dir.path().to_path_buf());
        ProposalCache::new(1, Some(proposal.clone()), votes, Default::default()).store(&data_dir)?;
        let (_, restored, restored_votes, _) = ProposalCache::<N>::load(local_signer, &data_dir)?.into();
        let restored = restored.unwrap();
        assert_eq!(restored, proposal);
        restored.validate(Some(&committee), genesis)?;
        assert_eq!(restored.to_certificate(&committee, genesis)?.0.validator_signatures().len(), 2);
        assert!(restored.validate(Some(&committee), Default::default()).is_err());

        let (_, _, vote) = restored_votes.get(&peer_header.author()).unwrap();
        vote.validate(&local_signer, Some(&committee), &peer_header, genesis)?;
        assert!(vote.validate(&local_signer, Some(&committee), &peer_header, Default::default()).is_err());
        assert!(vote.validate(&local_signer, Some(&committee), &header, genesis).is_err());
        let different_roster = Committee::new_typed(2, members)?;
        assert!(restored.validate(Some(&different_roster), genesis).is_err());
        assert!(vote.validate(&local_signer, Some(&different_roster), &peer_header, genesis).is_err());
        Ok(())
    }

    #[test]
    fn test_bytes() {
        let rng = &mut TestRng::default();
        let singer_private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();

        for _ in 0..ITERATIONS {
            let expected = sample_proposal_cache(&singer_private_key, rng);
            // Check the byte representation.
            let expected_bytes = expected.to_bytes_le().unwrap();
            assert_eq!(expected, ProposalCache::read_le(&expected_bytes[..]).unwrap());
        }
    }

    #[test]
    fn test_store_is_complete_and_loads() {
        let rng = &mut TestRng::default();
        let signer = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let dir = std::env::temp_dir().join(format!("snarkos-proposal-cache-store-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let node_data_dir = NodeDataDir::new(dir.clone());
        let path = node_data_dir.current_proposal_cache_path();

        // After a store, the cache path holds the complete serialized cache and no temporary file remains.
        let expected = sample_proposal_cache(&signer, rng);
        expected.store(&node_data_dir).unwrap();
        assert_eq!(fs::read(&path).unwrap(), expected.to_bytes_le().unwrap());
        assert!(!path.with_extension("tmp").exists());

        // A load after a store returns the same latest round, proposal, and signed proposals.
        let expected = ProposalCache::new(7, None, sample_signed_proposals(&signer, rng), Default::default());
        expected.store(&node_data_dir).unwrap();
        let address = Address::try_from(&signer).unwrap();
        assert_eq!(ProposalCache::load(address.into(), &node_data_dir).unwrap(), expected);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_store_syncs_parent_dir_after_replace() {
        let rng = &mut TestRng::default();
        let signer = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let dir = std::env::temp_dir().join(format!("snarkos-proposal-cache-dir-sync-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let node_data_dir = NodeDataDir::new(dir.clone());

        // Replace an existing cache file, and check that the parent directory is synced once per store.
        let cache = sample_proposal_cache(&signer, rng);
        cache.store(&node_data_dir).unwrap();
        let before = DIR_SYNCS.with(|count| count.get());
        cache.store(&node_data_dir).unwrap();
        assert_eq!(DIR_SYNCS.with(|count| count.get()), before + 1);

        fs::remove_dir_all(&dir).unwrap();
    }
}
