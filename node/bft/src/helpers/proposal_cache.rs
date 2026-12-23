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

use snarkvm::{
    console::{
        account::{Address, Signature},
        network::Network,
        program::SUBDAG_CERTIFICATES_DEPTH,
        types::Field,
    },
    ledger::{committee::Committee, narwhal::BatchCertificate},
    prelude::{FromBytes, IoResult, Read, Result, ToBytes, Write, anyhow, bail, error},
};

use indexmap::IndexSet;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::OnceLock,
};

/// Set to `1` to keep the proposal's transmissions in a file of their own, written once per proposal. Storing the
/// cache before each signature then writes only the batch ID, the endorsing signatures and the rest of the cache.
/// A cache written this way can only be read by a node that knows the format, with or without the setting.
pub const ENV_PROPOSAL_CACHE_SPLIT: &str = "PQ_PROPOSAL_CACHE_SPLIT";

/// Whether `ENV_PROPOSAL_CACHE_SPLIT` is set to `1`.
fn split_enabled() -> bool {
    static SPLIT: OnceLock<bool> = OnceLock::new();
    *SPLIT.get_or_init(|| std::env::var(ENV_PROPOSAL_CACHE_SPLIT).is_ok_and(|value| value.trim() == "1"))
}

/// The byte before the proposal in the cache file: no proposal, the proposal in full, or the proposal's batch ID and
/// signatures, with its transmissions in the file `transmissions_path` names. The first two are the `bool` written
/// before the split existed.
const PROPOSAL_NONE: u8 = 0;
const PROPOSAL_INLINE: u8 = 1;
const PROPOSAL_SPLIT: u8 = 2;

/// What follows the cache file's name in the name of a file holding a proposal's transmissions.
const TRANSMISSIONS_INFIX: &str = ".transmissions-";

/// The file holding the transmissions of the proposal with `batch_id`, next to the cache at `cache_path`.
fn transmissions_path<N: Network>(cache_path: &Path, batch_id: Field<N>) -> PathBuf {
    let name = cache_path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    cache_path.with_file_name(format!("{name}{TRANSMISSIONS_INFIX}{batch_id}"))
}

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
    pub fn is_valid(&self, expected_signer: Address<N>) -> bool {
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
    pub fn load(expected_signer: Address<N>, node_data_dir: &NodeDataDir) -> Result<Self> {
        // Construct the proposal cache file system path.
        let path = node_data_dir.current_proposal_cache_path();

        // Deserialize the proposal cache from the file system.
        let proposal_cache = match fs::read(&path) {
            Ok(bytes) => match Self::read_le_with(&bytes[..], Some(&path)) {
                Ok(proposal_cache) => proposal_cache,
                Err(_) => bail!("Couldn't deserialize the proposal stored at {}", path.display()),
            },
            Err(_) => bail!("Couldn't read the proposal stored at {}", path.display()),
        };

        // Ensure the proposal cache is valid.
        if !proposal_cache.is_valid(expected_signer) {
            bail!("The proposal cache at {} is invalid for the given address {expected_signer}", path.display());
        }

        info!("Loaded the proposal cache from {} at round {}", path.display(), proposal_cache.latest_round);

        Ok(proposal_cache)
    }

    /// Store the proposal cache to the file system.
    pub fn store(&self, node_data_dir: &NodeDataDir) -> Result<()> {
        self.store_with(node_data_dir, split_enabled())
    }

    /// Store the proposal cache to the file system, with the proposal's transmissions in a file of their own if `split`.
    ///
    /// The transmissions file is complete and synced before the cache that names it replaces the old cache, and a
    /// transmissions file is removed only after the cache on disk has stopped naming it, so a crash at any point
    /// leaves a cache that loads.
    fn store_with(&self, node_data_dir: &NodeDataDir, split: bool) -> Result<()> {
        let path = node_data_dir.current_proposal_cache_path();
        // The transmissions file the new cache names, if any.
        let mut named = None;
        if let Some(proposal) = self.proposal.as_ref().filter(|_| split) {
            let transmissions_path = transmissions_path::<N>(&path, proposal.batch_id());
            // A transmissions file only ever appears complete, so one that exists needs no rewrite.
            if !transmissions_path.exists() {
                let mut bytes = Vec::new();
                proposal.write_le_without_signatures(&mut bytes)?;
                debug!("Storing the proposal cache ({} bytes) to {}...", bytes.len(), transmissions_path.display());
                #[cfg(feature = "metrics")]
                metrics::increment_counter_by(metrics::bft::PROPOSAL_CACHE_BYTES, bytes.len() as u64);
                let tmp_path = PathBuf::from(format!("{}.tmp", transmissions_path.display()));
                write_atomically(&transmissions_path, &tmp_path, &bytes).map_err(|err| {
                    anyhow!("Couldn't write the proposal's transmissions to {} - {err}", transmissions_path.display())
                })?;
            }
            named = Some(transmissions_path);
        }
        // Serialize the proposal cache.
        let mut bytes = Vec::new();
        self.write_le_with(&mut bytes, named.is_some())?;
        debug!("Storing the proposal cache ({} bytes) to {}...", bytes.len(), path.display());
        #[cfg(feature = "metrics")]
        metrics::increment_counter_by(metrics::bft::PROPOSAL_CACHE_BYTES, bytes.len() as u64);
        // Store the proposal cache to a temporary file, sync it, and rename it over the cache path,
        // so that a crash mid-write never leaves a torn cache file.
        write_atomically(&path, &path.with_extension("tmp"), &bytes)
            .map_err(|err| anyhow!("Couldn't write the proposal cache to {} - {err}", path.display()))?;
        // Remove the transmissions files the cache no longer names.
        if split {
            remove_other_transmissions(&path, named.as_deref());
        }

        Ok(())
    }

    /// Returns the latest round, proposal, signed proposals, and pending certificates.
    pub fn into(self) -> (u64, Option<Proposal<N>>, SignedProposals<N>, IndexSet<BatchCertificate<N>>) {
        (self.latest_round, self.proposal, self.signed_proposals, self.pending_certificates)
    }
}

/// Writes `bytes` to `tmp_path`, syncs it, renames it over `path` and syncs the directory.
fn write_atomically(path: &Path, tmp_path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    // Create the node data directory, if it does not exist yet.
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = fs::File::create(tmp_path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(tmp_path, path)?;
    // Sync the parent directory, so that the rename itself survives a crash.
    sync_parent_dir(path)
}

/// Removes every transmissions file of the cache at `cache_path`, and their temporary files, except `keep`.
fn remove_other_transmissions(cache_path: &Path, keep: Option<&Path>) {
    let (Some(parent), Some(name)) = (cache_path.parent(), cache_path.file_name()) else { return };
    let prefix = format!("{}{TRANSMISSIONS_INFIX}", name.to_string_lossy());
    let Ok(entries) = fs::read_dir(parent) else { return };
    for entry in entries.flatten() {
        let entry_path = entry.path();
        if entry.file_name().to_string_lossy().starts_with(&prefix)
            && Some(entry_path.as_path()) != keep
            && let Err(err) = fs::remove_file(&entry_path)
        {
            warn!("Couldn't remove the old proposal transmissions at {} - {err}", entry_path.display());
        }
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

impl<N: Network> ProposalCache<N> {
    /// Serializes the cache; with `split`, the proposal's transmissions are left out, for a file of their own.
    fn write_le_with<W: Write>(&self, mut writer: W, split: bool) -> IoResult<()> {
        // Serialize the `latest_round`.
        self.latest_round.write_le(&mut writer)?;
        // Serialize the `proposal`.
        match &self.proposal {
            None => PROPOSAL_NONE.write_le(&mut writer)?,
            Some(proposal) if split => {
                PROPOSAL_SPLIT.write_le(&mut writer)?;
                proposal.batch_id().write_le(&mut writer)?;
                u32::try_from(proposal.signatures().len()).map_err(error)?.write_le(&mut writer)?;
                for signature in proposal.signatures() {
                    signature.write_le(&mut writer)?;
                }
            }
            Some(proposal) => {
                PROPOSAL_INLINE.write_le(&mut writer)?;
                proposal.write_le(&mut writer)?;
            }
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

    /// Deserializes the cache; a split proposal's transmissions are read from beside `cache_path`, which is required.
    fn read_le_with<R: Read>(mut reader: R, cache_path: Option<&Path>) -> IoResult<Self> {
        // Deserialize `latest_round`.
        let latest_round = u64::read_le(&mut reader)?;
        // Deserialize `proposal`.
        let proposal = match u8::read_le(&mut reader)? {
            PROPOSAL_NONE => None,
            PROPOSAL_INLINE => Some(Proposal::read_le(&mut reader)?),
            PROPOSAL_SPLIT => {
                let batch_id = Field::<N>::read_le(&mut reader)?;
                let num_signatures = u32::read_le(&mut reader)?;
                if num_signatures as usize > Committee::<N>::max_committee_size() as usize {
                    return Err(error("Invalid number of signatures in the proposal"));
                }
                let signatures =
                    (0..num_signatures).map(|_| Signature::read_le(&mut reader)).collect::<IoResult<IndexSet<_>>>()?;
                let Some(cache_path) = cache_path else {
                    return Err(error("The proposal's transmissions are in a file of their own"));
                };
                let bytes = fs::read(transmissions_path::<N>(cache_path, batch_id))?;
                let proposal = Proposal::<N>::read_le(&bytes[..])?;
                if proposal.batch_id() != batch_id {
                    return Err(error("The proposal's transmissions file is for another batch"));
                }
                Some(proposal.with_signatures(signatures))
            }
            tag => return Err(error(format!("Invalid proposal tag {tag} in the proposal cache"))),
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

impl<N: Network> ToBytes for ProposalCache<N> {
    fn write_le<W: Write>(&self, writer: W) -> IoResult<()> {
        self.write_le_with(writer, false)
    }
}

impl<N: Network> FromBytes for ProposalCache<N> {
    fn read_le<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_with(reader, None)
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
    use std::path::PathBuf;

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
        expected.store_with(&node_data_dir, false).unwrap();
        assert_eq!(fs::read(&path).unwrap(), expected.to_bytes_le().unwrap());
        assert!(!path.with_extension("tmp").exists());

        // A load after a store returns the same latest round, proposal, and signed proposals.
        let expected = ProposalCache::new(7, None, sample_signed_proposals(&signer, rng), Default::default());
        expected.store_with(&node_data_dir, false).unwrap();
        let address = Address::try_from(&signer).unwrap();
        assert_eq!(ProposalCache::load(address, &node_data_dir).unwrap(), expected);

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

    /// The transmissions files beside the cache at `path`.
    fn transmissions_files(path: &Path) -> Vec<PathBuf> {
        let prefix = format!("{}{TRANSMISSIONS_INFIX}", path.file_name().unwrap().to_string_lossy());
        let mut files: Vec<_> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
            .map(|entry| entry.path())
            .collect();
        files.sort();
        files
    }

    #[test]
    fn test_split_store_writes_transmissions_once_and_loads() {
        let rng = &mut TestRng::default();
        let dir = std::env::temp_dir().join(format!("snarkos-proposal-cache-split-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let node_data_dir = NodeDataDir::new(dir.clone());
        let path = node_data_dir.current_proposal_cache_path();

        // A split store writes the transmissions beside the cache, and the cache loads back whole.
        let proposal = sample_proposal(rng);
        let address = proposal.batch_header().author();
        assert!(!proposal.transmissions().is_empty());
        let round = proposal.round();
        let expected = ProposalCache::new(round, Some(proposal.clone()), Default::default(), Default::default());
        let syncs = DIR_SYNCS.with(|count| count.get());
        expected.store_with(&node_data_dir, true).unwrap();
        assert_eq!(DIR_SYNCS.with(|count| count.get()), syncs + 2);
        let transmissions = transmissions_files(&path);
        assert_eq!(transmissions, vec![transmissions_path::<CurrentNetwork>(&path, proposal.batch_id())]);
        assert!(fs::metadata(&path).unwrap().len() < expected.to_bytes_le().unwrap().len() as u64);
        assert_eq!(ProposalCache::load(address, &node_data_dir).unwrap(), expected);
        // Without the transmissions file's location, the cache does not read.
        assert!(ProposalCache::<CurrentNetwork>::read_le(&fs::read(&path).unwrap()[..]).is_err());

        // Storing again with the same proposal and new pending certificates rewrites only the cache.
        let expected = ProposalCache::new(round, Some(proposal), Default::default(), sample_batch_certificates(rng));
        let syncs = DIR_SYNCS.with(|count| count.get());
        expected.store_with(&node_data_dir, true).unwrap();
        assert_eq!(DIR_SYNCS.with(|count| count.get()), syncs + 1);
        assert_eq!(transmissions_files(&path), transmissions);
        assert_eq!(ProposalCache::load(address, &node_data_dir).unwrap(), expected);

        // A cache with no proposal names no transmissions file, so the old one is removed.
        let expected = ProposalCache::new(round + 1, None, Default::default(), sample_batch_certificates(rng));
        expected.store_with(&node_data_dir, true).unwrap();
        assert!(transmissions_files(&path).is_empty());
        assert_eq!(ProposalCache::load(address, &node_data_dir).unwrap(), expected);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_split_cache_with_a_missing_transmissions_file_does_not_load() {
        let rng = &mut TestRng::default();
        let dir = std::env::temp_dir().join(format!("snarkos-proposal-cache-split-missing-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let node_data_dir = NodeDataDir::new(dir.clone());
        let path = node_data_dir.current_proposal_cache_path();

        let proposal = sample_proposal(rng);
        let address = proposal.batch_header().author();
        let cache = ProposalCache::new(proposal.round(), Some(proposal), Default::default(), Default::default());
        cache.store_with(&node_data_dir, true).unwrap();
        for file in transmissions_files(&path) {
            fs::remove_file(file).unwrap();
        }
        assert!(ProposalCache::<CurrentNetwork>::load(address, &node_data_dir).is_err());

        // A store without the split writes the proposal in full, which loads with or without the split.
        cache.store_with(&node_data_dir, false).unwrap();
        assert_eq!(ProposalCache::load(address, &node_data_dir).unwrap(), cache);
        assert_eq!(fs::read(&path).unwrap(), cache.to_bytes_le().unwrap());

        fs::remove_dir_all(&dir).unwrap();
    }
}
