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

use crate::StorageService;
use snarkvm::{
    ledger::{
        committee::Committee,
        narwhal::{BatchHeader, Transmission, TransmissionID},
        store::{
            StorageMode,
            helpers::{
                Map,
                MapRead,
                rocksdb::{
                    DataMap,
                    internal::{self, BFTMap, Database, MapID},
                },
            },
        },
    },
    prelude::{Field, Network, Result},
};

use anyhow::anyhow;
use indexmap::{IndexSet, indexset};
use lru::LruCache;
use snarkos_utilities::locks::parking_lot::Mutex;
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    num::NonZeroUsize,
    time::{Duration, Instant},
};
use tracing::error;

/// Set to 1 to keep the certificate IDs of each transmission in a map of their own, so that a certificate
/// that refers to a stored transmission does not rewrite the transmission. A ledger must keep one setting.
pub const ENV_SPLIT_CERTIFICATE_IDS: &str = "PQ_BFT_SPLIT_CERTIFICATE_IDS";
/// Sets a period in seconds: after a removal, flush the BFT maps if they were last flushed longer ago than that.
/// A deletion frees space only once it is flushed and compacted, and deletions alone may never fill a memtable.
pub const ENV_FLUSH_AFTER_REMOVE_SECS: &str = "PQ_BFT_FLUSH_AFTER_REMOVE_SECS";

/// A BFT persistent storage service.
#[derive(Debug)]
pub struct BFTPersistentStorage<N: Network> {
    /// The map of `transmission ID` to `(transmission, certificate IDs)` entries.
    transmissions: DataMap<TransmissionID<N>, (Transmission<N>, IndexSet<Field<N>>)>,
    /// The map of `aborted transmission ID` to `certificate IDs` entries.
    aborted_transmission_ids: DataMap<TransmissionID<N>, IndexSet<Field<N>>>,
    /// The LRU cache for `transmission ID` to `(transmission, certificate IDs)` entries that are part of the persistent storage.
    ///
    /// This mutex also serializes the read-modify-write updates in `insert_transmissions` and
    /// `remove_transmissions`, which would otherwise lose updates when run concurrently: writers
    /// hold the guard for the full update. This also guarantees that `get_transmission`'s cache
    /// probe can never observe a removal that has been applied to storage but not yet to the cache.
    cache_transmissions: Mutex<LruCache<TransmissionID<N>, (Transmission<N>, IndexSet<Field<N>>)>>,
    /// With `PQ_BFT_SPLIT_CERTIFICATE_IDS=1`, the map of `transmission ID` to `certificate IDs`.
    /// `transmissions` then holds each transmission with an empty set, and is written once per transmission.
    certificate_ids: Option<DataMap<TransmissionID<N>, IndexSet<Field<N>>>>,
    /// With `PQ_BFT_FLUSH_AFTER_REMOVE_SECS`, the period, and when a removal last started a flush.
    flush_after_remove: Option<(Duration, Mutex<Instant>)>,
}

impl<N: Network> BFTPersistentStorage<N> {
    /// Initializes a new BFT persistent storage service.
    pub fn open(storage_mode: StorageMode) -> Result<Self> {
        let max_committee_size = Committee::<N>::max_committee_size();
        let capacity =
            NonZeroUsize::new((max_committee_size as usize) * (BatchHeader::<N>::MAX_TRANSMISSIONS_PER_BATCH) * 2)
                .ok_or_else(|| anyhow!("Could not construct NonZeroUsize"))?;

        let certificate_ids = match std::env::var(ENV_SPLIT_CERTIFICATE_IDS).as_deref() {
            Ok("1") => Some(internal::RocksDB::open_map(
                N::ID,
                storage_mode.clone(),
                MapID::BFT(BFTMap::TransmissionCertificateIDs),
            )?),
            _ => None,
        };
        let flush_after_remove = match std::env::var(ENV_FLUSH_AFTER_REMOVE_SECS) {
            Ok(secs) => Some((Duration::from_secs(secs.trim().parse()?), Mutex::new(Instant::now()))),
            Err(_) => None,
        };

        Ok(Self {
            transmissions: internal::RocksDB::open_map(N::ID, storage_mode.clone(), MapID::BFT(BFTMap::Transmissions))?,
            aborted_transmission_ids: internal::RocksDB::open_map(
                N::ID,
                storage_mode,
                MapID::BFT(BFTMap::AbortedTransmissionIDs),
            )?,
            cache_transmissions: Mutex::new(LruCache::new(capacity)),
            certificate_ids,
            flush_after_remove,
        })
    }

    /// Returns the transmission and its certificate IDs.
    fn read(&self, id: &TransmissionID<N>) -> Result<Option<(Transmission<N>, IndexSet<Field<N>>)>> {
        let Some(entry) = self.transmissions.get_confirmed(id)? else { return Ok(None) };
        let (transmission, mut certificate_ids) = entry.into_owned();
        if let Some(map) = &self.certificate_ids {
            certificate_ids = map.get_confirmed(id)?.map(Cow::into_owned).unwrap_or_default();
        }
        Ok(Some((transmission, certificate_ids)))
    }

    /// Stores the certificate IDs of a transmission, and the transmission itself unless it is stored already.
    fn write(
        &self,
        id: TransmissionID<N>,
        transmission: &Transmission<N>,
        certificate_ids: &IndexSet<Field<N>>,
        is_stored: bool,
    ) -> Result<()> {
        let Some(map) = &self.certificate_ids else {
            return self.transmissions.insert(id, (transmission.clone(), certificate_ids.clone()));
        };
        if !is_stored {
            self.transmissions.insert(id, (transmission.clone(), IndexSet::new()))?;
        }
        map.insert(id, certificate_ids.clone())
    }

    /// Removes a transmission and its certificate IDs.
    fn delete(&self, id: &TransmissionID<N>) -> Result<()> {
        if let Some(map) = &self.certificate_ids {
            map.remove(id)?;
        }
        self.transmissions.remove(id)
    }
}

impl<N: Network> StorageService<N> for BFTPersistentStorage<N> {
    /// Returns `true` if the storage holds the transmission for the specified `transmission ID`.
    fn contains_retrievable_transmission(&self, transmission_id: TransmissionID<N>) -> bool {
        // Check the cache first: it only ever holds transmissions that are also in persistent
        // storage, so a hit answers this without a storage read. This also keeps the check in
        // agreement with `get_transmission`, which probes the cache first as well.
        if self.cache_transmissions.lock().contains(&transmission_id) {
            return true;
        }
        match self.transmissions.contains_key_confirmed(&transmission_id) {
            Ok(result) => result,
            Err(error) => {
                error!("Failed to check if transmission ID exists in confirmed storage - {error}");
                false
            }
        }
    }

    /// Returns `true` if the specified `transmission ID` is recorded as aborted.
    fn contains_aborted_transmission(&self, transmission_id: TransmissionID<N>) -> bool {
        match self.aborted_transmission_ids.contains_key_confirmed(&transmission_id) {
            Ok(result) => result,
            Err(error) => {
                error!("Failed to check if aborted transmission ID exists in storage - {error}");
                false
            }
        }
    }

    /// Returns the transmission for the given `transmission ID`.
    /// If the transmission ID does not exist in storage, `None` is returned.
    fn get_transmission(&self, transmission_id: TransmissionID<N>) -> Option<Transmission<N>> {
        // Try to get the transmission from the cache first.
        if let Some((transmission, _)) = self.cache_transmissions.lock().get_mut(&transmission_id) {
            return Some(transmission.clone());
        }

        // If not found in cache, check persistent storage.
        match self.transmissions.get_confirmed(&transmission_id) {
            Ok(Some(Cow::Owned((transmission, _)))) => Some(transmission),
            Ok(Some(Cow::Borrowed((transmission, _)))) => Some(transmission.clone()),
            Ok(None) => None,
            Err(error) => {
                error!("Failed to get transmission from storage - {error}");
                None
            }
        }
    }

    /// Inserts the given certificate ID for each of the transmission IDs, using the missing transmissions map, into storage.
    fn insert_transmissions(
        &self,
        certificate_id: Field<N>,
        transmission_ids: IndexSet<TransmissionID<N>>,
        mut aborted_transmission_ids: HashSet<TransmissionID<N>>,
        mut missing_transmissions: HashMap<TransmissionID<N>, Transmission<N>>,
    ) {
        // Hold the cache lock for the entire update, to serialize the read-modify-write updates
        // below against concurrent inserts and removals, and to keep the cache and the persistent
        // storage consistent with one another from the perspective of concurrent readers.
        let mut cache = self.cache_transmissions.lock();

        // First, handle the non-aborted transmissions.
        'outer: for transmission_id in transmission_ids {
            // Try to fetch from the persistent storage.
            let (transmission, certificate_ids, is_stored) = match self.read(&transmission_id) {
                Ok(Some((transmission, mut certificate_ids))) => {
                    // The transmission exists in storage; update its certificate IDs.
                    certificate_ids.insert(certificate_id);
                    (transmission, certificate_ids, true)
                }
                Ok(None) => {
                    // The transmission is missing from persistent storage.
                    // Check if it exists in the `missing_transmissions` map provided.
                    let Some(transmission) = missing_transmissions.remove(&transmission_id) else {
                        // This is the branch where persistent storage does not hold the
                        // transmission, so asking whether it is aborted is the same question as
                        // asking whether storage knows the ID at all - without repeating the
                        // lookup that just came back empty.
                        if !aborted_transmission_ids.contains(&transmission_id) {
                            // An ID that storage already knows as aborted needs no bytes to be
                            // inserted, but this certificate still has to be counted against the
                            // aborted entry: `remove_transmissions` decrements it either way.
                            if self.contains_aborted_transmission(transmission_id) {
                                aborted_transmission_ids.insert(transmission_id);
                            } else {
                                error!("Failed to provide a missing transmission {transmission_id}");
                            }
                        }
                        continue 'outer;
                    };
                    // Prepare the set of certificate IDs.
                    let certificate_ids = indexset! { certificate_id };
                    (transmission, certificate_ids, false)
                }
                Err(e) => {
                    // Handle any errors during the retrieval.
                    error!("Failed to process the 'insert' for transmission {transmission_id} into storage - {e}");
                    continue;
                }
            };
            // Insert the transmission into persistent storage.
            match self.write(transmission_id, &transmission, &certificate_ids, is_stored) {
                // Insert the transmission into the cache.
                Ok(()) => {
                    cache.put(transmission_id, (transmission, certificate_ids));
                }
                // On failure, evict the cache entry, to keep the cache consistent with the persistent storage.
                Err(e) => {
                    error!("Failed to insert transmission {transmission_id} into storage - {e}");
                    cache.pop(&transmission_id);
                }
            }
        }

        // Next, handle the aborted transmission IDs.
        for aborted_transmission_id in aborted_transmission_ids {
            let certificate_ids = match self.aborted_transmission_ids.get_confirmed(&aborted_transmission_id) {
                Ok(Some(entry)) => {
                    let mut certificate_ids = (*entry).clone();
                    // Insert the certificate ID into the set.
                    certificate_ids.insert(certificate_id);
                    certificate_ids
                }
                Ok(None) => indexset! { certificate_id },
                Err(e) => {
                    error!(
                        "Failed to process the 'insert' for aborted transmission ID {aborted_transmission_id} into storage - {e}"
                    );
                    continue;
                }
            };
            // Insert the certificate IDs into the persistent storage.
            if let Err(e) = self.aborted_transmission_ids.insert(aborted_transmission_id, certificate_ids) {
                error!("Failed to insert aborted transmission ID {aborted_transmission_id} into storage - {e}");
            }
        }
    }

    /// Removes the certificate ID for the transmissions from storage.
    ///
    /// If the transmission no longer references any certificate IDs, the entry is removed from storage.
    fn remove_transmissions(&self, certificate_id: &Field<N>, transmission_ids: &IndexSet<TransmissionID<N>>) {
        // Hold the cache lock for the entire update, to serialize the read-modify-write updates
        // below against concurrent inserts and removals, and to keep the cache and the persistent
        // storage consistent with one another from the perspective of concurrent readers.
        let mut cache = self.cache_transmissions.lock();

        // If this is the last certificate ID for the transmission ID, remove the transmission.
        for transmission_id in transmission_ids {
            // Retrieve the transmission entry.
            match self.read(transmission_id) {
                Ok(Some((transmission, mut certificate_ids))) => {
                    // Insert the certificate ID into the set.
                    certificate_ids.swap_remove(certificate_id);
                    // If there are no more certificate IDs for the transmission ID, remove the transmission.
                    if certificate_ids.is_empty() {
                        // Remove the transmission entry.
                        if let Err(e) = self.delete(transmission_id) {
                            error!("Failed to remove transmission {transmission_id} (now empty) from storage - {e}");
                        }
                        // Remove the transmission from the cache.
                        cache.pop(transmission_id);
                    }
                    // Otherwise, update the transmission entry.
                    else {
                        // Update the transmission entry.
                        match self.write(*transmission_id, &transmission, &certificate_ids, true) {
                            // Update the transmission in the cache.
                            Ok(()) => {
                                cache.put(*transmission_id, (transmission, certificate_ids));
                            }
                            // On failure, evict the cache entry, to keep the cache consistent with the persistent storage.
                            Err(e) => {
                                error!(
                                    "Failed to remove transmission {transmission_id} for certificate {certificate_id} from storage - {e}"
                                );
                                cache.pop(transmission_id);
                            }
                        }
                    }
                }
                Ok(None) => { /* no-op */ }
                Err(e) => {
                    error!("Failed to process the 'remove' for transmission {transmission_id} from storage - {e}");
                }
            }
            // Retrieve the aborted transmission ID entry.
            // Note: while the cache is not consulted here, the lock is intentionally still held, to
            // serialize the read-modify-write updates below against concurrent inserts and removals.
            match self.aborted_transmission_ids.get_confirmed(transmission_id) {
                Ok(Some(entry)) => {
                    let mut certificate_ids = (*entry).clone();
                    // Insert the certificate ID into the set.
                    certificate_ids.swap_remove(certificate_id);
                    // If there are no more certificate IDs for the transmission ID, remove the transmission.
                    if certificate_ids.is_empty() {
                        // Remove the transmission entry.
                        if let Err(e) = self.aborted_transmission_ids.remove(transmission_id) {
                            error!(
                                "Failed to remove aborted transmission ID {transmission_id} (now empty) from storage - {e}"
                            );
                        }
                    }
                    // Otherwise, update the transmission entry.
                    else {
                        // Update the transmission entry.
                        if let Err(e) = self.aborted_transmission_ids.insert(*transmission_id, certificate_ids) {
                            error!(
                                "Failed to remove aborted transmission ID {transmission_id} for certificate {certificate_id} from storage - {e}"
                            );
                        }
                    }
                }
                Ok(None) => { /* no-op */ }
                Err(e) => {
                    error!(
                        "Failed to process the 'remove' for aborted transmission ID {transmission_id} from storage - {e}"
                    );
                }
            }
        }
        drop(cache);

        if let Some((period, last)) = &self.flush_after_remove {
            let mut last = last.lock();
            if last.elapsed() >= *period {
                *last = Instant::now();
                if let Err(e) = self.transmissions.start_flush() {
                    error!("Failed to flush the BFT maps after a removal - {e}");
                }
            }
        }
    }

    /// Returns a HashMap over the `(transmission ID, (transmission, certificate IDs))` entries.
    #[cfg(any(test, feature = "test-helpers"))]
    fn as_hashmap(&self) -> HashMap<TransmissionID<N>, (Transmission<N>, IndexSet<Field<N>>)> {
        let ids = self.transmissions.keys_confirmed().map(Cow::into_owned);
        ids.filter_map(|id| self.read(&id).ok().flatten().map(|entry| (id, entry))).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use snarkvm::{
        console::network::MainnetV0,
        ledger::narwhal::Data,
        prelude::{Rng, TestRng, Uniform},
    };

    use bytes::Bytes;
    use std::sync::{Arc, Barrier};

    type CurrentNetwork = MainnetV0;

    // Note: these mirror the helpers in the in-memory service's tests; they are candidates for a
    // shared harness once both services are exercised against the same expectations.

    fn sample_transmission_id(rng: &mut TestRng) -> TransmissionID<CurrentNetwork> {
        TransmissionID::Transaction(
            <CurrentNetwork as Network>::TransactionID::from(Field::rand(rng)),
            <CurrentNetwork as Network>::TransmissionChecksum::from(rng.random::<u128>()),
        )
    }

    fn sample_transmission(payload: &[u8]) -> Transmission<CurrentNetwork> {
        Transmission::Transaction(Data::Buffer(Bytes::from(payload.to_vec())))
    }

    /// Every certificate that references a transmission must contribute its certificate ID to the
    /// transmission's reference set, even when the insertions happen concurrently — as they do when
    /// the primary processes batch certificates from multiple peers that include the same
    /// transaction or solution.
    #[test]
    fn test_concurrent_insert_transmissions_do_not_lose_certificate_ids() {
        const NUM_CERTIFICATES: usize = 8;
        const NUM_ITERATIONS: usize = 20;

        let rng = &mut TestRng::default();
        let storage = Arc::new(BFTPersistentStorage::<CurrentNetwork>::open(StorageMode::new_test(None)).unwrap());

        for _ in 0..NUM_ITERATIONS {
            // One transmission, referenced by many certificates.
            let transmission_id = TransmissionID::Transaction(
                <CurrentNetwork as Network>::TransactionID::from(Field::rand(rng)),
                <CurrentNetwork as Network>::TransmissionChecksum::from(rng.random::<u128>()),
            );
            let transmission = Transmission::Transaction(Data::Buffer(Bytes::from(vec![0u8; 32])));
            let certificate_ids: Vec<Field<CurrentNetwork>> = (0..NUM_CERTIFICATES).map(|_| Field::rand(rng)).collect();

            // Insert the certificate IDs concurrently, all referencing the same transmission.
            let barrier = Arc::new(Barrier::new(NUM_CERTIFICATES));
            let handles: Vec<_> = certificate_ids
                .iter()
                .map(|certificate_id| {
                    let storage = storage.clone();
                    let barrier = barrier.clone();
                    let certificate_id = *certificate_id;
                    let transmission = transmission.clone();
                    std::thread::spawn(move || {
                        barrier.wait();
                        storage.insert_transmissions(
                            certificate_id,
                            indexset![transmission_id],
                            Default::default(),
                            [(transmission_id, transmission)].into(),
                        );
                    })
                })
                .collect();
            for handle in handles {
                handle.join().unwrap();
            }

            // Every certificate ID must be present in the transmission's reference set.
            let entries = storage.as_hashmap();
            let (_, stored_certificate_ids) =
                entries.get(&transmission_id).expect("the transmission must exist in storage");
            assert_eq!(
                stored_certificate_ids.len(),
                NUM_CERTIFICATES,
                "lost {} of {NUM_CERTIFICATES} certificate references",
                NUM_CERTIFICATES - stored_certificate_ids.len(),
            );
            for certificate_id in &certificate_ids {
                assert!(stored_certificate_ids.contains(certificate_id));
            }
        }
    }

    /// Once the last referencing certificate is removed, the transmission must no longer be
    /// returned — including via the LRU cache that `get_transmission` consults first.
    #[test]
    fn test_remove_transmissions_purges_the_cache() {
        let rng = &mut TestRng::default();
        let storage = BFTPersistentStorage::<CurrentNetwork>::open(StorageMode::new_test(None)).unwrap();

        let transmission_id = TransmissionID::Transaction(
            <CurrentNetwork as Network>::TransactionID::from(Field::rand(rng)),
            <CurrentNetwork as Network>::TransmissionChecksum::from(rng.random::<u128>()),
        );
        let transmission = Transmission::Transaction(Data::Buffer(Bytes::from(vec![0u8; 32])));
        let certificate_id = Field::rand(rng);

        // Insert the transmission with a single referencing certificate, then remove the certificate.
        storage.insert_transmissions(
            certificate_id,
            indexset![transmission_id],
            Default::default(),
            [(transmission_id, transmission)].into(),
        );
        storage.remove_transmissions(&certificate_id, &indexset![transmission_id]);

        // The transmission must be gone from both the persistent storage and the cache.
        assert!(!storage.as_hashmap().contains_key(&transmission_id));
        assert!(storage.get_transmission(transmission_id).is_none());
        assert!(!storage.contains_retrievable_transmission(transmission_id));
        assert!(!storage.contains_aborted_transmission(transmission_id));
    }

    /// Removing every certificate that refers to a transmission deletes its keys from every map, with or
    /// without `PQ_BFT_SPLIT_CERTIFICATE_IDS`.
    #[test]
    fn test_remove_transmissions_deletes_every_key() {
        let rng = &mut TestRng::default();
        let storage = BFTPersistentStorage::<CurrentNetwork>::open(StorageMode::new_test(None)).unwrap();
        let transmission_id = sample_transmission_id(rng);
        let certificate_ids = [Field::rand(rng), Field::rand(rng)];

        for certificate_id in certificate_ids {
            storage.insert_transmissions(
                certificate_id,
                indexset![transmission_id],
                Default::default(),
                [(transmission_id, sample_transmission(b"payload"))].into(),
            );
        }
        let count = |storage: &BFTPersistentStorage<CurrentNetwork>| {
            let split = storage.certificate_ids.as_ref().map_or(0, |map| map.keys_confirmed().count());
            (storage.transmissions.keys_confirmed().count(), split)
        };
        let split = usize::from(storage.certificate_ids.is_some());
        assert_eq!(count(&storage), (1, split));

        storage.remove_transmissions(&certificate_ids[0], &indexset![transmission_id]);
        assert_eq!(count(&storage), (1, split));
        storage.remove_transmissions(&certificate_ids[1], &indexset![transmission_id]);
        assert_eq!(count(&storage), (0, 0));
    }

    /// The cache `contains_retrievable_transmission` consults first must not outlive the storage
    /// entry it stands for, or the query would report a removed transmission as retrievable.
    #[test]
    fn test_contains_retrievable_transmission_follows_a_removal_through_the_cache() {
        let rng = &mut TestRng::default();
        let storage = BFTPersistentStorage::<CurrentNetwork>::open(StorageMode::new_test(None)).unwrap();
        let transmission_id = sample_transmission_id(rng);
        let certificate_id = Field::rand(rng);

        storage.insert_transmissions(
            certificate_id,
            indexset![transmission_id],
            Default::default(),
            [(transmission_id, sample_transmission(b"payload"))].into(),
        );
        assert!(storage.contains_retrievable_transmission(transmission_id));

        storage.remove_transmissions(&certificate_id, &indexset![transmission_id]);
        assert!(!storage.contains_retrievable_transmission(transmission_id));
    }
}
