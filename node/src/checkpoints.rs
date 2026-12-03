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

use anyhow::{Result, bail};
use snarkvm::prelude::{
    Ledger,
    Network,
    store::{aleo_ledger_dir, helpers::rocksdb::ConsensusDB},
};
use std::{
    cmp,
    fs,
    path::{Path, PathBuf},
    str::FromStr,
    time::Duration,
};
use tokio::task;

/// The number of blocks between automatic database checkpoints.
const CHECKPOINT_BLOCK_FREQUENCY: u32 = 1000;

/// The maximum number of automatic database checkpoints kept at any time.
const MAX_AUTO_CHECKPOINTS: usize = 5;

fn existing_startup_checkpoint_height(auto_checkpoint_path: &Path, startup_height: u32) -> Option<u32> {
    let checkpoint_path = auto_checkpoint_path.join(format!("checkpoint_{startup_height}"));
    checkpoint_path.is_dir().then_some(startup_height)
}

pub(crate) fn spawn_auto_checkpoints<N: Network>(
    ledger: Ledger<N, ConsensusDB<N>>,
    auto_checkpoint_path: PathBuf,
) -> Result<task::JoinHandle<()>> {
    // Ensure that the target path exists as a folder or create it.
    if !auto_checkpoint_path.exists() {
        if let Err(e) = fs::create_dir_all(&auto_checkpoint_path) {
            bail!("Couldn't create the specified path for the automatic ledger checkpoints: {e}");
        }
    } else if auto_checkpoint_path.exists() && !auto_checkpoint_path.is_dir() {
        bail!("The specified path for automatic ledger checkpoints is not a directory");
    }

    let startup_height = ledger.vm().block_store().current_block_height();
    let mut last_checkpoint_height = existing_startup_checkpoint_height(&auto_checkpoint_path, startup_height);
    let mut block_tree_path = aleo_ledger_dir(N::ID, ledger.vm().block_store().storage_mode());
    block_tree_path.push("block_tree");

    let handle = tokio::spawn(async move {
        info!("The automatic ledger checkpoint routine started");
        loop {
            tokio::time::sleep(Duration::from_millis(500)).await;

            // Skip while fewer than CHECKPOINT_BLOCK_FREQUENCY blocks have passed since the last known checkpoint.
            let current_height = ledger.vm().block_store().current_block_height();
            if last_checkpoint_height.is_some_and(|checkpoint_height| {
                current_height.saturating_sub(checkpoint_height) < CHECKPOINT_BLOCK_FREQUENCY
            }) {
                continue;
            }

            let ledger = ledger.clone();
            let auto_checkpoint_path = auto_checkpoint_path.clone();
            let block_tree_path = block_tree_path.clone();
            match task::spawn_blocking(move || {
                let checkpoint_path = auto_checkpoint_path.join(format!("checkpoint_{current_height}"));
                if let Err(e) = ledger.backup_database(&checkpoint_path) {
                    warn!("Couldn't automatically store a checkpoint at {}: {e}", checkpoint_path.display());
                    return false;
                }

                if let Err(e) = ledger.cache_block_tree() {
                    warn!("The block tree cache failed: {e}");
                } else if let Err(e) = fs::copy(&block_tree_path, checkpoint_path.join("block_tree")) {
                    warn!("The checkpoint block tree copy failed: {e}");
                }

                prune_auto_checkpoints(&auto_checkpoint_path);
                true
            })
            .await
            {
                Ok(true) => last_checkpoint_height = Some(current_height),
                Ok(false) => (),
                Err(error) => {
                    error!("Automatic ledger checkpoints stopped: {error}. No further checkpoints will be taken");
                    return;
                }
            }
        }
    });

    Ok(handle)
}

fn prune_auto_checkpoints(auto_checkpoint_path: &Path) {
    // Count the existing auto checkpoints.
    let mut existing_checkpoints = Vec::with_capacity(MAX_AUTO_CHECKPOINTS + 1);
    let checkpoint_dir = match auto_checkpoint_path.read_dir() {
        Ok(dir) => dir,
        Err(e) => {
            warn!("IO error while accessing the automatic checkpoints: {e}");
            return;
        }
    };
    for entry in checkpoint_dir {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                warn!("IO error while counting the automatic checkpoints: {e}");
                continue;
            }
        };

        let path = entry.path();
        if !path.is_dir() {
            continue;
        }

        // Recognize checkpoints by the "checkpoint_height" name.
        let Ok(file_name) = entry.file_name().into_string() else {
            continue;
        };
        let mut name_iter = file_name.split("_");
        if name_iter.next() != Some("checkpoint") {
            continue;
        }
        let Some(height) = name_iter.next() else {
            continue;
        };
        let Ok(height) = u32::from_str(height) else {
            continue;
        };
        existing_checkpoints.push((path, height));
    }
    existing_checkpoints.sort_unstable_by_key(|(_, height)| cmp::Reverse(*height));

    // If we have a sufficient number of checkpoints, delete the oldest one(s).
    let surplus_checkpoints = existing_checkpoints.len().saturating_sub(MAX_AUTO_CHECKPOINTS);
    for _ in 0..surplus_checkpoints {
        if let Some((checkpoint_path, _)) = existing_checkpoints.pop()
            && let Err(e) = fs::remove_dir_all(checkpoint_path)
        {
            warn!("Couldn't remove an automatic ledger checkpoint: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::existing_startup_checkpoint_height;
    use std::fs;

    #[test]
    fn seeds_last_checkpoint_height_when_startup_checkpoint_directory_exists() {
        let startup_height = 42;
        let base_dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(base_dir.path().join(format!("checkpoint_{startup_height}"))).unwrap();

        let seeded_height = existing_startup_checkpoint_height(base_dir.path(), startup_height);
        assert_eq!(seeded_height, Some(startup_height));
    }

    #[test]
    fn does_not_seed_last_checkpoint_height_when_startup_checkpoint_directory_missing() {
        let startup_height = 42;
        let base_dir = tempfile::tempdir().unwrap();

        let seeded_height = existing_startup_checkpoint_height(base_dir.path(), startup_height);
        assert_eq!(seeded_height, None);
    }

    #[test]
    fn pruning_skips_unrelated_directories_and_keeps_newest_checkpoints() {
        #[cfg(target_os = "linux")]
        use std::{ffi::OsString, os::unix::ffi::OsStringExt};

        let base_dir = tempfile::tempdir().unwrap();
        #[cfg(target_os = "linux")]
        let unrelated_dir = base_dir.path().join(OsString::from_vec(vec![0xff]));
        #[cfg(not(target_os = "linux"))]
        let unrelated_dir = base_dir.path().join("unrelated");
        fs::create_dir(&unrelated_dir).unwrap();
        for height in 0..=super::MAX_AUTO_CHECKPOINTS {
            fs::create_dir(base_dir.path().join(format!("checkpoint_{height}"))).unwrap();
        }

        super::prune_auto_checkpoints(base_dir.path());

        assert!(unrelated_dir.is_dir());
        assert!(!base_dir.path().join("checkpoint_0").exists());
        for height in 1..=super::MAX_AUTO_CHECKPOINTS {
            assert!(base_dir.path().join(format!("checkpoint_{height}")).is_dir());
        }
    }
}
