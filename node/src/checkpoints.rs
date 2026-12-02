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
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::task;

/// The number of blocks between automatic database checkpoints.
const CHECKPOINT_BLOCK_FREQUENCY: u32 = 1000;

/// The maximum number of automatic database checkpoints kept at any time.
const MAX_AUTO_CHECKPOINTS: usize = 5;

/// Returns the name of the directory holding the automatic checkpoint at the given height.
fn checkpoint_dir_name(height: u32) -> String {
    format!("checkpoint_{height}")
}

/// Returns the height of the automatic checkpoint held by a directory with the given name, or
/// `None` unless the name is exactly the one `checkpoint_dir_name` returns for that height.
fn checkpoint_dir_height(dir_name: &OsStr) -> Option<u32> {
    let dir_name = dir_name.to_str()?;
    let height = dir_name.strip_prefix("checkpoint_")?.parse().ok()?;
    // Parsing is laxer than formatting: it also accepts a leading `+` and leading zeros.
    (checkpoint_dir_name(height) == dir_name).then_some(height)
}

fn existing_startup_checkpoint_height(auto_checkpoint_path: &Path, startup_height: u32) -> Option<u32> {
    let checkpoint_path = auto_checkpoint_path.join(checkpoint_dir_name(startup_height));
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

            // Skip if we've already created a checkpoint during this run, and the
            // number of blocks baked since then is lower than the configured threshold.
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
                let checkpoint_path = auto_checkpoint_path.join(checkpoint_dir_name(current_height));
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
                    warn!("The automatic ledger checkpoint task failed: {error}");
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
        // Handle possible IO errors.
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                warn!("IO error while counting the automatic checkpoints: {e}");
                continue;
            }
        };

        // Skip non-directories.
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }

        // Skip directories that don't carry the exact name of an automatic checkpoint;
        // the folder may hold directories that the node didn't create.
        let Some(height) = checkpoint_dir_height(&entry.file_name()) else {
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
    use super::{
        MAX_AUTO_CHECKPOINTS,
        checkpoint_dir_height,
        checkpoint_dir_name,
        existing_startup_checkpoint_height,
        prune_auto_checkpoints,
    };
    use std::{ffi::OsStr, fs};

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
    fn recognizes_only_exact_checkpoint_dir_names() {
        assert_eq!(checkpoint_dir_height(OsStr::new("checkpoint_0")), Some(0));
        assert_eq!(checkpoint_dir_height(OsStr::new("checkpoint_120000")), Some(120_000));
        assert_eq!(checkpoint_dir_height(OsStr::new(&checkpoint_dir_name(u32::MAX))), Some(u32::MAX));

        for name in [
            "checkpoint_120000_keep",
            "checkpoint_",
            "checkpoint_abc",
            "checkpoint_+5",
            "checkpoint_007",
            "checkpoints_5",
            "checkpoint_4294967296",
        ] {
            assert_eq!(checkpoint_dir_height(OsStr::new(name)), None, "'{name}' must not be recognized");
        }
    }

    #[cfg(unix)]
    #[test]
    fn does_not_recognize_non_utf8_dir_names() {
        use std::os::unix::ffi::OsStrExt;

        assert_eq!(checkpoint_dir_height(OsStr::from_bytes(b"checkpoint_5\xff")), None);
    }

    #[test]
    fn prunes_only_the_surplus_dirs_with_exact_checkpoint_names() {
        let base_dir = tempfile::tempdir().unwrap();

        let checkpoints: Vec<_> = (1..=MAX_AUTO_CHECKPOINTS as u32 + 1)
            .map(|i| base_dir.path().join(checkpoint_dir_name(i * 1000)))
            .collect();
        for checkpoint in &checkpoints {
            fs::create_dir(checkpoint).unwrap();
        }

        let renamed_checkpoint = base_dir.path().join("checkpoint_1_keep");
        fs::create_dir(&renamed_checkpoint).unwrap();
        let plain_file = base_dir.path().join("checkpoint_2");
        fs::write(&plain_file, b"").unwrap();
        // Some file systems (e.g. APFS) reject names that aren't valid UTF-8.
        #[cfg(unix)]
        let non_utf8_dir = {
            use std::os::unix::ffi::OsStrExt;

            let path = base_dir.path().join(OsStr::from_bytes(b"checkpoint_3\xff"));
            fs::create_dir(&path).is_ok().then_some(path)
        };

        prune_auto_checkpoints(base_dir.path());

        let (lowest_checkpoint, kept_checkpoints) = checkpoints.split_first().unwrap();
        assert!(!lowest_checkpoint.exists());
        for checkpoint in kept_checkpoints {
            assert!(checkpoint.is_dir());
        }
        assert!(renamed_checkpoint.is_dir());
        assert!(plain_file.is_file());
        #[cfg(unix)]
        if let Some(non_utf8_dir) = non_utf8_dir {
            assert!(non_utf8_dir.is_dir());
        }
    }
}
