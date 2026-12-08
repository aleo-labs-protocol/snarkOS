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

use snarkos_utilities::locks::parking_lot::Mutex;
use snarkvm::{
    ledger::store::{aleo_ledger_dir, aleo_secondary_ledger_dir},
    prelude::{Ledger, Network, store::ConsensusStorage},
};

use anyhow::{Context, Result, bail};
use std::{fs, io, path::Path, sync::LazyLock};

/// The name snarkVM gives the block tree file, in the ledger folder and in a checkpoint.
const BLOCK_TREE_FILE: &str = "block_tree";

/// The name the block tree file has in the live ledger folder while it moves into a checkpoint.
/// snarkVM does not load a file of this name.
const STAGED_BLOCK_TREE_FILE: &str = "block_tree.checkpoint";

/// Held for the whole of `checkpoint_ledger`, whose callers share the two block tree files of the
/// live ledger folder.
///
/// A caller must take its backup only once it holds the lock. The block tree is written from the
/// state the ledger has at that time, so a backup taken before a wait for the lock is that much
/// older than the tree it is stored with.
static CHECKPOINT_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

/// Creates a checkpoint of `ledger` at `checkpoint_path`, which must not exist yet, and stores
/// the block tree of the ledger in it, so that a ledger restored from the checkpoint loads the
/// tree instead of rebuilding it from its blocks.
///
/// Returns an error if the checkpoint could not be created. A failure to store the block tree is
/// logged, and the checkpoint is kept.
///
/// This blocks on file I/O, and on every call to it that is already running.
pub fn checkpoint_ledger<N: Network, C: ConsensusStorage<N>>(
    ledger: &Ledger<N, C>,
    checkpoint_path: &Path,
) -> Result<()> {
    let _guard = CHECKPOINT_LOCK.lock();

    ledger.backup_database(checkpoint_path)?;

    if let Err(error) = move_block_tree_into_checkpoint(ledger, checkpoint_path, |from, to| fs::rename(from, to)) {
        warn!("Couldn't store the block tree in the checkpoint at '{}': {error}", checkpoint_path.display());
    }
    Ok(())
}

/// Writes the block tree of `ledger` and moves it into the checkpoint at `checkpoint_path`.
/// `rename_into_checkpoint` is the rename from the live ledger folder into the checkpoint.
///
/// snarkVM writes the tree only to the block tree file of the live ledger folder. On startup it
/// loads whatever file has that name, and expects it to be the one a clean shutdown wrote. A file
/// left under that name falls behind the storage as the ledger advances. After a stop that skips
/// the shutdown write, the ledger then fails to load until the file is deleted.
///
/// So the file keeps that name only from snarkVM's write to the rename that directly follows it,
/// which gives it the staged name. A stop within that time leaves the file behind. From the staged
/// name the file moves into the checkpoint, by a copy if the checkpoint is on another filesystem.
/// Every call ends by removing both names from the live ledger folder, whether it failed or not,
/// so a file that an interrupted call left under the staged name lasts until the next call.
///
/// A secondary instance has no block tree file, so its checkpoint receives none.
///
/// Returns an error if the checkpoint did not receive the block tree, or if a block tree file is
/// still in the live ledger folder.
fn move_block_tree_into_checkpoint<N: Network, C: ConsensusStorage<N>>(
    ledger: &Ledger<N, C>,
    checkpoint_path: &Path,
    rename_into_checkpoint: impl FnOnce(&Path, &Path) -> io::Result<()>,
) -> Result<()> {
    let storage_mode = ledger.vm().block_store().storage_mode();
    // The block tree files in the ledger folder of a secondary instance belong to its primary.
    if aleo_secondary_ledger_dir(N::ID, storage_mode).is_some() {
        return Ok(());
    }
    let ledger_dir = aleo_ledger_dir(N::ID, storage_mode);
    let live_path = ledger_dir.join(BLOCK_TREE_FILE);
    let staged_path = ledger_dir.join(STAGED_BLOCK_TREE_FILE);

    let stored = ledger
        .cache_block_tree()
        .context("couldn't write the block tree")
        .and_then(|()| fs::rename(&live_path, &staged_path).context("couldn't stage the block tree"))
        .and_then(|()| {
            rename_or_copy(&staged_path, &checkpoint_path.join(BLOCK_TREE_FILE), rename_into_checkpoint)
                .context("couldn't move the block tree into the checkpoint")
        });

    // A failed step can leave either file behind, and a copy leaves the staged one.
    let live_removed = remove_file_if_present(&live_path)
        .context("the ledger may fail to load after an unclean stop until that file is deleted");
    let staged_removed = remove_file_if_present(&staged_path);

    let errors: Vec<_> = [stored, live_removed, staged_removed]
        .into_iter()
        .filter_map(|result| result.err().map(|error| format!("{error:#}")))
        .collect();
    if !errors.is_empty() {
        bail!("{}", errors.join("; "));
    }
    Ok(())
}

/// Moves the file at `from` to `to` with `rename`. If `rename` reports that the two are on
/// different filesystems, copies the file instead, which leaves `from` in place.
fn rename_or_copy(from: &Path, to: &Path, rename: impl FnOnce(&Path, &Path) -> io::Result<()>) -> io::Result<()> {
    match rename(from, to) {
        Err(error) if error.kind() == io::ErrorKind::CrossesDevices => fs::copy(from, to).map(drop).inspect_err(|_| {
            let _ = fs::remove_file(to);
        }),
        result => result,
    }
}

/// Removes the file at `path`, if there is one.
fn remove_file_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            bail!("couldn't remove '{}': {error}", path.display())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use snarkvm::{
        ledger::{
            store::{StorageMode, helpers::rocksdb::ConsensusDB},
            test_helpers::sample_genesis_committee,
        },
        prelude::{MainnetV0, PrivateKey, TestRng},
    };

    use std::{
        env,
        path::PathBuf,
        process::{Command, Stdio},
        thread,
        time::{Duration, Instant},
    };

    type CurrentNetwork = MainnetV0;
    type DbLedger = Ledger<CurrentNetwork, ConsensusDB<CurrentNetwork>>;

    /// A ledger in the test storage mode, its live ledger folder, and a folder for its checkpoints.
    struct TestLedger {
        ledger: DbLedger,
        live_dir: PathBuf,
        checkpoints: tempfile::TempDir,
    }

    impl TestLedger {
        /// Returns a ledger at `height`.
        fn new(height: u32) -> Self {
            let (private_keys, genesis) = sample_genesis_committee();
            let storage_mode = StorageMode::new_test(None);
            let live_dir = aleo_ledger_dir(CurrentNetwork::ID, &storage_mode);
            let ledger = DbLedger::load(genesis, storage_mode).unwrap();
            advance(&ledger, &private_keys[0], height);
            Self { ledger, live_dir, checkpoints: tempfile::tempdir().unwrap() }
        }

        /// Returns the contents of the block tree file that snarkVM writes for the ledger, and
        /// removes that file from the live ledger folder.
        fn block_tree(&self) -> Vec<u8> {
            let live_path = self.live_dir.join(BLOCK_TREE_FILE);
            self.ledger.cache_block_tree().unwrap();
            let block_tree = fs::read(&live_path).unwrap();
            fs::remove_file(live_path).unwrap();
            block_tree
        }

        /// Asserts that the live ledger folder holds a block tree file under neither name.
        fn assert_no_block_tree_file_in_live_dir(&self) {
            for name in [BLOCK_TREE_FILE, STAGED_BLOCK_TREE_FILE] {
                assert!(!self.live_dir.join(name).exists(), "'{name}' is in the live ledger folder");
            }
        }
    }

    /// Advances the ledger to `height` with empty blocks.
    fn advance(ledger: &DbLedger, private_key: &PrivateKey<CurrentNetwork>, height: u32) {
        let rng = &mut TestRng::default();
        while ledger.latest_height() < height {
            let block = ledger.prepare_advance_to_next_beacon_block(private_key, vec![], vec![], vec![], rng).unwrap();
            ledger.advance_to_next_block(&block).unwrap();
        }
    }

    /// A rename that fails the way one between two filesystems does.
    fn cross_device_rename(_from: &Path, _to: &Path) -> io::Result<()> {
        Err(io::ErrorKind::CrossesDevices.into())
    }

    #[test]
    fn checkpoint_receives_the_block_tree() {
        let test = TestLedger::new(3);
        let block_tree = test.block_tree();

        for name in ["first", "second"] {
            let checkpoint = test.checkpoints.path().join(name);
            checkpoint_ledger(&test.ledger, &checkpoint).unwrap();
            // snarkVM rebuilds the tree without an error if the file fails to load, so compare the contents.
            assert_eq!(fs::read(checkpoint.join(BLOCK_TREE_FILE)).unwrap(), block_tree);
            test.assert_no_block_tree_file_in_live_dir();
        }
    }

    #[test]
    fn checkpoint_on_another_filesystem_receives_a_copy_of_the_block_tree() {
        let test = TestLedger::new(3);
        let block_tree = test.block_tree();
        let checkpoint = test.checkpoints.path().join("checkpoint");
        fs::create_dir(&checkpoint).unwrap();

        move_block_tree_into_checkpoint(&test.ledger, &checkpoint, cross_device_rename).unwrap();
        assert_eq!(fs::read(checkpoint.join(BLOCK_TREE_FILE)).unwrap(), block_tree);
        test.assert_no_block_tree_file_in_live_dir();
    }

    #[test]
    fn block_tree_leaves_the_live_ledger_folder_when_the_checkpoint_cannot_receive_it() {
        let test = TestLedger::new(0);
        let missing_checkpoint = test.checkpoints.path().join("missing");
        let assert_failed = |result: Result<()>| {
            let error = result.unwrap_err().to_string();
            assert!(error.contains("couldn't move the block tree into the checkpoint"), "{error}");
            assert!(!missing_checkpoint.exists());
            test.assert_no_block_tree_file_in_live_dir();
        };

        // The rename fails.
        assert_failed(move_block_tree_into_checkpoint(&test.ledger, &missing_checkpoint, |from, to| {
            fs::rename(from, to)
        }));
        // The copy fails.
        assert_failed(move_block_tree_into_checkpoint(&test.ledger, &missing_checkpoint, cross_device_rename));
    }

    #[test]
    fn rename_error_other_than_a_cross_device_one_is_returned_without_a_copy() {
        let dir = tempfile::tempdir().unwrap();
        let (from, to) = (dir.path().join("from"), dir.path().join("to"));
        fs::write(&from, "block tree").unwrap();

        let error = rename_or_copy(&from, &to, |_, _| Err(io::ErrorKind::PermissionDenied.into())).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(!to.exists());
    }

    #[test]
    fn error_names_the_failed_step_and_the_file_that_could_not_be_removed() {
        let test = TestLedger::new(0);
        let checkpoint = test.checkpoints.path().join("missing");
        // A folder under the staged name makes the staging rename fail, and cannot be removed as a file.
        let staged_path = test.live_dir.join(STAGED_BLOCK_TREE_FILE);
        fs::create_dir(&staged_path).unwrap();

        let error = move_block_tree_into_checkpoint(&test.ledger, &checkpoint, |from, to| fs::rename(from, to))
            .unwrap_err()
            .to_string();
        assert!(error.contains("couldn't stage the block tree"), "{error}");
        assert!(error.contains(&format!("couldn't remove '{}'", staged_path.display())), "{error}");
        assert!(!test.live_dir.join(BLOCK_TREE_FILE).exists());
    }

    #[test]
    fn staged_block_tree_of_an_interrupted_call_is_removed_by_the_next_call() {
        let test = TestLedger::new(3);
        let block_tree = test.block_tree();
        let staged_path = test.live_dir.join(STAGED_BLOCK_TREE_FILE);

        // A call that stores the block tree.
        fs::write(&staged_path, "left by an interrupted call").unwrap();
        let checkpoint = test.checkpoints.path().join("checkpoint");
        checkpoint_ledger(&test.ledger, &checkpoint).unwrap();
        assert_eq!(fs::read(checkpoint.join(BLOCK_TREE_FILE)).unwrap(), block_tree);
        test.assert_no_block_tree_file_in_live_dir();

        // A call that fails to store it.
        fs::write(&staged_path, "left by an interrupted call").unwrap();
        let missing_checkpoint = test.checkpoints.path().join("missing");
        let rename = |from: &Path, to: &Path| fs::rename(from, to);
        assert!(move_block_tree_into_checkpoint(&test.ledger, &missing_checkpoint, rename).is_err());
        test.assert_no_block_tree_file_in_live_dir();
    }

    /// Tests that a ledger loads after a checkpoint, more blocks, and a stop that does not drop the
    /// ledger, and that the checkpoint loads as a ledger too.
    ///
    /// Each load runs in a process of its own: a database outside of the test storage mode stays
    /// open until its process exits, and the first process must be killed.
    #[test]
    fn ledger_loads_after_a_checkpoint_and_an_unclean_stop() {
        const ROLE: &str = "CHECKPOINT_TEST_ROLE";
        const DIR: &str = "CHECKPOINT_TEST_DIR";
        const CHECKPOINT_HEIGHT: u32 = 3;
        const TIP: u32 = 6;
        /// How long the parent waits for the process that it then kills to reach `TIP`.
        const READY_TIMEOUT: Duration = Duration::from_secs(240);

        if let Ok(role) = env::var(ROLE) {
            let dir = PathBuf::from(env::var(DIR).unwrap());
            let (ledger_dir, checkpoint) = (dir.join("ledger"), dir.join("checkpoint"));
            let (private_keys, genesis) = sample_genesis_committee();
            let load = |path: PathBuf| DbLedger::load(genesis.clone(), StorageMode::Custom(path, None)).unwrap();
            match role.as_str() {
                "checkpoint" => {
                    let ledger = load(ledger_dir);
                    advance(&ledger, &private_keys[0], CHECKPOINT_HEIGHT);
                    checkpoint_ledger(&ledger, &checkpoint).unwrap();
                    advance(&ledger, &private_keys[0], TIP);
                    // Tell the parent that this process can be killed, and keep the ledger alive until then.
                    fs::write(dir.join("ready"), []).unwrap();
                    loop {
                        thread::park();
                    }
                }
                "reload" => assert_eq!(load(ledger_dir).latest_height(), TIP),
                "restore" => {
                    assert!(checkpoint.join(BLOCK_TREE_FILE).is_file());
                    assert_eq!(load(checkpoint).latest_height(), CHECKPOINT_HEIGHT);
                }
                role => panic!("unknown role '{role}'"),
            }
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        // The test harness names a test by its path inside the crate.
        let test_name = format!(
            "{}::ledger_loads_after_a_checkpoint_and_an_unclean_stop",
            module_path!().split_once("::").unwrap().1
        );
        let command = |role: &str| {
            let mut command = Command::new(env::current_exe().unwrap());
            command.args([&test_name, "--exact", "--nocapture"]).env(ROLE, role).env(DIR, dir.path());
            command
        };

        let mut child = command("checkpoint").stdout(Stdio::null()).spawn().unwrap();
        let deadline = Instant::now() + READY_TIMEOUT;
        let failure = loop {
            if dir.path().join("ready").exists() {
                break None;
            }
            if let Some(status) = child.try_wait().unwrap() {
                break Some(format!("exited early: {status}"));
            }
            if Instant::now() > deadline {
                break Some(format!("was not ready within {READY_TIMEOUT:?}"));
            }
            thread::sleep(Duration::from_millis(50));
        };
        // Kill and reap the process before any panic, so that a failed test leaves no process behind.
        let _ = child.kill();
        child.wait().unwrap();
        if let Some(failure) = failure {
            panic!("the checkpoint process {failure}");
        }

        for role in ["reload", "restore"] {
            let output = command(role).output().unwrap();
            assert!(
                output.status.success(),
                "{role} failed: {}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            // A process that ran no test exits with success too.
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"), "{role} did not run");
        }
    }
}
