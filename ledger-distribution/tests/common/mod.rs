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

//! The node process, S3 server and bucket helpers that the integration tests share.

#![allow(dead_code)]

use snarkos_ledger_distribution::Bucket;
use snarkvm::{
    ledger::{
        Ledger,
        store::{
            ConsensusStorage,
            ConsensusStore,
            StorageMode,
            helpers::{memory::ConsensusMemory, rocksdb::ConsensusDB},
        },
    },
    prelude::*,
    synthesizer::VM,
    utilities::TestRng,
};

use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder as ConnBuilder,
};
use object_store::aws::{AmazonS3, AmazonS3Builder};
use s3s::{
    S3Request,
    S3Result,
    access::{S3Access, S3AccessContext},
    auth::SimpleAuth,
    dto::DeleteObjectsInput,
    path::S3Path,
    s3_error,
    service::S3ServiceBuilder,
};
use s3s_fs::FileSystem;
use std::{
    io::BufRead,
    path::Path,
    process::Stdio,
    sync::{
        Arc,
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines},
    process::{Child, ChildStdout, Command},
};

pub type CurrentNetwork = MainnetV0;

/// The variable that gives the node process its ledger directory.
const LEDGER_DIR_VAR: &str = "LEDGER_DISTRIBUTION_TEST_LEDGER_DIR";
/// The prefix of the line the node process prints once it has written up to a height.
const NODE_HEIGHT_PREFIX: &str = "ledger-distribution-test node height";
/// The heights the node process writes up to, pausing after each: one full chunk of 50 blocks
/// and part of the next, then two full chunks and part of a third.
pub const NODE_HEIGHTS: [u32; 2] = [60, 110];

pub const BUCKET_NAME: &str = "blocks";
pub const ACCESS_KEY: &str = "access-key";
pub const SECRET_KEY: &str = "secret-key";

/// The seed of the genesis block of the node's chain, and of the forks of it.
pub const NODE_GENESIS_SEED: u64 = 1;

/// A chain, and the key and randomness that extend it.
pub struct Chain<C: ConsensusStorage<CurrentNetwork>> {
    pub ledger: Ledger<CurrentNetwork, C>,
    private_key: PrivateKey<CurrentNetwork>,
    rng: TestRng,
}

impl<C: ConsensusStorage<CurrentNetwork>> Chain<C> {
    /// Starts a chain, with its ledger in `storage`. Chains with the same `genesis_seed` start with
    /// the same genesis block, and then differ.
    pub fn new(storage: StorageMode, genesis_seed: u64) -> Self {
        let mut rng = TestRng::fixed(genesis_seed);
        let private_key = PrivateKey::<CurrentNetwork>::new(&mut rng).unwrap();
        let store =
            ConsensusStore::<CurrentNetwork, ConsensusMemory<CurrentNetwork>>::open(StorageMode::new_test(None));
        let genesis = VM::from(store.unwrap()).unwrap().genesis_beacon(&private_key, &mut rng).unwrap();
        let ledger = Ledger::load(genesis, storage).unwrap();
        Self { ledger, private_key, rng: TestRng::default() }
    }

    /// Extends the chain with empty blocks up to `height`.
    pub fn advance_to(&mut self, height: u32) {
        while self.ledger.latest_height() < height {
            let block = self
                .ledger
                .prepare_advance_to_next_beacon_block(&self.private_key, vec![], vec![], vec![], &mut self.rng)
                .unwrap();
            self.ledger.advance_to_next_block(&block).unwrap();
        }
    }
}

/// Plays the node: writes a ledger to the directory in `LEDGER_DIR_VAR`, up to each height in
/// `NODE_HEIGHTS` in turn. After each, it prints the height and waits for a line on stdin.
///
/// The ledger has to be written by another process, since snarkVM allows one open ledger
/// database per process and `LedgerReader` opens one of its own.
#[test]
#[ignore = "run as a child process by the tests that spawn a `Node`"]
fn node_writing_a_ledger() {
    let Ok(ledger_dir) = std::env::var(LEDGER_DIR_VAR) else {
        return;
    };

    let mut chain =
        Chain::<ConsensusDB<CurrentNetwork>>::new(StorageMode::Custom(ledger_dir.into(), None), NODE_GENESIS_SEED);
    let mut stdin = std::io::stdin().lock().lines();
    for height in NODE_HEIGHTS {
        chain.advance_to(height);
        println!("{NODE_HEIGHT_PREFIX} {height}");
        stdin.next();
    }
}

/// The node process, running `node_writing_a_ledger`.
pub struct Node {
    pub child: Child,
    stdout: Lines<BufReader<ChildStdout>>,
}

impl Node {
    pub fn spawn(ledger_dir: &Path) -> Self {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["common::node_writing_a_ledger", "--exact", "--ignored", "--nocapture"])
            .env(LEDGER_DIR_VAR, ledger_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap()).lines();
        Self { child, stdout }
    }

    /// Waits until the node has written up to the given height of `NODE_HEIGHTS`.
    pub async fn wait_for_height(&mut self, height: u32) {
        let expected = format!("{NODE_HEIGHT_PREFIX} {height}");
        while let Some(line) = self.stdout.next_line().await.unwrap() {
            if line == expected {
                return;
            }
        }
        panic!("The node process exited before reaching height {height}: {:?}", self.child.wait().await);
    }

    /// Lets the node write up to its next height.
    pub async fn resume(&mut self) {
        self.child.stdin.as_mut().unwrap().write_all(b"\n").await.unwrap();
    }
}

/// The requests the S3 server refuses, with an error that `object_store` does not retry.
#[derive(Default)]
pub struct S3Faults {
    /// Refuses to read the object with this key.
    pub fail_get_of: Mutex<Option<String>>,
    /// Refuses to delete a chunk's files.
    pub fail_chunk_deletes: AtomicBool,
    /// The writes and deletes that the server admitted, in order, such as `PUT v0/latest.json`.
    pub writes: Mutex<Vec<String>>,
    /// Refuses every write and delete once `writes` holds this many.
    pub max_writes: Mutex<Option<usize>>,
}

impl S3Faults {
    /// Records a write or delete, or refuses it if `max_writes` is reached.
    fn admit_write(&self, write: String) -> S3Result<()> {
        let mut writes = self.writes.lock().unwrap();
        if self.max_writes.lock().unwrap().is_some_and(|max_writes| writes.len() >= max_writes) {
            return Err(s3_error!(AccessDenied, "Refused by the test"));
        }
        writes.push(write);
        Ok(())
    }
}

/// Admits signed requests, and unsigned requests that only read an object, as a bucket whose
/// objects are public does, apart from the requests in `faults`.
struct PublicRead {
    faults: Arc<S3Faults>,
}

#[async_trait::async_trait]
impl S3Access for PublicRead {
    async fn check(&self, cx: &mut S3AccessContext<'_>) -> S3Result<()> {
        let op = cx.s3_op().name();
        if let S3Path::Object { key, .. } = cx.s3_path()
            && op == "GetObject"
            && self.faults.fail_get_of.lock().unwrap().as_deref() == Some(key.as_ref())
        {
            return Err(s3_error!(AccessDenied, "Refused by the test"));
        }
        if let S3Path::Object { key, .. } = cx.s3_path()
            && op == "PutObject"
        {
            self.faults.admit_write(format!("PUT {key}"))?;
        }
        if cx.credentials().is_some() || matches!(op, "GetObject" | "HeadObject") {
            Ok(())
        } else {
            Err(s3_error!(AccessDenied, "Signature is required"))
        }
    }

    /// The request through which `object_store` deletes objects from an S3 bucket.
    async fn delete_objects(&self, req: &mut S3Request<DeleteObjectsInput>) -> S3Result<()> {
        let deletes_chunk_file = req.input.delete.objects.iter().any(|object| object.key.contains(".blocks"));
        if deletes_chunk_file && self.faults.fail_chunk_deletes.load(Ordering::Relaxed) {
            return Err(s3_error!(AccessDenied, "Refused by the test"));
        }
        req.input.delete.objects.iter().try_for_each(|object| self.faults.admit_write(format!("DELETE {}", object.key)))
    }
}

/// Serves an S3 API that stores objects under `root`, and returns its base URL and the switches
/// that make it refuse requests.
pub async fn serve_s3(root: &Path) -> (String, Arc<S3Faults>) {
    let faults = Arc::new(S3Faults::default());
    let mut builder = S3ServiceBuilder::new(FileSystem::new(root).unwrap());
    builder.set_auth(SimpleAuth::from_single(ACCESS_KEY, SECRET_KEY));
    builder.set_access(PublicRead { faults: faults.clone() });
    let service = builder.build();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let service = service.clone();
            tokio::spawn(async move {
                let _ = ConnBuilder::new(TokioExecutor::new()).serve_connection(TokioIo::new(socket), service).await;
            });
        }
    });
    (format!("http://{addr}"), faults)
}

/// Returns the paths of the objects in the bucket, sorted.
pub async fn object_paths(bucket: &Bucket) -> Vec<String> {
    let mut paths: Vec<_> = bucket.list_files().await.unwrap().into_iter().map(|file| file.file_path).collect();
    paths.sort();
    paths
}

/// Returns the paths and contents of the objects in the bucket, sorted by path.
pub async fn objects(bucket: &Bucket) -> Vec<(String, Vec<u8>)> {
    let mut objects = Vec::new();
    for path in object_paths(bucket).await {
        let contents = bucket.get(&path).await.unwrap();
        objects.push((path, contents));
    }
    objects
}

/// Returns an S3 bucket named `name` on the server at `s3_url`, which stores its buckets under
/// `s3_root`, through `object_store` as the binary reaches it.
pub fn new_bucket(s3_root: &Path, s3_url: &str, name: &str) -> (Arc<AmazonS3>, Bucket) {
    // s3s-fs stores each bucket as a directory under its root.
    std::fs::create_dir(s3_root.join(name)).unwrap();
    let store = AmazonS3Builder::new()
        .with_endpoint(s3_url)
        .with_allow_http(true)
        .with_region("auto")
        .with_bucket_name(name)
        .with_access_key_id(ACCESS_KEY)
        .with_secret_access_key(SECRET_KEY)
        .build()
        .unwrap();
    let store = Arc::new(store);
    (store.clone(), Bucket::new(store, name))
}
