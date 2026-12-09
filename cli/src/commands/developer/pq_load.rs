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

//! Load-test tools for proofs of post-quantum size: pad proved transactions, prove a pool of
//! `transfer_public` transactions for a development network, submit them at a target rate with
//! padding applied at submit time, and measure the blocks that result.

use crate::helpers::dev::get_development_key;

use snarkvm::{
    console::{network::Network, program::StatePath, types::Field},
    ledger::{
        Block,
        Transaction,
        authority::Authority,
        query::QueryTrait,
        store::{ConsensusStore, StorageMode, helpers::memory::ConsensusMemory},
    },
    prelude::{Address, ConsensusVersion, FromBytes, One, PrivateKey, ToBytes, VM, Value},
    synthesizer::snark::pq_padding::PaddingKind,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::{Parser, ValueEnum};
use rand::SeedableRng;
use rand_chacha::ChaChaRng;
use rayon::prelude::*;
use std::{
    collections::HashMap,
    fs::File,
    io::{BufRead, BufReader, BufWriter, Write},
    path::PathBuf,
    str::FromStr,
    sync::{
        Arc,
        Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Load-test tools for proofs of post-quantum size.
#[derive(Debug, Parser)]
pub struct PqLoad {
    #[clap(subcommand)]
    command: PqLoadCommand,
}

#[derive(Debug, Parser)]
enum PqLoadCommand {
    /// Pad the execution and fee proofs of proved transactions, read as JSON lines, to the given sizes.
    Pad(Pad),
    /// Prove a pool of distinct `transfer_public` transactions for a development network, and the
    /// transactions that fund their senders.
    Prove(Prove),
    /// Submit a pool of transactions to nodes at a target rate, padding each at submit time.
    Submit(Submit),
    /// Measure the blocks of a range: sizes, transactions and proof bytes, and which submitted
    /// transactions they confirm.
    Measure(Measure),
}

/// How the padding is filled. Field elements pass both decode modes of the nodes; random bytes pass
/// only `PQ_PROOF_PADDING_DECODE=none`.
#[derive(Copy, Clone, Debug, ValueEnum)]
enum Kind {
    Field,
    Bytes,
}

impl From<Kind> for PaddingKind {
    fn from(kind: Kind) -> Self {
        match kind {
            Kind::Field => PaddingKind::Field,
            Kind::Bytes => PaddingKind::Bytes,
        }
    }
}

/// The padding to apply: the size each proof is padded to, and how the padding is filled.
#[derive(Debug, clap::Args)]
struct PaddingArgs {
    /// The size, in bytes, to pad each execution proof to. Zero leaves it unpadded.
    #[clap(long, default_value_t = 0)]
    execution_proof_size: usize,
    /// The size, in bytes, to pad each fee proof to. Zero leaves it unpadded.
    #[clap(long, default_value_t = 0)]
    fee_proof_size: usize,
    /// How the padding is filled.
    #[clap(long, value_enum, default_value_t = Kind::Field)]
    kind: Kind,
}

impl PaddingArgs {
    /// Pads the transaction's proofs.
    fn pad<N: Network>(&self, transaction: &Transaction<N>, rng: &mut ChaChaRng) -> Result<Transaction<N>> {
        transaction.with_padded_proofs(self.execution_proof_size, self.fee_proof_size, self.kind.into(), rng)
    }
}

impl PqLoad {
    pub fn parse<N: Network>(self) -> Result<String> {
        match self.command {
            PqLoadCommand::Pad(command) => command.run::<N>(),
            PqLoadCommand::Prove(command) => command.run::<N>(),
            PqLoadCommand::Submit(command) => command.run::<N>(),
            PqLoadCommand::Measure(command) => command.run::<N>(),
        }
    }
}

/// Reads transactions from a file of JSON lines, one transaction per line.
fn read_transactions<N: Network>(path: &PathBuf) -> Result<Vec<Transaction<N>>> {
    let file = File::open(path).with_context(|| format!("Failed to open '{}'", path.display()))?;
    let lines = BufReader::new(file).lines().collect::<std::io::Result<Vec<_>>>()?;
    lines
        .par_iter()
        .filter(|line| !line.trim().is_empty())
        .map(|line| Transaction::from_str(line.trim()).map_err(|e| anyhow!("Invalid transaction: {e}")))
        .collect()
}

#[derive(Debug, Parser)]
struct Pad {
    /// A file of proved transactions as JSON lines, as `tx_submitter` reads them. `-` reads stdin.
    #[clap(long)]
    input: String,
    /// The file to write the padded transactions to, as JSON lines. `-` writes stdout.
    #[clap(long)]
    output: String,
    #[clap(flatten)]
    padding: PaddingArgs,
    /// The seed of the padding's randomness. By default it is random.
    #[clap(long)]
    seed: Option<u64>,
}

impl Pad {
    fn run<N: Network>(self) -> Result<String> {
        let reader: Box<dyn BufRead> = match self.input.as_str() {
            "-" => Box::new(BufReader::new(std::io::stdin())),
            path => Box::new(BufReader::new(File::open(path).with_context(|| format!("Failed to open '{path}'"))?)),
        };
        let mut writer: Box<dyn Write> = match self.output.as_str() {
            "-" => Box::new(BufWriter::new(std::io::stdout())),
            path => Box::new(BufWriter::new(File::create(path).with_context(|| format!("Failed to create '{path}'"))?)),
        };
        let mut rng = match self.seed {
            Some(seed) => ChaChaRng::seed_from_u64(seed),
            None => ChaChaRng::from_rng(&mut rand::rng()),
        };
        let mut count = 0usize;
        for line in reader.lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let transaction = Transaction::<N>::from_str(line.trim())?;
            let padded = self.padding.pad(&transaction, &mut rng)?;
            writeln!(writer, "{padded}")?;
            count += 1;
        }
        writer.flush()?;
        Ok(format!("Padded {count} transactions"))
    }
}

/// A query for proving against a development network without contacting it: the state root is the
/// fixed genesis state root, `Field::one()`, which a `dev-network` ledger accepts at every height, and
/// the block height is given. Transactions with input records cannot be proved with it.
struct DevGenesisQuery {
    height: u32,
}

#[async_trait::async_trait(?Send)]
impl<N: Network> QueryTrait<N> for DevGenesisQuery {
    fn current_state_root(&self) -> Result<N::StateRoot> {
        Ok(Field::<N>::one().into())
    }

    async fn current_state_root_async(&self) -> Result<N::StateRoot> {
        QueryTrait::<N>::current_state_root(self)
    }

    fn get_state_path_for_commitment(&self, _commitment: &Field<N>) -> Result<StatePath<N>> {
        bail!("The development genesis query has no state paths")
    }

    async fn get_state_path_for_commitment_async(&self, commitment: &Field<N>) -> Result<StatePath<N>> {
        self.get_state_path_for_commitment(commitment)
    }

    fn get_state_paths_for_commitments(&self, commitments: &[Field<N>]) -> Result<Vec<StatePath<N>>> {
        // A transaction without input records asks for no state paths.
        ensure!(commitments.is_empty(), "The development genesis query has no state paths");
        Ok(Vec::new())
    }

    async fn get_state_paths_for_commitments_async(&self, commitments: &[Field<N>]) -> Result<Vec<StatePath<N>>> {
        self.get_state_paths_for_commitments(commitments)
    }

    fn current_block_height(&self) -> Result<u32> {
        Ok(self.height)
    }

    async fn current_block_height_async(&self) -> Result<u32> {
        QueryTrait::<N>::current_block_height(self)
    }
}

/// Returns the private key of the `index`-th extra sender for the given seed.
fn extra_sender_key<N: Network>(seed: u64, index: usize) -> Result<PrivateKey<N>> {
    let mut rng = ChaChaRng::seed_from_u64(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(index as u64));
    PrivateKey::new(&mut rng)
}

#[derive(Debug, Parser)]
struct Prove {
    /// The file to write the pool of load transactions to, as JSON lines.
    #[clap(long)]
    output: PathBuf,
    /// The file to write the funding transactions to, as JSON lines: one `transfer_public` from a
    /// validator to each extra sender. Submit them, and wait for them to confirm, before the pool.
    #[clap(long)]
    funding_output: PathBuf,
    /// The number of load transactions to prove.
    #[clap(long)]
    count: usize,
    /// The number of validators of the development network. Their keys are funded at genesis and send too.
    #[clap(long, default_value_t = 4)]
    dev_num_validators: u16,
    /// The number of extra senders, funded by the funding transactions.
    #[clap(long, default_value_t = 12)]
    extra_senders: usize,
    /// The microcredits each funding transaction sends.
    #[clap(long, default_value_t = 1_000_000_000_000)]
    fund_amount: u64,
    /// The block height to prove at. It selects the consensus version, and so the Varuna version and the
    /// fee. The network must have reached the same consensus version when the transactions are submitted.
    #[clap(long, default_value_t = 100)]
    height: u32,
    /// The seed for the extra senders' keys and the proofs' randomness.
    #[clap(long, default_value_t = 1)]
    seed: u64,
    /// The number of transactions proved at once. By default, a quarter of the cores.
    #[clap(long)]
    jobs: Option<usize>,
}

impl Prove {
    fn run<N: Network>(self) -> Result<String> {
        if !cfg!(feature = "dev-network") {
            eprintln!("Warning: this build lacks `dev-network`, so --height maps to mainnet consensus versions.");
        }
        let consensus_version = N::CONSENSUS_VERSION(self.height)?;
        ensure!(
            consensus_version >= ConsensusVersion::V21,
            "Height {} is at {consensus_version:?}; prove at a height of Varuna V3 (V21 or later)",
            self.height
        );
        let validators = (0..self.dev_num_validators).map(get_development_key::<N>).collect::<Result<Vec<_>>>()?;
        let extras =
            (0..self.extra_senders).map(|i| extra_sender_key::<N>(self.seed, i)).collect::<Result<Vec<_>>>()?;
        let senders = validators.iter().chain(extras.iter()).cloned().collect::<Vec<_>>();
        let addresses = senders.iter().map(Address::try_from).collect::<Result<Vec<_>>>()?;

        println!("Loading the VM...");
        let store = ConsensusStore::<N, ConsensusMemory<N>>::open(StorageMode::new_test(None))?;
        let vm = VM::from(store)?;
        let query = DevGenesisQuery { height: self.height };
        let prove =
            |private_key: &PrivateKey<N>, recipient: Address<N>, amount: u64, seed: u64| -> Result<Transaction<N>> {
                let mut rng = ChaChaRng::seed_from_u64(seed);
                let inputs = [Value::from_str(&recipient.to_string())?, Value::from_str(&format!("{amount}u64"))?];
                vm.execute(
                    private_key,
                    ("credits.aleo", "transfer_public"),
                    inputs.into_iter(),
                    None,
                    0,
                    Some(&query),
                    &mut rng,
                )
                .map_err(|e| anyhow!("Failed to prove a transfer: {e}"))
            };

        let jobs = self.jobs.unwrap_or_else(|| (num_cpus::get() / 4).max(1));
        let pool = rayon::ThreadPoolBuilder::new().num_threads(jobs).build()?;
        let start = Instant::now();

        // Prove the funding transactions: a validator funds each extra sender.
        let funding = pool.install(|| {
            (0..extras.len())
                .into_par_iter()
                .map(|i| {
                    let funder = &validators[i % validators.len()];
                    prove(funder, addresses[validators.len() + i], self.fund_amount, self.seed ^ (1 << 63) ^ i as u64)
                })
                .collect::<Result<Vec<_>>>()
        })?;
        let mut writer = BufWriter::new(File::create(&self.funding_output)?);
        for transaction in &funding {
            writeln!(writer, "{transaction}")?;
        }
        writer.flush()?;

        // Prove the load transactions, each sending 1 microcredit to the next sender.
        let writer = Mutex::new(BufWriter::new(File::create(&self.output)?));
        let done = AtomicUsize::new(0);
        pool.install(|| {
            (0..self.count).into_par_iter().try_for_each(|j| -> Result<()> {
                let sender = &senders[j % senders.len()];
                let recipient = addresses[(j + 1) % senders.len()];
                let transaction =
                    prove(sender, recipient, 1, self.seed.wrapping_mul(1_000_003).wrapping_add(j as u64))?;
                writeln!(writer.lock().map_err(|_| anyhow!("Poisoned writer"))?, "{transaction}")?;
                let done = done.fetch_add(1, Ordering::Relaxed) + 1;
                if done.is_multiple_of(100) {
                    println!("Proved {done}/{} in {:.0?}", self.count, start.elapsed());
                }
                Ok(())
            })
        })?;
        writer.into_inner().map_err(|_| anyhow!("Poisoned writer"))?.flush()?;
        Ok(format!(
            "Proved {} funding and {} load transactions from {} senders at height {} ({consensus_version:?}) in {:.0?}",
            funding.len(),
            self.count,
            senders.len(),
            self.height,
            start.elapsed()
        ))
    }
}

/// The largest REST response `measure` reads: a block's JSON.
const MAX_RESPONSE_BYTES: u64 = 1 << 30;

/// Returns the endpoint of `route` under a node's REST base URL, for the network `N`.
fn endpoint<N: Network>(base: &str, route: &str) -> String {
    format!("{}/v2/{}/{route}", base.trim_end_matches('/'), N::SHORT_NAME)
}

/// Returns the milliseconds since the Unix epoch.
fn unix_millis() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or_default()
}

/// Posts a transaction, as JSON, to a node. Returns the HTTP status.
fn post_transaction(agent: &ureq::Agent, url: &str, json: &str) -> Result<u16> {
    let response =
        agent.post(url).header("content-type", "application/json").send(json).map_err(|e| anyhow!("{url}: {e}"))?;
    Ok(response.status().as_u16())
}

/// Returns `true` if the node has the transaction in a block.
fn is_confirmed<N: Network>(agent: &ureq::Agent, base: &str, id: &N::TransactionID) -> bool {
    agent
        .get(&endpoint::<N>(base, &format!("transaction/confirmed/{id}")))
        .call()
        .is_ok_and(|response| response.status().is_success())
}

#[derive(Debug, Parser)]
struct Submit {
    /// The pool of load transactions, as JSON lines.
    #[clap(long)]
    pool: PathBuf,
    /// Funding transactions, as JSON lines, to submit unpadded and wait for before the load.
    #[clap(long)]
    funding: Option<PathBuf>,
    /// The REST base URLs of the nodes to submit to, comma-separated, e.g. `http://127.0.0.1:3030`.
    /// Transactions go to them in turn.
    #[clap(long, value_delimiter = ',', required = true)]
    endpoints: Vec<String>,
    /// The target rate, in transactions per second.
    #[clap(long)]
    tps: f64,
    /// How long to submit for, in seconds. The pool must hold `tps × duration` transactions.
    #[clap(long)]
    duration: u64,
    /// The first transaction of the pool to submit.
    #[clap(long, default_value_t = 0)]
    skip: usize,
    #[clap(flatten)]
    padding: PaddingArgs,
    /// The file to log each submission to, as CSV.
    #[clap(long)]
    log: PathBuf,
    /// The number of threads that pad transactions ahead of the schedule.
    #[clap(long, default_value_t = 4)]
    padders: usize,
    /// The number of submissions in flight at once.
    #[clap(long, default_value_t = 16)]
    connections: usize,
}

/// A padded transaction, ready to submit.
struct Prepared {
    index: usize,
    id: String,
    size: usize,
    json: String,
}

impl Submit {
    fn run<N: Network>(self) -> Result<String> {
        ensure!(self.tps > 0.0, "The rate must be positive");
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(60)))
            .build()
            .into();

        if let Some(funding) = &self.funding {
            let transactions = read_transactions::<N>(funding)?;
            let base = &self.endpoints[0];
            for transaction in &transactions {
                let status =
                    post_transaction(&agent, &endpoint::<N>(base, "transaction/broadcast"), &transaction.to_string())?;
                ensure!(status < 300, "Funding transaction '{}' was refused with status {status}", transaction.id());
            }
            println!("Submitted {} funding transactions; waiting for them to confirm...", transactions.len());
            let deadline = Instant::now() + Duration::from_secs(300);
            let mut pending = transactions.iter().map(|t| t.id()).collect::<Vec<_>>();
            while !pending.is_empty() {
                ensure!(Instant::now() < deadline, "{} funding transactions did not confirm in 300 s", pending.len());
                std::thread::sleep(Duration::from_secs(2));
                pending.retain(|id| !is_confirmed::<N>(&agent, base, id));
            }
            println!("The funding transactions are confirmed.");
        }

        let total = (self.tps * self.duration as f64).round() as usize;
        let pool = read_transactions::<N>(&self.pool)?;
        ensure!(
            pool.len() >= self.skip + total,
            "The pool holds {} transactions; {} from {} are needed",
            pool.len(),
            total,
            self.skip
        );
        let pool = Arc::new(pool.into_iter().skip(self.skip).take(total).collect::<Vec<_>>());

        // Pad ahead of the schedule, into a bounded channel, in submission order.
        let (prepared_sender, prepared_receiver) = mpsc::sync_channel::<Result<Prepared>>(self.padders * 8);
        let next = Arc::new(AtomicUsize::new(0));
        let reorder = Arc::new(Mutex::new((0usize, HashMap::<usize, Result<Prepared>>::new())));
        let padding = Arc::new(self.padding);
        for padder in 0..self.padders {
            let (pool, next, reorder, padding, prepared_sender) =
                (pool.clone(), next.clone(), reorder.clone(), padding.clone(), prepared_sender.clone());
            std::thread::spawn(move || {
                let mut rng = ChaChaRng::from_rng(&mut rand::rng());
                let _ = padder;
                loop {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some(transaction) = pool.get(index) else { break };
                    let prepared = padding.pad(transaction, &mut rng).and_then(|padded| {
                        Ok(Prepared {
                            index,
                            id: padded.id().to_string(),
                            size: padded.to_bytes_le()?.len(),
                            json: padded.to_string(),
                        })
                    });
                    // Hand the results over in index order.
                    let mut reorder = match reorder.lock() {
                        Ok(reorder) => reorder,
                        Err(_) => break,
                    };
                    reorder.1.insert(index, prepared);
                    loop {
                        let next_index = reorder.0;
                        let Some(prepared) = reorder.1.remove(&next_index) else { break };
                        reorder.0 += 1;
                        if prepared_sender.send(prepared).is_err() {
                            return;
                        }
                    }
                }
            });
        }
        drop(prepared_sender);

        // Submit on schedule, with a bounded number in flight.
        let log = Arc::new(Mutex::new(BufWriter::new(File::create(&self.log)?)));
        writeln!(
            log.lock().map_err(|_| anyhow!("Poisoned log"))?,
            "index,id,bytes,scheduled_ms,sent_ms,done_ms,endpoint,status"
        )?;
        let (job_sender, job_receiver) = mpsc::sync_channel::<(Prepared, u128, String)>(self.connections);
        let job_receiver = Arc::new(Mutex::new(job_receiver));
        let failures = Arc::new(AtomicUsize::new(0));
        let mut workers = Vec::new();
        for _ in 0..self.connections {
            let (agent, job_receiver, log, failures) =
                (agent.clone(), job_receiver.clone(), log.clone(), failures.clone());
            workers.push(std::thread::spawn(move || {
                loop {
                    let job = match job_receiver.lock() {
                        Ok(receiver) => receiver.recv(),
                        Err(_) => break,
                    };
                    let Ok((prepared, scheduled_ms, base)) = job else { break };
                    let sent_ms = unix_millis();
                    let status = match post_transaction(
                        &agent,
                        &endpoint::<N>(&base, "transaction/broadcast"),
                        &prepared.json,
                    ) {
                        Ok(status) => status,
                        Err(error) => {
                            eprintln!("Failed to submit '{}': {error}", prepared.id);
                            0
                        }
                    };
                    if !(200..300).contains(&status) {
                        failures.fetch_add(1, Ordering::Relaxed);
                    }
                    if let Ok(mut log) = log.lock() {
                        let _ = writeln!(
                            log,
                            "{},{},{},{scheduled_ms},{sent_ms},{},{base},{status}",
                            prepared.index,
                            prepared.id,
                            prepared.size,
                            unix_millis()
                        );
                    }
                }
            }));
        }

        let start = Instant::now();
        let start_ms = unix_millis();
        let interval = Duration::from_secs_f64(1.0 / self.tps);
        let mut late = 0usize;
        let mut bytes = 0usize;
        for (k, prepared) in prepared_receiver.iter().enumerate() {
            let prepared = prepared?;
            let due = start + interval.mul_f64(k as f64);
            match due.checked_duration_since(Instant::now()) {
                Some(wait) => std::thread::sleep(wait),
                None if Instant::now().duration_since(due) > interval => late += 1,
                None => (),
            }
            bytes += prepared.size;
            let scheduled_ms = start_ms + due.duration_since(start).as_millis();
            let base = self.endpoints[k % self.endpoints.len()].clone();
            job_sender.send((prepared, scheduled_ms, base)).map_err(|_| anyhow!("The submitters stopped"))?;
        }
        drop(job_sender);
        for worker in workers {
            let _ = worker.join();
        }
        log.lock().map_err(|_| anyhow!("Poisoned log"))?.flush()?;
        let elapsed = start.elapsed().as_secs_f64();
        Ok(format!(
            "Submitted {total} transactions ({:.1} MB) in {elapsed:.1} s ({:.2} TPS); {} were refused or failed, {late} were sent over one interval late",
            bytes as f64 / 1e6,
            total as f64 / elapsed,
            failures.load(Ordering::Relaxed),
        ))
    }
}

#[derive(Debug, Parser)]
struct Measure {
    /// The REST base URL of the node to read blocks from, e.g. `http://127.0.0.1:3030`.
    #[clap(long)]
    endpoint: String,
    /// The first block height to measure.
    #[clap(long)]
    from: u32,
    /// The last block height to measure. By default, the latest.
    #[clap(long)]
    to: Option<u32>,
    /// A submission log written by `submit`, to count how many submitted transactions confirmed.
    #[clap(long)]
    submitted: Option<PathBuf>,
    /// The file to write a row per block to, as CSV.
    #[clap(long)]
    output: PathBuf,
}

impl Measure {
    fn run<N: Network>(self) -> Result<String> {
        let agent: ureq::Agent =
            ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(120))).build().into();
        let get = |route: &str| -> Result<String> {
            let url = endpoint::<N>(&self.endpoint, route);
            agent
                .get(&url)
                .call()
                .map_err(|e| anyhow!("{url}: {e}"))?
                .body_mut()
                .with_config()
                // A padded block's JSON exceeds ureq's default limit of 10 MiB.
                .limit(MAX_RESPONSE_BYTES)
                .read_to_string()
                .map_err(|e| anyhow!("{url}: {e}"))
        };
        let to = match self.to {
            Some(to) => to,
            None => get("block/height/latest")?.trim().parse()?,
        };
        ensure!(to >= self.from, "The range is empty");

        let mut writer = BufWriter::new(File::create(&self.output)?);
        writeln!(
            writer,
            "height,round,timestamp,block_bytes,authority_bytes,transactions_bytes,transactions,rejected,aborted,proof_bytes,padding_bytes,certificates"
        )?;
        // Maps each confirmed transaction's original ID to whether it was accepted.
        let mut confirmed = HashMap::new();
        let (mut sizes, mut timestamps, mut total_transactions, mut total_proof_bytes) =
            (vec![], vec![], 0usize, 0usize);
        for height in self.from..=to {
            let block = Block::<N>::from_str(&get(&format!("block/{height}"))?)?;
            let block_bytes = block.to_bytes_le()?.len();
            // Ensure the block decodes from its own bytes, as a syncing node reads it.
            Block::<N>::read_le(&block.to_bytes_le()?[..])?;
            let authority_bytes = block.authority().to_bytes_le()?.len();
            let transactions_bytes = block.transactions().to_bytes_le()?.len();
            let (mut proof_bytes, mut padding_bytes) = (0usize, 0usize);
            for transaction in block.transactions().iter() {
                confirmed.insert(transaction.to_unconfirmed_transaction_id()?.to_string(), transaction.is_accepted());
                let proofs = transaction
                    .execution()
                    .and_then(|execution| execution.proof())
                    .into_iter()
                    .chain(transaction.fee_transition().and_then(|fee| fee.proof().cloned()).as_ref())
                    .map(|proof| Ok((proof.to_bytes_le()?.len(), proof.padding_size_in_bytes())))
                    .collect::<Result<Vec<_>>>()?;
                for (size, padding) in proofs {
                    proof_bytes += size;
                    padding_bytes += padding;
                }
            }
            let certificates = match block.authority() {
                Authority::Quorum(subdag) => subdag.certificates().count(),
                Authority::Beacon(_) => 0,
            };
            writeln!(
                writer,
                "{height},{},{},{block_bytes},{authority_bytes},{transactions_bytes},{},{},{},{proof_bytes},{padding_bytes},{certificates}",
                block.round(),
                block.timestamp(),
                block.transactions().len(),
                block.transactions().iter().filter(|transaction| transaction.is_rejected()).count(),
                block.aborted_transaction_ids().len(),
            )?;
            sizes.push(block_bytes);
            timestamps.push(block.timestamp());
            total_transactions += block.transactions().len();
            total_proof_bytes += proof_bytes;
        }
        writer.flush()?;

        let blocks = sizes.len();
        let span =
            (timestamps.last().copied().unwrap_or_default() - timestamps.first().copied().unwrap_or_default()).max(1);
        let max_window = sizes.windows(5.min(blocks)).map(|w| w.iter().sum::<usize>()).max().unwrap_or_default();
        let mut summary = format!(
            "{blocks} blocks over {span} s ({:.2} s per block): {total_transactions} transactions ({:.2} TPS), {:.1} MB of blocks, {:.1} MB of proofs; largest block {:.2} MB; largest 5 consecutive blocks {:.2} MiB",
            span as f64 / (blocks.max(2) - 1) as f64,
            total_transactions as f64 / span as f64,
            sizes.iter().sum::<usize>() as f64 / 1e6,
            total_proof_bytes as f64 / 1e6,
            sizes.iter().max().copied().unwrap_or_default() as f64 / 1e6,
            max_window as f64 / (1024.0 * 1024.0),
        );
        if let Some(submitted) = &self.submitted {
            let file = File::open(submitted)?;
            let ids = BufReader::new(file)
                .lines()
                .skip(1)
                .filter_map(|line| line.ok()?.split(',').nth(1).map(str::to_string))
                .collect::<Vec<_>>();
            let accepted = ids.iter().filter(|id| confirmed.get(*id) == Some(&true)).count();
            let rejected = ids.iter().filter(|id| confirmed.get(*id) == Some(&false)).count();
            summary.push_str(&format!(
                "; of {} submitted transactions, {accepted} were accepted and {rejected} rejected in the range",
                ids.len()
            ));
        }
        Ok(summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use snarkvm::prelude::MainnetV0;
    use std::collections::HashSet;

    type CurrentNetwork = MainnetV0;

    #[test]
    fn extra_sender_keys_are_distinct_and_deterministic() {
        let keys = (0..8).map(|i| extra_sender_key::<CurrentNetwork>(1, i).unwrap()).collect::<Vec<_>>();
        assert_eq!(keys.iter().map(|k| k.to_string()).collect::<HashSet<_>>().len(), 8);
        assert_eq!(extra_sender_key::<CurrentNetwork>(1, 3).unwrap(), keys[3]);
        assert_ne!(extra_sender_key::<CurrentNetwork>(2, 3).unwrap(), keys[3]);
        // No extra sender is a development validator.
        let validator = get_development_key::<CurrentNetwork>(0).unwrap();
        assert!(!keys.contains(&validator));
    }

    #[test]
    fn dev_genesis_query_reports_the_fixed_root() {
        let query = DevGenesisQuery { height: 42 };
        let root = QueryTrait::<CurrentNetwork>::current_state_root(&query).unwrap();
        assert_eq!(*root, Field::<CurrentNetwork>::one());
        assert_eq!(QueryTrait::<CurrentNetwork>::current_block_height(&query).unwrap(), 42);
    }

    #[test]
    fn endpoints_use_v2_and_the_network_name() {
        assert_eq!(
            endpoint::<CurrentNetwork>("http://127.0.0.1:3030/", "transaction/broadcast"),
            "http://127.0.0.1:3030/v2/mainnet/transaction/broadcast"
        );
    }
}
