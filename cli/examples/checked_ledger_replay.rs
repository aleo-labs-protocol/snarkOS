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

//! Replay an archived four-validator development chain with the normal consensus checks.
//! Run with `cargo run -p snarkos-cli --example checked_ledger_replay --features dev-network -- --help`.

use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{BufWriter, Write},
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use clap::Parser;
use serde::{Deserialize, Serialize};
use snarkvm::{
    console::{
        account::{TAddress, ValidatorIdentity},
        program::{Literal, Plaintext, ProgramID, Value},
    },
    ledger::{
        Block,
        BuiltinAddress,
        IntentAction,
        Ledger,
        Transaction,
        authority::Authority,
        committee::Committee,
        store::{
            BlockStore,
            ConsensusStore,
            StorageMode,
            helpers::rocksdb::{BlockDB, ConsensusDB},
        },
    },
    prelude::{Address, Field, FromBytes, Network, TestnetV0, ToBytes},
};

type N = TestnetV0;
type Store = ConsensusStore<N, ConsensusDB<N>>;
type ReplayLedger = Ledger<N, ConsensusDB<N>>;
type BlockHash = <N as Network>::BlockHash;
type StateRoot = <N as Network>::StateRoot;
type TransactionId = <N as Network>::TransactionID;

#[derive(Parser)]
#[command(about = "Verify and replay a four-validator development chain from stopped RocksDB snapshots")]
struct Args {
    /// Path to a stopped validator's ledger directory or an immutable copy. Supply four.
    #[arg(long, required = true, num_args = 1)]
    snapshot: Vec<PathBuf>,
    /// Expected genesis hash from the run manifest.
    #[arg(long)]
    genesis: BlockHash,
    /// Last common height to replay, inclusive.
    #[arg(long)]
    through: u32,
    /// Staking scenario evidence with both claims, from test_t_staking.py.
    #[arg(long)]
    staking_evidence: Option<PathBuf>,
    /// Record the verified author and endorsers of every finalized certificate.
    #[arg(long)]
    record_validator_signers: bool,
    /// New JSON evidence file. Temporary copies and replay storage are kept beside it.
    #[arg(long)]
    report: PathBuf,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Commitments {
    block_hash: BlockHash,
    state_root: StateRoot,
    finalize_root: Field<N>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
struct Checkpoint {
    height: u32,
    #[serde(flatten)]
    commitments: Commitments,
    committee: Committee<N>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Accepted,
    Rejected,
}

#[derive(Debug, Serialize, Deserialize)]
struct Call {
    id: TransactionId,
    height: u32,
    block_hash: BlockHash,
    status: Status,
}

type MappingSample = BTreeMap<String, Option<String>>;

#[derive(Deserialize, Serialize)]
struct FixtureAddresses {
    legacy: Address<N>,
    validator: TAddress,
    delegator: TAddress,
    withdrawal: TAddress,
}

#[derive(Debug, Deserialize)]
struct Sample {
    height: u32,
    committee: Committee<N>,
    account: MappingSample,
    bonded: MappingSample,
    unbonding: MappingSample,
    withdraw: MappingSample,
    delegated: MappingSample,
    validator_state: serde_json::Value,
    metadata: MappingSample,
}

#[derive(Serialize)]
struct ObservedSample {
    height: u32,
    mappings: BTreeMap<&'static str, BTreeMap<&'static str, Option<Value<N>>>>,
}

#[derive(Debug, Serialize, Deserialize)]
struct MixedCertificate {
    height: u32,
    round: u64,
    roster_height: u32,
    committee_id: Field<N>,
    batch_id: Field<N>,
    author: ValidatorIdentity<N>,
    endorsements: usize,
}

#[derive(Deserialize)]
struct Scenario {
    genesis_hash: BlockHash,
    addresses: FixtureAddresses,
    checkpoints: BTreeMap<u32, Commitments>,
    samples: BTreeMap<String, Sample>,
    calls: BTreeMap<String, Call>,
    mixed_certificate: MixedCertificate,
}

#[derive(Serialize)]
struct CertificateSigners {
    height: u32,
    round: u64,
    batch_id: Field<N>,
    committee_id: Field<N>,
    leader: bool,
    author: String,
    endorsers: Vec<String>,
}

fn signer_address(identity: ValidatorIdentity<N>) -> String {
    match identity {
        ValidatorIdentity::Legacy(address) => address.to_string(),
        ValidatorIdentity::Transparent(address) => address.to_string(),
    }
}

#[derive(Serialize)]
struct Report {
    genesis_hash: BlockHash,
    through_height: u32,
    validators_compared: usize,
    quorum_blocks_verified: u32,
    mixed_roster_blocks: usize,
    mixed_lookback_certificates: usize,
    checkpoints: Vec<Checkpoint>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    validator_signers: Vec<CertificateSigners>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    confirmed_mapping_samples: BTreeMap<String, ObservedSample>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fixture_addresses: Option<FixtureAddresses>,
    #[serde(skip_serializing_if = "Option::is_none")]
    calls: Option<BTreeMap<String, Call>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mixed_certificate: Option<MixedCertificate>,
}

fn main() -> Result<()> {
    ensure!(N::CREDITS_T_ACTIVATION_HEIGHT.is_some(), "Build this example with the dev-network feature");
    let args = Args::parse();
    std::thread::Builder::new()
        .name("checked-replay".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(move || replay(args))?
        .join()
        .map_err(|_| anyhow::anyhow!("Checked replay thread panicked"))?
}

fn replay(args: Args) -> Result<()> {
    ensure!(args.snapshot.len() == 4, "Supply exactly four validator snapshots");
    ensure!(args.through > 0, "Replay must include a quorum block");
    ensure!(!args.report.exists(), "The report already exists at {}", args.report.display());
    let scenario = args.staking_evidence.as_deref().map(read_scenario).transpose()?;
    let mut snapshots = args.snapshot.into_iter().map(fs::canonicalize).collect::<std::io::Result<Vec<_>>>()?;
    snapshots.sort();
    snapshots.dedup();
    ensure!(snapshots.len() == 4, "The four snapshots must be distinct");

    let directory = args.report.parent().filter(|path| !path.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let work = tempfile::Builder::new().prefix(".checked-replay-").tempdir_in(directory)?;
    let blocks = work.path().join("blocks");
    fs::create_dir(&blocks)?;
    let expected = capture_snapshots(&snapshots, args.through, args.genesis, work.path(), &blocks)?;
    if let Some(scenario) = &scenario {
        validate_scenario(scenario, &expected, args.genesis)?;
    }

    let genesis = checked_block(&blocks, 0)?;
    ensure!(genesis.is_genesis()? && genesis.hash() == args.genesis, "Unexpected genesis block");
    ensure!(
        genesis.transactions().to_transactions_root()? == genesis.header().transactions_root(),
        "Genesis transaction root mismatch"
    );
    ensure!(
        genesis.ratifications().to_ratifications_root()? == genesis.header().ratifications_root(),
        "Genesis ratification root mismatch"
    );
    let ledger =
        ReplayLedger::load(genesis, empty_storage(work.path(), "replay-")?).context("Loading the anchored genesis")?;
    ensure!(ledger.latest_height() == 0, "Replay storage must start at genesis");
    let genesis_observed = checkpoint(ledger.vm().block_store(), &ledger.latest_committee()?, 0)?;
    ensure!(genesis_observed == expected[0], "Replayed genesis commitments differ from the four snapshots");

    let mut checkpoints = vec![genesis_observed];
    let mut confirmed_mapping_samples = BTreeMap::new();
    if let Some(scenario) = &scenario {
        verify_samples(&ledger, 0, scenario, &mut confirmed_mapping_samples)?;
    }
    let mut rng = rand::rng();
    let mut validator_signers = Vec::new();
    let mut mixed_lookback_certificates = 0;
    for expected_checkpoint in expected.iter().skip(1) {
        let height = expected_checkpoint.height;
        let block = checked_block(&blocks, height)?;
        let Authority::Quorum(subdag) = block.authority() else {
            anyhow::bail!("Expected quorum authority at height {height}");
        };
        ledger
            .check_next_block(&block, &mut rng)
            .with_context(|| format!("Consensus verification at height {height}"))?;
        for certificate in subdag.certificates() {
            let roster = ledger
                .get_committee_lookback_for_round(certificate.round())?
                .with_context(|| format!("Missing certificate lookback at round {}", certificate.round()))?;
            if roster.has_transparent_members() {
                ensure!(
                    certificate.committee_id() == roster.id(),
                    "Certificate {} binds a different mixed roster at round {}",
                    certificate.id(),
                    certificate.round()
                );
                if scenario.is_some() {
                    ensure!(
                        roster.is_legacy_signer(certificate.author().legacy()?)
                            && certificate
                                .signers()
                                .iter()
                                .all(|address| address.legacy().is_ok_and(|key| roster.is_legacy_signer(key))),
                        "The M2 staking fixture expects legacy consensus signers at round {}",
                        certificate.round()
                    );
                }
                mixed_lookback_certificates += 1;
            }
            if args.record_validator_signers {
                let author = certificate.author_identity();
                ensure!(roster.contains_validator_identity(&author)?, "Unexpected certificate author");
                let mut endorsers = Vec::new();
                for signer in certificate.signer_identities() {
                    ensure!(roster.contains_validator_identity(&signer)?, "Unexpected certificate endorser");
                    endorsers.push(signer_address(signer));
                }
                validator_signers.push(CertificateSigners {
                    height,
                    round: certificate.round(),
                    batch_id: certificate.batch_id(),
                    committee_id: certificate.committee_id(),
                    leader: certificate.id() == subdag.leader_certificate().id(),
                    author: signer_address(author),
                    endorsers,
                });
            }
        }
        if let Some(evidence) = scenario.as_ref().map(|scenario| &scenario.mixed_certificate)
            && evidence.height == height
        {
            let leader = subdag.leader_certificate();
            let roster = ledger.get_committee(evidence.roster_height)?.context("Missing mixed historical roster")?;
            ensure!(
                leader.round() == evidence.round
                    && leader.batch_id() == evidence.batch_id
                    && leader.author() == evidence.author
                    && leader.validator_signatures().len() == evidence.endorsements
                    && leader.committee_id() == evidence.committee_id
                    && roster.id() == evidence.committee_id
                    && roster.has_transparent_members(),
                "Mixed certificate differs from scenario evidence at height {height}"
            );
        }

        ledger.advance_to_next_block(&block).with_context(|| format!("Committing checked block at height {height}"))?;
        let roster = ledger.get_committee(height)?.with_context(|| format!("Missing replayed roster at {height}"))?;
        let observed = checkpoint(ledger.vm().block_store(), &roster, height)?;
        ensure!(&observed == expected_checkpoint, "Replayed commitments differ at height {height}");
        if let Some(scenario) = &scenario {
            verify_calls(&ledger, &block, scenario)?;
            verify_samples(&ledger, height, scenario, &mut confirmed_mapping_samples)?;
        }
        checkpoints.push(observed);
        if height.is_multiple_of(50) || height == args.through {
            eprintln!("Verified and committed through height {height}");
        }
    }

    let mixed_roster_blocks =
        checkpoints.iter().filter(|checkpoint| checkpoint.committee.has_transparent_members()).count();
    if scenario.is_some() {
        ensure!(
            mixed_roster_blocks > 0 && mixed_lookback_certificates > 0,
            "The replay did not exercise mixed rosters"
        );
    }
    let (fixture_addresses, calls, mixed_certificate) = scenario.map_or((None, None, None), |scenario| {
        (Some(scenario.addresses), Some(scenario.calls), Some(scenario.mixed_certificate))
    });
    let report = Report {
        genesis_hash: args.genesis,
        through_height: args.through,
        validators_compared: snapshots.len(),
        quorum_blocks_verified: args.through,
        mixed_roster_blocks,
        mixed_lookback_certificates,
        checkpoints,
        validator_signers,
        confirmed_mapping_samples,
        fixture_addresses,
        calls,
        mixed_certificate,
    };
    let file = File::create_new(&args.report).with_context(|| format!("Creating {}", args.report.display()))?;
    let mut writer = BufWriter::new(file);
    serde_json::to_writer_pretty(&mut writer, &report)?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    println!(
        "Verified {} quorum blocks, {} mixed roster blocks, and {} certificates with mixed lookbacks",
        report.quorum_blocks_verified, report.mixed_roster_blocks, report.mixed_lookback_certificates
    );
    Ok(())
}

fn empty_storage(work: &Path, prefix: &str) -> Result<StorageMode> {
    let directory = tempfile::Builder::new().prefix(prefix).tempdir_in(work)?;
    Ok(StorageMode::Test(Some(Arc::new(directory))))
}

fn snapshot_storage(source: &Path, work: &Path) -> Result<StorageMode> {
    ensure!(source.join("CURRENT").is_file(), "Missing RocksDB CURRENT file in {}", source.display());
    let mode = empty_storage(work, "snapshot-")?;
    let StorageMode::Test(Some(directory)) = &mode else {
        anyhow::bail!("Expected temporary snapshot storage");
    };
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let name = entry.file_name();
        let text = name.to_string_lossy();
        let rocksdb_file = matches!(text.as_ref(), "CURRENT" | "IDENTITY")
            || text.starts_with("MANIFEST-")
            || text.starts_with("OPTIONS-")
            || text.split_once('.').is_some_and(|(number, extension)| {
                matches!(extension, "log" | "sst" | "blob") && number.bytes().all(|byte| byte.is_ascii_digit())
            });
        if rocksdb_file {
            ensure!(entry.file_type()?.is_file(), "Expected a RocksDB file: {}", entry.path().display());
            fs::copy(entry.path(), directory.path().join(name))?;
        }
    }
    Ok(mode)
}

fn capture_snapshots(
    sources: &[PathBuf],
    through: u32,
    genesis: BlockHash,
    work: &Path,
    archive: &Path,
) -> Result<Vec<Checkpoint>> {
    let mut expected = Vec::new();
    for (index, source) in sources.iter().enumerate() {
        let store =
            Store::open(snapshot_storage(source, work)?).with_context(|| format!("Reading {}", source.display()))?;
        let blocks = store.block_store();
        ensure!(blocks.current_block_height() >= through, "{} ends before height {through}", source.display());
        for height in 0..=through {
            let roster = store
                .finalize_store()
                .committee_store()
                .get_committee(height)?
                .with_context(|| format!("Missing historical committee at {height} in {}", source.display()))?;
            let observed = checkpoint(blocks, &roster, height)?;
            if height == 0 {
                ensure!(observed.commitments.block_hash == genesis, "Unexpected genesis in {}", source.display());
            }
            if index == 0 {
                let hash = observed.commitments.block_hash;
                let block =
                    blocks.get_block(&hash)?.with_context(|| format!("Missing complete source block {height}"))?;
                fs::write(archive.join(format!("{height}.bin")), block.to_bytes_le()?)?;
                expected.push(observed);
            } else {
                ensure!(
                    expected.get(height as usize) == Some(&observed),
                    "Validator snapshot {} differs at height {height}",
                    source.display()
                );
            }
        }
        eprintln!("Captured validator snapshot {} through height {through}", index + 1);
    }
    Ok(expected)
}

fn checkpoint(blocks: &BlockStore<N, BlockDB<N>>, roster: &Committee<N>, height: u32) -> Result<Checkpoint> {
    let block_hash = blocks.get_block_hash(height)?.with_context(|| format!("Missing block hash at {height}"))?;
    let state_root = blocks.get_state_root(height)?.with_context(|| format!("Missing state root at {height}"))?;
    let header = blocks.get_block_header(&block_hash)?.with_context(|| format!("Missing header at {height}"))?;
    Ok(Checkpoint {
        height,
        commitments: Commitments { block_hash, state_root, finalize_root: header.finalize_root() },
        committee: roster.clone(),
    })
}

fn checked_block(archive: &Path, height: u32) -> Result<Block<N>> {
    let data = fs::read(archive.join(format!("{height}.bin")))?;
    let mut reader = data.as_slice();
    let block = Block::read_le(&mut reader).with_context(|| format!("Checked decoding of block {height}"))?;
    ensure!(reader.is_empty() && block.height() == height, "Invalid encoded block at height {height}");
    Ok(block)
}

fn read_scenario(path: &Path) -> Result<Scenario> {
    let reader = std::io::BufReader::new(File::open(path)?);
    serde_json::from_reader(reader).with_context(|| format!("Reading staking evidence {}", path.display()))
}

fn validate_scenario(scenario: &Scenario, expected: &[Checkpoint], genesis: BlockHash) -> Result<()> {
    ensure!(scenario.genesis_hash == genesis, "Staking evidence uses a different genesis");
    for label in ["opening", "prebond", "mixed", "unbonded", "before_claim", "claimed"] {
        ensure!(scenario.samples.contains_key(label), "Staking evidence has no '{label}' mapping sample");
    }
    for (height, commitments) in &scenario.checkpoints {
        ensure!(
            expected.get(*height as usize).is_some_and(|checkpoint| &checkpoint.commitments == commitments),
            "Staking evidence commitments differ at height {height}"
        );
    }
    for (name, sample) in &scenario.samples {
        ensure!(
            expected.get(sample.height as usize).is_some_and(|checkpoint| checkpoint.committee == sample.committee),
            "Staking evidence committee differs at sample '{name}'"
        );
    }
    for (name, call) in &scenario.calls {
        ensure!(
            expected
                .get(call.height as usize)
                .is_some_and(|checkpoint| checkpoint.commitments.block_hash == call.block_hash),
            "Staking receipt '{name}' is outside the replay range or has a different block hash"
        );
    }
    let validator = scenario.calls.get("claim_validator").context("Missing validator claim in the staking evidence")?;
    let delegator = scenario.calls.get("claim_delegator").context("Missing delegator claim in the staking evidence")?;
    ensure!(
        validator.id != delegator.id && validator.status == Status::Accepted && delegator.status == Status::Accepted,
        "Expected two distinct accepted staking claims"
    );
    ensure!(
        (scenario.mixed_certificate.height as usize) < expected.len(),
        "Mixed certificate is outside the replay range"
    );
    Ok(())
}

fn verify_calls(ledger: &ReplayLedger, block: &Block<N>, scenario: &Scenario) -> Result<()> {
    for (name, call) in scenario.calls.iter().filter(|(_, call)| call.height == block.height()) {
        let confirmed =
            ledger.get_confirmed_transaction(call.id).with_context(|| format!("Missing receipt '{name}'"))?;
        ensure!(block.transactions().get(&call.id) == Some(&confirmed), "Receipt '{name}' is absent from its block");
        let status = if confirmed.is_accepted() { Status::Accepted } else { Status::Rejected };
        ensure!(status == call.status, "Receipt '{name}' has a different status");
        let staker = match name.as_str() {
            "claim_validator" => Some(scenario.addresses.validator),
            "claim_delegator" => Some(scenario.addresses.delegator),
            _ => None,
        };
        if let Some(staker) = staker {
            ensure!(
                matches!(confirmed.transaction(), Transaction::ProoflessExecution(_, signed)
                    if IntentAction::Call(signed.body.call.clone()) == IntentAction::claim_unbond_public(BuiltinAddress::Transparent(staker))
                        && matches!(signed.body.header.signer, BuiltinAddress::Transparent(payer) if payer != staker)),
                "Receipt '{name}' differs from the expected third-party native claim"
            );
        }
    }
    Ok(())
}

fn transparent_key(address: TAddress) -> Plaintext<N> {
    Plaintext::from(Literal::Transparent(address))
}

fn verify_samples(
    ledger: &ReplayLedger,
    height: u32,
    scenario: &Scenario,
    observations: &mut BTreeMap<String, ObservedSample>,
) -> Result<()> {
    for (label, sample) in scenario.samples.iter().filter(|(_, sample)| sample.height == height) {
        ensure!(ledger.latest_height() == height, "Reading sample '{label}' at the wrong height");
        let addresses = &scenario.addresses;
        let credits = ProgramID::credits();
        let legacy = Plaintext::from(Literal::Address(addresses.legacy));
        let validator = transparent_key(addresses.validator);
        let delegator = transparent_key(addresses.delegator);
        let withdrawal = transparent_key(addresses.withdrawal);
        let store = ledger.vm().finalize_store();
        let mut observed = BTreeMap::<_, BTreeMap<_, _>>::new();
        let mut compare = |mapping: &'static str,
                           role: &'static str,
                           program,
                           key: &Plaintext<N>,
                           expected: Option<&str>| {
            let expected = expected
                .map(str::parse::<Value<N>>)
                .transpose()
                .with_context(|| format!("Invalid live {mapping}/{role} value in sample '{label}'"))?;
            let actual = store.get_value_confirmed(program, mapping.parse()?, key)?;
            ensure!(
                actual == expected,
                "Confirmed mapping {mapping}/{role} differs from '{label}' at height {height}: expected {expected:?}, got {actual:?}"
            );
            observed.entry(mapping).or_default().insert(role, actual);
            Ok::<_, anyhow::Error>(())
        };

        for (role, program, key) in [
            ("legacy", ProgramID::credits(), &legacy),
            ("validator", credits, &validator),
            ("delegator", credits, &delegator),
            ("withdrawal", credits, &withdrawal),
        ] {
            compare("account", role, program, key, sample_value(&sample.account, label, "account", role)?)?;
        }
        for (mapping, live) in
            [("bonded", &sample.bonded), ("unbonding", &sample.unbonding), ("withdraw", &sample.withdraw)]
        {
            for (role, key) in [("validator", &validator), ("delegator", &delegator)] {
                compare(mapping, role, credits, key, sample_value(live, label, mapping, role)?)?;
            }
        }
        compare(
            "delegated",
            "validator",
            credits,
            &validator,
            sample_value(&sample.delegated, label, "delegated", "validator")?,
        )?;
        let validator_state = match &sample.validator_state {
            serde_json::Value::Null => None,
            serde_json::Value::String(value) => Some(value.as_str()),
            _ => anyhow::bail!("Invalid validator_state in sample '{label}'"),
        };
        compare("committee", "validator", credits, &validator, validator_state)?;
        for (role, slot) in [
            ("validators", "aleo1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq3ljyzc"),
            ("delegators", "aleo1qgqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqanmpl0"),
        ] {
            let key = Plaintext::from(Literal::Address(slot.parse()?));
            compare("metadata", role, credits, &key, sample_value(&sample.metadata, label, "metadata", role)?)?;
        }
        observations.insert(label.clone(), ObservedSample { height, mappings: observed });
    }
    Ok(())
}

fn sample_value<'a>(sample: &'a MappingSample, label: &str, mapping: &str, role: &str) -> Result<Option<&'a str>> {
    Ok(sample.get(role).with_context(|| format!("Missing live {mapping}/{role} entry in sample '{label}'"))?.as_deref())
}
